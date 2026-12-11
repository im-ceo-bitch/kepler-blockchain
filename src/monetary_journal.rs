//! Bounded, single-writer OFFLINE M-01 evidence journal. Never enables settlement.
//! Requires a separately trusted final checkpoint at every open. Local disk only.
use crate::{
    bft_proposal::SignedProposal,
    finality_gate::FinalityEvidence,
    monetary_replay::{MonetaryReplay, ReplayCheckpoint},
};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

const RECORD_CAP: u64 = 2 * 1024 * 1024;
const TOTAL_CAP: u64 = 32 * 1024 * 1024;
const MAX_RECORDS: u64 = 1024;
fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}
fn name(height: u64) -> String {
    format!("{height:020}.json")
}
fn read_record(path: &Path, remaining: u64) -> Result<Vec<u8>, String> {
    let cap = remaining.min(RECORD_CAP);
    let meta = fs::symlink_metadata(path).map_err(err)?;
    if !meta.is_file() || meta.len() > cap {
        return Err("unsafe or oversized journal record".into());
    }
    let f = File::open(path).map_err(err)?;
    if !f.metadata().map_err(err)?.is_file() {
        return Err("not a regular record".into());
    }
    let mut bytes = Vec::new();
    f.take(cap + 1).read_to_end(&mut bytes).map_err(err)?;
    if bytes.len() as u64 > cap {
        return Err("record exceeds journal bound".into());
    }
    Ok(bytes)
}

pub struct MonetaryJournal {
    root: PathBuf,
    _owner: File,
    replay: MonetaryReplay,
    bytes: u64,
    poisoned: bool,
}
impl MonetaryJournal {
    /// `genesis` must already have been reconstructed from verified manifest proofs.
    /// Caller creates a dedicated, access-controlled directory on a local filesystem.
    /// An interrupted publish leaves a pending file and requires manual review.
    pub fn open(
        path: &Path,
        genesis: MonetaryReplay,
        trusted_max_ms: u64,
        expected: &ReplayCheckpoint,
    ) -> Result<Self, String> {
        if genesis.checkpoint().height != 0
            || expected.height > MAX_RECORDS
            || trusted_max_ms < genesis.state().timestamp_ms()
        {
            return Err("journal requires verified genesis and bounded checkpoint".into());
        }
        if !fs::symlink_metadata(path).map_err(err)?.is_dir() {
            return Err("unsafe journal directory".into());
        }
        let root = fs::canonicalize(path).map_err(err)?;
        let lock = root.join("OWNER");
        if let Ok(meta) = fs::symlink_metadata(&lock) {
            if !meta.is_file() {
                return Err("unsafe journal owner file".into());
            }
        }
        let owner = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock)
            .map_err(err)?;
        owner.try_lock().map_err(err)?;
        File::open(&root).and_then(|f| f.sync_all()).map_err(err)?;
        let mut count = 0u64;
        for entry in fs::read_dir(&root).map_err(err)? {
            let entry = entry.map_err(err)?;
            if entry.file_name() == "OWNER" {
                continue;
            }
            if !entry.file_type().map_err(err)?.is_file() {
                return Err("unsafe journal entry".into());
            }
            let n = entry
                .file_name()
                .into_string()
                .map_err(|_| "non-UTF8 journal name")?;
            let h: u64 = n
                .strip_suffix(".json")
                .ok_or("unexpected or interrupted journal entry")?
                .parse()
                .map_err(err)?;
            if h == 0 || h > expected.height || n != name(h) {
                return Err("journal entry outside trusted history".into());
            }
            count += 1;
            if count > expected.height {
                return Err("too many records".into());
            }
        }
        if count != expected.height {
            return Err("journal truncated or incomplete".into());
        }
        let mut replay = genesis;
        let mut total = 0u64;
        for h in 1..=count {
            let bytes = read_record(&root.join(name(h)), TOTAL_CAP - total)?;
            total += bytes.len() as u64;
            let record: FinalityEvidence = serde_json::from_slice(&bytes).map_err(err)?;
            replay.apply_evidence(&record, trusted_max_ms)?;
        }
        if &replay.checkpoint() != expected {
            return Err("journal differs from trusted checkpoint".into());
        }
        Ok(Self {
            root,
            _owner: owner,
            replay,
            bytes: total,
            poisoned: false,
        })
    }
    pub fn checkpoint(&self) -> Result<ReplayCheckpoint, String> {
        if self.poisoned {
            return Err("journal requires recovery".into());
        }
        Ok(self.replay.checkpoint())
    }
    /// Verify signed proposal AND monetary execution before considering a vote.
    /// This is an offline pre-vote boundary, not a signer or network reactor.
    pub fn check_proposal(
        &self,
        proposal: &SignedProposal,
        trusted_max_ms: u64,
    ) -> Result<(), String> {
        if self.poisoned {
            return Err("journal requires recovery".into());
        }
        self.replay
            .verify_proposal(proposal, trusted_max_ms)
            .map(|_| ())
    }
    /// Validate into a staged copy, publish without replacement, sync directory,
    /// then expose new in-memory state. Any I/O failure poisons this instance.
    pub fn commit(
        &mut self,
        record: &FinalityEvidence,
        trusted_max_ms: u64,
    ) -> Result<ReplayCheckpoint, String> {
        if self.poisoned {
            return Err("journal requires recovery".into());
        }
        let mut next = self.replay.clone();
        next.apply_evidence(record, trusted_max_ms)?;
        let pin = next.checkpoint();
        let bytes = serde_json::to_vec(record).map_err(err)?;
        if pin.height > MAX_RECORDS
            || bytes.len() as u64 > RECORD_CAP
            || self.bytes + bytes.len() as u64 > TOTAL_CAP
        {
            return Err("offline journal capacity exceeded".into());
        }
        self.poisoned = true;
        let pending = self.root.join("PENDING");
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&pending)
            .map_err(err)?;
        f.write_all(&bytes).map_err(err)?;
        f.sync_all().map_err(err)?;
        drop(f);
        // Hard link is atomic and fails if destination exists, unlike rename.
        fs::hard_link(&pending, self.root.join(name(pin.height))).map_err(err)?;
        File::open(&self.root)
            .and_then(|f| f.sync_all())
            .map_err(err)?;
        fs::remove_file(pending).map_err(err)?;
        File::open(&self.root)
            .and_then(|f| f.sync_all())
            .map_err(err)?;
        self.replay = next;
        self.bytes += bytes.len() as u64;
        self.poisoned = false;
        Ok(pin)
    }
}
