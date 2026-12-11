//! Bounded single-writer secured M-01 rehearsal journal. No production settlement.
//! Requires a separately trusted final checkpoint at every open. Local disk only.
use crate::{
    bft_proposal::SignedProposal,
    monetary_replay::ReplayCheckpoint,
    secured_replay::{SecuredEvidence, SecuredReplay, SecurityBatch},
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

pub struct SecuredJournal {
    root: PathBuf,
    _owner: File,
    replay: SecuredReplay,
    bytes: u64,
    certified_hashes: Vec<String>,
    poisoned: bool,
}
impl SecuredJournal {
    /// `genesis` must already have been reconstructed from verified manifest proofs.
    /// Caller creates a dedicated, access-controlled directory on a local filesystem.
    /// A complete pending record is recoverable only if it matches the independent pin.
    pub fn open(
        path: &Path,
        genesis: SecuredReplay,
        trusted_max_ms: u64,
        expected: &ReplayCheckpoint,
    ) -> Result<Self, String> {
        if genesis.checkpoint().height != 0
            || expected.height > MAX_RECORDS
            || trusted_max_ms < genesis.state().money().timestamp_ms()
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
        let mut pending = false;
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
            if n == "PENDING" {
                pending = true;
                continue;
            }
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
        let pending_path = root.join("PENDING");
        let recover_last = pending && count.checked_add(1) == Some(expected.height);
        if count != expected.height && !recover_last {
            return Err("journal truncated or incomplete".into());
        }
        if pending && expected.height == 0 {
            return Err("unresolved pending record at genesis".into());
        }
        let mut replay = genesis;
        let mut total = 0u64;
        let mut certified_hashes = Vec::new();
        for h in 1..=count {
            let bytes = read_record(&root.join(name(h)), TOTAL_CAP - total)?;
            total += bytes.len() as u64;
            let record: SecuredEvidence = serde_json::from_slice(&bytes).map_err(err)?;
            certified_hashes.push(replay.commit(&record, trusted_max_ms)?.tip);
        }
        if pending {
            let bytes = read_record(&pending_path, RECORD_CAP)?;
            if recover_last {
                if bytes.len() as u64 > TOTAL_CAP - total {
                    return Err("pending exceeds journal bound".into());
                }
                let record: SecuredEvidence = serde_json::from_slice(&bytes).map_err(err)?;
                certified_hashes.push(replay.commit(&record, trusted_max_ms)?.tip);
                total += bytes.len() as u64;
            } else if bytes != read_record(&root.join(name(expected.height)), RECORD_CAP)? {
                return Err("pending differs from final record".into());
            }
        }
        if &replay.checkpoint() != expected {
            return Err("journal differs from trusted checkpoint".into());
        }
        // Only repair a fully authenticated record after replay and exact pin checks.
        if pending {
            File::open(&pending_path)
                .and_then(|f| f.sync_all())
                .map_err(err)?;
            if recover_last {
                fs::hard_link(&pending_path, root.join(name(expected.height))).map_err(err)?;
            }
            File::open(&root).and_then(|f| f.sync_all()).map_err(err)?;
            fs::remove_file(&pending_path).map_err(err)?;
            File::open(&root).and_then(|f| f.sync_all()).map_err(err)?;
        }
        Ok(Self {
            root,
            _owner: owner,
            replay,
            bytes: total,
            certified_hashes,
            poisoned: false,
        })
    }
    pub fn checkpoint(&self) -> Result<ReplayCheckpoint, String> {
        if self.poisoned {
            return Err("journal requires recovery".into());
        }
        Ok(self.replay.checkpoint())
    }
    pub(crate) fn certified_hashes(&self) -> &[String] {
        &self.certified_hashes
    }
    pub(crate) fn replay(&self) -> Result<&SecuredReplay, String> {
        if self.poisoned {
            return Err("journal requires recovery".into());
        }
        Ok(&self.replay)
    }
    /// Verify signed proposal AND monetary/security execution before considering a vote.
    /// This is an offline pre-vote boundary, not a signer or network reactor.
    pub fn check_proposal(
        &self,
        proposal: &SignedProposal,
        batch: &SecurityBatch,
        trusted_max_ms: u64,
    ) -> Result<(), String> {
        if self.poisoned {
            return Err("journal requires recovery".into());
        }
        self.replay.check_proposal(proposal, batch, trusted_max_ms)
    }
    /// Return only a previously committed certificate, never a pending file.
    /// The recipient must re-execute it; this is not an independent trust pin.
    pub fn evidence_at(&self, height: u64) -> Result<SecuredEvidence, String> {
        let pin = self.checkpoint()?;
        if height == 0 || height > pin.height {
            return Err("height outside committed history".into());
        }
        let bytes = read_record(&self.root.join(name(height)), RECORD_CAP)?;
        let record: SecuredEvidence = serde_json::from_slice(&bytes).map_err(err)?;
        if record.certificate.proposal.height != height
            || self.certified_hashes.get((height - 1) as usize)
                != Some(&record.certificate.proposal.block.hash)
        {
            return Err("committed evidence no longer matches journal".into());
        }
        record
            .certificate
            .verify_certificate(self.replay.validator_set())?;
        Ok(record)
    }
    /// Preflight journal capacity for a full catch-up suffix before any write.
    pub(crate) fn check_capacity(&self, records: &[SecuredEvidence]) -> Result<(), String> {
        let height = self.checkpoint()?.height;
        if height
            .checked_add(records.len() as u64)
            .is_none_or(|h| h > MAX_RECORDS)
        {
            return Err("offline journal height capacity exceeded".into());
        }
        let mut total = self.bytes;
        for record in records {
            let length = serde_json::to_vec(record).map_err(err)?.len() as u64;
            if length > RECORD_CAP {
                return Err("offline journal record capacity exceeded".into());
            }
            total = total
                .checked_add(length)
                .ok_or("offline journal byte overflow")?;
            if total > TOTAL_CAP {
                return Err("offline journal capacity exceeded".into());
            }
        }
        Ok(())
    }

    /// Validate into a staged copy, publish without replacement, sync directory,
    /// then expose new in-memory state. Any I/O failure poisons this instance.
    pub fn commit(
        &mut self,
        record: &SecuredEvidence,
        trusted_max_ms: u64,
    ) -> Result<ReplayCheckpoint, String> {
        if self.poisoned {
            return Err("journal requires recovery".into());
        }
        let mut next = self.replay.clone();
        next.commit(record, trusted_max_ms)?;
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
        self.certified_hashes.push(pin.tip.clone());
        self.replay = next;
        self.bytes += bytes.len() as u64;
        self.poisoned = false;
        Ok(pin)
    }
}
