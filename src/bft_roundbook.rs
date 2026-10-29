//! SpiderBFT v0.4.4: conservative, crash-replayable round sequencing.
//!
//! RESEARCH ONLY. This module does not finalize or commit blocks. A timeout
//! certificate permits advancing ONE round, never unlocking a conflicting
//! candidate. A locally observed prevote quorum pins that candidate for the
//! entire height. This deliberately sacrifices liveness for early-stage safety.
//!
//! A create-new lease file prevents two cooperating research processes from
//! writing the same directory. A crash leaves the lease behind (fail closed);
//! inspect the previous owner before manual recovery. NOT a production lease.
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use crate::{
    bft_session::{JournalSession, ResearchPhase, ResearchSession},
    bft_wire::BftMessage,
    consensus::{ValidatorSet, MAX_VOTE_ROUND},
    ledger::Ledger,
};

/// Deliberately bounded so malformed or hostile on-disk histories cannot
/// trigger unbounded CPU/disk work during restart.
pub const MAX_RESEARCH_ROUNDS: u32 = 128;
const PREFIX: &str = "round-";
const SUFFIX: &str = ".wal";

fn journal_path(root: &Path, round: u32) -> PathBuf {
    root.join(format!("{PREFIX}{round:06}{SUFFIX}"))
}

fn discover_rounds(root: &Path) -> Result<u32, String> {
    let mut ids = Vec::new();
    for entry in fs::read_dir(root).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        let name = name.to_str().ok_or("non-UTF8 name in round directory")?;
        if !name.starts_with(PREFIX) {
            continue;
        }
        let digits = name
            .strip_prefix(PREFIX)
            .and_then(|tail| tail.strip_suffix(SUFFIX))
            .ok_or("malformed round journal name")?;
        if digits.len() != 6 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err("noncanonical round journal name".into());
        }
        let number: u32 = digits.parse().map_err(|_| "round number overflow")?;
        if number >= MAX_RESEARCH_ROUNDS {
            return Err("research round count exceeds safety cap".into());
        }
        if !entry.file_type().map_err(|e| e.to_string())?.is_file() {
            return Err("round journal must be a regular file".into());
        }
        ids.push(number);
    }
    ids.sort_unstable();
    for (expected, actual) in ids.iter().enumerate() {
        if *actual != expected as u32 {
            return Err("missing or out-of-order round journal: fail closed".into());
        }
    }
    Ok(ids.len() as u32)
}

/// A monotonic directory checkpoint prevents silently rolling back the latest
/// round by deleting the last journal. The checkpoint is local research state,
/// not a tamper-proof attestation against an adversary with filesystem access.
fn check_head(root: &Path, count: u32) -> Result<(), String> {
    if root.join(".round-head.next").exists() {
        return Err("incomplete round checkpoint write: fail closed".into());
    }
    let path = root.join("head.checkpoint");
    if count == 0 {
        if path.exists() {
            return Err("checkpoint exists without journals".into());
        }
        return Ok(());
    }
    let meta = fs::symlink_metadata(&path).map_err(|_| "missing round head checkpoint")?;
    if !meta.file_type().is_file() || meta.len() > 16 {
        return Err("invalid round checkpoint file".into());
    }
    let value = fs::read_to_string(&path).map_err(|e| e.to_string())?;
    if value != format!("{}\n", count - 1) {
        return Err("round journal count disagrees with checkpoint: fail closed".into());
    }
    Ok(())
}

fn store_head(root: &Path, round: u32) -> Result<(), String> {
    let scratch = root.join(".round-head.next");
    let target = root.join("head.checkpoint");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&scratch)
        .map_err(|e| format!("cannot safely create round checkpoint: {e}"))?;
    file.write_all(format!("{round}\n").as_bytes())
        .map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())?;
    fs::rename(&scratch, &target).map_err(|e| e.to_string())?;
    File::open(root)
        .and_then(|dir| dir.sync_all())
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn merge_lock(locked: &mut Option<String>, session: &ResearchSession) -> Result<(), String> {
    if session.prevote_certificate().is_some() {
        let candidate = session.proposal_hash().ok_or("quorum without proposal")?;
        match locked {
            Some(old) if old.as_str() != candidate => {
                return Err("conflicting candidates certified across research rounds".into());
            }
            None => *locked = Some(candidate.to_owned()),
            _ => {}
        }
    }
    Ok(())
}

/// One durable sequence of research sessions at the next ledger height.
/// This does not sign votes or commit ledger state.
pub struct RoundBook {
    root: PathBuf,
    ledger: Ledger,
    set: ValidatorSet,
    current: JournalSession,
    round: u32,
    locked_hash: Option<String>,
    _lease: RoundLease,
}

/// Exclusive, fail-closed research writer lease. A crash may leave a stale
/// lease file: investigate the process before manually removing it.
struct RoundLease {
    path: PathBuf,
    _file: File,
}

impl RoundLease {
    fn acquire(root: &Path) -> Result<Self, String> {
        let path = root.join(".roundbook.lock");
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| format!("round book is already owned or locked: {e}"))?;
        let mut lease = Self { path, _file: file };
        lease
            ._file
            .write_all(format!("spider research owner pid={}\n", std::process::id()).as_bytes())
            .map_err(|e| e.to_string())?;
        lease._file.sync_all().map_err(|e| e.to_string())?;
        File::open(root)
            .and_then(|dir| dir.sync_all())
            .map_err(|e| e.to_string())?;
        Ok(lease)
    }
}
impl Drop for RoundLease {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

impl RoundBook {
    pub fn open(
        directory: impl AsRef<Path>,
        ledger: Ledger,
        set: ValidatorSet,
    ) -> Result<Self, String> {
        set.ensure_valid().map_err(|e| e.to_string())?;
        if ledger.chain_id != set.chain_id || ledger.genesis_hash != set.genesis_hash {
            return Err("round book does not match ledger/genesis".into());
        }
        fs::create_dir_all(directory.as_ref()).map_err(|e| e.to_string())?;
        let root = fs::canonicalize(directory).map_err(|e| e.to_string())?;
        let lease = RoundLease::acquire(&root)?;
        let count = discover_rounds(&root)?;
        check_head(&root, count)?;
        let mut locked_hash: Option<String> = None;
        let mut previous = None;
        let mut current = None;
        // The first journal is created on demand; later journals must form
        // a contiguous chain of independently verified timeout certificates.
        let existing_or_first = count.max(1);
        for round in 0..existing_or_first {
            let cert = if round == 0 {
                None
            } else {
                let prior: &JournalSession = previous.as_ref().ok_or("missing prior round")?;
                if prior.session().phase() != ResearchPhase::TimedOut {
                    return Err("next round exists without completed prior timeout".into());
                }
                Some(
                    prior
                        .session()
                        .timeout_certificate()
                        .ok_or("next round exists without valid timeout certificate")?,
                )
            };
            let journal = JournalSession::open(
                journal_path(&root, round),
                ledger.clone(),
                set.clone(),
                round,
                cert.as_ref(),
            )?;
            // Fail closed even when a corrupt historical journal contains
            // a conflicting proposal that is otherwise individually valid.
            if let (Some(lock), Some(proposal)) = (&locked_hash, journal.session().proposal_hash())
            {
                if lock.as_str() != proposal {
                    return Err("replayed proposal contradicts older quorum lock".into());
                }
            }
            merge_lock(&mut locked_hash, journal.session())?;
            // Retain the preceding session only until the next journal has
            // been authenticated against its timeout certificate.
            previous = Some(journal);
            if round + 1 == existing_or_first {
                current = previous.take();
            }
        }
        let current = current.or(previous).ok_or("missing initial journal")?;
        if count == 0 {
            store_head(&root, 0)?;
        }
        Ok(Self {
            root,
            ledger,
            set,
            current,
            round: existing_or_first - 1,
            locked_hash,
            _lease: lease,
        })
    }

    pub fn round(&self) -> u32 {
        self.round
    }
    pub fn validators(&self) -> &ValidatorSet {
        &self.set
    }
    pub fn height(&self) -> u64 {
        self.current.session().height()
    }
    pub fn session(&self) -> &ResearchSession {
        self.current.session()
    }
    pub fn locked_candidate(&self) -> Option<&str> {
        self.locked_hash.as_deref()
    }
    pub fn ledger_height(&self) -> u64 {
        self.ledger.height()
    }

    /// Journal an authenticated message before exposing its state transition.
    /// A previously justified candidate cannot be replaced by a new leader.
    pub fn accept(&mut self, message: BftMessage) -> Result<bool, String> {
        if let BftMessage::Proposal(ref proposal) = message {
            if let Some(lock) = &self.locked_hash {
                if &proposal.block.hash != lock {
                    return Err("new proposal conflicts with cross-round quorum lock".into());
                }
            }
        }
        let changed = self.current.accept(message)?;
        merge_lock(&mut self.locked_hash, self.current.session())?;
        Ok(changed)
    }

    /// Advance exactly one round if the previous one has a verified timeout QC.
    /// A precommit certificate is NOT a reason to advance: nor does a timeout
    /// certificate unlock a previous candidate or finalize a block.
    pub fn advance(&mut self) -> Result<u32, String> {
        if self.current.session().phase() != ResearchPhase::TimedOut {
            return Err("cannot advance without closed timeout round".into());
        }
        let cert = self
            .current
            .session()
            .timeout_certificate()
            .ok_or("no authenticated timeout certificate")?;
        let next = self.round.checked_add(1).ok_or("round overflow")?;
        if next >= MAX_RESEARCH_ROUNDS || next > MAX_VOTE_ROUND {
            return Err("research round cap reached".into());
        }
        let next_journal = JournalSession::open(
            journal_path(&self.root, next),
            self.ledger.clone(),
            self.set.clone(),
            next,
            Some(&cert),
        )?;
        // An existing next journal can only be opened if its header and
        // all previously accepted messages were valid for this certificate.
        if let (Some(lock), Some(hash)) =
            (&self.locked_hash, next_journal.session().proposal_hash())
        {
            if lock.as_str() != hash {
                return Err("next journal contradicts prior lock".into());
            }
        }
        merge_lock(&mut self.locked_hash, next_journal.session())?;
        // Persist the latest-round marker before returning control to caller.
        // An interrupted marker/journal update fails closed on next restart.
        store_head(&self.root, next)?;
        self.current = next_journal;
        self.round = next;
        Ok(next)
    }
}
