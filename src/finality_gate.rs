//! Experimental certified-ledger boundary, NOT a proven live BFT consensus.
//! Atomic one-file evidence+block commit, authenticated re-execution on replay.
use crate::{
    bft_phase2::{Ballot, Phase2Quorum},
    bft_proposal::SignedProposal,
    consensus::{ValidatorSet, VoteStep},
    ledger::{Genesis, Ledger},
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};
const CAP: u64 = 4 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinalityEvidence {
    pub proposal: SignedProposal,
    pub prevotes: Phase2Quorum,
    pub precommits: Phase2Quorum,
}
impl FinalityEvidence {
    /// Independently authenticate all signatures and execute the proposal.
    pub fn verify(&self, set: &ValidatorSet, ledger: &Ledger) -> Result<Ledger, String> {
        set.ensure_valid().map_err(|e| e.to_string())?;
        self.proposal
            .verify_candidate(set, ledger)
            .map_err(|e| e.to_string())?;
        let height = self.proposal.height;
        let round = self.proposal.round;
        let target = Ballot::Block(self.proposal.block.hash.clone());
        self.prevotes
            .verify(set, height, round, VoteStep::Prevote, &target)
            .map_err(|e| e.to_string())?;
        self.precommits
            .verify(set, height, round, VoteStep::Precommit, &target)
            .map_err(|e| e.to_string())?;
        let mut next = ledger.clone();
        next.apply_block(self.proposal.block.clone())
            .map_err(|e| e.to_string())?;
        Ok(next)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    chain_id: String,
    genesis_hash: String,
    set_hash: String,
}

fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.len() > max {
        return Err("invalid/oversized evidence file".into());
    }
    let mut bytes = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > max {
        return Err("oversized evidence file".into());
    }
    Ok(bytes)
}
fn write_new(path: &Path, data: &[u8]) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| e.to_string())?;
    file.write_all(data).map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())
}
fn sync_directory(path: &Path) -> Result<(), String> {
    File::open(path)
        .and_then(|x| x.sync_all())
        .map_err(|e| e.to_string())
}
fn record_name(height: u64) -> String {
    format!("{height:020}.json")
}

/// Single-owner experimental finality journal (separate from LocalNode).
/// Requires operator inspection to remove stale LOCK after a crash.
/// External deletion of all history needs an external trusted checkpoint to detect.
pub struct FinalityJournal {
    root: PathBuf,
    lock: PathBuf,
    set: ValidatorSet,
    pub ledger: Ledger,
}
impl Drop for FinalityJournal {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock);
    }
}
impl FinalityJournal {
    pub fn open(
        path: impl AsRef<Path>,
        genesis: Genesis,
        set: ValidatorSet,
    ) -> Result<Self, String> {
        set.ensure_valid().map_err(|e| e.to_string())?;
        let ledger = Ledger::from_genesis(genesis).map_err(|e| e.to_string())?;
        if ledger.chain_id != set.chain_id || ledger.genesis_hash != set.genesis_hash {
            return Err("validator set and genesis mismatch".into());
        }
        fs::create_dir_all(path.as_ref()).map_err(|e| e.to_string())?;
        let root = fs::canonicalize(path).map_err(|e| e.to_string())?;
        let lock = root.join("LOCK");
        write_new(&lock, b"experimental finality journal owner\n")?;
        let outcome = Self::open_locked(root, lock.clone(), ledger, set);
        if outcome.is_err() {
            let _ = fs::remove_file(lock);
        }
        outcome
    }
    fn open_locked(
        root: PathBuf,
        lock: PathBuf,
        mut ledger: Ledger,
        set: ValidatorSet,
    ) -> Result<Self, String> {
        let manifest = Manifest {
            chain_id: ledger.chain_id.clone(),
            genesis_hash: ledger.genesis_hash.clone(),
            set_hash: set.hash(),
        };
        let marker = root.join("manifest.json");
        if !marker.exists() {
            for entry in fs::read_dir(&root).map_err(|e| e.to_string())? {
                if entry.map_err(|e| e.to_string())?.file_name().to_str() != Some("LOCK") {
                    return Err("missing manifest from nonempty journal".into());
                }
            }
            write_new(
                &marker,
                &serde_json::to_vec(&manifest).map_err(|e| e.to_string())?,
            )?;
            sync_directory(&root)?;
        }
        let saved: Manifest =
            serde_json::from_slice(&read_bounded(&marker, 4096)?).map_err(|e| e.to_string())?;
        if saved.chain_id != manifest.chain_id
            || saved.genesis_hash != manifest.genesis_hash
            || saved.set_hash != manifest.set_hash
        {
            return Err("journal belongs to different genesis or validator set".into());
        }
        let mut records = Vec::new();
        for entry in fs::read_dir(&root).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let name = entry.file_name().to_string_lossy().to_string();
            if name == "LOCK" || name == "manifest.json" {
                continue;
            }
            if name.len() != 25
                || !name.ends_with(".json")
                || !name[..20].bytes().all(|x| x.is_ascii_digit())
                || !entry.file_type().map_err(|e| e.to_string())?.is_file()
            {
                return Err(format!("unexpected or damaged journal entry: {name}"));
            }
            records.push(name);
        }
        records.sort();
        for (index, name) in records.iter().enumerate() {
            let height = u64::try_from(index + 1).map_err(|e| e.to_string())?;
            if name != &record_name(height) {
                return Err("gap in certified block heights".into());
            }
            let proof: FinalityEvidence =
                serde_json::from_slice(&read_bounded(&root.join(name), CAP)?)
                    .map_err(|e| e.to_string())?;
            ledger = proof.verify(&set, &ledger)?;
        }
        Ok(Self {
            root,
            lock,
            set,
            ledger,
        })
    }
    /// Publish block+certificates in ONE file after full validation.
    /// Incomplete staging files fail closed on next open.
    pub fn append(&mut self, evidence: FinalityEvidence) -> Result<(), String> {
        let staged = evidence.verify(&self.set, &self.ledger)?;
        let height = staged.height();
        let final_path = self.root.join(record_name(height));
        if final_path.exists() {
            return Err("height already recorded".into());
        }
        let temp = self.root.join(format!(".staging-{height:020}"));
        let data = serde_json::to_vec(&evidence).map_err(|e| e.to_string())?;
        if data.len() as u64 > CAP {
            return Err("oversized evidence bundle".into());
        }
        write_new(&temp, &data)?;
        fs::rename(&temp, &final_path).map_err(|e| e.to_string())?;
        sync_directory(&self.root)?;
        self.ledger = staged;
        Ok(())
    }
}
