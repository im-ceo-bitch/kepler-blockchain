//! Round-zero M-01 rehearsal reactor. Reuses the existing SpiderBFT proposal,
//! quorum and Safe Signer primitives, but deliberately has no live transport,
//! pacemaker or production activation. Dedicated local directories/test keys only.
use crate::{
    bft_phase2::{Ballot, Phase2Quorum, Phase2Vote},
    bft_proposal::SignedProposal,
    bft_safe_signer::Phase2SafeSigner,
    consensus::VoteStep,
    monetary_replay::ReplayCheckpoint,
    secured_journal::SecuredJournal,
    secured_replay::{SecuredEvidence, SecuredReplay, SecurityBatch},
    tx::SignedTransfer,
};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

const CANDIDATE_CAP: u64 = 2 * 1024 * 1024;
fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}
fn sync(path: &Path) -> Result<(), String> {
    File::open(path).and_then(|f| f.sync_all()).map_err(err)
}
fn directory(path: &Path) -> Result<(), String> {
    if !fs::symlink_metadata(path).map_err(err)?.is_dir() {
        return Err("unsafe rehearsal directory".into());
    }
    Ok(())
}
fn regular(path: &Path) -> Result<(), String> {
    if !fs::symlink_metadata(path).map_err(err)?.is_file() {
        return Err("missing or unsafe rehearsal file".into());
    }
    Ok(())
}
fn read_candidate(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && meta.len() <= CANDIDATE_CAP => {}
        Ok(_) => return Err("unsafe or oversized candidate".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(err(e)),
    }
    let f = File::open(path).map_err(err)?;
    if !f.metadata().map_err(err)?.is_file() {
        return Err("unsafe opened candidate".into());
    }
    let mut bytes = Vec::new();
    f.take(CANDIDATE_CAP + 1)
        .read_to_end(&mut bytes)
        .map_err(err)?;
    if bytes.len() as u64 > CANDIDATE_CAP {
        return Err("candidate too large".into());
    }
    Ok(Some(bytes))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecuredCandidate {
    pub proposal: SignedProposal,
    pub security: SecurityBatch,
}

pub struct SecuredReactor {
    journal: SecuredJournal,
    signer: Phase2SafeSigner,
    candidates: PathBuf,
    poisoned: bool,
}
impl SecuredReactor {
    /// Explicitly create a new rehearsal. Never reuse a key from an old directory.
    /// `root` must not exist. A partially initialized directory is not retried.
    pub fn initialize(
        root: &Path,
        genesis: SecuredReplay,
        key: SigningKey,
        trusted_max_ms: u64,
    ) -> Result<Self, String> {
        let expected = genesis.checkpoint();
        if expected.height != 0 {
            return Err("initialize requires genesis".into());
        }
        fs::create_dir(root).map_err(err)?;
        for name in ["journal", "signer", "candidates"] {
            fs::create_dir(root.join(name)).map_err(err)?;
        }
        sync(root)?;
        let canonical = fs::canonicalize(root).map_err(err)?;
        sync(canonical.parent().ok_or("missing parent")?)?;
        Self::open_inner(root, genesis, key, trusted_max_ms, &expected, true)
    }
    /// Reopen against an externally trusted exact checkpoint. Never creates
    /// missing signer or journal directories on recovery.
    pub fn open(
        root: &Path,
        genesis: SecuredReplay,
        key: SigningKey,
        trusted_max_ms: u64,
        expected: &ReplayCheckpoint,
    ) -> Result<Self, String> {
        Self::open_inner(root, genesis, key, trusted_max_ms, expected, false)
    }
    fn open_inner(
        root: &Path,
        genesis: SecuredReplay,
        key: SigningKey,
        trusted_max_ms: u64,
        expected: &ReplayCheckpoint,
        fresh: bool,
    ) -> Result<Self, String> {
        directory(root)?;
        let root = fs::canonicalize(root).map_err(err)?;
        let journal_path = root.join("journal");
        let signer_path = root.join("signer");
        let candidates = root.join("candidates");
        for p in [&journal_path, &signer_path, &candidates] {
            directory(p)?;
        }
        if !fresh {
            for p in [
                journal_path.join("OWNER"),
                signer_path.join("OWNER"),
                signer_path.join("identity.json"),
            ] {
                regular(&p)?;
            }
            for p in [signer_path.join("votes"), signer_path.join("locks")] {
                directory(&p)?;
            }
        }
        let set = genesis.validator_set().clone();
        // Acquire signer before replay/repair, so no second signer can start mid-recovery.
        let signer = Phase2SafeSigner::open(&signer_path, set, key).map_err(err)?;
        let proposal_path = signer_path.join("secured-proposals");
        if fresh {
            fs::create_dir(&proposal_path).map_err(err)?;
        } else {
            directory(&proposal_path)?;
        }
        let journal = SecuredJournal::open(&journal_path, genesis, trusted_max_ms, expected)?;
        let result = Self {
            journal,
            signer,
            candidates,
            poisoned: false,
        };
        let height = result.next_height()?;
        result.signer.check_secured_height(height).map_err(err)?;
        result
            .signer
            .check_secured_history(result.journal.certified_hashes())
            .map_err(err)?;
        let active = result.active_candidate(trusted_max_ms)?;
        if active.is_none() && result.signer.has_secured_reservation(height).map_err(err)? {
            return Err("missing durable candidate for reserved vote/lock".into());
        }
        if let (Some(candidate), Some((round, hash))) =
            (active, result.signer.locked_value(height).map_err(err)?)
        {
            if round != 0 || hash != candidate.proposal.block.hash {
                return Err("saved candidate conflicts with signer lock".into());
            }
        }
        sync(&signer_path)?;
        sync(&root)?;
        Ok(result)
    }
    fn healthy(&self) -> Result<(), String> {
        if self.poisoned {
            return Err("reactor requires recovery".into());
        }
        self.journal.checkpoint().map(|_| ())
    }
    pub fn checkpoint(&self) -> Result<ReplayCheckpoint, String> {
        self.healthy()?;
        self.journal.checkpoint()
    }
    fn next_height(&self) -> Result<u64, String> {
        self.checkpoint()?
            .height
            .checked_add(1)
            .ok_or_else(|| "height overflow".into())
    }
    fn candidate_path(&self, height: u64) -> PathBuf {
        self.candidates.join(format!("{height:020}.json"))
    }
    pub fn active_candidate(
        &self,
        trusted_max_ms: u64,
    ) -> Result<Option<SecuredCandidate>, String> {
        let height = self.next_height()?;
        let Some(bytes) = read_candidate(&self.candidate_path(height))? else {
            return Ok(None);
        };
        let candidate: SecuredCandidate = serde_json::from_slice(&bytes).map_err(err)?;
        self.journal
            .check_proposal(&candidate.proposal, &candidate.security, trusted_max_ms)?;
        Ok(Some(candidate))
    }
    fn remember(
        &mut self,
        candidate: &SecuredCandidate,
        trusted_max_ms: u64,
    ) -> Result<(), String> {
        self.healthy()?;
        self.journal
            .check_proposal(&candidate.proposal, &candidate.security, trusted_max_ms)?;
        let path = self.candidate_path(candidate.proposal.height);
        let bytes = serde_json::to_vec(candidate).map_err(err)?;
        if bytes.len() as u64 > CANDIDATE_CAP {
            return Err("candidate too large".into());
        }
        if let Some(old) = read_candidate(&path)? {
            if old != bytes {
                return Err("conflicting durable round-zero candidate".into());
            }
            // An exact complete file may have been left before fsync on a prior crash.
            self.poisoned = true;
            sync(&path)?;
            sync(&self.candidates)?;
            self.poisoned = false;
            return Ok(());
        }
        self.poisoned = true;
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(err)?;
        f.write_all(&bytes)
            .and_then(|_| f.sync_all())
            .map_err(err)?;
        sync(&self.candidates)?;
        self.poisoned = false;
        Ok(())
    }
    pub fn propose(
        &mut self,
        timestamp_ms: u64,
        transactions: Vec<SignedTransfer>,
        security: SecurityBatch,
        trusted_max_ms: u64,
    ) -> Result<SecuredCandidate, String> {
        self.healthy()?;
        if let Some(saved) = self.active_candidate(trusted_max_ms)? {
            // Retry only the same candidate, never substitute a new block.
            let block = self.journal.replay()?.candidate(
                timestamp_ms,
                transactions,
                &security,
                trusted_max_ms,
            )?;
            if block.hash != saved.proposal.block.hash {
                return Err("active candidate already reserved".into());
            }
            return Ok(saved);
        }
        self.poisoned = true;
        let proposal = self.signer.sign_secured_proposal(
            self.journal.replay()?,
            timestamp_ms,
            transactions,
            &security,
            trusted_max_ms,
        )?;
        self.poisoned = false;
        let candidate = SecuredCandidate { proposal, security };
        self.remember(&candidate, trusted_max_ms)?;
        Ok(candidate)
    }
    pub fn prevote(
        &mut self,
        candidate: &SecuredCandidate,
        trusted_max_ms: u64,
    ) -> Result<Phase2Vote, String> {
        self.remember(candidate, trusted_max_ms)?;
        self.poisoned = true;
        let vote = self
            .signer
            .prevote(
                candidate.proposal.height,
                0,
                Ballot::Block(candidate.proposal.block.hash.clone()),
                None,
            )
            .map_err(err)?;
        self.poisoned = false;
        Ok(vote)
    }
    pub fn precommit(
        &mut self,
        candidate: &SecuredCandidate,
        prevotes: &Phase2Quorum,
        trusted_max_ms: u64,
    ) -> Result<Phase2Vote, String> {
        self.healthy()?;
        self.journal
            .check_proposal(&candidate.proposal, &candidate.security, trusted_max_ms)?;
        let target = Ballot::Block(candidate.proposal.block.hash.clone());
        prevotes
            .verify(
                self.journal.replay()?.validator_set(),
                candidate.proposal.height,
                0,
                VoteStep::Prevote,
                &target,
            )
            .map_err(err)?;
        self.remember(candidate, trusted_max_ms)?;
        self.poisoned = true;
        let vote = self
            .signer
            .precommit(candidate.proposal.height, 0, target, prevotes, None)
            .map_err(err)?;
        self.poisoned = false;
        Ok(vote)
    }
    /// Re-emit only previously reserved signatures for the verified active candidate.
    pub fn recover_votes(
        &mut self,
        trusted_max_ms: u64,
    ) -> Result<(Option<Phase2Vote>, Option<Phase2Vote>), String> {
        let Some(candidate) = self.active_candidate(trusted_max_ms)? else {
            return Ok((None, None));
        };
        self.remember(&candidate, trusted_max_ms)?;
        self.poisoned = true;
        let proposal = &candidate.proposal;
        let prevote = self
            .signer
            .recover_prevote(proposal.height, 0, &proposal.block.hash)
            .map_err(err)?;
        let precommit = self
            .signer
            .recover_precommit(proposal.height, 0, &proposal.block.hash)
            .map_err(err)?;
        self.poisoned = false;
        Ok((prevote, precommit))
    }
    pub fn finalize(
        &mut self,
        evidence: &SecuredEvidence,
        trusted_max_ms: u64,
    ) -> Result<ReplayCheckpoint, String> {
        self.healthy()?;
        self.journal.check_proposal(
            &evidence.certificate.proposal,
            &evidence.security,
            trusted_max_ms,
        )?;
        evidence
            .certificate
            .verify_certificate(self.journal.replay()?.validator_set())?;
        if let Some((round, hash)) = self
            .signer
            .locked_value(evidence.certificate.proposal.height)
            .map_err(err)?
        {
            if round != 0 || hash != evidence.certificate.proposal.block.hash {
                return Err("certificate conflicts with durable local lock".into());
            }
        }
        self.journal.commit(evidence, trusted_max_ms)
    }
}
