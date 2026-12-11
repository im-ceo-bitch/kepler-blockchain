//! Bounded M-01 rehearsal reactor. Conservative pre-vote timeout promises,
//! no cross-round lock transfer or production activation. Local test keys only.
use crate::{
    bft_phase2::{Ballot, Phase2Quorum, Phase2Vote},
    bft_proposal::SignedProposal,
    bft_safe_signer::Phase2SafeSigner,
    consensus::{SignedTimeout, TimeoutCertificate, VoteStep},
    monetary_replay::ReplayCheckpoint,
    secured_journal::SecuredJournal,
    secured_replay::{
        verify_round_chain, SecuredEvidence, SecuredReplay, SecurityBatch, MAX_SECURED_ROUND,
    },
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
pub const MAX_CATCHUP_BLOCKS: usize = 32;
const CATCHUP_CAP: usize = 8 * 1024 * 1024;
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
    #[serde(default)]
    pub view_changes: Vec<TimeoutCertificate>,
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
        let round = result.current_round()?;
        result
            .signer
            .check_secured_height(height, round)
            .map_err(err)?;
        result
            .signer
            .check_secured_history(result.journal.certified_hashes())
            .map_err(err)?;
        let active = result.active_candidate(trusted_max_ms)?;
        if active.is_none()
            && result
                .signer
                .has_secured_reservation(height, round)
                .map_err(err)?
            && !result
                .signer
                .secured_nil_reserved(height, round, &"00".repeat(32))
                .map_err(err)?
        {
            return Err("missing durable candidate for reserved vote/lock".into());
        }
        if let (Some(candidate), Some((round, hash))) =
            (active, result.signer.locked_value(height).map_err(err)?)
        {
            if round != candidate.proposal.round || hash != candidate.proposal.block.hash {
                return Err("saved candidate conflicts with signer lock".into());
            }
        }
        if round != 0 {
            sync(&result.proof_path(height, round))?;
            sync(&result.candidates)?;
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
    fn candidate_path(&self, height: u64, round: u32) -> PathBuf {
        if round == 0 {
            self.candidates.join(format!("{height:020}.json"))
        } else {
            self.candidates
                .join(format!("{height:020}-{round:02}.json"))
        }
    }
    fn proof_path(&self, height: u64, round: u32) -> PathBuf {
        self.candidates
            .join(format!("{height:020}-round-{round:02}.json"))
    }
    fn round_chain(&self) -> Result<Vec<TimeoutCertificate>, String> {
        self.healthy()?;
        let height = self.next_height()?;
        let mut latest = Vec::new();
        for round in 1..=MAX_SECURED_ROUND {
            if let Some(bytes) = read_candidate(&self.proof_path(height, round))? {
                let proofs: Vec<TimeoutCertificate> =
                    serde_json::from_slice(&bytes).map_err(err)?;
                verify_round_chain(
                    self.journal.replay()?.validator_set(),
                    height,
                    round,
                    &proofs,
                )?;
                latest = proofs;
            }
        }
        Ok(latest)
    }
    pub fn current_round(&self) -> Result<u32, String> {
        Ok(self.round_chain()?.len() as u32)
    }
    /// Enter only a round authenticated by a full consecutive timeout chain.
    /// A timeout quorum is not an unlock proof. Refuse to move a local block lock.
    pub fn enter_round(&mut self, proofs: &[TimeoutCertificate]) -> Result<(), String> {
        self.healthy()?;
        let height = self.next_height()?;
        let round = u32::try_from(proofs.len()).map_err(err)?;
        verify_round_chain(
            self.journal.replay()?.validator_set(),
            height,
            round,
            proofs,
        )?;
        let current = self.current_round()?;
        if round < current {
            return Err("stale secured round".into());
        }
        if round == current {
            if round != 0 {
                self.poisoned = true;
                sync(&self.proof_path(height, round))?;
                sync(&self.candidates)?;
                self.poisoned = false;
            }
            return Ok(());
        }
        if self.signer.locked_value(height).map_err(err)?.is_some() {
            return Err("timeout cannot release local block lock".into());
        }
        let bytes = serde_json::to_vec(proofs).map_err(err)?;
        if bytes.len() as u64 > CANDIDATE_CAP {
            return Err("round proof exceeds bound".into());
        }
        self.poisoned = true;
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.proof_path(height, round))
            .map_err(err)?;
        f.write_all(&bytes)
            .and_then(|_| f.sync_all())
            .map_err(err)?;
        sync(&self.candidates)?;
        self.poisoned = false;
        Ok(())
    }
    /// Local operator/pacemaker may request a pre-vote timeout only. NIL is
    /// durably reserved first; it cannot later be replaced by a block vote.
    pub fn timeout(&mut self, round: u32) -> Result<SignedTimeout, String> {
        self.healthy()?;
        let height = self.next_height()?;
        if round != self.current_round()? || round >= MAX_SECURED_ROUND {
            return Err("timeout outside active round".into());
        }
        if self
            .signer
            .has_secured_reservation(height, round)
            .map_err(err)?
            && !self
                .signer
                .secured_nil_reserved(height, round, &"00".repeat(32))
                .map_err(err)?
        {
            return Err("cannot timeout after block vote or lock".into());
        }
        self.poisoned = true;
        let vote = self.signer.secured_timeout(height, round).map_err(err)?;
        self.poisoned = false;
        Ok(vote)
    }
    fn check_candidate(
        &self,
        candidate: &SecuredCandidate,
        trusted_max_ms: u64,
    ) -> Result<(), String> {
        self.healthy()?;
        self.journal.replay()?.check_round_proposal(
            &candidate.proposal,
            &candidate.security,
            &candidate.view_changes,
            trusted_max_ms,
        )
    }
    pub fn active_candidate(
        &self,
        trusted_max_ms: u64,
    ) -> Result<Option<SecuredCandidate>, String> {
        let height = self.next_height()?;
        let round = self.current_round()?;
        let Some(bytes) = read_candidate(&self.candidate_path(height, round))? else {
            return Ok(None);
        };
        let candidate: SecuredCandidate = serde_json::from_slice(&bytes).map_err(err)?;
        if candidate.proposal.round != round {
            return Err("candidate stored in wrong round".into());
        }
        self.check_candidate(&candidate, trusted_max_ms)?;
        Ok(Some(candidate))
    }
    fn remember(
        &mut self,
        candidate: &SecuredCandidate,
        trusted_max_ms: u64,
    ) -> Result<(), String> {
        self.check_candidate(candidate, trusted_max_ms)?;
        self.enter_round(&candidate.view_changes)?;
        let path = self.candidate_path(candidate.proposal.height, candidate.proposal.round);
        let bytes = serde_json::to_vec(candidate).map_err(err)?;
        if bytes.len() as u64 > CANDIDATE_CAP {
            return Err("candidate too large".into());
        }
        if let Some(old) = read_candidate(&path)? {
            let previous: SecuredCandidate = serde_json::from_slice(&old).map_err(err)?;
            self.check_candidate(&previous, trusted_max_ms)?;
            if previous.proposal != candidate.proposal
                || serde_json::to_vec(&previous.security).map_err(err)?
                    != serde_json::to_vec(&candidate.security).map_err(err)?
            {
                return Err("conflicting durable round candidate".into());
            }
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
        let view_changes = self.round_chain()?;
        let round = view_changes.len() as u32;
        let height = self.next_height()?;
        if let Some(saved) = self.active_candidate(trusted_max_ms)? {
            if self
                .signer
                .secured_nil_reserved(height, round, &saved.proposal.block.hash)
                .map_err(err)?
            {
                return Err("local timeout already reserved".into());
            }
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
        if self
            .signer
            .secured_nil_reserved(height, round, &"00".repeat(32))
            .map_err(err)?
        {
            return Err("local timeout already reserved".into());
        }
        self.poisoned = true;
        let proposal = self.signer.sign_secured_proposal(
            self.journal.replay()?,
            timestamp_ms,
            transactions,
            &security,
            trusted_max_ms,
            round,
            &view_changes,
        )?;
        self.poisoned = false;
        let candidate = SecuredCandidate {
            proposal,
            security,
            view_changes,
        };
        self.remember(&candidate, trusted_max_ms)?;
        Ok(candidate)
    }
    pub fn prevote(
        &mut self,
        candidate: &SecuredCandidate,
        trusted_max_ms: u64,
    ) -> Result<Phase2Vote, String> {
        self.remember(candidate, trusted_max_ms)?;
        let height = candidate.proposal.height;
        let round = candidate.proposal.round;
        if self
            .signer
            .secured_nil_reserved(height, round, &candidate.proposal.block.hash)
            .map_err(err)?
        {
            return Err("local timeout already reserved".into());
        }
        self.poisoned = true;
        let vote = self
            .signer
            .prevote(
                height,
                round,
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
        self.check_candidate(candidate, trusted_max_ms)?;
        let target = Ballot::Block(candidate.proposal.block.hash.clone());
        let height = candidate.proposal.height;
        let round = candidate.proposal.round;
        prevotes
            .verify(
                self.journal.replay()?.validator_set(),
                height,
                round,
                VoteStep::Prevote,
                &target,
            )
            .map_err(err)?;
        self.remember(candidate, trusted_max_ms)?;
        if self
            .signer
            .secured_nil_reserved(height, round, &candidate.proposal.block.hash)
            .map_err(err)?
        {
            return Err("local timeout already reserved".into());
        }
        self.poisoned = true;
        let vote = self
            .signer
            .precommit(height, round, target, prevotes, None)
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
            .recover_prevote(proposal.height, proposal.round, &proposal.block.hash)
            .map_err(err)?;
        let precommit = self
            .signer
            .recover_precommit(proposal.height, proposal.round, &proposal.block.hash)
            .map_err(err)?;
        self.poisoned = false;
        Ok((prevote, precommit))
    }
    fn check_local_finality(&self, evidence: &SecuredEvidence) -> Result<(), String> {
        let proposal = &evidence.certificate.proposal;
        if proposal.round < self.current_round()? {
            return Err("stale finality round".into());
        }
        if let Some((round, hash)) = self.signer.locked_value(proposal.height).map_err(err)? {
            if round != proposal.round || hash != proposal.block.hash {
                return Err("certificate conflicts with durable local lock".into());
            }
        }
        Ok(())
    }

    pub fn finalize(
        &mut self,
        evidence: &SecuredEvidence,
        trusted_max_ms: u64,
    ) -> Result<ReplayCheckpoint, String> {
        self.healthy()?;
        let current = self.checkpoint()?;
        let proposal = &evidence.certificate.proposal;
        // A lost ACK must not require rewriting the journal. Only acknowledge
        // the exact current block and sidecar, with independently valid signatures.
        if current.height != 0 && proposal.height == current.height {
            evidence
                .certificate
                .verify_certificate(self.journal.replay()?.validator_set())?;
            let saved = self.journal.evidence_at(current.height)?;
            if saved.certificate.proposal.block != proposal.block
                || serde_json::to_vec(&saved.security).map_err(err)?
                    != serde_json::to_vec(&evidence.security).map_err(err)?
                || proposal.block.timestamp_ms > trusted_max_ms
            {
                return Err("conflicting finality retry".into());
            }
            return Ok(current);
        }
        self.journal.replay()?.check_round_proposal(
            proposal,
            &evidence.security,
            &evidence.certificate.view_changes,
            trusted_max_ms,
        )?;
        evidence
            .certificate
            .verify_certificate(self.journal.replay()?.validator_set())?;
        self.check_local_finality(evidence)?;
        self.journal.commit(evidence, trusted_max_ms)
    }
    pub fn evidence_at(&self, height: u64) -> Result<SecuredEvidence, String> {
        self.healthy()?;
        self.journal.evidence_at(height)
    }
    /// Validate the entire bounded suffix against an independent checkpoint
    /// before changing disk state. An I/O failure can leave a committed prefix;
    /// recovery then requires an independently verified pin for that prefix.
    pub fn catch_up(
        &mut self,
        records: &[SecuredEvidence],
        expected: &ReplayCheckpoint,
        trusted_max_ms: u64,
    ) -> Result<ReplayCheckpoint, String> {
        let start = self.checkpoint()?;
        if records.len() > MAX_CATCHUP_BLOCKS
            || expected.chain_id != start.chain_id
            || expected.genesis_hash != start.genesis_hash
            || start.height.checked_add(records.len() as u64) != Some(expected.height)
        {
            return Err("invalid catch-up scope".into());
        }
        // Check all deterministic failure conditions before writing a prefix.
        // Only the first height can have a live local signing reservation.
        if let Some(first) = records.first() {
            self.check_local_finality(first)?;
        }
        self.journal.check_capacity(records)?;
        let mut staged = self.journal.replay()?.clone();
        let mut size = 0usize;
        for record in records {
            size = size
                .checked_add(serde_json::to_vec(record).map_err(err)?.len())
                .ok_or("catch-up size overflow")?;
            if size > CATCHUP_CAP {
                return Err("catch-up exceeds byte bound".into());
            }
            staged.commit(record, trusted_max_ms)?;
        }
        if &staged.checkpoint() != expected {
            return Err("catch-up differs from independent checkpoint".into());
        }
        for record in records {
            self.finalize(record, trusted_max_ms)?;
        }
        self.checkpoint()
    }
}

/// Monotonic local timer for the conservative V2 rehearsal protocol.
/// It cannot authorize a lock transfer or a timeout after a block prevote.
/// A restart starts a fresh timer; the Safe Signer retains every reservation.
pub struct SecuredPacemaker {
    slot: Option<(u64, u32)>,
    since: std::time::Instant,
    delay: std::time::Duration,
}

#[derive(Debug)]
pub enum PacemakerEvent {
    Waiting,
    BlockedByVote,
    RoundLimit,
    Timeout(SignedTimeout),
}

impl SecuredPacemaker {
    pub fn new(delay: std::time::Duration, now: std::time::Instant) -> Result<Self, String> {
        if delay < std::time::Duration::from_millis(100)
            || delay > std::time::Duration::from_secs(60)
        {
            return Err("invalid rehearsal pacemaker delay".into());
        }
        Ok(Self {
            slot: None,
            since: now,
            delay,
        })
    }

    /// Poll on the owning reactor thread. Repeated timeout delivery is safe:
    /// the signer re-emits the already durable NIL/timeout promise. A timer
    /// alone never advances a round; enter_round still requires signed proof.
    pub fn poll(
        &mut self,
        reactor: &mut SecuredReactor,
        now: std::time::Instant,
        trusted_max_ms: u64,
    ) -> Result<PacemakerEvent, String> {
        reactor.healthy()?;
        let height = reactor.next_height()?;
        let round = reactor.current_round()?;
        if self.slot != Some((height, round)) {
            self.slot = Some((height, round));
            self.since = now;
        }
        let elapsed = now
            .checked_duration_since(self.since)
            .ok_or("pacemaker clock regressed")?;
        if round >= MAX_SECURED_ROUND {
            return Ok(PacemakerEvent::RoundLimit);
        }
        if elapsed < self.delay {
            return Ok(PacemakerEvent::Waiting);
        }
        if reactor.signer.locked_value(height).map_err(err)?.is_some() {
            return Ok(PacemakerEvent::BlockedByVote);
        }
        if reactor
            .signer
            .has_secured_reservation(height, round)
            .map_err(err)?
        {
            // Authenticate the existing reservation against the actual stored
            // candidate, rather than guessing its block hash on recovery.
            let hash = reactor
                .active_candidate(trusted_max_ms)?
                .map(|candidate| candidate.proposal.block.hash)
                .unwrap_or_else(|| "00".repeat(32));
            if !reactor
                .signer
                .secured_nil_reserved(height, round, &hash)
                .map_err(err)?
            {
                return Ok(PacemakerEvent::BlockedByVote);
            }
        }
        reactor.timeout(round).map(PacemakerEvent::Timeout)
    }
}

/// Drives the existing V2 pre-vote timeout protocol on the owning reactor
/// thread. Incoming votes are authenticated by TimeoutRound. No network message
/// can force a local signature before the monotonic timer expires. The caller
/// relays signed votes and proof chains, and owns the event loop and transport.
/// A locked or split-vote round is deliberately not unlocked by this driver.
pub struct SecuredRoundDriver {
    timer: SecuredPacemaker,
    slot: Option<(u64, u32)>,
    collector: Option<round_zero::TimeoutRound>,
}

#[derive(Debug)]
pub struct RoundDrive {
    pub event: PacemakerEvent,
    pub advanced: Option<Vec<TimeoutCertificate>>,
}

impl SecuredRoundDriver {
    pub fn new(delay: std::time::Duration, now: std::time::Instant) -> Result<Self, String> {
        Ok(Self {
            timer: SecuredPacemaker::new(delay, now)?,
            slot: None,
            collector: None,
        })
    }

    fn refresh(&mut self, reactor: &SecuredReactor) -> Result<(), String> {
        let slot = (reactor.next_height()?, reactor.current_round()?);
        if self.slot != Some(slot) {
            self.collector = if slot.1 < MAX_SECURED_ROUND {
                Some(round_zero::TimeoutRound::new(reactor)?)
            } else {
                None
            };
            self.slot = Some(slot);
        }
        Ok(())
    }

    pub fn observe(
        &mut self,
        reactor: &SecuredReactor,
        vote: SignedTimeout,
    ) -> Result<bool, String> {
        self.refresh(reactor)?;
        self.collector
            .as_mut()
            .ok_or("secured round cap")?
            .record(vote)
    }

    pub fn poll(
        &mut self,
        reactor: &mut SecuredReactor,
        now: std::time::Instant,
        trusted_max_ms: u64,
    ) -> Result<RoundDrive, String> {
        self.refresh(reactor)?;
        let event = self.timer.poll(reactor, now, trusted_max_ms)?;
        if let PacemakerEvent::Timeout(vote) = &event {
            self.observe(reactor, vote.clone())?;
        }
        let certificate = match &self.collector {
            Some(collector) => collector.certificate()?,
            None => None,
        };
        let mut advanced = None;
        if let Some(proof) = certificate {
            // This protocol does not authorize cross-round lock transfer.
            let height = reactor.next_height()?;
            if reactor.signer.locked_value(height).map_err(err)?.is_none() {
                let mut chain = reactor.round_chain()?;
                chain.push(proof);
                reactor.enter_round(&chain)?;
                self.refresh(reactor)?;
                // Arm the next timer at the actual transition, not the next poll.
                self.timer.slot = self.slot;
                self.timer.since = now;
                advanced = Some(chain);
            }
        }
        Ok(RoundDrive { event, advanced })
    }
}

/// Block 12: bounded round coordinator and local TCP adapter (legacy module name). All signed
/// objects are verified again by the receiving reactor. A TCP peer is NOT an
/// authenticated validator identity; never expose this harness to other users.
/// No production listener, automatic pacemaker, or cross-round lock transfer is enabled.
pub mod round_zero {
    use super::{
        err, SecuredCandidate, SecuredReactor, CATCHUP_CAP, MAX_CATCHUP_BLOCKS, MAX_SECURED_ROUND,
    };
    use crate::{
        bft_phase2::{Ballot, Phase2Quorum, Phase2Vote},
        consensus::{SignedTimeout, TimeoutCertificate, ValidatorSet, VoteStep},
        finality_gate::FinalityEvidence,
        monetary_replay::ReplayCheckpoint,
        secured_replay::SecuredEvidence,
    };
    use serde::{de::DeserializeOwned, Deserialize, Serialize};
    use std::{
        collections::BTreeMap,
        io::{Read, Write},
        net::{SocketAddr, TcpStream},
        time::{Duration, Instant},
    };

    const FRAME_CAP: usize = 2 * 1024 * 1024;
    const TIMEOUT: Duration = Duration::from_secs(5);
    const MAGIC: [u8; 4] = *b"M01R";

    /// A single validated candidate and a bounded set of unique, verified votes.
    /// The reactor's durable Safe Signer, not this transient collector, owns locks.
    pub struct Round {
        candidate: SecuredCandidate,
        set: ValidatorSet,
        prevotes: BTreeMap<String, Phase2Vote>,
        precommits: BTreeMap<String, Phase2Vote>,
    }

    impl Round {
        pub fn new(
            reactor: &SecuredReactor,
            candidate: SecuredCandidate,
            trusted_max_ms: u64,
        ) -> Result<Self, String> {
            reactor.healthy()?;
            reactor.check_candidate(&candidate, trusted_max_ms)?;
            Ok(Self {
                candidate,
                set: reactor.journal.replay()?.validator_set().clone(),
                prevotes: BTreeMap::new(),
                precommits: BTreeMap::new(),
            })
        }

        /// Duplicate deliveries are harmless. A wrong domain, height, round,
        /// ballot or invalid signature never adds voting power.
        pub fn record(&mut self, vote: Phase2Vote) -> Result<bool, String> {
            if vote.height != self.candidate.proposal.height
                || vote.round != self.candidate.proposal.round
                || vote.target != Ballot::Block(self.candidate.proposal.block.hash.clone())
            {
                return Err("vote does not match active M-01 candidate".into());
            }
            vote.verify(&self.set).map_err(err)?;
            let book = match vote.step {
                VoteStep::Prevote => &mut self.prevotes,
                VoteStep::Precommit => &mut self.precommits,
            };
            if let Some(previous) = book.get(&vote.signer) {
                if previous == &vote {
                    return Ok(false);
                }
                return Err("conflicting vote from recorded signer".into());
            }
            book.insert(vote.signer.clone(), vote);
            Ok(true)
        }

        pub fn quorum(&self, step: VoteStep) -> Result<Option<Phase2Quorum>, String> {
            let book = match step {
                VoteStep::Prevote => &self.prevotes,
                VoteStep::Precommit => &self.precommits,
            };
            let power: u128 = book
                .keys()
                .map(|k| u128::from(self.set.voting_power(k).unwrap_or(0)))
                .sum();
            if power * 3 <= self.set.total_power() * 2 {
                return Ok(None);
            }
            let qc = Phase2Quorum {
                votes: book.values().cloned().collect(),
            };
            qc.verify(
                &self.set,
                self.candidate.proposal.height,
                self.candidate.proposal.round,
                step,
                &Ballot::Block(self.candidate.proposal.block.hash.clone()),
            )
            .map_err(err)?;
            Ok(Some(qc))
        }

        pub fn certificate(&self) -> Result<Option<SecuredEvidence>, String> {
            let (Some(prevotes), Some(precommits)) = (
                self.quorum(VoteStep::Prevote)?,
                self.quorum(VoteStep::Precommit)?,
            ) else {
                return Ok(None);
            };
            let certificate = FinalityEvidence {
                proposal: self.candidate.proposal.clone(),
                prevotes,
                precommits,
                view_changes: self.candidate.view_changes.clone(),
            };
            certificate.verify_certificate(&self.set)?;
            Ok(Some(SecuredEvidence {
                certificate,
                security: self.candidate.security.clone(),
            }))
        }
    }

    /// Collector for pre-vote timeout promises. It neither advances a signer
    /// nor creates a new round until a full authenticated quorum is present.
    pub struct TimeoutRound {
        set: ValidatorSet,
        height: u64,
        round: u32,
        votes: BTreeMap<String, SignedTimeout>,
    }
    impl TimeoutRound {
        pub fn new(reactor: &SecuredReactor) -> Result<Self, String> {
            let round = reactor.current_round()?;
            if round >= MAX_SECURED_ROUND {
                return Err("secured round cap".into());
            }
            Ok(Self {
                set: reactor.journal.replay()?.validator_set().clone(),
                height: reactor.next_height()?,
                round,
                votes: BTreeMap::new(),
            })
        }
        pub fn record(&mut self, vote: SignedTimeout) -> Result<bool, String> {
            if vote.height != self.height || vote.round != self.round {
                return Err("timeout outside collected round".into());
            }
            vote.verify(&self.set).map_err(err)?;
            if let Some(previous) = self.votes.get(&vote.signer) {
                if previous == &vote {
                    return Ok(false);
                }
                return Err("conflicting timeout signature".into());
            }
            self.votes.insert(vote.signer.clone(), vote);
            Ok(true)
        }
        pub fn certificate(&self) -> Result<Option<TimeoutCertificate>, String> {
            let power: u128 = self
                .votes
                .keys()
                .map(|k| u128::from(self.set.voting_power(k).unwrap_or(0)))
                .sum();
            if power * 3 <= self.set.total_power() * 2 {
                return Ok(None);
            }
            let proof = TimeoutCertificate {
                votes: self.votes.values().cloned().collect(),
            };
            proof
                .verify(&self.set, self.height, self.round)
                .map_err(err)?;
            Ok(Some(proof))
        }
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(
        tag = "type",
        content = "data",
        rename_all = "snake_case",
        deny_unknown_fields
    )]
    pub enum Request {
        Prevote(Box<SecuredCandidate>),
        Precommit {
            candidate: Box<SecuredCandidate>,
            prevotes: Phase2Quorum,
        },
        Finalize(Box<SecuredEvidence>),
        Timeout {
            round: u32,
        },
        EnterRound(Vec<TimeoutCertificate>),
        Evidence {
            height: u64,
        },
    }
    #[derive(Debug, Serialize, Deserialize)]
    #[serde(
        tag = "type",
        content = "data",
        rename_all = "snake_case",
        deny_unknown_fields
    )]
    pub enum Reply {
        Vote(Box<Phase2Vote>),
        Checkpoint(Box<ReplayCheckpoint>),
        Timeout(Box<SignedTimeout>),
        Round(u32),
        Evidence(Box<SecuredEvidence>),
    }

    fn loopback(address: SocketAddr) -> Result<(), String> {
        if !address.ip().is_loopback() {
            return Err("M-01 transport is loopback-only".into());
        }
        Ok(())
    }
    fn check_stream(stream: &TcpStream) -> Result<(), String> {
        loopback(stream.local_addr().map_err(err)?)?;
        loopback(stream.peer_addr().map_err(err)?)
    }
    // Use an absolute deadline, not a per-byte idle timeout. A slow sender
    // cannot keep the signer occupied indefinitely by dripping bytes.
    fn remaining(deadline: Instant) -> Result<Duration, String> {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|t| !t.is_zero())
            .ok_or_else(|| "M-01 frame deadline exceeded".into())
    }
    fn read_exact(
        stream: &mut TcpStream,
        mut bytes: &mut [u8],
        deadline: Instant,
    ) -> Result<(), String> {
        while !bytes.is_empty() {
            stream
                .set_read_timeout(Some(remaining(deadline)?))
                .map_err(err)?;
            match stream.read(bytes) {
                Ok(0) => return Err("truncated M-01 frame".into()),
                Ok(n) => {
                    bytes = &mut bytes[n..];
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(err(e)),
            }
        }
        Ok(())
    }
    fn write_all(
        stream: &mut TcpStream,
        mut bytes: &[u8],
        deadline: Instant,
    ) -> Result<(), String> {
        while !bytes.is_empty() {
            stream
                .set_write_timeout(Some(remaining(deadline)?))
                .map_err(err)?;
            match stream.write(bytes) {
                Ok(0) => return Err("incomplete M-01 write".into()),
                Ok(n) => bytes = &bytes[n..],
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(err(e)),
            }
        }
        Ok(())
    }
    fn send<T: Serialize>(
        stream: &mut TcpStream,
        value: &T,
        deadline: Instant,
    ) -> Result<(), String> {
        let bytes = serde_json::to_vec(value).map_err(err)?;
        if bytes.is_empty() || bytes.len() > FRAME_CAP {
            return Err("M-01 frame size".into());
        }
        write_all(stream, &MAGIC, deadline)?;
        write_all(stream, &(bytes.len() as u32).to_be_bytes(), deadline)?;
        write_all(stream, &bytes, deadline)
    }
    fn receive<T: DeserializeOwned>(
        stream: &mut TcpStream,
        deadline: Instant,
    ) -> Result<T, String> {
        let mut magic = [0; 4];
        let mut size = [0; 4];
        read_exact(stream, &mut magic, deadline)?;
        if magic != MAGIC {
            return Err("wrong M-01 wire version".into());
        }
        read_exact(stream, &mut size, deadline)?;
        let length = u32::from_be_bytes(size) as usize;
        if length == 0 || length > FRAME_CAP {
            return Err("M-01 frame size".into());
        }
        let mut bytes = vec![0; length];
        read_exact(stream, &mut bytes, deadline)?;
        serde_json::from_slice(&bytes).map_err(err)
    }

    /// Process one request per accepted local connection. The caller owns the
    /// access-controlled lab, trusted clock and dedicated rehearsal keys.
    /// Invalid requests close the connection without a signed response.
    pub fn serve(
        reactor: &mut SecuredReactor,
        mut stream: TcpStream,
        trusted_max_ms: u64,
    ) -> Result<(), String> {
        check_stream(&stream)?;
        let request: Request = receive(&mut stream, Instant::now() + TIMEOUT)?;
        let reply = match request {
            Request::Prevote(candidate) => {
                Reply::Vote(Box::new(reactor.prevote(&candidate, trusted_max_ms)?))
            }
            Request::Precommit {
                candidate,
                prevotes,
            } => Reply::Vote(Box::new(reactor.precommit(
                &candidate,
                &prevotes,
                trusted_max_ms,
            )?)),
            Request::Finalize(evidence) => {
                Reply::Checkpoint(Box::new(reactor.finalize(&evidence, trusted_max_ms)?))
            }
            Request::Timeout { round } => Reply::Timeout(Box::new(reactor.timeout(round)?)),
            Request::EnterRound(proofs) => {
                reactor.enter_round(&proofs)?;
                Reply::Round(reactor.current_round()?)
            }
            Request::Evidence { height } => Reply::Evidence(Box::new(reactor.evidence_at(height)?)),
        };
        send(&mut stream, &reply, Instant::now() + TIMEOUT)
    }

    /// A response is untrusted until the collector verifies the vote. An
    /// unsigned checkpoint reply is a diagnostic ACK, not a trusted recovery pin.
    pub fn request(address: SocketAddr, request: &Request) -> Result<Reply, String> {
        loopback(address)?;
        request_before(address, request, Instant::now() + TIMEOUT)
    }

    fn request_before(
        address: SocketAddr,
        request: &Request,
        deadline: Instant,
    ) -> Result<Reply, String> {
        loopback(address)?;
        let deadline = deadline.min(Instant::now() + TIMEOUT);
        let mut stream = TcpStream::connect_timeout(&address, remaining(deadline)?).map_err(err)?;
        check_stream(&stream)?;
        send(&mut stream, request, deadline)?;
        receive(&mut stream, deadline)
    }

    /// Fetch a bounded certificate suffix from an untrusted local endpoint.
    /// Never use a remote ACK as the independent target pin.
    pub fn synchronize(
        reactor: &mut SecuredReactor,
        address: SocketAddr,
        expected: &ReplayCheckpoint,
        trusted_max_ms: u64,
    ) -> Result<ReplayCheckpoint, String> {
        synchronize_any(reactor, &[address], expected, trusted_max_ms)
    }

    /// Bounded fallback across distinct local endpoints. Each returned block is
    /// authenticated and re-executed before selection. The external target pin
    /// remains mandatory. A bad peer cannot cause an unverified disk write.
    pub fn synchronize_any(
        reactor: &mut SecuredReactor,
        addresses: &[SocketAddr],
        expected: &ReplayCheckpoint,
        trusted_max_ms: u64,
    ) -> Result<ReplayCheckpoint, String> {
        let start = reactor.checkpoint()?;
        if expected.chain_id != start.chain_id || expected.genesis_hash != start.genesis_hash {
            return Err("catch-up domain mismatch".into());
        }
        let count = expected
            .height
            .checked_sub(start.height)
            .ok_or("catch-up rollback")?;
        if count > MAX_CATCHUP_BLOCKS as u64 {
            return Err("catch-up range exceeds bound".into());
        }
        if addresses.is_empty() || addresses.len() > 4 {
            return Err("catch-up requires one to four peers".into());
        }
        let mut distinct = std::collections::BTreeSet::new();
        for address in addresses {
            loopback(*address)?;
            if !distinct.insert(*address) {
                return Err("duplicate catch-up peer".into());
            }
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut records = Vec::new();
        let mut staged = reactor.journal.replay()?.clone();
        let mut size = 0usize;
        for offset in 1..=count {
            let height = start.height + offset;
            let mut accepted = None;
            for address in addresses {
                remaining(deadline)?;
                let query = Request::Evidence { height };
                let Ok(Reply::Evidence(record)) = request_before(*address, &query, deadline) else {
                    continue;
                };
                if record.certificate.proposal.height != height {
                    continue;
                }
                let length = serde_json::to_vec(&record).map_err(err)?.len();
                if size.checked_add(length).is_none_or(|n| n > CATCHUP_CAP) {
                    continue;
                }
                let mut next = staged.clone();
                if next.commit(&record, trusted_max_ms).is_err() {
                    continue;
                }
                accepted = Some((*record, next, length));
                break;
            }
            let (record, next, length) = accepted.ok_or("no peer supplied valid next evidence")?;
            staged = next;
            size += length;
            records.push(record);
        }
        if &staged.checkpoint() != expected {
            return Err("catch-up differs from independent checkpoint".into());
        }
        reactor.catch_up(&records, expected, trusted_max_ms)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::net::{Shutdown, TcpListener};

        #[test]
        fn malformed_frames_fail_closed() {
            for payload in [
                b"BAD!".to_vec(),
                [MAGIC.as_slice(), &0u32.to_be_bytes()].concat(),
                [MAGIC.as_slice(), &((FRAME_CAP as u32) + 1).to_be_bytes()].concat(),
                [MAGIC.as_slice(), &8u32.to_be_bytes(), b"{}"].concat(),
                [MAGIC.as_slice(), &2u32.to_be_bytes(), b"{}"].concat(),
            ] {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
                client.write_all(&payload).unwrap();
                client.shutdown(Shutdown::Write).unwrap();
                let (mut stream, _) = listener.accept().unwrap();
                assert!(receive::<Request>(&mut stream, Instant::now() + TIMEOUT).is_err());
            }
        }
    }
}

// Separate V3 proof verifier; never used to relax V2 signer checks.
#[path = "secured_v3/round_change.rs"]
pub mod v3_round_change;
