//! Safety-first, single-owner SpiderBFT Phase-2 signer research adapter.
//!
//! IMPORTANT: this is not a production consensus implementation. The journal
//! forces a durable block lock BEFORE a non-NIL precommit is released, and
//! independently validates any higher-round unlock evidence on restart.
//! A different signing API, manual filesystem deletion, or key duplication can
//! bypass the guard. Production requires audited key custody and a full protocol.
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

use crate::{
    bft_phase2::{Ballot, Phase2Quorum, Phase2Vote, Phase2VoteGuard},
    consensus::{ConsensusError, ValidatorSet, VoteStep, MAX_VOTE_ROUND},
};

const LOCK_CAP: u64 = 64 * 1024;
fn invalid(message: &str) -> ConsensusError {
    ConsensusError::Invalid(message.to_owned())
}
fn disk_sync(path: &Path) -> Result<(), ConsensusError> {
    File::open(path)?.sync_all()?;
    Ok(())
}
fn write_once(path: &Path, bytes: &[u8]) -> Result<(), ConsensusError> {
    match OpenOptions::new().write(true).create_new(true).open(path) {
        Ok(mut file) => {
            file.write_all(bytes)?;
            file.sync_all()?;
            if let Some(parent) = path.parent() {
                disk_sync(parent)?;
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let metadata = fs::symlink_metadata(path)?;
            if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > LOCK_CAP
            {
                return Err(invalid("unsafe or oversized existing safety record"));
            }
            let file = File::open(path)?;
            if !file.metadata()?.is_file() || file.metadata()?.len() > LOCK_CAP {
                return Err(invalid("unsafe or oversized existing safety record"));
            }
            let mut old = Vec::new();
            file.take(LOCK_CAP + 1).read_to_end(&mut old)?;
            if old == bytes {
                Ok(())
            } else {
                Err(invalid("conflicting or damaged safety record"))
            }
        }
        Err(e) => Err(ConsensusError::Io(e)),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    set_hash: String,
    signer: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DurableLock {
    set_hash: String,
    signer: String,
    height: u64,
    round: u32,
    block_hash: String,
    /// Independently signed current-round prevote quorum.
    prevotes: Phase2Quorum,
    /// Only a verified older QC strictly newer than the prior lock may unlock.
    unlock: Option<Phase2Quorum>,
}

/// Exclusive experimental signing authority for one validator identity.
/// The OS automatically releases the advisory owner lock on process crash.
/// Reopening verifies the saved QC lock chain before permitting new signatures.
/// The wrapper does not protect against key use outside this API.
pub struct Phase2SafeSigner {
    root: PathBuf,
    _owner: File,
    locks: PathBuf,
    set: ValidatorSet,
    key: SigningKey,
    signer: String,
    guard: Phase2VoteGuard,
}

impl Phase2SafeSigner {
    pub fn open(
        root: impl AsRef<Path>,
        set: ValidatorSet,
        key: SigningKey,
    ) -> Result<Self, ConsensusError> {
        set.ensure_valid()?;
        let signer = hex::encode(key.verifying_key().to_bytes());
        if set.voting_power(&signer).is_none() {
            return Err(invalid("safe signer is not in validator set"));
        }
        fs::create_dir_all(root.as_ref())?;
        let root = fs::canonicalize(root)?;
        let owner_path = root.join("OWNER");
        // The stable OWNER inode is never unlinked: filesystem advisory locks
        // release on a crash without allowing concurrent owners on a new inode.
        if let Ok(meta) = fs::symlink_metadata(&owner_path) {
            if !meta.is_file() || meta.file_type().is_symlink() {
                return Err(invalid("unsafe owner lock file"));
            }
        }
        let owner = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&owner_path)?;
        owner
            .try_lock()
            .map_err(|_| invalid("validator signing directory already owned"))?;
        disk_sync(&root)?;
        Self::open_owned(root, owner, set, key, signer)
    }

    fn open_owned(
        root: PathBuf,
        owner: File,
        set: ValidatorSet,
        key: SigningKey,
        signer: String,
    ) -> Result<Self, ConsensusError> {
        let identity = Identity {
            set_hash: set.hash(),
            signer: signer.clone(),
        };
        let identity_path = root.join("identity.json");
        if !identity_path.exists() {
            for entry in fs::read_dir(&root)? {
                let name = entry?.file_name();
                if name.to_str() != Some("OWNER") {
                    return Err(invalid("missing identity in nonempty signer directory"));
                }
            }
        }
        let bytes =
            serde_json::to_vec(&identity).map_err(|_| invalid("cannot encode safety identity"))?;
        write_once(&identity_path, &bytes)?;
        let locks = root.join("locks");
        fs::create_dir_all(&locks)?;
        let guard = Phase2VoteGuard::open(root.join("votes"))?;
        let result = Self {
            root,
            _owner: owner,
            locks,
            set,
            key,
            signer,
            guard,
        };
        // Validate all saved lock records before granting a signing authority.
        result.validate_all_locks()?;
        result.validate_vote_reservations()?;
        Ok(result)
    }

    /// A restarted signer must inspect every old vote reservation, not only
    /// those for its current round. Symlinks and malformed journal names can
    /// otherwise hide an unsafe replay until a much later height.
    fn validate_vote_reservations(&self) -> Result<(), ConsensusError> {
        self.highest_reserved_slot().map(|_| ())
    }

    /// All vote intents are durably fsynced before signing. Treat the highest
    /// recorded (height, round) as a monotonic watermark, including on restart.
    /// A lower slot may be accessed ONLY to replay an already-reserved step;
    /// it must never be used to issue a new precommit after a later prevote.
    fn highest_reserved_slot(&self) -> Result<Option<(u64, u32)>, ConsensusError> {
        let prefix = format!("{}-{}-", self.set.hash(), self.signer);
        let votes = self.root.join("votes");
        let mut highest: Option<(u64, u32)> = None;
        for entry in fs::read_dir(votes)? {
            let entry = entry?;
            let filename = entry.file_name();
            let filename = filename
                .to_str()
                .ok_or_else(|| invalid("non-UTF8 vote reservation name"))?;
            let suffix = filename
                .strip_prefix(prefix.as_str())
                .ok_or_else(|| invalid("foreign vote reservation in signer journal"))?;
            let mut pieces = suffix.split('-');
            let height = pieces.next().unwrap_or("");
            let round = pieces.next().unwrap_or("");
            let step = pieces.next().unwrap_or("");
            if pieces.next().is_some()
                || height.len() != 20
                || !height.bytes().all(|b| b.is_ascii_digit())
                || height == "00000000000000000000"
                || round.len() != 7
                || !round.bytes().all(|b| b.is_ascii_digit())
                || round.parse::<u32>().map_or(true, |r| r > MAX_VOTE_ROUND)
                || (step != "pv.journal" && step != "pc.journal")
            {
                return Err(invalid("malformed vote reservation name"));
            }
            let parsed_height = height
                .parse::<u64>()
                .map_err(|_| invalid("invalid vote reservation height"))?;
            let parsed_round = round
                .parse::<u32>()
                .map_err(|_| invalid("invalid vote reservation round"))?;
            highest = Some(highest.map_or((parsed_height, parsed_round), |old| {
                old.max((parsed_height, parsed_round))
            }));
            let metadata = fs::symlink_metadata(entry.path())?;
            if !metadata.is_file()
                || metadata.file_type().is_symlink()
                || metadata.len() == 0
                || metadata.len() > 4096
            {
                return Err(invalid("unsafe or oversized vote reservation"));
            }
            let mut content = Vec::new();
            File::open(entry.path())?
                .take(4097)
                .read_to_end(&mut content)?;
            if !content.starts_with(b"SPIDER/BFT/PHASE2/VOTE/V1\0")
                || content.len() as u64 != metadata.len()
            {
                return Err(invalid("truncated or noncanonical vote reservation"));
            }
        }
        Ok(highest)
    }

    fn enforce_monotonic_slot(
        &self,
        height: u64,
        round: u32,
        step: &str,
    ) -> Result<(), ConsensusError> {
        // Refuse even a well-formed request when an old vote journal was
        // removed or replaced: historical journals are an operational trust
        // boundary, not a substitute for external tamper-evident backups.
        if let Some(highest) = self.highest_reserved_slot()? {
            if (height, round) < highest && !self.reserved(height, round, step)? {
                return Err(invalid(
                    "cannot create a new signature below the durable vote watermark",
                ));
            }
        }
        Ok(())
    }

    fn lock_files(&self, height: u64) -> Result<Vec<PathBuf>, ConsensusError> {
        let mut records = Vec::new();
        let prefix = format!("{height:020}-");
        for entry in fs::read_dir(&self.locks)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name
                .to_str()
                .ok_or_else(|| invalid("invalid lock filename"))?;
            if name.len() != 33
                || !name.ends_with(".json")
                || !name[..20].bytes().all(|b| b.is_ascii_digit())
                || name.as_bytes()[20] != b'-'
                || !name[21..28].bytes().all(|b| b.is_ascii_digit())
                || &name[28..] != ".json"
                || !entry.file_type()?.is_file()
            {
                return Err(invalid("unexpected or unsafe lock journal entry"));
            }
            if name.starts_with(&prefix) {
                records.push(entry.path());
            }
        }
        records.sort();
        Ok(records)
    }

    fn read_lock(&self, path: &Path) -> Result<DurableLock, ConsensusError> {
        let file = File::open(path)?;
        if !file.metadata()?.is_file() || file.metadata()?.len() > LOCK_CAP {
            return Err(invalid("invalid or oversized safety lock"));
        }
        let mut bytes = Vec::new();
        file.take(LOCK_CAP + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > LOCK_CAP {
            return Err(invalid("oversized safety lock"));
        }
        serde_json::from_slice(&bytes).map_err(|_| invalid("corrupted safety lock"))
    }

    fn check_lock(
        &self,
        record: &DurableLock,
        previous: Option<&DurableLock>,
    ) -> Result<(), ConsensusError> {
        if record.set_hash != self.set.hash()
            || record.signer != self.signer
            || record.height == 0
            || record.round > MAX_VOTE_ROUND
        {
            return Err(invalid("safety lock belongs to wrong identity or round"));
        }
        let target = Ballot::Block(record.block_hash.clone());
        record.prevotes.verify(
            &self.set,
            record.height,
            record.round,
            VoteStep::Prevote,
            &target,
        )?;
        match previous {
            Some(old) if old.round >= record.round => {
                return Err(invalid("nonmonotonic safety lock rounds"));
            }
            Some(old) if old.block_hash != record.block_hash => {
                self.verify_unlock(old, record.round, &target, record.unlock.as_ref())?;
            }
            _ => {
                if record.unlock.is_some() {
                    return Err(invalid("unnecessary unlock proof in safety lock"));
                }
            }
        }
        Ok(())
    }

    fn replay_locks(&self, height: u64) -> Result<Option<DurableLock>, ConsensusError> {
        let mut last: Option<DurableLock> = None;
        for path in self.lock_files(height)? {
            let lock = self.read_lock(&path)?;
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| invalid("bad lock filename"))?;
            if name != format!("{:020}-{:07}.json", lock.height, lock.round)
                || lock.height != height
            {
                return Err(invalid("lock filename differs from signed metadata"));
            }
            self.check_lock(&lock, last.as_ref())?;
            last = Some(lock);
        }
        Ok(last)
    }

    fn validate_all_locks(&self) -> Result<(), ConsensusError> {
        let mut heights = std::collections::BTreeSet::new();
        for entry in fs::read_dir(&self.locks)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name
                .to_str()
                .ok_or_else(|| invalid("invalid lock filename"))?;
            if name.len() != 33
                || !name.ends_with(".json")
                || !name[..20].bytes().all(|b| b.is_ascii_digit())
                || name.as_bytes()[20] != b'-'
                || !name[21..28].bytes().all(|b| b.is_ascii_digit())
                || !entry.file_type()?.is_file()
            {
                return Err(invalid("unsafe lock filename"));
            }
            let height = name[..20]
                .parse::<u64>()
                .map_err(|_| invalid("invalid lock height"))?;
            heights.insert(height);
        }
        for height in heights {
            self.replay_locks(height)?;
        }
        Ok(())
    }

    fn verify_unlock(
        &self,
        old: &DurableLock,
        round: u32,
        target: &Ballot,
        proof: Option<&Phase2Quorum>,
    ) -> Result<(), ConsensusError> {
        let proof = proof.ok_or_else(|| invalid("conflicting lock requires valid-round QC"))?;
        let proof_round = proof
            .votes
            .first()
            .ok_or_else(|| invalid("empty unlock certificate"))?
            .round;
        if proof_round <= old.round || proof_round >= round {
            return Err(invalid(
                "unlock certificate must be newer than lock and older than round",
            ));
        }
        proof.verify(
            &self.set,
            old.height,
            proof_round,
            VoteStep::Prevote,
            target,
        )?;
        Ok(())
    }

    /// Sign an eligible prevote. A conflicting locked block needs an older,
    /// independently authenticated QC from a higher round than the saved lock.
    pub fn prevote(
        &self,
        height: u64,
        round: u32,
        target: Ballot,
        unlock: Option<&Phase2Quorum>,
    ) -> Result<Phase2Vote, ConsensusError> {
        if height == 0 || round > MAX_VOTE_ROUND {
            return Err(invalid("invalid prevote height/round"));
        }
        self.enforce_monotonic_slot(height, round, "pv")?;
        if let Some(old) = self.replay_locks(height)? {
            if round < old.round {
                return Err(invalid("cannot sign a prevote before a locked round"));
            }
            if round == old.round {
                // A previously authenticated and fsynced lock implies that
                // the matching prevote was already reserved. Replaying it is
                // safe: Phase2VoteGuard will reject any different signing
                // bytes for this exact (height, round, step).
                if target != Ballot::Block(old.block_hash) {
                    return Err(invalid("conflicting same-round prevote recovery"));
                }
                return self
                    .guard
                    .prevote(&self.set, &self.key, height, round, target);
            }
            if let Ballot::Block(ref block_hash) = target {
                if block_hash != &old.block_hash {
                    self.verify_unlock(&old, round, &target, unlock)?;
                }
            }
        } else if unlock.is_some() {
            return Err(invalid("unnecessary valid-round unlock proof"));
        }
        self.guard
            .prevote(&self.set, &self.key, height, round, target)
    }

    /// The matching QC is authenticated, then the new lock is forced to stable
    /// storage BEFORE the signing key emits a non-NIL precommit signature.
    pub fn precommit(
        &self,
        height: u64,
        round: u32,
        target: Ballot,
        current_prevotes: &Phase2Quorum,
        unlock: Option<&Phase2Quorum>,
    ) -> Result<Phase2Vote, ConsensusError> {
        current_prevotes.verify(&self.set, height, round, VoteStep::Prevote, &target)?;
        self.enforce_monotonic_slot(height, round, "pc")?;
        let last = self.replay_locks(height)?;
        if let Some(old) = &last {
            if round < old.round {
                return Err(invalid("cannot precommit before a locked round"));
            }
            if round == old.round {
                // A crash after the lock's fsync but before signature emission
                // MUST NOT make the validator permanently unable to finish its
                // already-reserved precommit. The saved QC was authenticated
                // on recovery, and this call separately authenticated its QC;
                // different subsets of a valid same-block quorum are allowed.
                // The per-step vote journal enforces byte-identical retries.
                if target != Ballot::Block(old.block_hash.clone()) {
                    return Err(invalid("conflicting same-round precommit recovery"));
                }
                return self.guard.precommit(
                    &self.set,
                    &self.key,
                    height,
                    round,
                    target,
                    current_prevotes,
                );
            }
        }
        self.prevote(height, round, target.clone(), unlock)?;
        if let Ballot::Block(block_hash) = &target {
            let record = DurableLock {
                set_hash: self.set.hash(),
                signer: self.signer.clone(),
                height,
                round,
                block_hash: block_hash.clone(),
                prevotes: current_prevotes.clone(),
                unlock: match &last {
                    Some(old) if old.block_hash != *block_hash => unlock.cloned(),
                    _ => None,
                },
            };
            self.check_lock(&record, last.as_ref())?;
            let serialized =
                serde_json::to_vec(&record).map_err(|_| invalid("cannot encode durable lock"))?;
            if serialized.len() as u64 > LOCK_CAP {
                return Err(invalid("oversized durable lock certificate"));
            }
            write_once(
                &self.locks.join(format!("{height:020}-{round:07}.json")),
                &serialized,
            )?;
            // Recheck full durable chain before signing any non-NIL precommit.
            self.replay_locks(height)?;
        }
        self.guard.precommit(
            &self.set,
            &self.key,
            height,
            round,
            target,
            current_prevotes,
        )
    }

    /// Discover a previously reserved slot without creating a fresh vote.
    /// This is used during process restart before resuming the pacemaker.
    fn reserved(&self, height: u64, round: u32, step: &str) -> Result<bool, ConsensusError> {
        let path = self.root.join("votes").join(format!(
            "{}-{}-{height:020}-{round:07}-{step}.journal",
            self.set.hash(),
            self.signer,
        ));
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > 4096 {
                    return Err(invalid("unsafe or oversized prior signed vote"));
                }
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(ConsensusError::Io(e)),
        }
    }

    /// Replay only a previously reserved vote, for NIL or the expected block.
    /// Never create NIL as a side-effect when no previous reservation exists.
    pub fn recover_prevote(
        &self,
        height: u64,
        round: u32,
        expected_block: &str,
    ) -> Result<Option<Phase2Vote>, ConsensusError> {
        if !self.reserved(height, round, "pv")? {
            return Ok(None);
        }
        for target in [Ballot::Nil, Ballot::Block(expected_block.to_owned())] {
            if let Ok(vote) = self.prevote(height, round, target, None) {
                return Ok(Some(vote));
            }
        }
        Err(invalid(
            "reserved prevote cannot be authenticated against expected block or NIL",
        ))
    }

    /// The authenticated saved precommit lock includes the prevote QC needed
    /// to re-emit a deterministic signature after a crash. No new target can
    /// be introduced through this recovery API.
    pub fn recover_precommit(
        &self,
        height: u64,
        round: u32,
        expected_block: &str,
    ) -> Result<Option<Phase2Vote>, ConsensusError> {
        if !self.reserved(height, round, "pc")? {
            return Ok(None);
        }
        let lock = self
            .replay_locks(height)?
            .ok_or_else(|| invalid("orphaned signed precommit without durable block lock"))?;
        if lock.round != round || lock.block_hash != expected_block {
            return Err(invalid(
                "saved precommit differs from active round or block",
            ));
        }
        let vote = self.precommit(
            height,
            round,
            Ballot::Block(expected_block.to_owned()),
            &lock.prevotes,
            lock.unlock.as_ref(),
        )?;
        Ok(Some(vote))
    }

    pub fn locked_value(&self, height: u64) -> Result<Option<(u32, String)>, ConsensusError> {
        Ok(self.replay_locks(height)?.map(|l| (l.round, l.block_hash)))
    }
    pub fn eligible_ballot(
        &self,
        height: u64,
        round: u32,
        target: Ballot,
        proof: Option<&Phase2Quorum>,
    ) -> Result<Ballot, ConsensusError> {
        if let Some(qc) = proof {
            let pr = qc
                .votes
                .first()
                .ok_or_else(|| invalid("empty valid round QC"))?
                .round;
            if pr >= round {
                return Err(invalid("valid round must precede proposal"));
            }
            qc.verify(&self.set, height, pr, VoteStep::Prevote, &target)?;
        }
        if let Some(lock) = self.replay_locks(height)? {
            if let Ballot::Block(hash) = &target {
                if *hash != lock.block_hash
                    && self.verify_unlock(&lock, round, &target, proof).is_err()
                {
                    return Ok(Ballot::Nil);
                }
            }
        }
        Ok(target)
    }
    /// Reject a restored checkpoint behind a future vote or lock reservation.
    /// Bounded conservative secured rehearsal rounds.
    pub(crate) fn check_secured_height(
        &self,
        next_height: u64,
        active_round: u32,
    ) -> Result<(), ConsensusError> {
        if let Some((height, round)) = self.highest_reserved_slot()? {
            if height > next_height
                || round > crate::secured_replay::MAX_SECURED_ROUND
                || (height == next_height && round > active_round)
            {
                return Err(invalid(
                    "secured signer ahead of checkpoint or unsupported round",
                ));
            }
        }
        for entry in fs::read_dir(&self.locks)? {
            let lock = self.read_lock(&entry?.path())?;
            if lock.height > next_height
                || lock.round > crate::secured_replay::MAX_SECURED_ROUND
                || (lock.height == next_height && lock.round != active_round)
            {
                return Err(invalid(
                    "secured lock ahead of checkpoint or unsupported round",
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn check_secured_history(
        &self,
        certified_hashes: &[String],
    ) -> Result<(), ConsensusError> {
        for entry in fs::read_dir(&self.locks)? {
            let lock = self.read_lock(&entry?.path())?;
            if lock.height == 0 {
                return Err(invalid("invalid zero-height lock"));
            }
            if lock.height <= certified_hashes.len() as u64
                && certified_hashes[(lock.height - 1) as usize] != lock.block_hash
            {
                return Err(invalid("local lock conflicts with certified history"));
            }
        }
        Ok(())
    }

    pub(crate) fn has_secured_reservation(
        &self,
        height: u64,
        round: u32,
    ) -> Result<bool, ConsensusError> {
        Ok(self.reserved(height, round, "pv")?
            || self.reserved(height, round, "pc")?
            || self.replay_locks(height)?.is_some())
    }

    pub(crate) fn sign_secured_proposal(
        &self,
        replay: &crate::secured_replay::SecuredReplay,
        timestamp_ms: u64,
        transactions: Vec<crate::tx::SignedTransfer>,
        batch: &crate::secured_replay::SecurityBatch,
        trusted_max_ms: u64,
        round: u32,
        proofs: &[crate::consensus::TimeoutCertificate],
    ) -> Result<crate::bft_proposal::SignedProposal, String> {
        if self.set.hash() != replay.validator_set().hash() {
            return Err("secured signer domain mismatch".into());
        }
        let height = replay
            .checkpoint()
            .height
            .checked_add(1)
            .ok_or("height overflow")?;
        self.check_secured_height(height, round)
            .map_err(|e| e.to_string())?;
        let guard = crate::consensus::VoteGuard::open(self.root.join("secured-proposals"))
            .map_err(|e| e.to_string())?;
        crate::bft_proposal::SignedProposal::sign_secured(
            replay,
            &self.key,
            &guard,
            timestamp_ms,
            transactions,
            batch,
            trusted_max_ms,
            round,
            proofs,
        )
    }

    /// A timeout is a durable promise not to emit a block prevote in this round.
    /// Reserving NIL first makes the promise exclusive with a block vote, even
    /// across restart. No unlock or timeout after a block prevote is allowed.
    pub(crate) fn secured_timeout(
        &self,
        height: u64,
        round: u32,
    ) -> Result<crate::consensus::SignedTimeout, ConsensusError> {
        if round >= crate::secured_replay::MAX_SECURED_ROUND || self.locked_value(height)?.is_some()
        {
            return Err(invalid("secured timeout after lock or at round cap"));
        }
        self.prevote(height, round, Ballot::Nil, None)?;
        // A recovered reservation may have survived an interrupted fsync.
        // Force the existing record and directory durable before releasing timeout.
        let votes = self.root.join("votes");
        let reservation = votes.join(format!(
            "{}-{}-{height:020}-{round:07}-pv.journal",
            self.set.hash(),
            self.signer
        ));
        disk_sync(&reservation)?;
        disk_sync(&votes)?;
        crate::consensus::VoteGuard::open(self.root.join("secured-proposals"))?
            .timeout(&self.set, &self.key, height, round)
    }

    pub(crate) fn secured_nil_reserved(
        &self,
        height: u64,
        round: u32,
        expected_block: &str,
    ) -> Result<bool, ConsensusError> {
        if !self.reserved(height, round, "pv")? || self.reserved(height, round, "pc")? {
            return Ok(false);
        }
        Ok(self
            .recover_prevote(height, round, expected_block)?
            .is_some_and(|vote| vote.target == Ballot::Nil))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
}
