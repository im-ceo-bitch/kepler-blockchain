//! SpiderBFT Phase-2 research API. NOT wired to block finalization or a public node.
//!
//! In contrast to the legacy per-height VoteGuard, a prevote is NOT a
//! permanent lock. NIL votes have an unambiguous, domain-separated signature.
//! Lock changes require an independently verified, higher-round prevote QC.
//! This is one component of a BFT protocol, NOT a complete safety proof.
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

use crate::{
    codec,
    consensus::{ConsensusError, TimeoutCertificate, ValidatorSet, VoteStep, MAX_VOTE_ROUND},
    crypto,
};

fn invalid(reason: &str) -> ConsensusError {
    ConsensusError::Invalid(reason.to_owned())
}

fn canonical_hex<const N: usize>(input: &str) -> Result<[u8; N], ConsensusError> {
    if input.len() != N * 2
        || !input
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(invalid("noncanonical lowercase hex"));
    }
    hex::decode(input)
        .map_err(|_| invalid("invalid hex"))?
        .try_into()
        .map_err(|_| invalid("wrong hex length"))
}

/// Different from V1 SignedVote: NIL is a real ballot value, not a fake hash.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Ballot {
    Nil,
    Block(String),
}

impl Ballot {
    fn check(&self) -> Result<(), ConsensusError> {
        if let Self::Block(hash) = self {
            canonical_hex::<32>(hash)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Phase2Vote {
    pub chain_id: String,
    pub genesis_hash: String,
    pub validator_set_hash: String,
    pub height: u64,
    pub round: u32,
    pub step: VoteStep,
    pub target: Ballot,
    pub signer: String,
    pub signature: String,
}

impl Phase2Vote {
    fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = b"SPIDER/BFT/PHASE2/VOTE/V1\0".to_vec();
        codec::push_str(&mut bytes, &self.chain_id);
        codec::push_str(&mut bytes, &self.genesis_hash);
        codec::push_str(&mut bytes, &self.validator_set_hash);
        codec::push_u64(&mut bytes, self.height);
        codec::push_u64(&mut bytes, u64::from(self.round));
        codec::push_u8(
            &mut bytes,
            match self.step {
                VoteStep::Prevote => 1,
                VoteStep::Precommit => 2,
            },
        );
        match &self.target {
            Ballot::Nil => codec::push_u8(&mut bytes, 0),
            Ballot::Block(hash) => {
                codec::push_u8(&mut bytes, 1);
                codec::push_str(&mut bytes, hash);
            }
        }
        codec::push_str(&mut bytes, &self.signer);
        bytes
    }

    fn unsigned(
        set: &ValidatorSet,
        key: &SigningKey,
        height: u64,
        round: u32,
        step: VoteStep,
        target: Ballot,
    ) -> Result<Self, ConsensusError> {
        set.ensure_valid()?;
        if height == 0 || round > MAX_VOTE_ROUND {
            return Err(invalid("height or round out of range"));
        }
        target.check()?;
        let signer = hex::encode(key.verifying_key().to_bytes());
        if set.voting_power(&signer).is_none() {
            return Err(invalid("key not in validator set"));
        }
        Ok(Self {
            chain_id: set.chain_id.clone(),
            genesis_hash: set.genesis_hash.clone(),
            validator_set_hash: set.hash(),
            height,
            round,
            step,
            target,
            signer,
            signature: String::new(),
        })
    }

    pub fn verify(&self, set: &ValidatorSet) -> Result<u64, ConsensusError> {
        set.ensure_valid()?;
        if self.chain_id != set.chain_id
            || self.genesis_hash != set.genesis_hash
            || self.validator_set_hash != set.hash()
            || self.height == 0
            || self.round > MAX_VOTE_ROUND
        {
            return Err(invalid("invalid vote domain, network, height or round"));
        }
        self.target.check()?;
        let power = set
            .voting_power(&self.signer)
            .ok_or_else(|| invalid("unknown validator"))?;
        let public_key = canonical_hex::<32>(&self.signer)?;
        let signature = canonical_hex::<64>(&self.signature)?;
        if !crypto::verify(&public_key, &self.signing_bytes(), &signature) {
            return Err(invalid("invalid vote signature"));
        }
        Ok(power)
    }
}

/// Crash-conservative signing journal: a (signer,height,round,step) is reserved
/// on disk BEFORE signature creation. A partial write fails closed on restart.
/// No shared network filesystem, symlinks, manual deletion or concurrent owner
/// guarantees are provided; production key custody needs an external audit.
pub struct Phase2VoteGuard {
    directory: PathBuf,
}

impl Phase2VoteGuard {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ConsensusError> {
        fs::create_dir_all(path.as_ref())?;
        Ok(Self {
            directory: fs::canonicalize(path)?,
        })
    }

    fn sign(
        &self,
        set: &ValidatorSet,
        key: &SigningKey,
        height: u64,
        round: u32,
        step: VoteStep,
        target: Ballot,
    ) -> Result<Phase2Vote, ConsensusError> {
        let mut vote = Phase2Vote::unsigned(set, key, height, round, step, target)?;
        let step_id = match step {
            VoteStep::Prevote => "pv",
            VoteStep::Precommit => "pc",
        };
        // Bind path to network and key to prevent accidental multi-chain reuse.
        let path = self.directory.join(format!(
            "{}-{}-{height:020}-{round:07}-{step_id}.journal",
            vote.validator_set_hash, vote.signer
        ));
        let bytes = vote.signing_bytes();
        if bytes.len() > 4096 {
            return Err(invalid("oversized signing record"));
        }
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                file.write_all(&bytes)?;
                file.sync_all()?;
                File::open(&self.directory)?.sync_all()?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let file = File::open(&path)?;
                if !file.metadata()?.is_file() || file.metadata()?.len() > 4096 {
                    return Err(invalid("invalid signing journal"));
                }
                let mut old = Vec::new();
                file.take(4097).read_to_end(&mut old)?;
                if old != bytes {
                    return Err(invalid("conflicting vote or corrupt signing journal"));
                }
            }
            Err(e) => return Err(ConsensusError::Io(e)),
        }
        vote.signature = hex::encode(crypto::sign(key, &bytes));
        Ok(vote)
    }
    /// Sign a prevote after independent candidate validation by the caller.
    /// NIL is allowed; a prevote does not by itself create a durable block lock.
    pub fn prevote(
        &self,
        set: &ValidatorSet,
        key: &SigningKey,
        height: u64,
        round: u32,
        target: Ballot,
    ) -> Result<Phase2Vote, ConsensusError> {
        self.sign(set, key, height, round, VoteStep::Prevote, target)
    }

    /// Never sign a non-NIL precommit without an authenticated matching
    /// prevote QC for the SAME height and round. Conservatively also require
    /// a NIL prevote QC for NIL precommits in this research-only module.
    pub fn precommit(
        &self,
        set: &ValidatorSet,
        key: &SigningKey,
        height: u64,
        round: u32,
        target: Ballot,
        prevote_certificate: &Phase2Quorum,
    ) -> Result<Phase2Vote, ConsensusError> {
        prevote_certificate.verify(set, height, round, VoteStep::Prevote, &target)?;
        self.sign(set, key, height, round, VoteStep::Precommit, target)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Phase2Quorum {
    pub votes: Vec<Phase2Vote>,
}

impl Phase2Quorum {
    pub fn verify(
        &self,
        set: &ValidatorSet,
        height: u64,
        round: u32,
        step: VoteStep,
        target: &Ballot,
    ) -> Result<u128, ConsensusError> {
        set.ensure_valid()?;
        target.check()?;
        if height == 0
            || round > MAX_VOTE_ROUND
            || self.votes.is_empty()
            || self.votes.len() > set.members.len()
        {
            return Err(invalid("invalid quorum size or height"));
        }
        let mut signers = BTreeSet::new();
        let mut power = 0u128;
        for vote in &self.votes {
            if vote.height != height
                || vote.round != round
                || vote.step != step
                || &vote.target != target
                || !signers.insert(vote.signer.as_str())
            {
                return Err(invalid("wrong or duplicated vote in quorum"));
            }
            power = power
                .checked_add(u128::from(vote.verify(set)?))
                .ok_or_else(|| invalid("voting power overflow"))?;
        }
        if power * 3 <= set.total_power() * 2 {
            return Err(invalid("requires strictly more than two-thirds"));
        }
        Ok(power)
    }
}

/// An isolated, non-finalizing rules engine for one height. Does not create
/// blocks, control an RPC node, or prove distributed safety/liveness.
pub struct Phase2Round {
    pub height: u64,
    pub round: u32,
    locked: Option<(u32, String)>,
    valid: Option<(u32, String)>,
}

impl Phase2Round {
    pub fn new(height: u64) -> Result<Self, ConsensusError> {
        if height == 0 {
            return Err(invalid("zero height"));
        }
        Ok(Self {
            height,
            round: 0,
            locked: None,
            valid: None,
        })
    }

    pub fn locked(&self) -> Option<(u32, &str)> {
        self.locked.as_ref().map(|(r, h)| (*r, h.as_str()))
    }

    pub fn valid(&self) -> Option<(u32, &str)> {
        self.valid.as_ref().map(|(r, h)| (*r, h.as_str()))
    }

    /// The caller must separately validate the signed proposal and execute
    /// the candidate against a staging ledger before calling this rule.
    /// A conflicting lock can be released ONLY by a valid-round prevote QC
    /// strictly newer than the prior lock, and older than the current round.
    pub fn eligible_prevote(
        &self,
        set: &ValidatorSet,
        block_hash: &str,
        valid_round: Option<&Phase2Quorum>,
    ) -> Result<Ballot, ConsensusError> {
        canonical_hex::<32>(block_hash)?;
        if let Some((locked_round, locked_hash)) = &self.locked {
            if locked_hash == block_hash {
                return Ok(Ballot::Block(block_hash.to_owned()));
            }
            if let Some(proof) = valid_round {
                // A QC must specify an explicit historical round via its votes;
                // never trust a naked round-number claim from a proposer.
                let proof_round = proof
                    .votes
                    .first()
                    .ok_or_else(|| invalid("empty valid-round proof"))?
                    .round;
                if proof_round > *locked_round && proof_round < self.round {
                    proof.verify(
                        set,
                        self.height,
                        proof_round,
                        VoteStep::Prevote,
                        &Ballot::Block(block_hash.to_owned()),
                    )?;
                    return Ok(Ballot::Block(block_hash.to_owned()));
                }
            }
            return Ok(Ballot::Nil);
        }
        // Even without a conflicting lock, do not accept an unsupported
        // claimed valid_round. If one is supplied, authenticate its QC.
        if let Some(proof) = valid_round {
            let proof_round = proof
                .votes
                .first()
                .ok_or_else(|| invalid("empty valid-round proof"))?
                .round;
            if proof_round >= self.round {
                return Err(invalid("valid-round proof is not from a prior round"));
            }
            proof.verify(
                set,
                self.height,
                proof_round,
                VoteStep::Prevote,
                &Ballot::Block(block_hash.to_owned()),
            )?;
        }
        Ok(Ballot::Block(block_hash.to_owned()))
    }

    /// Observed QC does not sign a precommit or commit a block. The rule engine
    /// tracks the latest authenticated non-NIL prevote QC for later rounds.
    pub fn observe_prevote_quorum(
        &mut self,
        set: &ValidatorSet,
        qc: &Phase2Quorum,
        target: &Ballot,
    ) -> Result<(), ConsensusError> {
        qc.verify(set, self.height, self.round, VoteStep::Prevote, target)?;
        if let Ballot::Block(hash) = target {
            // A higher-round QC can justify an updated lock in research;
            // this is NOT a complete Tendermint-style transition proof.
            self.locked = Some((self.round, hash.clone()));
            self.valid = Some((self.round, hash.clone()));
        }
        Ok(())
    }

    pub fn advance_round(
        &mut self,
        set: &ValidatorSet,
        timeout: &TimeoutCertificate,
    ) -> Result<(), ConsensusError> {
        if self.round == MAX_VOTE_ROUND {
            return Err(invalid("maximum round reached"));
        }
        timeout.verify(set, self.height, self.round)?;
        self.round += 1;
        Ok(())
    }
}
