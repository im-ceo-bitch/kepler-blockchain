//! SpiderBFT v0.4 research kernel: static validator sets, authenticated votes,
//! weighted >2/3 certificates, and crash-persistent per-height signing locks.
//!
//! THIS IS NOT A LIVE CONSENSUS PROTOCOL. There is no leader election, pacemaker,
//! validator reconfiguration, gossip of votes or independently proven liveness.
//! A certificate here is an offline research artifact, NOT mainnet finality.
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

use crate::{block::Block, codec, crypto, ledger::Ledger};

pub const MAX_VALIDATORS: usize = 128;
pub const MAX_VOTE_ROUND: u32 = 1_000_000;
const LOCK_FILE_CAP: u64 = 4096;

#[derive(Debug)]
pub enum ConsensusError {
    Invalid(String),
    Io(std::io::Error),
}

impl std::fmt::Display for ConsensusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(reason) => write!(f, "invalid SpiderBFT data: {reason}"),
            Self::Io(e) => write!(f, "SpiderBFT signing storage error: {e}"),
        }
    }
}
impl std::error::Error for ConsensusError {}
impl From<std::io::Error> for ConsensusError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

fn invalid(reason: impl Into<String>) -> ConsensusError {
    ConsensusError::Invalid(reason.into())
}

fn fixed_hex<const N: usize>(value: &str) -> Result<[u8; N], ConsensusError> {
    if value.len() != N * 2 || value != value.to_ascii_lowercase() {
        return Err(invalid("expected canonical lowercase fixed-length hex"));
    }
    let bytes = hex::decode(value).map_err(|_| invalid("malformed hex"))?;
    bytes
        .try_into()
        .map_err(|_| invalid("incorrect hex length"))
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Validator {
    /// Ed25519 consensus public key, NOT a wallet address.
    pub public_key: String,
    /// Static research voting power, strictly positive.
    pub power: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ValidatorSet {
    pub chain_id: String,
    pub genesis_hash: String,
    pub members: Vec<Validator>,
}

impl ValidatorSet {
    /// Canonical set sorted by public key; its hash binds chain and genesis.
    pub fn new(
        chain_id: String,
        genesis_hash: String,
        mut members: Vec<Validator>,
    ) -> Result<Self, ConsensusError> {
        if chain_id.is_empty()
            || chain_id.len() > 128
            || !chain_id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        {
            return Err(invalid("bad chain id"));
        }
        fixed_hex::<32>(&genesis_hash)?;
        if members.is_empty() || members.len() > MAX_VALIDATORS {
            return Err(invalid("validator count out of bounds"));
        }
        members.sort_by(|a, b| a.public_key.cmp(&b.public_key));
        let mut previous: Option<&str> = None;
        for v in &members {
            let public_key = fixed_hex::<32>(&v.public_key)?;
            if ed25519_dalek::VerifyingKey::from_bytes(&public_key).is_err() {
                return Err(invalid("invalid Ed25519 consensus key"));
            }
            if v.power == 0 || previous == Some(v.public_key.as_str()) {
                return Err(invalid("duplicate validator or zero voting power"));
            }
            previous = Some(&v.public_key);
        }
        Ok(Self {
            chain_id,
            genesis_hash,
            members,
        })
    }

    /// Rejects validator sets constructed directly or deserialized with malformed,
    /// duplicate or non-canonically ordered members. Always check on the trust boundary.
    pub fn ensure_valid(&self) -> Result<(), ConsensusError> {
        let canonical = Self::new(
            self.chain_id.clone(),
            self.genesis_hash.clone(),
            self.members.clone(),
        )?;
        if canonical.members != self.members {
            return Err(invalid("validator set members are not in canonical order"));
        }
        Ok(())
    }

    pub fn hash(&self) -> String {
        let mut bytes = b"SPIDER/BFT/VALIDATORS/V1\0".to_vec();
        codec::push_str(&mut bytes, &self.chain_id);
        codec::push_str(&mut bytes, &self.genesis_hash);
        codec::push_u64(&mut bytes, self.members.len() as u64);
        for member in &self.members {
            codec::push_str(&mut bytes, &member.public_key);
            codec::push_u64(&mut bytes, member.power);
        }
        codec::hex_hash(&bytes)
    }

    pub fn total_power(&self) -> u128 {
        self.members.iter().map(|v| u128::from(v.power)).sum()
    }

    pub fn voting_power(&self, key: &str) -> Option<u64> {
        self.members
            .iter()
            .find(|v| v.public_key == key)
            .map(|v| v.power)
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VoteStep {
    Prevote,
    Precommit,
}
impl VoteStep {
    fn byte(self) -> u8 {
        match self {
            Self::Prevote => 1,
            Self::Precommit => 2,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedVote {
    pub chain_id: String,
    pub genesis_hash: String,
    pub validator_set_hash: String,
    pub height: u64,
    pub round: u32,
    pub step: VoteStep,
    pub block_hash: String,
    pub signer: String,
    pub signature: String,
}

impl SignedVote {
    fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = b"SPIDER/BFT/VOTE/V1\0".to_vec();
        codec::push_str(&mut bytes, &self.chain_id);
        codec::push_str(&mut bytes, &self.genesis_hash);
        codec::push_str(&mut bytes, &self.validator_set_hash);
        codec::push_u64(&mut bytes, self.height);
        codec::push_u64(&mut bytes, u64::from(self.round));
        codec::push_u8(&mut bytes, self.step.byte());
        codec::push_str(&mut bytes, &self.block_hash);
        codec::push_str(&mut bytes, &self.signer);
        bytes
    }

    pub fn verify(&self, set: &ValidatorSet) -> Result<u64, ConsensusError> {
        if self.chain_id != set.chain_id
            || self.genesis_hash != set.genesis_hash
            || self.validator_set_hash != set.hash()
            || self.height == 0
            || self.round > MAX_VOTE_ROUND
        {
            return Err(invalid("vote outside chain, validator set or height/round"));
        }
        fixed_hex::<32>(&self.block_hash)?;
        let key = fixed_hex::<32>(&self.signer)?;
        let signature = fixed_hex::<64>(&self.signature)?;
        let power = set
            .voting_power(&self.signer)
            .ok_or_else(|| invalid("unknown signer"))?;
        if !crypto::verify(&key, &self.signing_bytes(), &signature) {
            return Err(invalid("invalid vote signature"));
        }
        Ok(power)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Certificate {
    pub votes: Vec<SignedVote>,
}

impl Certificate {
    /// Full signature and weighted quorum validation. Strict >2/3 of total power.
    pub fn verify(
        &self,
        set: &ValidatorSet,
        step: VoteStep,
        height: u64,
        round: u32,
        block_hash: &str,
    ) -> Result<u128, ConsensusError> {
        set.ensure_valid()?;
        fixed_hex::<32>(block_hash)?;
        if height == 0
            || round > MAX_VOTE_ROUND
            || self.votes.is_empty()
            || self.votes.len() > set.members.len()
        {
            return Err(invalid("invalid certificate size, height or round"));
        }
        let mut signers = BTreeSet::new();
        let mut signed_power = 0u128;
        for vote in &self.votes {
            if vote.step != step
                || vote.height != height
                || vote.round != round
                || vote.block_hash != block_hash
            {
                return Err(invalid(
                    "certificate contains a vote for different step/height/round/block",
                ));
            }
            if !signers.insert(vote.signer.as_str()) {
                return Err(invalid("duplicate signer in certificate"));
            }
            signed_power = signed_power
                .checked_add(u128::from(vote.verify(set)?))
                .ok_or_else(|| invalid("voting power overflow"))?;
        }
        // Equivalent to signed_power / total > 2/3, without floating point.
        if signed_power * 3 <= set.total_power() * 2 {
            return Err(invalid("certificate lacks strictly greater than 2/3 power"));
        }
        Ok(signed_power)
    }
}

#[derive(Serialize, Deserialize)]
struct SignedHeightLock {
    chain_id: String,
    genesis_hash: String,
    validator_set_hash: String,
    signer: String,
    height: u64,
    block_hash: String,
}

pub struct VoteGuard {
    directory: PathBuf,
}
impl VoteGuard {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ConsensusError> {
        fs::create_dir_all(path.as_ref())?;
        Ok(Self {
            directory: fs::canonicalize(path)?,
        })
    }

    /// Records the *first* voted block for this height durably BEFORE signing.
    /// Cannot vote for a different block at the same height, even in a later round.
    /// This conservative rule sacrifices liveness to simplify early safety research.
    fn lock_height(&self, record: SignedHeightLock) -> Result<(), ConsensusError> {
        let path = self
            .directory
            .join(format!("height-{:020}.json", record.height));
        let bytes = serde_json::to_vec(&record).map_err(|e| invalid(e.to_string()))?;
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                file.write_all(&bytes)?;
                file.sync_all()?;
                File::open(&self.directory)?.sync_all()?;
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let file = File::open(&path)?;
                if file.metadata()?.len() > LOCK_FILE_CAP {
                    return Err(invalid("signing lock too large: fail closed"));
                }
                let mut old = Vec::new();
                file.take(LOCK_FILE_CAP + 1).read_to_end(&mut old)?;
                // Compare canonical bytes instead of deserializing permissively.
                if old != bytes {
                    return Err(invalid("conflicting or corrupted durable vote lock"));
                }
                Ok(())
            }
            Err(e) => Err(ConsensusError::Io(e)),
        }
    }

    /// Reserve a proposed block in the same durable per-height anti-equivocation
    /// store used by prevotes and precommits. Public test keys only in Devnet.
    pub(crate) fn reserve_candidate(
        &self,
        set: &ValidatorSet,
        signing_key: &SigningKey,
        height: u64,
        block_hash: &str,
    ) -> Result<(), ConsensusError> {
        set.ensure_valid()?;
        fixed_hex::<32>(block_hash)?;
        if height == 0 {
            return Err(invalid("invalid proposal height"));
        }
        let signer = hex::encode(signing_key.verifying_key().to_bytes());
        if set.voting_power(&signer).is_none() {
            return Err(invalid("proposer not a validator"));
        }
        self.lock_height(SignedHeightLock {
            chain_id: set.chain_id.clone(),
            genesis_hash: set.genesis_hash.clone(),
            validator_set_hash: set.hash(),
            signer,
            height,
            block_hash: block_hash.to_owned(),
        })
    }

    fn sign(
        &self,
        set: &ValidatorSet,
        signing_key: &SigningKey,
        height: u64,
        round: u32,
        step: VoteStep,
        block_hash: &str,
    ) -> Result<SignedVote, ConsensusError> {
        set.ensure_valid()?;
        fixed_hex::<32>(block_hash)?;
        if height == 0 || round > MAX_VOTE_ROUND {
            return Err(invalid("invalid height/round"));
        }
        let signer = hex::encode(signing_key.verifying_key().to_bytes());
        if set.voting_power(&signer).is_none() {
            return Err(invalid("signing key is not a validator"));
        }
        let set_hash = set.hash();
        let mut vote = SignedVote {
            chain_id: set.chain_id.clone(),
            genesis_hash: set.genesis_hash.clone(),
            validator_set_hash: set_hash.clone(),
            height,
            round,
            step,
            block_hash: block_hash.to_owned(),
            signer: signer.clone(),
            signature: String::new(),
        };
        self.lock_height(SignedHeightLock {
            chain_id: set.chain_id.clone(),
            genesis_hash: set.genesis_hash.clone(),
            validator_set_hash: set_hash,
            signer,
            height,
            block_hash: block_hash.to_owned(),
        })?;
        vote.signature = hex::encode(crypto::sign(signing_key, &vote.signing_bytes()));
        Ok(vote)
    }

    pub fn prevote(
        &self,
        set: &ValidatorSet,
        signing_key: &SigningKey,
        height: u64,
        round: u32,
        block_hash: &str,
    ) -> Result<SignedVote, ConsensusError> {
        self.sign(
            set,
            signing_key,
            height,
            round,
            VoteStep::Prevote,
            block_hash,
        )
    }

    /// An honest signer only precommits when given a verified >2/3 prevote QC.
    pub fn precommit(
        &self,
        set: &ValidatorSet,
        signing_key: &SigningKey,
        prevotes: &Certificate,
        height: u64,
        round: u32,
        block_hash: &str,
    ) -> Result<SignedVote, ConsensusError> {
        prevotes.verify(set, VoteStep::Prevote, height, round, block_hash)?;
        self.sign(
            set,
            signing_key,
            height,
            round,
            VoteStep::Precommit,
            block_hash,
        )
    }
}

/// Research-only candidate verification. Does not change Ledger or certify
/// availability, validator set governance, pacemaker safety or finality.
pub fn verify_candidate(
    current: &Ledger,
    proposed: &Block,
    set: &ValidatorSet,
    precommits: &Certificate,
    round: u32,
) -> Result<(), ConsensusError> {
    set.ensure_valid()?;
    if current.chain_id != set.chain_id || current.genesis_hash != set.genesis_hash {
        return Err(invalid("validator set belongs to another ledger"));
    }
    let mut staged = current.clone();
    staged
        .apply_block(proposed.clone())
        .map_err(|e| invalid(format!("invalid candidate ledger transition: {e}")))?;
    precommits.verify(
        set,
        VoteStep::Precommit,
        proposed.height,
        round,
        &proposed.hash,
    )?;
    Ok(())
}

/// Authenticated, non-finalizing evidence that a validator has timed out in a
/// research round. This does not allow unlocking a vote for a conflicting block.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedTimeout {
    pub chain_id: String,
    pub genesis_hash: String,
    pub validator_set_hash: String,
    pub height: u64,
    pub round: u32,
    pub signer: String,
    pub signature: String,
}

impl SignedTimeout {
    fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = b"SPIDER/BFT/TIMEOUT/V1\0".to_vec();
        codec::push_str(&mut bytes, &self.chain_id);
        codec::push_str(&mut bytes, &self.genesis_hash);
        codec::push_str(&mut bytes, &self.validator_set_hash);
        codec::push_u64(&mut bytes, self.height);
        codec::push_u64(&mut bytes, u64::from(self.round));
        codec::push_str(&mut bytes, &self.signer);
        bytes
    }

    pub fn verify(&self, set: &ValidatorSet) -> Result<u64, ConsensusError> {
        if self.chain_id != set.chain_id
            || self.genesis_hash != set.genesis_hash
            || self.validator_set_hash != set.hash()
            || self.height == 0
            || self.round > MAX_VOTE_ROUND
        {
            return Err(invalid(
                "timeout belongs to different network, height or round",
            ));
        }
        let key = fixed_hex::<32>(&self.signer)?;
        let sig = fixed_hex::<64>(&self.signature)?;
        let power = set
            .voting_power(&self.signer)
            .ok_or_else(|| invalid("unknown timeout signer"))?;
        if !crypto::verify(&key, &self.signing_bytes(), &sig) {
            return Err(invalid("invalid timeout signature"));
        }
        Ok(power)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TimeoutCertificate {
    pub votes: Vec<SignedTimeout>,
}

impl TimeoutCertificate {
    /// A strict weighted >2/3 quorum is required to advance to the next round.
    pub fn verify(
        &self,
        set: &ValidatorSet,
        height: u64,
        round: u32,
    ) -> Result<u128, ConsensusError> {
        set.ensure_valid()?;
        if height == 0
            || round > MAX_VOTE_ROUND
            || self.votes.is_empty()
            || self.votes.len() > set.members.len()
        {
            return Err(invalid("invalid timeout certificate shape"));
        }
        let mut keys = BTreeSet::new();
        let mut power = 0u128;
        for vote in &self.votes {
            if vote.height != height || vote.round != round || !keys.insert(vote.signer.as_str()) {
                return Err(invalid(
                    "timeout certificate contains a wrong height, round or duplicate signer",
                ));
            }
            power = power
                .checked_add(u128::from(vote.verify(set)?))
                .ok_or_else(|| invalid("timeout power overflow"))?;
        }
        if power * 3 <= set.total_power() * 2 {
            return Err(invalid("timeout certificate lacks >2/3 voting power"));
        }
        Ok(power)
    }
}

impl VoteGuard {
    /// Persist a canonical timeout record before signing. Distinct file names
    /// bind height and round; corrupted or mismatched records fail closed.
    pub fn timeout(
        &self,
        set: &ValidatorSet,
        signing_key: &SigningKey,
        height: u64,
        round: u32,
    ) -> Result<SignedTimeout, ConsensusError> {
        set.ensure_valid()?;
        if height == 0 || round > MAX_VOTE_ROUND {
            return Err(invalid("invalid timeout height/round"));
        }
        let signer = hex::encode(signing_key.verifying_key().to_bytes());
        if set.voting_power(&signer).is_none() {
            return Err(invalid("timeout signer not in validator set"));
        }
        let mut vote = SignedTimeout {
            chain_id: set.chain_id.clone(),
            genesis_hash: set.genesis_hash.clone(),
            validator_set_hash: set.hash(),
            height,
            round,
            signer,
            signature: String::new(),
        };
        let bytes = vote.signing_bytes();
        let path = self
            .directory
            .join(format!("timeout-{height:020}-{round:07}.bin"));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                file.write_all(&bytes)?;
                file.sync_all()?;
                File::open(&self.directory)?.sync_all()?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let file = File::open(&path)?;
                if file.metadata()?.len() > LOCK_FILE_CAP {
                    return Err(invalid("timeout record too large"));
                }
                let mut previous = Vec::new();
                file.take(LOCK_FILE_CAP + 1).read_to_end(&mut previous)?;
                if previous != bytes {
                    return Err(invalid("timeout record corrupted or conflicting"));
                }
            }
            Err(e) => return Err(ConsensusError::Io(e)),
        }
        vote.signature = hex::encode(crypto::sign(signing_key, &bytes));
        Ok(vote)
    }
}
