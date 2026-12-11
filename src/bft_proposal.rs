//! SpiderBFT v0.4.3: authenticated *research* proposals, not finality.
//! Signatures bind the complete block commitment, network, validator set,
//! height, round and nominated leader. Full ledger verification is separate.
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

use crate::{
    bft_rounds,
    block::{transaction_root, Block},
    codec,
    consensus::{ConsensusError, ValidatorSet, VoteGuard, MAX_VOTE_ROUND},
    crypto,
    ledger::Ledger,
};

fn invalid(message: impl Into<String>) -> ConsensusError {
    ConsensusError::Invalid(message.into())
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedProposal {
    pub chain_id: String,
    pub genesis_hash: String,
    pub validator_set_hash: String,
    pub height: u64,
    pub round: u32,
    pub proposer: String,
    pub block: Block,
    pub signature: String,
}

impl SignedProposal {
    fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = b"SPIDER/BFT/PROPOSAL/V1\0".to_vec();
        codec::push_str(&mut bytes, &self.chain_id);
        codec::push_str(&mut bytes, &self.genesis_hash);
        codec::push_str(&mut bytes, &self.validator_set_hash);
        codec::push_u64(&mut bytes, self.height);
        codec::push_u64(&mut bytes, u64::from(self.round));
        codec::push_str(&mut bytes, &self.proposer);
        codec::push_str(&mut bytes, &self.block.hash);
        bytes
    }

    /// The durable height lock is written before a proposer signs a block.
    /// This conservative policy favors fail-closed behavior over liveness.
    pub fn sign(
        set: &ValidatorSet,
        key: &SigningKey,
        guard: &VoteGuard,
        ledger: &Ledger,
        round: u32,
        block: Block,
    ) -> Result<Self, ConsensusError> {
        set.ensure_valid()?;
        let height = block.height;
        let proposer = hex::encode(key.verifying_key().to_bytes());
        if proposer != bft_rounds::proposer(set, height, round)? {
            return Err(invalid("only the nominated proposer may sign"));
        }
        let mut result = Self {
            chain_id: set.chain_id.clone(),
            genesis_hash: set.genesis_hash.clone(),
            validator_set_hash: set.hash(),
            height,
            round,
            proposer,
            block,
            signature: String::new(),
        };
        result.verify_structure(set)?;
        if ledger.chain_id != set.chain_id
            || ledger.genesis_hash != set.genesis_hash
            || ledger.height().checked_add(1) != Some(height)
        {
            return Err(invalid(
                "proposer ledger does not match candidate height/network",
            ));
        }
        let mut staged = ledger.clone();
        staged
            .apply_block(result.block.clone())
            .map_err(|e| invalid(format!("proposer block execution rejected: {e}")))?;
        guard.reserve_candidate(set, key, height, &result.block.hash)?;
        result.signature = hex::encode(crypto::sign(key, &result.signing_bytes()));
        Ok(result)
    }

    /// Secured rehearsal only. Execute candidate before reserving a signature.
    pub(crate) fn sign_secured(
        replay: &crate::secured_replay::SecuredReplay,
        key: &SigningKey,
        guard: &VoteGuard,
        timestamp_ms: u64,
        transactions: Vec<crate::tx::SignedTransfer>,
        batch: &crate::secured_replay::SecurityBatch,
        trusted_max_ms: u64,
        round: u32,
        proofs: &[crate::consensus::TimeoutCertificate],
    ) -> Result<Self, String> {
        let set = replay.validator_set();
        let block = replay.candidate(timestamp_ms, transactions, batch, trusted_max_ms)?;
        let proposer = hex::encode(key.verifying_key().to_bytes());
        let mut result = Self {
            chain_id: set.chain_id.clone(),
            genesis_hash: set.genesis_hash.clone(),
            validator_set_hash: set.hash(),
            height: block.height,
            round,
            proposer,
            block,
            signature: String::new(),
        };
        result.verify_structure(set).map_err(|e| e.to_string())?;
        crate::secured_replay::verify_round_chain(set, result.height, round, proofs)?;
        guard
            .reserve_candidate(set, key, result.height, &result.block.hash)
            .map_err(|e| e.to_string())?;
        result.signature = hex::encode(crypto::sign(key, &result.signing_bytes()));
        replay.check_round_proposal(&result, batch, proofs, trusted_max_ms)?;
        Ok(result)
    }

    fn verify_structure(&self, set: &ValidatorSet) -> Result<(), ConsensusError> {
        set.ensure_valid()?;
        if self.chain_id != set.chain_id
            || self.genesis_hash != set.genesis_hash
            || self.validator_set_hash != set.hash()
            || self.height == 0
            || self.round > MAX_VOTE_ROUND
            || self.block.height != self.height
        {
            return Err(invalid(
                "proposal belongs to another network, set, height or round",
            ));
        }
        if self.proposer != bft_rounds::proposer(set, self.height, self.round)? {
            return Err(invalid("wrong proposer for round"));
        }
        if self.block.hash.len() != 64
            || !self
                .block
                .hash
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || self.block.calculate_hash() != self.block.hash
            || transaction_root(&self.block.transactions) != self.block.transactions_root
        {
            return Err(invalid("invalid or inconsistent block commitment"));
        }
        Ok(())
    }

    pub fn verify(&self, set: &ValidatorSet) -> Result<(), ConsensusError> {
        self.verify_structure(set)?;
        let key = hex::decode(&self.proposer).map_err(|_| invalid("invalid proposer key"))?;
        let key: [u8; 32] = key
            .try_into()
            .map_err(|_| invalid("invalid proposer key size"))?;
        let signature =
            hex::decode(&self.signature).map_err(|_| invalid("invalid proposal signature"))?;
        let signature: [u8; 64] = signature
            .try_into()
            .map_err(|_| invalid("invalid proposal signature size"))?;
        if self.signature != hex::encode(signature)
            || !crypto::verify(&key, &self.signing_bytes(), &signature)
        {
            return Err(invalid("proposal signature verification failed"));
        }
        Ok(())
    }

    /// Independently execute the proposal against the current ledger snapshot.
    /// This NEVER commits it and NEVER declares it finalized.
    pub fn verify_candidate(
        &self,
        set: &ValidatorSet,
        ledger: &Ledger,
    ) -> Result<(), ConsensusError> {
        self.verify(set)?;
        if ledger.chain_id != set.chain_id
            || ledger.genesis_hash != set.genesis_hash
            || ledger.height().checked_add(1) != Some(self.height)
        {
            return Err(invalid("proposal does not extend this ledger"));
        }
        let mut staged = ledger.clone();
        staged
            .apply_block(self.block.clone())
            .map_err(|e| invalid(format!("candidate state transition rejected: {e}")))
    }
}
