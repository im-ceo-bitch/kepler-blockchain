//! Combined monetary/security execution for signed BFT certificates in a new
//! disposable rehearsal namespace. NOT connected to the live reactor or RPC.
use crate::{
    bft_phase2::{Ballot, Phase2Quorum, Phase2Vote},
    bft_proposal::SignedProposal,
    block::{transaction_root, Block},
    codec,
    consensus::{TimeoutCertificate, ValidatorSet, VoteStep},
    finality_gate::FinalityEvidence,
    monetary_replay::{MonetaryReplay, ReplayCheckpoint, MAX_STEP_MS, MAX_TXS},
    security_rehearsal::{
        self, Approval, DraftPolicy, SecurityRehearsal, StakeCommand, TimedTerms, TreasuryRotation,
    },
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Bounded local rehearsal: only conservative pre-vote timeouts, no lock transfer.
pub const MAX_SECURED_ROUND: u32 = 8;

pub(crate) fn verify_round_chain(
    set: &ValidatorSet,
    height: u64,
    round: u32,
    proofs: &[TimeoutCertificate],
) -> Result<(), String> {
    if round > MAX_SECURED_ROUND || proofs.len() != round as usize {
        return Err("invalid secured round evidence length".into());
    }
    for (previous, proof) in proofs.iter().enumerate() {
        proof
            .verify(set, height, previous as u32)
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Exact ordered sidecar is committed by the signed block's state_root.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityBatch {
    pub approvals: Vec<Vec<Approval>>,
    pub offences: Vec<(Phase2Vote, Phase2Vote)>,
    pub commands: Vec<StakeCommand>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub treasury_rotation: Option<TreasuryRotation>,
    /// For the signed timed domain only: the previous block's signed precommit
    /// quorum. Included in the current block's state commitment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reward_receipt: Option<Phase2Quorum>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecuredEvidence {
    pub certificate: FinalityEvidence,
    pub security: SecurityBatch,
}

/// Explicit candidate parameters in atomic SPD units; no defaults are approved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GenesisFunding {
    pub community_unlock_atomic: u64,
    pub bond_per_validator_atomic: u64,
}

#[derive(Clone)]
pub struct SecuredReplay {
    state: SecurityRehearsal,
    set: ValidatorSet,
    tip: String,
    commitment: String,
}

impl SecuredReplay {
    /// Upstream manifest possession proofs MUST already be verified. The extra
    /// domain binds this draft policy and payout algorithm; never reuse old IDs.
    pub fn new(
        legacy_chain_id: String,
        genesis_ms: u64,
        roles: [String; 6],
        original_set: &ValidatorSet,
        verified_manifest_message: &[u8],
        policy: DraftPolicy,
    ) -> Result<Self, String> {
        Self::build(
            legacy_chain_id,
            genesis_ms,
            roles,
            original_set,
            verified_manifest_message,
            policy,
            None,
            None,
        )
    }

    /// Separate genesis-funded candidate. Caller must independently verify
    /// manifest possession proofs AND the approved funding terms before use.
    /// No live activation, new mint authority, or change to existing V2 history.
    pub fn new_funded_rehearsal(
        legacy_chain_id: String,
        genesis_ms: u64,
        roles: [String; 6],
        original_set: &ValidatorSet,
        verified_manifest_message: &[u8],
        policy: DraftPolicy,
        funding: GenesisFunding,
    ) -> Result<Self, String> {
        Self::build(
            legacy_chain_id,
            genesis_ms,
            roles,
            original_set,
            verified_manifest_message,
            policy,
            Some(funding),
            None,
        )
    }

    /// Returns the exact checkpoint and bytes to sign, not a usable replay object.
    /// The caller must still pin and independently verify the upstream issuance manifest.
    #[allow(clippy::too_many_arguments)]
    pub fn preview_signed_funding(
        legacy_chain_id: String,
        genesis_ms: u64,
        roles: [String; 6],
        original_set: &ValidatorSet,
        verified_manifest_message: &[u8],
        policy: DraftPolicy,
        funding: GenesisFunding,
        terms: TimedTerms,
    ) -> Result<(ReplayCheckpoint, Vec<u8>), String> {
        let candidate = Self::build(
            legacy_chain_id,
            genesis_ms,
            roles,
            original_set,
            verified_manifest_message,
            policy,
            Some(funding),
            Some(terms),
        )?;
        let pin = candidate.checkpoint();
        Ok((pin.clone(), Self::funding_message(&pin)))
    }

    fn funding_message(pin: &ReplayCheckpoint) -> Vec<u8> {
        let mut bytes = b"SPIDER/M01/SIGNED-TIMED-GENESIS/V1\0".to_vec();
        for value in [&pin.chain_id, &pin.genesis_hash, &pin.tip, &pin.state_root] {
            codec::push_str(&mut bytes, value);
        }
        codec::push_u64(&mut bytes, pin.height);
        bytes
    }

    /// Explicit approval from ALL six allocation owners, all four validators,
    /// and all initial Treasury approval keys plus the independent liquidity owner.
    /// Still a closed rehearsal domain.
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed_funding(
        legacy_chain_id: String,
        genesis_ms: u64,
        roles: [String; 6],
        original_set: &ValidatorSet,
        verified_manifest_message: &[u8],
        policy: DraftPolicy,
        funding: GenesisFunding,
        terms: TimedTerms,
        approvals: &[Approval],
    ) -> Result<Self, String> {
        let candidate = Self::build(
            legacy_chain_id,
            genesis_ms,
            roles.clone(),
            original_set,
            verified_manifest_message,
            policy.clone(),
            Some(funding),
            Some(terms),
        )?;
        let mut expected: BTreeSet<String> = roles.into_iter().collect();
        for key in original_set
            .members
            .iter()
            .map(|m| &m.public_key)
            .chain(policy.treasury_signers.iter())
        {
            let addr = crate::address::from_public_key(&security_rehearsal::fixed::<32>(key)?);
            if !expected.insert(addr) {
                return Err("funding authority overlap".into());
            }
        }
        if !expected.insert(crate::address::from_public_key(&terms.liquidity_key)) {
            return Err("liquidity authority overlap".into());
        }
        if approvals.len() != expected.len() {
            return Err("all genesis authorities must approve".into());
        }
        let message = Self::funding_message(&candidate.checkpoint());
        for approval in approvals {
            let addr = crate::address::from_public_key(&security_rehearsal::fixed::<32>(
                &approval.signer,
            )?);
            if !expected.remove(&addr) {
                return Err("unexpected or duplicate funding approval".into());
            }
            security_rehearsal::verify(&approval.signer, &approval.signature, &message)?;
        }
        if !expected.is_empty() {
            return Err("missing funding approvals".into());
        }
        Ok(candidate)
    }

    fn build(
        legacy_chain_id: String,
        genesis_ms: u64,
        roles: [String; 6],
        original_set: &ValidatorSet,
        verified_manifest_message: &[u8],
        mut policy: DraftPolicy,
        funding: Option<GenesisFunding>,
        timed: Option<TimedTerms>,
    ) -> Result<Self, String> {
        if verified_manifest_message.is_empty()
            || verified_manifest_message.len() > 4096
            || policy.treasury_signers.len() > 16
            || policy.treasury_signers.iter().any(|s| s.len() != 64)
        {
            return Err("invalid secured rehearsal manifest or policy".into());
        }
        policy.treasury_signers.sort();
        let mut domain = b"SPIDER/M01/SECURED-REHEARSAL/PREVOTE-TIMEOUT/V2\0".to_vec();
        codec::push_bytes(&mut domain, verified_manifest_message);
        codec::push_u64(&mut domain, policy.minimum_bond);
        codec::push_u64(&mut domain, policy.unbond_blocks);
        codec::push_u64(&mut domain, policy.slash_bps);
        codec::push_u64(&mut domain, policy.treasury_threshold as u64);
        codec::push_u64(&mut domain, policy.treasury_signers.len() as u64);
        for signer in &policy.treasury_signers {
            codec::push_str(&mut domain, signer);
        }
        if let Some(plan) = funding {
            codec::push_str(&mut domain, "FUNDED-GENESIS/V1");
            codec::push_u64(&mut domain, plan.community_unlock_atomic);
            codec::push_u64(&mut domain, plan.bond_per_validator_atomic);
        }
        if let Some(terms) = timed {
            terms.validate()?;
            if funding.is_none() {
                return Err("timed genesis requires funding".into());
            }
            codec::push_str(&mut domain, "SIGNED-TIMED-CERTIFIED-REWARDS/V1");
            terms.encode(&mut domain);
        }
        let manifest = codec::hash(&domain);
        let base =
            MonetaryReplay::new(legacy_chain_id, genesis_ms, roles, original_set, &manifest)?;
        let mut set = base.validator_set().clone();
        let mut tip = base.tip().to_owned();
        let mut money = base.state().clone();
        if let Some(plan) = funding {
            money
                .fund_genesis_community(
                    plan.community_unlock_atomic,
                    plan.bond_per_validator_atomic,
                )
                .map_err(|e| format!("invalid genesis funding: {e:?}"))?;
            if let Some(terms) = timed {
                let liquidity = crate::address::from_public_key(&terms.liquidity_key);
                if policy
                    .treasury_signers
                    .iter()
                    .any(|s| s == &hex::encode(terms.liquidity_key))
                {
                    return Err("liquidity key overlaps Treasury quorum".into());
                }
                money
                    .fund_liquidity_custody(&liquidity, plan.bond_per_validator_atomic)
                    .map_err(|e| format!("invalid liquidity funding: {e:?}"))?;
            }
            let mut bytes = b"SPIDER/M01/FUNDED-GENESIS/V1\0".to_vec();
            codec::push_str(&mut bytes, &tip);
            codec::push_str(&mut bytes, &money.state_root());
            tip = codec::hex_hash(&bytes);
            set = ValidatorSet::new(set.chain_id.clone(), tip.clone(), set.members.clone())
                .map_err(|e| e.to_string())?;
        }
        let mut state = SecurityRehearsal::new(money, set.clone(), policy)?;
        if let Some(plan) = funding {
            state.lock_genesis_bonds(plan.bond_per_validator_atomic)?;
        }
        if let Some(terms) = timed {
            state.enable_timed_terms(terms)?;
        }
        let commitment = state.state_root();
        Ok(Self {
            state,
            set,
            tip,
            commitment,
        })
    }

    pub fn state(&self) -> &SecurityRehearsal {
        &self.state
    }
    pub fn validator_set(&self) -> &ValidatorSet {
        &self.set
    }
    pub fn checkpoint(&self) -> ReplayCheckpoint {
        ReplayCheckpoint {
            chain_id: self.set.chain_id.clone(),
            genesis_hash: self.set.genesis_hash.clone(),
            height: self.state.money().height(),
            tip: self.tip.clone(),
            state_root: self.commitment.clone(),
        }
    }

    fn reward_participants(&self, batch: &SecurityBatch) -> Result<BTreeSet<String>, String> {
        let height = self.state.money().height();
        if !self.state.has_timed_terms() || height == 0 {
            if batch.reward_receipt.is_some() {
                return Err("unexpected reward receipt".into());
            }
            return Ok(BTreeSet::new());
        }
        let proof = batch
            .reward_receipt
            .as_ref()
            .ok_or("previous certified reward receipt required")?;
        let round = proof.votes.first().ok_or("empty reward receipt")?.round;
        if round > MAX_SECURED_ROUND {
            return Err("reward receipt round outside domain".into());
        }
        proof
            .verify(
                &self.set,
                height,
                round,
                VoteStep::Precommit,
                &Ballot::Block(self.tip.clone()),
            )
            .map_err(|e| e.to_string())?;
        Ok(proof.votes.iter().map(|vote| vote.signer.clone()).collect())
    }

    fn execute(
        &self,
        block: &Block,
        batch: &SecurityBatch,
        trusted_max_ms: u64,
    ) -> Result<(SecurityRehearsal, String), String> {
        let previous = self.state.money();
        if previous.height().checked_add(1) != Some(block.height)
            || block.prev_hash != self.tip
            || block.timestamp_ms < previous.timestamp_ms()
            || block.timestamp_ms > trusted_max_ms
            || block.timestamp_ms - previous.timestamp_ms() > MAX_STEP_MS
            || block.identity.is_some()
            || block.transactions.len() > MAX_TXS
            || batch.approvals.len() != block.transactions.len()
            || batch.offences.len() > 128
            || batch.commands.len() > 4
            || batch.approvals.iter().any(|a| a.len() > 16)
        {
            return Err("secured block scope, time or batch limit".into());
        }
        for tx in &block.transactions {
            let p = &tx.payload;
            if p.chain_id != self.set.chain_id
                || p.sender.len() > 90
                || p.recipient.len() > 90
                || p.asset_id != crate::SPD
                || tx.public_key.len() != 64
                || tx.signature.len() != 128
            {
                return Err("secured transaction domain or encoding".into());
            }
        }
        let bytes = serde_json::to_vec(batch).map_err(|e| e.to_string())?;
        if bytes.len() > 1024 * 1024 {
            return Err("secured sidecar too large".into());
        }
        let txs: Vec<_> = block
            .transactions
            .iter()
            .cloned()
            .zip(batch.approvals.iter().cloned())
            .collect();
        let participants = self.reward_participants(batch)?;
        let mut next = self.state.clone();
        next.apply_timed_block(
            block.height,
            block.timestamp_ms,
            &txs,
            &batch.offences,
            &batch.commands,
            batch.treasury_rotation.as_ref(),
            &participants,
        )?;
        let mut commitment = b"SPIDER/M01/SECURED-REHEARSAL/STATE/V1\0".to_vec();
        codec::push_str(&mut commitment, &next.state_root());
        codec::push_str(&mut commitment, &codec::hex_hash(&bytes));
        Ok((next, codec::hex_hash(&commitment)))
    }

    /// Construct an unsigned candidate; no signing or networking here.
    pub fn candidate(
        &self,
        timestamp_ms: u64,
        transactions: Vec<crate::tx::SignedTransfer>,
        batch: &SecurityBatch,
        trusted_max_ms: u64,
    ) -> Result<Block, String> {
        let mut block = Block {
            height: self
                .state
                .money()
                .height()
                .checked_add(1)
                .ok_or("height overflow")?,
            prev_hash: self.tip.clone(),
            timestamp_ms,
            transactions_root: String::new(),
            transactions,
            state_root: String::new(),
            hash: String::new(),
            identity: None,
        };
        let (_, root) = self.execute(&block, batch, trusted_max_ms)?;
        block.transactions_root = transaction_root(&block.transactions);
        block.state_root = root;
        block.hash = block.calculate_hash();
        Ok(block)
    }

    fn verify(
        &self,
        proposal: &SignedProposal,
        batch: &SecurityBatch,
        trusted_max_ms: u64,
    ) -> Result<SecurityRehearsal, String> {
        if proposal.round > MAX_SECURED_ROUND {
            return Err("unsupported secured round".into());
        }
        let block = &proposal.block;
        let (next, commitment) = self.execute(block, batch, trusted_max_ms)?;
        if block.transactions_root != transaction_root(&block.transactions)
            || block.state_root != commitment
            || block.hash != block.calculate_hash()
        {
            return Err("secured block commitment mismatch".into());
        }
        proposal.verify(&self.set).map_err(|e| e.to_string())?;
        Ok(next)
    }

    pub fn check_proposal(
        &self,
        proposal: &SignedProposal,
        batch: &SecurityBatch,
        trusted_max_ms: u64,
    ) -> Result<(), String> {
        self.check_round_proposal(proposal, batch, &[], trusted_max_ms)
    }

    pub fn check_round_proposal(
        &self,
        proposal: &SignedProposal,
        batch: &SecurityBatch,
        proofs: &[TimeoutCertificate],
        trusted_max_ms: u64,
    ) -> Result<(), String> {
        verify_round_chain(&self.set, proposal.height, proposal.round, proofs)?;
        self.verify(proposal, batch, trusted_max_ms).map(|_| ())
    }

    /// Atomic memory-only finalization. Both BFT quorums and execution must pass.
    pub fn commit(
        &mut self,
        record: &SecuredEvidence,
        trusted_max_ms: u64,
    ) -> Result<ReplayCheckpoint, String> {
        verify_round_chain(
            &self.set,
            record.certificate.proposal.height,
            record.certificate.proposal.round,
            &record.certificate.view_changes,
        )?;
        let proposal = &record.certificate.proposal;
        let next = self.verify(proposal, &record.security, trusted_max_ms)?;
        record.certificate.verify_certificate(&self.set)?;
        self.tip = proposal.block.hash.clone();
        self.commitment = proposal.block.state_root.clone();
        self.state = next;
        Ok(self.checkpoint())
    }
}
