//! Offline certificate + monetary state re-execution. No node, persistence or signing.
//! The rehearsal domain is intentionally rejected by the legacy Mainnet ledger.
use crate::{
    address,
    bft_proposal::SignedProposal,
    block::{transaction_root, Block},
    codec,
    consensus::ValidatorSet,
    finality_gate::FinalityEvidence,
    monetary_engine::MonetaryState,
    monetary_policy::MAINNET_PREFIX,
};

pub const MAX_TXS: usize = 1024;
// Conservative research-only time rule. Long downtime cannot be handled by this model.
pub const MAX_STEP_MS: u64 = 60_000;

/// Pin obtained independently from a trusted offline review. A checkpoint supplied
/// by the same untrusted source as the history does not protect against rollback.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayCheckpoint {
    pub chain_id: String,
    pub genesis_hash: String,
    pub height: u64,
    pub tip: String,
    pub state_root: String,
}

#[derive(Clone)]
pub struct MonetaryReplay {
    state: MonetaryState,
    set: ValidatorSet,
    tip: String,
}

impl MonetaryReplay {
    /// Call only after validating the complete issuance candidate and possession proofs.
    /// This is a rehearsal namespace, not a production chain identifier.
    pub fn new(
        legacy_chain_id: String,
        genesis_ms: u64,
        roles: [String; 6],
        original_set: &ValidatorSet,
        verified_manifest_message: &[u8],
    ) -> Result<Self, String> {
        original_set.ensure_valid().map_err(|e| e.to_string())?;
        if original_set.chain_id != legacy_chain_id
            || original_set.members.len() != 4
            || original_set.members.iter().any(|v| v.power != 1)
            || verified_manifest_message.is_empty()
            || verified_manifest_message.len() > 4096
        {
            return Err("invalid rehearsal configuration".into());
        }
        let validator_addresses: Vec<String> = original_set
            .members
            .iter()
            .map(|v| {
                let key: [u8; 32] = hex::decode(&v.public_key)
                    .map_err(|e| e.to_string())?
                    .try_into()
                    .map_err(|_| "bad validator key length".to_string())?;
                Ok(address::from_public_key(&key))
            })
            .collect::<Result<_, String>>()?;
        let validators = validator_addresses
            .try_into()
            .map_err(|_| "bad validator count".to_string())?;
        let mut state = MonetaryState::new(legacy_chain_id, genesis_ms, roles, validators)
            .map_err(|e| format!("invalid M-01 genesis: {e:?}"))?;
        let mut domain = b"SPIDER/M01/REHEARSAL-DOMAIN/V1\0".to_vec();
        codec::push_str(&mut domain, &state.state_root());
        codec::push_str(&mut domain, &original_set.hash());
        codec::push_bytes(&mut domain, verified_manifest_message);
        let chain_id = format!("{MAINNET_PREFIX}{}", codec::hex_hash(&domain));
        state
            .bind_rehearsal(chain_id.clone())
            .map_err(|e| format!("{e:?}"))?;
        let mut genesis = b"SPIDER/M01/REHEARSAL-GENESIS/V1\0".to_vec();
        codec::push_str(&mut genesis, &chain_id);
        codec::push_str(&mut genesis, &state.state_root());
        let tip = codec::hex_hash(&genesis);
        let set = ValidatorSet::new(chain_id, tip.clone(), original_set.members.clone())
            .map_err(|e| e.to_string())?;
        Ok(Self { state, set, tip })
    }
    pub fn state(&self) -> &MonetaryState {
        &self.state
    }
    pub fn validator_set(&self) -> &ValidatorSet {
        &self.set
    }
    pub fn tip(&self) -> &str {
        &self.tip
    }

    pub fn checkpoint(&self) -> ReplayCheckpoint {
        ReplayCheckpoint {
            chain_id: self.set.chain_id.clone(),
            genesis_hash: self.set.genesis_hash.clone(),
            height: self.state.height(),
            tip: self.tip.clone(),
            state_root: self.state.state_root(),
        }
    }

    /// Offline recovery from independently pinned final commitment. Any bad
    /// record or mismatch leaves the caller's original state untouched.
    pub fn replay_checked(
        &mut self,
        records: &[FinalityEvidence],
        trusted_max_ms: u64,
        expected: &ReplayCheckpoint,
    ) -> Result<(), String> {
        let start = self.checkpoint();
        if records.len() > 1024
            || expected.chain_id != start.chain_id
            || expected.genesis_hash != start.genesis_hash
            || start.height.checked_add(records.len() as u64) != Some(expected.height)
            || trusted_max_ms < self.state.timestamp_ms()
        {
            return Err("invalid rehearsal checkpoint scope or length".into());
        }
        let mut next = self.clone();
        for record in records {
            next.apply_evidence(record, trusted_max_ms)?;
        }
        if &next.checkpoint() != expected {
            return Err("rehearsal checkpoint commitment mismatch".into());
        }
        *self = next;
        Ok(())
    }

    /// Recompute state without mutating it; also usable before voting in a future adapter.
    pub fn verify_block(
        &self,
        block: &Block,
        trusted_max_ms: u64,
    ) -> Result<MonetaryState, String> {
        if block.transactions.len() > MAX_TXS
            || block.identity.is_some()
            || self.state.height().checked_add(1) != Some(block.height)
            || block.prev_hash != self.tip
            || block.timestamp_ms < self.state.timestamp_ms()
            || block.timestamp_ms > trusted_max_ms
            || block.timestamp_ms - self.state.timestamp_ms() > MAX_STEP_MS
        {
            return Err("invalid rehearsal height, parent, scope or time".into());
        }
        // Bound strings before hashing untrusted transfers.
        for tx in &block.transactions {
            let p = &tx.payload;
            if p.chain_id != self.set.chain_id
                || p.sender.len() > 90
                || p.recipient.len() > 90
                || p.asset_id != crate::SPD
                || tx.public_key.len() != 64
                || tx.signature.len() != 128
            {
                return Err("invalid rehearsal transaction encoding/domain".into());
            }
        }
        if block.transactions_root != transaction_root(&block.transactions)
            || block.state_root.len() != 64
            || block.hash.len() != 64
            || block.hash != block.calculate_hash()
        {
            return Err("invalid rehearsal block commitment".into());
        }
        let mut next = self.state.clone();
        next.apply_candidate(block.height, block.timestamp_ms, &block.transactions)
            .map_err(|e| format!("M-01 transition rejected: {e:?}"))?;
        if next.state_root() != block.state_root {
            return Err("M-01 state root mismatch".into());
        }
        Ok(next)
    }

    /// Independent pre-vote monetary validation; does not sign or commit.
    pub fn verify_proposal(
        &self,
        proposal: &SignedProposal,
        trusted_max_ms: u64,
    ) -> Result<MonetaryState, String> {
        if proposal.round != 0 {
            return Err("rehearsal supports round zero only".into());
        }
        let next = self.verify_block(&proposal.block, trusted_max_ms)?;
        proposal.verify(&self.set).map_err(|e| e.to_string())?;
        Ok(next)
    }

    /// Both signed quorums and exact monetary execution are mandatory.
    /// No live finality or persistent commit is provided by this method.
    pub fn apply_evidence(
        &mut self,
        evidence: &FinalityEvidence,
        trusted_max_ms: u64,
    ) -> Result<(), String> {
        // No view-change safety proof for this adapter; only round zero is allowed.
        if evidence.proposal.round != 0 || !evidence.view_changes.is_empty() {
            return Err("rehearsal supports round zero only".into());
        }
        let next = self.verify_proposal(&evidence.proposal, trusted_max_ms)?;
        evidence.verify_certificate(&self.set)?;
        self.tip = evidence.proposal.block.hash.clone();
        self.state = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bft_phase2::{Ballot, Phase2Quorum, Phase2Vote},
        bft_proposal::SignedProposal,
        consensus::{Validator, VoteStep},
        crypto,
        monetary_engine::expected_chain_id,
        tx::Transfer,
        BASE_TRANSFER_GAS, SPD,
    };
    use ed25519_dalek::SigningKey;
    use std::collections::BTreeMap;
    const START: u64 = 1_800_000_000_000;
    fn key(i: u8) -> SigningKey {
        SigningKey::from_bytes(&[i; 32])
    }
    fn addr(i: u8) -> String {
        address::from_public_key(&key(i).verifying_key().to_bytes())
    }
    fn model() -> (MonetaryReplay, BTreeMap<String, SigningKey>) {
        let roles = std::array::from_fn(|i| addr(i as u8 + 1));
        let legacy = expected_chain_id(START, &roles);
        let keys: BTreeMap<_, _> = (11..15)
            .map(|i| {
                let k = key(i);
                (hex::encode(k.verifying_key().to_bytes()), k)
            })
            .collect();
        let members = keys
            .keys()
            .map(|k| Validator {
                public_key: k.clone(),
                power: 1,
            })
            .collect();
        let set = ValidatorSet::new(legacy.clone(), "11".repeat(32), members).unwrap();
        (
            MonetaryReplay::new(legacy, START, roles, &set, b"disposable unit-test manifest")
                .unwrap(),
            keys,
        )
    }
    fn sign_block(
        m: &MonetaryReplay,
        keys: &BTreeMap<String, SigningKey>,
        block: Block,
    ) -> FinalityEvidence {
        sign_block_for_set(m.validator_set(), keys, block)
    }
    fn sign_block_for_set(
        set: &ValidatorSet,
        keys: &BTreeMap<String, SigningKey>,
        block: Block,
    ) -> FinalityEvidence {
        let height = block.height;
        let proposer = crate::bft_rounds::proposer(set, height, 0).unwrap();
        let common = |domain: &[u8]| {
            let mut b = domain.to_vec();
            codec::push_str(&mut b, &set.chain_id);
            codec::push_str(&mut b, &set.genesis_hash);
            codec::push_str(&mut b, &set.hash());
            codec::push_u64(&mut b, height);
            codec::push_u64(&mut b, 0);
            b
        };
        let mut preimage = common(b"SPIDER/BFT/PROPOSAL/V1\0");
        codec::push_str(&mut preimage, &proposer);
        codec::push_str(&mut preimage, &block.hash);
        let signature = hex::encode(crypto::sign(&keys[&proposer], &preimage));
        let quorum = |step: VoteStep, code: u8| Phase2Quorum {
            votes: keys
                .iter()
                .take(3)
                .map(|(signer, key)| {
                    let mut preimage = common(b"SPIDER/BFT/PHASE2/VOTE/V1\0");
                    codec::push_u8(&mut preimage, code);
                    codec::push_u8(&mut preimage, 1);
                    codec::push_str(&mut preimage, &block.hash);
                    codec::push_str(&mut preimage, signer);
                    Phase2Vote {
                        chain_id: set.chain_id.clone(),
                        genesis_hash: set.genesis_hash.clone(),
                        validator_set_hash: set.hash(),
                        height,
                        round: 0,
                        step,
                        target: Ballot::Block(block.hash.clone()),
                        signer: signer.clone(),
                        signature: hex::encode(crypto::sign(key, &preimage)),
                    }
                })
                .collect(),
        };
        let prevotes = quorum(VoteStep::Prevote, 1);
        let precommits = quorum(VoteStep::Precommit, 2);
        FinalityEvidence {
            proposal: SignedProposal {
                chain_id: set.chain_id.clone(),
                genesis_hash: set.genesis_hash.clone(),
                validator_set_hash: set.hash(),
                height,
                round: 0,
                proposer,
                block,
                signature,
            },
            prevotes,
            precommits,
            view_changes: vec![],
        }
    }
    fn next_block(m: &MonetaryReplay, transactions: Vec<crate::tx::SignedTransfer>) -> Block {
        let height = m.state().height() + 1;
        let timestamp_ms = m.state().timestamp_ms() + 1000;
        let mut next = m.state().clone();
        next.apply_candidate(height, timestamp_ms, &transactions)
            .unwrap();
        let mut b = Block {
            height,
            prev_hash: m.tip().to_owned(),
            timestamp_ms,
            transactions_root: transaction_root(&transactions),
            transactions,
            state_root: next.state_root(),
            hash: String::new(),
            identity: None,
        };
        b.hash = b.calculate_hash();
        b
    }
    #[test]
    fn signed_multiheight_recovery_is_atomic_and_pinned() {
        let (mut m, keys) = model();
        let genesis = m.checkpoint();
        let transfer = Transfer {
            chain_id: m.state().chain_id().to_owned(),
            sender: addr(1),
            recipient: addr(20),
            asset_id: SPD.to_owned(),
            amount: 100,
            nonce: 0,
            gas_limit: BASE_TRANSFER_GAS,
            max_fee_per_gas: 1,
            expiry_height: 10,
        }
        .sign(&key(1));
        let a = sign_block(&m, &keys, next_block(&m, vec![transfer]));
        let mut reference = m.clone();
        reference.apply_evidence(&a, START + 3000).unwrap();
        let b = sign_block(&reference, &keys, next_block(&reference, vec![]));
        reference.apply_evidence(&b, START + 3000).unwrap();
        let expected = reference.checkpoint();
        assert_eq!(expected.height, 2);
        assert_eq!(reference.state().balance(&addr(20)), 100);
        assert_eq!(reference.state().nonce(&addr(1)), 1);
        assert!(m
            .replay_checked(&[a.clone()], START + 3000, &expected)
            .is_err());
        assert_eq!(m.checkpoint(), genesis);
        let mut invalid = b.clone();
        invalid.precommits.votes.pop();
        assert!(m
            .replay_checked(&[a.clone(), invalid], START + 3000, &expected)
            .is_err());
        assert_eq!(m.checkpoint(), genesis);
        let mut wrong_pin = expected.clone();
        wrong_pin.state_root = "00".repeat(32);
        assert!(m
            .replay_checked(&[a.clone(), b.clone()], START + 3000, &wrong_pin)
            .is_err());
        assert_eq!(m.checkpoint(), genesis);
        m.replay_checked(&[a, b], START + 3000, &expected).unwrap();
        assert_eq!(m.checkpoint(), expected);
        assert_eq!(m.state().issued(), crate::monetary_policy::GENESIS_SUPPLY);
    }
    #[test]
    fn block16_funded_genesis_bonds_and_certified_transfers() {
        use crate::monetary_policy as policy;
        use crate::secured_replay::{
            GenesisFunding, SecuredEvidence, SecuredReplay, SecurityBatch,
        };
        use crate::security_rehearsal::DraftPolicy;
        let roles = std::array::from_fn(|i| addr(i as u8 + 1));
        let legacy = expected_chain_id(START, &roles);
        let (_, keys) = model();
        let members = keys
            .keys()
            .map(|k| Validator {
                public_key: k.clone(),
                power: 1,
            })
            .collect();
        let set = ValidatorSet::new(legacy.clone(), "11".repeat(32), members).unwrap();
        let bond = 1_000_000_000_000_000;
        let unlock = 10_000_000_000_000_000;
        let draft = DraftPolicy {
            minimum_bond: bond,
            unbond_blocks: 3,
            slash_bps: 500,
            treasury_threshold: 3,
            treasury_signers: (21..26)
                .map(|i| hex::encode(key(i).verifying_key().to_bytes()))
                .collect(),
        };
        let build = |funding| {
            SecuredReplay::new_funded_rehearsal(
                legacy.clone(),
                START,
                roles.clone(),
                &set,
                b"block16 disposable fixture",
                draft.clone(),
                funding,
            )
        };
        let plan = GenesisFunding {
            community_unlock_atomic: unlock,
            bond_per_validator_atomic: bond,
        };
        let mut m = build(plan).unwrap();
        let pin = m.checkpoint();
        let mut other = build(GenesisFunding {
            community_unlock_atomic: unlock + 1,
            ..plan
        })
        .unwrap();
        assert_ne!(pin.chain_id, other.checkpoint().chain_id);
        assert_ne!(pin.genesis_hash, other.checkpoint().genesis_hash);
        assert_eq!(pin, build(plan).unwrap().checkpoint());
        assert!(build(GenesisFunding {
            bond_per_validator_atomic: bond - 1,
            ..plan
        })
        .is_err());
        assert!(build(GenesisFunding {
            community_unlock_atomic: 4 * bond - 1,
            ..plan
        })
        .is_err());
        let old = SecuredReplay::new(
            legacy.clone(),
            START,
            roles.clone(),
            &set,
            b"block16 disposable fixture",
            draft.clone(),
        )
        .unwrap();
        assert_ne!(pin.chain_id, old.checkpoint().chain_id);
        assert_eq!(m.state().money().issued(), policy::GENESIS_SUPPLY);
        assert_eq!(m.state().money().spendable(&addr(1)), unlock - 4 * bond);
        assert_eq!(m.state().money().spendable(&addr(4)), 0);
        for signer in keys.keys() {
            assert!(m.state().eligible(signer));
            assert_eq!(m.state().bonded(signer), bond);
        }
        let transfer = |from, amount| {
            Transfer {
                chain_id: pin.chain_id.clone(),
                sender: addr(from),
                recipient: addr(20),
                asset_id: SPD.into(),
                amount,
                nonce: 0,
                gas_limit: BASE_TRANSFER_GAS,
                max_fee_per_gas: 1,
                expiry_height: 10,
            }
            .sign(&key(from))
        };
        let now = START + 1000;
        let batch = SecurityBatch {
            approvals: vec![vec![]],
            ..Default::default()
        };
        assert!(m
            .candidate(now, vec![transfer(11, 1)], &batch, now)
            .is_err());
        assert!(m.candidate(now, vec![transfer(4, 1)], &batch, now).is_err());
        let block = m
            .candidate(now, vec![transfer(1, 100)], &batch, now)
            .unwrap();
        let evidence = SecuredEvidence {
            certificate: sign_block_for_set(m.validator_set(), &keys, block),
            security: batch,
        };
        let other_pin = other.checkpoint();
        assert!(other.commit(&evidence, now).is_err());
        assert_eq!(other.checkpoint(), other_pin);
        m.commit(&evidence, now).unwrap();
        assert_eq!(m.state().money().balance(&addr(20)), 100);
        assert_eq!(m.state().money().issued(), policy::GENESIS_SUPPLY);
        assert_eq!(m.state().money().reward_pool(), 0);
        let final_pin = m.checkpoint();
        assert!(m.commit(&evidence, now).is_err());
        assert_eq!(m.checkpoint(), final_pin);
    }
    #[test]
    fn block16_signed_timed_genesis_and_treasury_recovery() {
        use crate::secured_replay::{
            GenesisFunding, SecuredEvidence, SecuredReplay, SecurityBatch,
        };
        use crate::security_rehearsal::{Approval, DraftPolicy, TimedTerms, TreasuryRotation};
        assert_eq!(
            serde_json::to_string(&SecurityBatch::default()).unwrap(),
            r#"{"approvals":[],"offences":[],"commands":[]}"#
        );
        let roles = std::array::from_fn(|i| addr(i as u8 + 1));
        let legacy = expected_chain_id(START, &roles);
        let (_, keys) = model();
        let members = keys
            .keys()
            .map(|k| Validator {
                public_key: k.clone(),
                power: 1,
            })
            .collect();
        let set = ValidatorSet::new(legacy.clone(), "11".repeat(32), members).unwrap();
        let pk = |i| hex::encode(key(i).verifying_key().to_bytes());
        let bond = 1_000_000_000_000_000;
        let funding = GenesisFunding {
            community_unlock_atomic: 10 * bond,
            bond_per_validator_atomic: bond,
        };
        let draft = DraftPolicy {
            minimum_bond: bond,
            unbond_blocks: 3,
            slash_bps: 500,
            treasury_threshold: 3,
            treasury_signers: (21..26).map(pk).collect(),
        };
        let terms = TimedTerms {
            unbond_ms: 6000,
            evidence_ms: 3000,
            treasury_recovery_ms: 2000,
            liquidity_key: key(40).verifying_key().to_bytes(),
        };
        let (pin, message) = SecuredReplay::preview_signed_funding(
            legacy.clone(),
            START,
            roles.clone(),
            &set,
            b"timed candidate fixture",
            draft.clone(),
            funding,
            terms,
        )
        .unwrap();
        let sign = |i, msg: &[u8]| Approval {
            signer: pk(i),
            signature: hex::encode(crypto::sign(&key(i), msg)),
        };
        let approvals: Vec<_> = (1..7)
            .chain(11..15)
            .chain(21..26)
            .chain(std::iter::once(40))
            .map(|i| sign(i, &message))
            .collect();
        let build = |terms, approvals: &[Approval]| {
            SecuredReplay::new_signed_funding(
                legacy.clone(),
                START,
                roles.clone(),
                &set,
                b"timed candidate fixture",
                draft.clone(),
                funding,
                terms,
                approvals,
            )
        };
        assert!(build(terms, &approvals[..15]).is_err());
        assert!(build(
            TimedTerms {
                treasury_recovery_ms: 2001,
                ..terms
            },
            &approvals
        )
        .is_err());
        let mut duplicate = approvals.clone();
        duplicate[0] = duplicate[1].clone();
        assert!(build(terms, &duplicate).is_err());
        let mut m = build(terms, &approvals).unwrap();
        assert_eq!(pin, m.checkpoint());
        assert_eq!(m.state().money().spendable(&addr(40)), 6 * bond);
        assert_eq!(m.state().money().spendable(&addr(1)), 0);
        let mut new_signers: Vec<_> = (31..36).map(pk).collect();
        new_signers.sort();
        let mut plan = TreasuryRotation {
            nonce: 0,
            height: 1,
            new_owner: pk(30),
            new_signers,
            new_threshold: 3,
            approvals: vec![],
            possession: vec![],
        };
        let message = m.state().treasury_rotation_message(&plan).unwrap();
        plan.approvals = (21..24).map(|i| sign(i, &message)).collect();
        plan.possession = (30..36).map(|i| sign(i, &message)).collect();
        let mut forged = plan.clone();
        forged.new_threshold = 4;
        let wrong = SecurityBatch {
            treasury_rotation: Some(forged),
            ..Default::default()
        };
        assert!(m
            .candidate(START + 1000, vec![], &wrong, START + 1000)
            .is_err());
        let mut short = plan.clone();
        short.approvals.pop();
        let wrong = SecurityBatch {
            treasury_rotation: Some(short),
            ..Default::default()
        };
        assert!(m
            .candidate(START + 1000, vec![], &wrong, START + 1000)
            .is_err());
        assert_eq!(m.checkpoint(), pin);
        let batch = SecurityBatch {
            treasury_rotation: Some(plan),
            ..Default::default()
        };
        let old_balance = m.state().money().balance(&addr(2));
        let mut receipt = None;
        for (now, mut sidecar) in [
            (START + 1000, batch),
            (START + 2000, SecurityBatch::default()),
            (START + 3000, SecurityBatch::default()),
        ] {
            sidecar.reward_receipt = receipt.clone();
            if now > START + 1000 {
                assert!(m
                    .candidate(now, vec![], &SecurityBatch::default(), now)
                    .is_err());
                let mut wrong = sidecar.clone();
                if let Some(proof) = &mut wrong.reward_receipt {
                    proof.votes[0].signature = "00".repeat(64);
                }
                assert!(m.candidate(now, vec![], &wrong, now).is_err());
            }
            let block = m.candidate(now, vec![], &sidecar, now).unwrap();
            let record = SecuredEvidence {
                certificate: sign_block_for_set(m.validator_set(), &keys, block),
                security: sidecar,
            };
            receipt = Some(record.certificate.precommits.clone());
            m.commit(&record, now).unwrap();
            if now < START + 3000 {
                assert_eq!(m.state().money().balance(&addr(30)), 0);
                let tx = Transfer {
                    chain_id: pin.chain_id.clone(),
                    sender: addr(40),
                    recipient: addr(30),
                    asset_id: SPD.into(),
                    amount: 1,
                    nonce: 0,
                    gas_limit: BASE_TRANSFER_GAS,
                    max_fee_per_gas: 1,
                    expiry_height: 10,
                }
                .sign(&key(40));
                let batch = SecurityBatch {
                    approvals: vec![vec![]],
                    reward_receipt: receipt.clone(),
                    ..Default::default()
                };
                assert!(m.candidate(now + 1, vec![tx], &batch, now + 1).is_err());
            }
        }
        assert_eq!(m.state().money().balance(&addr(2)), 0);
        assert_eq!(m.state().money().balance(&addr(30)), old_balance);
        assert_eq!(
            m.state().money().issued(),
            crate::monetary_policy::GENESIS_SUPPLY
        );
        let transfer = Transfer {
            chain_id: pin.chain_id,
            sender: addr(30),
            recipient: addr(20),
            asset_id: SPD.into(),
            amount: 1,
            nonce: 0,
            gas_limit: BASE_TRANSFER_GAS,
            max_fee_per_gas: 1,
            expiry_height: 10,
        }
        .sign(&key(30));
        let message = m.state().treasury_message(&transfer);
        let stale = SecurityBatch {
            approvals: vec![(21..24).map(|i| sign(i, &message)).collect()],
            reward_receipt: receipt.clone(),
            ..Default::default()
        };
        assert!(m
            .candidate(START + 4000, vec![transfer.clone()], &stale, START + 4000)
            .is_err());
        let correct = SecurityBatch {
            approvals: vec![(31..34).map(|i| sign(i, &message)).collect()],
            reward_receipt: receipt,
            ..Default::default()
        };
        assert!(m
            .candidate(START + 4000, vec![transfer], &correct, START + 4000)
            .is_ok());
    }
    #[test]
    fn combined_security_certificate_rejects_missing_approvals_and_short_quorum() {
        use crate::secured_replay::{SecuredEvidence, SecuredReplay, SecurityBatch};
        use crate::security_rehearsal::{Approval, DraftPolicy};
        let roles = std::array::from_fn(|i| addr(i as u8 + 1));
        let legacy = expected_chain_id(START, &roles);
        let (_, keys) = model();
        let members = keys
            .keys()
            .map(|k| Validator {
                public_key: k.clone(),
                power: 1,
            })
            .collect();
        let set = ValidatorSet::new(legacy.clone(), "11".repeat(32), members).unwrap();
        let policy = DraftPolicy {
            minimum_bond: 100_000,
            unbond_blocks: 3,
            slash_bps: 2500,
            treasury_threshold: 2,
            treasury_signers: (21..24)
                .map(|i| hex::encode(key(i).verifying_key().to_bytes()))
                .collect(),
        };
        let mut m =
            SecuredReplay::new(legacy, START, roles, &set, b"test manifest only", policy).unwrap();
        let now = START + 1000;
        let tx = Transfer {
            chain_id: m.validator_set().chain_id.clone(),
            sender: addr(2),
            recipient: addr(20),
            asset_id: SPD.into(),
            amount: 100,
            nonce: 0,
            gas_limit: BASE_TRANSFER_GAS,
            max_fee_per_gas: 1,
            expiry_height: 10,
        }
        .sign(&key(2));
        assert!(m
            .candidate(
                now,
                vec![tx.clone()],
                &SecurityBatch {
                    approvals: vec![vec![]],
                    ..Default::default()
                },
                now
            )
            .is_err());
        let message = m.state().treasury_message(&tx);
        let approvals = (21..23)
            .map(|i| Approval {
                signer: hex::encode(key(i).verifying_key().to_bytes()),
                signature: hex::encode(crypto::sign(&key(i), &message)),
            })
            .collect();
        let batch = SecurityBatch {
            approvals: vec![approvals],
            ..Default::default()
        };
        let block = m.candidate(now, vec![tx], &batch, now).unwrap();
        let evidence = SecuredEvidence {
            certificate: sign_block_for_set(m.validator_set(), &keys, block),
            security: batch,
        };
        let initial = m.checkpoint();
        m.check_proposal(&evidence.certificate.proposal, &evidence.security, now)
            .unwrap();
        let mut altered = evidence.clone();
        altered.security.approvals[0].reverse();
        assert!(m.commit(&altered, now).is_err());
        let mut short = evidence.clone();
        short.certificate.precommits.votes.pop();
        assert!(m.commit(&short, now).is_err());
        assert_eq!(m.checkpoint(), initial);
        m.commit(&evidence, now).unwrap();
        assert_eq!(m.state().money().balance(&addr(20)), 100);
        assert!(m.commit(&evidence, now).is_err());
    }
    #[test]
    fn journal_durable_reopen_and_fail_closed() {
        use crate::monetary_journal::MonetaryJournal;
        use std::{
            fs,
            time::{SystemTime, UNIX_EPOCH},
        };
        let (m, keys) = model();
        let genesis = m.checkpoint();
        let path = std::env::temp_dir().join(format!(
            "m01-journal-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        let mut journal = MonetaryJournal::open(&path, m.clone(), START + 3000, &genesis).unwrap();
        assert!(MonetaryJournal::open(&path, m.clone(), START + 3000, &genesis).is_err());
        let a = sign_block(&m, &keys, next_block(&m, vec![]));
        journal.check_proposal(&a.proposal, START + 3000).unwrap();
        let mut bad = a.clone();
        bad.precommits.votes.pop();
        assert!(journal.commit(&bad, START + 3000).is_err());
        assert_eq!(journal.checkpoint().unwrap(), genesis);
        let pin = journal.commit(&a, START + 3000).unwrap();
        assert_eq!(pin.height, 1);
        assert!(journal.commit(&a, START + 3000).is_err());
        drop(journal);
        assert!(MonetaryJournal::open(&path, m.clone(), START + 3000, &genesis).is_err());
        let recovered = MonetaryJournal::open(&path, m.clone(), START + 3000, &pin).unwrap();
        assert_eq!(recovered.checkpoint().unwrap(), pin);
        drop(recovered);
        fs::write(path.join("PENDING"), b"partial").unwrap();
        assert!(MonetaryJournal::open(&path, m.clone(), START + 3000, &pin).is_err());
        fs::remove_file(path.join("PENDING")).unwrap();
        fs::remove_file(path.join("00000000000000000001.json")).unwrap();
        assert!(MonetaryJournal::open(&path, m, START + 3000, &pin).is_err());
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn secured_reactor_durable_votes_and_certified_recovery() {
        use crate::secured_reactor::SecuredReactor;
        use crate::secured_replay::{SecuredEvidence, SecuredReplay, SecurityBatch};
        use crate::security_rehearsal::DraftPolicy;
        use std::{
            fs,
            time::{SystemTime, UNIX_EPOCH},
        };
        let roles = std::array::from_fn(|i| addr(i as u8 + 1));
        let legacy = expected_chain_id(START, &roles);
        let (_, keys) = model();
        let members = keys
            .keys()
            .map(|k| Validator {
                public_key: k.clone(),
                power: 1,
            })
            .collect();
        let set = ValidatorSet::new(legacy.clone(), "11".repeat(32), members).unwrap();
        let policy = DraftPolicy {
            minimum_bond: 100_000,
            unbond_blocks: 3,
            slash_bps: 2500,
            treasury_threshold: 2,
            treasury_signers: (21..24)
                .map(|i| hex::encode(key(i).verifying_key().to_bytes()))
                .collect(),
        };
        let genesis = SecuredReplay::new(
            legacy,
            START,
            roles,
            &set,
            b"durable rehearsal test manifest",
            policy,
        )
        .unwrap();
        let initial = genesis.checkpoint();
        let root = std::env::temp_dir().join(format!(
            "secured-reactor-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let paths: Vec<_> = (0..4).map(|i| root.join(i.to_string())).collect();
        let keys: Vec<_> = genesis
            .validator_set()
            .members
            .iter()
            .map(|v| keys[&v.public_key].to_bytes())
            .collect();
        let now = START + 3000;
        let mut nodes: Vec<_> = paths
            .iter()
            .zip(&keys)
            .map(|(path, k)| {
                SecuredReactor::initialize(path, genesis.clone(), SigningKey::from_bytes(k), now)
                    .unwrap()
            })
            .collect();
        assert!(SecuredReactor::open(
            &paths[0],
            genesis.clone(),
            SigningKey::from_bytes(&keys[0]),
            now,
            &initial
        )
        .is_err());
        let tx = Transfer {
            chain_id: genesis.validator_set().chain_id.clone(),
            sender: addr(1),
            recipient: addr(20),
            asset_id: SPD.into(),
            amount: 100,
            nonce: 0,
            gas_limit: BASE_TRANSFER_GAS,
            max_fee_per_gas: 1,
            expiry_height: 10,
        }
        .sign(&key(1));
        let candidate = nodes[0]
            .propose(
                START + 1000,
                vec![tx],
                SecurityBatch {
                    approvals: vec![vec![]],
                    ..Default::default()
                },
                now,
            )
            .unwrap();
        let mut tampered = candidate.clone();
        tampered.security.approvals.clear();
        assert!(nodes[1].prevote(&tampered, now).is_err());
        let prevotes = Phase2Quorum {
            votes: nodes
                .iter_mut()
                .take(3)
                .map(|n| n.prevote(&candidate, now).unwrap())
                .collect(),
        };
        // Restart after prevote, before precommit, recovering exactly the same vote.
        let first = nodes.remove(0);
        drop(first);
        let mut reopened = SecuredReactor::open(
            &paths[0],
            genesis.clone(),
            SigningKey::from_bytes(&keys[0]),
            now,
            &initial,
        )
        .unwrap();
        let (pv, pc) = reopened.recover_votes(now).unwrap();
        assert_eq!(pv, Some(prevotes.votes[0].clone()));
        assert!(pc.is_none());
        nodes.insert(0, reopened);
        let mut short = prevotes.clone();
        short.votes.pop();
        assert!(nodes[0].precommit(&candidate, &short, now).is_err());
        let precommits = Phase2Quorum {
            votes: nodes
                .iter_mut()
                .take(3)
                .map(|n| n.precommit(&candidate, &prevotes, now).unwrap())
                .collect(),
        };
        let first = nodes.remove(0);
        drop(first);
        let mut reopened = SecuredReactor::open(
            &paths[0],
            genesis.clone(),
            SigningKey::from_bytes(&keys[0]),
            now,
            &initial,
        )
        .unwrap();
        assert_eq!(
            reopened.recover_votes(now).unwrap().1,
            Some(precommits.votes[0].clone())
        );
        nodes.insert(0, reopened);
        let evidence = SecuredEvidence {
            certificate: FinalityEvidence {
                proposal: candidate.proposal,
                prevotes,
                precommits,
                view_changes: vec![],
            },
            security: candidate.security,
        };
        let mut invalid = evidence.clone();
        invalid.certificate.precommits.votes.pop();
        assert!(nodes[0].finalize(&invalid, now).is_err());
        assert_eq!(nodes[0].checkpoint().unwrap(), initial);
        let pin = nodes[0].finalize(&evidence, now).unwrap();
        for node in nodes.iter_mut().skip(1) {
            assert_eq!(node.finalize(&evidence, now).unwrap(), pin);
        }
        // The next leader is member 1. Deliver the second candidate, votes and
        // finality certificate over real loopback TCP, including one absent voter.
        use crate::secured_reactor::round_zero::{self, Reply, Request, Round};
        use std::net::TcpListener;
        fn exchange(node: &mut SecuredReactor, message: &Request, now: u64) -> Reply {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            std::thread::scope(|scope| {
                let server = scope.spawn(move || {
                    let (stream, _) = listener.accept().unwrap();
                    round_zero::serve(node, stream, now).unwrap();
                });
                let reply = round_zero::request(address, message).unwrap();
                server.join().unwrap();
                reply
            })
        }
        let next = nodes[1]
            .propose(START + 2000, vec![], SecurityBatch::default(), now)
            .unwrap();
        let mut round = Round::new(&nodes[1], next.clone(), now).unwrap();
        let request = Request::Prevote(Box::new(next.clone()));
        for (i, node) in nodes.iter_mut().take(3).enumerate() {
            let Reply::Vote(vote) = exchange(node, &request, now) else {
                panic!("expected prevote");
            };
            assert!(round.record((*vote).clone()).unwrap());
            assert!(!round.record((*vote).clone()).unwrap());
            let mut wrong = (*vote).clone();
            wrong.round = 1;
            assert!(round.record(wrong).is_err());
            let mut wrong = (*vote).clone();
            wrong.genesis_hash = "00".repeat(32);
            assert!(round.record(wrong).is_err());
            let mut wrong = (*vote).clone();
            wrong.signature = "00".repeat(64);
            assert!(round.record(wrong).is_err());
            if i < 2 {
                assert!(round.quorum(VoteStep::Prevote).unwrap().is_none());
            }
        }
        assert!(round.certificate().unwrap().is_none());
        let prevotes = round.quorum(VoteStep::Prevote).unwrap().unwrap();
        let request = Request::Precommit {
            candidate: Box::new(next),
            prevotes,
        };
        for node in nodes.iter_mut().take(3) {
            let Reply::Vote(vote) = exchange(node, &request, now) else {
                panic!("expected precommit");
            };
            assert!(round.record(*vote).unwrap());
        }
        let second = round.certificate().unwrap().unwrap();
        let final_pin = nodes[0].finalize(&second, now).unwrap();
        assert_eq!(final_pin.height, 2);
        let request = Request::Finalize(Box::new(second));
        for node in nodes.iter_mut().skip(1) {
            let Reply::Checkpoint(checkpoint) = exchange(node, &request, now) else {
                panic!("expected checkpoint");
            };
            assert_eq!(*checkpoint, final_pin);
            assert_eq!(node.checkpoint().unwrap(), final_pin);
        }
        assert!(round_zero::request("192.0.2.1:1".parse().unwrap(), &request).is_err());
        drop(nodes);
        // Crash before publication: the complete pending evidence is recovered only with the trusted pin.
        let journal = paths[0].join("journal");
        let second_file = journal.join("00000000000000000002.json");
        fs::rename(&second_file, journal.join("PENDING")).unwrap();
        assert!(SecuredReactor::open(
            &paths[0],
            genesis.clone(),
            SigningKey::from_bytes(&keys[0]),
            now,
            &pin
        )
        .is_err());
        let recovered = SecuredReactor::open(
            &paths[0],
            genesis.clone(),
            SigningKey::from_bytes(&keys[0]),
            now,
            &final_pin,
        )
        .unwrap();
        assert_eq!(recovered.checkpoint().unwrap(), final_pin);
        assert!(second_file.is_file());
        assert!(!journal.join("PENDING").exists());
        drop(recovered);
        // Crash after hard-link publication, before removing PENDING.
        fs::hard_link(&second_file, journal.join("PENDING")).unwrap();
        drop(
            SecuredReactor::open(
                &paths[0],
                genesis.clone(),
                SigningKey::from_bytes(&keys[0]),
                now,
                &final_pin,
            )
            .unwrap(),
        );
        assert!(!journal.join("PENDING").exists());
        fs::write(journal.join("PENDING"), b"partial").unwrap();
        assert!(SecuredReactor::open(
            &paths[0],
            genesis.clone(),
            SigningKey::from_bytes(&keys[0]),
            now,
            &final_pin
        )
        .is_err());
        fs::remove_file(journal.join("PENDING")).unwrap();
        fs::remove_file(&second_file).unwrap();
        assert!(SecuredReactor::open(
            &paths[0],
            genesis.clone(),
            SigningKey::from_bytes(&keys[0]),
            now,
            &final_pin
        )
        .is_err());
        // Missing signer metadata never silently initializes a new signer on reopen.
        fs::remove_file(paths[1].join("signer/identity.json")).unwrap();
        assert!(SecuredReactor::open(
            &paths[1],
            genesis,
            SigningKey::from_bytes(&keys[1]),
            now,
            &final_pin
        )
        .is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn secured_missing_leader_timeout_recovery_and_pinned_catchup() {
        use crate::consensus::TimeoutCertificate;
        use crate::secured_reactor::{
            round_zero::{self, Round, TimeoutRound},
            SecuredReactor,
        };
        use crate::secured_replay::{SecuredReplay, SecurityBatch};
        use crate::security_rehearsal::DraftPolicy;
        use std::{
            fs,
            net::TcpListener,
            time::{SystemTime, UNIX_EPOCH},
        };
        let roles = std::array::from_fn(|i| addr(i as u8 + 1));
        let legacy = expected_chain_id(START, &roles);
        let (_, keys) = model();
        let members = keys
            .keys()
            .map(|k| Validator {
                public_key: k.clone(),
                power: 1,
            })
            .collect();
        let set = ValidatorSet::new(legacy.clone(), "11".repeat(32), members).unwrap();
        let policy = DraftPolicy {
            minimum_bond: 100_000,
            unbond_blocks: 3,
            slash_bps: 2500,
            treasury_threshold: 2,
            treasury_signers: (21..24)
                .map(|i| hex::encode(key(i).verifying_key().to_bytes()))
                .collect(),
        };
        let genesis = SecuredReplay::new(
            legacy,
            START,
            roles,
            &set,
            b"disposable timeout test manifest",
            policy,
        )
        .unwrap();
        let initial = genesis.checkpoint();
        let root = std::env::temp_dir().join(format!(
            "secured-round-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let paths: Vec<_> = (0..4).map(|i| root.join(i.to_string())).collect();
        let keys: Vec<_> = genesis
            .validator_set()
            .members
            .iter()
            .map(|v| keys[&v.public_key].to_bytes())
            .collect();
        let now = START + 3000;
        let mut nodes: Vec<_> = paths
            .iter()
            .zip(&keys)
            .map(|(path, k)| {
                SecuredReactor::initialize(path, genesis.clone(), SigningKey::from_bytes(k), now)
                    .unwrap()
            })
            .collect();
        // A delayed leader's candidate is not voted on by the three timeout voters.
        let old = nodes[0]
            .propose(START + 1000, vec![], SecurityBatch::default(), now)
            .unwrap();
        let votes: Vec<_> = nodes
            .iter_mut()
            .skip(1)
            .map(|n| n.timeout(0).unwrap())
            .collect();
        assert!(nodes[2].prevote(&old, now).is_err());
        drop(nodes.remove(2));
        let mut reopened = SecuredReactor::open(
            &paths[2],
            genesis.clone(),
            SigningKey::from_bytes(&keys[2]),
            now,
            &initial,
        )
        .unwrap();
        assert_eq!(reopened.timeout(0).unwrap(), votes[1]);
        nodes.insert(2, reopened);
        let mut bad = TimeoutCertificate {
            votes: votes[..2].to_vec(),
        };
        assert!(nodes[1].enter_round(&[bad.clone()]).is_err());
        bad.votes.push(votes[0].clone());
        assert!(nodes[1].enter_round(&[bad]).is_err());
        assert_eq!(nodes[1].current_round().unwrap(), 0);
        let mut timeouts = TimeoutRound::new(&nodes[1]).unwrap();
        for vote in &votes[..2] {
            assert!(timeouts.record(vote.clone()).unwrap());
        }
        assert!(timeouts.certificate().unwrap().is_none());
        assert!(!timeouts.record(votes[0].clone()).unwrap());
        let mut forged = votes[2].clone();
        forged.signature = "00".repeat(64);
        assert!(timeouts.record(forged).is_err());
        assert!(timeouts.record(votes[2].clone()).unwrap());
        let proof = timeouts.certificate().unwrap().unwrap();
        nodes[1].enter_round(std::slice::from_ref(&proof)).unwrap();
        drop(nodes.remove(1));
        let reopened = SecuredReactor::open(
            &paths[1],
            genesis.clone(),
            SigningKey::from_bytes(&keys[1]),
            now,
            &initial,
        )
        .unwrap();
        assert_eq!(reopened.current_round().unwrap(), 1);
        nodes.insert(1, reopened);
        let candidate = nodes[1]
            .propose(START + 2000, vec![], SecurityBatch::default(), now)
            .unwrap();
        assert_eq!(candidate.proposal.round, 1);
        assert_ne!(candidate.proposal.block.hash, old.proposal.block.hash);
        let mut missing = candidate.clone();
        missing.view_changes.clear();
        assert!(nodes[2].prevote(&missing, now).is_err());
        assert!(nodes[1].prevote(&old, now).is_err());
        let mut collector = Round::new(&nodes[1], candidate.clone(), now).unwrap();
        for node in nodes.iter_mut().skip(1) {
            collector
                .record(node.prevote(&candidate, now).unwrap())
                .unwrap();
        }
        assert!(nodes[1].timeout(1).is_err());
        let pv = collector.quorum(VoteStep::Prevote).unwrap().unwrap();
        for node in nodes.iter_mut().skip(1) {
            collector
                .record(node.precommit(&candidate, &pv, now).unwrap())
                .unwrap();
        }
        drop(nodes.remove(3));
        let mut reopened = SecuredReactor::open(
            &paths[3],
            genesis.clone(),
            SigningKey::from_bytes(&keys[3]),
            now,
            &initial,
        )
        .unwrap();
        assert_eq!(reopened.current_round().unwrap(), 1);
        assert!(reopened.recover_votes(now).unwrap().1.is_some());
        nodes.push(reopened);
        let evidence = collector.certificate().unwrap().unwrap();
        let mut invalid = evidence.clone();
        invalid.certificate.view_changes.clear();
        assert!(nodes[0].finalize(&invalid, now).is_err());
        let pin = nodes[1].finalize(&evidence, now).unwrap();
        for node in nodes.iter_mut().skip(2) {
            assert_eq!(node.finalize(&evidence, now).unwrap(), pin);
        }
        let mut wrong_pin = pin.clone();
        wrong_pin.state_root = "00".repeat(32);
        assert!(nodes[0]
            .catch_up(std::slice::from_ref(&evidence), &wrong_pin, now)
            .is_err());
        assert_eq!(nodes[0].checkpoint().unwrap(), initial);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (lagging, peers) = nodes.split_at_mut(1);
        std::thread::scope(|scope| {
            let peer = &mut peers[0];
            let server = scope.spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                round_zero::serve(peer, stream, now).unwrap();
            });
            assert_eq!(
                round_zero::synchronize(&mut lagging[0], address, &pin, now).unwrap(),
                pin
            );
            server.join().unwrap();
        });
        assert!(nodes.iter().all(|n| n.checkpoint().unwrap() == pin));
        assert!(nodes.iter().all(|n| n.current_round().unwrap() == 0));
        drop(nodes);
        let reopened = SecuredReactor::open(
            &paths[3],
            genesis,
            SigningKey::from_bytes(&keys[3]),
            now,
            &pin,
        )
        .unwrap();
        assert_eq!(reopened.checkpoint().unwrap(), pin);
        drop(reopened);
        fs::remove_dir_all(root).unwrap();
    }

    // Block 15: fixed disposable keys, separate processes and private directories.
    // These are tests, not a daemon or an interface for production keys.
    fn block15_fixture() -> (crate::secured_replay::SecuredReplay, Vec<[u8; 32]>) {
        use crate::secured_replay::SecuredReplay;
        use crate::security_rehearsal::DraftPolicy;
        let roles = std::array::from_fn(|i| addr(i as u8 + 1));
        let legacy = expected_chain_id(START, &roles);
        let (_, keys) = model();
        let members = keys
            .keys()
            .map(|k| Validator {
                public_key: k.clone(),
                power: 1,
            })
            .collect();
        let set = ValidatorSet::new(legacy.clone(), "11".repeat(32), members).unwrap();
        let policy = DraftPolicy {
            minimum_bond: 100_000,
            unbond_blocks: 3,
            slash_bps: 2500,
            treasury_threshold: 2,
            treasury_signers: (21..24)
                .map(|i| hex::encode(key(i).verifying_key().to_bytes()))
                .collect(),
        };
        let genesis = SecuredReplay::new(
            legacy,
            START,
            roles,
            &set,
            b"block15 disposable process fixture",
            policy,
        )
        .unwrap();
        let seeds = genesis
            .validator_set()
            .members
            .iter()
            .map(|v| keys[&v.public_key].to_bytes())
            .collect();
        (genesis, seeds)
    }

    #[test]
    fn block15_process_worker() {
        use crate::secured_reactor::{
            round_zero, PacemakerEvent, SecuredPacemaker, SecuredReactor,
        };
        use std::{
            fs,
            net::TcpListener,
            path::PathBuf,
            time::{Duration, Instant},
        };
        let Some(path) = std::env::var_os("SPIDER_BLOCK15_TEST_ROOT") else {
            return;
        };
        let root = PathBuf::from(path);
        assert!(root
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("spider-block15-"));
        let index: usize = std::env::var("SPIDER_BLOCK15_TEST_INDEX")
            .unwrap()
            .parse()
            .unwrap();
        assert!(index < 4 && index != 1);
        let (genesis, seeds) = block15_fixture();
        let path = root.join(format!("node-{index}"));
        let key = SigningKey::from_bytes(&seeds[index]);
        let bound = START + 3000;
        let mut node = if path.exists() {
            let pin: ReplayCheckpoint =
                serde_json::from_slice(&fs::read(root.join(format!("pin-{index}"))).unwrap())
                    .unwrap();
            SecuredReactor::open(&path, genesis, key, bound, &pin).unwrap()
        } else {
            SecuredReactor::initialize(&path, genesis, key, bound).unwrap()
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let publish = |name: &str, bytes: &[u8]| {
            let temporary = root.join(format!("{name}-{index}.tmp"));
            fs::write(&temporary, bytes).unwrap();
            fs::rename(temporary, root.join(format!("{name}-{index}"))).unwrap();
        };
        publish(
            "ready",
            listener.local_addr().unwrap().to_string().as_bytes(),
        );
        let start = Instant::now();
        let mut timer = SecuredPacemaker::new(Duration::from_millis(200), start).unwrap();
        let mut automatic = std::env::var("SPIDER_BLOCK15_TEST_AUTO").unwrap() == "1";
        while start.elapsed() < Duration::from_secs(60) {
            if root.join(format!("stop-{index}")).exists() {
                return;
            }
            if automatic {
                match timer.poll(&mut node, Instant::now(), bound).unwrap() {
                    PacemakerEvent::Waiting => {}
                    PacemakerEvent::Timeout(vote) => {
                        publish("timeout", &serde_json::to_vec(&vote).unwrap());
                        automatic = false; // one missing-leader round only
                    }
                    event => panic!("unexpected local timeout event: {event:?}"),
                }
            }
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = round_zero::serve(&mut node, stream, bound);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(e) => panic!("worker listener: {e}"),
            }
        }
        panic!("block15 worker exceeded test deadline");
    }

    #[test]
    fn block15_pacemaker_missing_leader_and_process_recovery() {
        use crate::secured_reactor::{
            round_zero::{self, Reply, Request, Round, TimeoutRound},
            PacemakerEvent, SecuredPacemaker, SecuredReactor,
        };
        use crate::secured_replay::SecurityBatch;
        use std::{
            fs,
            net::SocketAddr,
            path::{Path, PathBuf},
            process::{Child, Command},
            time::{Duration, Instant, SystemTime, UNIX_EPOCH},
        };
        struct Temp(PathBuf);
        impl Drop for Temp {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        struct Worker(Child);
        impl Drop for Worker {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        fn wait_file(path: &Path) -> Vec<u8> {
            let start = Instant::now();
            loop {
                if let Ok(bytes) = fs::read(path) {
                    return bytes;
                }
                assert!(
                    start.elapsed() < Duration::from_secs(15),
                    "missing worker file: {path:?}"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        fn spawn(root: &Path, index: usize, automatic: bool) -> (Worker, SocketAddr) {
            let _ = fs::remove_file(root.join(format!("ready-{index}")));
            let _ = fs::remove_file(root.join(format!("stop-{index}")));
            let child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "monetary_replay::tests::block15_process_worker",
                    "--nocapture",
                ])
                .env("SPIDER_BLOCK15_TEST_ROOT", root)
                .env("SPIDER_BLOCK15_TEST_INDEX", index.to_string())
                .env(
                    "SPIDER_BLOCK15_TEST_AUTO",
                    if automatic { "1" } else { "0" },
                )
                .spawn()
                .unwrap();
            let worker = Worker(child);
            let address = String::from_utf8(wait_file(&root.join(format!("ready-{index}"))))
                .unwrap()
                .parse()
                .unwrap();
            (worker, address)
        }
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let process_id = std::process::id();
        let directory_name = format!("spider-block15-{process_id}-{timestamp}");
        let root = Temp(std::env::temp_dir().join(directory_name));
        fs::create_dir(&root.0).unwrap();
        let (genesis, seeds) = block15_fixture();
        let initial = genesis.checkpoint();
        let bound = START + 3000;
        // Member zero is deliberately absent. The parent owns member one,
        // and two other signers run independently in OS child processes.
        let mut node = SecuredReactor::initialize(
            &root.0.join("node-1"),
            genesis,
            SigningKey::from_bytes(&seeds[1]),
            bound,
        )
        .unwrap();
        let (_worker2, peer2) = spawn(&root.0, 2, true);
        let (worker3, peer3) = spawn(&root.0, 3, true);
        let start = Instant::now();
        let delay = Duration::from_millis(200);
        let mut timer = SecuredPacemaker::new(delay, start).unwrap();
        assert!(matches!(
            timer.poll(&mut node, start, bound).unwrap(),
            PacemakerEvent::Waiting
        ));
        assert!(matches!(
            timer
                .poll(&mut node, start + Duration::from_millis(199), bound)
                .unwrap(),
            PacemakerEvent::Waiting
        ));
        let PacemakerEvent::Timeout(local) = timer.poll(&mut node, start + delay, bound).unwrap()
        else {
            panic!("expected timeout");
        };
        let PacemakerEvent::Timeout(repeated) =
            timer.poll(&mut node, start + delay, bound).unwrap()
        else {
            panic!("expected durable timeout retry");
        };
        assert_eq!(local, repeated);
        assert!(timer
            .poll(&mut node, start - Duration::from_millis(1), bound)
            .is_err());
        let mut timeouts = TimeoutRound::new(&node).unwrap();
        timeouts.record(local).unwrap();
        for index in [2, 3] {
            let vote = serde_json::from_slice(&wait_file(&root.0.join(format!("timeout-{index}"))))
                .unwrap();
            timeouts.record(vote).unwrap();
            if index == 2 {
                assert!(timeouts.certificate().unwrap().is_none());
            }
        }
        let proof = timeouts.certificate().unwrap().unwrap();
        node.enter_round(std::slice::from_ref(&proof)).unwrap();
        for peer in [peer2, peer3] {
            assert!(matches!(
                round_zero::request(peer, &Request::EnterRound(vec![proof.clone()])).unwrap(),
                Reply::Round(1)
            ));
        }
        assert!(matches!(
            timer.poll(&mut node, start + delay, bound).unwrap(),
            PacemakerEvent::Waiting
        ));
        let candidate = node
            .propose(START + 1000, vec![], SecurityBatch::default(), bound)
            .unwrap();
        let mut round = Round::new(&node, candidate.clone(), bound).unwrap();
        round
            .record(node.prevote(&candidate, bound).unwrap())
            .unwrap();
        assert!(matches!(
            timer.poll(&mut node, start + delay + delay, bound).unwrap(),
            PacemakerEvent::BlockedByVote
        ));
        for peer in [peer2, peer3] {
            let Reply::Vote(vote) =
                round_zero::request(peer, &Request::Prevote(Box::new(candidate.clone()))).unwrap()
            else {
                panic!("expected prevote");
            };
            round.record(*vote).unwrap();
        }
        let prevotes = round.quorum(VoteStep::Prevote).unwrap().unwrap();
        round
            .record(node.precommit(&candidate, &prevotes, bound).unwrap())
            .unwrap();
        for peer in [peer2, peer3] {
            let Reply::Vote(vote) = round_zero::request(
                peer,
                &Request::Precommit {
                    candidate: Box::new(candidate.clone()),
                    prevotes: prevotes.clone(),
                },
            )
            .unwrap() else {
                panic!("expected precommit");
            };
            round.record(*vote).unwrap();
        }
        // Crash member three after its durable precommit, before finalization.
        drop(worker3);
        fs::write(root.0.join("pin-3"), serde_json::to_vec(&initial).unwrap()).unwrap();
        let (_restarted3, peer3) = spawn(&root.0, 3, false);
        let Reply::Vote(recovered) = round_zero::request(
            peer3,
            &Request::Precommit {
                candidate: Box::new(candidate),
                prevotes,
            },
        )
        .unwrap() else {
            panic!("expected recovered precommit");
        };
        assert!(!round.record(*recovered).unwrap());
        let evidence = round.certificate().unwrap().unwrap();
        let pin = node.finalize(&evidence, bound).unwrap();
        assert_eq!(pin.height, 1);
        // Original leader returns and validates the same complete certificate.
        let (_worker0, peer0) = spawn(&root.0, 0, false);
        for peer in [peer0, peer2, peer3] {
            let Reply::Checkpoint(checkpoint) =
                round_zero::request(peer, &Request::Finalize(Box::new(evidence.clone()))).unwrap()
            else {
                panic!("expected checkpoint");
            };
            assert_eq!(*checkpoint, pin);
            let Reply::Evidence(record) =
                round_zero::request(peer, &Request::Evidence { height: 1 }).unwrap()
            else {
                panic!("expected evidence");
            };
            assert_eq!(record.certificate.proposal.block.hash, pin.tip);
        }
        // This test is not a cross-round unlock or authenticated transport test.
    }

    #[test]
    fn block15_round_driver_and_multi_peer_recovery() {
        use crate::secured_reactor::{
            round_zero::{self, Round},
            PacemakerEvent, SecuredReactor, SecuredRoundDriver,
        };
        use crate::secured_replay::SecurityBatch;
        use std::{
            fs,
            net::TcpListener,
            path::PathBuf,
            time::{Duration, Instant, SystemTime, UNIX_EPOCH},
        };

        struct Temp(PathBuf);
        impl Drop for Temp {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let process_id = std::process::id();
        let name = format!("spider-round-driver-{process_id}-{timestamp}");
        let root = Temp(std::env::temp_dir().join(name));
        fs::create_dir(&root.0).unwrap();
        let (genesis, seeds) = block15_fixture();
        let initial = genesis.checkpoint();
        let bound = START + 3000;
        let mut nodes = Vec::new();
        for (index, seed) in seeds.iter().enumerate() {
            let path = root.0.join(format!("node-{index}"));
            let key = SigningKey::from_bytes(seed);
            nodes.push(SecuredReactor::initialize(&path, genesis.clone(), key, bound).unwrap());
        }
        let start = Instant::now();
        let delay = Duration::from_millis(200);
        let mut drivers: Vec<_> = (0..3)
            .map(|_| SecuredRoundDriver::new(delay, start).unwrap())
            .collect();
        let mut votes = Vec::new();
        for (driver, node) in drivers.iter_mut().zip(nodes.iter_mut().skip(1)) {
            let first = driver.poll(node, start, bound).unwrap();
            assert!(matches!(first.event, PacemakerEvent::Waiting));
            assert!(first.advanced.is_none());
            let result = driver.poll(node, start + delay, bound).unwrap();
            let PacemakerEvent::Timeout(vote) = result.event else {
                panic!("expected local timeout");
            };
            assert!(result.advanced.is_none());
            votes.push(vote);
        }
        // Each node independently authenticates the same broadcast, not a
        // coordinator's decision. Duplicate or forged votes do not add power.
        for (driver, node) in drivers.iter_mut().zip(nodes.iter_mut().skip(1)) {
            let mut forged = votes[0].clone();
            forged.signature = "00".repeat(64);
            assert!(driver.observe(node, forged).is_err());
            for vote in &votes[..2] {
                driver.observe(node, vote.clone()).unwrap();
            }
            assert!(!driver.observe(node, votes[0].clone()).unwrap());
            // Some nodes already know the third vote (their own).
            driver.observe(node, votes[2].clone()).unwrap();
            let result = driver.poll(node, start + delay, bound).unwrap();
            assert_eq!(result.advanced.unwrap().len(), 1);
            assert_eq!(node.current_round().unwrap(), 1);
            assert!(driver.observe(node, votes[0].clone()).is_err());
            let next = driver.poll(node, start + delay, bound).unwrap();
            assert!(matches!(next.event, PacemakerEvent::Waiting));
        }
        let candidate = nodes[1]
            .propose(START + 1000, vec![], SecurityBatch::default(), bound)
            .unwrap();
        let mut collector = Round::new(&nodes[1], candidate.clone(), bound).unwrap();
        for node in nodes.iter_mut().skip(1) {
            collector
                .record(node.prevote(&candidate, bound).unwrap())
                .unwrap();
        }
        let prevotes = collector.quorum(VoteStep::Prevote).unwrap().unwrap();
        for node in nodes.iter_mut().skip(1) {
            let vote = node.precommit(&candidate, &prevotes, bound).unwrap();
            collector.record(vote).unwrap();
        }
        let evidence = collector.certificate().unwrap().unwrap();
        let pin = nodes[1].finalize(&evidence, bound).unwrap();
        // Duplicate delivery after lost ACK must not write a second record.
        assert_eq!(nodes[1].finalize(&evidence, bound).unwrap(), pin);
        let mut tampered = evidence.clone();
        tampered.security.approvals.push(vec![]);
        assert!(nodes[1].finalize(&tampered, bound).is_err());
        let mut forged = evidence.clone();
        forged.certificate.precommits.votes[0].signature = "00".repeat(64);
        assert!(nodes[1].finalize(&forged, bound).is_err());
        assert_eq!(nodes[1].checkpoint().unwrap(), pin);
        assert_eq!(nodes[0].checkpoint().unwrap(), initial);

        let good = TcpListener::bind("127.0.0.1:0").unwrap();
        let missing = TcpListener::bind("127.0.0.1:0").unwrap();
        let good_addr = good.local_addr().unwrap();
        let missing_addr = missing.local_addr().unwrap();
        let repeated_endpoints = [good_addr, good_addr];
        assert!(
            round_zero::synchronize_any(&mut nodes[0], &repeated_endpoints, &pin, bound).is_err()
        );
        let outside = ["192.0.2.1:1".parse().unwrap()];
        assert!(round_zero::synchronize_any(&mut nodes[0], &outside, &pin, bound).is_err());
        assert_eq!(nodes[0].checkpoint().unwrap(), initial);
        let (lagging, peers) = nodes.split_at_mut(1);
        let (committed, pending) = peers.split_at_mut(1);
        // Node 2 has signed but not yet committed; it cannot serve evidence.
        // Recover automatically from node 1, with an independently known pin.
        std::thread::scope(|scope| {
            let good_node = &mut committed[0];
            let good_server = scope.spawn(move || {
                let (stream, _) = good.accept().unwrap();
                round_zero::serve(good_node, stream, bound).unwrap();
            });
            let missing_node = &mut pending[0];
            let missing_server = scope.spawn(move || {
                let (stream, _) = missing.accept().unwrap();
                assert!(round_zero::serve(missing_node, stream, bound).is_err());
            });
            let endpoints = [missing_addr, good_addr];
            let recovered = round_zero::synchronize_any(&mut lagging[0], &endpoints, &pin, bound);
            assert_eq!(recovered.unwrap(), pin);
            good_server.join().unwrap();
            missing_server.join().unwrap();
        });
        for node in nodes.iter_mut().skip(2) {
            assert_eq!(node.finalize(&evidence, bound).unwrap(), pin);
        }
        assert!(nodes.iter().all(|node| node.checkpoint().unwrap() == pin));
        drop(nodes);
        for (index, seed) in seeds.iter().enumerate() {
            let path = root.0.join(format!("node-{index}"));
            let key = SigningKey::from_bytes(seed);
            let node = SecuredReactor::open(&path, genesis.clone(), key, bound, &pin).unwrap();
            assert_eq!(node.checkpoint().unwrap(), pin);
        }
    }
}
