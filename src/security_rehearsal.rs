//! Draft, isolated security transitions. NOT a live staking protocol or Treasury custodian.
//! The caller must supply a verified genesis and historically pinned static validator set.
use crate::{
    address, bft_phase2::Phase2Vote, codec, consensus::ValidatorSet, crypto,
    monetary_engine::MonetaryState, monetary_policy::MAX_SUPPLY,
    security_evidence::equivocation_id, tx::SignedTransfer,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DraftPolicy {
    pub minimum_bond: u64,
    pub unbond_blocks: u64,
    pub slash_bps: u64,
    pub treasury_threshold: usize,
    pub treasury_signers: Vec<String>,
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    pub signer: String,
    pub signature: String,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum StakeAction {
    Bond(u64),
    RequestUnbond,
    Release,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StakeCommand {
    pub signer: String,
    pub height: u64,
    pub nonce: u64,
    pub action: StakeAction,
    pub signature: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Bond {
    amount: u64,
    since: u64,
    release_at: Option<u64>,
}
#[derive(Clone)]
pub struct SecurityRehearsal {
    money: MonetaryState,
    set: ValidatorSet,
    policy: DraftPolicy,
    policy_hash: String,
    bonds: BTreeMap<String, Bond>,
    nonces: BTreeMap<String, u64>,
    offences: BTreeSet<String>,
}
fn fixed<const N: usize>(s: &str) -> Result<[u8; N], String> {
    if s.len() != N * 2 {
        return Err("invalid hex length".into());
    }
    let value: [u8; N] = hex::decode(s)
        .map_err(|_| "invalid hex")?
        .try_into()
        .map_err(|_| "invalid hex length")?;
    if hex::encode(value) != s {
        return Err("noncanonical hex".into());
    }
    Ok(value)
}
fn verify(signer: &str, signature: &str, message: &[u8]) -> Result<(), String> {
    if !crypto::verify(&fixed::<32>(signer)?, message, &fixed::<64>(signature)?) {
        return Err("invalid authorization".into());
    }
    Ok(())
}
impl SecurityRehearsal {
    pub fn new(
        money: MonetaryState,
        set: ValidatorSet,
        mut policy: DraftPolicy,
    ) -> Result<Self, String> {
        set.ensure_valid().map_err(|e| e.to_string())?;
        let (chain, roles, validators) = money.security_scope();
        if money.height() != 0
            || set.chain_id != chain
            || set.members.len() != 4
            || set.members.iter().any(|v| v.power != 1)
        {
            return Err("expected pinned static four-validator genesis".into());
        }
        let mut expected = BTreeSet::new();
        for v in &set.members {
            let key = fixed::<32>(&v.public_key)?;
            if ed25519_dalek::VerifyingKey::from_bytes(&key)
                .map_err(|_| "invalid validator key")?
                .is_weak()
            {
                return Err("weak validator key".into());
            }
            expected.insert(address::from_public_key(&key));
        }
        if expected != validators.iter().cloned().collect::<BTreeSet<_>>() {
            return Err("validator address mismatch".into());
        }
        if policy.minimum_bond == 0
            || policy.minimum_bond > MAX_SUPPLY
            || policy.unbond_blocks == 0
            || !(1..=10_000).contains(&policy.slash_bps)
            || !(2..=16).contains(&policy.treasury_signers.len())
            || policy.treasury_threshold < 2
            || policy.treasury_threshold > policy.treasury_signers.len()
        {
            return Err("invalid explicit draft policy".into());
        }
        policy.treasury_signers.sort();
        let mut seen = BTreeSet::new();
        for s in &policy.treasury_signers {
            let key = fixed::<32>(s)?;
            let verifying =
                ed25519_dalek::VerifyingKey::from_bytes(&key).map_err(|_| "invalid signer key")?;
            let addr = address::from_public_key(&key);
            if verifying.is_weak()
                || !seen.insert(s.clone())
                || roles.contains(&addr)
                || validators.contains(&addr)
            {
                return Err("non-independent treasury signer".into());
            }
        }
        let mut b = b"SPIDER/M01/SECURITY-DRAFT/POLICY/V1\0".to_vec();
        for v in [chain, &set.genesis_hash, &set.hash(), &money.state_root()] {
            codec::push_str(&mut b, v);
        }
        for n in [
            policy.minimum_bond,
            policy.unbond_blocks,
            policy.slash_bps,
            policy.treasury_threshold as u64,
            policy.treasury_signers.len() as u64,
        ] {
            codec::push_u64(&mut b, n);
        }
        for signer in &policy.treasury_signers {
            codec::push_str(&mut b, signer);
        }
        Ok(Self {
            money,
            set,
            policy,
            policy_hash: codec::hex_hash(&b),
            bonds: BTreeMap::new(),
            nonces: BTreeMap::new(),
            offences: BTreeSet::new(),
        })
    }
    pub fn money(&self) -> &MonetaryState {
        &self.money
    }
    pub fn policy_hash(&self) -> &str {
        &self.policy_hash
    }
    pub fn bonded(&self, signer: &str) -> u64 {
        self.bonds.get(signer).map_or(0, |b| b.amount)
    }
    pub fn eligible(&self, signer: &str) -> bool {
        self.bonds
            .get(signer)
            .is_some_and(|b| b.release_at.is_none() && b.amount >= self.policy.minimum_bond)
    }
    pub fn nonce(&self, signer: &str) -> u64 {
        self.nonces.get(signer).copied().unwrap_or(0)
    }
    pub fn stake_message(&self, command: &StakeCommand) -> Vec<u8> {
        let mut b = b"SPIDER/M01/SECURITY-DRAFT/STAKE/V1\0".to_vec();
        for s in [&self.policy_hash, &command.signer] {
            codec::push_str(&mut b, s);
        }
        codec::push_u64(&mut b, command.height);
        codec::push_u64(&mut b, command.nonce);
        match command.action {
            StakeAction::Bond(amount) => {
                codec::push_u8(&mut b, 1);
                codec::push_u64(&mut b, amount);
            }
            StakeAction::RequestUnbond => codec::push_u8(&mut b, 2),
            StakeAction::Release => codec::push_u8(&mut b, 3),
        }
        b
    }
    pub fn treasury_message(&self, tx: &SignedTransfer) -> Vec<u8> {
        let mut b = b"SPIDER/M01/SECURITY-DRAFT/TREASURY/V1\0".to_vec();
        codec::push_str(&mut b, &self.policy_hash);
        codec::push_str(&mut b, &tx.id());
        b
    }
    fn verify_treasury(&self, tx: &SignedTransfer, approvals: &[Approval]) -> Result<(), String> {
        if approvals.len() < self.policy.treasury_threshold
            || approvals.len() > self.policy.treasury_signers.len()
            || !tx.verify_signature()
        {
            return Err("treasury quorum or owner signature missing".into());
        }
        let mut seen = BTreeSet::new();
        let message = self.treasury_message(tx);
        for a in approvals {
            if self
                .policy
                .treasury_signers
                .binary_search(&a.signer)
                .is_err()
                || !seen.insert(&a.signer)
            {
                return Err("unauthorized or duplicate approval".into());
            }
            verify(&a.signer, &a.signature, &message)?;
        }
        Ok(())
    }
    fn apply_stake(&mut self, height: u64, command: &StakeCommand) -> Result<(), String> {
        if command.height != height
            || command.nonce != self.nonce(&command.signer)
            || !self
                .set
                .members
                .iter()
                .any(|v| v.public_key == command.signer)
        {
            return Err("invalid stake signer, height or nonce".into());
        }
        verify(
            &command.signer,
            &command.signature,
            &self.stake_message(command),
        )?;
        let addr = address::from_public_key(&fixed::<32>(&command.signer)?);
        match command.action {
            StakeAction::Bond(amount) => {
                if self.bonds.contains_key(&command.signer)
                    || amount < self.policy.minimum_bond
                    || self.money.spendable(&addr) < amount
                {
                    return Err("insufficient or existing bond".into());
                }
                self.bonds.insert(
                    command.signer.clone(),
                    Bond {
                        amount,
                        since: height,
                        release_at: None,
                    },
                );
            }
            StakeAction::RequestUnbond => {
                let bond = self.bonds.get_mut(&command.signer).ok_or("missing bond")?;
                if bond.release_at.is_some() {
                    return Err("already unbonding".into());
                }
                bond.release_at = Some(
                    height
                        .checked_add(self.policy.unbond_blocks)
                        .ok_or("height overflow")?,
                );
            }
            StakeAction::Release => {
                let at = self
                    .bonds
                    .get(&command.signer)
                    .and_then(|b| b.release_at)
                    .ok_or("unbond not requested")?;
                if height < at {
                    return Err("unbond still locked".into());
                }
                self.bonds.remove(&command.signer);
            }
        }
        self.nonces.insert(
            command.signer.clone(),
            command.nonce.checked_add(1).ok_or("nonce overflow")?,
        );
        Ok(())
    }
    fn apply_offence(&mut self, height: u64, a: &Phase2Vote, b: &Phase2Vote) -> Result<(), String> {
        let id = equivocation_id(&self.set, a, b)?;
        let bond = self
            .bonds
            .get_mut(&a.signer)
            .ok_or("no current slashable bond")?;
        if a.height <= bond.since
            || a.height >= height
            || bond.amount == 0
            || bond
                .release_at
                .is_some_and(|at| a.height >= at || height > at)
            || !self.offences.insert(id)
        {
            return Err("duplicate or outside slashable window".into());
        }
        // Ceiling in atomic units; never burn or create SPD. Destination is the security allocation.
        let penalty =
            ((u128::from(bond.amount) * u128::from(self.policy.slash_bps) + 9_999) / 10_000) as u64;
        bond.amount = bond.amount.checked_sub(penalty).ok_or("penalty overflow")?;
        let addr = address::from_public_key(&fixed::<32>(&a.signer)?);
        self.money
            .security_penalty(&addr, penalty)
            .map_err(|e| format!("{e:?}"))?;
        Ok(())
    }
    /// Draft order: ordinary transfers (with existing stake locks), offences, then stake commands.
    /// All-or-nothing; no implicit release. Treasury approvals are positional and exact-tx bound.
    pub fn apply(
        &mut self,
        height: u64,
        timestamp_ms: u64,
        txs: &[(SignedTransfer, Vec<Approval>)],
        offences: &[(Phase2Vote, Phase2Vote)],
        commands: &[StakeCommand],
    ) -> Result<(), String> {
        if txs.len() > 1024 || offences.len() > 128 || commands.len() > 4 {
            return Err("draft batch limit".into());
        }
        let mut next = self.clone();
        let treasury = &next.money.security_scope().1[1];
        for (tx, approvals) in txs {
            if &tx.payload.sender == treasury {
                next.verify_treasury(tx, approvals)?;
            } else if !approvals.is_empty() {
                return Err("unexpected treasury approvals".into());
            }
        }
        let locks = next
            .bonds
            .iter()
            .map(|(s, b)| Ok((address::from_public_key(&fixed::<32>(s)?), b.amount)))
            .collect::<Result<BTreeMap<_, _>, String>>()?;
        let transfers: Vec<_> = txs.iter().map(|(tx, _)| tx.clone()).collect();
        next.money
            .apply_candidate_guarded(height, timestamp_ms, &transfers, &locks)
            .map_err(|e| format!("{e:?}"))?;
        for (a, b) in offences {
            next.apply_offence(height, a, b)?;
        }
        let mut seen = BTreeSet::new();
        for command in commands {
            if !seen.insert(&command.signer) {
                return Err("multiple stake commands per signer".into());
            }
            next.apply_stake(height, command)?;
        }
        for (s, b) in &next.bonds {
            if next
                .money
                .spendable(&address::from_public_key(&fixed::<32>(s)?))
                < b.amount
            {
                return Err("stake lock invariant".into());
            }
        }
        *self = next;
        Ok(())
    }
    /// Candidate for the new, isolated certified rehearsal domain. Pay only the
    /// current boundary's new budget to validators bonded both before and after
    /// this block. No pay for missed years, no post-finality mutation, no mint API.
    pub(crate) fn apply_with_rewards(
        &mut self,
        height: u64,
        timestamp_ms: u64,
        txs: &[(SignedTransfer, Vec<Approval>)],
        offences: &[(Phase2Vote, Phase2Vote)],
        commands: &[StakeCommand],
    ) -> Result<(), String> {
        if timestamp_ms
            .checked_sub(self.money.timestamp_ms())
            .ok_or("time regression")?
            > crate::monetary_engine::YEAR_MS
        {
            return Err("reward boundary skip".into());
        }
        let mut next = self.clone();
        next.apply(height, timestamp_ms, txs, offences, commands)?;
        let mut recipients = Vec::new();
        for member in &self.set.members {
            let signer = &member.public_key;
            if self.eligible(signer) && next.eligible(signer) {
                recipients.push(address::from_public_key(&fixed::<32>(signer)?));
            }
        }
        recipients.sort();
        next.money
            .pay_new_rewards(self.money.issued(), &recipients)
            .map_err(|e| format!("{e:?}"))?;
        *self = next;
        Ok(())
    }
    pub fn state_root(&self) -> String {
        let mut b = b"SPIDER/M01/SECURITY-DRAFT/STATE/V1\0".to_vec();
        codec::push_str(&mut b, &self.policy_hash);
        codec::push_str(&mut b, &self.money.state_root());
        codec::push_u64(&mut b, self.bonds.len() as u64);
        for (s, bond) in &self.bonds {
            codec::push_str(&mut b, s);
            codec::push_u64(&mut b, bond.amount);
            codec::push_u64(&mut b, bond.since);
            match bond.release_at {
                Some(at) => {
                    codec::push_u8(&mut b, 1);
                    codec::push_u64(&mut b, at);
                }
                None => codec::push_u8(&mut b, 0),
            }
        }
        codec::push_u64(&mut b, self.nonces.len() as u64);
        for (s, n) in &self.nonces {
            codec::push_str(&mut b, s);
            codec::push_u64(&mut b, *n);
        }
        codec::push_u64(&mut b, self.offences.len() as u64);
        for id in &self.offences {
            codec::push_str(&mut b, id);
        }
        codec::hex_hash(&b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bft_phase2::Ballot,
        consensus::{Validator, VoteStep},
        monetary_engine::{expected_chain_id, YEAR_MS},
        tx::Transfer,
        BASE_TRANSFER_GAS, SPD,
    };
    use ed25519_dalek::SigningKey;
    const START: u64 = 1_800_000_000_000;
    const NOW: u64 = START + YEAR_MS;
    fn key(i: u8) -> SigningKey {
        SigningKey::from_bytes(&[i; 32])
    }
    fn pk(i: u8) -> String {
        hex::encode(key(i).verifying_key().to_bytes())
    }
    fn addr(i: u8) -> String {
        address::from_public_key(&key(i).verifying_key().to_bytes())
    }
    fn model() -> SecurityRehearsal {
        let roles = std::array::from_fn(|i| addr(i as u8 + 1));
        let chain = expected_chain_id(START, &roles);
        let money = MonetaryState::new(
            chain.clone(),
            START,
            roles,
            std::array::from_fn(|i| addr(i as u8 + 11)),
        )
        .unwrap();
        let set = ValidatorSet::new(
            chain,
            "ab".repeat(32),
            (11..15)
                .map(|i| Validator {
                    public_key: pk(i),
                    power: 1,
                })
                .collect(),
        )
        .unwrap();
        SecurityRehearsal::new(
            money,
            set,
            DraftPolicy {
                minimum_bond: 100_000,
                unbond_blocks: 3,
                slash_bps: 2500,
                treasury_threshold: 2,
                treasury_signers: vec![pk(21), pk(22), pk(23)],
            },
        )
        .unwrap()
    }
    fn tx(m: &SecurityRehearsal, from: u8, to: u8, amount: u64, nonce: u64) -> SignedTransfer {
        Transfer {
            chain_id: m.money.security_scope().0.into(),
            sender: addr(from),
            recipient: addr(to),
            asset_id: SPD.into(),
            amount,
            nonce,
            gas_limit: BASE_TRANSFER_GAS,
            max_fee_per_gas: 1,
            expiry_height: 100,
        }
        .sign(&key(from))
    }
    fn stake(m: &SecurityRehearsal, who: u8, height: u64, action: StakeAction) -> StakeCommand {
        let mut c = StakeCommand {
            signer: pk(who),
            height,
            nonce: m.nonce(&pk(who)),
            action,
            signature: String::new(),
        };
        c.signature = hex::encode(crypto::sign(&key(who), &m.stake_message(&c)));
        c
    }
    fn approve(m: &SecurityRehearsal, t: &SignedTransfer, who: u8) -> Approval {
        Approval {
            signer: pk(who),
            signature: hex::encode(crypto::sign(&key(who), &m.treasury_message(t))),
        }
    }
    fn vote(m: &SecurityRehearsal, who: u8, height: u64, target: Ballot) -> Phase2Vote {
        let s = &m.set;
        let signer = pk(who);
        let mut b = b"SPIDER/BFT/PHASE2/VOTE/V1\0".to_vec();
        for x in [&s.chain_id, &s.genesis_hash, &s.hash()] {
            codec::push_str(&mut b, x);
        }
        codec::push_u64(&mut b, height);
        codec::push_u64(&mut b, 0);
        codec::push_u8(&mut b, 1);
        match &target {
            Ballot::Nil => codec::push_u8(&mut b, 0),
            Ballot::Block(h) => {
                codec::push_u8(&mut b, 1);
                codec::push_str(&mut b, h);
            }
        }
        codec::push_str(&mut b, &signer);
        Phase2Vote {
            chain_id: s.chain_id.clone(),
            genesis_hash: s.genesis_hash.clone(),
            validator_set_hash: s.hash(),
            height,
            round: 0,
            step: VoteStep::Prevote,
            target,
            signer,
            signature: hex::encode(crypto::sign(&key(who), &b)),
        }
    }
    fn funded() -> SecurityRehearsal {
        let mut m = model();
        let t = tx(&m, 1, 11, 200_000, 0);
        let c = stake(&m, 11, 1, StakeAction::Bond(100_000));
        m.apply(1, NOW, &[(t, vec![])], &[], &[c]).unwrap();
        m
    }
    #[test]
    fn bond_is_locked_and_release_delayed() {
        let mut m = funded();
        assert!(m.eligible(&pk(11)));
        let before = m.state_root();
        let t = tx(
            &m,
            11,
            20,
            m.money.balance(&addr(11)) - BASE_TRANSFER_GAS,
            0,
        );
        assert!(m.apply(2, NOW, &[(t, vec![])], &[], &[]).is_err());
        assert_eq!(before, m.state_root());
        let c = stake(&m, 11, 2, StakeAction::RequestUnbond);
        m.apply(2, NOW, &[], &[], &[c]).unwrap();
        assert!(!m.eligible(&pk(11)));
        let c = stake(&m, 11, 3, StakeAction::Release);
        assert!(m.apply(3, NOW, &[], &[], &[c]).is_err());
        m.apply(3, NOW, &[], &[], &[]).unwrap();
        m.apply(4, NOW, &[], &[], &[]).unwrap();
        let c = stake(&m, 11, 5, StakeAction::Release);
        m.apply(5, NOW, &[], &[], &[c]).unwrap();
        assert_eq!(m.bonded(&pk(11)), 0);
        let t = tx(
            &m,
            11,
            20,
            m.money.balance(&addr(11)) - BASE_TRANSFER_GAS,
            0,
        );
        m.apply(6, NOW, &[(t, vec![])], &[], &[]).unwrap();
    }
    #[test]
    fn slash_conserves_and_deduplicates_with_atomic_rollback() {
        let mut m = funded();
        m.apply(2, NOW, &[], &[], &[]).unwrap();
        let a = vote(&m, 11, 2, Ballot::Nil);
        let b = vote(&m, 11, 2, Ballot::Block("11".repeat(32)));
        let before = m.state_root();
        let issued = m.money.issued();
        let security = m.money.balance(&addr(6));
        assert!(m
            .apply(
                3,
                NOW,
                &[],
                &[(a.clone(), b.clone()), (b.clone(), a.clone())],
                &[]
            )
            .is_err());
        assert_eq!(before, m.state_root());
        m.apply(3, NOW, &[], &[(a.clone(), b.clone())], &[])
            .unwrap();
        assert_eq!(m.bonded(&pk(11)), 75_000);
        assert!(!m.eligible(&pk(11)));
        assert_eq!(m.money.balance(&addr(6)), security + 25_000);
        assert_eq!(m.money.issued(), issued);
        let before = m.state_root();
        assert!(m.apply(4, NOW, &[], &[(a, b)], &[]).is_err());
        assert_eq!(before, m.state_root());
    }
    #[test]
    fn treasury_needs_unique_approvals_for_exact_transfer() {
        let mut m = model();
        let t = tx(&m, 2, 20, 1_000, 0);
        let a = approve(&m, &t, 21);
        let b = approve(&m, &t, 22);
        let before = m.state_root();
        assert!(m.apply(1, NOW, &[(t.clone(), vec![])], &[], &[]).is_err());
        assert!(m
            .apply(1, NOW, &[(t.clone(), vec![a.clone(), a.clone()])], &[], &[])
            .is_err());
        assert!(m
            .apply(
                1,
                NOW,
                &[(tx(&m, 2, 20, 2_000, 0), vec![a.clone(), b.clone()])],
                &[],
                &[]
            )
            .is_err());
        assert_eq!(before, m.state_root());
        m.apply(1, NOW, &[(t.clone(), vec![a.clone(), b.clone()])], &[], &[])
            .unwrap();
        assert_eq!(m.money.balance(&addr(20)), 1_000);
        assert!(m.apply(2, NOW, &[(t, vec![a, b])], &[], &[]).is_err());
    }
    #[test]
    fn signed_stake_is_height_bound_and_insufficient_funds_rollback() {
        let mut m = model();
        let c = stake(&m, 11, 1, StakeAction::Bond(100_000));
        let before = m.state_root();
        assert!(m.apply(1, NOW, &[], &[], &[c.clone()]).is_err());
        assert_eq!(before, m.state_root());
        let t = tx(&m, 1, 11, 200_000, 0);
        m.apply(1, NOW, &[(t, vec![])], &[], &[]).unwrap();
        assert!(m.apply(2, NOW, &[], &[], &[c]).is_err());
        let mut c = stake(&m, 11, 2, StakeAction::Bond(100_000));
        c.action = StakeAction::Bond(100_001);
        assert!(m.apply(2, NOW, &[], &[], &[c]).is_err());
    }
    #[test]
    fn rewards_are_once_only_and_require_existing_bond() {
        let mut m = model();
        let t = tx(&m, 1, 11, 200_000, 0);
        let c = stake(&m, 11, 1, StakeAction::Bond(100_000));
        m.apply_with_rewards(1, NOW, &[(t, vec![])], &[], &[c])
            .unwrap();
        let first = crate::monetary_policy::annual_reward_budget(1).unwrap();
        assert_eq!(m.money.reward_pool(), first);
        let before = m.money.balance(&addr(11));
        m.apply_with_rewards(2, START + 2 * YEAR_MS, &[], &[], &[])
            .unwrap();
        let second = crate::monetary_policy::annual_reward_budget(2).unwrap();
        assert_eq!(m.money.balance(&addr(11)), before + second);
        assert_eq!(m.money.reward_pool(), first);
        let root = m.state_root();
        assert!(m
            .apply_with_rewards(2, START + 2 * YEAR_MS, &[], &[], &[])
            .is_err());
        assert_eq!(m.state_root(), root);
        m.apply_with_rewards(3, START + 2 * YEAR_MS, &[], &[], &[])
            .unwrap();
        assert_eq!(m.money.balance(&addr(11)), before + second);
        assert_eq!(m.money.reward_pool(), first);
    }
    #[test]
    fn invalid_policy_is_rejected() {
        let m = model();
        let mut p = m.policy.clone();
        p.treasury_signers[0] = pk(11);
        assert!(SecurityRehearsal::new(m.money.clone(), m.set.clone(), p).is_err());
        let mut p = m.policy.clone();
        p.treasury_threshold = 1;
        assert!(SecurityRehearsal::new(m.money.clone(), m.set.clone(), p).is_err());
        let mut p = m.policy.clone();
        p.slash_bps = 0;
        assert!(SecurityRehearsal::new(m.money, m.set, p).is_err());
    }
}
