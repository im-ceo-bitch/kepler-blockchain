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

/// Explicit proposal parameters, signed at genesis. Time is finalized block
/// time, NOT a local wall clock. A production clock requires consensus review.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimedTerms {
    pub unbond_ms: u64,
    pub evidence_ms: u64,
    pub treasury_recovery_ms: u64,
    pub liquidity_key: [u8; 32],
}
impl TimedTerms {
    pub(crate) fn validate(self) -> Result<(), String> {
        if self.evidence_ms == 0
            || self.unbond_ms <= self.evidence_ms
            || self.treasury_recovery_ms == 0
            || self.unbond_ms > crate::monetary_engine::YEAR_MS
            || self.treasury_recovery_ms > crate::monetary_engine::YEAR_MS
        {
            return Err("invalid timed monetary terms".into());
        }
        let key = ed25519_dalek::VerifyingKey::from_bytes(&self.liquidity_key)
            .map_err(|_| "invalid liquidity key")?;
        if key.is_weak() {
            return Err("weak liquidity key".into());
        }
        Ok(())
    }
    pub(crate) fn encode(self, b: &mut Vec<u8>) {
        for n in [self.unbond_ms, self.evidence_ms, self.treasury_recovery_ms] {
            codec::push_u64(b, n);
        }
        codec::push_bytes(b, &self.liquidity_key);
    }
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreasuryRotation {
    pub nonce: u64,
    pub height: u64,
    pub new_owner: String,
    pub new_signers: Vec<String>,
    pub new_threshold: usize,
    pub approvals: Vec<Approval>,
    pub possession: Vec<Approval>,
}
#[derive(Clone)]
struct PendingRotation {
    plan: TreasuryRotation,
    ready_ms: u64,
}
#[derive(Clone)]
struct TimedState {
    terms: TimedTerms,
    timestamps: BTreeMap<u64, u64>,
    weights: BTreeMap<String, u64>,
    rotation_nonce: u64,
    pending: Option<PendingRotation>,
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
    timed: Option<TimedState>,
}
pub(crate) fn fixed<const N: usize>(s: &str) -> Result<[u8; N], String> {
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
pub(crate) fn verify(signer: &str, signature: &str, message: &[u8]) -> Result<(), String> {
    if !crypto::verify(&fixed::<32>(signer)?, message, &fixed::<64>(signature)?) {
        return Err("invalid authorization".into());
    }
    Ok(())
}
pub(crate) fn verify_approvals(
    allowed: &BTreeSet<String>,
    threshold: usize,
    approvals: &[Approval],
    message: &[u8],
) -> Result<(), String> {
    if approvals.len() < threshold || approvals.len() > allowed.len() {
        return Err("approval quorum missing".into());
    }
    let mut seen = BTreeSet::new();
    for a in approvals {
        if !allowed.contains(&a.signer) || !seen.insert(a.signer.clone()) {
            return Err("unexpected or duplicate approval".into());
        }
        verify(&a.signer, &a.signature, message)?;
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
            timed: None,
        })
    }
    /// Install the exact genesis-funded validator balances as non-spendable bonds.
    /// Only the funded rehearsal constructor calls this before exposing state.
    pub(crate) fn lock_genesis_bonds(&mut self, bond: u64) -> Result<(), String> {
        let total = bond.checked_mul(4).ok_or("genesis bond overflow")?;
        if self.money.height() != 0
            || !self.bonds.is_empty()
            || self.money.initial_community_unlock() == 0
            || bond < self.policy.minimum_bond
            || total > self.money.initial_community_unlock()
        {
            return Err("invalid genesis bond funding".into());
        }
        let mut bonds = BTreeMap::new();
        for member in &self.set.members {
            let address = address::from_public_key(&fixed::<32>(&member.public_key)?);
            if self.money.spendable(&address) != bond {
                return Err("genesis bond balance mismatch".into());
            }
            bonds.insert(
                member.public_key.clone(),
                Bond {
                    amount: bond,
                    since: 0,
                    release_at: None,
                },
            );
        }
        self.bonds = bonds;
        Ok(())
    }

    pub(crate) fn enable_timed_terms(&mut self, terms: TimedTerms) -> Result<(), String> {
        terms.validate()?;
        if self.money.height() != 0 || self.timed.is_some() {
            return Err("timed terms require fresh genesis".into());
        }
        self.timed = Some(TimedState {
            terms,
            timestamps: BTreeMap::new(),
            weights: BTreeMap::new(),
            rotation_nonce: 0,
            pending: None,
        });
        Ok(())
    }
    pub fn treasury_rotation_message(&self, plan: &TreasuryRotation) -> Result<Vec<u8>, String> {
        let timed = self
            .timed
            .as_ref()
            .ok_or("rotation requires timed monetary terms")?;
        if plan.new_signers.len() < 2
            || plan.new_signers.len() > 16
            || plan.new_threshold < 2
            || plan.new_threshold > plan.new_signers.len()
            || plan.new_signers.windows(2).any(|w| w[0] >= w[1])
            || plan.new_owner.len() != 64
            || plan.new_signers.iter().any(|s| s.len() != 64)
        {
            return Err("invalid canonical rotation plan".into());
        }
        let mut b = b"SPIDER/M01/TIMED/TREASURY-ROTATION/V1\0".to_vec();
        codec::push_str(&mut b, &self.policy_hash);
        codec::push_str(&mut b, &self.money.security_scope().1[1]);
        codec::push_u64(&mut b, timed.rotation_nonce);
        codec::push_u64(&mut b, plan.nonce);
        codec::push_u64(&mut b, plan.height);
        codec::push_str(&mut b, &plan.new_owner);
        codec::push_u64(&mut b, plan.new_threshold as u64);
        codec::push_u64(&mut b, plan.new_signers.len() as u64);
        for signer in &plan.new_signers {
            codec::push_str(&mut b, signer);
        }
        Ok(b)
    }
    fn schedule_rotation(&mut self, height: u64, plan: &TreasuryRotation) -> Result<(), String> {
        let timed = self.timed.as_ref().ok_or("rotation requires timed terms")?;
        if timed.pending.is_some() || plan.nonce != timed.rotation_nonce || plan.height != height {
            return Err("rotation pending, stale or wrong height".into());
        }
        let message = self.treasury_rotation_message(plan)?;
        let allowed: BTreeSet<_> = self.policy.treasury_signers.iter().cloned().collect();
        let mut replacement: BTreeSet<_> = plan.new_signers.iter().cloned().collect();
        if !replacement.insert(plan.new_owner.clone()) {
            return Err("custody and approval keys must differ".into());
        }
        for signer in &replacement {
            let key = fixed::<32>(signer)?;
            let verifying = ed25519_dalek::VerifyingKey::from_bytes(&key)
                .map_err(|_| "invalid replacement key")?;
            let addr = address::from_public_key(&key);
            let (_, roles, validators) = self.money.security_scope();
            if verifying.is_weak()
                || key == timed.terms.liquidity_key
                || roles.contains(&addr)
                || validators.contains(&addr)
            {
                return Err(
                    "replacement keys must be independent of role and validator keys".into(),
                );
            }
        }
        verify_approvals(
            &allowed,
            self.policy.treasury_threshold,
            &plan.approvals,
            &message,
        )?;
        verify_approvals(&replacement, replacement.len(), &plan.possession, &message)?;
        // Test that the replacement custody address is unused before committing a pending plan.
        let mut check = self.money.clone();
        check
            .rotate_treasury(&address::from_public_key(&fixed::<32>(&plan.new_owner)?))
            .map_err(|e| format!("{e:?}"))?;
        let ready_ms = self
            .money
            .timestamp_ms()
            .checked_add(timed.terms.treasury_recovery_ms)
            .ok_or("rotation deadline overflow")?;
        let timed = self.timed.as_mut().ok_or("missing timed terms")?;
        timed.rotation_nonce = timed
            .rotation_nonce
            .checked_add(1)
            .ok_or("rotation nonce overflow")?;
        timed.pending = Some(PendingRotation {
            plan: plan.clone(),
            ready_ms,
        });
        Ok(())
    }
    fn finish_rotation(&mut self, timestamp_ms: u64) -> Result<(), String> {
        let pending = self.timed.as_ref().and_then(|t| t.pending.clone());
        if let Some(pending) = pending {
            if timestamp_ms >= pending.ready_ms {
                self.money
                    .rotate_treasury(&address::from_public_key(&fixed::<32>(
                        &pending.plan.new_owner,
                    )?))
                    .map_err(|e| format!("{e:?}"))?;
                self.policy.treasury_signers = pending.plan.new_signers;
                self.policy.treasury_threshold = pending.plan.new_threshold;
                let timed = self.timed.as_mut().ok_or("missing timed terms")?;
                timed.pending = None;
            }
        }
        Ok(())
    }
    pub(crate) fn has_timed_terms(&self) -> bool {
        self.timed.is_some()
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
        if let Some(timed) = &self.timed {
            codec::push_u64(&mut b, timed.rotation_nonce);
        }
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
                bond.release_at = Some(if let Some(timed) = &self.timed {
                    self.money
                        .timestamp_ms()
                        .checked_add(timed.terms.unbond_ms)
                        .ok_or("time overflow")?
                } else {
                    height
                        .checked_add(self.policy.unbond_blocks)
                        .ok_or("height overflow")?
                });
            }
            StakeAction::Release => {
                let at = self
                    .bonds
                    .get(&command.signer)
                    .and_then(|b| b.release_at)
                    .ok_or("unbond not requested")?;
                let clock = if self.timed.is_some() {
                    self.money.timestamp_ms()
                } else {
                    height
                };
                if clock < at {
                    return Err("unbond still locked".into());
                }
                // This rehearsal has a static validator set. Releasing an active
                // member would permit uncollateralized consensus voting.
                if self.timed.is_some() {
                    return Err("validator set exit must finalize before release".into());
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
        let outside = if let Some(timed) = &self.timed {
            let voted_ms = timed
                .timestamps
                .get(&a.height)
                .copied()
                .ok_or("offence timestamp unavailable")?;
            self.money
                .timestamp_ms()
                .checked_sub(voted_ms)
                .ok_or("future offence")?
                > timed.terms.evidence_ms
        } else {
            bond.release_at
                .is_some_and(|at| a.height >= at || height > at)
        };
        if a.height <= bond.since
            || a.height >= height
            || bond.amount == 0
            || outside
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
        if self.timed.is_some() {
            return Err("use the signed timed transition".into());
        }
        self.apply_inner(height, timestamp_ms, txs, offences, commands)
    }
    fn apply_inner(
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
        let reserved = next
            .timed
            .as_ref()
            .and_then(|t| t.pending.as_ref())
            .map(|p| fixed::<32>(&p.plan.new_owner).map(|k| address::from_public_key(&k)))
            .transpose()?;
        for (tx, approvals) in txs {
            if let Some(reserved) = &reserved {
                if &tx.payload.recipient == reserved || &tx.payload.sender == treasury {
                    return Err("treasury recovery in progress".into());
                }
            }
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
    pub(crate) fn apply_timed_block(
        &mut self,
        height: u64,
        timestamp_ms: u64,
        txs: &[(SignedTransfer, Vec<Approval>)],
        offences: &[(Phase2Vote, Phase2Vote)],
        commands: &[StakeCommand],
        rotation: Option<&TreasuryRotation>,
        participants: &BTreeSet<String>,
    ) -> Result<(), String> {
        if self.timed.is_none() {
            if rotation.is_some() || !participants.is_empty() {
                return Err("timed operations not available in legacy monetary domain".into());
            }
            return self.apply_with_rewards(height, timestamp_ms, txs, offences, commands);
        }
        use crate::monetary_engine::YEAR_MS;
        let elapsed = self
            .money
            .timestamp_ms()
            .checked_sub(self.money.genesis_ms())
            .ok_or("time regression")?;
        let delta = timestamp_ms
            .checked_sub(self.money.timestamp_ms())
            .ok_or("time regression")?;
        if delta == 0 || delta > crate::monetary_replay::MAX_STEP_MS {
            return Err("timed block step too large".into());
        }
        let year = elapsed / YEAR_MS;
        let part = if year < 15 {
            delta.min(YEAR_MS - elapsed % YEAR_MS)
        } else {
            0
        };
        if participants
            .iter()
            .any(|signer| !self.set.members.iter().any(|m| &m.public_key == signer))
        {
            return Err("unknown reward participant".into());
        }
        let eligible = self
            .set
            .members
            .iter()
            .filter(|m| self.eligible(&m.public_key) && participants.contains(&m.public_key))
            .map(|m| fixed::<32>(&m.public_key).map(|k| address::from_public_key(&k)))
            .collect::<Result<Vec<_>, _>>()?;
        let mut next = self.clone();
        next.apply_inner(height, timestamp_ms, txs, offences, commands)?;
        let timed = next.timed.as_mut().ok_or("missing timed state")?;
        if part != 0 {
            for addr in &eligible {
                let entry = timed.weights.entry(addr.clone()).or_default();
                *entry = entry.checked_add(part).ok_or("reward weight overflow")?;
            }
        }
        if year < 15 && (timestamp_ms - self.money.genesis_ms()) / YEAR_MS > year {
            next.money
                .pay_weighted_rewards(self.money.issued(), &timed.weights)
                .map_err(|e| format!("{e:?}"))?;
            timed.weights.clear();
            if year + 1 < 15 {
                for addr in &eligible {
                    timed.weights.insert(addr.clone(), delta - part);
                }
            }
        }
        timed.timestamps.insert(height, timestamp_ms);
        let cutoff = timestamp_ms.saturating_sub(timed.terms.evidence_ms);
        timed.timestamps.retain(|_, ms| *ms >= cutoff);
        next.finish_rotation(timestamp_ms)?;
        if let Some(plan) = rotation {
            next.schedule_rotation(height, plan)?;
        }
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
        if let Some(timed) = &self.timed {
            codec::push_str(&mut b, "TIMED-STATE/V1");
            timed.terms.encode(&mut b);
            codec::push_u64(&mut b, timed.rotation_nonce);
            codec::push_u64(&mut b, self.policy.treasury_threshold as u64);
            codec::push_u64(&mut b, self.policy.treasury_signers.len() as u64);
            for signer in &self.policy.treasury_signers {
                codec::push_str(&mut b, signer);
            }
            codec::push_u64(&mut b, timed.timestamps.len() as u64);
            for (h, ms) in &timed.timestamps {
                codec::push_u64(&mut b, *h);
                codec::push_u64(&mut b, *ms);
            }
            codec::push_u64(&mut b, timed.weights.len() as u64);
            for (addr, weight) in &timed.weights {
                codec::push_str(&mut b, addr);
                codec::push_u64(&mut b, *weight);
            }
            if let Some(pending) = &timed.pending {
                codec::push_u8(&mut b, 1);
                codec::push_u64(&mut b, pending.ready_ms);
                codec::push_u64(&mut b, pending.plan.nonce);
                codec::push_u64(&mut b, pending.plan.height);
                codec::push_str(&mut b, &pending.plan.new_owner);
                codec::push_u64(&mut b, pending.plan.new_threshold as u64);
                codec::push_u64(&mut b, pending.plan.new_signers.len() as u64);
                for signer in &pending.plan.new_signers {
                    codec::push_str(&mut b, signer);
                }
            } else {
                codec::push_u8(&mut b, 0);
            }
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
    fn timed_bonds_evidence_and_release_guard() {
        let mut m = model();
        m.money.fund_genesis_community(400_000, 100_000).unwrap();
        m.lock_genesis_bonds(100_000).unwrap();
        m.enable_timed_terms(TimedTerms {
            unbond_ms: 6000,
            evidence_ms: 3000,
            treasury_recovery_ms: 2000,
            liquidity_key: key(40).verifying_key().to_bytes(),
        })
        .unwrap();
        let participants = (11..15).map(pk).collect();
        m.apply_timed_block(1, START + 1000, &[], &[], &[], None, &participants)
            .unwrap();
        let a = vote(&m, 11, 1, Ballot::Nil);
        let b = vote(&m, 11, 1, Ballot::Block("11".repeat(32)));
        let c = stake(&m, 11, 2, StakeAction::RequestUnbond);
        m.apply_timed_block(2, START + 2000, &[], &[], &[c], None, &participants)
            .unwrap();
        assert!(!m.eligible(&pk(11)));
        let c = stake(&m, 11, 3, StakeAction::Release);
        assert!(m
            .apply_timed_block(3, START + 3000, &[], &[], &[c], None, &participants)
            .is_err());
        m.apply_timed_block(
            3,
            START + 3000,
            &[],
            &[(a.clone(), b.clone())],
            &[],
            None,
            &participants,
        )
        .unwrap();
        assert_eq!(m.bonded(&pk(11)), 75_000);
        assert_eq!(m.money.issued(), crate::monetary_policy::GENESIS_SUPPLY);
        let c = stake(&m, 11, 4, StakeAction::Release);
        assert!(m
            .apply_timed_block(4, START + 8000, &[], &[], &[c], None, &participants)
            .is_err());
        let x = vote(&m, 12, 1, Ballot::Nil);
        let y = vote(&m, 12, 1, Ballot::Block("22".repeat(32)));
        assert!(m
            .apply_timed_block(4, START + 8000, &[], &[(x, y)], &[], None, &participants)
            .is_err());
        m.apply_timed_block(4, START + 8000, &[], &[], &[], None, &participants)
            .unwrap();
        assert_eq!(m.bonded(&pk(11)), 75_000);
    }
    #[test]
    fn timed_reward_boundary_uses_only_eligible_certified_participants() {
        let mut m = model();
        m.money.fund_genesis_community(400_000, 100_000).unwrap();
        m.lock_genesis_bonds(100_000).unwrap();
        m.enable_timed_terms(TimedTerms {
            unbond_ms: 6000,
            evidence_ms: 3000,
            treasury_recovery_ms: 2000,
            liquidity_key: key(40).verifying_key().to_bytes(),
        })
        .unwrap();
        // Seed the state just before the first year boundary, avoiding hundreds
        // of thousands of empty blocks in this targeted transition unit test.
        m.money
            .apply_candidate(1, START + YEAR_MS - 1000, &[])
            .unwrap();
        m.timed
            .as_mut()
            .unwrap()
            .weights
            .insert(addr(11), YEAR_MS - 1000);
        let participants = BTreeSet::from([pk(11), pk(12), pk(13)]);
        let budget = crate::monetary_policy::annual_reward_budget(1).unwrap();
        m.apply_timed_block(
            2,
            START + YEAR_MS + 1000,
            &[],
            &[],
            &[],
            None,
            &participants,
        )
        .unwrap();
        let short_share = (u128::from(budget) * 1000 / (4 * u128::from(YEAR_MS))) as u64;
        assert_eq!(m.money.balance(&addr(11)), 100_000 + budget / 4);
        assert_eq!(m.money.balance(&addr(12)), 100_000 + short_share);
        assert_eq!(m.money.balance(&addr(13)), 100_000 + short_share);
        assert_eq!(m.money.balance(&addr(14)), 100_000);
        assert_eq!(m.money.reward_pool(), budget - budget / 4 - 2 * short_share);
        assert_eq!(
            m.timed.as_ref().unwrap().weights.get(&addr(11)),
            Some(&1000)
        );
        assert!(!m.timed.as_ref().unwrap().weights.contains_key(&addr(14)));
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
