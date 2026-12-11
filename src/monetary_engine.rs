//! Offline M-01 state-transition candidate. NOT wired to consensus or persistence.
//! Draft timing, fee recipients and vesting rules require approval before activation.
use crate::{
    address, codec, monetary_policy as policy, tx::SignedTransfer, BASE_TRANSFER_GAS, SPD,
};
use std::collections::{BTreeMap, BTreeSet};

pub const YEAR_MS: u64 = 365 * 24 * 60 * 60 * 1000;
const YEARS: [u64; 6] = [12, 12, 4, 6, 8, 10];
const CLIFF: [u64; 6] = [0, 0, 1, 2, 0, 0];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MonetaryError {
    Configuration,
    Time,
    Transfer,
    Funds,
    Overflow,
    Invariant,
}

/// Draft: no initial unlock; continuous linear vesting AFTER cliff, no catch-up.
/// Only a consensus-authenticated time source may be used in a future live engine.
pub fn locked_amount(role: usize, elapsed_ms: u64) -> Option<u64> {
    locked_principal(role, elapsed_ms, 0)
}

fn locked_principal(role: usize, elapsed_ms: u64, initial_unlock: u64) -> Option<u64> {
    let end = *YEARS.get(role)? * YEAR_MS;
    let start = CLIFF[role] * YEAR_MS;
    let initial = policy::allocation_amount(role).checked_sub(initial_unlock)?;
    let progress = elapsed_ms.saturating_sub(start).min(end - start);
    let unlocked = (u128::from(initial) * u128::from(progress) / u128::from(end - start)) as u64;
    Some(initial - unlocked)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Account {
    balance: u64,
    nonce: u64,
}

/// Model only: configuration addresses MUST come from the independently verified
/// signed issuance manifest. This constructor is NOT a manifest verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonetaryState {
    chain_id: String,
    genesis_ms: u64,
    timestamp_ms: u64,
    height: u64,
    roles: [String; 6],
    validators: [String; 4],
    accounts: BTreeMap<String, Account>,
    // Authorized but unpaid budget is segregated; only the secured rehearsal may pay it.
    reward_pool: u64,
    // Nonzero only for the separately domain-bound funded genesis candidate.
    initial_community_unlock: u64,
    // Counts actual account funds + segregated budget, not circulating supply.
    issued: u64,
}

fn canonical_address(a: &str) -> bool {
    address::validate(a) && a == a.to_ascii_lowercase()
}

/// Reproduce the stage-1 genesis commitment. Equal-sized role swaps are bound
/// by the separately signed issuance manifest, not by this balance commitment.
pub(crate) fn expected_chain_id(genesis_ms: u64, roles: &[String; 6]) -> String {
    let mut b = b"SPIDER/STATE/V1\0".to_vec();
    codec::push_u64(&mut b, 1);
    codec::push_str(&mut b, SPD);
    codec::push_u8(&mut b, crate::SPD_DECIMALS);
    codec::push_u64(&mut b, policy::GENESIS_SUPPLY);
    let amounts: BTreeMap<_, _> = roles
        .iter()
        .enumerate()
        .map(|(i, a)| (a, policy::allocation_amount(i)))
        .collect();
    codec::push_u64(&mut b, amounts.len() as u64);
    for (a, amount) in amounts {
        codec::push_str(&mut b, a);
        codec::push_u64(&mut b, 0);
        codec::push_u64(&mut b, 1);
        codec::push_str(&mut b, SPD);
        codec::push_u64(&mut b, amount);
    }
    codec::push_u64(&mut b, 0);
    let mut domain = b"SPIDER/MAINNET/GENESIS-DOMAIN/V1\0".to_vec();
    codec::push_u64(&mut domain, genesis_ms);
    codec::push_str(&mut domain, &codec::hex_hash(&b));
    format!("{}{}", policy::MAINNET_PREFIX, codec::hex_hash(&domain))
}

impl MonetaryState {
    pub fn new(
        chain_id: String,
        genesis_ms: u64,
        roles: [String; 6],
        mut validators: [String; 4],
    ) -> Result<Self, MonetaryError> {
        let suffix = chain_id
            .strip_prefix(policy::MAINNET_PREFIX)
            .ok_or(MonetaryError::Configuration)?;
        if genesis_ms == 0
            || suffix.len() != 64
            || !suffix
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            return Err(MonetaryError::Configuration);
        }
        let mut seen = BTreeSet::new();
        if roles
            .iter()
            .chain(validators.iter())
            .any(|a| !canonical_address(a) || !seen.insert(a.clone()))
        {
            return Err(MonetaryError::Configuration);
        }
        if chain_id != expected_chain_id(genesis_ms, &roles) {
            return Err(MonetaryError::Configuration);
        }
        validators.sort();
        let accounts = roles
            .iter()
            .enumerate()
            .map(|(i, a)| {
                (
                    a.clone(),
                    Account {
                        balance: policy::allocation_amount(i),
                        nonce: 0,
                    },
                )
            })
            .collect();
        let state = Self {
            chain_id,
            genesis_ms,
            timestamp_ms: genesis_ms,
            height: 0,
            roles,
            validators,
            accounts,
            reward_pool: 0,
            initial_community_unlock: 0,
            issued: policy::GENESIS_SUPPLY,
        };
        state.check()?;
        Ok(state)
    }
    /// Only the offline replay adapter may replace the legacy candidate domain.
    pub(crate) fn bind_rehearsal(&mut self, chain_id: String) -> Result<(), MonetaryError> {
        if self.height != 0 || !chain_id.starts_with(policy::MAINNET_PREFIX) {
            return Err(MonetaryError::Configuration);
        }
        self.chain_id = chain_id;
        Ok(())
    }
    /// Genesis-only funding for a distinct, non-activated rehearsal domain.
    /// Four equal bonds are debited from the community role, never minted.
    /// The remaining initial unlock stays in the community custody account.
    pub(crate) fn fund_genesis_community(
        &mut self,
        unlock: u64,
        bond: u64,
    ) -> Result<(), MonetaryError> {
        let total_bonds = bond.checked_mul(4).ok_or(MonetaryError::Overflow)?;
        if self.height != 0
            || self.timestamp_ms != self.genesis_ms
            || self.initial_community_unlock != 0
            || self.issued != policy::GENESIS_SUPPLY
            || bond == 0
            || unlock < total_bonds
            || unlock > policy::allocation_amount(0)
            || self.validators.iter().any(|a| self.balance(a) != 0)
        {
            return Err(MonetaryError::Configuration);
        }
        let mut next = self.clone();
        next.initial_community_unlock = unlock;
        let community = next
            .accounts
            .get_mut(&next.roles[0])
            .ok_or(MonetaryError::Invariant)?;
        community.balance = community
            .balance
            .checked_sub(total_bonds)
            .ok_or(MonetaryError::Funds)?;
        for validator in next.validators.clone() {
            next.credit(&validator, bond)?;
        }
        next.check()?;
        *self = next;
        Ok(())
    }

    /// Transfer the genesis-unlocked remainder to an independent custody key.
    /// This is a distribution of existing funds, not a mint or a new vesting tranche.
    pub(crate) fn fund_liquidity_custody(
        &mut self,
        owner: &str,
        bond: u64,
    ) -> Result<(), MonetaryError> {
        if self.height != 0
            || self.timestamp_ms != self.genesis_ms
            || self.initial_community_unlock == 0
            || !canonical_address(owner)
            || self
                .roles
                .iter()
                .chain(self.validators.iter())
                .any(|a| a == owner)
            || self.accounts.contains_key(owner)
        {
            return Err(MonetaryError::Configuration);
        }
        let amount = self
            .initial_community_unlock
            .checked_sub(bond.checked_mul(4).ok_or(MonetaryError::Overflow)?)
            .ok_or(MonetaryError::Funds)?;
        let mut next = self.clone();
        let community = next
            .accounts
            .get_mut(&next.roles[0])
            .ok_or(MonetaryError::Invariant)?;
        community.balance = community
            .balance
            .checked_sub(amount)
            .ok_or(MonetaryError::Funds)?;
        next.credit(owner, amount)?;
        next.accounts.entry(owner.to_owned()).or_default();
        next.check()?;
        *self = next;
        Ok(())
    }

    pub(crate) fn initial_community_unlock(&self) -> u64 {
        self.initial_community_unlock
    }

    pub fn chain_id(&self) -> &str {
        &self.chain_id
    }
    pub fn timestamp_ms(&self) -> u64 {
        self.timestamp_ms
    }
    pub fn balance(&self, addr: &str) -> u64 {
        self.accounts.get(addr).map_or(0, |a| a.balance)
    }
    pub fn locked(&self, addr: &str) -> u64 {
        self.roles.iter().position(|a| a == addr).map_or(0, |i| {
            locked_principal(
                i,
                self.timestamp_ms - self.genesis_ms,
                if i == 0 {
                    self.initial_community_unlock
                } else {
                    0
                },
            )
            .expect("known role and valid principal")
        })
    }
    pub fn spendable(&self, addr: &str) -> u64 {
        self.balance(addr).saturating_sub(self.locked(addr))
    }
    pub fn issued(&self) -> u64 {
        self.issued
    }
    pub fn reward_pool(&self) -> u64 {
        self.reward_pool
    }
    pub fn height(&self) -> u64 {
        self.height
    }
    pub fn nonce(&self, addr: &str) -> u64 {
        self.accounts.get(addr).map_or(0, |a| a.nonce)
    }
    fn credit(&mut self, addr: &str, amount: u64) -> Result<(), MonetaryError> {
        if amount == 0 {
            return Ok(());
        }
        let acc = self.accounts.entry(addr.to_owned()).or_default();
        acc.balance = acc
            .balance
            .checked_add(amount)
            .ok_or(MonetaryError::Overflow)?;
        Ok(())
    }
    fn check(&self) -> Result<(), MonetaryError> {
        let elapsed = self
            .timestamp_ms
            .checked_sub(self.genesis_ms)
            .ok_or(MonetaryError::Time)?;
        let year = (elapsed / YEAR_MS).min(15) as u32;
        let authorized = policy::cumulative_reward_budget(year).ok_or(MonetaryError::Invariant)?;
        let total = self
            .accounts
            .values()
            .try_fold(self.reward_pool, |s, a| s.checked_add(a.balance))
            .ok_or(MonetaryError::Overflow)?;
        if total != self.issued
            || self.issued > policy::MAX_SUPPLY
            || self.reward_pool > authorized
            || self.issued != policy::GENESIS_SUPPLY + authorized
            || self.roles.iter().any(|a| self.balance(a) < self.locked(a))
        {
            return Err(MonetaryError::Invariant);
        }
        Ok(())
    }
    /// Atomic research transition. Fees are deferred until batch end, split per
    /// transaction (90/10), then validators share equally with sorted remainder.
    /// Rewards accrue ONLY to a segregated pool at completed year boundaries.
    /// This method alone provides no authority, staking, slashing, payout or finality.
    pub fn apply_candidate(
        &mut self,
        height: u64,
        timestamp_ms: u64,
        txs: &[SignedTransfer],
    ) -> Result<(), MonetaryError> {
        self.apply_candidate_guarded(height, timestamp_ms, txs, &BTreeMap::new())
    }
    // Only the isolated security rehearsal supplies these additional locks.
    pub(crate) fn apply_candidate_guarded(
        &mut self,
        height: u64,
        timestamp_ms: u64,
        txs: &[SignedTransfer],
        stake_locks: &BTreeMap<String, u64>,
    ) -> Result<(), MonetaryError> {
        if self.height.checked_add(1) != Some(height) || timestamp_ms < self.timestamp_ms {
            return Err(MonetaryError::Time);
        }
        let mut next = self.clone();
        next.height = height;
        next.timestamp_ms = timestamp_ms;
        let year = ((timestamp_ms - self.genesis_ms) / YEAR_MS).min(15) as u32;
        let authorized = policy::cumulative_reward_budget(year).ok_or(MonetaryError::Invariant)?;
        let previous_authorized = self
            .issued
            .checked_sub(policy::GENESIS_SUPPLY)
            .ok_or(MonetaryError::Invariant)?;
        let delta = authorized
            .checked_sub(previous_authorized)
            .ok_or(MonetaryError::Invariant)?;
        next.reward_pool = next
            .reward_pool
            .checked_add(delta)
            .ok_or(MonetaryError::Overflow)?;
        next.issued = policy::GENESIS_SUPPLY
            .checked_add(authorized)
            .ok_or(MonetaryError::Overflow)?;
        let (mut validator_fees, mut treasury_fees) = (0u64, 0u64);
        for tx in txs {
            let p = &tx.payload;
            if p.chain_id != next.chain_id
                || p.asset_id != SPD
                || p.amount == 0
                || p.expiry_height < height
                || p.gas_limit < BASE_TRANSFER_GAS
                || p.max_fee_per_gas == 0
                || !canonical_address(&p.recipient)
                || !tx.verify_signature()
                || next.nonce(&p.sender) != p.nonce
            {
                return Err(MonetaryError::Transfer);
            }
            let fee = BASE_TRANSFER_GAS
                .checked_mul(p.max_fee_per_gas)
                .ok_or(MonetaryError::Overflow)?;
            let debit = p.amount.checked_add(fee).ok_or(MonetaryError::Overflow)?;
            if next
                .spendable(&p.sender)
                .saturating_sub(stake_locks.get(&p.sender).copied().unwrap_or(0))
                < debit
            {
                return Err(MonetaryError::Funds);
            }
            let sender = next
                .accounts
                .get_mut(&p.sender)
                .ok_or(MonetaryError::Funds)?;
            sender.balance = sender
                .balance
                .checked_sub(debit)
                .ok_or(MonetaryError::Funds)?;
            sender.nonce = sender.nonce.checked_add(1).ok_or(MonetaryError::Overflow)?;
            next.credit(&p.recipient, p.amount)?;
            let (v, t) = policy::fee_budget(fee);
            validator_fees = validator_fees
                .checked_add(v)
                .ok_or(MonetaryError::Overflow)?;
            treasury_fees = treasury_fees
                .checked_add(t)
                .ok_or(MonetaryError::Overflow)?;
        }
        let treasury = next.roles[1].clone();
        next.credit(&treasury, treasury_fees)?;
        for (i, addr) in next.validators.clone().iter().enumerate() {
            let share = validator_fees / 4
                + if (i as u64) < validator_fees % 4 {
                    1
                } else {
                    0
                };
            next.credit(addr, share)?;
        }
        next.check()?;
        *self = next;
        Ok(())
    }
    /// Rehearsal only: pay at most the newly authorized budget, to a canonical
    /// subset of the four validators. Retained past budgets are not redistributed.
    pub(crate) fn pay_new_rewards(
        &mut self,
        previous_issued: u64,
        recipients: &[String],
    ) -> Result<(), MonetaryError> {
        let budget = self
            .issued
            .checked_sub(previous_issued)
            .ok_or(MonetaryError::Invariant)?;
        if recipients.len() > 4
            || recipients.windows(2).any(|w| w[0] >= w[1])
            || recipients.iter().any(|a| !self.validators.contains(a))
        {
            return Err(MonetaryError::Configuration);
        }
        if recipients.is_empty() || budget == 0 {
            return Ok(());
        }
        let mut next = self.clone();
        next.reward_pool = next
            .reward_pool
            .checked_sub(budget)
            .ok_or(MonetaryError::Invariant)?;
        let n = recipients.len() as u64;
        for (i, recipient) in recipients.iter().enumerate() {
            next.credit(
                recipient,
                budget / n + if (i as u64) < budget % n { 1 } else { 0 },
            )?;
        }
        next.check()?;
        *self = next;
        Ok(())
    }
    /// Time-weighted candidate: each validator earns at most one quarter of the
    /// annual budget. Fractions and unearned funds stay in the segregated pool.
    pub(crate) fn pay_weighted_rewards(
        &mut self,
        previous_issued: u64,
        weights: &BTreeMap<String, u64>,
    ) -> Result<(), MonetaryError> {
        let budget = self
            .issued
            .checked_sub(previous_issued)
            .ok_or(MonetaryError::Invariant)?;
        if weights.len() > 4
            || weights
                .iter()
                .any(|(a, w)| !self.validators.contains(a) || *w > YEAR_MS)
        {
            return Err(MonetaryError::Configuration);
        }
        let mut next = self.clone();
        for (addr, weight) in weights {
            let share =
                (u128::from(budget) * u128::from(*weight) / (4 * u128::from(YEAR_MS))) as u64;
            next.reward_pool = next
                .reward_pool
                .checked_sub(share)
                .ok_or(MonetaryError::Invariant)?;
            next.credit(addr, share)?;
        }
        next.check()?;
        *self = next;
        Ok(())
    }
    pub(crate) fn genesis_ms(&self) -> u64 {
        self.genesis_ms
    }

    /// Migrate custody, including the remaining vesting obligation, to a fresh
    /// address. Preserve the retired account nonce to prevent transfer replay.
    pub(crate) fn rotate_treasury(&mut self, new_address: &str) -> Result<(), MonetaryError> {
        if !canonical_address(new_address)
            || self
                .roles
                .iter()
                .chain(self.validators.iter())
                .any(|a| a == new_address)
            || self.accounts.contains_key(new_address)
        {
            return Err(MonetaryError::Configuration);
        }
        let mut next = self.clone();
        let old = next
            .accounts
            .get_mut(&next.roles[1])
            .ok_or(MonetaryError::Invariant)?;
        let amount = std::mem::take(&mut old.balance);
        next.roles[1] = new_address.to_owned();
        next.credit(new_address, amount)?;
        // Even a zero-balance replacement must reserve its account identity.
        next.accounts.entry(new_address.to_owned()).or_default();
        next.check()?;
        *self = next;
        Ok(())
    }

    pub(crate) fn security_scope(&self) -> (&str, &[String; 6], &[String; 4]) {
        (&self.chain_id, &self.roles, &self.validators)
    }
    // Rehearsal-only redistribution. No mint, burn, or external entry point.
    pub(crate) fn security_penalty(
        &mut self,
        sender: &str,
        amount: u64,
    ) -> Result<(), MonetaryError> {
        if amount == 0
            || !self.validators.iter().any(|a| a == sender)
            || self.spendable(sender) < amount
        {
            return Err(MonetaryError::Funds);
        }
        let mut next = self.clone();
        let account = next.accounts.get_mut(sender).ok_or(MonetaryError::Funds)?;
        account.balance = account
            .balance
            .checked_sub(amount)
            .ok_or(MonetaryError::Funds)?;
        let recipient = next.roles[5].clone();
        next.credit(&recipient, amount)?;
        next.check()?;
        *self = next;
        Ok(())
    }
    /// Experimental canonical commitment, not the deployed Ledger state root.
    pub fn state_root(&self) -> String {
        let mut b = if self.initial_community_unlock == 0 {
            b"SPIDER/M01/RESEARCH-STATE/V1\0".to_vec()
        } else {
            let mut bytes = b"SPIDER/M01/FUNDED-REHEARSAL-STATE/V1\0".to_vec();
            codec::push_u64(&mut bytes, self.initial_community_unlock);
            bytes
        };
        codec::push_str(&mut b, &self.chain_id);
        for n in [
            self.genesis_ms,
            self.timestamp_ms,
            self.height,
            self.issued,
            self.reward_pool,
        ] {
            codec::push_u64(&mut b, n);
        }
        for a in self.roles.iter().chain(self.validators.iter()) {
            codec::push_str(&mut b, a);
        }
        codec::push_u64(&mut b, self.accounts.len() as u64);
        for (a, account) in &self.accounts {
            codec::push_str(&mut b, a);
            codec::push_u64(&mut b, account.balance);
            codec::push_u64(&mut b, account.nonce);
        }
        codec::hex_hash(&b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tx::Transfer;
    use ed25519_dalek::SigningKey;
    const START: u64 = 1_800_000_000_000;
    fn key(i: u8) -> SigningKey {
        SigningKey::from_bytes(&[i; 32])
    }
    fn addr(i: u8) -> String {
        address::from_public_key(&key(i).verifying_key().to_bytes())
    }
    fn model() -> MonetaryState {
        let roles = std::array::from_fn(|i| addr(i as u8 + 1));
        MonetaryState::new(
            expected_chain_id(START, &roles),
            START,
            roles,
            std::array::from_fn(|i| addr(i as u8 + 11)),
        )
        .unwrap()
    }
    fn tx(m: &MonetaryState, sender: u8, amount: u64, nonce: u64) -> SignedTransfer {
        Transfer {
            chain_id: m.chain_id.clone(),
            sender: addr(sender),
            recipient: addr(20),
            asset_id: SPD.into(),
            amount,
            nonce,
            gas_limit: BASE_TRANSFER_GAS,
            max_fee_per_gas: 1,
            expiry_height: 100,
        }
        .sign(&key(sender))
    }
    #[test]
    fn vesting_and_cap() {
        let mut m = model();
        assert_eq!(m.spendable(&addr(4)), 0);
        assert_eq!(
            locked_amount(3, 2 * YEAR_MS),
            Some(policy::allocation_amount(3))
        );
        assert_eq!(
            locked_amount(3, 4 * YEAR_MS),
            Some(policy::allocation_amount(3) / 2)
        );
        assert_eq!(locked_amount(3, 6 * YEAR_MS), Some(0));
        for y in 1..=16 {
            m.apply_candidate(y, START + y * YEAR_MS, &[]).unwrap();
            assert_eq!(
                m.issued(),
                policy::GENESIS_SUPPLY
                    + policy::cumulative_reward_budget(y.min(15) as u32).unwrap()
            );
        }
        assert_eq!(m.issued(), policy::MAX_SUPPLY);
        assert_eq!(m.reward_pool(), policy::VALIDATOR_RESERVE);
    }
    #[test]
    fn funded_genesis_preserves_supply_and_vesting_principal() {
        let mut m = model();
        let initial = m.clone();
        let unlock = 10_000_000_000_000_000;
        let bond = 1_000_000_000_000_000;
        for (u, b) in [
            (0, bond),
            (unlock, u64::MAX),
            (policy::allocation_amount(0) + 1, bond),
            (unlock, 0),
        ] {
            assert!(m.fund_genesis_community(u, b).is_err());
            assert_eq!(m, initial);
        }
        m.fund_genesis_community(unlock, bond).unwrap();
        assert_eq!(m.issued(), policy::GENESIS_SUPPLY);
        assert_eq!(m.spendable(&addr(1)), unlock - 4 * bond);
        assert_eq!(m.locked(&addr(1)), policy::allocation_amount(0) - unlock);
        assert_eq!(m.balance(&addr(11)), bond);
        assert_ne!(m.state_root(), initial.state_root());
        let funded = m.clone();
        assert!(m.fund_genesis_community(unlock, bond).is_err());
        assert_eq!(m, funded);
        for y in 1..=16 {
            m.apply_candidate(y, START + y * YEAR_MS, &[]).unwrap();
            let principal = policy::allocation_amount(0) - unlock;
            let vested = (u128::from(principal) * u128::from(y.min(12)) / 12) as u64;
            assert_eq!(m.locked(&addr(1)), principal - vested);
            assert_eq!(m.locked(&addr(4)), locked_amount(3, y * YEAR_MS).unwrap());
            assert_eq!(
                m.issued(),
                policy::GENESIS_SUPPLY
                    + policy::cumulative_reward_budget(y.min(15) as u32).unwrap()
            );
        }
        assert_eq!(m.issued(), policy::MAX_SUPPLY);
        assert_eq!(m.reward_pool(), policy::VALIDATOR_RESERVE);
    }

    #[test]
    fn weighted_rewards_conserve_unearned_budget() {
        let mut m = model();
        let before = m.issued();
        m.apply_candidate(1, START + YEAR_MS, &[]).unwrap();
        let budget = policy::annual_reward_budget(1).unwrap();
        let validators = m.validators.clone();
        let weights = BTreeMap::from([
            (validators[0].clone(), YEAR_MS),
            (validators[1].clone(), YEAR_MS / 2),
        ]);
        m.pay_weighted_rewards(before, &weights).unwrap();
        assert_eq!(m.balance(&validators[0]), budget / 4);
        assert_eq!(m.balance(&validators[1]), budget / 8);
        assert_eq!(m.reward_pool(), budget - budget / 4 - budget / 8);
        assert_eq!(m.issued(), before + budget);
        let snapshot = m.clone();
        assert!(m
            .pay_weighted_rewards(
                m.issued(),
                &BTreeMap::from([(validators[0].clone(), YEAR_MS + 1)])
            )
            .is_err());
        assert_eq!(m, snapshot);
    }
    #[test]
    fn atomic_failures_and_fees() {
        let mut m = model();
        let t = tx(&m, 4, 100, 0);
        let original = m.clone();
        assert_eq!(
            m.apply_candidate(1, START + YEAR_MS, &[t]),
            Err(MonetaryError::Funds)
        );
        assert_eq!(m, original);
        let good = tx(&m, 4, 100, 0);
        let bad = tx(&m, 4, 100, 2);
        assert_eq!(
            m.apply_candidate(1, START + 3 * YEAR_MS, &[good.clone(), bad]),
            Err(MonetaryError::Transfer)
        );
        assert_eq!(m, original);
        m.apply_candidate(1, START + 3 * YEAR_MS, &[good.clone()])
            .unwrap();
        assert_eq!(m.balance(&addr(20)), 100);
        assert_eq!(m.balance(&addr(2)), policy::allocation_amount(1) + 2100);
        assert_eq!((11..15).map(|i| m.balance(&addr(i))).sum::<u64>(), 18900);
        let committed = m.clone();
        assert_eq!(
            m.apply_candidate(2, START + 3 * YEAR_MS, &[good]),
            Err(MonetaryError::Transfer)
        );
        assert_eq!(m.apply_candidate(2, START, &[]), Err(MonetaryError::Time));
        assert_eq!(m, committed);
    }
    #[test]
    fn commitment_replay_and_config() {
        let mut a = model();
        let mut b = model();
        let t = tx(&a, 1, 100, 0);
        a.apply_candidate(1, START + YEAR_MS, &[t.clone()]).unwrap();
        b.apply_candidate(1, START + YEAR_MS, &[t]).unwrap();
        assert_eq!(a.state_root(), b.state_root());
        let mut roles = a.roles.clone();
        roles[3] = roles[4].clone();
        assert!(
            MonetaryState::new(a.chain_id.clone(), START, roles, a.validators.clone()).is_err()
        );
        assert!(MonetaryState::new(
            "spider-devnet-1".into(),
            START,
            a.roles.clone(),
            a.validators.clone()
        )
        .is_err());
        assert!(MonetaryState::new(
            a.chain_id.clone(),
            START + 1,
            a.roles.clone(),
            a.validators.clone()
        )
        .is_err());
        let mut roles = a.roles.clone();
        roles[0] = addr(30);
        assert!(
            MonetaryState::new(a.chain_id.clone(), START, roles, a.validators.clone()).is_err()
        );
    }
}
