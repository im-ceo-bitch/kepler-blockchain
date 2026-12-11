//! Deterministic single-machine state transition engine.
//! Consensus and P2P not present: a locally constructed block is NOT a finalized block.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::{
    address,
    block::{transaction_root, Block},
    codec,
    tx::SignedTransfer,
    BASE_TRANSFER_GAS, SPD,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerError {
    BadGenesis,
    InvalidBlock,
    InvalidSignature,
    InvalidAddress,
    WrongChain,
    Expired,
    InvalidAmount,
    InvalidNonce,
    UnknownAsset,
    InsufficientFunds,
    InsufficientGas,
    ArithmeticOverflow,
}

impl std::fmt::Display for LedgerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}
impl std::error::Error for LedgerError {}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Asset {
    pub id: String,
    pub decimals: u8,
    pub initial_supply: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Account {
    pub nonce: u64,
    pub balances: BTreeMap<String, u64>,
}

impl Account {
    pub fn balance(&self, asset: &str) -> u64 {
        *self.balances.get(asset).unwrap_or(&0)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Genesis {
    pub chain_id: String,
    pub timestamp_ms: u64,
    pub assets: Vec<Asset>,
    pub accounts: BTreeMap<String, Account>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ledger {
    pub chain_id: String,
    pub assets: BTreeMap<String, Asset>,
    pub accounts: BTreeMap<String, Account>,
    pub fee_pool_spd: u64,
    pub genesis_hash: String,
    pub blocks: Vec<Block>,
    // Reconstructed from authenticated block history, never trusted from serialized Ledger.
    #[serde(skip)]
    identity_registry: Option<crate::identity::registry::IdentityRegistry>,
}

fn credit(acc: &mut Account, asset: &str, amount: u64) -> Result<(), LedgerError> {
    let updated = acc
        .balance(asset)
        .checked_add(amount)
        .ok_or(LedgerError::ArithmeticOverflow)?;
    acc.balances.insert(asset.into(), updated);
    Ok(())
}

fn debit(acc: &mut Account, asset: &str, amount: u64) -> Result<(), LedgerError> {
    let updated = acc
        .balance(asset)
        .checked_sub(amount)
        .ok_or(LedgerError::InsufficientFunds)?;
    acc.balances.insert(asset.into(), updated);
    Ok(())
}

pub(crate) fn state_root(
    assets: &BTreeMap<String, Asset>,
    accounts: &BTreeMap<String, Account>,
    fee_pool: u64,
) -> String {
    let mut b = b"SPIDER/STATE/V1\0".to_vec();
    codec::push_u64(&mut b, assets.len() as u64);
    for (id, asset) in assets {
        codec::push_str(&mut b, id);
        codec::push_u8(&mut b, asset.decimals);
        codec::push_u64(&mut b, asset.initial_supply);
    }
    codec::push_u64(&mut b, accounts.len() as u64);
    for (addr, account) in accounts {
        codec::push_str(&mut b, addr);
        codec::push_u64(&mut b, account.nonce);
        codec::push_u64(&mut b, account.balances.len() as u64);
        for (asset, balance) in &account.balances {
            codec::push_str(&mut b, asset);
            codec::push_u64(&mut b, *balance);
        }
    }
    codec::push_u64(&mut b, fee_pool);
    codec::hex_hash(&b)
}

/// Reserved namespace for an offline, fixed-supply native SPD genesis candidate.
/// The suffix commits to the exact genesis state and timestamp; legacy networks
/// retain their existing signing and genesis formats.
pub const PRIVATE_SPD_PREFIX: &str = "spider-private-spd-v1-";

pub fn private_spd_chain_id(timestamp_ms: u64, genesis_root: &str) -> String {
    let mut bytes = b"SPIDER/PRIVATE-SPD/GENESIS-DOMAIN/V1\0".to_vec();
    codec::push_u64(&mut bytes, timestamp_ms);
    codec::push_str(&mut bytes, genesis_root);
    format!("{}{}", PRIVATE_SPD_PREFIX, codec::hex_hash(&bytes))
}

pub fn mainnet_chain_id(timestamp_ms: u64, genesis_root: &str) -> String {
    let mut bytes = b"SPIDER/MAINNET/GENESIS-DOMAIN/V1\0".to_vec();
    codec::push_u64(&mut bytes, timestamp_ms);
    codec::push_str(&mut bytes, genesis_root);
    format!(
        "{}{}",
        crate::monetary_policy::MAINNET_PREFIX,
        codec::hex_hash(&bytes)
    )
}

impl Ledger {
    pub fn from_genesis(genesis: Genesis) -> Result<Self, LedgerError> {
        if genesis.chain_id.trim().is_empty() || genesis.assets.is_empty() {
            return Err(LedgerError::BadGenesis);
        }
        let mut assets = BTreeMap::new();
        for asset in genesis.assets {
            if asset.id.is_empty()
                || asset.id.len() > 32
                || asset.decimals > 18
                || assets.contains_key(&asset.id)
            {
                return Err(LedgerError::BadGenesis);
            }
            assets.insert(asset.id.clone(), asset);
        }
        if !assets.contains_key(SPD) {
            return Err(LedgerError::BadGenesis);
        }
        let mut issued: BTreeMap<String, u64> = BTreeMap::new();
        for (addr, acc) in &genesis.accounts {
            if !address::validate(addr) || acc.nonce != 0 {
                return Err(LedgerError::BadGenesis);
            }
            for (id, amount) in &acc.balances {
                if !assets.contains_key(id) {
                    return Err(LedgerError::BadGenesis);
                }
                let prev = *issued.get(id).unwrap_or(&0);
                issued.insert(
                    id.clone(),
                    prev.checked_add(*amount).ok_or(LedgerError::BadGenesis)?,
                );
            }
        }
        if assets
            .iter()
            .any(|(id, asset)| issued.get(id).copied().unwrap_or(0) != asset.initial_supply)
        {
            return Err(LedgerError::BadGenesis);
        }
        let genesis_root = state_root(&assets, &genesis.accounts, 0);
        if genesis.chain_id.starts_with(PRIVATE_SPD_PREFIX)
            && (genesis.timestamp_ms == 0
                || assets.len() != 1
                || assets[SPD].decimals != crate::SPD_DECIMALS
                || assets[SPD].initial_supply == 0
                || genesis
                    .accounts
                    .values()
                    .any(|account| account.balances.len() != 1 || account.balance(SPD) == 0)
                || genesis.chain_id != private_spd_chain_id(genesis.timestamp_ms, &genesis_root))
        {
            return Err(LedgerError::BadGenesis);
        }
        if genesis
            .chain_id
            .starts_with(crate::monetary_policy::MAINNET_PREFIX)
        {
            let mut actual: Vec<u64> = genesis.accounts.values().map(|a| a.balance(SPD)).collect();
            actual.sort_unstable();
            let mut expected: Vec<u64> = (0..6)
                .map(crate::monetary_policy::allocation_amount)
                .collect();
            expected.sort_unstable();
            if genesis.timestamp_ms == 0
                || assets.len() != 1
                || assets[SPD].decimals != crate::SPD_DECIMALS
                || assets[SPD].initial_supply != crate::monetary_policy::GENESIS_SUPPLY
                || genesis.accounts.values().any(|a| a.balances.len() != 1)
                || actual != expected
                || genesis.chain_id != mainnet_chain_id(genesis.timestamp_ms, &genesis_root)
            {
                return Err(LedgerError::BadGenesis);
            }
        }
        let mut fingerprint = b"SPIDER/GENESIS/V1\0".to_vec();
        codec::push_str(&mut fingerprint, &genesis.chain_id);
        codec::push_u64(&mut fingerprint, genesis.timestamp_ms);
        codec::push_str(&mut fingerprint, &genesis_root);
        let genesis_hash = codec::hex_hash(&fingerprint);
        let identity_registry = if crate::identity::commitment::identity_enabled(&genesis.chain_id)
        {
            Some(
                crate::identity::registry::IdentityRegistry::new(
                    &genesis.chain_id,
                    &genesis_hash,
                    0,
                )
                .map_err(|_| LedgerError::BadGenesis)?,
            )
        } else {
            None
        };
        Ok(Self {
            chain_id: genesis.chain_id,
            assets,
            accounts: genesis.accounts,
            fee_pool_spd: 0,
            genesis_hash,
            identity_registry,
            blocks: Vec::new(),
        })
    }

    pub fn identity_registry(&self) -> Option<&crate::identity::registry::IdentityRegistry> {
        self.identity_registry.as_ref()
    }

    fn check_identity_cache(&self) -> Result<(), LedgerError> {
        match (
            &self.identity_registry,
            crate::identity::commitment::identity_enabled(&self.chain_id),
        ) {
            (Some(registry), true)
                if registry.height() == self.height()
                    && registry.chain_id() == self.chain_id
                    && registry.genesis_hash() == self.genesis_hash =>
            {
                Ok(())
            }
            (None, false) => Ok(()),
            _ => Err(LedgerError::InvalidBlock),
        }
    }

    pub fn height(&self) -> u64 {
        self.blocks.len() as u64
    }

    pub fn balance(&self, addr: &str, asset: &str) -> u64 {
        self.accounts
            .get(addr)
            .map(|a| a.balance(asset))
            .unwrap_or(0)
    }

    pub fn nonce(&self, addr: &str) -> u64 {
        self.accounts.get(addr).map(|a| a.nonce).unwrap_or(0)
    }

    pub fn state_root(&self) -> String {
        state_root(&self.assets, &self.accounts, self.fee_pool_spd)
    }

    /// Check fixed-supply native SPD conservation, including accumulated fees.
    fn check_private_spd_supply(&self) -> Result<(), LedgerError> {
        if !self.chain_id.starts_with(PRIVATE_SPD_PREFIX) {
            return Ok(());
        }
        let asset = self.assets.get(SPD).ok_or(LedgerError::InvalidBlock)?;
        if self.assets.len() != 1 || asset.decimals != crate::SPD_DECIMALS {
            return Err(LedgerError::InvalidBlock);
        }
        let mut total = self.fee_pool_spd;
        for account in self.accounts.values() {
            if account.balances.keys().any(|key| key != SPD) {
                return Err(LedgerError::InvalidBlock);
            }
            total = total
                .checked_add(account.balance(SPD))
                .ok_or(LedgerError::ArithmeticOverflow)?;
        }
        if total != asset.initial_supply {
            return Err(LedgerError::InvalidBlock);
        }
        Ok(())
    }

    pub fn apply_transfer(
        &mut self,
        signed: &SignedTransfer,
        next_height: u64,
    ) -> Result<u64, LedgerError> {
        // Entire transition is atomic, including fee collection and receiver credit.
        let mut staged = self.clone();
        let fee = staged.apply_transfer_in_place(signed, next_height)?;
        staged.check_private_spd_supply()?;
        *self = staged;
        Ok(fee)
    }

    fn apply_transfer_in_place(
        &mut self,
        signed: &SignedTransfer,
        next_height: u64,
    ) -> Result<u64, LedgerError> {
        if self
            .chain_id
            .starts_with(crate::monetary_policy::MAINNET_PREFIX)
        {
            return Err(LedgerError::InvalidBlock);
        }
        let p = &signed.payload;
        if p.chain_id != self.chain_id {
            return Err(LedgerError::WrongChain);
        }
        if !address::validate(&p.sender) || !address::validate(&p.recipient) {
            return Err(LedgerError::InvalidAddress);
        }
        if !signed.verify_signature() {
            return Err(LedgerError::InvalidSignature);
        }
        if p.amount == 0 {
            return Err(LedgerError::InvalidAmount);
        }
        if next_height > p.expiry_height {
            return Err(LedgerError::Expired);
        }
        if !self.assets.contains_key(&p.asset_id) {
            return Err(LedgerError::UnknownAsset);
        }
        if p.gas_limit < BASE_TRANSFER_GAS || p.max_fee_per_gas == 0 {
            return Err(LedgerError::InsufficientGas);
        }
        let fee = BASE_TRANSFER_GAS
            .checked_mul(p.max_fee_per_gas)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        self.fee_pool_spd
            .checked_add(fee)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let sender = self.accounts.entry(p.sender.clone()).or_default();
        if sender.nonce != p.nonce {
            return Err(LedgerError::InvalidNonce);
        }
        if sender.balance(SPD) < fee {
            return Err(LedgerError::InsufficientFunds);
        }
        if p.asset_id == SPD {
            let total = p
                .amount
                .checked_add(fee)
                .ok_or(LedgerError::ArithmeticOverflow)?;
            debit(sender, SPD, total)?;
        } else {
            debit(sender, &p.asset_id, p.amount)?;
            debit(sender, SPD, fee)?;
        }
        sender.nonce = sender
            .nonce
            .checked_add(1)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let receiver = self.accounts.entry(p.recipient.clone()).or_default();
        credit(receiver, &p.asset_id, p.amount)?;
        self.fee_pool_spd += fee;
        Ok(fee)
    }

    /// Local block constructor. Does NOT prove BFT finality or provide P2P consensus.
    pub fn make_block(
        &self,
        txs: Vec<SignedTransfer>,
        timestamp_ms: u64,
    ) -> Result<Block, LedgerError> {
        self.make_block_with_identity(txs, Vec::new(), timestamp_ms)
    }

    pub fn make_block_with_identity(
        &self,
        txs: Vec<SignedTransfer>,
        operations: Vec<crate::identity::SignedOperation>,
        timestamp_ms: u64,
    ) -> Result<Block, LedgerError> {
        if self
            .chain_id
            .starts_with(crate::monetary_policy::MAINNET_PREFIX)
        {
            return Err(LedgerError::InvalidBlock);
        }
        self.check_identity_cache()?;
        if let Some(prev) = self.blocks.last() {
            if timestamp_ms < prev.timestamp_ms {
                return Err(LedgerError::InvalidBlock);
            }
        }
        let height = self
            .height()
            .checked_add(1)
            .ok_or(LedgerError::ArithmeticOverflow)?;
        let mut staged = self.clone();
        for tx in &txs {
            staged.apply_transfer_in_place(tx, height)?;
        }
        staged.check_private_spd_supply()?;
        let identity = match staged.identity_registry.as_mut() {
            Some(registry) => Some(
                crate::identity::commitment::IdentitySection::execute(registry, height, operations)
                    .map_err(|_| LedgerError::InvalidBlock)?,
            ),
            None if operations.is_empty() => None,
            None => return Err(LedgerError::InvalidBlock),
        };
        let mut block = Block {
            identity,
            height,
            prev_hash: self
                .blocks
                .last()
                .map(|b| b.hash.clone())
                .unwrap_or_else(|| self.genesis_hash.clone()),
            timestamp_ms,
            transactions_root: transaction_root(&txs),
            state_root: staged.state_root(),
            transactions: txs,
            hash: String::new(),
        };
        block.hash = block.calculate_hash();
        Ok(block)
    }

    /// Verify all transfers and roots independently before committing the block atomically.
    pub fn apply_block(&mut self, block: Block) -> Result<(), LedgerError> {
        if self
            .chain_id
            .starts_with(crate::monetary_policy::MAINNET_PREFIX)
        {
            return Err(LedgerError::InvalidBlock);
        }
        self.check_identity_cache()?;
        let expected_prev = self
            .blocks
            .last()
            .map(|b| b.hash.as_str())
            .unwrap_or(self.genesis_hash.as_str());
        if block.height
            != self
                .height()
                .checked_add(1)
                .ok_or(LedgerError::ArithmeticOverflow)?
            || block.prev_hash != expected_prev
            || block.hash != block.calculate_hash()
            || block.transactions_root != transaction_root(&block.transactions)
            || self
                .blocks
                .last()
                .is_some_and(|b| block.timestamp_ms < b.timestamp_ms)
        {
            return Err(LedgerError::InvalidBlock);
        }
        let mut staged = self.clone();
        for tx in &block.transactions {
            staged.apply_transfer_in_place(tx, block.height)?;
        }
        staged.check_private_spd_supply()?;
        if staged.state_root() != block.state_root {
            return Err(LedgerError::InvalidBlock);
        }
        match (staged.identity_registry.as_mut(), &block.identity) {
            (Some(registry), Some(section)) => section
                .verify_and_apply(registry, block.height)
                .map_err(|_| LedgerError::InvalidBlock)?,
            (None, None) => {}
            _ => return Err(LedgerError::InvalidBlock),
        }
        staged.blocks.push(block);
        *self = staged;
        Ok(())
    }
}

#[cfg(test)]
mod private_spd_tests {
    use super::*;
    use crate::tx::Transfer;
    use ed25519_dalek::SigningKey;

    fn candidate(timestamp: u64) -> (Genesis, SigningKey, String) {
        let owner = SigningKey::from_bytes(&[0x81; 32]);
        let receiver = SigningKey::from_bytes(&[0x82; 32]);
        let from = address::from_public_key(&owner.verifying_key().to_bytes());
        let to = address::from_public_key(&receiver.verifying_key().to_bytes());
        let asset = Asset {
            id: SPD.into(),
            decimals: crate::SPD_DECIMALS,
            initial_supply: 1_000_000_000,
        };
        let accounts = BTreeMap::from([(
            from,
            Account {
                nonce: 0,
                balances: BTreeMap::from([(SPD.into(), asset.initial_supply)]),
            },
        )]);
        let root = state_root(&BTreeMap::from([(SPD.into(), asset.clone())]), &accounts, 0);
        (
            Genesis {
                chain_id: private_spd_chain_id(timestamp, &root),
                timestamp_ms: timestamp,
                assets: vec![asset],
                accounts,
            },
            owner,
            to,
        )
    }

    #[test]
    fn genesis_commitment_and_supply_conservation() {
        let (genesis, key, to) = candidate(1800000000000);
        let mut ledger = Ledger::from_genesis(genesis.clone()).unwrap();
        let from = address::from_public_key(&key.verifying_key().to_bytes());
        let tx = Transfer {
            chain_id: genesis.chain_id.clone(),
            sender: from.clone(),
            recipient: to.clone(),
            asset_id: SPD.into(),
            amount: 123,
            nonce: 0,
            gas_limit: BASE_TRANSFER_GAS,
            max_fee_per_gas: 1,
            expiry_height: 10,
        }
        .sign(&key);
        let mut other = Ledger::from_genesis(candidate(1800000000001).0).unwrap();
        assert_eq!(other.apply_transfer(&tx, 1), Err(LedgerError::WrongChain));
        let block = ledger.make_block(vec![tx], 1800000000001).unwrap();
        ledger.apply_block(block).unwrap();
        assert_eq!(
            ledger.balance(&from, SPD) + ledger.balance(&to, SPD) + ledger.fee_pool_spd,
            1_000_000_000
        );
        let mut bad = genesis.clone();
        bad.timestamp_ms += 1;
        assert!(matches!(
            Ledger::from_genesis(bad),
            Err(LedgerError::BadGenesis)
        ));
        let mut bad = genesis;
        bad.assets[0].decimals = 8;
        assert!(matches!(
            Ledger::from_genesis(bad),
            Err(LedgerError::BadGenesis)
        ));
        ledger.fee_pool_spd += 1;
        assert_eq!(
            ledger.check_private_spd_supply(),
            Err(LedgerError::InvalidBlock)
        );
    }
}
