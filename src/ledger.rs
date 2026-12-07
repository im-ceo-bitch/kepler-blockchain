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

fn state_root(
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
        let mut fingerprint = b"SPIDER/GENESIS/V1\0".to_vec();
        codec::push_str(&mut fingerprint, &genesis.chain_id);
        codec::push_u64(&mut fingerprint, genesis.timestamp_ms);
        codec::push_str(&mut fingerprint, &genesis_root);
        let genesis_hash = codec::hex_hash(&fingerprint);
        let identity_registry =
            if genesis.chain_id == crate::identity::commitment::IDENTITY_CHAIN_ID {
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
            self.chain_id == crate::identity::commitment::IDENTITY_CHAIN_ID,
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

    pub fn apply_transfer(
        &mut self,
        signed: &SignedTransfer,
        next_height: u64,
    ) -> Result<u64, LedgerError> {
        // Entire transition is atomic, including fee collection and receiver credit.
        let mut staged = self.clone();
        let fee = staged.apply_transfer_in_place(signed, next_height)?;
        *self = staged;
        Ok(fee)
    }

    fn apply_transfer_in_place(
        &mut self,
        signed: &SignedTransfer,
        next_height: u64,
    ) -> Result<u64, LedgerError> {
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
