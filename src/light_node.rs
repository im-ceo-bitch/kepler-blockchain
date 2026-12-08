//! Portable SpiderBFT light verifier, research protocol v0.5.2.
//! No network, signing keys, payments, storage or validator execution.
//! All inputs except locally pinned anchors and protected checkpoints are untrusted.
use crate::{
    address,
    consensus::ValidatorSet,
    finality_gate::FinalityEvidence,
    identity::{
        commitment::{identity_enabled, operations_root},
        names::{NameMatch, NameRecord},
        registry::{DeviceRecord, IdentityRecord, IdentityRegistry},
        DeviceRole,
    },
    ledger::{state_root, Account, Asset, Ledger},
    DEVNET_CHAIN_ID, SPD,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MAX_EVIDENCE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_BATCH_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_BATCH: usize = 128;
pub const MAX_BALANCE_SNAPSHOT_BYTES: usize = 1024 * 1024;

fn hash_ok(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Supplied independently of the proof provider (e.g. authenticated app config).
/// This protocol supports exactly one static validator set per pinned chain.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TrustAnchor {
    pub chain_id: String,
    pub genesis_hash: String,
    pub validator_set_hash: String,
}

/// Restore ONLY from rollback-protected trusted local storage, never from RPC.
/// A host must persist the whole record atomically before publishing verified state.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub anchor: TrustAnchor,
    pub height: u64,
    pub block_hash: String,
    pub timestamp_ms: u64,
    pub balance_root: String,
    pub identity_root: Option<String>,
}

/// Host-chosen policy and trusted local clock. A recent signed timestamp is NOT
/// proof that the provider supplied the latest block or that a key is not revoked now.
#[derive(Clone, Copy, Debug)]
pub struct FreshnessPolicy {
    pub now_ms: u64,
    pub max_age_ms: u64,
    pub max_future_ms: u64,
    /// Minimum height known to the host from its locally trusted high-water state.
    pub min_height: u64,
}

#[derive(Clone)]
pub struct LightNode {
    anchor: TrustAnchor,
    set: ValidatorSet,
    checkpoint: Option<Checkpoint>,
}
impl LightNode {
    pub fn new(anchor: TrustAnchor, set: ValidatorSet) -> Result<Self, String> {
        set.ensure_valid().map_err(|e| e.to_string())?;
        if !(anchor.chain_id == DEVNET_CHAIN_ID || identity_enabled(&anchor.chain_id))
            || !hash_ok(&anchor.genesis_hash)
            || !hash_ok(&anchor.validator_set_hash)
            || set.chain_id != anchor.chain_id
            || set.genesis_hash != anchor.genesis_hash
            || set.hash() != anchor.validator_set_hash
        {
            return Err("untrusted network or validator set".into());
        }
        for member in &set.members {
            let bytes: [u8; 32] = hex::decode(&member.public_key)
                .map_err(|_| "invalid validator key")?
                .try_into()
                .map_err(|_| "invalid validator key length")?;
            let key = ed25519_dalek::VerifyingKey::from_bytes(&bytes)
                .map_err(|_| "invalid validator key")?;
            if key.is_weak() || key.to_bytes() != bytes {
                return Err("weak or noncanonical validator key".into());
            }
        }
        Ok(Self {
            anchor,
            set,
            checkpoint: None,
        })
    }
    pub fn resume_trusted(
        anchor: TrustAnchor,
        set: ValidatorSet,
        checkpoint: Checkpoint,
    ) -> Result<Self, String> {
        let mut node = Self::new(anchor, set)?;
        if checkpoint.anchor != node.anchor
            || checkpoint.height == 0
            || !hash_ok(&checkpoint.block_hash)
            || !hash_ok(&checkpoint.balance_root)
            || checkpoint
                .identity_root
                .as_deref()
                .is_some_and(|r| !hash_ok(r))
            || checkpoint.identity_root.is_some() != identity_enabled(&node.anchor.chain_id)
        {
            return Err("invalid local checkpoint".into());
        }
        node.checkpoint = Some(checkpoint);
        Ok(node)
    }
    pub fn checkpoint(&self) -> Option<&Checkpoint> {
        self.checkpoint.as_ref()
    }
    pub fn height(&self) -> u64 {
        self.checkpoint.as_ref().map_or(0, |c| c.height)
    }
    pub fn follow_wire(&mut self, bytes: &[u8]) -> Result<(), String> {
        if bytes.is_empty() || bytes.len() > MAX_EVIDENCE_BYTES {
            return Err("invalid evidence size".into());
        }
        let evidence: FinalityEvidence =
            serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        self.follow(&evidence)
    }
    /// Transactional batch: a bad certificate leaves the old high-water mark unchanged.
    pub fn follow_batch(&mut self, records: &[Vec<u8>]) -> Result<(), String> {
        if records.is_empty() || records.len() > MAX_BATCH {
            return Err("invalid batch length".into());
        }
        let mut total = 0usize;
        for record in records {
            total = total.checked_add(record.len()).ok_or("batch overflow")?;
            if total > MAX_BATCH_BYTES {
                return Err("oversized batch".into());
            }
        }
        let mut staged = self.clone();
        for record in records {
            staged.follow_wire(record)?;
        }
        *self = staged;
        Ok(())
    }
    fn follow(&mut self, evidence: &FinalityEvidence) -> Result<(), String> {
        let block = &evidence.proposal.block;
        let previous = self.checkpoint.as_ref();
        let expected_parent =
            previous.map_or(self.anchor.genesis_hash.as_str(), |c| c.block_hash.as_str());
        if self.height().checked_add(1) != Some(block.height)
            || block.prev_hash != expected_parent
            || previous.is_some_and(|c| block.timestamp_ms < c.timestamp_ms)
            || !hash_ok(&block.state_root)
        {
            return Err("noncontiguous, regressive or malformed block".into());
        }
        let identity_root = match (&block.identity, self.anchor.chain_id.as_str()) {
            (Some(section), chain) if identity_enabled(chain) => {
                if !hash_ok(&section.state_root)
                    || operations_root(&section.operations)? != section.operations_root
                {
                    return Err("invalid identity commitment".into());
                }
                Some(section.state_root.clone())
            }
            (None, DEVNET_CHAIN_ID) => None,
            _ => return Err("identity protocol version mismatch".into()),
        };
        // Reuse the chain's exact signed proposal, prevote, precommit and view-change verifier.
        evidence.verify_certificate(&self.set)?;
        self.checkpoint = Some(Checkpoint {
            anchor: self.anchor.clone(),
            height: block.height,
            block_hash: block.hash.clone(),
            timestamp_ms: block.timestamp_ms,
            balance_root: block.state_root.clone(),
            identity_root,
        });
        Ok(())
    }
    pub fn require_recent(&self, policy: FreshnessPolicy) -> Result<(), String> {
        let c = self.checkpoint.as_ref().ok_or("no verified checkpoint")?;
        if policy.max_age_ms == 0
            || c.height < policy.min_height
            || c.timestamp_ms > policy.now_ms.saturating_add(policy.max_future_ms)
            || policy.now_ms.saturating_sub(c.timestamp_ms) > policy.max_age_ms
        {
            return Err("checkpoint outside freshness policy".into());
        }
        Ok(())
    }
    /// Full authenticated snapshot, not a compact Merkle proof. No RPC assertion is trusted.
    pub fn verify_identity_snapshot(&self, bytes: &[u8]) -> Result<IdentityRegistry, String> {
        let c = self.checkpoint.as_ref().ok_or("no verified checkpoint")?;
        let root = c
            .identity_root
            .as_deref()
            .ok_or("identity protocol inactive")?;
        IdentityRegistry::from_snapshot(
            bytes,
            &self.anchor.chain_id,
            &self.anchor.genesis_hash,
            c.height,
            root,
        )
        .map_err(|e| e.to_string())
    }
    /// Active enrollment at this checkpoint only. Messenger key possession and
    /// session authentication are distinct operations for later blocks.
    pub fn verify_device(
        &self,
        bytes: &[u8],
        identity_id: &str,
        device_key: &str,
        role: DeviceRole,
        policy: FreshnessPolicy,
    ) -> Result<(IdentityRecord, DeviceRecord), String> {
        self.require_recent(policy)?;
        let registry = self.verify_identity_snapshot(bytes)?;
        let record = registry
            .identity(identity_id)
            .ok_or("identity not registered")?;
        let device = registry
            .active_device(identity_id, device_key)
            .ok_or("device absent or revoked")?;
        if device.role != role {
            return Err("wrong device role".into());
        }
        Ok((record.clone(), device.clone()))
    }
    /// Exact resolution from a recent, authenticated full registry. No indexer trust.
    pub fn resolve_name(
        &self,
        bytes: &[u8],
        query: &str,
        policy: FreshnessPolicy,
    ) -> Result<Option<NameRecord>, String> {
        self.require_recent(policy)?;
        self.verify_identity_snapshot(bytes)?
            .resolve_name(query)
            .map_err(|e| e.to_string())
    }
    pub fn search_names(
        &self,
        bytes: &[u8],
        query: &str,
        limit: usize,
        policy: FreshnessPolicy,
    ) -> Result<Vec<NameMatch>, String> {
        self.require_recent(policy)?;
        self.verify_identity_snapshot(bytes)?
            .search_names(query, limit)
            .map_err(|e| e.to_string())
    }
    pub fn verify_balance_snapshot(&self, bytes: &[u8]) -> Result<VerifiedBalances, String> {
        let c = self.checkpoint.as_ref().ok_or("no verified checkpoint")?;
        if bytes.is_empty() || bytes.len() > MAX_BALANCE_SNAPSHOT_BYTES {
            return Err("invalid financial snapshot size".into());
        }
        let snapshot: BalanceSnapshot = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        snapshot.validate()?;
        if snapshot.chain_id != self.anchor.chain_id
            || snapshot.genesis_hash != self.anchor.genesis_hash
            || snapshot.height != c.height
            || snapshot.block_hash != c.block_hash
            || state_root(&snapshot.assets, &snapshot.accounts, snapshot.fee_pool_spd)
                != c.balance_root
            || serde_json::to_vec(&snapshot)
                .map_err(|e| e.to_string())?
                .as_slice()
                != bytes
        {
            return Err("financial snapshot mismatch or noncanonical encoding".into());
        }
        Ok(VerifiedBalances { snapshot })
    }
}

/// The current chain commits the full sorted map, not a Merkle tree. The snapshot
/// carries that exact preimage; no invented compact proof or consensus change.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BalanceSnapshot {
    chain_id: String,
    genesis_hash: String,
    height: u64,
    block_hash: String,
    assets: BTreeMap<String, Asset>,
    accounts: BTreeMap<String, Account>,
    fee_pool_spd: u64,
}
impl BalanceSnapshot {
    fn validate(&self) -> Result<(), String> {
        if !self.assets.contains_key(SPD)
            || self.assets.iter().any(|(id, asset)| id != &asset.id)
            || self.accounts.iter().any(|(addr, account)| {
                !address::validate(addr)
                    || account
                        .balances
                        .keys()
                        .any(|id| !self.assets.contains_key(id))
            })
        {
            return Err("invalid financial snapshot structure".into());
        }
        Ok(())
    }
    /// Provider helper. The caller must source the ledger from a certified journal.
    /// Client-side verification is mandatory even if the provider is honest.
    pub fn from_ledger(ledger: &Ledger) -> Result<Vec<u8>, String> {
        let block = ledger.blocks.last().ok_or("no finalized height")?;
        let snapshot = Self {
            chain_id: ledger.chain_id.clone(),
            genesis_hash: ledger.genesis_hash.clone(),
            height: ledger.height(),
            block_hash: block.hash.clone(),
            assets: ledger.assets.clone(),
            accounts: ledger.accounts.clone(),
            fee_pool_spd: ledger.fee_pool_spd,
        };
        snapshot.validate()?;
        if ledger.state_root() != block.state_root {
            return Err("provider ledger state differs from block".into());
        }
        let bytes = serde_json::to_vec(&snapshot).map_err(|e| e.to_string())?;
        if bytes.len() > MAX_BALANCE_SNAPSHOT_BYTES {
            return Err("financial snapshot exceeds research limit".into());
        }
        Ok(bytes)
    }
}

/// Not deserializable: only the verifier can construct it.
pub struct VerifiedBalances {
    snapshot: BalanceSnapshot,
}
impl VerifiedBalances {
    pub fn height(&self) -> u64 {
        self.snapshot.height
    }
    pub fn balance(&self, address: &str, asset: &str) -> Result<u64, String> {
        if !crate::address::validate(address) || !self.snapshot.assets.contains_key(asset) {
            return Err("invalid address or unknown asset".into());
        }
        Ok(self
            .snapshot
            .accounts
            .get(address)
            .map_or(0, |a| a.balance(asset)))
    }
}
