//! Block 05: certificate-following client with pinned static membership.
//! Research only: the existing BFT protocol is not formally proven live/safe.
//! A full canonical registry snapshot is authenticated, not a compact Merkle proof.
use super::{
    commitment::{operations_root, IDENTITY_CHAIN_ID},
    registry::{IdentityRegistry, MAX_SNAPSHOT_BYTES},
};
use crate::{consensus::ValidatorSet, finality_gate::FinalityEvidence};

pub const MAX_EVIDENCE_BYTES: usize = 4 * 1024 * 1024;

/// Construct only from a locally pinned genesis hash and validator-set hash.
/// An RPC response must never be the source of these trust anchors.
pub struct LightClient {
    set: ValidatorSet,
    height: u64,
    hash: String,
    timestamp: u64,
    identity_root: Option<String>,
}
impl LightClient {
    pub fn new(
        set: ValidatorSet,
        pinned_genesis: &str,
        pinned_set_hash: &str,
    ) -> Result<Self, String> {
        set.ensure_valid().map_err(|e| e.to_string())?;
        if set.chain_id != IDENTITY_CHAIN_ID
            || set.genesis_hash != pinned_genesis
            || set.hash() != pinned_set_hash
        {
            return Err("untrusted identity network or membership".into());
        }
        for member in &set.members {
            super::key(&member.public_key).map_err(|_| "invalid validator key")?;
        }
        Ok(Self {
            hash: set.genesis_hash.clone(),
            set,
            height: 0,
            timestamp: 0,
            identity_root: None,
        })
    }
    /// Restore ONLY an authenticated checkpoint saved by this client in local
    /// protected storage. Never construct it from a remote RPC response.
    pub fn resume_trusted(
        set: ValidatorSet,
        pinned_genesis: &str,
        pinned_set_hash: &str,
        height: u64,
        hash: &str,
        timestamp_ms: u64,
        identity_root: &str,
    ) -> Result<Self, String> {
        let mut client = Self::new(set, pinned_genesis, pinned_set_hash)?;
        if height == 0 {
            return Err("checkpoint height must be positive".into());
        }
        super::exact_hex::<32>(hash, super::Error::Context)
            .map_err(|_| "malformed checkpoint hash")?;
        super::exact_hex::<32>(identity_root, super::Error::Context)
            .map_err(|_| "malformed checkpoint root")?;
        client.height = height;
        client.hash = hash.into();
        client.timestamp = timestamp_ms;
        client.identity_root = Some(identity_root.into());
        Ok(client)
    }
    pub fn timestamp_ms(&self) -> u64 {
        self.timestamp
    }
    pub fn height(&self) -> u64 {
        self.height
    }
    pub fn block_hash(&self) -> &str {
        &self.hash
    }
    pub fn identity_root(&self) -> Option<&str> {
        self.identity_root.as_deref()
    }
    /// One contiguous certified height, no skipped history or rollback. The host
    /// must persist its verified high-water checkpoint in trusted local storage.
    pub fn follow(&mut self, evidence: &FinalityEvidence) -> Result<(), String> {
        let block = &evidence.proposal.block;
        if self.height.checked_add(1) != Some(block.height)
            || block.prev_hash != self.hash
            || block.timestamp_ms < self.timestamp
        {
            return Err("noncontiguous or regressive certified block".into());
        }
        let section = block
            .identity
            .as_ref()
            .ok_or("missing identity commitment")?;
        super::exact_hex::<32>(&section.state_root, super::Error::Context)
            .map_err(|_| "malformed state commitment")?;
        if operations_root(&section.operations)? != section.operations_root {
            return Err("invalid identity operations commitment".into());
        }
        evidence.verify_certificate(&self.set)?;
        self.height = block.height;
        self.hash = block.hash.clone();
        self.timestamp = block.timestamp_ms;
        self.identity_root = Some(section.state_root.clone());
        Ok(())
    }
    pub fn follow_wire(&mut self, bytes: &[u8]) -> Result<(), String> {
        if bytes.is_empty() || bytes.len() > MAX_EVIDENCE_BYTES {
            return Err("invalid evidence size".into());
        }
        let proof: FinalityEvidence = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        self.follow(&proof)
    }
    /// Both membership and absence can be checked using the authenticated full state.
    pub fn verify_snapshot(&self, bytes: &[u8]) -> Result<IdentityRegistry, String> {
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err("oversized snapshot".into());
        }
        let root = self
            .identity_root
            .as_deref()
            .ok_or("no certified identity state")?;
        IdentityRegistry::from_snapshot(
            bytes,
            &self.set.chain_id,
            &self.set.genesis_hash,
            self.height,
            root,
        )
        .map_err(|e| e.to_string())
    }
    /// Require a locally remembered high-water mark after replay before authorizing
    /// sessions. This does not prove that a peer has supplied the latest live tip.
    pub fn check_checkpoint(&self, height: u64, hash: &str) -> Result<(), String> {
        if self.height != height || self.hash != hash {
            return Err("checkpoint mismatch".into());
        }
        Ok(())
    }
}
