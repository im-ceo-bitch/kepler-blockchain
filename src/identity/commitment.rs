//! Block 04: versioned identity section of the normal SpiderBFT block.
use super::{
    registry::{IdentityRegistry, MAX_OPERATIONS_PER_HEIGHT},
    SignedOperation,
};
use crate::codec;
use serde::{Deserialize, Serialize};

/// Intentionally opt-in on a fresh experimental chain. Existing devnet cannot
/// activate via an untrusted block flag. A coordinated migration is a separate task.
pub const IDENTITY_CHAIN_ID: &str = "spider-identity-devnet-1";
/// New genesis only: old identity and financial devnets retain their wire commitments.
pub const NAME_CHAIN_ID: &str = "spider-names-devnet-1";
pub fn identity_enabled(chain: &str) -> bool {
    matches!(chain, IDENTITY_CHAIN_ID | NAME_CHAIN_ID)
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IdentitySection {
    pub operations: Vec<SignedOperation>,
    pub operations_root: String,
    pub state_root: String,
}
pub fn operations_root(operations: &[SignedOperation]) -> Result<String, String> {
    if operations.len() > MAX_OPERATIONS_PER_HEIGHT {
        return Err("too many identity operations".into());
    }
    let mut bytes = b"SPIDER/IDENTITY/BLOCK-OPS/V1\0".to_vec();
    codec::push_u64(&mut bytes, operations.len() as u64);
    for op in operations {
        if serde_json::to_vec(op).map_err(|e| e.to_string())?.len() > super::MAX_WIRE_BYTES {
            return Err("oversized identity operation".into());
        }
        codec::push_str(
            &mut bytes,
            &op.operation_id()
                .map_err(|e| format!("invalid identity operation: {e:?}"))?,
        );
    }
    Ok(codec::hex_hash(&bytes))
}
impl IdentitySection {
    pub fn execute(
        registry: &mut IdentityRegistry,
        height: u64,
        operations: Vec<SignedOperation>,
    ) -> Result<Self, String> {
        let operations_root = operations_root(&operations)?;
        let receipt = registry
            .apply_height(height, &operations)
            .map_err(|e| e.to_string())?;
        Ok(Self {
            operations,
            operations_root,
            state_root: receipt.state_root,
        })
    }
    pub fn verify_and_apply(
        &self,
        registry: &mut IdentityRegistry,
        height: u64,
    ) -> Result<(), String> {
        let mut staged = registry.clone();
        let expected = Self::execute(&mut staged, height, self.operations.clone())?;
        if &expected != self {
            return Err("identity commitment mismatch".into());
        }
        *registry = staged;
        Ok(())
    }
}
