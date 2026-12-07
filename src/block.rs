use crate::{codec, tx::SignedTransfer};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Block {
    pub height: u64,
    pub prev_hash: String,
    pub timestamp_ms: u64,
    pub transactions: Vec<SignedTransfer>,
    pub transactions_root: String,
    pub state_root: String,
    pub hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<crate::identity::commitment::IdentitySection>,
}

/// Merkle tree of TX IDs with domain-separated leaves/parents; duplicate last odd node.
/// Empty tree uses a distinct, domain-separated fixed digest.
pub fn transaction_root(transactions: &[SignedTransfer]) -> String {
    if transactions.is_empty() {
        return codec::hex_hash(b"SPIDER/TX_TREE/EMPTY/V1\0");
    }
    let mut level: Vec<[u8; 32]> = transactions
        .iter()
        .map(|t| {
            let mut leaf = b"SPIDER/TX_TREE/LEAF/V1\0".to_vec();
            codec::push_str(&mut leaf, &t.id());
            codec::hash(&leaf)
        })
        .collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let right = pair.get(1).unwrap_or(&pair[0]);
            let mut parent = b"SPIDER/TX_TREE/NODE/V1\0".to_vec();
            parent.extend_from_slice(&pair[0]);
            parent.extend_from_slice(right);
            next.push(codec::hash(&parent));
        }
        level = next;
    }
    hex::encode(level[0])
}

impl Block {
    pub fn calculate_hash(&self) -> String {
        let mut b = if self.identity.is_some() {
            b"SPIDER/BLOCK/V2\0".to_vec()
        } else {
            b"SPIDER/BLOCK/V1\0".to_vec()
        };
        codec::push_u64(&mut b, self.height);
        codec::push_str(&mut b, &self.prev_hash);
        codec::push_u64(&mut b, self.timestamp_ms);
        codec::push_str(&mut b, &self.transactions_root);
        codec::push_str(&mut b, &self.state_root);
        if let Some(section) = &self.identity {
            codec::push_str(&mut b, &section.operations_root);
            codec::push_str(&mut b, &section.state_root);
        }
        codec::hex_hash(&b)
    }
}
