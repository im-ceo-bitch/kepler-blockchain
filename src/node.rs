//! Local single-process Devnet node: pending transfers and manual blocks.
//! No voting, P2P consensus, durable mempool, or safe public RPC yet.
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{
    block::Block,
    ledger::{Genesis, LedgerError},
    storage::{DurableStore, StorageError},
    tx::SignedTransfer,
};

const MAX_PENDING: usize = 128;

#[derive(Debug)]
pub enum NodeError {
    Storage(StorageError),
    Ledger(LedgerError),
    Invalid(String),
}
impl From<StorageError> for NodeError {
    fn from(e: StorageError) -> Self {
        Self::Storage(e)
    }
}
impl From<LedgerError> for NodeError {
    fn from(e: LedgerError) -> Self {
        Self::Ledger(e)
    }
}
impl std::fmt::Display for NodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Storage(e) => write!(f, "storage error: {e}"),
            Self::Ledger(e) => write!(f, "invalid transaction or block: {e}"),
            Self::Invalid(e) => write!(f, "invalid request: {e}"),
        }
    }
}
impl std::error::Error for NodeError {}

pub struct LocalNode {
    pub store: DurableStore,
    pub pending: Vec<SignedTransfer>,
}
impl LocalNode {
    pub fn open(path: impl AsRef<std::path::Path>, genesis: Genesis) -> Result<Self, NodeError> {
        Ok(Self {
            store: DurableStore::open(path, genesis)?,
            pending: Vec::new(),
        })
    }

    pub fn submit(&mut self, tx: SignedTransfer) -> Result<String, NodeError> {
        if self.pending.len() >= MAX_PENDING {
            return Err(NodeError::Invalid("devnet queue full".into()));
        }
        if !tx.verify_signature() {
            return Err(NodeError::Ledger(LedgerError::InvalidSignature));
        }
        let id = tx.id();
        if self.pending.iter().any(|existing| existing.id() == id) {
            return Err(NodeError::Invalid("duplicate pending transaction".into()));
        }
        let mut candidate = self.pending.clone();
        candidate.push(tx);
        // Validate the *entire* ordered queue against current confirmed state.
        self.store
            .ledger
            .make_block(candidate.clone(), current_timestamp(&self.store.ledger))?;
        self.pending = candidate;
        Ok(id)
    }

    pub fn produce_block(&mut self) -> Result<Block, NodeError> {
        let block = self
            .store
            .ledger
            .make_block(self.pending.clone(), current_timestamp(&self.store.ledger))?;
        self.store.commit_block(block.clone())?;
        self.pending.clear();
        Ok(block)
    }
}

fn current_timestamp(ledger: &crate::ledger::Ledger) -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let now = u64::try_from(millis).unwrap_or(u64::MAX);
    ledger
        .blocks
        .last()
        .map_or(now, |previous| now.max(previous.timestamp_ms))
}
