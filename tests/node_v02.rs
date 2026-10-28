use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use ed25519_dalek::SigningKey;
use spider_chain::{
    address,
    ledger::{Account, Asset, Genesis},
    node::LocalNode,
    tx::Transfer,
    BASE_TRANSFER_GAS, DEVNET_CHAIN_ID, SPD, SPD_DECIMALS, TEST_DOLLAR, TEST_DOLLAR_DECIMALS,
};

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("spider-storage-{}-{ns}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn genesis() -> (Genesis, SigningKey, String, String) {
    let alice = SigningKey::from_bytes(&[0x11; 32]);
    let bob = SigningKey::from_bytes(&[0x22; 32]);
    let alice_addr = address::from_public_key(&alice.verifying_key().to_bytes());
    let bob_addr = address::from_public_key(&bob.verifying_key().to_bytes());
    let mut accounts = BTreeMap::new();
    let mut initial = BTreeMap::new();
    initial.insert(SPD.into(), 1_000_000_000);
    initial.insert(TEST_DOLLAR.into(), 100_000_000_000);
    accounts.insert(
        alice_addr.clone(),
        Account {
            nonce: 0,
            balances: initial,
        },
    );
    accounts.insert(bob_addr.clone(), Account::default());
    (
        Genesis {
            chain_id: DEVNET_CHAIN_ID.into(),
            timestamp_ms: 123,
            assets: vec![
                Asset {
                    id: SPD.into(),
                    decimals: SPD_DECIMALS,
                    initial_supply: 1_000_000_000,
                },
                Asset {
                    id: TEST_DOLLAR.into(),
                    decimals: TEST_DOLLAR_DECIMALS,
                    initial_supply: 100_000_000_000,
                },
            ],
            accounts,
        },
        alice,
        alice_addr,
        bob_addr,
    )
}

fn transfer(key: &SigningKey, a: &str, b: &str) -> spider_chain::tx::SignedTransfer {
    Transfer {
        chain_id: DEVNET_CHAIN_ID.into(),
        sender: a.into(),
        recipient: b.into(),
        asset_id: TEST_DOLLAR.into(),
        amount: 100_000_000_000,
        nonce: 0,
        gas_limit: BASE_TRANSFER_GAS,
        max_fee_per_gas: 1,
        expiry_height: 100,
    }
    .sign(key)
}

#[test]
fn persistent_recovery_preserves_exact_token_transfer_and_spd_fee() {
    let tmp = TempDir::new();
    let (genesis, key, alice, bob) = genesis();
    let (block_id, state_root) = {
        let mut node = LocalNode::open(&tmp.0, genesis.clone()).unwrap();
        assert_eq!(node.store.ledger.height(), 0);
        node.submit(transfer(&key, &alice, &bob)).unwrap();
        assert_eq!(node.store.ledger.balance(&bob, TEST_DOLLAR), 0);
        let block = node.produce_block().unwrap();
        assert_eq!(block.height, 1);
        assert_eq!(
            node.store.ledger.balance(&bob, TEST_DOLLAR),
            100_000_000_000
        );
        assert_eq!(
            node.store.ledger.balance(&alice, SPD),
            1_000_000_000 - 21_000
        );
        assert_eq!(node.store.ledger.fee_pool_spd, 21_000);
        (block.hash, node.store.ledger.state_root())
    };
    let reloaded = LocalNode::open(&tmp.0, genesis).unwrap();
    assert_eq!(reloaded.store.ledger.height(), 1);
    assert_eq!(reloaded.store.ledger.blocks[0].hash, block_id);
    assert_eq!(reloaded.store.ledger.state_root(), state_root);
    assert_eq!(
        reloaded.store.ledger.balance(&bob, TEST_DOLLAR),
        100_000_000_000
    );
    assert_eq!(reloaded.store.ledger.fee_pool_spd, 21_000);
}

#[test]
fn cannot_open_two_nodes_on_same_storage() {
    let tmp = TempDir::new();
    let (genesis, _, _, _) = genesis();
    let _first = LocalNode::open(&tmp.0, genesis.clone()).unwrap();
    assert!(LocalNode::open(&tmp.0, genesis).is_err());
}

#[test]
fn invalid_stored_block_fails_recovery_and_does_not_overwrite() {
    let tmp = TempDir::new();
    let (genesis, key, alice, bob) = genesis();
    {
        let mut node = LocalNode::open(&tmp.0, genesis.clone()).unwrap();
        node.submit(transfer(&key, &alice, &bob)).unwrap();
        node.produce_block().unwrap();
    }
    fs::write(
        tmp.0.join("blocks/00000000000000000001.json"),
        b"{\"tampered\":true}",
    )
    .unwrap();
    assert!(LocalNode::open(&tmp.0, genesis).is_err());
}

#[test]
fn invalid_queue_does_not_advance_state_or_nonce() {
    let tmp = TempDir::new();
    let (genesis, key, alice, bob) = genesis();
    let mut node = LocalNode::open(&tmp.0, genesis).unwrap();
    let tx = transfer(&key, &alice, &bob);
    node.submit(tx.clone()).unwrap();
    assert!(node.submit(tx).is_err());
    assert_eq!(node.pending.len(), 1);
    assert_eq!(node.store.ledger.height(), 0);
    assert_eq!(node.store.ledger.nonce(&alice), 0);
}

#[test]
fn rejects_different_genesis_after_restart() {
    let tmp = TempDir::new();
    let (genesis, _, _, _) = genesis();
    {
        let _node = LocalNode::open(&tmp.0, genesis.clone()).unwrap();
    }
    let mut different = genesis;
    different.timestamp_ms += 1;
    assert!(LocalNode::open(&tmp.0, different).is_err());
}
