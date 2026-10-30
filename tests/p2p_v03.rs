use std::{
    collections::BTreeMap,
    fs,
    net::TcpListener,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

use ed25519_dalek::SigningKey;
use spider_chain::{
    address,
    ledger::{Account, Asset, Genesis},
    node::LocalNode,
    p2p::{serve_sessions, submit_to_peer, sync_from},
    tx::Transfer,
    BASE_TRANSFER_GAS, DEVNET_CHAIN_ID, SPD, TEST_DOLLAR,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);
struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "spider-p2p-v03-{}-{}-{}",
            std::process::id(),
            std::thread::current().name().unwrap_or("test"),
            n,
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn genesis() -> (Genesis, SigningKey, String, String) {
    let sender = SigningKey::from_bytes(&[0x11; 32]);
    let receiver = SigningKey::from_bytes(&[0x22; 32]);
    let sender_addr = address::from_public_key(&sender.verifying_key().to_bytes());
    let receiver_addr = address::from_public_key(&receiver.verifying_key().to_bytes());
    let accounts = BTreeMap::from([
        (
            sender_addr.clone(),
            Account {
                nonce: 0,
                balances: BTreeMap::from([
                    (SPD.into(), 1_000_000_000),
                    (TEST_DOLLAR.into(), 250_000_000_000),
                ]),
            },
        ),
        (receiver_addr.clone(), Account::default()),
    ]);
    let config = Genesis {
        chain_id: DEVNET_CHAIN_ID.into(),
        timestamp_ms: 42,
        assets: vec![
            Asset {
                id: SPD.into(),
                decimals: 9,
                initial_supply: 1_000_000_000,
            },
            Asset {
                id: TEST_DOLLAR.into(),
                decimals: 6,
                initial_supply: 250_000_000_000,
            },
        ],
        accounts,
    };
    (config, sender, sender_addr, receiver_addr)
}

fn tx(
    key: &SigningKey,
    sender: &str,
    receiver: &str,
    amount: u64,
    nonce: u64,
) -> spider_chain::tx::SignedTransfer {
    Transfer {
        chain_id: DEVNET_CHAIN_ID.into(),
        sender: sender.into(),
        recipient: receiver.into(),
        asset_id: TEST_DOLLAR.into(),
        amount,
        nonce,
        gas_limit: BASE_TRANSFER_GAS,
        max_fee_per_gas: 1,
        expiry_height: 100,
    }
    .sign(key)
}

#[test]
fn two_independent_nodes_sync_explicit_unfinalized_demo_block_and_restart() {
    let a = TempDir::new();
    let b = TempDir::new();
    let (genesis, key, sender, receiver) = genesis();
    // Only a local, explicitly invoked DEVNET action may produce a block.
    // This block has NO distributed finality and MUST NOT carry real value.
    let mut server_node = LocalNode::open(&a.0, genesis.clone()).unwrap();
    let signed = tx(&key, &sender, &receiver, 100_000_000_000, 0);
    server_node.submit(signed).unwrap();
    let block = server_node.produce_block().unwrap();
    assert_eq!(block.height, 1);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = listener.local_addr().unwrap();
    // One status session, one block download session.
    let server = std::thread::spawn(move || serve_sessions(listener, server_node, Some(2)));

    let mut follower = LocalNode::open(&b.0, genesis.clone()).unwrap();
    assert_eq!(follower.store.ledger.balance(&receiver, TEST_DOLLAR), 0);
    let report = sync_from(&mut follower, peer, 128).unwrap();
    assert_eq!(report.imported_blocks, 1);
    assert_eq!(report.peer_height, 1);
    assert_eq!(
        follower.store.ledger.balance(&receiver, TEST_DOLLAR),
        100_000_000_000
    );
    assert_eq!(
        follower.store.ledger.balance(&sender, SPD),
        1_000_000_000 - 21_000
    );
    assert_eq!(follower.store.ledger.fee_pool_spd, 21_000);
    drop(follower);
    server.join().unwrap().unwrap();

    let follower = LocalNode::open(&b.0, genesis).unwrap();
    assert_eq!(follower.store.ledger.height(), 1);
    assert_eq!(
        follower.store.ledger.balance(&receiver, TEST_DOLLAR),
        100_000_000_000
    );
}

#[test]
fn remote_submit_fails_closed_without_creating_block() {
    let a = TempDir::new();
    let b = TempDir::new();
    let (genesis, key, sender, receiver) = genesis();
    let server_node = LocalNode::open(&a.0, genesis.clone()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || serve_sessions(listener, server_node, Some(1)));
    let follower = LocalNode::open(&b.0, genesis.clone()).unwrap();
    let signed = tx(&key, &sender, &receiver, 100_000, 0);
    let err = submit_to_peer(&follower, peer, signed).unwrap_err();
    assert!(err.contains("no BFT commit path"), "{err}");
    server.join().unwrap().unwrap();
    // Re-opening the source after the rejection verifies durable state was not changed.
    let reopened = LocalNode::open(&a.0, genesis).unwrap();
    assert_eq!(reopened.store.ledger.height(), 0);
    assert_eq!(reopened.store.ledger.balance(&receiver, TEST_DOLLAR), 0);
}

#[test]
fn mismatched_genesis_rejected_before_any_block_is_applied() {
    let a = TempDir::new();
    let b = TempDir::new();
    let (genesis, _, _, _) = genesis();
    let server_node = LocalNode::open(&a.0, genesis.clone()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || serve_sessions(listener, server_node, Some(1)));
    let mut different = genesis;
    different.timestamp_ms += 1;
    let mut client = LocalNode::open(&b.0, different).unwrap();
    assert!(sync_from(&mut client, peer, 5)
        .unwrap_err()
        .contains("handshake"));
    assert_eq!(client.store.ledger.height(), 0);
    server.join().unwrap().unwrap();
}

#[test]
fn different_history_refused_without_overwriting_local_state() {
    let a = TempDir::new();
    let b = TempDir::new();
    let (genesis, key, sender, receiver) = genesis();
    let mut server_node = LocalNode::open(&a.0, genesis.clone()).unwrap();
    server_node
        .submit(tx(&key, &sender, &receiver, 100_000_000_000, 0))
        .unwrap();
    server_node.produce_block().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = listener.local_addr().unwrap();
    // Status + local tip comparison.
    let server = std::thread::spawn(move || serve_sessions(listener, server_node, Some(2)));
    let mut follower = LocalNode::open(&b.0, genesis).unwrap();
    follower
        .submit(tx(&key, &sender, &receiver, 50_000_000_000, 0))
        .unwrap();
    follower.produce_block().unwrap();
    let previous_root = follower.store.ledger.state_root();
    let error = sync_from(&mut follower, peer, 4).unwrap_err();
    assert!(error.contains("divergent"));
    assert_eq!(follower.store.ledger.height(), 1);
    assert_eq!(follower.store.ledger.state_root(), previous_root);
    server.join().unwrap().unwrap();
}

#[test]
fn synchronizing_pending_queue_is_refused() {
    let a = TempDir::new();
    let (genesis, key, sender, receiver) = genesis();
    let mut node = LocalNode::open(&a.0, genesis).unwrap();
    node.submit(tx(&key, &sender, &receiver, 1_000, 0)).unwrap();
    assert!(sync_from(&mut node, "127.0.0.1:1".parse().unwrap(), 2)
        .unwrap_err()
        .contains("pending"));
    assert_eq!(node.pending.len(), 1);
}
