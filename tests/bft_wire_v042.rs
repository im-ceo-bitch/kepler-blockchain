//! Real loopback TCP transport tests, NOT distributed BFT finality.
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
    bft_wire::{send, serve_sessions, BftInbox, BftMessage},
    consensus::{Validator, ValidatorSet, VoteGuard, VoteStep},
    ledger::{Account, Asset, Genesis, Ledger},
    SPD,
};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "spider-wire-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture() -> (ValidatorSet, Vec<SigningKey>, String) {
    let owner = SigningKey::from_bytes(&[91; 32]);
    let owner_addr = address::from_public_key(&owner.verifying_key().to_bytes());
    let genesis = Genesis {
        chain_id: "spider-devnet-1".into(),
        timestamp_ms: 123,
        assets: vec![Asset {
            id: SPD.into(),
            decimals: 9,
            initial_supply: 10_000,
        }],
        accounts: BTreeMap::from([(
            owner_addr,
            Account {
                nonce: 0,
                balances: BTreeMap::from([(SPD.into(), 10_000)]),
            },
        )]),
    };
    let ledger = Ledger::from_genesis(genesis).unwrap();
    let block = ledger.make_block(Vec::new(), 124).unwrap();
    let keys: Vec<_> = (71..=74)
        .map(|i| SigningKey::from_bytes(&[i; 32]))
        .collect();
    let members: Vec<_> = keys
        .iter()
        .map(|key| Validator {
            public_key: hex::encode(key.verifying_key().to_bytes()),
            power: 1,
        })
        .collect();
    (
        ValidatorSet::new(ledger.chain_id, ledger.genesis_hash, members).unwrap(),
        keys,
        block.hash,
    )
}

#[test]
fn independently_listening_nodes_collect_signed_votes_over_real_tcp() {
    let dir = TempDir::new();
    let (set, keys, block_hash) = fixture();
    let mut receivers = Vec::new();
    for _ in 0..4 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let set_copy = set.clone();
        let server =
            std::thread::spawn(move || serve_sessions(listener, set_copy, 1, 0, 3).unwrap());
        receivers.push((addr, server));
    }
    for (index, key) in keys.iter().take(3).enumerate() {
        let guard = VoteGuard::open(dir.0.join(format!("validator-{index}"))).unwrap();
        let vote = guard.prevote(&set, key, 1, 0, &block_hash).unwrap();
        for (address, _) in &receivers {
            assert!(send(*address, &set, 1, 0, BftMessage::Vote(vote.clone())).unwrap());
        }
    }
    for (_, server) in receivers {
        let inbox = server.join().unwrap();
        assert_eq!(inbox.vote_count(), 3);
        let certificate = inbox
            .vote_certificate(VoteStep::Prevote, &block_hash)
            .unwrap();
        assert_eq!(
            certificate
                .verify(&set, VoteStep::Prevote, 1, 0, &block_hash)
                .unwrap(),
            3
        );
        assert!(inbox
            .vote_certificate(VoteStep::Precommit, &block_hash)
            .is_none());
    }
}

#[test]
fn rejects_forged_votes_and_wrong_chain_and_round() {
    let dir = TempDir::new();
    let (set, keys, block_hash) = fixture();
    let guard = VoteGuard::open(dir.0.join("guard")).unwrap();
    let vote = guard.prevote(&set, &keys[0], 1, 0, &block_hash).unwrap();
    let mut forged = vote.clone();
    forged.signature.replace_range(0..1, "0");
    // Avoid relying on the first nibble being nonzero.
    if forged.signature == vote.signature {
        forged.signature.replace_range(0..1, "1");
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server_set = set.clone();
    let server = std::thread::spawn(move || serve_sessions(listener, server_set, 1, 0, 4).unwrap());
    assert!(send(address, &set, 1, 0, BftMessage::Vote(forged)).is_err());
    assert!(send(address, &set, 1, 0, BftMessage::Vote(vote.clone())).unwrap());
    assert!(!send(address, &set, 1, 0, BftMessage::Vote(vote)).unwrap());
    let mut wrong_set = set.clone();
    wrong_set.chain_id = "another-devnet".into();
    assert!(send(
        address,
        &wrong_set,
        1,
        0,
        BftMessage::Timeout(guard.timeout(&set, &keys[0], 1, 0).unwrap())
    )
    .is_err());
    let inbox = server.join().unwrap();
    assert_eq!(inbox.vote_count(), 1);
}

#[test]
fn timeout_votes_cross_tcp_and_require_strict_quorum() {
    let dir = TempDir::new();
    let (set, keys, _) = fixture();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let clone = set.clone();
    let server = std::thread::spawn(move || serve_sessions(listener, clone, 1, 1, 3).unwrap());
    for (i, key) in keys.iter().take(3).enumerate() {
        let guard = VoteGuard::open(dir.0.join(format!("timeout-{i}"))).unwrap();
        let vote = guard.timeout(&set, key, 1, 1).unwrap();
        assert!(send(addr, &set, 1, 1, BftMessage::Timeout(vote)).unwrap());
    }
    let inbox = server.join().unwrap();
    assert_eq!(inbox.timeout_count(), 3);
    let certificate = inbox.timeout_certificate().unwrap();
    assert_eq!(certificate.verify(&set, 1, 1).unwrap(), 3);
}

#[test]
fn inbox_rejects_cross_round_and_conflicting_votes() {
    let dir = TempDir::new();
    let (set, keys, hash) = fixture();
    let guard = VoteGuard::open(dir.0.join("guard")).unwrap();
    let vote = guard.prevote(&set, &keys[0], 1, 0, &hash).unwrap();
    let mut inbox = BftInbox::new(set.clone(), 1, 0).unwrap();
    assert!(inbox.record(BftMessage::Vote(vote.clone())).unwrap());
    assert!(!inbox.record(BftMessage::Vote(vote.clone())).unwrap());
    let conflict_guard = VoteGuard::open(dir.0.join("other-guard")).unwrap();
    let conflicting = conflict_guard
        .prevote(&set, &keys[0], 1, 0, &"ab".repeat(32))
        .unwrap();
    assert!(inbox.record(BftMessage::Vote(conflicting)).is_err());
    let next_round = guard.timeout(&set, &keys[0], 1, 1).unwrap();
    assert!(inbox.record(BftMessage::Timeout(next_round)).is_err());
    assert_eq!(inbox.vote_count(), 1);
}
