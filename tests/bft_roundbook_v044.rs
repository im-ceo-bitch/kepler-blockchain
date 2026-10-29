//! SpiderBFT research regression tests. Test keys are PUBLIC and worthless.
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
    bft_proposal::SignedProposal,
    bft_roundbook::RoundBook,
    bft_rounds::proposer,
    bft_session::ResearchPhase,
    bft_wire::{self, BftMessage},
    consensus::{Validator, ValidatorSet, VoteGuard},
    ledger::{Account, Asset, Genesis, Ledger},
    SPD,
};

static SERIAL: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "spider-v044-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn guard(&self, id: &str) -> VoteGuard {
        VoteGuard::open(self.0.join(id)).unwrap()
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn setup() -> (Ledger, ValidatorSet, Vec<SigningKey>) {
    let owner = SigningKey::from_bytes(&[99u8; 32]);
    let address = address::from_public_key(&owner.verifying_key().to_bytes());
    let ledger = Ledger::from_genesis(Genesis {
        chain_id: "spider-devnet-1".into(),
        timestamp_ms: 1,
        assets: vec![Asset {
            id: SPD.into(),
            decimals: 9,
            initial_supply: 1_000_000,
        }],
        accounts: BTreeMap::from([(
            address,
            Account {
                nonce: 0,
                balances: BTreeMap::from([(SPD.into(), 1_000_000)]),
            },
        )]),
    })
    .unwrap();
    let keys: Vec<_> = (10u8..14)
        .map(|v| SigningKey::from_bytes(&[v; 32]))
        .collect();
    let members = keys
        .iter()
        .map(|key| Validator {
            public_key: hex::encode(key.verifying_key().to_bytes()),
            power: 1,
        })
        .collect();
    let set = ValidatorSet::new(
        ledger.chain_id.clone(),
        ledger.genesis_hash.clone(),
        members,
    )
    .unwrap();
    (ledger, set, keys)
}

fn sign_proposal(
    dir: &Scratch,
    ledger: &Ledger,
    set: &ValidatorSet,
    keys: &[SigningKey],
    round: u32,
    timestamp: u64,
    guard_dir: &str,
) -> SignedProposal {
    let leader = proposer(set, 1, round).unwrap();
    let key = keys
        .iter()
        .find(|k| hex::encode(k.verifying_key().to_bytes()) == leader)
        .unwrap();
    let candidate = ledger.make_block(vec![], timestamp).unwrap();
    SignedProposal::sign(set, key, &dir.guard(guard_dir), ledger, round, candidate).unwrap()
}

fn timeouts(
    book: &mut RoundBook,
    dir: &Scratch,
    set: &ValidatorSet,
    keys: &[SigningKey],
    round: u32,
    n: usize,
) {
    for (i, key) in keys.iter().take(n).enumerate() {
        let vote = dir
            .guard(&format!("timeout-{i}"))
            .timeout(set, key, 1, round)
            .unwrap();
        assert!(book.accept(BftMessage::Timeout(vote)).unwrap());
    }
}

#[test]
fn round_change_requires_quorum_and_restarts_without_letting_blocks_commit() {
    let scratch = Scratch::new();
    let (ledger, set, keys) = setup();
    let root = scratch.0.join("rounds");
    {
        let mut book = RoundBook::open(&root, ledger.clone(), set.clone()).unwrap();
        assert_eq!(book.round(), 0);
        assert!(book.advance().is_err());
        timeouts(&mut book, &scratch, &set, &keys, 0, 2);
        assert_eq!(book.session().phase(), ResearchPhase::AwaitProposal);
        assert!(book.advance().is_err());
        let third = scratch
            .guard("timeout-2")
            .timeout(&set, &keys[2], 1, 0)
            .unwrap();
        book.accept(BftMessage::Timeout(third)).unwrap();
        assert_eq!(book.session().phase(), ResearchPhase::TimedOut);
        assert_eq!(book.advance().unwrap(), 1);
        let proposal = sign_proposal(&scratch, &ledger, &set, &keys, 1, 2, "leader-1");
        book.accept(BftMessage::Proposal(proposal)).unwrap();
        assert_eq!(book.session().phase(), ResearchPhase::CollectPrevotes);
        assert_eq!(book.ledger_height(), 0);
    }
    let book = RoundBook::open(&root, ledger.clone(), set.clone()).unwrap();
    assert_eq!(book.round(), 1);
    assert_eq!(book.session().phase(), ResearchPhase::CollectPrevotes);
    assert_eq!(ledger.height(), 0);
}

#[test]
fn prevote_quorum_pins_candidate_across_timeout_rounds_and_recovery() {
    let scratch = Scratch::new();
    let (ledger, set, keys) = setup();
    let root = scratch.0.join("locked-rounds");
    let proposal = sign_proposal(&scratch, &ledger, &set, &keys, 0, 2, "leader-0");
    {
        let mut book = RoundBook::open(&root, ledger.clone(), set.clone()).unwrap();
        book.accept(BftMessage::Proposal(proposal.clone())).unwrap();
        for (index, key) in keys.iter().take(3).enumerate() {
            let vote = scratch
                .guard(&format!("prevote-{index}"))
                .prevote(&set, key, 1, 0, &proposal.block.hash)
                .unwrap();
            book.accept(BftMessage::Vote(vote)).unwrap();
        }
        assert_eq!(book.locked_candidate(), Some(proposal.block.hash.as_str()));
        timeouts(&mut book, &scratch, &set, &keys, 0, 3);
        book.advance().unwrap();
        let conflicting = sign_proposal(&scratch, &ledger, &set, &keys, 1, 3, "rogue-new-leader");
        assert_ne!(conflicting.block.hash, proposal.block.hash);
        assert!(book.accept(BftMessage::Proposal(conflicting)).is_err());
        assert_eq!(book.session().phase(), ResearchPhase::AwaitProposal);
    }
    let mut book = RoundBook::open(root, ledger.clone(), set.clone()).unwrap();
    assert_eq!(book.round(), 1);
    assert_eq!(book.locked_candidate(), Some(proposal.block.hash.as_str()));
    let conflicting = sign_proposal(&scratch, &ledger, &set, &keys, 1, 4, "new-rogue-key-dir");
    assert!(book.accept(BftMessage::Proposal(conflicting)).is_err());
    assert_eq!(book.ledger_height(), 0);
}

#[test]
fn concurrent_round_books_are_rejected_and_lock_clears_on_clean_close() {
    let scratch = Scratch::new();
    let (ledger, set, _) = setup();
    let root = scratch.0.join("single-owner");
    let a = RoundBook::open(&root, ledger.clone(), set.clone()).unwrap();
    assert!(RoundBook::open(&root, ledger.clone(), set.clone()).is_err());
    drop(a);
    let b = RoundBook::open(&root, ledger, set).unwrap();
    assert_eq!(b.round(), 0);
}

#[test]
fn damaged_or_missing_journal_history_is_not_silently_rebuilt() {
    let scratch = Scratch::new();
    let (ledger, set, keys) = setup();
    let root = scratch.0.join("damaged");
    {
        let mut book = RoundBook::open(&root, ledger.clone(), set.clone()).unwrap();
        timeouts(&mut book, &scratch, &set, &keys, 0, 3);
        book.advance().unwrap();
    }
    let first = root.join("round-000000.wal");
    fs::remove_file(&first).unwrap();
    assert!(RoundBook::open(&root, ledger.clone(), set.clone()).is_err());
    // Leave a damaged first journal next to a second valid round. Fail closed.
    fs::write(&first, b"bad journal").unwrap();
    assert!(RoundBook::open(&root, ledger, set).is_err());
}

#[test]
fn cannot_reopen_with_a_different_validator_set_or_ledger() {
    let scratch = Scratch::new();
    let (ledger, set, _) = setup();
    let root = scratch.0.join("bound");
    drop(RoundBook::open(&root, ledger.clone(), set.clone()).unwrap());
    let mut altered = set.clone();
    altered.members[0].power += 1;
    assert!(RoundBook::open(&root, ledger.clone(), altered).is_err());
    let mut wrong = ledger;
    wrong.chain_id = "wrong-network".into();
    assert!(RoundBook::open(&root, wrong, set).is_err());
}

#[test]
fn loopback_proposal_and_votes_are_journaled_then_replayed_on_restart() {
    let scratch = Scratch::new();
    let (ledger, set, keys) = setup();
    let path = scratch.0.join("tcp-rounds");
    let p = sign_proposal(&scratch, &ledger, &set, &keys, 0, 2, "tcp-leader");
    let votes: Vec<_> = keys
        .iter()
        .take(3)
        .enumerate()
        .map(|(i, key)| {
            scratch
                .guard(&format!("tcp-vote-{i}"))
                .prevote(&set, key, 1, 0, &p.block.hash)
                .unwrap()
        })
        .collect();
    let book = RoundBook::open(&path, ledger.clone(), set.clone()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server =
        std::thread::spawn(move || bft_wire::serve_round_book_sessions(listener, book, 4).unwrap());
    assert!(bft_wire::send(address, &set, 1, 0, BftMessage::Proposal(p.clone())).unwrap());
    for vote in votes {
        assert!(bft_wire::send(address, &set, 1, 0, BftMessage::Vote(vote)).unwrap());
    }
    let completed = server.join().unwrap();
    assert_eq!(
        completed.session().phase(),
        ResearchPhase::CollectPrecommits
    );
    assert_eq!(completed.locked_candidate(), Some(p.block.hash.as_str()));
    drop(completed);
    let recovered = RoundBook::open(path, ledger, set).unwrap();
    assert_eq!(
        recovered.session().phase(),
        ResearchPhase::CollectPrecommits
    );
    assert_eq!(recovered.locked_candidate(), Some(p.block.hash.as_str()));
}

#[test]
fn stale_lock_fails_closed_until_an_operator_investigates() {
    let scratch = Scratch::new();
    let (ledger, set, _) = setup();
    let root = scratch.0.join("stale-lease");
    drop(RoundBook::open(&root, ledger.clone(), set.clone()).unwrap());
    let lease = root.join(".roundbook.lock");
    fs::write(&lease, "stale from forced process termination").unwrap();
    assert!(RoundBook::open(&root, ledger.clone(), set.clone()).is_err());
    // Only after verifying the old owner is gone should an operator do this.
    fs::remove_file(&lease).unwrap();
    assert_eq!(RoundBook::open(&root, ledger, set).unwrap().round(), 0);
}

#[test]
fn deleting_the_latest_round_cannot_silently_roll_back_history() {
    let scratch = Scratch::new();
    let (ledger, set, keys) = setup();
    let root = scratch.0.join("rollback-resistant");
    {
        let mut book = RoundBook::open(&root, ledger.clone(), set.clone()).unwrap();
        timeouts(&mut book, &scratch, &set, &keys, 0, 3);
        book.advance().unwrap();
    }
    assert_eq!(
        fs::read_to_string(root.join("head.checkpoint")).unwrap(),
        "1\n"
    );
    fs::remove_file(root.join("round-000001.wal")).unwrap();
    assert!(RoundBook::open(&root, ledger, set).is_err());
}
