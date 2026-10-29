//! SpiderBFT v0.4.3 research: phase gating, proposals, journals and fault tests.
//! All validator keys are public test vectors; NO real transactions or finality.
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
    bft_rounds::proposer,
    bft_session::{JournalSession, ResearchPhase, ResearchSession},
    bft_wire::{self, BftMessage},
    block::Block,
    consensus::{Certificate, Validator, ValidatorSet, VoteGuard, VoteStep},
    ledger::{Account, Asset, Genesis, Ledger},
    SPD,
};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "spider-v043-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn guard(&self, index: usize) -> VoteGuard {
        VoteGuard::open(self.0.join(format!("validator-{index}"))).unwrap()
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture() -> (Ledger, ValidatorSet, Vec<SigningKey>, Block) {
    let owner = SigningKey::from_bytes(&[42; 32]);
    let owner_address = address::from_public_key(&owner.verifying_key().to_bytes());
    let ledger = Ledger::from_genesis(Genesis {
        chain_id: "spider-devnet-1".into(),
        timestamp_ms: 10,
        assets: vec![Asset {
            id: SPD.into(),
            decimals: 9,
            initial_supply: 500_000,
        }],
        accounts: BTreeMap::from([(
            owner_address,
            Account {
                nonce: 0,
                balances: BTreeMap::from([(SPD.into(), 500_000)]),
            },
        )]),
    })
    .unwrap();
    let keys: Vec<_> = (81u8..=84)
        .map(|i| SigningKey::from_bytes(&[i; 32]))
        .collect();
    let validators = keys
        .iter()
        .map(|key| Validator {
            public_key: hex::encode(key.verifying_key().to_bytes()),
            power: 1,
        })
        .collect();
    let set = ValidatorSet::new(
        ledger.chain_id.clone(),
        ledger.genesis_hash.clone(),
        validators,
    )
    .unwrap();
    let block = ledger.make_block(Vec::new(), 11).unwrap();
    (ledger, set, keys, block)
}

fn nominated<'a>(set: &ValidatorSet, keys: &'a [SigningKey]) -> (usize, &'a SigningKey) {
    let expected = proposer(set, 1, 0).unwrap();
    keys.iter()
        .enumerate()
        .find(|(_, k)| hex::encode(k.verifying_key().to_bytes()) == expected)
        .unwrap()
}

fn proposal(
    ledger: &Ledger,
    set: &ValidatorSet,
    keys: &[SigningKey],
    block: &Block,
    dir: &TempDir,
) -> SignedProposal {
    let (index, key) = nominated(set, keys);
    SignedProposal::sign(set, key, &dir.guard(index), ledger, 0, block.clone()).unwrap()
}

fn prevotes(
    set: &ValidatorSet,
    keys: &[SigningKey],
    hash: &str,
    dir: &TempDir,
) -> Vec<spider_chain::consensus::SignedVote> {
    keys.iter()
        .take(3)
        .enumerate()
        .map(|(index, key)| dir.guard(index).prevote(set, key, 1, 0, hash).unwrap())
        .collect()
}

fn precommits(
    set: &ValidatorSet,
    keys: &[SigningKey],
    hash: &str,
    dir: &TempDir,
    prevotes: &[spider_chain::consensus::SignedVote],
) -> Vec<spider_chain::consensus::SignedVote> {
    let cert = Certificate {
        votes: prevotes.to_vec(),
    };
    keys.iter()
        .take(3)
        .enumerate()
        .map(|(index, key)| {
            dir.guard(index)
                .precommit(set, key, &cert, 1, 0, hash)
                .unwrap()
        })
        .collect()
}

#[test]
fn signed_proposal_and_phase_gated_three_of_four_certificate() {
    let dir = TempDir::new();
    let (ledger, set, keys, block) = fixture();
    let mut session = ResearchSession::new(ledger.clone(), set.clone(), 0, None).unwrap();
    assert_eq!(session.phase(), ResearchPhase::AwaitProposal);
    let p = proposal(&ledger, &set, &keys, &block, &dir);
    assert!(session.accept(BftMessage::Proposal(p.clone())).unwrap());
    assert_eq!(session.phase(), ResearchPhase::CollectPrevotes);
    assert!(!session.accept(BftMessage::Proposal(p)).unwrap());
    let votes = prevotes(&set, &keys, &block.hash, &dir);
    for vote in &votes {
        assert!(session.accept(BftMessage::Vote(vote.clone())).unwrap());
    }
    assert_eq!(session.phase(), ResearchPhase::CollectPrecommits);
    assert!(session.prevote_certificate().is_some());
    let commits = precommits(&set, &keys, &block.hash, &dir, &votes);
    for vote in commits {
        session.accept(BftMessage::Vote(vote)).unwrap();
    }
    assert_eq!(session.phase(), ResearchPhase::CandidateCertified);
    assert!(session.precommit_certificate().is_some());
    assert_eq!(ledger.height(), 0, "never commit a block during research");
}

#[test]
fn candidate_proof_rejects_wrong_leader_bad_block_and_tampering() {
    let dir = TempDir::new();
    let (ledger, set, keys, block) = fixture();
    let (leader_index, _) = nominated(&set, &keys);
    let wrong = (leader_index + 1) % keys.len();
    assert!(SignedProposal::sign(
        &set,
        &keys[wrong],
        &dir.guard(wrong),
        &ledger,
        0,
        block.clone()
    )
    .is_err());
    let signed = proposal(&ledger, &set, &keys, &block, &dir);
    signed.verify_candidate(&set, &ledger).unwrap();
    let mut forged = signed.clone();
    forged.signature = "00".repeat(64);
    assert!(forged.verify(&set).is_err());
    let mut malformed = signed.clone();
    malformed.block.state_root = "dd".repeat(32);
    assert!(malformed.verify(&set).is_err());
    let mut mismatched = signed.clone();
    mismatched.chain_id = "other-chain".into();
    assert!(mismatched.verify(&set).is_err());
    let mut wrong_round = signed.clone();
    wrong_round.round = 1;
    assert!(wrong_round.verify(&set).is_err());
}

#[test]
fn phase_gates_prevent_unauthenticated_ordering_and_false_quorum() {
    let dir = TempDir::new();
    let (ledger, set, keys, block) = fixture();
    let mut session = ResearchSession::new(ledger.clone(), set.clone(), 0, None).unwrap();
    let votes = prevotes(&set, &keys, &block.hash, &dir);
    assert!(session.accept(BftMessage::Vote(votes[0].clone())).is_err());
    let p = proposal(&ledger, &set, &keys, &block, &dir);
    session.accept(BftMessage::Proposal(p)).unwrap();
    assert!(session.precommit_certificate().is_none());
    session.accept(BftMessage::Vote(votes[0].clone())).unwrap();
    session.accept(BftMessage::Vote(votes[1].clone())).unwrap();
    assert_eq!(session.phase(), ResearchPhase::CollectPrevotes);
    assert!(session.prevote_certificate().is_none());
    // A forged step change is rejected before accepting a precommit.
    let mut early = votes[0].clone();
    early.step = VoteStep::Precommit;
    assert!(session.accept(BftMessage::Vote(early)).is_err());
    session.accept(BftMessage::Vote(votes[2].clone())).unwrap();
    assert_eq!(session.phase(), ResearchPhase::CollectPrecommits);
    assert!(session.accept(BftMessage::Vote(votes[0].clone())).is_err());
}

#[test]
fn timeout_quorum_closes_unfinished_round_without_certifying_block() {
    let dir = TempDir::new();
    let (ledger, set, keys, block) = fixture();
    let mut session = ResearchSession::new(ledger.clone(), set.clone(), 0, None).unwrap();
    session
        .accept(BftMessage::Proposal(proposal(
            &ledger, &set, &keys, &block, &dir,
        )))
        .unwrap();
    for (index, key) in keys.iter().take(3).enumerate() {
        let timeout = dir.guard(index).timeout(&set, key, 1, 0).unwrap();
        session.accept(BftMessage::Timeout(timeout)).unwrap();
    }
    assert_eq!(session.phase(), ResearchPhase::TimedOut);
    assert!(session.timeout_certificate().is_some());
    assert!(session.precommit_certificate().is_none());
    assert!(session
        .accept(BftMessage::Vote(
            prevotes(&set, &keys, &block.hash, &dir)[0].clone()
        ))
        .is_err());
}

#[test]
fn journal_reopens_and_revalidates_messages_and_fails_closed_on_corruption() {
    let dir = TempDir::new();
    let (ledger, set, keys, block) = fixture();
    let path = dir.0.join("research-round.wal");
    let p = proposal(&ledger, &set, &keys, &block, &dir);
    let votes = prevotes(&set, &keys, &block.hash, &dir);
    {
        let mut saved = JournalSession::open(&path, ledger.clone(), set.clone(), 0, None).unwrap();
        assert!(saved.accept(BftMessage::Proposal(p.clone())).unwrap());
        assert!(!saved.accept(BftMessage::Proposal(p)).unwrap());
        for vote in votes.iter().take(2) {
            saved.accept(BftMessage::Vote(vote.clone())).unwrap();
        }
        assert_eq!(saved.session().phase(), ResearchPhase::CollectPrevotes);
    }
    let mut recovered = JournalSession::open(&path, ledger.clone(), set.clone(), 0, None).unwrap();
    assert_eq!(recovered.session().vote_count(), 2);
    recovered
        .accept(BftMessage::Vote(votes[2].clone()))
        .unwrap();
    assert_eq!(
        recovered.session().phase(),
        ResearchPhase::CollectPrecommits
    );
    assert!(JournalSession::open(&path, ledger.clone(), set.clone(), 1, None).is_err());
    drop(recovered);
    let mut bytes = fs::read(&path).unwrap();
    bytes.pop();
    fs::write(&path, bytes).unwrap();
    assert!(JournalSession::open(&path, ledger, set, 0, None).is_err());
}

#[test]
fn four_independent_loopback_receivers_collect_full_research_sequence() {
    let dir = TempDir::new();
    let (ledger, set, keys, block) = fixture();
    let p = proposal(&ledger, &set, &keys, &block, &dir);
    let votes = prevotes(&set, &keys, &block.hash, &dir);
    let commits = precommits(&set, &keys, &block.hash, &dir, &votes);
    let mut receivers = Vec::new();
    for index in 0..4 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let wal = dir.0.join(format!("receiver-{index}.wal"));
        let saved = JournalSession::open(&wal, ledger.clone(), set.clone(), 0, None).unwrap();
        let thread = std::thread::spawn(move || {
            bft_wire::serve_journal_sessions(listener, saved, 7).unwrap()
        });
        receivers.push((address, thread, wal));
    }
    for (address, _, _) in &receivers {
        assert!(bft_wire::send(*address, &set, 1, 0, BftMessage::Proposal(p.clone())).unwrap());
        for vote in &votes {
            assert!(bft_wire::send(*address, &set, 1, 0, BftMessage::Vote(vote.clone())).unwrap());
        }
        for vote in &commits {
            assert!(bft_wire::send(*address, &set, 1, 0, BftMessage::Vote(vote.clone())).unwrap());
        }
    }
    for (_, receiver, wal) in receivers {
        let saved = receiver.join().unwrap();
        assert_eq!(saved.session().phase(), ResearchPhase::CandidateCertified);
        assert!(saved.session().precommit_certificate().is_some());
        let reopened = JournalSession::open(wal, ledger.clone(), set.clone(), 0, None).unwrap();
        assert_eq!(
            reopened.session().phase(),
            ResearchPhase::CandidateCertified
        );
    }
    assert_eq!(
        ledger.height(),
        0,
        "network evidence must never finalize ledger"
    );
}

#[test]
fn weighted_quorum_uses_voting_power_and_not_signature_count() {
    let dir = TempDir::new();
    let (ledger, base_set, keys, block) = fixture();
    let mut members = base_set.members.clone();
    // One validator has 7/10 votes. All others combined have only 3/10.
    let heavy = hex::encode(keys[0].verifying_key().to_bytes());
    for member in &mut members {
        if member.public_key == heavy {
            member.power = 7;
        }
    }
    let set = ValidatorSet::new(
        ledger.chain_id.clone(),
        ledger.genesis_hash.clone(),
        members,
    )
    .unwrap();
    let mut session = ResearchSession::new(ledger.clone(), set.clone(), 0, None).unwrap();
    session
        .accept(BftMessage::Proposal(proposal(
            &ledger, &set, &keys, &block, &dir,
        )))
        .unwrap();
    for (index, key) in keys
        .iter()
        .enumerate()
        .filter(|(_, key)| hex::encode(key.verifying_key().to_bytes()) != heavy)
    {
        let vote = dir
            .guard(index)
            .prevote(&set, key, 1, 0, &block.hash)
            .unwrap();
        session.accept(BftMessage::Vote(vote)).unwrap();
    }
    assert_eq!(session.phase(), ResearchPhase::CollectPrevotes);
    assert!(session.prevote_certificate().is_none());
    let vote = dir
        .guard(0)
        .prevote(&set, &keys[0], 1, 0, &block.hash)
        .unwrap();
    session.accept(BftMessage::Vote(vote)).unwrap();
    assert_eq!(session.phase(), ResearchPhase::CollectPrecommits);
    assert!(session.prevote_certificate().is_some());
}

#[test]
fn journal_is_bound_to_exact_validator_set_and_chain() {
    let dir = TempDir::new();
    let (ledger, set, _, _) = fixture();
    let path = dir.0.join("isolated.wal");
    drop(JournalSession::open(&path, ledger.clone(), set.clone(), 0, None).unwrap());
    let mut changed = set.clone();
    changed.members[0].power += 1;
    assert!(JournalSession::open(&path, ledger.clone(), changed, 0, None).is_err());
    let mut changed = set.clone();
    changed.chain_id.push_str("-other");
    assert!(JournalSession::open(&path, ledger, changed, 0, None).is_err());
}
