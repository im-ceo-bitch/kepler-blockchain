//! Research-only checks for signed NIL ballots and higher-round QC gating.
//! Passing tests do not establish mainnet safety or live network finality.
use std::{
    fs,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use ed25519_dalek::SigningKey;
use spider_chain::{
    bft_phase2::{Ballot, Phase2Quorum, Phase2Round, Phase2VoteGuard},
    consensus::{TimeoutCertificate, Validator, ValidatorSet, VoteGuard, VoteStep},
};

fn fixture() -> (ValidatorSet, Vec<SigningKey>) {
    let keys: Vec<_> = (1u8..=4)
        .map(|index| SigningKey::from_bytes(&[index; 32]))
        .collect();
    let set = ValidatorSet::new(
        "spider-devnet-1".to_owned(),
        "a1".repeat(32),
        keys.iter()
            .map(|key| Validator {
                public_key: hex::encode(key.verifying_key().to_bytes()),
                power: 1,
            })
            .collect(),
    )
    .unwrap();
    (set, keys)
}

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("spider-phase2-{}-{stamp}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[allow(clippy::too_many_arguments)] // Explicit adversarial fixture dimensions.
fn qc(
    root: &Scratch,
    set: &ValidatorSet,
    keys: &[SigningKey],
    height: u64,
    round: u32,
    step: VoteStep,
    target: Ballot,
    n: usize,
) -> Phase2Quorum {
    let guard = Phase2VoteGuard::open(root.0.join(format!(
        "votes-{round}-{}",
        match step {
            VoteStep::Prevote => "pv",
            VoteStep::Precommit => "pc",
        }
    )))
    .unwrap();
    Phase2Quorum {
        votes: keys
            .iter()
            .take(n)
            .map(|key| match step {
                VoteStep::Prevote => guard
                    .prevote(set, key, height, round, target.clone())
                    .unwrap(),
                VoteStep::Precommit => panic!("this fixture constructs prevote QCs only"),
            })
            .collect(),
    }
}

fn timeouts(
    root: &Scratch,
    set: &ValidatorSet,
    keys: &[SigningKey],
    height: u64,
    round: u32,
) -> TimeoutCertificate {
    // Each independent validator must use its own durable signing journal.
    // VoteGuard's timeout file is scoped to height/round within that directory.
    TimeoutCertificate {
        votes: keys
            .iter()
            .take(3)
            .map(|key| {
                let signer = hex::encode(key.verifying_key().to_bytes());
                let guard =
                    VoteGuard::open(root.0.join(format!("timeout-signer-{signer}"))).unwrap();
                guard.timeout(set, key, height, round).unwrap()
            })
            .collect(),
    }
}

#[test]
fn nil_votes_are_domain_separated_and_signed() {
    let (set, keys) = fixture();
    let root = Scratch::new();
    let nil = qc(&root, &set, &keys, 1, 0, VoteStep::Prevote, Ballot::Nil, 3);
    assert_eq!(
        nil.verify(&set, 1, 0, VoteStep::Prevote, &Ballot::Nil)
            .unwrap(),
        3
    );
    assert!(nil
        .verify(
            &set,
            1,
            0,
            VoteStep::Prevote,
            &Ballot::Block("cd".repeat(32))
        )
        .is_err());
    assert!(nil
        .verify(&set, 1, 0, VoteStep::Precommit, &Ballot::Nil)
        .is_err());
}

#[test]
fn two_of_four_never_form_a_quorum() {
    let (set, keys) = fixture();
    let root = Scratch::new();
    let votes = qc(
        &root,
        &set,
        &keys,
        9,
        0,
        VoteStep::Prevote,
        Ballot::Block("ab".repeat(32)),
        2,
    );
    assert!(votes
        .verify(
            &set,
            9,
            0,
            VoteStep::Prevote,
            &Ballot::Block("ab".repeat(32))
        )
        .is_err());
}

#[test]
fn duplicate_signer_cannot_count_twice() {
    let (set, keys) = fixture();
    let root = Scratch::new();
    let mut votes = qc(&root, &set, &keys, 1, 0, VoteStep::Prevote, Ballot::Nil, 2);
    let duplicated = votes.votes[0].clone();
    votes.votes.push(duplicated);
    assert!(votes
        .verify(&set, 1, 0, VoteStep::Prevote, &Ballot::Nil)
        .is_err());
}

#[test]
fn invalid_signature_is_rejected() {
    let (set, keys) = fixture();
    let root = Scratch::new();
    let mut votes = qc(&root, &set, &keys, 1, 0, VoteStep::Prevote, Ballot::Nil, 3);
    votes.votes[0].signature = "00".repeat(64);
    assert!(votes
        .verify(&set, 1, 0, VoteStep::Prevote, &Ballot::Nil)
        .is_err());
}

#[test]
fn signing_journal_rejects_equivocation_across_restarts() {
    let (set, keys) = fixture();
    let root = Scratch::new();
    let path = root.0.join("guard");
    let a = Phase2VoteGuard::open(&path).unwrap();
    let prior = a.prevote(&set, &keys[0], 1, 0, Ballot::Nil).unwrap();
    drop(a);
    let b = Phase2VoteGuard::open(path).unwrap();
    let same = b.prevote(&set, &keys[0], 1, 0, Ballot::Nil).unwrap();
    assert_eq!(prior, same);
    assert!(b
        .prevote(&set, &keys[0], 1, 0, Ballot::Block("ee".repeat(32)))
        .is_err());
    // Precommit requires a VALID prevote QC; no unbacked signature.
    let nil_qc = qc(&root, &set, &keys, 1, 0, VoteStep::Prevote, Ballot::Nil, 3);
    let insufficient = qc(&root, &set, &keys, 1, 1, VoteStep::Prevote, Ballot::Nil, 2);
    assert!(b
        .precommit(&set, &keys[0], 1, 0, Ballot::Nil, &insufficient)
        .is_err());
    assert!(b
        .precommit(&set, &keys[0], 1, 0, Ballot::Nil, &nil_qc)
        .is_ok());
}

#[test]
fn nil_prevotes_do_not_create_permanent_block_lock() {
    let (set, keys) = fixture();
    let root = Scratch::new();
    let mut state = Phase2Round::new(1).unwrap();
    let nil = qc(&root, &set, &keys, 1, 0, VoteStep::Prevote, Ballot::Nil, 3);
    state
        .observe_prevote_quorum(&set, &nil, &Ballot::Nil)
        .unwrap();
    assert!(state.locked().is_none());
    state
        .advance_round(&set, &timeouts(&root, &set, &keys, 1, 0))
        .unwrap();
    assert_eq!(state.round, 1);
    assert_eq!(
        state
            .eligible_prevote(&set, &"aa".repeat(32), None)
            .unwrap(),
        Ballot::Block("aa".repeat(32))
    );
}

#[test]
fn conflicting_lock_requires_higher_round_validated_prevote_qc() {
    let (set, keys) = fixture();
    let root = Scratch::new();
    let mut state = Phase2Round::new(1).unwrap();
    let a = Ballot::Block("aa".repeat(32));
    let b = Ballot::Block("bb".repeat(32));
    let qca = qc(&root, &set, &keys, 1, 0, VoteStep::Prevote, a.clone(), 3);
    state.observe_prevote_quorum(&set, &qca, &a).unwrap();
    state
        .advance_round(&set, &timeouts(&root, &set, &keys, 1, 0))
        .unwrap();
    assert_eq!(
        state
            .eligible_prevote(&set, &"bb".repeat(32), None)
            .unwrap(),
        Ballot::Nil
    );
    // A QC from the locked round cannot justify changing a lock.
    assert_eq!(
        state
            .eligible_prevote(&set, &"bb".repeat(32), Some(&qca))
            .unwrap(),
        Ballot::Nil
    );
    state
        .advance_round(&set, &timeouts(&root, &set, &keys, 1, 1))
        .unwrap();
    let qcb = qc(&root, &set, &keys, 1, 1, VoteStep::Prevote, b.clone(), 3);
    assert_eq!(
        state
            .eligible_prevote(&set, &"bb".repeat(32), Some(&qcb))
            .unwrap(),
        b
    );
    assert!(state
        .eligible_prevote(&set, &"cc".repeat(32), Some(&qcb))
        .is_err());
}

#[test]
fn no_round_change_without_valid_timeout_certificate() {
    let (set, keys) = fixture();
    let root = Scratch::new();
    let mut state = Phase2Round::new(1).unwrap();
    let mut certificate = timeouts(&root, &set, &keys, 1, 0);
    certificate.votes.pop();
    assert!(state.advance_round(&set, &certificate).is_err());
    assert_eq!(state.round, 0);
}

#[test]
fn precommit_requires_matching_quorum_and_is_verifiable() {
    let (set, keys) = fixture();
    let root = Scratch::new();
    let target = Ballot::Block("56".repeat(32));
    let prevotes = qc(
        &root,
        &set,
        &keys,
        12,
        3,
        VoteStep::Prevote,
        target.clone(),
        3,
    );
    let guard = Phase2VoteGuard::open(root.0.join("precommit-signing")).unwrap();
    let vote = guard
        .precommit(&set, &keys[0], 12, 3, target.clone(), &prevotes)
        .unwrap();
    assert_eq!(vote.verify(&set).unwrap(), 1);
    assert!(guard
        .precommit(&set, &keys[0], 12, 3, Ballot::Nil, &prevotes)
        .is_err());
}

#[test]
fn changing_network_or_height_invalidates_a_signed_vote() {
    let (set, keys) = fixture();
    let root = Scratch::new();
    let guard = Phase2VoteGuard::open(root.0.join("signer")).unwrap();
    let vote = guard.prevote(&set, &keys[1], 2, 0, Ballot::Nil).unwrap();
    let mut swapped_network = vote.clone();
    swapped_network.chain_id = "other-network".into();
    assert!(swapped_network.verify(&set).is_err());
    let mut swapped_height = vote.clone();
    swapped_height.height = 3;
    assert!(swapped_height.verify(&set).is_err());
}

#[test]
fn corrupt_signing_journal_fails_closed() {
    let (set, keys) = fixture();
    let root = Scratch::new();
    let guard = Phase2VoteGuard::open(root.0.join("signer")).unwrap();
    let vote = guard.prevote(&set, &keys[0], 1, 0, Ballot::Nil).unwrap();
    let filename = format!(
        "{}-{}-{:020}-{:07}-pv.journal",
        vote.validator_set_hash, vote.signer, 1, 0
    );
    fs::write(root.0.join("signer").join(filename), b"CORRUPTED").unwrap();
    assert!(guard.prevote(&set, &keys[0], 1, 0, Ballot::Nil).is_err());
}
