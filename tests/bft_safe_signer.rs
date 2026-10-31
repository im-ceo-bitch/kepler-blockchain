//! Regression gates for a crash-conservative, single-owner Phase-2 signer.
//! These tests do not establish production SpiderBFT consensus safety.
use ed25519_dalek::SigningKey;
use spider_chain::{
    bft_phase2::{Ballot, Phase2Quorum, Phase2VoteGuard},
    bft_safe_signer::Phase2SafeSigner,
    consensus::{Validator, ValidatorSet, VoteStep},
};
use std::{
    fs,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("spider-safe-signer-{}-{nanos}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture() -> (ValidatorSet, Vec<SigningKey>) {
    let keys: Vec<_> = (1u8..=4)
        .map(|n| SigningKey::from_bytes(&[n; 32]))
        .collect();
    let set = ValidatorSet::new(
        "spider-devnet-1".into(),
        "a2".repeat(32),
        keys.iter()
            .map(|k| Validator {
                public_key: hex::encode(k.verifying_key().to_bytes()),
                power: 1,
            })
            .collect(),
    )
    .unwrap();
    (set, keys)
}

fn qc(
    dir: &Temp,
    set: &ValidatorSet,
    keys: &[SigningKey],
    height: u64,
    round: u32,
    target: Ballot,
) -> Phase2Quorum {
    let guard = Phase2VoteGuard::open(dir.0.join(format!(
        "external-voters-{}",
        match &target {
            Ballot::Nil => "nil",
            Ballot::Block(h) => h.as_str(),
        }
    )))
    .unwrap();
    let votes = keys
        .iter()
        .take(3)
        .map(|key| {
            guard
                .prevote(set, key, height, round, target.clone())
                .unwrap()
        })
        .collect();
    Phase2Quorum { votes }
}

#[test]
fn non_nil_precommit_persists_lock_and_restart_rejects_conflicting_prevote() {
    let (set, keys) = fixture();
    let temp = Temp::new();
    let path = temp.0.join("local-key");
    let a = Ballot::Block("aa".repeat(32));
    let b = Ballot::Block("bb".repeat(32));
    let first_qc = qc(&temp, &set, &keys, 1, 0, a.clone());
    {
        let signer = Phase2SafeSigner::open(
            &path,
            set.clone(),
            SigningKey::from_bytes(&keys[0].to_bytes()),
        )
        .unwrap();
        signer.prevote(1, 0, a.clone(), None).unwrap();
        let signed = signer.precommit(1, 0, a.clone(), &first_qc, None).unwrap();
        assert_eq!(signed.step, VoteStep::Precommit);
        signed.verify(&set).unwrap();
        assert!(signer.prevote(1, 1, b.clone(), None).is_err());
        assert!(signer.prevote(1, 0, b.clone(), None).is_err());
        signer.prevote(1, 1, Ballot::Nil, None).unwrap();
    }
    {
        let signer = Phase2SafeSigner::open(
            &path,
            set.clone(),
            SigningKey::from_bytes(&keys[0].to_bytes()),
        )
        .unwrap();
        assert!(signer.prevote(1, 1, b.clone(), None).is_err());
        assert!(signer.prevote(1, 1, b.clone(), Some(&first_qc)).is_err());
        // A lock from height 1 must not block a valid vote at height 2.
        signer.prevote(2, 0, b, None).unwrap();
    }
}

#[test]
fn conflicting_lock_requires_verified_higher_round_quorum() {
    let (set, keys) = fixture();
    let temp = Temp::new();
    let a = Ballot::Block("aa".repeat(32));
    let b = Ballot::Block("bb".repeat(32));
    let path = temp.0.join("local-key");
    let qca = qc(&temp, &set, &keys, 1, 0, a.clone());
    let signer = Phase2SafeSigner::open(
        &path,
        set.clone(),
        SigningKey::from_bytes(&keys[0].to_bytes()),
    )
    .unwrap();
    signer.precommit(1, 0, a, &qca, None).unwrap();
    let qcb_round1 = qc(&temp, &set, &keys[1..], 1, 1, b.clone());
    assert!(signer.prevote(1, 1, b.clone(), Some(&qcb_round1)).is_err());
    assert!(signer.prevote(1, 2, b.clone(), None).is_err());
    let wrong = qc(&temp, &set, &keys[1..], 1, 1, Ballot::Nil);
    assert!(signer.prevote(1, 2, b.clone(), Some(&wrong)).is_err());
    signer.prevote(1, 2, b.clone(), Some(&qcb_round1)).unwrap();
    let vote0 = signer.prevote(1, 2, b.clone(), Some(&qcb_round1)).unwrap();
    let guard = Phase2VoteGuard::open(temp.0.join("other-round2")).unwrap();
    let others = keys[1..3]
        .iter()
        .map(|k| guard.prevote(&set, k, 1, 2, b.clone()).unwrap());
    let qcb_round2 = Phase2Quorum {
        votes: std::iter::once(vote0).chain(others).collect(),
    };
    signer
        .precommit(1, 2, b.clone(), &qcb_round2, Some(&qcb_round1))
        .unwrap();
    drop(signer);
    let recovered =
        Phase2SafeSigner::open(&path, set, SigningKey::from_bytes(&keys[0].to_bytes())).unwrap();
    assert!(recovered
        .prevote(1, 3, Ballot::Block("cc".repeat(32)), None)
        .is_err());
    recovered.prevote(1, 3, b, None).unwrap();
}

#[test]
fn corrupt_saved_lock_fails_closed_on_open() {
    let (set, keys) = fixture();
    let temp = Temp::new();
    let path = temp.0.join("local-key");
    let a = Ballot::Block("aa".repeat(32));
    let qc = qc(&temp, &set, &keys, 1, 0, a.clone());
    {
        let signer = Phase2SafeSigner::open(
            &path,
            set.clone(),
            SigningKey::from_bytes(&keys[0].to_bytes()),
        )
        .unwrap();
        signer.precommit(1, 0, a, &qc, None).unwrap();
    }
    fs::write(
        path.join("locks/00000000000000000001-0000000.json"),
        b"damaged",
    )
    .unwrap();
    assert!(
        Phase2SafeSigner::open(&path, set, SigningKey::from_bytes(&keys[0].to_bytes())).is_err()
    );
}

#[test]
fn second_signing_process_is_rejected_while_owner_exists() {
    let (set, keys) = fixture();
    let temp = Temp::new();
    let path = temp.0.join("local-key");
    let primary = Phase2SafeSigner::open(
        &path,
        set.clone(),
        SigningKey::from_bytes(&keys[0].to_bytes()),
    )
    .unwrap();
    assert!(
        Phase2SafeSigner::open(&path, set, SigningKey::from_bytes(&keys[0].to_bytes())).is_err()
    );
    drop(primary);
}

#[test]
fn mismatched_validator_identity_is_rejected_after_restart() {
    let (set, keys) = fixture();
    let temp = Temp::new();
    let path = temp.0.join("local-key");
    drop(
        Phase2SafeSigner::open(
            &path,
            set.clone(),
            SigningKey::from_bytes(&keys[0].to_bytes()),
        )
        .unwrap(),
    );
    assert!(
        Phase2SafeSigner::open(&path, set, SigningKey::from_bytes(&keys[1].to_bytes())).is_err()
    );
}

#[test]
fn crash_recovery_replays_exactly_same_precommit_but_never_a_conflict() {
    let (set, keys) = fixture();
    let temp = Temp::new();
    let path = temp.0.join("validator");
    let a = Ballot::Block("aa".repeat(32));
    let b = Ballot::Block("bb".repeat(32));
    let qca = qc(&temp, &set, &keys, 8, 0, a.clone());
    let signature_before = {
        let signer = Phase2SafeSigner::open(
            &path,
            set.clone(),
            SigningKey::from_bytes(&keys[0].to_bytes()),
        )
        .unwrap();
        signer.precommit(8, 0, a.clone(), &qca, None).unwrap()
    };
    let signer = Phase2SafeSigner::open(
        &path,
        set.clone(),
        SigningKey::from_bytes(&keys[0].to_bytes()),
    )
    .unwrap();
    let replayed_prevote = signer.prevote(8, 0, a.clone(), None).unwrap();
    assert_eq!(replayed_prevote.target, a);
    let replay = signer.precommit(8, 0, a.clone(), &qca, None).unwrap();
    assert_eq!(replay, signature_before);
    assert!(signer.precommit(8, 0, b.clone(), &qca, None).is_err());
    assert!(signer.prevote(8, 1, b, None).is_err());
    // Independent height is not blocked by old height's lock.
    signer.prevote(9, 0, a, None).unwrap();
}

#[test]
fn same_round_precommit_recovery_accepts_another_valid_quorum_subset() {
    let (set, keys) = fixture();
    let temp = Temp::new();
    let path = temp.0.join("validator");
    let a = Ballot::Block("cc".repeat(32));
    let qca = qc(&temp, &set, &keys, 8, 0, a.clone());
    let first = {
        let signer = Phase2SafeSigner::open(
            &path,
            set.clone(),
            SigningKey::from_bytes(&keys[0].to_bytes()),
        )
        .unwrap();
        signer.precommit(8, 0, a.clone(), &qca, None).unwrap()
    };
    // A separately authenticated overlapping quorum can be used after restart.
    let secondary = Phase2VoteGuard::open(temp.0.join("fourth-voter")).unwrap();
    let fourth_vote = secondary.prevote(&set, &keys[3], 8, 0, a.clone()).unwrap();
    let new_qc = Phase2Quorum {
        votes: vec![qca.votes[0].clone(), qca.votes[1].clone(), fourth_vote],
    };
    let signer = Phase2SafeSigner::open(
        &path,
        set.clone(),
        SigningKey::from_bytes(&keys[0].to_bytes()),
    )
    .unwrap();
    let replay = signer.precommit(8, 0, a, &new_qc, None).unwrap();
    assert_eq!(first, replay);
}

#[test]
fn restarted_signer_replays_prior_nil_vote_instead_of_equivocating() {
    let (set, keys) = fixture();
    let temp = Temp::new();
    let path = temp.0.join("validator");
    let expected = "aa".repeat(32);
    {
        let signer = Phase2SafeSigner::open(
            &path,
            set.clone(),
            SigningKey::from_bytes(&keys[0].to_bytes()),
        )
        .unwrap();
        assert!(signer.recover_prevote(1, 0, &expected).unwrap().is_none());
        let nil = signer.prevote(1, 0, Ballot::Nil, None).unwrap();
        assert_eq!(nil.target, Ballot::Nil);
        assert!(signer.recover_precommit(1, 0, &expected).unwrap().is_none());
    }
    let signer = Phase2SafeSigner::open(
        &path,
        set.clone(),
        SigningKey::from_bytes(&keys[0].to_bytes()),
    )
    .unwrap();
    let recovered = signer.recover_prevote(1, 0, &expected).unwrap().unwrap();
    assert_eq!(recovered.target, Ballot::Nil);
    recovered.verify(&set).unwrap();
    assert!(signer.prevote(1, 0, Ballot::Block(expected), None).is_err());
}

#[test]
fn restarted_signer_restores_exact_durable_precommit_without_another_qc() {
    let (set, keys) = fixture();
    let temp = Temp::new();
    let path = temp.0.join("validator");
    let expected = "aa".repeat(32);
    let qca = qc(&temp, &set, &keys, 1, 0, Ballot::Block(expected.clone()));
    let signed = {
        let signer = Phase2SafeSigner::open(
            &path,
            set.clone(),
            SigningKey::from_bytes(&keys[0].to_bytes()),
        )
        .unwrap();
        assert!(signer.recover_precommit(1, 0, &expected).unwrap().is_none());
        signer
            .precommit(1, 0, Ballot::Block(expected.clone()), &qca, None)
            .unwrap()
    };
    let signer =
        Phase2SafeSigner::open(&path, set, SigningKey::from_bytes(&keys[0].to_bytes())).unwrap();
    let restored = signer.recover_precommit(1, 0, &expected).unwrap().unwrap();
    assert_eq!(restored, signed);
    assert!(signer.recover_precommit(1, 0, &"bb".repeat(32)).is_err());
}

#[test]
fn prior_vote_reservations_are_checked_before_new_signing_authority() {
    let (set, keys) = fixture();
    let temp = Temp::new();
    let path = temp.0.join("validator-recovery");
    let signer = Phase2SafeSigner::open(
        &path,
        set.clone(),
        SigningKey::from_bytes(&keys[0].to_bytes()),
    )
    .unwrap();
    signer.prevote(1, 0, Ballot::Nil, None).unwrap();
    drop(signer);
    let file = fs::read_dir(path.join("votes"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::write(&file, b"damaged-vote-reservation").unwrap();
    assert!(
        Phase2SafeSigner::open(&path, set, SigningKey::from_bytes(&keys[0].to_bytes())).is_err()
    );
}

#[cfg(unix)]
#[test]
fn symlinked_old_vote_reservation_is_refused_even_if_target_is_intact() {
    use std::os::unix::fs::symlink;
    let (set, keys) = fixture();
    let temp = Temp::new();
    let path = temp.0.join("validator-symlink");
    let signer = Phase2SafeSigner::open(
        &path,
        set.clone(),
        SigningKey::from_bytes(&keys[0].to_bytes()),
    )
    .unwrap();
    signer.prevote(1, 0, Ballot::Nil, None).unwrap();
    drop(signer);
    let file = fs::read_dir(path.join("votes"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let backup = temp.0.join("intact-vote.bin");
    fs::write(&backup, fs::read(&file).unwrap()).unwrap();
    fs::remove_file(&file).unwrap();
    symlink(backup, file).unwrap();
    assert!(
        Phase2SafeSigner::open(&path, set, SigningKey::from_bytes(&keys[0].to_bytes())).is_err()
    );
}

#[test]
fn signing_watermark_survives_restart_without_preventing_exact_replay() {
    let (set, keys) = fixture();
    let dir = Temp::new();
    let root = dir.0.join("monotonic-validator");
    let recent = {
        let signer = Phase2SafeSigner::open(
            &root,
            set.clone(),
            SigningKey::from_bytes(&keys[0].to_bytes()),
        )
        .unwrap();
        let recent = signer.prevote(11, 3, Ballot::Nil, None).unwrap();
        assert!(signer.prevote(11, 2, Ballot::Nil, None).is_err());
        assert!(signer.prevote(10, 8, Ballot::Nil, None).is_err());
        recent
    };
    let signer = Phase2SafeSigner::open(
        &root,
        set.clone(),
        SigningKey::from_bytes(&keys[0].to_bytes()),
    )
    .unwrap();
    assert_eq!(signer.prevote(11, 3, Ballot::Nil, None).unwrap(), recent);
    assert!(signer.prevote(11, 2, Ballot::Nil, None).is_err());
    assert!(signer.prevote(10, 8, Ballot::Nil, None).is_err());
    signer.prevote(11, 4, Ballot::Nil, None).unwrap();
    assert!(signer
        .prevote(11, 3, Ballot::Block("aa".repeat(32)), None)
        .is_err());
}

#[test]
fn later_prevote_prevents_backdated_new_precommit_even_with_valid_quorum() {
    let (set, keys) = fixture();
    let dir = Temp::new();
    let root = dir.0.join("validator-no-retroactive-precommit");
    let block = Ballot::Block("ab".repeat(32));
    let certificate = qc(&dir, &set, &keys, 12, 0, block.clone());
    {
        let signer = Phase2SafeSigner::open(
            &root,
            set.clone(),
            SigningKey::from_bytes(&keys[0].to_bytes()),
        )
        .unwrap();
        signer.prevote(12, 0, block.clone(), None).unwrap();
        signer.prevote(12, 1, Ballot::Nil, None).unwrap();
        assert!(signer
            .precommit(12, 0, block.clone(), &certificate, None)
            .is_err());
    }
    let signer =
        Phase2SafeSigner::open(&root, set, SigningKey::from_bytes(&keys[0].to_bytes())).unwrap();
    assert!(signer.precommit(12, 0, block, &certificate, None).is_err());
}

#[test]
fn tampered_overflowing_vote_filename_blocks_reopening() {
    let (set, keys) = fixture();
    let dir = Temp::new();
    let root = dir.0.join("validator-overflow");
    let signer = Phase2SafeSigner::open(
        &root,
        set.clone(),
        SigningKey::from_bytes(&keys[0].to_bytes()),
    )
    .unwrap();
    signer.prevote(1, 0, Ballot::Nil, None).unwrap();
    drop(signer);
    let original = fs::read_dir(root.join("votes"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let name = original.file_name().unwrap().to_str().unwrap().to_owned();
    let altered = name.replacen("-00000000000000000001-", "-99999999999999999999-", 1);
    assert_ne!(name, altered);
    fs::rename(&original, root.join("votes").join(altered)).unwrap();
    assert!(
        Phase2SafeSigner::open(&root, set, SigningKey::from_bytes(&keys[0].to_bytes())).is_err()
    );
}

#[cfg(test)]
mod advanced_block2_view_change {
    //! Adversarial BFT regression fixtures. They test protocol invariants for
    //! small static validator sets; they are NOT a formal protocol safety proof.
    use ed25519_dalek::SigningKey;
    use spider_chain::{
        address,
        bft_phase2::{Ballot, Phase2Quorum, Phase2VoteGuard},
        bft_proposal::SignedProposal,
        bft_rounds::proposer,
        consensus::{TimeoutCertificate, Validator, ValidatorSet, VoteGuard},
        finality_gate::view_change::{minimum_quorum_overlap, JustifiedProposal, ProposalInbox},
        ledger::{Account, Asset, Genesis, Ledger},
        SPD,
    };
    use std::{
        collections::BTreeMap,
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "spider-view-change-{}-{}",
                std::process::id(),
                SERIAL.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn fixture() -> (Ledger, ValidatorSet, Vec<SigningKey>) {
        let owner = SigningKey::from_bytes(&[42; 32]);
        let genesis = Genesis {
            chain_id: "spider-devnet-1".into(),
            timestamp_ms: 10,
            assets: vec![Asset {
                id: SPD.into(),
                decimals: 9,
                initial_supply: 500_000,
            }],
            accounts: BTreeMap::from([(
                address::from_public_key(&owner.verifying_key().to_bytes()),
                Account {
                    nonce: 0,
                    balances: BTreeMap::from([(SPD.into(), 500_000)]),
                },
            )]),
        };
        let ledger = Ledger::from_genesis(genesis).unwrap();
        let keys: Vec<SigningKey> = (71u8..=74)
            .map(|n| SigningKey::from_bytes(&[n; 32]))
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
        (ledger, set, keys)
    }

    fn signed_round_proposal(
        root: &Scratch,
        ledger: &Ledger,
        set: &ValidatorSet,
        keys: &[SigningKey],
        round: u32,
        timestamp: u64,
        location: &str,
    ) -> SignedProposal {
        let leader = proposer(set, 1, round).unwrap();
        let key = keys
            .iter()
            .find(|key| hex::encode(key.verifying_key().to_bytes()) == leader)
            .unwrap();
        SignedProposal::sign(
            set,
            key,
            &VoteGuard::open(root.0.join(location)).unwrap(),
            ledger,
            round,
            ledger.make_block(Vec::new(), timestamp).unwrap(),
        )
        .unwrap()
    }

    fn timeout_qc(
        root: &Scratch,
        set: &ValidatorSet,
        keys: &[SigningKey],
        height: u64,
        round: u32,
    ) -> TimeoutCertificate {
        TimeoutCertificate {
            votes: keys
                .iter()
                .take(3)
                .map(|key| {
                    let guard = VoteGuard::open(
                        root.0
                            .join("timeouts")
                            .join(hex::encode(key.verifying_key().to_bytes())),
                    )
                    .unwrap();
                    guard.timeout(set, key, height, round).unwrap()
                })
                .collect(),
        }
    }

    #[test]
    fn leader_change_requires_authenticated_previous_round_and_new_candidate() {
        let root = Scratch::new();
        let (ledger, set, keys) = fixture();
        let initial = signed_round_proposal(&root, &ledger, &set, &keys, 0, 11, "proposal-0");
        let next = signed_round_proposal(&root, &ledger, &set, &keys, 1, 12, "proposal-1");
        assert_ne!(initial.block.hash, next.block.hash);
        let cert = timeout_qc(&root, &set, &keys, 1, 0);
        let mut inbox = ProposalInbox::default();
        let first = JustifiedProposal {
            proposal: initial,
            valid_round: None,
            valid_round_qc: None,
            view_changes: vec![],
        };
        assert!(inbox.observe(&first, &set, &ledger).unwrap());
        assert!(!inbox.observe(&first, &set, &ledger).unwrap());
        let second = JustifiedProposal {
            proposal: next,
            valid_round: None,
            valid_round_qc: None,
            view_changes: vec![cert.clone()],
        };
        assert!(inbox.observe(&second, &set, &ledger).unwrap());
        let mut incomplete = second.clone();
        incomplete.view_changes.clear();
        assert!(incomplete.verify(&set, &ledger).is_err());
        let mut fake = second.clone();
        fake.view_changes[0].votes[0].signature = "00".repeat(64);
        assert!(fake.verify(&set, &ledger).is_err());
        let mut too_few = second;
        too_few.view_changes[0].votes.truncate(2);
        assert!(too_few.verify(&set, &ledger).is_err());
    }

    #[test]
    fn equivocation_by_single_leader_is_detected_even_with_genuine_signatures() {
        let root = Scratch::new();
        let (ledger, set, keys) = fixture();
        // Simulate a Byzantine proposer with two independently controlled signing
        // journals. Both signatures verify; the inbox rejects equivocation.
        let a = signed_round_proposal(&root, &ledger, &set, &keys, 0, 11, "byzantine-a");
        let b = signed_round_proposal(&root, &ledger, &set, &keys, 0, 12, "byzantine-b");
        assert_ne!(a.block.hash, b.block.hash);
        let mut inbox = ProposalInbox::default();
        assert!(inbox
            .observe(
                &JustifiedProposal {
                    proposal: a,
                    valid_round: None,
                    valid_round_qc: None,
                    view_changes: vec![]
                },
                &set,
                &ledger
            )
            .is_ok());
        assert!(inbox
            .observe(
                &JustifiedProposal {
                    proposal: b,
                    valid_round: None,
                    valid_round_qc: None,
                    view_changes: vec![]
                },
                &set,
                &ledger
            )
            .is_err());
    }

    #[test]
    fn valid_round_proof_must_match_proposed_block_and_be_strictly_earlier() {
        let root = Scratch::new();
        let (ledger, set, keys) = fixture();
        let second = signed_round_proposal(&root, &ledger, &set, &keys, 1, 12, "leader-next");
        let target = Ballot::Block(second.block.hash.clone());
        let guard = Phase2VoteGuard::open(root.0.join("prevotes")).unwrap();
        let votes = keys
            .iter()
            .take(3)
            .map(|key| guard.prevote(&set, key, 1, 0, target.clone()).unwrap())
            .collect();
        let quorum = Phase2Quorum { votes };
        let valid = JustifiedProposal {
            proposal: second,
            valid_round: Some(0),
            valid_round_qc: Some(quorum),
            view_changes: vec![timeout_qc(&root, &set, &keys, 1, 0)],
        };
        valid.verify(&set, &ledger).unwrap();
        let mut bad_round = valid.clone();
        bad_round.valid_round = Some(1);
        assert!(bad_round.verify(&set, &ledger).is_err());
        let mut fake = valid.clone();
        fake.valid_round_qc.as_mut().unwrap().votes[0].signature = "00".repeat(64);
        assert!(fake.verify(&set, &ledger).is_err());
        let mut under_quorum = valid.clone();
        under_quorum
            .valid_round_qc
            .as_mut()
            .unwrap()
            .votes
            .truncate(2);
        assert!(under_quorum.verify(&set, &ledger).is_err());
        let mut no_qc = valid;
        no_qc.valid_round_qc = None;
        assert!(no_qc.verify(&set, &ledger).is_err());
    }

    #[test]
    fn every_three_of_four_weighted_quorums_overlap_in_two_validators() {
        for omitted_a in 0..4 {
            for omitted_b in 0..4 {
                let set_a: Vec<usize> = (0..4).filter(|x| *x != omitted_a).collect();
                let set_b: Vec<usize> = (0..4).filter(|x| *x != omitted_b).collect();
                let overlap = set_a.iter().filter(|x| set_b.contains(x)).count();
                assert!(overlap >= 2); // at most one may be Byzantine
                assert_eq!(minimum_quorum_overlap(4, 3, 3).unwrap(), 2);
            }
        }
        assert!(minimum_quorum_overlap(4, 5, 3).is_err());
        assert!(minimum_quorum_overlap(0, 0, 0).is_err());
    }
}
