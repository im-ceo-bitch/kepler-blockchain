//! Deterministic SpiderBFT round research tests, not distributed finality tests.
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

use ed25519_dalek::SigningKey;
use spider_chain::{
    address,
    bft_rounds::{proposer, simulate_round, DeliveryFaults, ResearchValidator, RoundOutcome},
    consensus::{TimeoutCertificate, Validator, ValidatorSet, VoteGuard},
    ledger::{Account, Asset, Genesis, Ledger},
    SPD,
};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "spider-bft-v041-{}-{}",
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

fn fixture(dir: &TempDir) -> (Ledger, ValidatorSet, Vec<ResearchValidator>) {
    let owner = SigningKey::from_bytes(&[61; 32]);
    let addr = address::from_public_key(&owner.verifying_key().to_bytes());
    let genesis = Genesis {
        chain_id: "spider-devnet-1".into(),
        timestamp_ms: 10,
        assets: vec![Asset {
            id: SPD.into(),
            decimals: 9,
            initial_supply: 500_000,
        }],
        accounts: BTreeMap::from([(
            addr,
            Account {
                nonce: 0,
                balances: BTreeMap::from([(SPD.into(), 500_000)]),
            },
        )]),
    };
    let ledger = Ledger::from_genesis(genesis).unwrap();
    let keys: Vec<_> = (1..=4).map(|i| SigningKey::from_bytes(&[i; 32])).collect();
    let members: Vec<_> = keys
        .iter()
        .map(|k| Validator {
            public_key: hex::encode(k.verifying_key().to_bytes()),
            power: 1,
        })
        .collect();
    let set = ValidatorSet::new(
        ledger.chain_id.clone(),
        ledger.genesis_hash.clone(),
        members,
    )
    .unwrap();
    let actors = keys
        .into_iter()
        .enumerate()
        .map(|(i, key)| ResearchValidator {
            key,
            guard: VoteGuard::open(dir.0.join(format!("guard-{i}"))).unwrap(),
        })
        .collect();
    (ledger, set, actors)
}

#[test]
fn four_validator_round_can_generate_verified_offline_certificates() {
    let dir = TempDir::new();
    let (ledger, set, actors) = fixture(&dir);
    let block = ledger.make_block(Vec::new(), 11).unwrap();
    let report = simulate_round(
        &ledger,
        &set,
        &actors,
        1,
        0,
        Some(&block),
        None,
        &DeliveryFaults::default(),
    )
    .unwrap();
    assert_eq!(report.expected_proposer, proposer(&set, 1, 0).unwrap());
    match report.outcome {
        RoundOutcome::CandidateCertified {
            prevotes,
            precommits,
        } => {
            assert_eq!(prevotes.votes.len(), 4);
            assert_eq!(precommits.votes.len(), 4);
            assert_eq!(
                precommits
                    .verify(
                        &set,
                        spider_chain::consensus::VoteStep::Precommit,
                        1,
                        0,
                        &block.hash
                    )
                    .unwrap(),
                4
            );
        }
        _ => panic!("candidate must reach research quorum"),
    }
    assert_eq!(ledger.height(), 0, "simulator MUST NOT commit blocks");
}

#[test]
fn one_unavailable_validator_still_has_weighted_quorum() {
    let dir = TempDir::new();
    let (ledger, set, actors) = fixture(&dir);
    let block = ledger.make_block(Vec::new(), 11).unwrap();
    let leader = proposer(&set, 1, 0).unwrap();
    let offline = set
        .members
        .iter()
        .find(|v| v.public_key != leader)
        .unwrap()
        .public_key
        .clone();
    let faults = DeliveryFaults {
        offline: BTreeSet::from([offline]),
        ..Default::default()
    };
    let result = simulate_round(&ledger, &set, &actors, 1, 0, Some(&block), None, &faults).unwrap();
    match result.outcome {
        RoundOutcome::CandidateCertified { precommits, .. } => {
            assert_eq!(precommits.votes.len(), 3)
        }
        _ => panic!("three of four must certify a valid candidate"),
    }
}

#[test]
fn absent_first_proposer_requires_signed_timeout_certificate_to_advance_round() {
    let dir = TempDir::new();
    let (ledger, set, actors) = fixture(&dir);
    let block = ledger.make_block(Vec::new(), 11).unwrap();
    let first = proposer(&set, 1, 0).unwrap();
    let faults = DeliveryFaults {
        offline: BTreeSet::from([first]),
        ..Default::default()
    };
    let first_report =
        simulate_round(&ledger, &set, &actors, 1, 0, Some(&block), None, &faults).unwrap();
    let tc = match first_report.outcome {
        RoundOutcome::TimedOut {
            certificate: Some(tc),
        } => tc,
        _ => panic!("three timeouts must certify round change"),
    };
    assert_eq!(tc.verify(&set, 1, 0).unwrap(), 3);
    assert!(simulate_round(
        &ledger,
        &set,
        &actors,
        1,
        1,
        Some(&block),
        None,
        &DeliveryFaults::default()
    )
    .is_err());
    let second = simulate_round(
        &ledger,
        &set,
        &actors,
        1,
        1,
        Some(&block),
        Some(&tc),
        &DeliveryFaults::default(),
    )
    .unwrap();
    assert_ne!(first_report.expected_proposer, second.expected_proposer);
    assert!(matches!(
        second.outcome,
        RoundOutcome::CandidateCertified { .. }
    ));
}

#[test]
fn two_offline_validators_cannot_certify_a_block_or_advance_round() {
    let dir = TempDir::new();
    let (ledger, set, actors) = fixture(&dir);
    let block = ledger.make_block(Vec::new(), 11).unwrap();
    let leader = proposer(&set, 1, 0).unwrap();
    let offline: BTreeSet<_> = set
        .members
        .iter()
        .filter(|v| v.public_key != leader)
        .take(2)
        .map(|v| v.public_key.clone())
        .collect();
    let faults = DeliveryFaults {
        offline,
        ..Default::default()
    };
    let result = simulate_round(&ledger, &set, &actors, 1, 0, Some(&block), None, &faults).unwrap();
    assert!(matches!(
        result.outcome,
        RoundOutcome::TimedOut { certificate: None }
    ));
}

#[test]
fn lost_prevotes_and_lost_precommits_do_not_create_false_certificates() {
    for drop_precommit in [false, true] {
        let dir = TempDir::new();
        let (ledger, set, actors) = fixture(&dir);
        let block = ledger.make_block(Vec::new(), 11).unwrap();
        let dropped: BTreeSet<_> = set
            .members
            .iter()
            .take(2)
            .map(|v| v.public_key.clone())
            .collect();
        let mut faults = DeliveryFaults::default();
        if drop_precommit {
            faults.drop_precommits = dropped;
        } else {
            faults.drop_prevotes = dropped;
        }
        let result =
            simulate_round(&ledger, &set, &actors, 1, 0, Some(&block), None, &faults).unwrap();
        assert!(matches!(
            result.outcome,
            RoundOutcome::TimedOut {
                certificate: Some(_)
            }
        ));
    }
}

#[test]
fn previously_signed_block_cannot_be_changed_on_view_change() {
    let dir = TempDir::new();
    let (ledger, set, actors) = fixture(&dir);
    let block_a = ledger.make_block(Vec::new(), 11).unwrap();
    let block_b = ledger.make_block(Vec::new(), 12).unwrap();
    assert_ne!(block_a.hash, block_b.hash);
    let faults = DeliveryFaults {
        drop_precommits: set
            .members
            .iter()
            .take(2)
            .map(|v| v.public_key.clone())
            .collect(),
        ..Default::default()
    };
    let report =
        simulate_round(&ledger, &set, &actors, 1, 0, Some(&block_a), None, &faults).unwrap();
    let tc = match report.outcome {
        RoundOutcome::TimedOut {
            certificate: Some(tc),
        } => tc,
        _ => panic!("expected timeout"),
    };
    assert!(
        simulate_round(
            &ledger,
            &set,
            &actors,
            1,
            1,
            Some(&block_b),
            Some(&tc),
            &DeliveryFaults::default()
        )
        .is_err(),
        "conservative persisted lock must fail closed on conflicting block"
    );
    assert!(simulate_round(
        &ledger,
        &set,
        &actors,
        1,
        1,
        Some(&block_a),
        Some(&tc),
        &DeliveryFaults::default()
    )
    .is_ok());
}

#[test]
fn forged_or_duplicate_timeout_votes_cannot_change_round() {
    let dir = TempDir::new();
    let (ledger, set, actors) = fixture(&dir);
    let round = simulate_round(
        &ledger,
        &set,
        &actors,
        1,
        0,
        None,
        None,
        &DeliveryFaults::default(),
    )
    .unwrap();
    let tc = match round.outcome {
        RoundOutcome::TimedOut {
            certificate: Some(tc),
        } => tc,
        _ => panic!("expected timeout certificate"),
    };
    let mut duplicate = TimeoutCertificate {
        votes: tc.votes[..3].to_vec(),
    };
    duplicate.votes[2] = duplicate.votes[1].clone();
    assert!(duplicate.verify(&set, 1, 0).is_err());
    let mut forged = TimeoutCertificate {
        votes: tc.votes[..3].to_vec(),
    };
    let first = forged.votes[0].signature.as_bytes()[0];
    forged.votes[0]
        .signature
        .replace_range(0..1, if first == b'0' { "1" } else { "0" });
    assert!(forged.verify(&set, 1, 0).is_err());
    assert!(tc.verify(&set, 2, 0).is_err());
    assert!(tc.verify(&set, 1, 1).is_err());
    let mut changed_set = set.clone();
    changed_set.genesis_hash = "ee".repeat(32);
    assert!(tc.verify(&changed_set, 1, 0).is_err());
}

#[test]
fn timeout_signing_recovers_and_corrupted_disk_state_fails_closed() {
    let dir = TempDir::new();
    let (ledger, set, actors) = fixture(&dir);
    let _ = ledger;
    let signer = &actors[0];
    let original = signer.guard.timeout(&set, &signer.key, 1, 0).unwrap();
    let path = dir.0.join("guard-0");
    drop(actors);
    let reopened = VoteGuard::open(&path).unwrap();
    let key = SigningKey::from_bytes(&[1; 32]);
    let repeated = reopened.timeout(&set, &key, 1, 0).unwrap();
    assert_eq!(original, repeated);
    fs::write(
        path.join("timeout-00000000000000000001-0000000.bin"),
        b"corrupt",
    )
    .unwrap();
    assert!(reopened.timeout(&set, &key, 1, 0).is_err());
}

#[test]
fn weighted_timeout_quorum_uses_power_not_number_of_validators() {
    let dir = TempDir::new();
    let (_ledger, mut set, actors) = fixture(&dir);
    let heavy_key = actors[0].key_id();
    for member in &mut set.members {
        member.power = if member.public_key == heavy_key { 7 } else { 1 };
    }
    set.ensure_valid().unwrap();
    let votes: Vec<_> = actors
        .iter()
        .map(|actor| actor.guard.timeout(&set, &actor.key, 1, 0).unwrap())
        .collect();
    let three_small: Vec<_> = votes
        .iter()
        .filter(|v| v.signer != heavy_key)
        .cloned()
        .collect();
    assert_eq!(three_small.len(), 3);
    assert!(TimeoutCertificate { votes: three_small }
        .verify(&set, 1, 0)
        .is_err());
    let two_with_heavy: Vec<_> = votes
        .iter()
        .filter(|v| v.signer == heavy_key || v.signer == actors[1].key_id())
        .cloned()
        .collect();
    assert_eq!(two_with_heavy.len(), 2);
    assert_eq!(
        TimeoutCertificate {
            votes: two_with_heavy
        }
        .verify(&set, 1, 0)
        .unwrap(),
        8
    );
}
