//! SpiderBFT offline safety-kernel tests. These are NOT live consensus tests.
use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

use ed25519_dalek::SigningKey;
use spider_chain::{
    address,
    consensus::{verify_candidate, Certificate, Validator, ValidatorSet, VoteGuard, VoteStep},
    ledger::{Account, Asset, Genesis, Ledger},
    SPD,
};

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);
struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("spider-bft-v04-{}-{id}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sample_ledger() -> Ledger {
    let owner = SigningKey::from_bytes(&[0x45; 32]);
    let owner_address = address::from_public_key(&owner.verifying_key().to_bytes());
    let genesis = Genesis {
        chain_id: "spider-devnet-1".into(),
        timestamp_ms: 10,
        assets: vec![Asset {
            id: SPD.into(),
            decimals: 9,
            initial_supply: 1_000_000,
        }],
        accounts: BTreeMap::from([(
            owner_address,
            Account {
                nonce: 0,
                balances: BTreeMap::from([(SPD.into(), 1_000_000)]),
            },
        )]),
    };
    Ledger::from_genesis(genesis).unwrap()
}

fn committee(genesis_hash: &str, power: &[u64]) -> (Vec<SigningKey>, ValidatorSet) {
    let keys: Vec<_> = power
        .iter()
        .enumerate()
        .map(|(i, _)| SigningKey::from_bytes(&[u8::try_from(i + 1).unwrap(); 32]))
        .collect();
    let members = keys
        .iter()
        .zip(power)
        .map(|(key, power)| Validator {
            public_key: hex::encode(key.verifying_key().to_bytes()),
            power: *power,
        })
        .collect();
    let set = ValidatorSet::new("spider-devnet-1".into(), genesis_hash.into(), members).unwrap();
    (keys, set)
}

fn votes(
    temp: &TempDir,
    keys: &[SigningKey],
    set: &ValidatorSet,
    hash: &str,
    count: usize,
) -> (Vec<VoteGuard>, Certificate) {
    let guards: Vec<_> = (0..keys.len())
        .map(|i| VoteGuard::open(temp.0.join(format!("signer-{i}"))).unwrap())
        .collect();
    let signed = (0..count)
        .map(|i| guards[i].prevote(set, &keys[i], 1, 0, hash).unwrap())
        .collect();
    (guards, Certificate { votes: signed })
}

#[test]
fn three_of_four_generate_valid_two_phase_certificates_and_verify_block() {
    let ledger = sample_ledger();
    let block = ledger.make_block(Vec::new(), 11).unwrap();
    let (keys, set) = committee(&ledger.genesis_hash, &[1, 1, 1, 1]);
    let temp = TempDir::new();
    let (guards, prevotes) = votes(&temp, &keys, &set, &block.hash, 3);
    assert_eq!(
        prevotes
            .verify(&set, VoteStep::Prevote, 1, 0, &block.hash)
            .unwrap(),
        3
    );
    let precommits = Certificate {
        votes: (0..3)
            .map(|i| {
                guards[i]
                    .precommit(&set, &keys[i], &prevotes, 1, 0, &block.hash)
                    .unwrap()
            })
            .collect(),
    };
    assert_eq!(
        precommits
            .verify(&set, VoteStep::Precommit, 1, 0, &block.hash)
            .unwrap(),
        3
    );
    verify_candidate(&ledger, &block, &set, &precommits, 0).unwrap();
    assert_eq!(ledger.height(), 0, "verification must not mutate ledger");
}

#[test]
fn strict_quorum_rejects_exactly_two_thirds_and_duplicate_signers() {
    let temp = TempDir::new();
    let (keys, set) = committee(&"aa".repeat(32), &[1, 1, 1]);
    let hash = "bb".repeat(32);
    let (_, prevotes) = votes(&temp, &keys, &set, &hash, 2);
    assert!(prevotes
        .verify(&set, VoteStep::Prevote, 1, 0, &hash)
        .is_err());
    let mut duplicated = prevotes.clone();
    duplicated.votes.push(duplicated.votes[0].clone());
    assert!(duplicated
        .verify(&set, VoteStep::Prevote, 1, 0, &hash)
        .is_err());
}

#[test]
fn weighted_quorum_counts_power_not_number_of_signatures() {
    let temp = TempDir::new();
    let (keys, set) = committee(&"aa".repeat(32), &[7, 1, 1, 1]);
    let hash = "bb".repeat(32);
    let (_, prevotes) = votes(&temp, &keys, &set, &hash, 3);
    assert_eq!(
        prevotes
            .verify(&set, VoteStep::Prevote, 1, 0, &hash)
            .unwrap(),
        9
    );
    let mut small_only = prevotes.clone();
    small_only.votes.remove(0);
    assert!(small_only
        .verify(&set, VoteStep::Prevote, 1, 0, &hash)
        .is_err());
}

#[test]
fn signatures_are_bound_to_chain_genesis_round_step_and_block_hash() {
    let temp = TempDir::new();
    let (keys, set) = committee(&"aa".repeat(32), &[1, 1, 1, 1]);
    let hash = "bb".repeat(32);
    let (_, good) = votes(&temp, &keys, &set, &hash, 3);
    let mut changed = good.clone();
    changed.votes[0].signature.replace_range(0..2, "zz");
    assert!(changed
        .verify(&set, VoteStep::Prevote, 1, 0, &hash)
        .is_err());
    let mut changed = good.clone();
    changed.votes[0].chain_id.push_str("-evil");
    assert!(changed
        .verify(&set, VoteStep::Prevote, 1, 0, &hash)
        .is_err());
    let mut changed = good.clone();
    changed.votes[0].genesis_hash = "cc".repeat(32);
    assert!(changed
        .verify(&set, VoteStep::Prevote, 1, 0, &hash)
        .is_err());
    let mut changed = good.clone();
    changed.votes[0].round = 1;
    assert!(changed
        .verify(&set, VoteStep::Prevote, 1, 0, &hash)
        .is_err());
    let mut changed = good.clone();
    changed.votes[0].step = VoteStep::Precommit;
    assert!(changed
        .verify(&set, VoteStep::Prevote, 1, 0, &hash)
        .is_err());
    assert!(good
        .verify(&set, VoteStep::Prevote, 1, 0, &"dd".repeat(32))
        .is_err());
    let (_, different_set) = committee(&"cc".repeat(32), &[1, 1, 1, 1]);
    assert!(good
        .verify(&different_set, VoteStep::Prevote, 1, 0, &hash)
        .is_err());
}

#[test]
fn signing_lock_persists_after_restart_and_rejects_conflicting_hash() {
    let temp = TempDir::new();
    let (keys, set) = committee(&"aa".repeat(32), &[1, 1, 1, 1]);
    let hash = "bb".repeat(32);
    let dir = temp.0.join("key-1");
    let guard = VoteGuard::open(&dir).unwrap();
    guard.prevote(&set, &keys[0], 1, 0, &hash).unwrap();
    drop(guard);
    let recovered = VoteGuard::open(&dir).unwrap();
    assert!(recovered
        .prevote(&set, &keys[0], 1, 1, &"cc".repeat(32))
        .is_err());
    assert!(recovered.prevote(&set, &keys[0], 1, 0, &hash).is_ok());
    // A corrupted WAL must fail closed rather than allowing a conflicting vote.
    let file = dir.join("height-00000000000000000001.json");
    fs::write(file, b"corrupt").unwrap();
    assert!(recovered.prevote(&set, &keys[0], 1, 0, &hash).is_err());
}

#[test]
fn precommit_requires_valid_prevote_certificate_and_same_height_lock() {
    let temp = TempDir::new();
    let (keys, set) = committee(&"aa".repeat(32), &[1, 1, 1, 1]);
    let hash = "bb".repeat(32);
    let (guards, prevotes) = votes(&temp, &keys, &set, &hash, 3);
    let insufficient = Certificate {
        votes: prevotes.votes[..2].to_vec(),
    };
    assert!(guards[0]
        .precommit(&set, &keys[0], &insufficient, 1, 0, &hash)
        .is_err());
    assert!(guards[0]
        .precommit(&set, &keys[0], &prevotes, 1, 0, &"cc".repeat(32))
        .is_err());
    assert!(guards[0]
        .precommit(&set, &keys[0], &prevotes, 1, 0, &hash)
        .is_ok());
}

#[test]
fn unknown_validator_and_invalid_validator_set_are_rejected() {
    let temp = TempDir::new();
    let (keys, set) = committee(&"aa".repeat(32), &[1, 1, 1, 1]);
    let outsider = SigningKey::from_bytes(&[99; 32]);
    let guard = VoteGuard::open(&temp.0).unwrap();
    assert!(guard
        .prevote(&set, &outsider, 1, 0, &"bb".repeat(32))
        .is_err());
    let duplicated = vec![
        Validator {
            public_key: hex::encode(keys[0].verifying_key().to_bytes()),
            power: 1,
        };
        2
    ];
    assert!(ValidatorSet::new("spider-devnet-1".into(), "aa".repeat(32), duplicated).is_err());
    assert!(ValidatorSet::new(
        "spider-devnet-1".into(),
        "aa".repeat(32),
        vec![Validator {
            public_key: hex::encode(keys[0].verifying_key().to_bytes()),
            power: 0,
        }]
    )
    .is_err());
}

#[test]
fn uncanonical_deserialized_validator_sets_are_rejected() {
    let temp = TempDir::new();
    let (keys, mut set) = committee(&"aa".repeat(32), &[1, 1, 1]);
    let hash = "bb".repeat(32);
    let (_, certificate) = votes(&temp, &keys, &set, &hash, 3);
    set.members.reverse();
    assert!(set.ensure_valid().is_err());
    assert!(certificate
        .verify(&set, VoteStep::Prevote, 1, 0, &hash)
        .is_err());
}
