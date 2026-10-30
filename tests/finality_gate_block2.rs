//! Signed evidence must be checked before any experimental block is committed.
//! All deterministic keys are test vectors, NOT production keys.
use ed25519_dalek::SigningKey;
use spider_chain::{
    address,
    bft_phase2::{Ballot, Phase2Quorum, Phase2VoteGuard},
    bft_proposal::SignedProposal,
    bft_rounds::proposer,
    consensus::{Validator, ValidatorSet, VoteGuard},
    finality_gate::{FinalityEvidence, FinalityJournal},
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
        let root = std::env::temp_dir().join(format!(
            "spider-finality-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn fixture() -> (Genesis, ValidatorSet, Vec<SigningKey>) {
    let owner = SigningKey::from_bytes(&[74; 32]);
    let genesis = Genesis {
        chain_id: "spider-devnet-1".into(),
        timestamp_ms: 42,
        assets: vec![Asset {
            id: SPD.into(),
            decimals: 9,
            initial_supply: 1_000_000,
        }],
        accounts: BTreeMap::from([(
            address::from_public_key(&owner.verifying_key().to_bytes()),
            Account {
                nonce: 0,
                balances: BTreeMap::from([(SPD.into(), 1_000_000)]),
            },
        )]),
    };
    let ledger = Ledger::from_genesis(genesis.clone()).unwrap();
    let keys: Vec<_> = (51u8..=54)
        .map(|i| SigningKey::from_bytes(&[i; 32]))
        .collect();
    let set = ValidatorSet::new(
        ledger.chain_id,
        ledger.genesis_hash,
        keys.iter()
            .map(|key| Validator {
                public_key: hex::encode(key.verifying_key().to_bytes()),
                power: 1,
            })
            .collect(),
    )
    .unwrap();
    (genesis, set, keys)
}
fn evidence(
    root: &Scratch,
    ledger: &Ledger,
    set: &ValidatorSet,
    keys: &[SigningKey],
    n: usize,
) -> FinalityEvidence {
    let height = ledger.height() + 1;
    let nominated = proposer(set, height, 0).unwrap();
    let key = keys
        .iter()
        .find(|key| hex::encode(key.verifying_key().to_bytes()) == nominated)
        .unwrap();
    let proposal_guard = VoteGuard::open(root.0.join("proposals")).unwrap();
    let proposal = SignedProposal::sign(
        set,
        key,
        &proposal_guard,
        ledger,
        0,
        ledger.make_block(vec![], 50 + height).unwrap(),
    )
    .unwrap();
    let guard = Phase2VoteGuard::open(root.0.join("votes")).unwrap();
    let target = Ballot::Block(proposal.block.hash.clone());
    // Three signers form a 4-validator quorum. To test insufficient power,
    // we remove votes AFTER signatures were legitimately created.
    let prevotes = Phase2Quorum {
        votes: keys
            .iter()
            .take(3)
            .map(|key| guard.prevote(set, key, height, 0, target.clone()).unwrap())
            .collect(),
    };
    let precommits = Phase2Quorum {
        votes: keys
            .iter()
            .take(3)
            .map(|key| {
                guard
                    .precommit(set, key, height, 0, target.clone(), &prevotes)
                    .unwrap()
            })
            .collect(),
    };
    let mut proof = FinalityEvidence {
        proposal,
        prevotes,
        precommits,
    };
    proof.prevotes.votes.truncate(n);
    proof.precommits.votes.truncate(n);
    proof
}
#[test]
fn two_heights_commit_only_with_full_evidence_and_recover() {
    let root = Scratch::new();
    let (genesis, set, keys) = fixture();
    let path = root.0.join("journal");
    let digest;
    {
        let mut journal = FinalityJournal::open(&path, genesis.clone(), set.clone()).unwrap();
        let first = evidence(&root, &journal.ledger, &set, &keys, 3);
        journal.append(first.clone()).unwrap();
        assert!(journal.append(first).is_err());
        let second = evidence(&root, &journal.ledger, &set, &keys, 3);
        journal.append(second).unwrap();
        assert_eq!(journal.ledger.height(), 2);
        digest = journal.ledger.state_root();
        assert!(FinalityJournal::open(&path, genesis.clone(), set.clone()).is_err());
    }
    let replayed = FinalityJournal::open(&path, genesis, set).unwrap();
    assert_eq!(replayed.ledger.height(), 2);
    assert_eq!(replayed.ledger.state_root(), digest);
}
#[test]
fn insufficient_or_corrupt_quorum_never_updates_state() {
    let root = Scratch::new();
    let (genesis, set, keys) = fixture();
    let mut journal = FinalityJournal::open(root.0.join("journal"), genesis, set.clone()).unwrap();
    let valid = evidence(&root, &journal.ledger, &set, &keys, 3);
    let mut short = valid.clone();
    short.prevotes.votes.truncate(2);
    assert!(journal.append(short).is_err());
    let mut forged = valid.clone();
    forged.precommits.votes[0].signature = "00".repeat(64);
    assert!(journal.append(forged).is_err());
    let mut duplicate = valid.clone();
    duplicate.precommits.votes[1] = duplicate.precommits.votes[0].clone();
    assert!(journal.append(duplicate).is_err());
    let mut mismatched = valid.clone();
    mismatched.precommits.votes[0].target = Ballot::Nil;
    assert!(journal.append(mismatched).is_err());
    let mut altered_block = valid;
    altered_block.proposal.block.state_root = "00".repeat(32);
    assert!(journal.append(altered_block).is_err());
    assert_eq!(journal.ledger.height(), 0);
    assert!(!root.0.join("journal/00000000000000000001.json").exists());
}
#[test]
fn tampered_history_or_orphan_staging_fails_closed_on_restart() {
    let root = Scratch::new();
    let (genesis, set, keys) = fixture();
    let path = root.0.join("journal");
    {
        let mut journal = FinalityJournal::open(&path, genesis.clone(), set.clone()).unwrap();
        let bundle = evidence(&root, &journal.ledger, &set, &keys, 3);
        journal.append(bundle).unwrap();
    }
    let record = path.join("00000000000000000001.json");
    let contents = fs::read(&record).unwrap();
    fs::write(&record, b"corrupt record").unwrap();
    assert!(FinalityJournal::open(&path, genesis.clone(), set.clone()).is_err());
    fs::write(&record, contents).unwrap();
    fs::write(path.join(".staging-00000000000000000002"), b"incomplete").unwrap();
    assert!(FinalityJournal::open(&path, genesis, set).is_err());
}
