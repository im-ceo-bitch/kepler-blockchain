//! Signed evidence must be checked before any experimental block is committed.
//! All deterministic keys are test vectors, NOT production keys.
use ed25519_dalek::SigningKey;
use spider_chain::{
    address,
    bft_phase2::{Ballot, Phase2Quorum, Phase2VoteGuard},
    bft_proposal::SignedProposal,
    bft_rounds::proposer,
    consensus::{TimeoutCertificate, Validator, ValidatorSet, VoteGuard},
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
        view_changes: Vec::new(),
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

#[test]
fn journal_ownership_survives_clean_reopen_without_deleting_owner_inode() {
    let root = Scratch::new();
    let (genesis, set, keys) = fixture();
    let path = root.0.join("journal");
    let owner;
    {
        let mut journal = FinalityJournal::open(&path, genesis.clone(), set.clone()).unwrap();
        owner = fs::metadata(path.join("LOCK")).unwrap();
        journal
            .append(evidence(&root, &journal.ledger, &set, &keys, 3))
            .unwrap();
        assert!(FinalityJournal::open(&path, genesis.clone(), set.clone()).is_err());
    }
    assert!(path.join("LOCK").exists());
    assert!(owner.is_file());
    let replayed = FinalityJournal::open(&path, genesis, set).unwrap();
    assert_eq!(replayed.ledger.height(), 1);
}

#[cfg(unix)]
#[test]
fn symlinked_manifest_or_owner_file_is_rejected() {
    use std::os::unix::fs::symlink;
    let root = Scratch::new();
    let (genesis, set, _) = fixture();
    let path = root.0.join("journal");
    {
        let _ = FinalityJournal::open(&path, genesis.clone(), set.clone()).unwrap();
    }
    let manifest = path.join("manifest.json");
    let regular = root.0.join("original_manifest");
    fs::rename(&manifest, &regular).unwrap();
    symlink(&regular, &manifest).unwrap();
    assert!(FinalityJournal::open(&path, genesis.clone(), set.clone()).is_err());
    fs::remove_file(&manifest).unwrap();
    fs::rename(&regular, &manifest).unwrap();
    let owner = path.join("LOCK");
    let other = root.0.join("other_owner");
    fs::rename(&owner, &other).unwrap();
    symlink(&other, &owner).unwrap();
    assert!(FinalityJournal::open(&path, genesis, set).is_err());
}

#[test]
fn evidence_export_fails_closed_if_file_changes_after_replay() {
    let root = Scratch::new();
    let (genesis, set, keys) = fixture();
    let path = root.0.join("journal");
    {
        let mut journal = FinalityJournal::open(&path, genesis.clone(), set.clone()).unwrap();
        let proof = evidence(&root, &journal.ledger, &set, &keys, 3);
        journal.append(proof).unwrap();
        let original = journal.evidence_at(1).unwrap();
        assert_eq!(original.proposal.block.hash, journal.ledger.blocks[0].hash);
    }
    let journal = FinalityJournal::open(&path, genesis, set).unwrap();
    assert_eq!(journal.evidence_at(1).unwrap().proposal.height, 1);
    assert!(journal.evidence_at(2).is_err());
    let path = path.join("00000000000000000001.json");
    let mut bytes = fs::read(&path).unwrap();
    bytes.push(b' '); // Still valid JSON but no longer the authenticated bytes.
    fs::write(&path, bytes).unwrap();
    assert!(journal.evidence_at(1).is_err());
}

#[test]
fn round_one_evidence_requires_authenticated_round_zero_timeout_quorum() {
    let root = Scratch::new();
    let (genesis, set, keys) = fixture();
    let mut journal = FinalityJournal::open(root.0.join("journal"), genesis, set.clone()).unwrap();
    let height = 1;
    let round = 1;
    let nominee = proposer(&set, height, round).unwrap();
    let key = keys
        .iter()
        .find(|k| hex::encode(k.verifying_key().to_bytes()) == nominee)
        .unwrap();
    let block = journal.ledger.make_block(vec![], 51).unwrap();
    let proposer_guard = VoteGuard::open(root.0.join("proposals-round-one")).unwrap();
    let proposal =
        SignedProposal::sign(&set, key, &proposer_guard, &journal.ledger, round, block).unwrap();
    let guard = Phase2VoteGuard::open(root.0.join("round-one-votes")).unwrap();
    let target = Ballot::Block(proposal.block.hash.clone());
    let prevotes = Phase2Quorum {
        votes: keys
            .iter()
            .take(3)
            .map(|key| {
                guard
                    .prevote(&set, key, height, round, target.clone())
                    .unwrap()
            })
            .collect(),
    };
    let precommits = Phase2Quorum {
        votes: keys
            .iter()
            .take(3)
            .map(|key| {
                guard
                    .precommit(&set, key, height, round, target.clone(), &prevotes)
                    .unwrap()
            })
            .collect(),
    };
    let proof = FinalityEvidence {
        proposal,
        prevotes,
        precommits,
        view_changes: vec![],
    };
    assert!(journal.append(proof.clone()).is_err());
    assert_eq!(journal.ledger.height(), 0);

    let timeouts: Vec<_> = keys
        .iter()
        .take(3)
        .enumerate()
        .map(|(i, key)| {
            let guard = VoteGuard::open(root.0.join(format!("round-zero-timeouts-{i}"))).unwrap();
            guard.timeout(&set, key, height, 0).unwrap()
        })
        .collect();
    let mut valid = proof.clone();
    valid
        .view_changes
        .push(TimeoutCertificate { votes: timeouts });
    let mut corrupt = valid.clone();
    corrupt.view_changes[0].votes[0].signature = "00".repeat(64);
    assert!(journal.append(corrupt).is_err());
    let mut missing = valid.clone();
    missing.view_changes[0].votes.truncate(2);
    assert!(journal.append(missing).is_err());
    journal.append(valid).unwrap();
    assert_eq!(journal.ledger.height(), 1);
}

fn timeout_certificate(
    root: &Scratch,
    set: &ValidatorSet,
    keys: &[SigningKey],
    height: u64,
    round: u32,
    signer_count: usize,
) -> TimeoutCertificate {
    TimeoutCertificate {
        votes: keys
            .iter()
            .take(signer_count)
            .enumerate()
            .map(|(i, key)| {
                VoteGuard::open(root.0.join(format!("timeout-signer-{i}")))
                    .unwrap()
                    .timeout(set, key, height, round)
                    .unwrap()
            })
            .collect(),
    }
}

#[test]
fn timeout_qc_journal_replays_quorum_round_and_enforces_single_owner() {
    use spider_chain::finality_gate::TimeoutQcJournal;
    let root = Scratch::new();
    let (_, set, keys) = fixture();
    let path = root.0.join("timeout-qcs");
    let qc0 = timeout_certificate(&root, &set, &keys, 1, 0, 3);
    let qc1 = timeout_certificate(&root, &set, &keys, 1, 1, 3);
    {
        let journal = TimeoutQcJournal::open(&path, set.clone()).unwrap();
        assert!(TimeoutQcJournal::open(&path, set.clone()).is_err());
        let insufficient = timeout_certificate(&root, &set, &keys, 1, 2, 2);
        assert!(journal.record(1, 2, &insufficient).is_err());
        journal.record(1, 0, &qc0).unwrap();
        journal.record(1, 1, &qc1).unwrap();
        journal.record(1, 1, &qc1).unwrap(); // durable idempotency
        assert_eq!(journal.load(1).unwrap().len(), 2);
        assert!(journal.load(2).is_ok()); // archived QCs are checked
    }
    {
        let journal = TimeoutQcJournal::open(&path, set.clone()).unwrap();
        let recovered = journal.load(1).unwrap();
        assert_eq!(recovered.keys().copied().collect::<Vec<_>>(), vec![0, 1]);
        let mut forged = qc1.clone();
        forged.votes[0].signature = "00".repeat(64);
        assert!(journal.record(1, 1, &forged).is_err());
        assert!(journal.load(1).is_ok());
    }
    // Damaged/forged historical bytes must never be silently ignored.
    fs::write(path.join("00000000000000000001-0000001.json"), b"truncated").unwrap();
    let journal = TimeoutQcJournal::open(&path, set).unwrap();
    assert!(journal.load(1).is_err());
    assert!(journal.load(2).is_err());
}

#[test]
fn timeout_qc_journal_rejects_gap_future_entry_and_wrong_network() {
    use spider_chain::finality_gate::TimeoutQcJournal;
    let root = Scratch::new();
    let (_, set, keys) = fixture();
    let path = root.0.join("timeout-qcs");
    let later = timeout_certificate(&root, &set, &keys, 1, 1, 3);
    {
        let journal = TimeoutQcJournal::open(&path, set.clone()).unwrap();
        journal.record(1, 1, &later).unwrap();
        assert!(journal.load(1).is_err()); // cannot jump round 0
        assert!(journal.load(2).is_ok()); // valid archived history
        let foreign =
            ValidatorSet::new(set.chain_id.clone(), "ee".repeat(32), set.members.clone()).unwrap();
        assert!(TimeoutQcJournal::open(&path, foreign).is_err()); // owner lock
    }
    let foreign =
        ValidatorSet::new(set.chain_id.clone(), "ee".repeat(32), set.members.clone()).unwrap();
    let foreign_journal = TimeoutQcJournal::open(&path, foreign).unwrap();
    assert!(foreign_journal.load(1).is_err());
    drop(foreign_journal);
    let journal = TimeoutQcJournal::open(&path, set.clone()).unwrap();
    let qc0 = timeout_certificate(&root, &set, &keys, 1, 0, 3);
    journal.record(1, 0, &qc0).unwrap();
    assert_eq!(journal.load(1).unwrap().len(), 2);
    assert!(journal.load(0).is_err());
    assert!(journal.load(1).is_ok());
    assert!(journal.load(2).is_ok());
    let future = timeout_certificate(&root, &set, &keys, 3, 0, 3);
    journal.record(3, 0, &future).unwrap();
    assert!(journal.load(2).is_err());
}

#[cfg(unix)]
#[test]
fn timeout_qc_journal_refuses_symlinked_certificates() {
    use spider_chain::finality_gate::TimeoutQcJournal;
    use std::os::unix::fs::symlink;
    let root = Scratch::new();
    let (_, set, keys) = fixture();
    let path = root.0.join("timeout-qcs");
    let qc0 = timeout_certificate(&root, &set, &keys, 1, 0, 3);
    {
        let journal = TimeoutQcJournal::open(&path, set.clone()).unwrap();
        journal.record(1, 0, &qc0).unwrap();
    }
    let record = path.join("00000000000000000001-0000000.json");
    let other = root.0.join("backup");
    fs::rename(&record, &other).unwrap();
    symlink(&other, &record).unwrap();
    let journal = TimeoutQcJournal::open(&path, set).unwrap();
    assert!(journal.load(1).is_err());
}

#[cfg(test)]
mod advanced_block2_certified_node {
    //! Certified node: unfinalized candidates cannot be committed; signatures,
    //! power, ledger execution and crash replay guard the only append method.
    use ed25519_dalek::SigningKey;
    use spider_chain::{
        address,
        bft_phase2::{Ballot, Phase2Quorum, Phase2VoteGuard},
        bft_proposal::SignedProposal,
        bft_rounds::proposer,
        consensus::{Validator, ValidatorSet, VoteGuard},
        finality_gate::certified_node::CertifiedNode,
        finality_gate::FinalityEvidence,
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
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!(
                "spider-certified-node-{}-{}",
                std::process::id(),
                SERIAL.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn fixture() -> (Genesis, ValidatorSet, Vec<SigningKey>) {
        let owner = SigningKey::from_bytes(&[31; 32]);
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
        let ledger = Ledger::from_genesis(genesis.clone()).unwrap();
        let keys: Vec<_> = (51u8..=54)
            .map(|x| SigningKey::from_bytes(&[x; 32]))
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
    fn certified(
        root: &Temp,
        ledger: &Ledger,
        set: &ValidatorSet,
        keys: &[SigningKey],
    ) -> FinalityEvidence {
        let height = ledger.height() + 1;
        let signer_id = proposer(set, height, 0).unwrap();
        let signer = keys
            .iter()
            .find(|k| hex::encode(k.verifying_key().to_bytes()) == signer_id)
            .unwrap();
        let proposal = SignedProposal::sign(
            set,
            signer,
            &VoteGuard::open(root.0.join("proposals")).unwrap(),
            ledger,
            0,
            ledger.make_block(Vec::new(), 20 + height).unwrap(),
        )
        .unwrap();
        let target = Ballot::Block(proposal.block.hash.clone());
        let guard = Phase2VoteGuard::open(root.0.join("votes")).unwrap();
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
        FinalityEvidence {
            proposal,
            prevotes,
            precommits,
            view_changes: Vec::new(),
        }
    }
    #[test]
    fn only_authenticated_evidence_commits_and_replays_on_restart() {
        let root = Temp::new();
        let (genesis, set, keys) = fixture();
        let state_root;
        {
            let mut node =
                CertifiedNode::open(root.0.join("node"), genesis.clone(), set.clone()).unwrap();
            let candidate = node.candidate(21).unwrap();
            assert_eq!(candidate.height, 1);
            assert_eq!(node.height(), 0); // creating candidate MUST NOT publish it
            let proof = certified(&root, &node.journal.ledger, &set, &keys);
            let mut forged = proof.clone();
            forged.precommits.votes[0].signature = "00".repeat(64);
            assert!(node.import_evidence(forged).is_err());
            assert_eq!(node.height(), 0);
            let mut minority = proof.clone();
            minority.prevotes.votes.truncate(2);
            assert!(node.import_evidence(minority).is_err());
            assert_eq!(node.height(), 0);
            assert_eq!(node.import_evidence(proof.clone()).unwrap(), 1);
            assert!(node.import_evidence(proof).is_err()); // replay cannot double commit
            let second = certified(&root, &node.journal.ledger, &set, &keys);
            assert_eq!(node.import_evidence(second).unwrap(), 2);
            state_root = node.journal.ledger.state_root();
            assert_eq!(node.height(), 2);
        }
        let recovered = CertifiedNode::open(root.0.join("node"), genesis, set).unwrap();
        assert_eq!(recovered.height(), 2);
        assert_eq!(recovered.journal.ledger.state_root(), state_root);
    }
}
