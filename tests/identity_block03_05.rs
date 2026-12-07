//! Integration tests for the opt-in identity chain. Fixed keys are test fixtures ONLY.
use ed25519_dalek::SigningKey;
use spider_chain::{
    bft_phase2::{Ballot, Phase2Quorum, Phase2VoteGuard},
    bft_proposal::SignedProposal,
    bft_rounds::proposer,
    consensus::{Validator, ValidatorSet, VoteGuard},
    crypto,
    finality_gate::{certified_node::CertifiedNode, FinalityEvidence},
    identity::{
        auth::PendingChallenge,
        commitment::IDENTITY_CHAIN_ID,
        device::{pairing_payload, public_key, recover_all, PairingRequest},
        light::LightClient,
        registry::IdentityRegistry,
        DeviceRole, Operation, Payload, SignedOperation, VERSION,
    },
    ledger::{Asset, Genesis, Ledger},
    SPD,
};
use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
static COUNTER: AtomicU64 = AtomicU64::new(0);
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "identity-305-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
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
fn sk(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}
fn genesis(chain: &str) -> Genesis {
    Genesis {
        chain_id: chain.into(),
        timestamp_ms: 10,
        assets: vec![Asset {
            id: SPD.into(),
            decimals: 9,
            initial_supply: 0,
        }],
        accounts: BTreeMap::new(),
    }
}
fn register(reg: &IdentityRegistry, root: &SigningKey, controller: &SigningKey) -> SignedOperation {
    let height = reg.height() + 1;
    let p = Payload {
        version: VERSION,
        chain_id: reg.chain_id().into(),
        genesis_hash: reg.genesis_hash().into(),
        identity_id: public_key(root),
        sequence: 0,
        valid_from: height,
        valid_until: height + 10,
        author_key: public_key(root),
        operation: Operation::IdentityRegister {
            controller_key: public_key(controller),
        },
    };
    SignedOperation {
        signature: hex::encode(crypto::sign(root, &p.signing_bytes().unwrap())),
        key_proof: Some(hex::encode(crypto::sign(
            controller,
            &p.key_proof_bytes().unwrap(),
        ))),
        payload: p,
    }
}
fn pair(
    reg: &IdentityRegistry,
    root: &SigningKey,
    controller: &SigningKey,
    device: &SigningKey,
) -> SignedOperation {
    let p = pairing_payload(
        reg,
        &public_key(root),
        &public_key(device),
        DeviceRole::Os,
        reg.height() + 10,
    )
    .unwrap();
    let request = PairingRequest::create(p, device).unwrap();
    let qr = serde_json::to_vec(&request).unwrap();
    PairingRequest::from_wire(&qr)
        .unwrap()
        .approve(controller, reg)
        .unwrap()
}
fn fixture() -> (Genesis, ValidatorSet, Vec<SigningKey>) {
    let g = genesis(IDENTITY_CHAIN_ID);
    let ledger = Ledger::from_genesis(g.clone()).unwrap();
    let keys: Vec<_> = (71..75).map(sk).collect();
    let set = ValidatorSet::new(
        ledger.chain_id,
        ledger.genesis_hash,
        keys.iter()
            .map(|k| Validator {
                public_key: public_key(k),
                power: 1,
            })
            .collect(),
    )
    .unwrap();
    (g, set, keys)
}
fn evidence(
    scratch: &Scratch,
    ledger: &Ledger,
    set: &ValidatorSet,
    keys: &[SigningKey],
    block: spider_chain::block::Block,
) -> FinalityEvidence {
    let height = block.height;
    let nominated = proposer(set, height, 0).unwrap();
    let key = keys.iter().find(|k| public_key(k) == nominated).unwrap();
    let proposal = SignedProposal::sign(
        set,
        key,
        &VoteGuard::open(scratch.0.join("proposals")).unwrap(),
        ledger,
        0,
        block,
    )
    .unwrap();
    let guard = Phase2VoteGuard::open(scratch.0.join("votes")).unwrap();
    let target = Ballot::Block(proposal.block.hash.clone());
    let prevotes = Phase2Quorum {
        votes: keys
            .iter()
            .take(3)
            .map(|k| guard.prevote(set, k, height, 0, target.clone()).unwrap())
            .collect(),
    };
    let precommits = Phase2Quorum {
        votes: keys
            .iter()
            .take(3)
            .map(|k| {
                guard
                    .precommit(set, k, height, 0, target.clone(), &prevotes)
                    .unwrap()
            })
            .collect(),
    };
    FinalityEvidence {
        proposal,
        prevotes,
        precommits,
        view_changes: vec![],
    }
}
#[test]
fn pairing_wrong_author_tampering_and_atomic_recovery() {
    let (root, controller, device, new_controller) = (sk(1), sk(2), sk(3), sk(4));
    let mut reg = IdentityRegistry::new(IDENTITY_CHAIN_ID, &"ab".repeat(32), 0).unwrap();
    reg.apply_height(1, &[register(&reg, &root, &controller)])
        .unwrap();
    let payload = pairing_payload(
        &reg,
        &public_key(&root),
        &public_key(&device),
        DeviceRole::Os,
        10,
    )
    .unwrap();
    assert!(PairingRequest::create(payload.clone(), &sk(9)).is_err());
    let request = PairingRequest::create(payload, &device).unwrap();
    assert!(request.clone().approve(&sk(9), &reg).is_err());
    let mut bad = request.clone();
    bad.payload.valid_until -= 1;
    assert!(bad.approve(&controller, &reg).is_err());
    reg.apply_height(2, &[request.approve(&controller, &reg).unwrap()])
        .unwrap();
    let other = sk(5);
    reg.apply_height(3, &[pair(&reg, &root, &controller, &other)])
        .unwrap();
    let reset = recover_all(&reg, &root, &new_controller, 10).unwrap();
    reg.apply_height(4, &[reset.clone()]).unwrap();
    let record = reg.identity(&public_key(&root)).unwrap();
    assert_eq!(record.controller_key, public_key(&new_controller));
    assert_eq!(record.next_sequence, 6); // register + 2 enrolls + rotate + 2 revokes
    assert!(record.devices.values().all(|d| !d.is_active()));
    assert!(reg.apply_height(5, &[reset]).is_err());
    let snapshot = reg.snapshot_bytes().unwrap();
    assert_eq!(
        IdentityRegistry::from_snapshot(
            &snapshot,
            reg.chain_id(),
            reg.genesis_hash(),
            reg.height(),
            &reg.state_root()
        )
        .unwrap(),
        reg
    );
}
#[test]
fn legacy_chain_stays_v1_and_identity_chain_requires_v2() {
    let legacy = Ledger::from_genesis(genesis("spider-devnet-1")).unwrap();
    let block = legacy.make_block(vec![], 11).unwrap();
    assert!(block.identity.is_none());
    assert!(serde_json::to_value(&block)
        .unwrap()
        .get("identity")
        .is_none());
    let mut active = Ledger::from_genesis(genesis(IDENTITY_CHAIN_ID)).unwrap();
    let op = register(active.identity_registry().unwrap(), &sk(1), &sk(2));
    assert!(legacy
        .make_block_with_identity(vec![], vec![op.clone()], 11)
        .is_err());
    let valid = active
        .make_block_with_identity(vec![], vec![op], 11)
        .unwrap();
    let financial_root = active.state_root();
    let mut stripped = valid.clone();
    stripped.identity = None;
    stripped.hash = stripped.calculate_hash();
    assert!(active.apply_block(stripped).is_err());
    let mut tampered = valid.clone();
    tampered.identity.as_mut().unwrap().operations.clear();
    assert!(active.apply_block(tampered).is_err());
    let mut bad_root = valid.clone();
    bad_root.identity.as_mut().unwrap().state_root = "aa".repeat(32);
    bad_root.hash = bad_root.calculate_hash();
    assert!(active.apply_block(bad_root).is_err());
    assert_eq!(active.height(), 0);
    active.apply_block(valid).unwrap();
    assert_eq!(active.state_root(), financial_root);
    assert_eq!(active.fee_pool_spd, 0);
    assert!(active.accounts.is_empty());
    assert_eq!(active.identity_registry().unwrap().len(), 1);
}
#[test]
fn certified_registration_replay_snapshot_authentication_and_revocation() {
    let scratch = Scratch::new();
    let (g, set, keys) = fixture();
    let (root, controller, device, replacement) = (sk(11), sk(12), sk(13), sk(14));
    let mut node = CertifiedNode::open(scratch.0.join("journal"), g.clone(), set.clone()).unwrap();
    let mut client = LightClient::new(set.clone(), &set.genesis_hash, &set.hash()).unwrap();
    assert!(LightClient::new(set.clone(), &"aa".repeat(32), &set.hash()).is_err());
    let reg = node.journal.ledger.identity_registry().unwrap();
    let op = register(reg, &root, &controller);
    node.submit_identity(op.clone(), 11).unwrap();
    assert!(node.submit_identity(op, 11).is_err());
    assert_eq!(node.height(), 0);
    let proof = evidence(
        &scratch,
        &node.journal.ledger,
        &set,
        &keys,
        node.candidate(11).unwrap(),
    );
    let mut weak = proof.clone();
    weak.precommits.votes.truncate(2);
    assert!(client.follow(&weak).is_err());
    assert!(node.import_evidence(weak).is_err());
    client
        .follow_wire(&serde_json::to_vec(&proof).unwrap())
        .unwrap();
    node.import_evidence(proof.clone()).unwrap();
    assert!(client.follow(&proof).is_err());
    assert!(node.pending_identity().is_empty());
    let reg = node.journal.ledger.identity_registry().unwrap();
    let enroll = pair(reg, &root, &controller, &device);
    node.submit_identity(enroll, 12).unwrap();
    let proof = evidence(
        &scratch,
        &node.journal.ledger,
        &set,
        &keys,
        node.candidate(12).unwrap(),
    );
    client.follow(&proof).unwrap();
    node.import_evidence(proof).unwrap();
    let reg = node.journal.ledger.identity_registry().unwrap();
    let bytes = reg.snapshot_bytes().unwrap();
    let verified = client.verify_snapshot(&bytes).unwrap();
    let mut corrupt = bytes.clone();
    corrupt[0] = b'!';
    assert!(client.verify_snapshot(&corrupt).is_err());
    let issue = || {
        PendingChallenge::issue(
            &verified,
            &public_key(&root),
            &public_key(&device),
            DeviceRole::Os,
            "spyder-os",
            [7; 32],
            100,
        )
        .unwrap()
    };
    let pending = issue();
    assert!(pending
        .challenge()
        .sign(
            &device,
            "kelvin",
            &public_key(&root),
            (verified.chain_id(), verified.genesis_hash()),
            DeviceRole::Os,
            101
        )
        .is_err());
    let sig = pending
        .challenge()
        .sign(
            &device,
            "spyder-os",
            &public_key(&root),
            (verified.chain_id(), verified.genesis_hash()),
            DeviceRole::Os,
            101,
        )
        .unwrap();
    pending.verify(&verified, &sig, 101).unwrap();
    // Deterministic nonce repeats ONLY in this fixture, never in a real verifier.
    assert!(issue().verify(&verified, &sig, 220).is_err());
    let pending = issue();
    let reset = recover_all(reg, &root, &replacement, 10).unwrap();
    node.submit_identity(reset, 13).unwrap();
    let proof = evidence(
        &scratch,
        &node.journal.ledger,
        &set,
        &keys,
        node.candidate(13).unwrap(),
    );
    client.follow(&proof).unwrap();
    node.import_evidence(proof).unwrap();
    let reg = node.journal.ledger.identity_registry().unwrap();
    assert!(pending.verify(reg, &sig, 101).is_err());
    assert!(client.verify_snapshot(&bytes).is_err());
    let expected = reg.state_root();
    let expected_hash = client.block_hash().to_owned();
    client.check_checkpoint(3, &expected_hash).unwrap();
    drop(node);
    let reopened = CertifiedNode::open(scratch.0.join("journal"), g, set).unwrap();
    assert_eq!(
        reopened
            .journal
            .ledger
            .identity_registry()
            .unwrap()
            .state_root(),
        expected
    );
    assert_eq!(reopened.journal.ledger.fee_pool_spd, 0);
}

#[test]
fn four_reactors_certify_identity_without_spd() {
    use spider_chain::bft_reactor::Reactor;
    let scratch = Scratch::new();
    let (g, set, keys) = fixture();
    let mut nodes: Vec<_> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| {
            Reactor::open(
                scratch.0.join(format!("node-{i}")),
                g.clone(),
                set.clone(),
                SigningKey::from_bytes(&k.to_bytes()),
            )
            .unwrap()
        })
        .collect();
    let ledger = Ledger::from_genesis(g).unwrap();
    let root = sk(21);
    let controller = sk(22);
    let op = register(ledger.identity_registry().unwrap(), &root, &controller);
    for node in &mut nodes {
        node.submit_identity(op.clone(), 1000).unwrap();
    }
    for turn in 0..16 {
        let mut packets = Vec::new();
        for node in &mut nodes {
            packets.extend(node.tick(1000 + turn).unwrap());
        }
        for packet in packets {
            for node in &mut nodes {
                let _ = node.receive(packet.clone());
            }
        }
        if nodes.iter().all(|n| n.height() >= 1) {
            break;
        }
    }
    let hashes: Vec<_> = nodes
        .iter()
        .map(|n| n.evidence(1).unwrap().proposal.block.hash)
        .collect();
    assert!(hashes.iter().all(|h| h == &hashes[0]));
    for node in &nodes {
        let ledger = &node.certified_journal().ledger;
        assert!(ledger
            .identity_registry()
            .unwrap()
            .identity(&public_key(&root))
            .is_some());
        assert_eq!(ledger.fee_pool_spd, 0);
    }
}

#[test]
fn independent_recovery_session_and_block_hash_vectors() {
    use spider_chain::{
        block::Block,
        identity::{
            auth::Challenge,
            commitment::{operations_root, IdentitySection},
        },
    };
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../test-vectors/identity-305-v1.json")).unwrap();
    let p = Payload {
        version: VERSION,
        chain_id: IDENTITY_CHAIN_ID.into(),
        genesis_hash: "ab".repeat(32),
        identity_id: public_key(&sk(1)),
        sequence: 2,
        valid_from: 3,
        valid_until: 10,
        author_key: public_key(&sk(1)),
        operation: Operation::RecoveryReset {
            new_controller_key: public_key(&sk(3)),
        },
    };
    assert_eq!(
        hex::encode(p.signing_bytes().unwrap()),
        v["recovery"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(p.key_proof_bytes().unwrap()),
        v["proof"].as_str().unwrap()
    );
    let op = SignedOperation {
        signature: v["sig"].as_str().unwrap().into(),
        key_proof: Some(v["poss"].as_str().unwrap().into()),
        payload: p,
    };
    assert_eq!(op.operation_id().unwrap(), v["opid"].as_str().unwrap());
    let ops = operations_root(std::slice::from_ref(&op)).unwrap();
    assert_eq!(ops, v["ops"].as_str().unwrap());
    let mut block = Block {
        height: 3,
        prev_hash: "ab".repeat(32),
        timestamp_ms: 11,
        transactions: vec![],
        transactions_root: "cd".repeat(32),
        state_root: "ef".repeat(32),
        hash: String::new(),
        identity: None,
    };
    assert_eq!(block.calculate_hash(), v["v1"].as_str().unwrap());
    block.identity = Some(IdentitySection {
        operations: vec![op],
        operations_root: ops,
        state_root: "12".repeat(32),
    });
    assert_eq!(block.calculate_hash(), v["v2"].as_str().unwrap());
    let challenge = Challenge {
        chain_id: IDENTITY_CHAIN_ID.into(),
        genesis_hash: "ab".repeat(32),
        identity_id: public_key(&sk(1)),
        device_key: public_key(&sk(4)),
        role: DeviceRole::Os,
        audience: "spyder-os".into(),
        nonce: "07".repeat(32),
        issued_at: 100,
        expires_at: 220,
        minimum_height: 2,
    };
    assert_eq!(
        hex::encode(challenge.signing_bytes().unwrap()),
        v["challenge"].as_str().unwrap()
    );
    assert_eq!(
        challenge
            .sign(
                &sk(4),
                "spyder-os",
                &public_key(&sk(1)),
                (IDENTITY_CHAIN_ID, &"ab".repeat(32)),
                DeviceRole::Os,
                101
            )
            .unwrap(),
        v["auth"].as_str().unwrap()
    );
}

#[test]
fn identity_admission_reserves_capacity_and_does_not_charge() {
    let scratch = Scratch::new();
    let (g, set, _) = fixture();
    let mut node = CertifiedNode::open(scratch.0.join("journal"), g, set).unwrap();
    for n in 1..=8 {
        let op = register(
            node.journal.ledger.identity_registry().unwrap(),
            &sk(n),
            &sk(n + 20),
        );
        node.submit_identity(op, 11).unwrap();
    }
    let op = register(
        node.journal.ledger.identity_registry().unwrap(),
        &sk(9),
        &sk(29),
    );
    assert!(node.submit_identity(op, 11).is_err());
    assert_eq!(node.pending_identity().len(), 8);
    assert_eq!(node.journal.ledger.fee_pool_spd, 0);
    assert!(node.journal.ledger.accounts.is_empty());
}

#[test]
fn saved_light_checkpoint_resumes_and_rejects_regression() {
    let scratch = Scratch::new();
    let (g, set, keys) = fixture();
    let mut node = CertifiedNode::open(scratch.0.join("journal"), g, set.clone()).unwrap();
    let mut client = LightClient::new(set.clone(), &set.genesis_hash, &set.hash()).unwrap();
    let first = evidence(
        &scratch,
        &node.journal.ledger,
        &set,
        &keys,
        node.candidate(11).unwrap(),
    );
    client.follow(&first).unwrap();
    node.import_evidence(first.clone()).unwrap();
    let mut restored = LightClient::resume_trusted(
        set.clone(),
        &set.genesis_hash,
        &set.hash(),
        client.height(),
        client.block_hash(),
        client.timestamp_ms(),
        client.identity_root().unwrap(),
    )
    .unwrap();
    assert!(restored.follow(&first).is_err());
    let second = evidence(
        &scratch,
        &node.journal.ledger,
        &set,
        &keys,
        node.candidate(12).unwrap(),
    );
    client.follow(&second).unwrap();
    restored.follow(&second).unwrap();
    node.import_evidence(second).unwrap();
    assert_eq!(client.block_hash(), restored.block_hash());
    let bytes = node
        .journal
        .ledger
        .identity_registry()
        .unwrap()
        .snapshot_bytes()
        .unwrap();
    assert_eq!(
        client.verify_snapshot(&bytes).unwrap(),
        restored.verify_snapshot(&bytes).unwrap()
    );
    assert!(LightClient::resume_trusted(
        set.clone(),
        &set.genesis_hash,
        &set.hash(),
        0,
        client.block_hash(),
        client.timestamp_ms(),
        client.identity_root().unwrap()
    )
    .is_err());
}
