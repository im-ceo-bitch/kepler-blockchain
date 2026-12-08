//! Integration tests for the opt-in identity chain. Fixed keys are test fixtures ONLY.
use ed25519_dalek::SigningKey;
use spider_chain::{
    bft_phase2::{Ballot, Phase2Quorum, Phase2VoteGuard},
    bft_proposal::SignedProposal,
    bft_rounds::proposer,
    consensus::{Validator, ValidatorSet, VoteGuard},
    crypto,
    finality_gate::FinalityEvidence,
    identity::{
        commitment::IDENTITY_CHAIN_ID,
        device::{pairing_payload, public_key, recover_all, PairingRequest},
        registry::IdentityRegistry,
        DeviceRole, Operation, Payload, SignedOperation, VERSION,
    },
    ledger::{Asset, Genesis, Ledger},
    light_node::{BalanceSnapshot, FreshnessPolicy, LightNode, TrustAnchor},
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
fn anchor(set: &ValidatorSet) -> TrustAnchor {
    TrustAnchor {
        chain_id: set.chain_id.clone(),
        genesis_hash: set.genesis_hash.clone(),
        validator_set_hash: set.hash(),
    }
}
fn wire(proof: &FinalityEvidence) -> Vec<u8> {
    serde_json::to_vec(proof).unwrap()
}
fn freshness(now: u64) -> FreshnessPolicy {
    FreshnessPolicy {
        now_ms: now,
        max_age_ms: 5,
        max_future_ms: 1,
        min_height: 2,
    }
}
#[test]
fn messenger_light_node_authenticates_identity_and_revocation() {
    let scratch = Scratch::new();
    let (g, set, keys) = fixture();
    let mut ledger = Ledger::from_genesis(g).unwrap();
    let pins = anchor(&set);
    let mut node = LightNode::new(pins.clone(), set.clone()).unwrap();
    let mut wrong = pins.clone();
    wrong.genesis_hash = "aa".repeat(32);
    assert!(LightNode::new(wrong, set.clone()).is_err());
    let mut wrong = pins.clone();
    wrong.validator_set_hash = "aa".repeat(32);
    assert!(LightNode::new(wrong, set.clone()).is_err());
    let (root, controller, device, replacement) = (sk(11), sk(12), sk(13), sk(14));
    let p1 = evidence(
        &scratch,
        &ledger,
        &set,
        &keys,
        ledger
            .make_block_with_identity(
                vec![],
                vec![register(
                    ledger.identity_registry().unwrap(),
                    &root,
                    &controller,
                )],
                11,
            )
            .unwrap(),
    );
    let mut weak = p1.clone();
    weak.precommits.votes.truncate(2);
    assert!(node.follow_wire(&wire(&weak)).is_err());
    let mut duplicate = p1.clone();
    duplicate.precommits.votes[2] = duplicate.precommits.votes[0].clone();
    assert!(node.follow_wire(&wire(&duplicate)).is_err());
    let mut changed = p1.clone();
    changed.proposal.block.state_root = "aa".repeat(32);
    assert!(node.follow_wire(&wire(&changed)).is_err());
    assert_eq!(node.height(), 0);
    ledger.apply_block(p1.proposal.block.clone()).unwrap();
    let p2 = evidence(
        &scratch,
        &ledger,
        &set,
        &keys,
        ledger
            .make_block_with_identity(
                vec![],
                vec![pair(
                    ledger.identity_registry().unwrap(),
                    &root,
                    &controller,
                    &device,
                )],
                12,
            )
            .unwrap(),
    );
    assert!(node.follow_wire(&wire(&p2)).is_err());
    assert!(node
        .follow_batch(&[wire(&p1), b"invalid".to_vec()])
        .is_err());
    assert_eq!(node.height(), 0);
    node.follow_batch(&[wire(&p1), wire(&p2)]).unwrap();
    assert_eq!(node.height(), 2);
    assert!(node.follow_wire(&wire(&p1)).is_err());
    ledger.apply_block(p2.proposal.block.clone()).unwrap();
    let snapshot = ledger
        .identity_registry()
        .unwrap()
        .snapshot_bytes()
        .unwrap();
    let id = public_key(&root);
    let dk = public_key(&device);
    assert!(node
        .verify_device(&snapshot, &id, &dk, DeviceRole::Os, freshness(12))
        .is_ok());
    assert!(node
        .verify_device(&snapshot, &id, &dk, DeviceRole::Wallet, freshness(12))
        .is_err());
    assert!(node
        .verify_device(&snapshot, &id, &dk, DeviceRole::Os, freshness(30))
        .is_err());
    assert!(node
        .verify_device(&snapshot, &id, &dk, DeviceRole::Os, freshness(1))
        .is_err());
    let checkpoint = node.checkpoint().unwrap().clone();
    let mut restored =
        LightNode::resume_trusted(pins.clone(), set.clone(), checkpoint.clone()).unwrap();
    assert!(restored.follow_wire(&wire(&p2)).is_err());
    let mut malformed = checkpoint;
    malformed.identity_root = None;
    assert!(LightNode::resume_trusted(pins, set.clone(), malformed).is_err());
    let reset = recover_all(ledger.identity_registry().unwrap(), &root, &replacement, 10).unwrap();
    let p3 = evidence(
        &scratch,
        &ledger,
        &set,
        &keys,
        ledger
            .make_block_with_identity(vec![], vec![reset], 13)
            .unwrap(),
    );
    restored.follow_wire(&wire(&p3)).unwrap();
    ledger.apply_block(p3.proposal.block.clone()).unwrap();
    assert!(restored.verify_identity_snapshot(&snapshot).is_err());
    let next = ledger
        .identity_registry()
        .unwrap()
        .snapshot_bytes()
        .unwrap();
    assert!(restored
        .verify_device(&next, &id, &dk, DeviceRole::Os, freshness(13))
        .is_err());
    assert!(restored.verify_identity_snapshot(&next).is_ok());
}

#[test]
fn messenger_light_node_authenticates_spd_without_trusting_gateway() {
    let scratch = Scratch::new();
    let owner = sk(9);
    let addr = spider_chain::address::from_public_key(&owner.verifying_key().to_bytes());
    let mut g = genesis(spider_chain::DEVNET_CHAIN_ID);
    g.assets[0].initial_supply = 500;
    g.accounts.insert(
        addr.clone(),
        spider_chain::ledger::Account {
            nonce: 0,
            balances: BTreeMap::from([(SPD.to_owned(), 500)]),
        },
    );
    let mut ledger = Ledger::from_genesis(g).unwrap();
    let keys: Vec<_> = (71..75).map(sk).collect();
    let set = ValidatorSet::new(
        ledger.chain_id.clone(),
        ledger.genesis_hash.clone(),
        keys.iter()
            .map(|k| Validator {
                public_key: public_key(k),
                power: 1,
            })
            .collect(),
    )
    .unwrap();
    let mut node = LightNode::new(anchor(&set), set.clone()).unwrap();
    let p = evidence(
        &scratch,
        &ledger,
        &set,
        &keys,
        ledger.make_block(vec![], 11).unwrap(),
    );
    node.follow_wire(&wire(&p)).unwrap();
    ledger.apply_block(p.proposal.block.clone()).unwrap();
    let snapshot = BalanceSnapshot::from_ledger(&ledger).unwrap();
    let balances = node.verify_balance_snapshot(&snapshot).unwrap();
    assert_eq!(balances.height(), 1);
    assert_eq!(balances.balance(&addr, SPD).unwrap(), 500);
    let unknown = spider_chain::address::from_public_key(&sk(10).verifying_key().to_bytes());
    assert_eq!(balances.balance(&unknown, SPD).unwrap(), 0);
    assert!(balances.balance(&addr, "FAKE").is_err());
    let tampered = String::from_utf8(snapshot.clone())
        .unwrap()
        .replace("500", "501");
    assert!(node.verify_balance_snapshot(tampered.as_bytes()).is_err());
    let mut noncanonical = snapshot.clone();
    noncanonical.push(b' ');
    assert!(node.verify_balance_snapshot(&noncanonical).is_err());
    assert!(node.verify_identity_snapshot(&snapshot).is_err());
    let p2 = evidence(
        &scratch,
        &ledger,
        &set,
        &keys,
        ledger.make_block(vec![], 12).unwrap(),
    );
    node.follow_wire(&wire(&p2)).unwrap();
    assert!(node.verify_balance_snapshot(&snapshot).is_err());
}

#[test]
fn independent_python_fixture_matches_chain_verifier() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../test-vectors/messenger-light-v1.json")).unwrap();
    let pins: TrustAnchor = serde_json::from_value(fixture["anchor"].clone()).unwrap();
    let set: ValidatorSet = serde_json::from_value(fixture["validators"].clone()).unwrap();
    let mut node = LightNode::new(pins, set).unwrap();
    let records: Vec<Vec<u8>> = fixture["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap().as_bytes().to_vec())
        .collect();
    node.follow_batch(&records).unwrap();
    assert_eq!(node.height(), 2);
    assert_eq!(
        node.checkpoint().unwrap().block_hash,
        fixture["tip"].as_str().unwrap()
    );
    assert!(node
        .verify_identity_snapshot(fixture["identity_snapshot"].as_str().unwrap().as_bytes())
        .unwrap()
        .is_empty());
    assert_eq!(
        node.verify_balance_snapshot(fixture["balance_snapshot"].as_str().unwrap().as_bytes())
            .unwrap()
            .height(),
        2
    );
}

#[test]
fn messenger_names_are_resolved_only_at_certified_recent_state() {
    let scratch = Scratch::new();
    let g = genesis(spider_chain::identity::commitment::NAME_CHAIN_ID);
    let mut ledger = Ledger::from_genesis(g).unwrap();
    let keys: Vec<_> = (71..75).map(sk).collect();
    let set = ValidatorSet::new(
        ledger.chain_id.clone(),
        ledger.genesis_hash.clone(),
        keys.iter()
            .map(|k| Validator {
                public_key: public_key(k),
                power: 1,
            })
            .collect(),
    )
    .unwrap();
    let mut node = LightNode::new(anchor(&set), set.clone()).unwrap();
    let (root, controller) = (sk(11), sk(12));
    let registration = register(ledger.identity_registry().unwrap(), &root, &controller);
    let p1 = evidence(
        &scratch,
        &ledger,
        &set,
        &keys,
        ledger
            .make_block_with_identity(vec![], vec![registration], 11)
            .unwrap(),
    );
    ledger.apply_block(p1.proposal.block.clone()).unwrap();
    let reg = ledger.identity_registry().unwrap();
    let payload = Payload {
        version: VERSION,
        chain_id: reg.chain_id().into(),
        genesis_hash: reg.genesis_hash().into(),
        identity_id: public_key(&root),
        sequence: 1,
        valid_from: 2,
        valid_until: 10,
        author_key: public_key(&controller),
        operation: Operation::NameClaim {
            name: "asis".into(),
        },
    };
    let op = SignedOperation {
        signature: hex::encode(crypto::sign(&controller, &payload.signing_bytes().unwrap())),
        payload,
        key_proof: None,
    };
    let p2 = evidence(
        &scratch,
        &ledger,
        &set,
        &keys,
        ledger
            .make_block_with_identity(vec![], vec![op], 12)
            .unwrap(),
    );
    node.follow_batch(&[wire(&p1), wire(&p2)]).unwrap();
    ledger.apply_block(p2.proposal.block.clone()).unwrap();
    let snapshot = ledger
        .identity_registry()
        .unwrap()
        .snapshot_bytes()
        .unwrap();
    assert_eq!(
        node.resolve_name(&snapshot, "ASIS.SPYDER", freshness(12))
            .unwrap()
            .unwrap()
            .identity_id,
        public_key(&root)
    );
    assert!(node
        .resolve_name(&snapshot, "unknown", freshness(12))
        .unwrap()
        .is_none());
    assert_eq!(
        node.search_names(&snapshot, "as", 10, freshness(12))
            .unwrap()
            .len(),
        1
    );
    assert!(node.resolve_name(&snapshot, "asis", freshness(30)).is_err());
    let altered = String::from_utf8(snapshot)
        .unwrap()
        .replace("\"asis\"", "\"evil\"");
    assert!(node
        .resolve_name(altered.as_bytes(), "evil", freshness(12))
        .is_err());
}
