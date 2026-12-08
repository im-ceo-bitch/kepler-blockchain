use ed25519_dalek::SigningKey;
use spider_chain::{
    crypto,
    identity::{
        self,
        commitment::{IdentitySection, IDENTITY_CHAIN_ID, NAME_CHAIN_ID},
        device::public_key,
        names::*,
        registry::*,
        Operation, Payload, SignedOperation, VERSION,
    },
    ledger::{Asset, Genesis, Ledger},
    SPD,
};
use std::collections::BTreeMap;
fn sk(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}
fn signed(
    reg: &IdentityRegistry,
    root: &SigningKey,
    author: &SigningKey,
    operation: Operation,
    proof: Option<&SigningKey>,
) -> SignedOperation {
    let id = public_key(root);
    let height = reg.height() + 1;
    let p = Payload {
        version: VERSION,
        chain_id: reg.chain_id().into(),
        genesis_hash: reg.genesis_hash().into(),
        identity_id: id.clone(),
        sequence: reg.identity(&id).map_or(0, |r| r.next_sequence),
        valid_from: height,
        valid_until: height + 10,
        author_key: public_key(author),
        operation,
    };
    let signature = hex::encode(crypto::sign(author, &p.signing_bytes().unwrap()));
    let key_proof = proof.map(|k| hex::encode(crypto::sign(k, &p.key_proof_bytes().unwrap())));
    SignedOperation {
        payload: p,
        signature,
        key_proof,
    }
}
fn apply(reg: &mut IdentityRegistry, op: SignedOperation) -> Result<HeightReceipt, RegistryError> {
    reg.apply_height(reg.height() + 1, &[op])
}
fn setup() -> IdentityRegistry {
    let mut r = IdentityRegistry::new(NAME_CHAIN_ID, &"ab".repeat(32), 0).unwrap();
    for (a, b) in [(1, 2), (3, 4)] {
        let op = signed(
            &r,
            &sk(a),
            &sk(a),
            Operation::IdentityRegister {
                controller_key: public_key(&sk(b)),
            },
            Some(&sk(b)),
        );
        apply(&mut r, op).unwrap();
    }
    r
}
fn claim(reg: &IdentityRegistry, a: u8, b: u8, name: &str) -> SignedOperation {
    signed(
        reg,
        &sk(a),
        &sk(b),
        Operation::NameClaim { name: name.into() },
        None,
    )
}
#[test]
fn canonical_labels() {
    assert_eq!(normalize(" ASIS.SPYDER ").unwrap(), "asis");
    for name in [
        "as",
        "-asis",
        "asis-",
        "ASIS",
        "root",
        "support",
        "аsis",
        "xn--abc",
        "a.b",
        "a_b",
        "asis.spyder",
    ] {
        assert!(validate_name(name).is_err(), "{name}");
    }
    assert!(validate_name("asis-123").is_ok());
    assert!(normalize("asis.eth").is_err());
}
#[test]
fn collision_replay_authority_and_rename() {
    let mut r = setup();
    let a = claim(&r, 1, 2, "asis");
    apply(&mut r, a.clone()).unwrap();
    assert_eq!(
        r.resolve_name("ASIS.SPYDER").unwrap().unwrap().identity_id,
        public_key(&sk(1))
    );
    let before = r.clone();
    assert!(apply(&mut r, a).is_err());
    for op in [
        claim(&r, 3, 4, "asis"),
        claim(&r, 1, 4, "stolen"),
        claim(&r, 1, 2, "new-name"),
    ] {
        assert!(apply(&mut r, op).is_err());
        assert_eq!(r, before);
    }
    let b = claim(&r, 3, 4, "asis-team");
    apply(&mut r, b).unwrap();
    assert_eq!(r.search_names("AS", 50).unwrap().len(), 2);
    for _ in 0..RENAME_INTERVAL {
        r.apply_height(r.height() + 1, &[]).unwrap();
    }
    let new = claim(&r, 1, 2, "new-name");
    apply(&mut r, new).unwrap();
    assert!(r.resolve_name("asis").unwrap().is_none());
    assert_eq!(
        r.resolve_name("new-name").unwrap().unwrap().identity_id,
        public_key(&sk(1))
    );
    let steal = claim(&r, 3, 4, "asis");
    assert!(apply(&mut r, steal).is_err());
    assert_eq!(r.search_names("as", 50).unwrap().len(), 1);
}
#[test]
fn snapshot_authentication_and_atomicity() {
    let mut r = setup();
    let op = claim(&r, 1, 2, "asis");
    let before = r.clone();
    assert!(r
        .apply_height(r.height() + 1, &[op.clone(), op.clone()])
        .is_err());
    assert_eq!(r, before);
    apply(&mut r, op).unwrap();
    let snap = r.snapshot_bytes().unwrap();
    let root = r.state_root();
    assert_eq!(
        IdentityRegistry::from_snapshot(&snap, NAME_CHAIN_ID, r.genesis_hash(), r.height(), &root)
            .unwrap(),
        r
    );
    let altered = String::from_utf8(snap)
        .unwrap()
        .replace("\"asis\"", "\"evil\"");
    assert!(IdentityRegistry::from_snapshot(
        altered.as_bytes(),
        NAME_CHAIN_ID,
        r.genesis_hash(),
        r.height(),
        &root
    )
    .is_err());
    assert!(r.search_names("as", 51).is_err());
}
#[test]
fn activation_and_commitment() {
    for chain in [NAME_CHAIN_ID, IDENTITY_CHAIN_ID, "spider-devnet-1"] {
        let ledger = Ledger::from_genesis(Genesis {
            chain_id: chain.into(),
            timestamp_ms: 10,
            assets: vec![Asset {
                id: SPD.into(),
                decimals: 9,
                initial_supply: 0,
            }],
            accounts: BTreeMap::new(),
        })
        .unwrap();
        assert_eq!(
            ledger.identity_registry().is_some(),
            chain != "spider-devnet-1"
        );
        if let Some(reg) = ledger.identity_registry() {
            assert_eq!(reg.resolve_name("asis").is_ok(), chain == NAME_CHAIN_ID);
        }
    }
    let mut r = setup();
    let op = claim(&r, 1, 2, "asis");
    let mut receiver = r.clone();
    let height = r.height() + 1;
    let section = IdentitySection::execute(&mut r, height, vec![op]).unwrap();
    section.verify_and_apply(&mut receiver, height).unwrap();
    assert_eq!(r, receiver);
    let mut p = claim(&r, 1, 2, "other").payload;
    p.chain_id = IDENTITY_CHAIN_ID.into();
    assert_eq!(p.signing_bytes(), Err(identity::Error::NamesInactive));
}
#[test]
fn independent_signed_vector() {
    let f: serde_json::Value =
        serde_json::from_str(include_str!("../test-vectors/messenger-names-v1.json")).unwrap();
    let op: SignedOperation = serde_json::from_value(f["envelope"].clone()).unwrap();
    assert_eq!(
        hex::encode(op.payload.signing_bytes().unwrap()),
        f["signing_bytes_hex"].as_str().unwrap()
    );
    let mut r = IdentityRegistry::new(NAME_CHAIN_ID, &"ab".repeat(32), 0).unwrap();
    let registration = signed(
        &r,
        &sk(1),
        &sk(1),
        Operation::IdentityRegister {
            controller_key: public_key(&sk(2)),
        },
        Some(&sk(2)),
    );
    apply(&mut r, registration).unwrap();
    apply(&mut r, op).unwrap();
    assert_eq!(r.state_root(), f["state_root"].as_str().unwrap());
    assert_eq!(
        r.snapshot_bytes().unwrap(),
        f["snapshot"].as_str().unwrap().as_bytes()
    );
}
