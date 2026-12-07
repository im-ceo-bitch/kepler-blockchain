use ed25519_dalek::SigningKey;
use serde_json::Value;
use spider_chain::{crypto, identity::*};

fn fixture() -> Value {
    serde_json::from_str(include_str!("../test-vectors/identity-v1.json")).unwrap()
}
fn envelopes() -> Vec<SignedOperation> {
    fixture()["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|case| {
            SignedOperation::from_wire(&serde_json::to_vec(&case["envelope"]).unwrap()).unwrap()
        })
        .collect()
}
fn context<'a>(op: &'a SignedOperation, controller: &'a str) -> VerifyContext<'a> {
    VerifyContext {
        chain_id: &op.payload.chain_id,
        genesis_hash: &op.payload.genesis_hash,
        height: 125,
        registry: if op.payload.sequence == 0 {
            None
        } else {
            Some(RegistryView {
                identity_id: &op.payload.identity_id,
                controller_key: controller,
                next_sequence: op.payload.sequence,
            })
        },
    }
}
fn public(k: &SigningKey) -> String {
    hex::encode(k.verifying_key().to_bytes())
}
fn resign(op: &mut SignedOperation, author: &SigningKey, proof: Option<&SigningKey>) {
    op.payload.author_key = public(author);
    op.signature = hex::encode(crypto::sign(author, &op.payload.signing_bytes().unwrap()));
    op.key_proof =
        proof.map(|k| hex::encode(crypto::sign(k, &op.payload.key_proof_bytes().unwrap())));
}

#[test]
fn independent_wallet_vectors_all_operations() {
    let f = fixture();
    let controller = f["controller_key"].as_str().unwrap();
    for (op, case) in envelopes().iter().zip(f["cases"].as_array().unwrap()) {
        assert_eq!(op.payload.identity_id, f["identity_id"].as_str().unwrap());
        assert_eq!(
            hex::encode(op.payload.signing_bytes().unwrap()),
            case["signing_bytes"].as_str().unwrap()
        );
        assert_eq!(
            op.operation_id().unwrap(),
            case["operation_id"].as_str().unwrap()
        );
        if let Some(proof) = case["key_proof_bytes"].as_str() {
            assert_eq!(hex::encode(op.payload.key_proof_bytes().unwrap()), proof);
        }
        assert_eq!(op.verify(&context(op, controller)), Ok(()));
    }
}

#[test]
fn network_height_and_revision_binding() {
    let ops = envelopes();
    let controller = fixture()["controller_key"].as_str().unwrap().to_owned();
    let op = &ops[1];
    let mut ctx = context(op, &controller);
    ctx.chain_id = "other";
    assert_eq!(op.verify(&ctx), Err(Error::Chain));
    ctx = context(op, &controller);
    ctx.genesis_hash = "00";
    assert_eq!(op.verify(&ctx), Err(Error::Genesis));
    ctx = context(op, &controller);
    ctx.height = 99;
    assert_eq!(op.verify(&ctx), Err(Error::Height));
    ctx.height = 151;
    assert_eq!(op.verify(&ctx), Err(Error::Height));
    ctx.height = 100;
    assert!(op.verify(&ctx).is_ok());
    ctx.height = 150;
    assert!(op.verify(&ctx).is_ok());
    ctx.registry.as_mut().unwrap().next_sequence += 1;
    assert_eq!(op.verify(&ctx), Err(Error::Sequence));
    ctx.registry = None;
    assert_eq!(op.verify(&ctx), Err(Error::NotRegistered));
    let mut ctx = context(&ops[0], &controller);
    ctx.registry = Some(RegistryView {
        identity_id: &ops[0].payload.identity_id,
        controller_key: &controller,
        next_sequence: 1,
    });
    assert_eq!(ops[0].verify(&ctx), Err(Error::AlreadyRegistered));
}

#[test]
fn tampering_and_proof_domain() {
    let ops = envelopes();
    let mut op = ops[1].clone();
    op.payload.valid_until -= 1;
    assert_eq!(op.verify_crypto(), Err(Error::Signature));
    op = ops[1].clone();
    op.key_proof = None;
    assert_eq!(op.verify_crypto(), Err(Error::Proof));
    op = ops[1].clone();
    op.key_proof = Some(op.signature.clone());
    assert_eq!(op.verify_crypto(), Err(Error::Proof));
    op = ops[2].clone();
    op.key_proof = Some(op.signature.clone());
    assert_eq!(op.verify_crypto(), Err(Error::Proof));
    op = ops[0].clone();
    op.signature = op.signature.to_uppercase();
    assert_eq!(op.verify_crypto(), Err(Error::Signature));
    op = ops[0].clone();
    op.payload.identity_id = "00".repeat(32);
    assert_eq!(op.verify_crypto(), Err(Error::Key));
    op = ops[0].clone();
    op.payload.version = 2;
    assert_eq!(op.verify_crypto(), Err(Error::Version));
    op = ops[0].clone();
    op.payload.sequence = u64::MAX;
    assert_eq!(op.verify_crypto(), Err(Error::Sequence));
    op = ops[0].clone();
    op.payload.valid_until = 99;
    assert_eq!(op.verify_crypto(), Err(Error::Height));
    op.payload.valid_until = 357;
    assert_eq!(op.verify_crypto(), Err(Error::Height));
}

#[test]
fn correct_signatures_do_not_grant_authority() {
    let ops = envelopes();
    let controller = SigningKey::from_bytes(&[42; 32]);
    let device = SigningKey::from_bytes(&[43; 32]);
    let rogue = SigningKey::from_bytes(&[55; 32]);
    let controller_hex = public(&controller);
    let mut op = ops[1].clone();
    resign(&mut op, &rogue, Some(&device));
    assert!(op.verify_crypto().is_ok());
    assert_eq!(
        op.verify(&context(&op, &controller_hex)),
        Err(Error::Authority)
    );
    op = ops[3].clone();
    resign(
        &mut op,
        &controller,
        Some(&SigningKey::from_bytes(&[44; 32])),
    );
    assert_eq!(
        op.verify(&context(&op, &controller_hex)),
        Err(Error::Authority)
    );
    op = ops[1].clone();
    op.payload.operation = Operation::DeviceEnroll {
        device_key: controller_hex.clone(),
        role: DeviceRole::Os,
    };
    resign(&mut op, &controller, Some(&controller));
    assert_eq!(op.verify_crypto(), Err(Error::KeyReuse));
    op = ops[2].clone();
    let other = public(&rogue);
    assert_eq!(op.verify(&context(&op, &other)), Err(Error::Authority));
    op.payload.operation = Operation::DeviceRevoke {
        device_key: controller_hex.clone(),
    };
    resign(&mut op, &controller, None);
    assert_eq!(
        op.verify(&context(&op, &controller_hex)),
        Err(Error::KeyReuse)
    );
}

#[test]
fn wire_bounds_unknown_fields_and_canonical_id() {
    let op = envelopes().remove(0);
    assert_eq!(
        SignedOperation::from_wire(&vec![b' '; MAX_WIRE_BYTES + 1]),
        Err(Error::WireSize)
    );
    assert_eq!(SignedOperation::from_wire(b""), Err(Error::WireSize));
    let json = serde_json::to_value(&op).unwrap();
    let mut bad = json.clone();
    bad["payload"]["gas_limit"] = Value::from(0);
    assert_eq!(
        SignedOperation::from_wire(&serde_json::to_vec(&bad).unwrap()),
        Err(Error::WireFormat)
    );
    bad = json.clone();
    bad["payload"]["operation"]["amount"] = Value::from(0);
    assert_eq!(
        SignedOperation::from_wire(&serde_json::to_vec(&bad).unwrap()),
        Err(Error::WireFormat)
    );
    bad = json.clone();
    bad["fee"] = Value::from(0);
    assert_eq!(
        SignedOperation::from_wire(&serde_json::to_vec(&bad).unwrap()),
        Err(Error::WireFormat)
    );
    let parsed = SignedOperation::from_wire(&serde_json::to_vec_pretty(&json).unwrap()).unwrap();
    assert_eq!(parsed.operation_id().unwrap(), op.operation_id().unwrap());
}
