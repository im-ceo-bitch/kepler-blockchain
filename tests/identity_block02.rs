use ed25519_dalek::SigningKey;
use serde_json::Value;
use spider_chain::{
    crypto,
    identity::{registry::*, *},
};
const CHAIN: &str = "spider-devnet-1";
fn genesis() -> String {
    "ab".repeat(32)
}
fn ops() -> Vec<SignedOperation> {
    let f: Value = serde_json::from_str(include_str!("../test-vectors/identity-v1.json")).unwrap();
    f["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| serde_json::from_value(c["envelope"].clone()).unwrap())
        .collect()
}
fn fresh() -> IdentityRegistry {
    IdentityRegistry::new(CHAIN, &genesis(), 124).unwrap()
}
fn public(k: &SigningKey) -> String {
    hex::encode(k.verifying_key().to_bytes())
}
fn sign(
    mut op: SignedOperation,
    author: &SigningKey,
    proof: Option<&SigningKey>,
) -> SignedOperation {
    op.payload.author_key = public(author);
    op.signature = hex::encode(crypto::sign(author, &op.payload.signing_bytes().unwrap()));
    op.key_proof =
        proof.map(|k| hex::encode(crypto::sign(k, &op.payload.key_proof_bytes().unwrap())));
    op
}
fn register(root: &SigningKey, controller: &SigningKey) -> SignedOperation {
    let mut op = ops().remove(0);
    op.payload.identity_id = public(root);
    op.payload.operation = Operation::IdentityRegister {
        controller_key: public(controller),
    };
    sign(op, root, Some(controller))
}

#[test]
fn lifecycle_and_independent_state_roots() {
    let ops = ops();
    let id = &ops[0].payload.identity_id;
    let mut reg = fresh();
    let f: Value =
        serde_json::from_str(include_str!("../test-vectors/identity-state-v1.json")).unwrap();
    assert_eq!(reg.state_root(), f["roots"][0].as_str().unwrap());
    for (i, op) in ops.iter().enumerate() {
        let r = reg
            .apply_height(125 + i as u64, std::slice::from_ref(op))
            .unwrap();
        assert_eq!(r.applied, 1);
        assert_eq!(r.state_root, f["roots"][i + 1].as_str().unwrap());
        assert_eq!(reg.identity(id).unwrap().next_sequence, i as u64 + 1);
        let bytes = reg.snapshot_bytes().unwrap();
        assert_eq!(
            IdentityRegistry::from_snapshot(&bytes, CHAIN, &genesis(), r.height, &r.state_root)
                .unwrap(),
            reg
        );
    }
    let device = public(&SigningKey::from_bytes(&[43; 32]));
    let record = reg.identity(id).unwrap();
    assert_eq!(record.devices[&device].revoked_at, Some(127));
    assert!(reg.active_device(id, &device).is_none());
    assert_eq!(
        record.controller_key,
        public(&SigningKey::from_bytes(&[44; 32]))
    );
    assert!(record
        .retired_controllers
        .contains(&public(&SigningKey::from_bytes(&[42; 32]))));
}

#[test]
fn atomic_batches_and_height_checks() {
    let ops = ops();
    let mut reg = fresh();
    let before = reg.clone();
    assert_eq!(reg.apply_height(126, &[]), Err(RegistryError::Height));
    assert_eq!(
        reg.apply_height(125, &[ops[0].clone(), ops[0].clone()]),
        Err(RegistryError::Protocol(Error::AlreadyRegistered))
    );
    assert_eq!(reg, before);
    assert_eq!(
        reg.apply_height(125, &vec![ops[0].clone(); MAX_OPERATIONS_PER_HEIGHT + 1]),
        Err(RegistryError::Limit)
    );
    assert_eq!(reg, before);
    let mut broken = ops[1].clone();
    broken.signature = "00".repeat(64);
    assert_eq!(
        reg.apply_height(125, &[ops[0].clone(), broken]),
        Err(RegistryError::Protocol(Error::Signature))
    );
    assert_eq!(reg, before);
    reg.apply_height(125, &ops[..2]).unwrap();
    let before = reg.clone();
    assert_eq!(
        reg.apply_height(126, &ops[1..2]),
        Err(RegistryError::Protocol(Error::Sequence))
    );
    assert_eq!(reg, before);
    reg.apply_height(126, &[]).unwrap();
    assert_ne!(reg.state_root(), before.state_root());
    assert_eq!(reg.len(), before.len());
}

#[test]
fn revoked_and_retired_keys_cannot_return() {
    let ops = ops();
    let mut reg = fresh();
    reg.apply_height(125, &ops).unwrap();
    let current = SigningKey::from_bytes(&[44; 32]);
    let retired = SigningKey::from_bytes(&[42; 32]);
    let device = SigningKey::from_bytes(&[43; 32]);
    let rogue = SigningKey::from_bytes(&[45; 32]);
    let mut enroll = ops[1].clone();
    enroll.payload.sequence = 4;
    let before = reg.clone();
    assert_eq!(
        reg.apply_height(126, &[sign(enroll.clone(), &current, Some(&device))]),
        Err(RegistryError::KeyAlreadyUsed)
    );
    enroll.payload.operation = Operation::DeviceEnroll {
        device_key: public(&retired),
        role: DeviceRole::Os,
    };
    assert_eq!(
        reg.apply_height(126, &[sign(enroll.clone(), &current, Some(&retired))]),
        Err(RegistryError::KeyAlreadyUsed)
    );
    enroll.payload.operation = Operation::DeviceEnroll {
        device_key: public(&rogue),
        role: DeviceRole::Os,
    };
    assert_eq!(
        reg.apply_height(126, &[sign(enroll.clone(), &retired, Some(&rogue))]),
        Err(RegistryError::Protocol(Error::Authority))
    );
    assert_eq!(
        reg.apply_height(126, &[sign(enroll, &device, Some(&rogue))]),
        Err(RegistryError::Protocol(Error::Authority))
    );
    let mut revoke = ops[2].clone();
    revoke.payload.sequence = 4;
    assert_eq!(
        reg.apply_height(126, &[sign(revoke.clone(), &current, None)]),
        Err(RegistryError::DeviceRevoked)
    );
    revoke.payload.operation = Operation::DeviceRevoke {
        device_key: public(&rogue),
    };
    assert_eq!(
        reg.apply_height(126, &[sign(revoke, &current, None)]),
        Err(RegistryError::DeviceMissing)
    );
    assert_eq!(reg, before);
}

#[test]
fn independent_identities_order_and_cross_identity_key_reuse() {
    let a = register(
        &SigningKey::from_bytes(&[70; 32]),
        &SigningKey::from_bytes(&[71; 32]),
    );
    let b = register(
        &SigningKey::from_bytes(&[72; 32]),
        &SigningKey::from_bytes(&[73; 32]),
    );
    let mut left = fresh();
    let mut right = fresh();
    left.apply_height(125, &[a.clone(), b.clone()]).unwrap();
    right.apply_height(125, &[b, a]).unwrap();
    assert_eq!(left, right);
    assert_eq!(left.state_root(), right.state_root());
    let conflict = register(
        &SigningKey::from_bytes(&[74; 32]),
        &SigningKey::from_bytes(&[71; 32]),
    );
    assert_eq!(
        left.apply_height(126, &[conflict]),
        Err(RegistryError::KeyAlreadyUsed)
    );
    assert_eq!(left, right);
}

#[test]
fn snapshot_rejects_tampering_and_rollback() {
    let mut reg = fresh();
    reg.apply_height(125, &ops()).unwrap();
    let bytes = reg.snapshot_bytes().unwrap();
    let root = reg.state_root();
    assert_eq!(
        IdentityRegistry::from_snapshot(&bytes, CHAIN, &genesis(), 126, &root),
        Err(RegistryError::SnapshotMismatch)
    );
    assert_eq!(
        IdentityRegistry::from_snapshot(&bytes, "other", &genesis(), 125, &root),
        Err(RegistryError::SnapshotMismatch)
    );
    assert_eq!(
        IdentityRegistry::from_snapshot(&bytes, CHAIN, &genesis(), 125, &"00".repeat(32)),
        Err(RegistryError::SnapshotMismatch)
    );
    let mut value: Value = serde_json::from_slice(&bytes).unwrap();
    let id = &ops()[0].payload.identity_id;
    value["identities"][id.as_str()]["next_sequence"] = Value::from(99);
    assert_eq!(
        IdentityRegistry::from_snapshot(
            &serde_json::to_vec(&value).unwrap(),
            CHAIN,
            &genesis(),
            125,
            &root
        ),
        Err(RegistryError::InvalidSnapshot)
    );
    let mut padded = bytes.clone();
    padded.push(b' ');
    assert_eq!(
        IdentityRegistry::from_snapshot(&padded, CHAIN, &genesis(), 125, &root),
        Err(RegistryError::InvalidSnapshot)
    );
}

#[test]
fn lifetime_device_limit_is_enforced_without_charging_spd() {
    let mut reg = fresh();
    let ops = ops();
    reg.apply_height(125, &ops[..1]).unwrap();
    let controller = SigningKey::from_bytes(&[42; 32]);
    let mut batch = Vec::new();
    for n in 0..=MAX_DEVICES_PER_ID {
        let k = SigningKey::from_bytes(&[(n + 80) as u8; 32]);
        let mut op = ops[1].clone();
        op.payload.sequence = n as u64 + 1;
        op.payload.operation = Operation::DeviceEnroll {
            device_key: public(&k),
            role: DeviceRole::Wallet,
        };
        batch.push(sign(op, &controller, Some(&k)));
    }
    let before = reg.clone();
    assert_eq!(reg.apply_height(126, &batch), Err(RegistryError::Limit));
    assert_eq!(reg, before);
    reg.apply_height(126, &batch[..MAX_DEVICES_PER_ID]).unwrap();
    assert_eq!(
        reg.identity(&ops[0].payload.identity_id)
            .unwrap()
            .devices
            .len(),
        MAX_DEVICES_PER_ID
    );
}

#[cfg(unix)]
#[test]
fn durable_checkpoint_roundtrip_no_overwrite_and_corruption() {
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };
    let dir = std::env::temp_dir().join(format!(
        "spyder-id-test-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&dir).unwrap();
    struct Guard(std::path::PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _guard = Guard(dir.clone());
    let mut reg = fresh();
    reg.apply_height(125, &ops()).unwrap();
    let root = reg.state_root();
    reg.save_checkpoint(&dir).unwrap();
    assert_eq!(
        IdentityRegistry::load_checkpoint(&dir, CHAIN, &genesis(), 125, &root).unwrap(),
        reg
    );
    assert!(reg.save_checkpoint(&dir).is_err());
    assert_eq!(
        IdentityRegistry::load_checkpoint(&dir, CHAIN, &genesis(), 125, &root).unwrap(),
        reg
    );
    fs::write(dir.join(format!("{:020}.identity.json", 125)), b"{}").unwrap();
    assert!(IdentityRegistry::load_checkpoint(&dir, CHAIN, &genesis(), 125, &root).is_err());
}
