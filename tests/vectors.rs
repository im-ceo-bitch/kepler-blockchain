//! Independent fixtures generated with Python cryptography + hashlib + a reference
//! Bech32m encoder, not by the Spider Rust implementation.
use ed25519_dalek::VerifyingKey;
use serde::Deserialize;
use spider_chain::{
    address,
    tx::{SignedTransfer, Transfer},
};

#[derive(Deserialize)]
struct Vector {
    payload: Transfer,
    public_key: String,
    signature: String,
    signing_bytes_hex: String,
    transaction_id: String,
}

#[test]
fn independent_ed25519_bech32m_signing_and_txid_vector() {
    let fixture: Vector =
        serde_json::from_str(include_str!("../test-vectors/transfer-v1.json")).unwrap();
    let bytes: [u8; 32] = hex::decode(&fixture.public_key)
        .unwrap()
        .try_into()
        .unwrap();
    assert!(VerifyingKey::from_bytes(&bytes).is_ok());
    assert_eq!(address::from_public_key(&bytes), fixture.payload.sender);
    assert_eq!(
        hex::encode(fixture.payload.signing_bytes()),
        fixture.signing_bytes_hex
    );
    let signed = SignedTransfer {
        payload: fixture.payload,
        public_key: fixture.public_key,
        signature: fixture.signature,
    };
    assert!(signed.verify_signature());
    assert_eq!(signed.id(), fixture.transaction_id);
}
