//! User-readable addresses: Bech32m, 20-byte SHA-256 public-key digest, HRP "spider".
use crate::codec::hash;
use bech32::{FromBase32, ToBase32, Variant};

pub const HRP: &str = "spider";

pub fn from_public_key(public_key: &[u8; 32]) -> String {
    let digest = hash(public_key);
    let payload: &[u8] = &digest[..20];
    bech32::encode(HRP, payload.to_base32(), Variant::Bech32m)
        .expect("fixed Spider address encoding")
}

pub fn validate(input: &str) -> bool {
    let Ok((hrp, data, variant)) = bech32::decode(input) else {
        return false;
    };
    if hrp != HRP || variant != Variant::Bech32m {
        return false;
    }
    match Vec::<u8>::from_base32(&data) {
        Ok(bytes) => bytes.len() == 20,
        Err(_) => false,
    }
}
