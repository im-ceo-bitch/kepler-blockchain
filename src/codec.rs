//! Explicit, length-prefixed, endian-defined binary encoding for hash/signing preimages.
//! Encoding is a research format; it is NOT yet a frozen mainnet wire specification.
use sha2::{Digest, Sha256};

pub fn hash(bytes: &[u8]) -> [u8; 32] {
    let mut d = Sha256::new();
    d.update(bytes);
    d.finalize().into()
}

pub fn push_bytes(out: &mut Vec<u8>, input: &[u8]) {
    let len = u32::try_from(input.len()).expect("field longer than u32::MAX");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(input);
}

pub fn push_str(out: &mut Vec<u8>, input: &str) {
    push_bytes(out, input.as_bytes());
}

pub fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

pub fn push_u8(out: &mut Vec<u8>, value: u8) {
    out.push(value);
}

pub fn hex_hash(data: &[u8]) -> String {
    hex::encode(hash(data))
}
