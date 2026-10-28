//! A native SPD or registered-asset transfer with Ed25519 authorization.
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

use crate::{address, codec, crypto};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Transfer {
    pub chain_id: String,
    pub sender: String,
    pub recipient: String,
    pub asset_id: String,
    pub amount: u64, // Integer atomic units; never floating point.
    pub nonce: u64,
    pub gas_limit: u64,
    pub max_fee_per_gas: u64, // SPD atomic units per gas.
    pub expiry_height: u64,
}

impl Transfer {
    /// Domain-separated canonical, not JSON, signing representation.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut b = b"SPIDER/TX/TRANSFER/V1\0".to_vec();
        codec::push_str(&mut b, &self.chain_id);
        codec::push_str(&mut b, &self.sender);
        codec::push_str(&mut b, &self.recipient);
        codec::push_str(&mut b, &self.asset_id);
        codec::push_u64(&mut b, self.amount);
        codec::push_u64(&mut b, self.nonce);
        codec::push_u64(&mut b, self.gas_limit);
        codec::push_u64(&mut b, self.max_fee_per_gas);
        codec::push_u64(&mut b, self.expiry_height);
        b
    }

    pub fn sign(self, key: &SigningKey) -> SignedTransfer {
        let signature = crypto::sign(key, &self.signing_bytes());
        SignedTransfer {
            payload: self,
            public_key: hex::encode(key.verifying_key().to_bytes()),
            signature: hex::encode(signature),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedTransfer {
    pub payload: Transfer,
    pub public_key: String,
    pub signature: String,
}

impl SignedTransfer {
    pub fn id(&self) -> String {
        let mut b = b"SPIDER/TXID/V1\0".to_vec();
        codec::push_bytes(&mut b, &self.payload.signing_bytes());
        codec::push_str(&mut b, &self.public_key);
        codec::push_str(&mut b, &self.signature);
        codec::hex_hash(&b)
    }

    pub fn verify_signature(&self) -> bool {
        let Ok(pk) = hex::decode(&self.public_key) else {
            return false;
        };
        let Ok(sig) = hex::decode(&self.signature) else {
            return false;
        };
        let pk: [u8; 32] = match pk.try_into() {
            Ok(value) => value,
            Err(_) => return false,
        };
        let sig: [u8; 64] = match sig.try_into() {
            Ok(value) => value,
            Err(_) => return false,
        };
        // Reject alternate hex spellings so a signature has a single transaction ID.
        if hex::encode(pk) != self.public_key || hex::encode(sig) != self.signature {
            return false;
        }
        address::from_public_key(&pk) == self.payload.sender
            && crypto::verify(&pk, &self.payload.signing_bytes(), &sig)
    }
}
