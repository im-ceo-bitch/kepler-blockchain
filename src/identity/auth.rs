//! Block 05: fee-free, off-chain challenge/response. No authentication event is
//! written to the blockchain. Callers supply OS randomness and a trusted clock.
use super::{device::public_key, registry::IdentityRegistry, DeviceRole};
use crate::{codec, crypto};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

pub const MAX_CHALLENGE_SECONDS: u64 = 120;
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Challenge {
    pub chain_id: String,
    pub genesis_hash: String,
    pub identity_id: String,
    pub device_key: String,
    pub role: DeviceRole,
    /// Exact relying-party identifier configured by the verifier; not user input.
    pub audience: String,
    pub nonce: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub minimum_height: u64,
}
impl Challenge {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, String> {
        if !super::valid_chain(&self.chain_id)
            || self.audience.is_empty()
            || self.audience.len() > 128
            || !self.audience.bytes().all(|b| b.is_ascii_graphic())
            || !matches!(self.expires_at.checked_sub(self.issued_at), Some(n) if n > 0 && n <= MAX_CHALLENGE_SECONDS)
        {
            return Err("invalid challenge fields".into());
        }
        let genesis = super::exact_hex::<32>(&self.genesis_hash, super::Error::Genesis)
            .map_err(|_| "invalid genesis")?;
        let nonce = super::exact_hex::<32>(&self.nonce, super::Error::Context)
            .map_err(|_| "invalid challenge nonce")?;
        if nonce == [0; 32] {
            return Err("invalid zero nonce".into());
        }
        let identity = super::key(&self.identity_id).map_err(|_| "invalid identity")?;
        let device = super::key(&self.device_key).map_err(|_| "invalid device")?;
        let mut out = b"SPIDER/IDENTITY/SESSION/V1\0".to_vec();
        codec::push_str(&mut out, &self.chain_id);
        out.extend_from_slice(&genesis);
        out.extend_from_slice(&identity);
        out.extend_from_slice(&device);
        codec::push_u8(&mut out, self.role.code());
        codec::push_str(&mut out, &self.audience);
        out.extend_from_slice(&nonce);
        codec::push_u64(&mut out, self.issued_at);
        codec::push_u64(&mut out, self.expires_at);
        codec::push_u64(&mut out, self.minimum_height);
        Ok(out)
    }
    /// The client must compare audience and intended account on a trusted UI,
    /// then obtain local owner authorization before signing.
    pub fn sign(
        &self,
        device: &SigningKey,
        expected_audience: &str,
        expected_identity: &str,
        expected_network: (&str, &str),
        expected_role: DeviceRole,
        now: u64,
    ) -> Result<String, String> {
        if public_key(device) != self.device_key
            || expected_audience != self.audience
            || expected_identity != self.identity_id
            || expected_network.0 != self.chain_id
            || expected_network.1 != self.genesis_hash
            || expected_role != self.role
            || now < self.issued_at
            || now >= self.expires_at
        {
            return Err("challenge not intended for this device/account/session".into());
        }
        Ok(hex::encode(crypto::sign(device, &self.signing_bytes()?)))
    }
}

/// Non-cloneable, non-deserializable verifier state. `verify` consumes it even
/// on failure. The host must enforce unique CSPRNG nonces and discard on restart.
pub struct PendingChallenge {
    challenge: Challenge,
}
impl PendingChallenge {
    pub fn issue(
        registry: &IdentityRegistry,
        identity: &str,
        device: &str,
        role: DeviceRole,
        audience: &str,
        nonce: [u8; 32],
        now: u64,
    ) -> Result<Self, String> {
        let record = registry
            .active_device(identity, device)
            .ok_or("device is not active")?;
        if record.role != role {
            return Err("wrong device role".into());
        }
        let challenge = Challenge {
            chain_id: registry.chain_id().into(),
            genesis_hash: registry.genesis_hash().into(),
            identity_id: identity.into(),
            device_key: device.into(),
            role,
            audience: audience.into(),
            nonce: hex::encode(nonce),
            issued_at: now,
            expires_at: now
                .checked_add(MAX_CHALLENGE_SECONDS)
                .ok_or("time overflow")?,
            minimum_height: registry.height(),
        };
        challenge.signing_bytes()?;
        Ok(Self { challenge })
    }
    pub fn challenge(&self) -> &Challenge {
        &self.challenge
    }
    /// Use the newest independently verified registry available and enforce
    /// freshness outside this library. No online revocation guarantee offline.
    pub fn verify(
        self,
        registry: &IdentityRegistry,
        signature: &str,
        now: u64,
    ) -> Result<(), String> {
        let c = self.challenge;
        if registry.chain_id() != c.chain_id
            || registry.genesis_hash() != c.genesis_hash
            || registry.height() < c.minimum_height
            || now < c.issued_at
            || now >= c.expires_at
        {
            return Err("stale, expired or foreign session".into());
        }
        let record = registry
            .active_device(&c.identity_id, &c.device_key)
            .ok_or("device revoked or absent")?;
        if record.role != c.role {
            return Err("wrong device role".into());
        }
        let key = super::key(&c.device_key).map_err(|_| "bad device key")?;
        let sig = super::exact_hex::<64>(signature, super::Error::Signature)
            .map_err(|_| "bad signature encoding")?;
        if !crypto::verify(&key, &c.signing_bytes()?, &sig) {
            return Err("invalid session proof".into());
        }
        Ok(())
    }
}
