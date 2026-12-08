//! Spyder Identity Protocol v1: public operation envelope and verification.
//! No financial ledger, fee, network I/O, secret derivation or state mutation.
//! Registry context must come from deterministic consensus state (Block 02/04).
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};

use crate::{codec, crypto};

pub const VERSION: u8 = 1;
pub const MAX_WIRE_BYTES: usize = 4096;
pub const MAX_CHAIN_ID_BYTES: usize = 64;
pub const MAX_VALIDITY_HEIGHTS: u64 = 256;
const DOMAIN: &[u8] = b"SPIDER/IDENTITY/OP/V1\0";
const PROOF_DOMAIN: &[u8] = b"SPIDER/IDENTITY/KEY-PROOF/V1\0";
const ID_DOMAIN: &[u8] = b"SPIDER/IDENTITY/OP-ID/V1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    WireSize,
    WireFormat,
    Version,
    Chain,
    Genesis,
    Height,
    Key,
    Signature,
    Proof,
    Authority,
    Sequence,
    AlreadyRegistered,
    NotRegistered,
    Context,
    KeyReuse,
    InvalidName,
    NamesInactive,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DeviceRole {
    Os,
    Wallet,
    Kelvin,
}
impl DeviceRole {
    fn code(self) -> u8 {
        match self {
            Self::Os => 3,
            Self::Wallet => 1,
            Self::Kelvin => 2,
        }
    }
}

/// Mutations only. Login, local unlock and proof queries are not operations.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    IdentityRegister {
        controller_key: String,
    },
    DeviceEnroll {
        device_key: String,
        role: DeviceRole,
    },
    DeviceRevoke {
        device_key: String,
    },
    KeyRotation {
        new_controller_key: String,
    },
    RecoveryReset {
        new_controller_key: String,
    },
    NameClaim {
        name: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Payload {
    pub version: u8,
    pub chain_id: String,
    /// Hash of the network genesis, lowercase 64 hex; never a caller-chosen salt.
    pub genesis_hash: String,
    /// Wallet v1 identity: lowercase hex of immutable Ed25519 recovery public key.
    pub identity_id: String,
    pub sequence: u64,
    pub valid_from: u64,
    pub valid_until: u64,
    pub author_key: String,
    pub operation: Operation,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedOperation {
    pub payload: Payload,
    pub signature: String,
    /// New controller/device possession proof. Required for register/enroll/rotation;
    /// must be absent (or JSON null) on revoke and name claim.
    pub key_proof: Option<String>,
}

/// Snapshot for the payload identity, from the registry, never from the submitted envelope.
#[derive(Debug, Clone, Copy)]
pub struct RegistryView<'a> {
    pub identity_id: &'a str,
    pub controller_key: &'a str,
    pub next_sequence: u64,
}

/// Consensus inputs; block height, not wall clock. None means this identity is absent.
#[derive(Debug, Clone, Copy)]
pub struct VerifyContext<'a> {
    pub chain_id: &'a str,
    pub genesis_hash: &'a str,
    pub height: u64,
    pub registry: Option<RegistryView<'a>>,
}

fn exact_hex<const N: usize>(value: &str, error: Error) -> Result<[u8; N], Error> {
    if value.len() != N * 2
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(error);
    }
    let mut bytes = [0u8; N];
    hex::decode_to_slice(value, &mut bytes).map_err(|_| error)?;
    Ok(bytes)
}

fn key(value: &str) -> Result<[u8; 32], Error> {
    let raw = exact_hex::<32>(value, Error::Key)?;
    let verifying = VerifyingKey::from_bytes(&raw).map_err(|_| Error::Key)?;
    if verifying.is_weak() || verifying.to_bytes() != raw {
        return Err(Error::Key);
    }
    Ok(raw)
}

fn valid_chain(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_CHAIN_ID_BYTES
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

impl Payload {
    /// Canonical binary signing preimage. JSON layout is not signed.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, Error> {
        if self.version != VERSION {
            return Err(Error::Version);
        }
        if !valid_chain(&self.chain_id) {
            return Err(Error::Chain);
        }
        if self
            .valid_until
            .checked_sub(self.valid_from)
            .filter(|n| *n <= MAX_VALIDITY_HEIGHTS)
            .is_none()
        {
            return Err(Error::Height);
        }
        // Reserve the terminal sequence, so the registry can always increment on acceptance.
        if self.sequence == u64::MAX {
            return Err(Error::Sequence);
        }
        let genesis = exact_hex::<32>(&self.genesis_hash, Error::Genesis)?;
        let identity = key(&self.identity_id)?;
        let author = key(&self.author_key)?;
        let mut out = DOMAIN.to_vec();
        codec::push_u8(&mut out, self.version);
        codec::push_str(&mut out, &self.chain_id);
        out.extend_from_slice(&genesis);
        out.extend_from_slice(&identity);
        codec::push_u64(&mut out, self.sequence);
        codec::push_u64(&mut out, self.valid_from);
        codec::push_u64(&mut out, self.valid_until);
        out.extend_from_slice(&author);
        match &self.operation {
            Operation::IdentityRegister { controller_key } => {
                codec::push_u8(&mut out, 1);
                out.extend_from_slice(&key(controller_key)?);
            }
            Operation::DeviceEnroll { device_key, role } => {
                codec::push_u8(&mut out, 2);
                out.extend_from_slice(&key(device_key)?);
                codec::push_u8(&mut out, role.code());
            }
            Operation::DeviceRevoke { device_key } => {
                codec::push_u8(&mut out, 3);
                out.extend_from_slice(&key(device_key)?);
            }
            Operation::KeyRotation { new_controller_key } => {
                codec::push_u8(&mut out, 4);
                out.extend_from_slice(&key(new_controller_key)?);
            }
            Operation::RecoveryReset { new_controller_key } => {
                codec::push_u8(&mut out, 5);
                out.extend_from_slice(&key(new_controller_key)?);
            }
            Operation::NameClaim { name } => {
                if self.chain_id != commitment::NAME_CHAIN_ID {
                    return Err(Error::NamesInactive);
                }
                names::validate_name(name)?;
                codec::push_u8(&mut out, 6);
                codec::push_str(&mut out, name);
            }
        }
        Ok(out)
    }

    /// New key possession is bound to exactly the same network, operation and sequence,
    /// using a distinct domain so it cannot serve as an author signature.
    pub fn key_proof_bytes(&self) -> Result<Vec<u8>, Error> {
        if matches!(
            &self.operation,
            Operation::DeviceRevoke { .. } | Operation::NameClaim { .. }
        ) {
            return Err(Error::Proof);
        }
        let mut out = PROOF_DOMAIN.to_vec();
        codec::push_bytes(&mut out, &self.signing_bytes()?);
        Ok(out)
    }
}

impl SignedOperation {
    /// Bounded JSON decoder; callers should bound network input before buffering it.
    pub fn from_wire(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.is_empty() || bytes.len() > MAX_WIRE_BYTES {
            return Err(Error::WireSize);
        }
        serde_json::from_slice(bytes).map_err(|_| Error::WireFormat)
    }

    fn proof_key(&self) -> Option<&str> {
        match &self.payload.operation {
            Operation::IdentityRegister { controller_key } => Some(controller_key),
            Operation::DeviceEnroll { device_key, .. } => Some(device_key),
            Operation::KeyRotation { new_controller_key }
            | Operation::RecoveryReset { new_controller_key } => Some(new_controller_key),
            Operation::DeviceRevoke { .. } | Operation::NameClaim { .. } => None,
        }
    }

    /// Cryptographic envelope validation independent of registry or block height.
    pub fn verify_crypto(&self) -> Result<(), Error> {
        let p = &self.payload;
        let message = p.signing_bytes()?;
        let author = key(&p.author_key)?;
        let sig = exact_hex::<64>(&self.signature, Error::Signature)?;
        if !crypto::verify(&author, &message, &sig) {
            return Err(Error::Signature);
        }
        match (self.proof_key(), self.key_proof.as_deref()) {
            (Some(new), Some(proof)) => {
                if new == p.identity_id || new == p.author_key {
                    return Err(Error::KeyReuse);
                }
                let proof = exact_hex::<64>(proof, Error::Proof)?;
                if !crypto::verify(&key(new)?, &p.key_proof_bytes()?, &proof) {
                    return Err(Error::Proof);
                }
            }
            (None, None) => {}
            _ => return Err(Error::Proof),
        }
        Ok(())
    }

    /// Stateless validation using trusted registry context. The caller MUST atomically
    /// check and consume the sequence and apply the mutation (not implemented here).
    pub fn verify(&self, ctx: &VerifyContext<'_>) -> Result<(), Error> {
        let p = &self.payload;
        if p.chain_id != ctx.chain_id {
            return Err(Error::Chain);
        }
        if p.genesis_hash != ctx.genesis_hash {
            return Err(Error::Genesis);
        }
        if ctx.height < p.valid_from || ctx.height > p.valid_until {
            return Err(Error::Height);
        }
        self.verify_crypto()?;
        match (&p.operation, ctx.registry) {
            (Operation::IdentityRegister { .. }, None) => {
                if p.sequence != 0 {
                    return Err(Error::Sequence);
                }
                if p.author_key != p.identity_id {
                    return Err(Error::Authority);
                }
            }
            (Operation::IdentityRegister { .. }, Some(_)) => return Err(Error::AlreadyRegistered),
            (_, None) => return Err(Error::NotRegistered),
            (operation, Some(state)) => {
                if state.identity_id != p.identity_id
                    || state.next_sequence == 0
                    || state.controller_key == state.identity_id
                {
                    return Err(Error::Context);
                }
                key(state.controller_key).map_err(|_| Error::Context)?;
                if state.next_sequence != p.sequence {
                    return Err(Error::Sequence);
                }
                match operation {
                    Operation::KeyRotation { new_controller_key }
                    | Operation::RecoveryReset { new_controller_key } => {
                        // Stable ID/recovery root is not rotated by this operation.
                        if p.author_key != p.identity_id {
                            return Err(Error::Authority);
                        }
                        if new_controller_key == state.controller_key {
                            return Err(Error::KeyReuse);
                        }
                    }
                    Operation::DeviceEnroll { device_key, .. }
                    | Operation::DeviceRevoke { device_key } => {
                        // Root can recover/revoke; the current controller manages devices.
                        if p.author_key != p.identity_id && p.author_key != state.controller_key {
                            return Err(Error::Authority);
                        }
                        if device_key == state.identity_id || device_key == state.controller_key {
                            return Err(Error::KeyReuse);
                        }
                    }
                    Operation::NameClaim { .. } => {
                        if p.author_key != p.identity_id && p.author_key != state.controller_key {
                            return Err(Error::Authority);
                        }
                    }
                    Operation::IdentityRegister { .. } => unreachable!(),
                }
            }
        }
        Ok(())
    }

    /// Canonical identifier of a valid cryptographic envelope, not a financial txid.
    pub fn operation_id(&self) -> Result<String, Error> {
        self.verify_crypto()?;
        let mut out = ID_DOMAIN.to_vec();
        codec::push_bytes(&mut out, &self.payload.signing_bytes()?);
        out.extend_from_slice(&exact_hex::<64>(&self.signature, Error::Signature)?);
        match self.key_proof.as_deref() {
            Some(value) => {
                codec::push_u8(&mut out, 1);
                out.extend_from_slice(&exact_hex::<64>(value, Error::Proof)?);
            }
            None => codec::push_u8(&mut out, 0),
        }
        Ok(codec::hex_hash(&out))
    }
}

/// Deterministic identity registry (Block 02).
pub mod registry;

/// Off-chain device authentication (Block 05).
pub mod auth;
/// Consensus block commitments (Block 04).
pub mod commitment;
/// Device pairing and root recovery (Block 03).
pub mod device;
/// Certificate-following client and authenticated snapshots (Block 05).
pub mod light;
/// Fee-free public name service on an explicit experimental chain.
pub mod names;
