//! Block 03: device enrollment and root-authorized recovery. No network or seed storage.
use super::{
    key, registry::IdentityRegistry, DeviceRole, Error, Operation, Payload, SignedOperation,
    VERSION,
};
use crate::crypto;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

pub fn public_key(key: &SigningKey) -> String {
    hex::encode(key.verifying_key().to_bytes())
}

/// Public QR contents are a complete, expiring enrollment payload plus new-key proof.
/// The new device must compare the ID/network/role with the intended account before signing.
/// The controller must display and confirm the device fingerprint out of band before approving.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PairingRequest {
    pub payload: Payload,
    pub key_proof: String,
}

impl PairingRequest {
    pub fn create(payload: Payload, device: &SigningKey) -> Result<Self, Error> {
        match &payload.operation {
            Operation::DeviceEnroll { device_key, .. } if device_key == &public_key(device) => {}
            _ => return Err(Error::Key),
        }
        let proof = hex::encode(crypto::sign(device, &payload.key_proof_bytes()?));
        Ok(Self {
            payload,
            key_proof: proof,
        })
    }
    pub fn from_wire(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.is_empty() || bytes.len() > super::MAX_WIRE_BYTES {
            return Err(Error::WireSize);
        }
        let result: Self = serde_json::from_slice(bytes).map_err(|_| Error::WireFormat)?;
        if !matches!(&result.payload.operation, Operation::DeviceEnroll { .. }) {
            return Err(Error::Proof);
        }
        result.payload.signing_bytes()?;
        Ok(result)
    }
    /// Caller must authenticate owner and confirm fingerprint before calling.
    pub fn approve(
        self,
        controller: &SigningKey,
        registry: &IdentityRegistry,
    ) -> Result<SignedOperation, String> {
        if !matches!(&self.payload.operation, Operation::DeviceEnroll { .. })
            || self.payload.author_key != public_key(controller)
        {
            return Err("wrong pairing authority or operation".into());
        }
        let signature = hex::encode(crypto::sign(
            controller,
            &self.payload.signing_bytes().map_err(debug)?,
        ));
        let operation = SignedOperation {
            payload: self.payload,
            signature,
            key_proof: Some(self.key_proof),
        };
        let mut staged = registry.clone();
        staged
            .apply_height(
                registry.height().checked_add(1).ok_or("height overflow")?,
                std::slice::from_ref(&operation),
            )
            .map_err(|e| e.to_string())?;
        Ok(operation)
    }
}
fn debug(e: Error) -> String {
    format!("identity: {e:?}")
}

fn signed(
    payload: Payload,
    author: &SigningKey,
    proof: Option<&SigningKey>,
) -> Result<SignedOperation, String> {
    if payload.author_key != public_key(author) {
        return Err("wrong authority".into());
    }
    let signature = hex::encode(crypto::sign(
        author,
        &payload.signing_bytes().map_err(debug)?,
    ));
    let key_proof = match proof {
        Some(k) => Some(hex::encode(crypto::sign(
            k,
            &payload.key_proof_bytes().map_err(debug)?,
        ))),
        None => None,
    };
    let op = SignedOperation {
        payload,
        signature,
        key_proof,
    };
    op.verify_crypto().map_err(debug)?;
    Ok(op)
}

/// Root derived locally using the existing Wallet BIP39/HKDF profile. This API
/// deliberately accepts a SigningKey, never a mnemonic from a remote client.
/// Recovery is one indivisible mutation: rotate the controller and revoke ALL
/// active devices. Rebuild against current state if a concurrent mutation wins.
pub fn recover_all(
    registry: &IdentityRegistry,
    root: &SigningKey,
    replacement: &SigningKey,
    valid_until: u64,
) -> Result<SignedOperation, String> {
    let id = public_key(root);
    let record = registry.identity(&id).ok_or("unknown recovery identity")?;
    let height = registry.height().checked_add(1).ok_or("height overflow")?;
    let payload = Payload {
        version: VERSION,
        chain_id: registry.chain_id().into(),
        genesis_hash: registry.genesis_hash().into(),
        identity_id: id.clone(),
        sequence: record.next_sequence,
        valid_from: height,
        valid_until,
        author_key: id,
        operation: Operation::RecoveryReset {
            new_controller_key: public_key(replacement),
        },
    };
    let op = signed(payload, root, Some(replacement))?;
    let mut staged = registry.clone();
    staged
        .apply_height(height, std::slice::from_ref(&op))
        .map_err(|e| e.to_string())?;
    Ok(op)
}

/// Build a pairing payload against the current authenticated state. The request
/// can be transported as QR JSON, but the QR itself is not an authentication factor.
pub fn pairing_payload(
    registry: &IdentityRegistry,
    identity: &str,
    device: &str,
    role: DeviceRole,
    valid_until: u64,
) -> Result<Payload, String> {
    key(device).map_err(debug)?;
    let record = registry.identity(identity).ok_or("unknown identity")?;
    let p = Payload {
        version: VERSION,
        chain_id: registry.chain_id().into(),
        genesis_hash: registry.genesis_hash().into(),
        identity_id: identity.into(),
        sequence: record.next_sequence,
        valid_from: registry.height().checked_add(1).ok_or("height overflow")?,
        valid_until,
        author_key: record.controller_key.clone(),
        operation: Operation::DeviceEnroll {
            device_key: device.into(),
            role,
        },
    };
    p.signing_bytes().map_err(debug)?;
    Ok(p)
}

/// Register without a financial account. Keys are supplied by a local secure client.
pub fn register_identity(
    registry: &IdentityRegistry,
    root: &SigningKey,
    controller: &SigningKey,
    valid_until: u64,
) -> Result<SignedOperation, String> {
    let id = public_key(root);
    let height = registry.height().checked_add(1).ok_or("height overflow")?;
    let p = Payload {
        version: VERSION,
        chain_id: registry.chain_id().into(),
        genesis_hash: registry.genesis_hash().into(),
        identity_id: id.clone(),
        sequence: 0,
        valid_from: height,
        valid_until,
        author_key: id,
        operation: Operation::IdentityRegister {
            controller_key: public_key(controller),
        },
    };
    let op = signed(p, root, Some(controller))?;
    let mut staged = registry.clone();
    staged
        .apply_height(height, std::slice::from_ref(&op))
        .map_err(|e| e.to_string())?;
    Ok(op)
}

/// Revoke a single device using the current controller or recovery root.
pub fn revoke_device(
    registry: &IdentityRegistry,
    identity: &str,
    device: &str,
    authority: &SigningKey,
    valid_until: u64,
) -> Result<SignedOperation, String> {
    let record = registry.identity(identity).ok_or("unknown identity")?;
    let height = registry.height().checked_add(1).ok_or("height overflow")?;
    let p = Payload {
        version: VERSION,
        chain_id: registry.chain_id().into(),
        genesis_hash: registry.genesis_hash().into(),
        identity_id: identity.into(),
        sequence: record.next_sequence,
        valid_from: height,
        valid_until,
        author_key: public_key(authority),
        operation: Operation::DeviceRevoke {
            device_key: device.into(),
        },
    };
    let op = signed(p, authority, None)?;
    let mut staged = registry.clone();
    staged
        .apply_height(height, std::slice::from_ref(&op))
        .map_err(|e| e.to_string())?;
    Ok(op)
}
