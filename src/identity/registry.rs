//! Block 02: deterministic, fee-free identity state machine and authenticated snapshots.
//! The state machine has no financial ledger, RPC or authentication dependencies.
use super::{
    commitment::NAME_CHAIN_ID,
    names::{self, NameMatch, NameRecord, MAX_NAMES_PER_ID, MAX_SEARCH_RESULTS, RENAME_INTERVAL},
};
use super::{
    exact_hex, key, valid_chain, DeviceRole, Error as ProtocolError, Operation, RegistryView,
    SignedOperation, VerifyContext, MAX_WIRE_BYTES, VERSION,
};
use crate::codec;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::Path,
};

// Research/devnet limits; changing these after consensus activation requires a protocol upgrade.
pub const MAX_IDENTITIES: usize = 1024;
pub const MAX_DEVICES_PER_ID: usize = 32; // lifetime, including revoked keys
pub const MAX_CONTROLLERS_PER_ID: usize = 16; // lifetime, including retired keys
pub const MAX_OPERATIONS_PER_HEIGHT: usize = 64;
pub const MAX_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;
const STATE_DOMAIN: &[u8] = b"SPIDER/IDENTITY/STATE/V1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryError {
    Protocol(ProtocolError),
    Height,
    Limit,
    KeyAlreadyUsed,
    DeviceMissing,
    DeviceRevoked,
    InvalidSnapshot,
    SnapshotMismatch,
    NameUnavailable,
    RenameCooldown,
}
impl From<ProtocolError> for RegistryError {
    fn from(error: ProtocolError) -> Self {
        Self::Protocol(error)
    }
}
impl std::fmt::Display for RegistryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "identity registry: {self:?}")
    }
}
impl std::error::Error for RegistryError {}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DeviceRecord {
    pub role: DeviceRole,
    pub enrolled_at: u64,
    pub revoked_at: Option<u64>,
}
impl DeviceRecord {
    pub fn is_active(&self) -> bool {
        self.revoked_at.is_none()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IdentityRecord {
    pub controller_key: String,
    pub next_sequence: u64,
    pub registered_at: u64,
    pub retired_controllers: BTreeSet<String>,
    pub devices: BTreeMap<String, DeviceRecord>,
}

/// Private state: all mutation goes through the verified, atomic height transition.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct State {
    version: u8,
    chain_id: String,
    genesis_hash: String,
    height: u64,
    identities: BTreeMap<String, IdentityRecord>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    names: BTreeMap<String, NameRecord>,
}

/// Do not derive Deserialize on the public registry: snapshot loading requires a trusted root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityRegistry {
    state: State,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeightReceipt {
    pub height: u64,
    pub state_root: String,
    pub applied: usize,
}

fn check_network(chain_id: &str, genesis_hash: &str) -> Result<(), RegistryError> {
    if !valid_chain(chain_id) {
        return Err(ProtocolError::Chain.into());
    }
    exact_hex::<32>(genesis_hash, ProtocolError::Genesis)?;
    Ok(())
}

fn claim(used: &mut BTreeSet<String>, candidate: &str) -> Result<(), RegistryError> {
    if !used.insert(candidate.to_owned()) {
        return Err(RegistryError::KeyAlreadyUsed);
    }
    Ok(())
}

impl IdentityRegistry {
    /// Activation anchor is selected by the host, not a submitted operation. The next
    /// transition must be anchor + 1. For a new chain use 0; upgrade policy is Block 04.
    pub fn new(chain_id: &str, genesis_hash: &str, anchor: u64) -> Result<Self, RegistryError> {
        check_network(chain_id, genesis_hash)?;
        Ok(Self {
            state: State {
                version: VERSION,
                chain_id: chain_id.to_owned(),
                genesis_hash: genesis_hash.to_owned(),
                height: anchor,
                identities: BTreeMap::new(),
                names: BTreeMap::new(),
            },
        })
    }
    pub fn chain_id(&self) -> &str {
        &self.state.chain_id
    }
    pub fn genesis_hash(&self) -> &str {
        &self.state.genesis_hash
    }
    pub fn height(&self) -> u64 {
        self.state.height
    }
    pub fn len(&self) -> usize {
        self.state.identities.len()
    }
    pub fn is_empty(&self) -> bool {
        self.state.identities.is_empty()
    }
    pub fn identity(&self, id: &str) -> Option<&IdentityRecord> {
        self.state.identities.get(id)
    }
    pub fn active_device(&self, id: &str, device: &str) -> Option<&DeviceRecord> {
        self.identity(id)?
            .devices
            .get(device)
            .filter(|d| d.is_active())
    }

    pub fn resolve_name(&self, query: &str) -> Result<Option<NameRecord>, RegistryError> {
        if self.chain_id() != NAME_CHAIN_ID {
            return Err(ProtocolError::NamesInactive.into());
        }
        let name = names::normalize(query)?;
        Ok(self
            .state
            .names
            .get(&name)
            .filter(|r| r.is_active())
            .cloned())
    }
    /// Local preflight at the next height, not a reservation or guarantee of inclusion.
    pub fn check_name_claim(
        &self,
        identity_id: &str,
        name: &str,
        height: u64,
    ) -> Result<(), RegistryError> {
        if self.chain_id() != NAME_CHAIN_ID {
            return Err(ProtocolError::NamesInactive.into());
        }
        names::validate_name(name)?;
        if self.identity(identity_id).is_none() {
            return Err(ProtocolError::NotRegistered.into());
        }
        if self.state.names.contains_key(name) {
            return Err(RegistryError::NameUnavailable);
        }
        let count = self
            .state
            .names
            .values()
            .filter(|r| r.identity_id == identity_id)
            .count();
        if count >= MAX_NAMES_PER_ID {
            return Err(RegistryError::Limit);
        }
        if self.state.names.values().any(|r| {
            r.identity_id == identity_id
                && r.is_active()
                && height.saturating_sub(r.claimed_at) < RENAME_INTERVAL
        }) {
            return Err(RegistryError::RenameCooldown);
        }
        Ok(())
    }
    pub fn search_names(&self, query: &str, limit: usize) -> Result<Vec<NameMatch>, RegistryError> {
        if self.chain_id() != NAME_CHAIN_ID {
            return Err(ProtocolError::NamesInactive.into());
        }
        if limit == 0 || limit > MAX_SEARCH_RESULTS {
            return Err(RegistryError::Limit);
        }
        let prefix = names::normalize_prefix(query)?;
        Ok(self
            .state
            .names
            .range(prefix.clone()..)
            .take_while(|(name, _)| name.starts_with(&prefix))
            .filter(|(_, record)| record.is_active())
            .take(limit)
            .map(|(name, record)| NameMatch {
                name: format!("{name}.spyder"),
                record: record.clone(),
            })
            .collect())
    }
    /// Canonical full-state commitment (not a Merkle proof). Ordered maps and sets
    /// are sorted by lowercase ASCII hex. Includes network, version and height.
    pub fn state_root(&self) -> String {
        let s = &self.state;
        let mut out = if s.chain_id == NAME_CHAIN_ID {
            b"SPIDER/IDENTITY/STATE/NAMES/V1\0".to_vec()
        } else {
            STATE_DOMAIN.to_vec()
        };
        codec::push_u8(&mut out, s.version);
        codec::push_str(&mut out, &s.chain_id);
        codec::push_str(&mut out, &s.genesis_hash);
        codec::push_u64(&mut out, s.height);
        codec::push_u64(&mut out, s.identities.len() as u64);
        for (id, record) in &s.identities {
            codec::push_str(&mut out, id);
            codec::push_str(&mut out, &record.controller_key);
            codec::push_u64(&mut out, record.next_sequence);
            codec::push_u64(&mut out, record.registered_at);
            codec::push_u64(&mut out, record.retired_controllers.len() as u64);
            for retired in &record.retired_controllers {
                codec::push_str(&mut out, retired);
            }
            codec::push_u64(&mut out, record.devices.len() as u64);
            for (device, info) in &record.devices {
                codec::push_str(&mut out, device);
                codec::push_u8(&mut out, info.role.code());
                codec::push_u64(&mut out, info.enrolled_at);
                match info.revoked_at {
                    Some(height) => {
                        codec::push_u8(&mut out, 1);
                        codec::push_u64(&mut out, height);
                    }
                    None => codec::push_u8(&mut out, 0),
                }
            }
        }
        if s.chain_id == NAME_CHAIN_ID {
            codec::push_u64(&mut out, s.names.len() as u64);
            for (name, record) in &s.names {
                codec::push_str(&mut out, name);
                codec::push_str(&mut out, &record.identity_id);
                codec::push_u64(&mut out, record.claimed_at);
                match record.retired_at {
                    Some(h) => {
                        codec::push_u8(&mut out, 1);
                        codec::push_u64(&mut out, h);
                    }
                    None => codec::push_u8(&mut out, 0),
                }
            }
        }
        codec::hex_hash(&out)
    }

    fn used_keys(&self) -> Result<BTreeSet<String>, RegistryError> {
        let mut used = BTreeSet::new();
        for (id, record) in &self.state.identities {
            claim(&mut used, id)?;
            claim(&mut used, &record.controller_key)?;
            for old in &record.retired_controllers {
                claim(&mut used, old)?;
            }
            for device in record.devices.keys() {
                claim(&mut used, device)?;
            }
        }
        Ok(used)
    }

    /// All-or-nothing transition, including empty heights. Operations execute in
    /// supplied order; the caller (future consensus) must agree on that order.
    pub fn apply_height(
        &mut self,
        height: u64,
        operations: &[SignedOperation],
    ) -> Result<HeightReceipt, RegistryError> {
        if self.height().checked_add(1) != Some(height) {
            return Err(RegistryError::Height);
        }
        if operations.len() > MAX_OPERATIONS_PER_HEIGHT {
            return Err(RegistryError::Limit);
        }
        let mut staged = self.clone();
        let mut used = staged.used_keys()?;
        for op in operations {
            // Typed callers are also subject to the envelope size bound.
            if serde_json::to_vec(op)
                .map_err(|_| RegistryError::InvalidSnapshot)?
                .len()
                > MAX_WIRE_BYTES
            {
                return Err(ProtocolError::WireSize.into());
            }
            staged.apply_one(height, op, &mut used)?;
        }
        staged.state.height = height;
        let receipt = HeightReceipt {
            height,
            state_root: staged.state_root(),
            applied: operations.len(),
        };
        *self = staged;
        Ok(receipt)
    }

    fn apply_one(
        &mut self,
        height: u64,
        op: &SignedOperation,
        used: &mut BTreeSet<String>,
    ) -> Result<(), RegistryError> {
        let p = &op.payload;
        let view = self.identity(&p.identity_id).map(|record| RegistryView {
            identity_id: &p.identity_id,
            controller_key: &record.controller_key,
            next_sequence: record.next_sequence,
        });
        op.verify(&VerifyContext {
            chain_id: &self.state.chain_id,
            genesis_hash: &self.state.genesis_hash,
            height,
            registry: view,
        })?;
        let mut next = p.sequence.checked_add(1).ok_or(RegistryError::Limit)?;
        if let Operation::IdentityRegister { controller_key } = &p.operation {
            if self.len() >= MAX_IDENTITIES {
                return Err(RegistryError::Limit);
            }
            claim(used, &p.identity_id)?;
            claim(used, controller_key)?;
            self.state.identities.insert(
                p.identity_id.clone(),
                IdentityRecord {
                    controller_key: controller_key.clone(),
                    next_sequence: next,
                    registered_at: height,
                    retired_controllers: BTreeSet::new(),
                    devices: BTreeMap::new(),
                },
            );
            return Ok(());
        }
        // Name claims consume the same identity sequence as device changes.
        // Mutate only the staged registry, with no financial transaction.
        if let Operation::NameClaim { name } = &p.operation {
            self.check_name_claim(&p.identity_id, name, height)?;
            let previous = self
                .state
                .names
                .iter()
                .find(|(_, r)| r.identity_id == p.identity_id && r.is_active())
                .map(|(n, _)| n.clone());
            if let Some(old) = previous {
                self.state
                    .names
                    .get_mut(&old)
                    .ok_or(RegistryError::InvalidSnapshot)?
                    .retired_at = Some(height);
            }
            self.state.names.insert(
                name.clone(),
                NameRecord {
                    identity_id: p.identity_id.clone(),
                    claimed_at: height,
                    retired_at: None,
                },
            );
            self.state
                .identities
                .get_mut(&p.identity_id)
                .ok_or(ProtocolError::NotRegistered)?
                .next_sequence = next;
            return Ok(());
        }
        let record = self
            .state
            .identities
            .get_mut(&p.identity_id)
            .ok_or(ProtocolError::NotRegistered)?;
        match &p.operation {
            Operation::IdentityRegister { .. } | Operation::NameClaim { .. } => unreachable!(),
            Operation::DeviceEnroll { device_key, role } => {
                if record.devices.len() >= MAX_DEVICES_PER_ID {
                    return Err(RegistryError::Limit);
                }
                claim(used, device_key)?;
                record.devices.insert(
                    device_key.clone(),
                    DeviceRecord {
                        role: *role,
                        enrolled_at: height,
                        revoked_at: None,
                    },
                );
            }
            Operation::DeviceRevoke { device_key } => {
                let device = record
                    .devices
                    .get_mut(device_key)
                    .ok_or(RegistryError::DeviceMissing)?;
                if !device.is_active() {
                    return Err(RegistryError::DeviceRevoked);
                }
                device.revoked_at = Some(height);
            }
            Operation::KeyRotation { new_controller_key }
            | Operation::RecoveryReset { new_controller_key } => {
                if record.retired_controllers.len() + 1 >= MAX_CONTROLLERS_PER_ID {
                    return Err(RegistryError::Limit);
                }
                claim(used, new_controller_key)?;
                let old = std::mem::replace(&mut record.controller_key, new_controller_key.clone());
                record.retired_controllers.insert(old);
                if matches!(&p.operation, Operation::RecoveryReset { .. }) {
                    for device in record.devices.values_mut().filter(|d| d.is_active()) {
                        device.revoked_at = Some(height);
                        next = next.checked_add(1).ok_or(RegistryError::Limit)?;
                    }
                }
            }
        }
        record.next_sequence = next;
        Ok(())
    }

    fn validate_state(&self) -> Result<(), RegistryError> {
        let s = &self.state;
        if s.version != VERSION {
            return Err(ProtocolError::Version.into());
        }
        check_network(&s.chain_id, &s.genesis_hash)?;
        if self.len() > MAX_IDENTITIES {
            return Err(RegistryError::Limit);
        }
        if (s.chain_id != NAME_CHAIN_ID && !s.names.is_empty())
            || s.names.len() > MAX_IDENTITIES * MAX_NAMES_PER_ID
        {
            return Err(RegistryError::InvalidSnapshot);
        }
        let mut names_by_id: BTreeMap<&str, Vec<&NameRecord>> = BTreeMap::new();
        for (name, entry) in &s.names {
            names::validate_name(name)?;
            let owner = s
                .identities
                .get(&entry.identity_id)
                .ok_or(RegistryError::InvalidSnapshot)?;
            if entry.claimed_at < owner.registered_at || entry.claimed_at > s.height {
                return Err(RegistryError::InvalidSnapshot);
            }
            names_by_id
                .entry(entry.identity_id.as_str())
                .or_default()
                .push(entry);
        }
        for entries in names_by_id.values_mut() {
            if entries.len() > MAX_NAMES_PER_ID {
                return Err(RegistryError::Limit);
            }
            entries.sort_by_key(|r| r.claimed_at);
            for pair in entries.windows(2) {
                if pair[0].retired_at != Some(pair[1].claimed_at)
                    || pair[1].claimed_at.saturating_sub(pair[0].claimed_at) < RENAME_INTERVAL
                {
                    return Err(RegistryError::InvalidSnapshot);
                }
            }
            if entries.last().is_some_and(|r| !r.is_active()) {
                return Err(RegistryError::InvalidSnapshot);
            }
        }
        for (id, record) in &s.identities {
            key(id)?;
            key(&record.controller_key)?;
            if record.registered_at == 0 || record.registered_at > s.height {
                return Err(RegistryError::InvalidSnapshot);
            }
            if record.devices.len() > MAX_DEVICES_PER_ID
                || record.retired_controllers.len() >= MAX_CONTROLLERS_PER_ID
            {
                return Err(RegistryError::Limit);
            }
            for old in &record.retired_controllers {
                key(old)?;
            }
            let mut expected_sequence = 1
                + record.retired_controllers.len() as u64
                + names_by_id.get(id.as_str()).map_or(0, |v| v.len() as u64);
            for (device, info) in &record.devices {
                key(device)?;
                if info.enrolled_at < record.registered_at || info.enrolled_at > s.height {
                    return Err(RegistryError::InvalidSnapshot);
                }
                expected_sequence += 1;
                if let Some(revoked) = info.revoked_at {
                    if revoked < info.enrolled_at || revoked > s.height {
                        return Err(RegistryError::InvalidSnapshot);
                    }
                    expected_sequence += 1;
                }
            }
            if record.next_sequence != expected_sequence {
                return Err(RegistryError::InvalidSnapshot);
            }
        }
        self.used_keys()?;
        Ok(())
    }

    pub fn snapshot_bytes(&self) -> Result<Vec<u8>, RegistryError> {
        let bytes = serde_json::to_vec(&self.state).map_err(|_| RegistryError::InvalidSnapshot)?;
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(RegistryError::Limit);
        }
        Ok(bytes)
    }

    /// expected_root and height MUST be obtained from an independently trusted checkpoint
    /// (future consensus commitment); a hash bundled with the snapshot is not trust.
    pub fn from_snapshot(
        bytes: &[u8],
        chain_id: &str,
        genesis_hash: &str,
        height: u64,
        expected_root: &str,
    ) -> Result<Self, RegistryError> {
        if bytes.is_empty() || bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(RegistryError::Limit);
        }
        check_network(chain_id, genesis_hash)?;
        exact_hex::<32>(expected_root, ProtocolError::Context)?;
        let state: State =
            serde_json::from_slice(bytes).map_err(|_| RegistryError::InvalidSnapshot)?;
        let registry = Self { state };
        if registry.state.chain_id != chain_id
            || registry.state.genesis_hash != genesis_hash
            || registry.height() != height
        {
            return Err(RegistryError::SnapshotMismatch);
        }
        registry.validate_state()?;
        // Reject duplicate map/set entries, unknown fields and noncanonical JSON.
        if registry.snapshot_bytes()?.as_slice() != bytes {
            return Err(RegistryError::InvalidSnapshot);
        }
        if registry.state_root() != expected_root {
            return Err(RegistryError::SnapshotMismatch);
        }
        Ok(registry)
    }

    /// Single-writer, immutable checkpoint in an existing trusted local directory.
    /// Atomic no-overwrite publication via hard link; directory fsync requires supported FS.
    /// After an IO failure the caller must stop and inspect/recover, not acknowledge a commit.
    pub fn save_checkpoint(&self, directory: &Path) -> std::io::Result<()> {
        let bytes = self.snapshot_bytes().map_err(std::io::Error::other)?;
        let final_path = directory.join(format!("{:020}.identity.json", self.height()));
        let staging = directory.join(format!(".staging-{:020}.identity.json", self.height()));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staging)?;
        let result = (|| {
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            fs::hard_link(&staging, &final_path)?;
            File::open(directory)?.sync_all()?;
            Ok(())
        })();
        // Never remove a preexisting staging file from another writer (create_new above).
        let cleanup = fs::remove_file(&staging);
        result.and(cleanup)?;
        File::open(directory)?.sync_all()
    }

    pub fn load_checkpoint(
        directory: &Path,
        chain_id: &str,
        genesis_hash: &str,
        height: u64,
        expected_root: &str,
    ) -> std::io::Result<Self> {
        let path = directory.join(format!("{height:020}.identity.json"));
        let file = File::open(path)?;
        if !file.metadata()?.is_file() || file.metadata()?.len() > MAX_SNAPSHOT_BYTES as u64 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid identity checkpoint size or type",
            ));
        }
        let mut bytes = Vec::new();
        file.take(MAX_SNAPSHOT_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        Self::from_snapshot(&bytes, chain_id, genesis_hash, height, expected_root)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))
    }
}
