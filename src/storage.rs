//! Crash-conscious append-only block directory for a single DEVNET process.
//! Not a distributed database and not suitable for mainnet without audits.
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use crate::{
    block::Block,
    ledger::{Genesis, Ledger},
};

const MAX_BLOCK_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_GENESIS_FILE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug)]
pub enum StorageError {
    Io(io::Error),
    Json(serde_json::Error),
    Invalid(String),
    Ledger(crate::ledger::LedgerError),
}
impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "IO: {e}"),
            Self::Json(e) => write!(f, "JSON: {e}"),
            Self::Invalid(e) => write!(f, "Invalid storage: {e}"),
            Self::Ledger(e) => write!(f, "Invalid block or genesis: {e}"),
        }
    }
}
impl std::error::Error for StorageError {}
impl From<io::Error> for StorageError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<serde_json::Error> for StorageError {
    fn from(e: serde_json::Error) -> Self {
        Self::Json(e)
    }
}
impl From<crate::ledger::LedgerError> for StorageError {
    fn from(e: crate::ledger::LedgerError) -> Self {
        Self::Ledger(e)
    }
}

fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>, StorageError> {
    let file = File::open(path)?;
    if file.metadata()?.len() > cap {
        return Err(StorageError::Invalid(format!(
            "oversized file: {}",
            path.display()
        )));
    }
    let mut bytes = Vec::new();
    file.take(cap + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > cap {
        return Err(StorageError::Invalid(format!(
            "oversized file: {}",
            path.display()
        )));
    }
    Ok(bytes)
}

fn write_new_synced(path: &Path, bytes: &[u8]) -> Result<(), StorageError> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn sync_dir(path: &Path) -> Result<(), StorageError> {
    File::open(path)?.sync_all()?;
    Ok(())
}

fn block_filename(height: u64) -> String {
    format!("{height:020}.json")
}

/// The lock is single-process only. A stale lock from a crash must be removed
/// manually after ensuring no node process is running. No automatic takeover.
pub struct DurableStore {
    root: PathBuf,
    lock_path: PathBuf,
    pub ledger: Ledger,
}

impl Drop for DurableStore {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
    }
}

impl DurableStore {
    pub fn open(root: impl AsRef<Path>, expected_genesis: Genesis) -> Result<Self, StorageError> {
        if expected_genesis
            .chain_id
            .starts_with(crate::monetary_policy::MAINNET_PREFIX)
            || expected_genesis
                .chain_id
                .starts_with(crate::ledger::PRIVATE_SPD_PREFIX)
        {
            return Err(StorageError::Invalid(
                "offline SPD candidate: local mutable storage forbidden".into(),
            ));
        }
        let root = root.as_ref();
        fs::create_dir_all(root)?;
        let root = fs::canonicalize(root)?;
        let lock_path = root.join("LOCK");
        write_new_synced(
            &lock_path,
            b"Spider Devnet process lock. Do not remove while server runs.\n",
        )?;
        match Self::open_locked(root, lock_path, expected_genesis) {
            Ok(store) => Ok(store),
            Err(err) => Err(err), // lock is removed by LockedGuard below
        }
    }

    fn open_locked(
        root: PathBuf,
        lock_path: PathBuf,
        expected_genesis: Genesis,
    ) -> Result<Self, StorageError> {
        // Guard is necessary if replay detects corruption.
        let mut guard = LockedGuard(Some(lock_path.clone()));
        let expected = Ledger::from_genesis(expected_genesis.clone())?;
        let genesis_path = root.join("genesis.json");
        if !genesis_path.exists() {
            let bytes = serde_json::to_vec_pretty(&expected_genesis)?;
            if bytes.len() as u64 > MAX_GENESIS_FILE_BYTES {
                return Err(StorageError::Invalid("genesis too large".into()));
            }
            write_new_synced(&genesis_path, &bytes)?;
            sync_dir(&root)?;
        }
        let on_disk: Genesis =
            serde_json::from_slice(&read_capped(&genesis_path, MAX_GENESIS_FILE_BYTES)?)?;
        let mut ledger = Ledger::from_genesis(on_disk)?;
        if ledger.genesis_hash != expected.genesis_hash {
            return Err(StorageError::Invalid(
                "genesis mismatch: refusing different chain".into(),
            ));
        }
        let blocks_dir = root.join("blocks");
        fs::create_dir_all(&blocks_dir)?;
        let mut files = Vec::new();
        for entry in fs::read_dir(&blocks_dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with(".staging-") {
                continue;
            }
            if !entry.file_type()?.is_file() {
                return Err(StorageError::Invalid(
                    "block entry is not a regular file".into(),
                ));
            }
            if name.len() != 25
                || !name.ends_with(".json")
                || !name[..20].bytes().all(|b| b.is_ascii_digit())
            {
                return Err(StorageError::Invalid(format!(
                    "unexpected block file: {name}"
                )));
            }
            files.push(name.to_string());
        }
        files.sort();
        for (index, name) in files.iter().enumerate() {
            let expected_height = u64::try_from(index + 1)
                .map_err(|_| StorageError::Invalid("block height overflow".into()))?;
            if name.as_str() != block_filename(expected_height).as_str() {
                return Err(StorageError::Invalid(format!(
                    "gap or duplicate in block history at {name}"
                )));
            }
            let block: Block = serde_json::from_slice(&read_capped(
                &blocks_dir.join(name),
                MAX_BLOCK_FILE_BYTES,
            )?)?;
            ledger.apply_block(block)?;
        }
        guard.0 = None;
        Ok(Self {
            root,
            lock_path,
            ledger,
        })
    }

    /// Applies a block to a clone, then atomically publishes a synced block file,
    /// then updates RAM. No block should ever be acknowledged before persistence.
    pub fn commit_block(&mut self, block: Block) -> Result<(), StorageError> {
        let mut staged = self.ledger.clone();
        staged.apply_block(block.clone())?;
        let bytes = serde_json::to_vec(&block)?;
        if bytes.len() as u64 > MAX_BLOCK_FILE_BYTES {
            return Err(StorageError::Invalid("block too large".into()));
        }
        let dir = self.root.join("blocks");
        let height = staged.height();
        let final_path = dir.join(block_filename(height));
        if final_path.exists() {
            return Err(StorageError::Invalid("block file already exists".into()));
        }
        let staged_path = dir.join(format!(".staging-{height:020}"));
        write_new_synced(&staged_path, &bytes)?;
        if let Err(err) = fs::rename(&staged_path, &final_path) {
            let _ = fs::remove_file(&staged_path);
            return Err(StorageError::Io(err));
        }
        // If syncing the directory fails, stop rather than acknowledging a block;
        // recovery will decide whether the renamed file survived.
        sync_dir(&dir)?;
        self.ledger = staged;
        Ok(())
    }
}

struct LockedGuard(Option<PathBuf>);
impl Drop for LockedGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_file(path);
        }
    }
}
