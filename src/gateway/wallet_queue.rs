//! SQLite spool compatible with the original Python gateway. No private keys.
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use std::{
    fs, io,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub(super) const MAX_ROWS: i64 = 256;
const PAGE: i64 = 16;
const MAX_BODY: usize = 64 * 1024;

fn db_error(_: rusqlite::Error) -> io::Error {
    io::Error::other("wallet queue database operation failed")
}
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(unix)]
fn prepare_private(path: &Path) -> io::Result<std::path::PathBuf> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = parent.canonicalize()?;
    let meta = fs::metadata(&parent)?;
    if !meta.is_dir() || meta.mode() & 0o077 != 0 {
        return Err(invalid("queue must be in a private directory (chmod 700)"));
    }
    let filename = path
        .file_name()
        .ok_or_else(|| invalid("invalid queue filename"))?;
    let real = parent.join(filename);
    // Refuse symlinks, public files and hardlinks; SQLite sidecars share the directory.
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let mut name = filename.to_os_string();
        name.push(suffix);
        match fs::symlink_metadata(parent.join(name)) {
            Ok(m)
                if m.is_file()
                    && !m.file_type().is_symlink()
                    && m.nlink() == 1
                    && m.mode() & 0o077 == 0 => {}
            Ok(_) => {
                return Err(invalid(
                    "queue files must be private regular files (chmod 600)",
                ))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    if !real.exists() {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&real)?;
    }
    Ok(real)
}
#[cfg(not(unix))]
fn prepare_private(_: &Path) -> io::Result<std::path::PathBuf> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "wallet queue requires POSIX private file permissions",
    ))
}

pub(super) struct Entry {
    pub id: String,
}
#[derive(Clone, Copy)]
pub(super) enum Record {
    New,
    Existing,
    Full,
}
pub(super) struct Queue(Connection);
impl Queue {
    pub fn open(path: &Path) -> io::Result<Self> {
        let path = prepare_private(path)?;
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
            .map_err(db_error)?;
        conn.busy_timeout(Duration::from_secs(3))
            .map_err(db_error)?;
        let mode: String = conn
            .query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))
            .map_err(db_error)?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(invalid("SQLite WAL unavailable"));
        }
        conn.execute_batch("PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF; CREATE TABLE IF NOT EXISTS signed_pending(id TEXT PRIMARY KEY, body BLOB NOT NULL, created INTEGER NOT NULL);").map_err(db_error)?;
        // Do not silently delete existing data if a previous deployment exceeded limits.
        let rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM signed_pending", [], |r| r.get(0))
            .map_err(db_error)?;
        if rows > MAX_ROWS {
            return Err(invalid(
                "existing queue exceeds capacity; operator review required",
            ));
        }
        Ok(Self(conn))
    }
    pub fn record(&mut self, id: &str, body: &[u8]) -> io::Result<Record> {
        if !super::lower_hex(id, 64) || body.is_empty() || body.len() > MAX_BODY {
            return Err(invalid("invalid queue entry"));
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| invalid("invalid clock"))?
            .as_secs();
        let now = i64::try_from(now).map_err(|_| invalid("invalid clock"))?;
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_error)?;
        let exists: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM signed_pending WHERE id=?1)",
                [id],
                |r| r.get(0),
            )
            .map_err(db_error)?;
        if exists {
            return Ok(Record::Existing);
        }
        let rows: i64 = tx
            .query_row("SELECT COUNT(*) FROM signed_pending", [], |r| r.get(0))
            .map_err(db_error)?;
        if rows >= MAX_ROWS {
            return Ok(Record::Full);
        }
        tx.execute(
            "INSERT INTO signed_pending(id,body,created) VALUES(?1,?2,?3)",
            params![id, body, now],
        )
        .map_err(db_error)?;
        tx.commit().map_err(db_error)?;
        Ok(Record::New)
    }
    pub fn remove(&mut self, id: &str) -> io::Result<()> {
        self.0
            .execute("DELETE FROM signed_pending WHERE id=?1", [id])
            .map_err(db_error)?;
        Ok(())
    }
    pub fn body(&self, id: &str) -> io::Result<Option<Vec<u8>>> {
        self.0.query_row("SELECT CASE WHEN length(body) BETWEEN 1 AND 65536 THEN body ELSE X'' END FROM signed_pending WHERE id=?1", [id], |r| r.get(0)).optional().map_err(db_error)
    }
    pub fn page(&self, after: &str) -> io::Result<Vec<Entry>> {
        if !after.is_empty() && !super::lower_hex(after, 64) {
            return Err(invalid("invalid queue cursor"));
        }
        // Stable wrapping order, bounded to one copy of each row.
        let mut stmt = self.0.prepare("SELECT id FROM signed_pending WHERE length(id)=64 AND id NOT GLOB '*[^0-9a-f]*' ORDER BY CASE WHEN id>?1 THEN 0 ELSE 1 END, id LIMIT ?2").map_err(db_error)?;
        let mapped = stmt
            .query_map(params![after, PAGE], |r| Ok(Entry { id: r.get(0)? }))
            .map_err(db_error)?;
        mapped
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(db_error)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;
    #[test]
    fn legacy_sqlite_reopen_capacity_and_fair_wrap() {
        let dir = std::env::temp_dir().join(format!("spider-wallet-queue-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let path = dir.join("gateway.sqlite3");
        {
            let mut q = Queue::open(&path).unwrap();
            for i in 1..=MAX_ROWS {
                assert!(matches!(
                    q.record(&format!("{i:064x}"), b"signed"),
                    Ok(Record::New)
                ));
            }
            assert!(matches!(
                q.record(&format!("{:064x}", 1), b"duplicate"),
                Ok(Record::Existing)
            ));
            assert!(matches!(
                q.record(&format!("{:064x}", 257), b"extra"),
                Ok(Record::Full)
            ));
        }
        let mut q = Queue::open(&path).unwrap();
        let mut cursor = String::new();
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..16 {
            let rows = q.page(&cursor).unwrap();
            assert_eq!(rows.len(), 16);
            for e in rows {
                assert_eq!(q.body(&e.id).unwrap().unwrap(), b"signed".to_vec());
                cursor = e.id.clone();
                assert!(seen.insert(e.id));
            }
        }
        assert_eq!(seen.len(), 256);
        assert_eq!(q.page(&cursor).unwrap()[0].id, format!("{:064x}", 1));
        q.remove(&format!("{:064x}", 1)).unwrap();
        assert!(q
            .page("")
            .unwrap()
            .iter()
            .all(|e| e.id != format!("{:064x}", 1)));
        drop(q);
        fs::remove_dir_all(dir).unwrap();
    }
}
