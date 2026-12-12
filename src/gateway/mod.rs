//! Native loopback gateway foundation. Neither a consensus engine nor a signer.
mod http;
pub mod identity;
pub mod wallet;
mod wallet_queue;

use std::{
    collections::VecDeque,
    fs::File,
    io::{self, Read},
    path::Path,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

pub(crate) fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub struct Token(String);
impl Token {
    pub fn load(path: &Path) -> io::Result<Self> {
        let meta = std::fs::symlink_metadata(path)?;
        if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > 128 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid token file",
            ));
        }
        let file = File::open(path)?;
        let opened = file.metadata()?;
        if !opened.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid token file",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if opened.mode() & 0o077 != 0
                || meta.ino() != opened.ino()
                || meta.dev() != opened.dev()
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "token file must be private (chmod 600)",
                ));
            }
        }
        let mut raw = String::new();
        file.take(129).read_to_string(&mut raw)?;
        if raw.len() > 128 || !lower_hex(raw.trim(), 64) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected 64 lowercase hex gateway token",
            ));
        }
        Ok(Self(format!("Bearer {}", raw.trim())))
    }

    fn matches(&self, supplied: &str) -> bool {
        bool::from(self.0.as_bytes().ct_eq(supplied.as_bytes()))
    }
}

struct RateWindow {
    entries: VecDeque<Instant>,
    limit: usize,
    period: Duration,
}
impl RateWindow {
    fn new(limit: usize, period: Duration) -> Self {
        Self {
            entries: VecDeque::new(),
            limit,
            period,
        }
    }
    fn admit(&mut self, now: Instant) -> bool {
        while self
            .entries
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= self.period)
        {
            self.entries.pop_front();
        }
        if self.entries.len() >= self.limit {
            return false;
        }
        self.entries.push_back(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn window_expires_at_boundary() {
        let t = Instant::now();
        let mut w = RateWindow::new(2, Duration::from_secs(1));
        assert!(w.admit(t));
        assert!(w.admit(t));
        assert!(!w.admit(t + Duration::from_millis(999)));
        assert!(w.admit(t + Duration::from_secs(1)));
    }
}

#[cfg(all(test, unix))]
mod token_tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{symlink, PermissionsExt},
        sync::atomic::{AtomicUsize, Ordering},
    };
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    #[test]
    fn private_regular_token_only() {
        let dir = std::env::temp_dir().join(format!(
            "spider-native-token-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("token");
        fs::write(&path, format!("{}\n", "a".repeat(64))).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let token = Token::load(&path).unwrap();
        assert!(token.matches(&format!("Bearer {}", "a".repeat(64))));
        assert!(!token.matches(&format!("Bearer {}", "b".repeat(64))));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Token::load(&path).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.join("link");
        symlink(&path, &link).unwrap();
        assert!(Token::load(&link).is_err());
        fs::write(&path, "A".repeat(64)).unwrap();
        assert!(Token::load(&path).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}

/// Read-only local operational probes. Does not certify remote state independently.
pub fn local_status_rpc(port: u16, path: &str) -> Result<serde_json::Value, String> {
    if port == 0
        || !(path == "/v1/status"
            || path
                .strip_prefix("/v1/blocks/")
                .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())))
    {
        return Err("unsupported local status route".into());
    }
    let req = http::Request {
        method: "GET".into(),
        path: path.into(),
        authorization: String::new(),
        body: Vec::new(),
    };
    let (status, body) =
        http::upstream(port, &req, 4 * 1024 * 1024).map_err(|e| e.1.to_string())?;
    if status != 200 {
        return Err(format!("local RPC HTTP {status}"));
    }
    serde_json::from_slice(&body).map_err(|_| "invalid local RPC JSON".into())
}
