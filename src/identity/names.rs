//! Public names are consensus state, never a server-issued username or payment address.
use super::Error;
use serde::{Deserialize, Serialize};
pub const MAX_NAMES_PER_ID: usize = 8;
/// Research limit in blocks, not time. First claim is immediate.
pub const RENAME_INTERVAL: u64 = 100;
pub const MAX_SEARCH_RESULTS: usize = 50;
const RESERVED: &[&str] = &[
    "admin",
    "api",
    "root",
    "wallet",
    "support",
    "spyder",
    "spider",
    "system",
    "security",
    "official",
    "messenger",
    "vault",
    "network",
    "status",
    "www",
    "dns",
    "postmaster",
];
fn label_chars(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
pub fn validate_name(s: &str) -> Result<(), Error> {
    if !(3..=32).contains(&s.len())
        || !label_chars(s)
        || s.starts_with('-')
        || s.ends_with('-')
        || RESERVED.contains(&s)
        || s.starts_with("xn--")
    {
        return Err(Error::InvalidName);
    }
    Ok(())
}
/// Only ASCII case folding; no Unicode confusables or DNS interpretation.
pub fn normalize(query: &str) -> Result<String, Error> {
    if query.len() > 64 || !query.is_ascii() {
        return Err(Error::InvalidName);
    }
    let lower = query.trim().to_ascii_lowercase();
    let label = lower.strip_suffix(".spyder").unwrap_or(&lower);
    validate_name(label)?;
    Ok(label.into())
}
pub fn normalize_prefix(query: &str) -> Result<String, Error> {
    if query.len() > 64 || !query.is_ascii() {
        return Err(Error::InvalidName);
    }
    let lower = query.trim().to_ascii_lowercase();
    let label = lower.strip_suffix(".spyder").unwrap_or(&lower);
    if !(2..=32).contains(&label.len()) || !label_chars(label) || label.starts_with('-') {
        return Err(Error::InvalidName);
    }
    Ok(label.into())
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NameRecord {
    pub identity_id: String,
    pub claimed_at: u64,
    pub retired_at: Option<u64>,
}
impl NameRecord {
    pub fn is_active(&self) -> bool {
        self.retired_at.is_none()
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NameMatch {
    pub name: String,
    pub record: NameRecord,
}
