//! V3 proof-verification foundation. Not a signer or a live consensus protocol.
//! A fresh validator-set domain is mandatory; V2 evidence cannot be reused.
use crate::{
    bft_phase2::{Ballot, Phase2Quorum},
    codec,
    consensus::{ValidatorSet, VoteStep, MAX_VOTE_ROUND},
    crypto,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const DOMAIN_PREFIX: &str = "spider-m01-v3-rehearsal-";
const MAX_QC_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidRound {
    pub round: u32,
    pub block_hash: String,
    pub prevotes: Phase2Quorum,
}

impl ValidRound {
    pub fn verify(&self, set: &ValidatorSet, height: u64, target_round: u32) -> Result<(), String> {
        if self.round >= target_round || self.prevotes.votes.len() > set.members.len() {
            return Err("invalid valid-round scope".into());
        }
        self.prevotes
            .verify(
                set,
                height,
                self.round,
                VoteStep::Prevote,
                &Ballot::Block(self.block_hash.clone()),
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoundReport {
    pub height: u64,
    pub target_round: u32,
    pub signer: String,
    pub valid: Option<ValidRound>,
    pub signature: String,
}

impl RoundReport {
    /// Sign only after the future V3 durable signer has closed the earlier slot.
    /// This module deliberately does not expose a report-signing operation.
    pub fn signing_bytes(&self, set: &ValidatorSet) -> Result<Vec<u8>, String> {
        if !set.chain_id.starts_with(DOMAIN_PREFIX)
            || self.height == 0
            || self.target_round == 0
            || self.target_round > MAX_VOTE_ROUND
            || set.voting_power(&self.signer).is_none()
        {
            return Err("invalid V3 report domain or slot".into());
        }
        set.ensure_valid().map_err(|e| e.to_string())?;
        let mut bytes = b"SPIDER/M01/V3/ROUND-REPORT/V1\0".to_vec();
        codec::push_str(&mut bytes, &set.chain_id);
        codec::push_str(&mut bytes, &set.genesis_hash);
        codec::push_str(&mut bytes, &set.hash());
        codec::push_u64(&mut bytes, self.height);
        codec::push_u64(&mut bytes, u64::from(self.target_round));
        codec::push_str(&mut bytes, &self.signer);
        match &self.valid {
            None => codec::push_u8(&mut bytes, 0),
            Some(valid) => {
                valid.verify(set, self.height, self.target_round)?;
                let qc = serde_json::to_vec(valid).map_err(|e| e.to_string())?;
                if qc.len() > MAX_QC_BYTES {
                    return Err("V3 QC too large".into());
                }
                codec::push_u8(&mut bytes, 1);
                codec::push_bytes(&mut bytes, &codec::hash(&qc));
            }
        }
        Ok(bytes)
    }

    pub fn verify(&self, set: &ValidatorSet) -> Result<u64, String> {
        let bytes = self.signing_bytes(set)?;
        if self.signature.len() != 128
            || !self
                .signature
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err("noncanonical V3 report signature".into());
        }
        let key: [u8; 32] = hex::decode(&self.signer)
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "invalid V3 key")?;
        let signature: [u8; 64] = hex::decode(&self.signature)
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "invalid V3 signature")?;
        if !crypto::verify(&key, &bytes, &signature) {
            return Err("bad V3 report signature".into());
        }
        set.voting_power(&self.signer)
            .ok_or_else(|| "unknown V3 signer".into())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoundCertificate {
    pub reports: Vec<RoundReport>,
}

impl RoundCertificate {
    /// Validate a quorum and select its highest authenticated prior prevote QC.
    /// A certificate is not a lock-release instruction; the persistent signer
    /// must independently compare the selected QC with its own durable lock.
    pub fn highest(
        &self,
        set: &ValidatorSet,
        height: u64,
        round: u32,
    ) -> Result<Option<ValidRound>, String> {
        if self.reports.is_empty() || self.reports.len() > set.members.len() {
            return Err("V3 report count".into());
        }
        let mut seen = BTreeSet::new();
        let mut power = 0u128;
        let mut best: Option<ValidRound> = None;
        let mut known = BTreeMap::new();
        for report in &self.reports {
            if report.height != height
                || report.target_round != round
                || !seen.insert(&report.signer)
            {
                return Err("duplicate or wrong-slot V3 report".into());
            }
            power += u128::from(report.verify(set)?);
            if let Some(qc) = &report.valid {
                if let Some(old) = known.insert(qc.round, qc.block_hash.as_str()) {
                    if old != qc.block_hash.as_str() {
                        return Err("conflicting V3 QCs at same round".into());
                    }
                }
                match &best {
                    Some(old) if old.round == qc.round && old.block_hash != qc.block_hash => {
                        return Err("conflicting highest V3 QC".into())
                    }
                    Some(old) if old.round >= qc.round => (),
                    _ => best = Some(qc.clone()),
                }
            }
        }
        if power * 3 <= set.total_power() * 2 {
            return Err("V3 report quorum missing".into());
        }
        Ok(best)
    }

    /// Only verifies eligibility. Does not sign, persist, unlock or finalize.
    pub fn check_value(
        &self,
        set: &ValidatorSet,
        height: u64,
        round: u32,
        value: &str,
        lock: Option<(u32, &str)>,
    ) -> Result<(), String> {
        if value.len() != 64
            || !value
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err("invalid V3 block hash".into());
        }
        let highest = self.highest(set, height, round)?;
        if highest.as_ref().is_some_and(|qc| qc.block_hash != value) {
            return Err("proposal disregards highest V3 QC".into());
        }
        if let Some((locked_round, locked_value)) = lock {
            if locked_round >= round
                || (locked_value != value
                    && highest.as_ref().is_none_or(|qc| qc.round <= locked_round))
            {
                return Err("proposal conflicts with durable lock".into());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{bft_phase2::Phase2VoteGuard, consensus::Validator};
    use ed25519_dalek::SigningKey;
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };

    fn report(set: &ValidatorSet, key: &SigningKey, valid: Option<ValidRound>) -> RoundReport {
        let mut report = RoundReport {
            height: 1,
            target_round: 3,
            signer: hex::encode(key.verifying_key().to_bytes()),
            valid,
            signature: String::new(),
        };
        report.signature = hex::encode(crypto::sign(key, &report.signing_bytes(set).unwrap()));
        report
    }

    #[test]
    fn block15_v3_highest_qc_and_split_vote_proof_boundary() {
        let keys: Vec<_> = (1u8..=4)
            .map(|i| SigningKey::from_bytes(&[i; 32]))
            .collect();
        let set = ValidatorSet::new(
            format!("{DOMAIN_PREFIX}fixture"),
            "aa".repeat(32),
            keys.iter()
                .map(|key| Validator {
                    public_key: hex::encode(key.verifying_key().to_bytes()),
                    power: 1,
                })
                .collect(),
        )
        .unwrap();
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("m01-v3-{}-{stamp}", std::process::id()));
        fs::create_dir(&root).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root.clone());
        let guard = Phase2VoteGuard::open(root.join("votes")).unwrap();
        let a = "11".repeat(32);
        let b = "22".repeat(32);
        for (i, key) in keys.iter().enumerate() {
            let value = if i < 2 { &a } else { &b };
            guard
                .prevote(&set, key, 1, 0, Ballot::Block(value.clone()))
                .unwrap();
        }
        let empty = RoundCertificate {
            reports: keys[..3].iter().map(|k| report(&set, k, None)).collect(),
        };
        assert!(empty.check_value(&set, 1, 3, &a, None).is_ok());
        assert!(empty.check_value(&set, 1, 3, &a, Some((0, &b))).is_err());
        let qc = ValidRound {
            round: 2,
            block_hash: a.clone(),
            prevotes: Phase2Quorum {
                votes: keys[..3]
                    .iter()
                    .map(|key| {
                        guard
                            .prevote(&set, key, 1, 2, Ballot::Block(a.clone()))
                            .unwrap()
                    })
                    .collect(),
            },
        };
        let cert = RoundCertificate {
            reports: vec![
                report(&set, &keys[0], Some(qc)),
                report(&set, &keys[1], None),
                report(&set, &keys[2], None),
            ],
        };
        assert!(cert.check_value(&set, 1, 3, &a, Some((1, &b))).is_ok());
        assert!(cert.check_value(&set, 1, 3, &a, Some((2, &b))).is_err());
        assert!(cert.check_value(&set, 1, 3, &b, None).is_err());
        let mut bad = cert.clone();
        bad.reports[2] = bad.reports[1].clone();
        assert!(bad.highest(&set, 1, 3).is_err());
        let mut bad = cert.clone();
        bad.reports[0].valid = None;
        assert!(bad.highest(&set, 1, 3).is_err());
        let mut old = set.clone();
        old.chain_id = "spider-devnet-1".into();
        assert!(cert.highest(&old, 1, 3).is_err());
    }
}
