//! Independent native checks of an OFFLINE issuance candidate. Never starts a node.
use serde::Deserialize;
use spider_chain::{
    address, codec,
    consensus::ValidatorSet,
    crypto,
    finality_gate::FinalityEvidence,
    ledger::{Account, Genesis, Ledger, PRIVATE_SPD_PREFIX},
    monetary_journal::MonetaryJournal,
    monetary_policy as mp,
    monetary_replay::{MonetaryReplay, ReplayCheckpoint},
    SPD, SPD_DECIMALS,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fs,
    io::Read,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Allocation {
    public_key: String,
    amount_atomic: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Spec {
    timestamp_ms: u64,
    total_supply_atomic: u64,
    owner_public_key: String,
    treasury_public_key: String,
    allocations: Vec<Allocation>,
    validator_public_keys: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Candidate {
    status: String,
    spec: Spec,
    genesis: Genesis,
    genesis_hash: String,
    genesis_state_root: String,
    validators: ValidatorSet,
    validator_set_hash: String,
    proof_message_hex: String,
    required_signers: Vec<String>,
}

fn canonical_hex<const N: usize>(value: &str) -> Result<[u8; N], Box<dyn Error>> {
    let bytes: [u8; N] = hex::decode(value)?
        .try_into()
        .map_err(|_| "bad hex length")?;
    if hex::encode(bytes) != value {
        return Err("noncanonical hex".into());
    }
    Ok(bytes)
}
fn key(value: &str) -> Result<[u8; 32], Box<dyn Error>> {
    let bytes = canonical_hex::<32>(value)?;
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&bytes)?;
    if vk.is_weak()
        || (0..=255u8).any(|b| {
            ed25519_dalek::SigningKey::from_bytes(&[b; 32])
                .verifying_key()
                .to_bytes()
                == bytes
        })
    {
        return Err("weak or known repeated-seed demo key".into());
    }
    Ok(bytes)
}
fn read(path: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    const CAP: u64 = 2 * 1024 * 1024;
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.len() > CAP {
        return Err("invalid or oversized file".into());
    }
    let file = fs::File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err("expected regular file".into());
    }
    let mut bytes = Vec::new();
    file.take(CAP + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > CAP {
        return Err("oversized file".into());
    }
    Ok(bytes)
}
fn check(
    c: Candidate,
    proofs: BTreeMap<String, String>,
) -> Result<Option<MonetaryReplay>, Box<dyn Error>> {
    let s = &c.spec;
    let mainnet = c.status == "MAINNET_POLICY_CANDIDATE_NOT_ACTIVATED";
    if (!mainnet && c.status != "OFFLINE_CANDIDATE_NO_LIVE_ISSUANCE")
        || !(if mainnet {
            c.genesis.chain_id.starts_with(mp::MAINNET_PREFIX)
        } else {
            c.genesis.chain_id.starts_with(PRIVATE_SPD_PREFIX)
        })
        || s.timestamp_ms != c.genesis.timestamp_ms
        || s.timestamp_ms == 0
        || s.total_supply_atomic == 0
        || s.owner_public_key == s.treasury_public_key
        || s.allocations.is_empty()
        || s.allocations.len() > 1024
        || s.validator_public_keys.len() != 4
    {
        return Err("invalid candidate scope or specification".into());
    }
    key(&s.owner_public_key)?;
    key(&s.treasury_public_key)?;
    let mut signers = BTreeSet::from([s.owner_public_key.clone()]);
    let mut allocations = BTreeSet::new();
    let mut accounts = BTreeMap::new();
    let mut sum = 0u64;
    for item in &s.allocations {
        let pk = key(&item.public_key)?;
        if item.amount_atomic == 0 || !allocations.insert(item.public_key.clone()) {
            return Err("zero or duplicate allocation".into());
        }
        if accounts
            .insert(
                address::from_public_key(&pk),
                Account {
                    nonce: 0,
                    balances: BTreeMap::from([(SPD.to_string(), item.amount_atomic)]),
                },
            )
            .is_some()
        {
            return Err("duplicate account address".into());
        }
        sum = sum
            .checked_add(item.amount_atomic)
            .ok_or("supply overflow")?;
        signers.insert(item.public_key.clone());
    }
    if sum != s.total_supply_atomic
        || !allocations.contains(&s.treasury_public_key)
        || accounts != c.genesis.accounts
        || c.genesis.assets.len() != 1
        || c.genesis.assets[0].id != SPD
        || c.genesis.assets[0].decimals != SPD_DECIMALS
        || c.genesis.assets[0].initial_supply != sum
    {
        return Err("allocation or supply mismatch".into());
    }
    let mut validators = BTreeSet::new();
    for v in &s.validator_public_keys {
        key(v)?;
        if !validators.insert(v.clone()) || !signers.insert(v.clone()) {
            return Err("duplicate validator or custody overlap".into());
        }
    }
    if mainnet
        && (s.total_supply_atomic != mp::GENESIS_SUPPLY
            || s.allocations.len() != 6
            || s.allocations
                .iter()
                .enumerate()
                .any(|(i, a)| a.amount_atomic != mp::allocation_amount(i))
            || s.allocations[1].public_key != s.treasury_public_key)
    {
        return Err("M-01 allocation mismatch".into());
    }
    let ledger = Ledger::from_genesis(c.genesis)?;
    c.validators.ensure_valid()?;
    if c.validators.members.len() != 4
        || c.validators
            .members
            .iter()
            .any(|v| v.power != 1 || !validators.contains(&v.public_key))
        || c.validators.chain_id != ledger.chain_id
        || c.validators.genesis_hash != ledger.genesis_hash
        || c.genesis_hash != ledger.genesis_hash
        || c.genesis_state_root != ledger.state_root()
        || c.validator_set_hash != c.validators.hash()
    {
        return Err("native genesis or validator commitment mismatch".into());
    }
    let mut message = if mainnet {
        b"SPIDER/MAINNET/M01/ISSUANCE-CANDIDATE/V1\0".to_vec()
    } else {
        b"SPIDER/PRIVATE-SPD/ISSUANCE-CANDIDATE/V1\0".to_vec()
    };
    for value in [
        &ledger.chain_id,
        &ledger.genesis_hash,
        &c.validator_set_hash,
        &s.owner_public_key,
        &s.treasury_public_key,
    ] {
        codec::push_str(&mut message, value);
    }
    if mainnet {
        for a in &s.allocations {
            codec::push_str(&mut message, &a.public_key);
        }
    }
    if c.proof_message_hex != hex::encode(&message)
        || c.required_signers != signers.iter().cloned().collect::<Vec<_>>()
        || proofs.keys().cloned().collect::<BTreeSet<_>>() != signers
    {
        return Err("proof message or signer list mismatch".into());
    }
    for (pk, sig) in proofs {
        if !crypto::verify(
            &canonical_hex::<32>(&pk)?,
            &message,
            &canonical_hex::<64>(&sig)?,
        ) {
            return Err("invalid strict Ed25519 possession proof".into());
        }
    }
    println!(
        "OFFLINE_CANDIDATE_VERIFIED genesis={} supply_atomic={} live_issuance_authorized=false",
        ledger.genesis_hash, sum
    );
    if !mainnet {
        return Ok(None);
    }
    let roles: Vec<String> = s
        .allocations
        .iter()
        .map(|a| {
            Ok(address::from_public_key(&canonical_hex::<32>(
                &a.public_key,
            )?))
        })
        .collect::<Result<_, Box<dyn Error>>>()?;
    let roles: [String; 6] = roles.try_into().map_err(|_| "wrong role count")?;
    let replay = MonetaryReplay::new(
        ledger.chain_id,
        s.timestamp_ms,
        roles,
        &c.validators,
        &message,
    )?;
    Ok(Some(replay))
}
fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().collect();
    if !matches!(args.len(), 3 | 4 | 5 | 6 | 7 | 8) {
        return Err("usage: spider-issuance-check <candidate.json> <proofs.json> [--describe-rehearsal | <evidence.json> <trusted-max-ms> <trusted-checkpoint.json> | --verify-equivocation <two-votes.json> | --verify-journal <directory> <trusted-max-ms> <trusted-checkpoint.json> | --import-journal <new-directory> <evidence.json> <trusted-max-ms> <trusted-checkpoint.json>]".into());
    }
    let replay = check(
        serde_json::from_slice(&read(&args[1])?)?,
        serde_json::from_slice(&read(&args[2])?)?,
    )?;
    if args.len() == 3 {
        return Ok(());
    }
    let mut replay = replay.ok_or("M-01 candidate required for rehearsal")?;
    if args.len() == 4 && args[3] == "--describe-rehearsal" {
        println!(
            "{}",
            serde_json::json!({"status":"OFFLINE_REHEARSAL_ONLY", "validators":replay.validator_set(), "state_root":replay.state().state_root(), "tip":replay.tip(), "checkpoint":replay.checkpoint(), "live_issuance_authorized":false})
        );
        return Ok(());
    }
    if args.len() == 5 && args[3] == "--verify-equivocation" {
        let [a, b]: [spider_chain::bft_phase2::Phase2Vote; 2] =
            serde_json::from_slice(&read(&args[4])?)?;
        let id = spider_chain::security_evidence::equivocation_id(replay.validator_set(), &a, &b)?;
        println!(
            "{}",
            serde_json::json!({"status":"OFFLINE_EQUIVOCATION_VERIFIED", "offence_id":id, "penalty_applied":false, "live_issuance_authorized":false})
        );
        return Ok(());
    }
    if args.len() == 7 && args[3] == "--verify-journal" {
        let bound = args[5].parse()?;
        let expected: ReplayCheckpoint = serde_json::from_slice(&read(&args[6])?)?;
        let journal =
            MonetaryJournal::open(std::path::Path::new(&args[4]), replay, bound, &expected)?;
        println!(
            "{}",
            serde_json::json!({"status":"OFFLINE_JOURNAL_VERIFIED", "checkpoint":journal.checkpoint()?, "live_issuance_authorized":false})
        );
        return Ok(());
    }
    if args.len() == 8 && args[3] == "--import-journal" {
        let bound = args[6].parse()?;
        let records: Vec<FinalityEvidence> = serde_json::from_slice(&read(&args[5])?)?;
        let expected: ReplayCheckpoint = serde_json::from_slice(&read(&args[7])?)?;
        // Prevalidate the entire import against the operator's external pin
        // before creating a new directory. Never overwrite an existing journal.
        let mut trial = replay.clone();
        trial.replay_checked(&records, bound, &expected)?;
        let path = std::path::Path::new(&args[4]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(path)?;
        }
        #[cfg(not(unix))]
        fs::create_dir(path)?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        fs::File::open(parent)?.sync_all()?;
        let genesis_pin = replay.checkpoint();
        let mut journal = MonetaryJournal::open(path, replay, bound, &genesis_pin)?;
        for record in &records {
            journal.commit(record, bound)?;
        }
        if journal.checkpoint()? != expected {
            return Err("journal import commitment mismatch".into());
        }
        drop(journal);
        // The import may leave a partial directory on I/O failure; do not reuse it.
        println!(
            "{}",
            serde_json::json!({"status":"OFFLINE_JOURNAL_IMPORTED", "checkpoint":expected, "live_issuance_authorized":false})
        );
        return Ok(());
    }
    if args.len() != 6 {
        return Err("invalid rehearsal arguments".into());
    }
    let records: Vec<FinalityEvidence> = serde_json::from_slice(&read(&args[3])?)?;
    if records.len() > 1024 {
        return Err("too many rehearsal records".into());
    }
    let trusted_max_ms: u64 = args[4].parse()?;
    let expected: ReplayCheckpoint = serde_json::from_slice(&read(&args[5])?)?;
    replay.replay_checked(&records, trusted_max_ms, &expected)?;
    println!(
        "{}",
        serde_json::json!({"status":"OFFLINE_REHEARSAL_ONLY", "height":replay.state().height(), "state_root":replay.state().state_root(), "tip":replay.tip(), "issued_atomic":replay.state().issued().to_string(), "reward_pool_atomic":replay.state().reward_pool().to_string(), "checkpoint":replay.checkpoint(), "live_issuance_authorized":false})
    );
    Ok(())
}
