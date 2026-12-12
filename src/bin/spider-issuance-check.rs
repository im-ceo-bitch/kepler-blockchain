//! Independent native checks of an OFFLINE issuance candidate. Never starts a node.
use serde::{Deserialize, Serialize};
use spider_chain::{
    address, codec,
    consensus::{Validator, ValidatorSet},
    crypto,
    finality_gate::FinalityEvidence,
    ledger::{Account, Asset, Genesis, Ledger, PRIVATE_SPD_PREFIX},
    monetary_journal::MonetaryJournal,
    monetary_policy as mp,
    monetary_replay::{MonetaryReplay, ReplayCheckpoint},
    SPD, SPD_DECIMALS,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fs,
    io::{Read, Write},
};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Allocation {
    public_key: String,
    amount_atomic: u64,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Spec {
    timestamp_ms: u64,
    total_supply_atomic: u64,
    owner_public_key: String,
    treasury_public_key: String,
    allocations: Vec<Allocation>,
    validator_public_keys: Vec<String>,
}
#[derive(Deserialize, Serialize)]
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
/// Construct the same public offline candidate as the independent Python oracle.
/// No signing key, node startup, live balance or issuance authority is accepted.
fn prepare_candidate(s: Spec, mainnet: bool) -> Result<Candidate, Box<dyn Error>> {
    if s.timestamp_ms == 0
        || s.total_supply_atomic == 0
        || s.owner_public_key == s.treasury_public_key
        || s.allocations.is_empty()
        || s.allocations.len() > 1024
        || s.validator_public_keys.len() != 4
    {
        return Err("invalid offline issuance spec".into());
    }
    key(&s.owner_public_key)?;
    key(&s.treasury_public_key)?;
    let mut signers = BTreeSet::from([s.owner_public_key.clone()]);
    let mut allocations = BTreeSet::new();
    let mut accounts = BTreeMap::new();
    let mut sum = 0u64;
    for a in &s.allocations {
        let pk = key(&a.public_key)?;
        if a.amount_atomic == 0
            || !allocations.insert(a.public_key.clone())
            || accounts
                .insert(
                    address::from_public_key(&pk),
                    Account {
                        nonce: 0,
                        balances: BTreeMap::from([(SPD.into(), a.amount_atomic)]),
                    },
                )
                .is_some()
        {
            return Err("zero or duplicate allocation".into());
        }
        sum = sum.checked_add(a.amount_atomic).ok_or("supply overflow")?;
        signers.insert(a.public_key.clone());
    }
    if sum != s.total_supply_atomic || !allocations.contains(&s.treasury_public_key) {
        return Err("allocation/supply mismatch".into());
    }
    let mut members = Vec::new();
    for v in &s.validator_public_keys {
        key(v)?;
        if !signers.insert(v.clone()) {
            return Err("duplicate validator or custody overlap".into());
        }
        members.push(Validator {
            public_key: v.clone(),
            power: 1,
        });
    }
    if mainnet
        && (sum != mp::GENESIS_SUPPLY
            || s.allocations.len() != 6
            || s.allocations
                .iter()
                .enumerate()
                .any(|(i, a)| a.amount_atomic != mp::allocation_amount(i))
            || s.allocations[1].public_key != s.treasury_public_key)
    {
        return Err("M-01 allocation mismatch".into());
    }
    let mut genesis = Genesis {
        chain_id: "offline-construction".into(),
        timestamp_ms: s.timestamp_ms,
        assets: vec![Asset {
            id: SPD.into(),
            decimals: SPD_DECIMALS,
            initial_supply: sum,
        }],
        accounts,
    };
    let root = Ledger::from_genesis(genesis.clone())?.state_root();
    genesis.chain_id = if mainnet {
        spider_chain::ledger::mainnet_chain_id(s.timestamp_ms, &root)
    } else {
        spider_chain::ledger::private_spd_chain_id(s.timestamp_ms, &root)
    };
    let ledger = Ledger::from_genesis(genesis.clone())?;
    let validators = ValidatorSet::new(
        genesis.chain_id.clone(),
        ledger.genesis_hash.clone(),
        members,
    )?;
    let set_hash = validators.hash();
    let mut message = if mainnet {
        b"SPIDER/MAINNET/M01/ISSUANCE-CANDIDATE/V1\0".to_vec()
    } else {
        b"SPIDER/PRIVATE-SPD/ISSUANCE-CANDIDATE/V1\0".to_vec()
    };
    for v in [
        &genesis.chain_id,
        &ledger.genesis_hash,
        &set_hash,
        &s.owner_public_key,
        &s.treasury_public_key,
    ] {
        codec::push_str(&mut message, v);
    }
    if mainnet {
        for a in &s.allocations {
            codec::push_str(&mut message, &a.public_key);
        }
    }
    Ok(Candidate {
        status: if mainnet {
            "MAINNET_POLICY_CANDIDATE_NOT_ACTIVATED"
        } else {
            "OFFLINE_CANDIDATE_NO_LIVE_ISSUANCE"
        }
        .into(),
        spec: s,
        genesis,
        genesis_hash: ledger.genesis_hash,
        genesis_state_root: root,
        validators,
        validator_set_hash: set_hash,
        proof_message_hex: hex::encode(message),
        required_signers: signers.into_iter().collect(),
    })
}
fn write_candidate(path: &str, c: &Candidate) -> Result<(), Box<dyn Error>> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let bytes = serde_json::to_vec_pretty(c)?;
    let mut file = opts.open(path)?;
    file.write_all(&bytes)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}
fn prepare_command(args: &[String]) -> Result<(), Box<dyn Error>> {
    let mut spec = None;
    let mut out = None;
    let mut mainnet = false;
    let mut args = args.iter();
    while let Some(a) = args.next() {
        match a.as_str() {
            "--spec" if spec.is_none() => spec = Some(args.next().ok_or("missing spec path")?),
            "--out" if out.is_none() => out = Some(args.next().ok_or("missing output path")?),
            "--mainnet" if !mainnet => mainnet = true,
            _ => {
                return Err(
                    "usage: spider-issuance-check prepare --spec SPEC --out NEW_FILE [--mainnet]"
                        .into(),
                )
            }
        }
    }
    let c = prepare_candidate(
        serde_json::from_slice(&read(spec.ok_or("--spec required")?)?)?,
        mainnet,
    )?;
    write_candidate(out.ok_or("--out required")?, &c)?;
    println!(
        "{}",
        serde_json::json!({"status":c.status,"chain_id":c.genesis.chain_id,"genesis_hash":c.genesis_hash,"required_signers":c.required_signers,"live_issuance_authorized":false})
    );
    Ok(())
}

struct VerifiedMainnet {
    replay: MonetaryReplay,
    legacy_chain_id: String,
    genesis_ms: u64,
    roles: [String; 6],
    original_set: ValidatorSet,
    message: Vec<u8>,
}

fn check(
    c: Candidate,
    proofs: BTreeMap<String, String>,
) -> Result<Option<VerifiedMainnet>, Box<dyn Error>> {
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
        ledger.chain_id.clone(),
        s.timestamp_ms,
        roles.clone(),
        &c.validators,
        &message,
    )?;
    Ok(Some(VerifiedMainnet {
        replay,
        legacy_chain_id: ledger.chain_id,
        genesis_ms: s.timestamp_ms,
        roles,
        original_set: c.validators,
        message,
    }))
}
fn secured_wallet_view(
    mut secured: spider_chain::secured_replay::SecuredReplay,
    records: &[spider_chain::secured_replay::SecuredEvidence],
    bound: u64,
    expected: &ReplayCheckpoint,
    account: &str,
) -> Result<serde_json::Value, Box<dyn Error>> {
    if !address::validate(account) || account != account.to_ascii_lowercase() {
        return Err("invalid canonical wallet address".into());
    }
    let initial = secured.checkpoint();
    if initial.height != 0
        || records.len() > 1024
        || expected.height != records.len() as u64
        || expected.chain_id != initial.chain_id
        || expected.genesis_hash != initial.genesis_hash
        || bound < secured.state().money().timestamp_ms()
    {
        return Err("invalid secured history scope or bound".into());
    }
    for record in records {
        secured.commit(record, bound)?;
    }
    if &secured.checkpoint() != expected {
        return Err("secured wallet checkpoint mismatch".into());
    }
    let state = secured.state();
    let money = state.money();
    let mut bonded = 0u64;
    for member in &secured.validator_set().members {
        if address::from_public_key(&canonical_hex::<32>(&member.public_key)?) == account {
            bonded = state.bonded(&member.public_key);
            break;
        }
    }
    let available = money
        .balance(account)
        .checked_sub(money.locked(account))
        .and_then(|n| n.checked_sub(bonded))
        .ok_or("wallet lock invariant")?;
    Ok(serde_json::json!({
        "schema": 1, "status": "OFFLINE_SECURED_REHEARSAL_ONLY", "asset": "SPD", "decimals": 9,
        "checkpoint": expected, "timestamp_ms": money.timestamp_ms().to_string(), "address": account,
        "balance_atomic": money.balance(account).to_string(), "vesting_locked_atomic": money.locked(account).to_string(),
        "bonded_atomic": bonded.to_string(), "model_available_atomic": available.to_string(),
        "nonce": money.nonce(account).to_string(), "issued_atomic": money.issued().to_string(),
        "unpaid_reward_pool_atomic": money.reward_pool().to_string(),
        "max_supply_atomic": mp::MAX_SUPPLY.to_string(), "live_issuance_authorized": false,
        "transfer_enabled": false, "live_balance_available": false
    }))
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).is_some_and(|v| v == "prepare") {
        return prepare_command(&args[2..]);
    }
    if !(3..=9).contains(&args.len()) {
        return Err("usage: spider-issuance-check <candidate.json> <proofs.json> [--describe-rehearsal | <evidence.json> <trusted-max-ms> <trusted-checkpoint.json> | --verify-equivocation <two-votes.json> | --verify-journal <directory> <trusted-max-ms> <trusted-checkpoint.json> | --import-journal <new-directory> <evidence.json> <trusted-max-ms> <trusted-checkpoint.json> | --secured-wallet-view <draft-policy.json> <secured-evidence.json> <trusted-max-ms> <trusted-checkpoint.json> <address>]".into());
    }
    let replay = check(
        serde_json::from_slice(&read(&args[1])?)?,
        serde_json::from_slice(&read(&args[2])?)?,
    )?;
    if args.len() == 3 {
        return Ok(());
    }
    let verified = replay.ok_or("M-01 candidate required for rehearsal")?;
    if args.len() == 9 && args[3] == "--secured-wallet-view" {
        use spider_chain::secured_replay::{SecuredEvidence, SecuredReplay};
        use spider_chain::security_rehearsal::DraftPolicy;
        let policy: DraftPolicy = serde_json::from_slice(&read(&args[4])?)?;
        let records: Vec<SecuredEvidence> = serde_json::from_slice(&read(&args[5])?)?;
        let bound: u64 = args[6].parse()?;
        let expected: ReplayCheckpoint = serde_json::from_slice(&read(&args[7])?)?;
        let account = &args[8];
        let secured = SecuredReplay::new(
            verified.legacy_chain_id,
            verified.genesis_ms,
            verified.roles,
            &verified.original_set,
            &verified.message,
            policy,
        )?;
        let view = secured_wallet_view(secured, &records, bound, &expected, account)?;
        println!("{view}");
        return Ok(());
    }
    let mut replay = verified.replay;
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

#[cfg(test)]
mod wallet_tests {
    use super::*;
    use spider_chain::{
        consensus::Validator,
        ledger::{mainnet_chain_id, Asset},
        secured_replay::SecuredReplay,
        security_rehearsal::DraftPolicy,
    };
    fn pk(i: u8) -> [u8; 32] {
        let mut seed = [i; 32];
        seed[0] = 123;
        ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes()
    }
    fn setup() -> (SecuredReplay, String) {
        let start = 1_800_000_000_000;
        let roles: [String; 6] =
            std::array::from_fn(|i| address::from_public_key(&pk(i as u8 + 1)));
        let accounts = roles
            .iter()
            .enumerate()
            .map(|(i, addr)| {
                (
                    addr.clone(),
                    Account {
                        nonce: 0,
                        balances: BTreeMap::from([(SPD.to_string(), mp::allocation_amount(i))]),
                    },
                )
            })
            .collect();
        let mut g = Genesis {
            chain_id: "unit-test".into(),
            timestamp_ms: start,
            assets: vec![Asset {
                id: SPD.into(),
                decimals: SPD_DECIMALS,
                initial_supply: mp::GENESIS_SUPPLY,
            }],
            accounts,
        };
        g.chain_id = mainnet_chain_id(
            start,
            &Ledger::from_genesis(g.clone()).unwrap().state_root(),
        );
        let ledger = Ledger::from_genesis(g).unwrap();
        let members = (11..15)
            .map(|i| Validator {
                public_key: hex::encode(pk(i)),
                power: 1,
            })
            .collect();
        let set = ValidatorSet::new(ledger.chain_id.clone(), ledger.genesis_hash, members).unwrap();
        let policy = DraftPolicy {
            minimum_bond: 1,
            unbond_blocks: 3,
            slash_bps: 100,
            treasury_threshold: 2,
            treasury_signers: (21..24).map(|i| hex::encode(pk(i))).collect(),
        };
        let founder = roles[3].clone();
        (
            SecuredReplay::new(
                ledger.chain_id,
                start,
                roles,
                &set,
                b"wallet-view unit test only",
                policy,
            )
            .unwrap(),
            founder,
        )
    }
    #[test]
    fn secured_wallet_genesis_is_locked_and_never_live() {
        let (model, founder) = setup();
        let pin = model.checkpoint();
        let bound = model.state().money().timestamp_ms();
        let view = secured_wallet_view(model.clone(), &[], bound, &pin, &founder).unwrap();
        assert_eq!(view["balance_atomic"], mp::allocation_amount(3).to_string());
        assert_eq!(
            view["vesting_locked_atomic"],
            mp::allocation_amount(3).to_string()
        );
        assert_eq!(view["model_available_atomic"], "0");
        assert_eq!(view["live_balance_available"], false);
        assert_eq!(view["transfer_enabled"], false);
        let absent = address::from_public_key(&pk(35));
        assert_eq!(
            secured_wallet_view(model, &[], bound, &pin, &absent).unwrap()["balance_atomic"],
            "0"
        );
    }
    #[test]
    fn secured_wallet_rejects_wrong_pin_bound_and_address() {
        let (model, founder) = setup();
        let pin = model.checkpoint();
        let bound = model.state().money().timestamp_ms();
        let mut wrong = pin.clone();
        wrong.state_root = "00".repeat(32);
        assert!(secured_wallet_view(model.clone(), &[], bound, &wrong, &founder).is_err());
        wrong = pin.clone();
        wrong.height = 1;
        assert!(secured_wallet_view(model.clone(), &[], bound, &wrong, &founder).is_err());
        assert!(secured_wallet_view(model.clone(), &[], bound - 1, &pin, &founder).is_err());
        assert!(secured_wallet_view(model, &[], bound, &pin, "spider1invalid").is_err());
    }
}

#[cfg(test)]
mod native_prepare_tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    fn fixture(mainnet: bool) -> (Spec, BTreeMap<String, SigningKey>) {
        let keys: Vec<_> = (1..=11u8)
            .map(|i| {
                let mut seed = [i; 32];
                seed[0] = 123;
                SigningKey::from_bytes(&seed)
            })
            .collect();
        let public: Vec<_> = keys
            .iter()
            .map(|k| hex::encode(k.verifying_key().to_bytes()))
            .collect();
        let amounts = if mainnet {
            (0..6).map(mp::allocation_amount).collect::<Vec<_>>()
        } else {
            vec![1000000000, 1]
        };
        let allocations = amounts
            .iter()
            .enumerate()
            .map(|(i, a)| Allocation {
                public_key: public[i + 1].clone(),
                amount_atomic: *a,
            })
            .collect();
        let spec = Spec {
            timestamp_ms: 1800000000000,
            total_supply_atomic: amounts.iter().sum(),
            owner_public_key: public[0].clone(),
            treasury_public_key: public[if mainnet { 2 } else { 1 }].clone(),
            allocations,
            validator_public_keys: public[7..11].to_vec(),
        };
        (spec, public.into_iter().zip(keys).collect())
    }
    #[test]
    fn native_prepare_matches_independent_python_and_checks_possession() {
        for mainnet in [false, true] {
            let (spec, keys) = fixture(mainnet);
            let oracle_input = serde_json::to_vec(&spec).unwrap();
            let c = prepare_candidate(spec, mainnet).unwrap();
            let mut child=Command::new("python3").current_dir(env!("CARGO_MANIFEST_DIR")).args(["-c","import json,sys; sys.path.insert(0,'testnet'); from private_spd import build; print(json.dumps(build(json.load(sys.stdin), mainnet=sys.argv[1]=='true')))",if mainnet {"true"} else {"false"}]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("Python reference oracle required for CI");
            child
                .stdin
                .take()
                .unwrap()
                .write_all(&oracle_input)
                .unwrap();
            let result = child.wait_with_output().unwrap();
            assert!(result.status.success());
            let expected: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
            assert_eq!(serde_json::to_value(&c).unwrap(), expected);
            let message = hex::decode(&c.proof_message_hex).unwrap();
            let proofs = c
                .required_signers
                .iter()
                .map(|pk| (pk.clone(), hex::encode(crypto::sign(&keys[pk], &message))))
                .collect();
            assert_eq!(check(c, proofs).unwrap().is_some(), mainnet);
        }
    }
    #[test]
    fn native_prepare_refuses_weak_duplicate_and_wrong_m01_allocation() {
        let (mut s, _) = fixture(false);
        s.owner_public_key = "00".repeat(32);
        assert!(prepare_candidate(s, false).is_err());
        let (mut s, _) = fixture(false);
        s.validator_public_keys[0] = s.owner_public_key.clone();
        assert!(prepare_candidate(s, false).is_err());
        let (mut s, _) = fixture(true);
        s.allocations.swap(0, 1);
        assert!(prepare_candidate(s, true).is_err());
    }
}
