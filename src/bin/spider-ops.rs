//! Native LOCALHOST Devnet operator and offline monetary inspector.
//! No Mainnet startup, remote signing, mint, or arbitrary private-key export.
#![forbid(unsafe_code)]
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use spider_chain::{
    address,
    block::{transaction_root, Block},
    consensus::{Validator, ValidatorSet},
    gateway::{local_status_rpc, Token},
    ledger::{Account, Asset, Genesis, Ledger},
    monetary_engine::{locked_amount, YEAR_MS},
    monetary_policy as mp, DEVNET_CHAIN_ID, SPD, SPD_DECIMALS, TEST_DOLLAR, TEST_DOLLAR_DECIMALS,
};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};
type Result<T> = std::result::Result<T, Box<dyn Error>>;
const COUNT: usize = 4;
const GENESIS_MS: u64 = 1_700_000_000_000;
const SUPPLY: u64 = 1_000_000 * 1_000_000_000;
const SCOPE: &str = "LOCALHOST ONLY; TEST ASSETS; NOT MAINNET OR PUBLIC TESTNET";
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Network {
    name: String,
    security_scope: String,
    chain_id: String,
    genesis_hash: String,
    validators: Vec<Validator>,
    faucet_address: String,
    recipient_address: String,
    gossip_ports: [u16; COUNT],
    wallet_ports: [u16; COUNT],
    tx_ports: [u16; COUNT],
    gateway_port: u16,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeConfig {
    genesis: Genesis,
    validators: ValidatorSet,
    key_hex: String,
    directory: PathBuf,
    listen: SocketAddr,
    peers: Vec<SocketAddr>,
    target_height: u64,
    timeout_ms: u64,
    duration_ms: u64,
    wallet_devnet_live: bool,
    tx_listen: SocketAddr,
    wallet_listen: SocketAddr,
}
fn local(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}
fn checked_path(path: &Path) -> Result<PathBuf> {
    let path = std::path::absolute(path)?;
    if path
        .components()
        .any(|p| matches!(p, std::path::Component::ParentDir))
    {
        return Err("parent traversal forbidden".into());
    }
    for p in path.ancestors() {
        match fs::symlink_metadata(p) {
            Ok(m) if m.file_type().is_symlink() => return Err("symlink in instance path".into()),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(path)
}
#[cfg(unix)]
fn private_dir(p: &Path, create: bool) -> Result<()> {
    if create {
        fs::DirBuilder::new().mode(0o700).create(p)?;
    }
    let m = fs::symlink_metadata(p)?;
    if !m.is_dir() || m.mode() & 0o077 != 0 {
        return Err("expected private directory (chmod 700)".into());
    }
    Ok(())
}
#[cfg(not(unix))]
fn private_dir(_: &Path, _: bool) -> Result<()> {
    Err("Unix private permissions required".into())
}
fn private_open(p: &Path, create: bool, append: bool) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    if create {
        opts.write(true).create_new(true);
    } else if append {
        opts.write(true).append(true).create(true);
    }
    #[cfg(unix)]
    {
        opts.mode(0o600);
    }
    let before = match fs::symlink_metadata(p) {
        Ok(m) => Some(m),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    if before.as_ref().is_some_and(|m| !m.is_file()) {
        return Err("expected regular file; symlinks forbidden".into());
    }
    let f = opts.open(p)?;
    let m = f.metadata()?;
    #[cfg(unix)]
    {
        if !m.is_file()
            || m.mode() & 0o077 != 0
            || m.nlink() != 1
            || before
                .as_ref()
                .is_some_and(|b| b.ino() != m.ino() || b.dev() != m.dev())
        {
            return Err("expected private unlinked regular file (chmod 600)".into());
        }
    }
    Ok(f)
}
fn write_new(p: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = private_open(p, true, false)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}
fn dump(p: &Path, value: &impl Serialize) -> Result<()> {
    let mut b = serde_json::to_vec_pretty(value)?;
    b.push(b'\n');
    write_new(p, &b)
}
fn read(p: &Path) -> Result<Vec<u8>> {
    let f = private_open(p, false, false)?;
    if f.metadata()?.len() > 4 * 1024 * 1024 {
        return Err("oversized private file".into());
    }
    let mut b = Vec::new();
    f.take(4 * 1024 * 1024 + 1).read_to_end(&mut b)?;
    if b.len() > 4 * 1024 * 1024 {
        return Err("oversized private file".into());
    }
    Ok(b)
}
fn load<T: serde::de::DeserializeOwned>(p: &Path) -> Result<T> {
    Ok(serde_json::from_slice(&read(p)?)?)
}
fn random() -> Result<[u8; 32]> {
    let mut b = [0; 32];
    getrandom::getrandom(&mut b).map_err(|_| "OS randomness unavailable")?;
    Ok(b)
}
fn new_key() -> Result<SigningKey> {
    Ok(SigningKey::from_bytes(&random()?))
}
fn decode_key(s: &str) -> Result<SigningKey> {
    let b: [u8; 32] = hex::decode(s)?
        .try_into()
        .map_err(|_| "invalid seed length")?;
    if hex::encode(b) != s {
        return Err("noncanonical seed".into());
    }
    Ok(SigningKey::from_bytes(&b))
}
fn pubkey(k: &SigningKey) -> String {
    hex::encode(k.verifying_key().to_bytes())
}
fn addr(k: &SigningKey) -> String {
    address::from_public_key(&k.verifying_key().to_bytes())
}
fn initialize(dir: &Path, base: u16) -> Result<Network> {
    if !(1024..=65490).contains(&base) {
        return Err("base port outside 1024..65490".into());
    }
    let dir = checked_path(dir)?;
    private_dir(&dir, true)?;
    let private = dir.join("private");
    private_dir(&private, true)?;
    private_dir(&dir.join("data"), true)?;
    private_dir(&dir.join("logs"), true)?;
    let keys = (0..COUNT).map(|_| new_key()).collect::<Result<Vec<_>>>()?;
    let faucet = new_key()?;
    let recipient = new_key()?;
    let genesis = Genesis {
        chain_id: DEVNET_CHAIN_ID.into(),
        timestamp_ms: GENESIS_MS,
        assets: vec![
            Asset {
                id: SPD.into(),
                decimals: SPD_DECIMALS,
                initial_supply: SUPPLY,
            },
            Asset {
                id: TEST_DOLLAR.into(),
                decimals: TEST_DOLLAR_DECIMALS,
                initial_supply: 0,
            },
        ],
        accounts: BTreeMap::from([
            (
                addr(&faucet),
                Account {
                    nonce: 0,
                    balances: BTreeMap::from([(SPD.into(), SUPPLY)]),
                },
            ),
            (addr(&recipient), Account::default()),
        ]),
    };
    let ledger = Ledger::from_genesis(genesis.clone())?;
    let validators = ValidatorSet::new(
        DEVNET_CHAIN_ID.into(),
        ledger.genesis_hash.clone(),
        keys.iter()
            .map(|k| Validator {
                public_key: pubkey(k),
                power: 1,
            })
            .collect(),
    )?;
    let network = Network {
        name: "Spider independent-process local BFT research testnet".into(),
        security_scope: SCOPE.into(),
        chain_id: DEVNET_CHAIN_ID.into(),
        genesis_hash: ledger.genesis_hash,
        validators: validators.members.clone(),
        faucet_address: addr(&faucet),
        recipient_address: addr(&recipient),
        gossip_ports: std::array::from_fn(|i| base + i as u16),
        wallet_ports: std::array::from_fn(|i| base + 20 + i as u16),
        tx_ports: std::array::from_fn(|i| base + 10 + i as u16),
        gateway_port: base + 40,
    };
    for (name, k) in [("faucet", &faucet), ("recipient", &recipient)] {
        write_new(
            &private.join(format!("{name}.seed")),
            format!("{}\n", hex::encode(k.to_bytes())).as_bytes(),
        )?;
    }
    write_new(
        &private.join("gateway.token"),
        format!("{}\n", hex::encode(random()?)).as_bytes(),
    )?;
    for (i, k) in keys.iter().enumerate() {
        let cfg = NodeConfig {
            genesis: genesis.clone(),
            validators: validators.clone(),
            key_hex: hex::encode(k.to_bytes()),
            directory: dir.join("data").join(format!("validator-{i}")),
            listen: local(network.gossip_ports[i]),
            peers: network
                .gossip_ports
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, p)| local(*p))
                .collect(),
            target_height: 10,
            timeout_ms: 1500,
            duration_ms: 30000,
            wallet_devnet_live: true,
            tx_listen: local(network.tx_ports[i]),
            wallet_listen: local(network.wallet_ports[i]),
        };
        dump(&private.join(format!("validator-{i}.json")), &cfg)?;
    }
    dump(&dir.join("network.json"), &network)?;
    check(&dir)
}
fn check(dir: &Path) -> Result<Network> {
    let dir = checked_path(dir)?;
    private_dir(&dir, false)?;
    let private = dir.join("private");
    private_dir(&private, false)?;
    private_dir(&dir.join("logs"), false)?;
    private_dir(&dir.join("data"), false)?;
    let n: Network = load(&dir.join("network.json"))?;
    if n.chain_id != DEVNET_CHAIN_ID
        || n.security_scope != SCOPE
        || n.validators.len() != COUNT
        || n.validators.iter().any(|v| v.power != 1)
        || n.faucet_address == n.recipient_address
    {
        return Err("wrong Devnet scope".into());
    }
    let canonical = ValidatorSet::new(
        n.chain_id.clone(),
        n.genesis_hash.clone(),
        n.validators.clone(),
    )?;
    if canonical.members != n.validators {
        return Err("noncanonical validator set".into());
    }
    let ports = n
        .gossip_ports
        .iter()
        .chain(n.wallet_ports.iter())
        .chain(n.tx_ports.iter())
        .copied()
        .chain(std::iter::once(n.gateway_port))
        .collect::<Vec<_>>();
    if ports.iter().any(|p| *p < 1024) || ports.iter().collect::<BTreeSet<_>>().len() != 13 {
        return Err("invalid or duplicate ports".into());
    }
    Token::load(&private.join("gateway.token"))?;
    let mut seen = BTreeSet::new();
    for i in 0..COUNT {
        let c: NodeConfig = load(&private.join(format!("validator-{i}.json")))?;
        let key = pubkey(&decode_key(&c.key_hex)?);
        c.validators.ensure_valid()?;
        let ledger = Ledger::from_genesis(c.genesis.clone())?;
        if !seen.insert(key.clone())
            || !n.validators.iter().any(|v| v.public_key == key)
            || c.genesis.chain_id != DEVNET_CHAIN_ID
            || ledger.genesis_hash != n.genesis_hash
            || c.validators.chain_id != n.chain_id
            || c.validators.genesis_hash != n.genesis_hash
            || c.validators.members != n.validators
            || c.directory != dir.join("data").join(format!("validator-{i}"))
            || c.listen != local(n.gossip_ports[i])
            || c.tx_listen != local(n.tx_ports[i])
            || c.wallet_listen != local(n.wallet_ports[i])
            || !c.wallet_devnet_live
            || c.peers.len() != COUNT - 1
            || c.peers.iter().copied().collect::<BTreeSet<_>>()
                != n.gossip_ports
                    .iter()
                    .enumerate()
                    .filter(|(j, _)| *j != i)
                    .map(|(_, p)| local(*p))
                    .collect::<BTreeSet<_>>()
        {
            return Err(format!("invalid validator configuration {i}").into());
        }
        checked_path(&c.directory)?;
    }
    for (name, expected) in [
        ("faucet", &n.faucet_address),
        ("recipient", &n.recipient_address),
    ] {
        let bytes = read(&private.join(format!("{name}.seed")))?;
        if &addr(&decode_key(std::str::from_utf8(&bytes)?.trim())?) != expected {
            return Err("test key/address mismatch".into());
        }
    }
    Ok(n)
}
fn rpc(port: u16, path: &str) -> Result<Value> {
    Ok(local_status_rpc(port, path)?)
}
fn block_at(port: u16, height: u64) -> Result<Block> {
    let r = rpc(port, &format!("/v1/blocks/{height}"))?;
    if r["finality"] != "verified_bft_evidence_research" {
        return Err("unexpected RPC contract".into());
    }
    let b: Block = serde_json::from_value(r["block"].clone())?;
    if b.height != height
        || b.calculate_hash() != b.hash
        || transaction_root(&b.transactions) != b.transactions_root
        || b.transactions
            .iter()
            .any(|t| !t.verify_signature() || t.payload.chain_id != DEVNET_CHAIN_ID)
        || b.identity.is_some()
    {
        return Err("invalid local block commitment".into());
    }
    Ok(b)
}
fn status(dir: &Path, min: u64) -> Result<Value> {
    let n = check(dir)?;
    let mut rows = Vec::new();
    let mut common = u64::MAX;
    for p in n.wallet_ports {
        let s = rpc(p, "/v1/status")?;
        if s["chain_id"] != n.chain_id
            || s["genesis_hash"] != n.genesis_hash
            || s["finality"] != "verified_bft_evidence_research"
            || s["real_spd"] != false
        {
            return Err("wrong RPC network or scope".into());
        }
        let h = s["height"].as_u64().ok_or("missing height")?;
        if h < min {
            return Err("node below required height".into());
        }
        common = common.min(h);
        rows.push(s);
    }
    let mut checkpoint: Option<Block> = None;
    if common > 0 {
        for (i, p) in n.wallet_ports.iter().enumerate() {
            let b = block_at(*p, common)?;
            let prev = if common == 1 {
                n.genesis_hash.clone()
            } else {
                block_at(*p, common - 1)?.hash
            };
            if b.prev_hash != prev
                || (rows[i]["height"].as_u64() == Some(common)
                    && (rows[i]["state_root"] != b.state_root || rows[i]["latest_hash"] != b.hash))
                || checkpoint
                    .as_ref()
                    .is_some_and(|old| old.hash != b.hash || old.state_root != b.state_root)
            {
                return Err("local checkpoint divergence".into());
            }
            checkpoint = Some(b);
        }
    }
    Ok(
        json!({"status":"LOCAL_RESEARCH_RPC_AGREEMENT_ONLY","common_height":common,"checkpoint":checkpoint,"nodes":rows,"independent_certificate_verification":false,"live_issuance_authorized":false}),
    )
}
struct Children(Vec<Child>);
impl Drop for Children {
    fn drop(&mut self) {
        for c in &mut self.0 {
            let _ = c.kill();
        }
        for c in &mut self.0 {
            let _ = c.wait();
        }
    }
}
fn start(children: &mut Children, bin: &Path, args: &[String], log: &Path) -> Result<()> {
    let file = private_open(log, false, true)?;
    let child = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(file.try_clone()?))
        .stderr(Stdio::from(file))
        .spawn()?;
    children.0.push(child);
    Ok(())
}
fn run(dir: &Path, binary: &Path, with_gateway: bool) -> Result<()> {
    let dir = checked_path(dir)?;
    let n = check(&dir)?;
    let private = dir.join("private");
    let binary = fs::canonicalize(binary)?;
    let gateway = binary.with_file_name("spider-wallet-gateway");
    if !binary.is_file() || (with_gateway && !gateway.is_file()) {
        return Err("build validator and gateway first".into());
    }
    // Same advisory lock path as legacy Linux supervisor. Stable Rust file lock.
    let lock = private_open(&private.join("supervisor.lock"), false, true)?;
    lock.try_lock()
        .map_err(|_| "supervisor lease unavailable")?;
    let stop = Arc::new(AtomicBool::new(false));
    let signal = stop.clone();
    ctrlc::set_handler(move || signal.store(true, Ordering::Release))?;
    let mut children = Children(Vec::new());
    for i in 0..COUNT {
        start(
            &mut children,
            &binary,
            &[private
                .join(format!("validator-{i}.json"))
                .to_str()
                .ok_or("non-UTF8 path")?
                .to_owned()],
            &dir.join("logs").join(format!("validator-{i}.log")),
        )?;
    }
    if with_gateway {
        start(
            &mut children,
            &gateway,
            &[
                "--listen-port".into(),
                n.gateway_port.to_string(),
                "--read-port".into(),
                n.wallet_ports[0].to_string(),
                "--submit-port".into(),
                n.tx_ports[0].to_string(),
                "--token-file".into(),
                private
                    .join("gateway.token")
                    .to_str()
                    .ok_or("non-UTF8 path")?
                    .into(),
                "--db".into(),
                private
                    .join("gateway.sqlite3")
                    .to_str()
                    .ok_or("non-UTF8 path")?
                    .into(),
            ],
            &dir.join("logs/wallet-gateway.log"),
        )?;
    }
    println!("LOCAL TESTNET started; Ctrl-C stops child processes. No live SPD.");
    while !stop.load(Ordering::Acquire) {
        for c in &mut children.0 {
            if let Some(exit) = c.try_wait()? {
                return Err(format!("child exited: {exit}; inspect private logs").into());
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
    drop(children);
    drop(lock);
    Ok(())
}
fn monetary(elapsed: u64) -> Value {
    let year = (elapsed / YEAR_MS).min(15) as u32;
    let reward = mp::cumulative_reward_budget(year).unwrap();
    let locked: Vec<_> = (0..6).map(|i| locked_amount(i, elapsed).unwrap()).collect();
    let unlocked = mp::GENESIS_SUPPLY - locked.iter().sum::<u64>();
    json!({"status":"OFFLINE_MODEL_ONLY","elapsed_ms":elapsed.to_string(),"max_supply_atomic":mp::MAX_SUPPLY.to_string(),"issued_model_atomic":(mp::GENESIS_SUPPLY+reward).to_string(),"reward_pool_atomic":reward.to_string(),"roles":mp::ROLES,"locked_atomic":locked.iter().map(u64::to_string).collect::<Vec<_>>(),"genesis_unlocked_atomic":unlocked.to_string(),"live_issuance_authorized":false})
}
fn execute() -> Result<()> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let v=match a.first().map(String::as_str){
        Some("init") if a.len()==3=>serde_json::to_value(initialize(Path::new(&a[1]),a[2].parse()?)?)?,
        Some("check") if a.len()==2=>serde_json::to_value(check(Path::new(&a[1]))?)?,
        Some("status") if a.len()==2 || a.len()==3=>status(Path::new(&a[1]),a.get(2).map(|s|s.parse()).transpose()?.unwrap_or(1))?,
        Some("monetary") if a.len()==2=>monetary(a[1].parse()?),
        Some("run") if a.len()==3 || (a.len()==4 && a[3]=="--with-gateway")=>return run(Path::new(&a[1]),Path::new(&a[2]),a.len()==4),
        _=>return Err("usage: spider-ops init DIRECTORY BASE_PORT | check DIRECTORY | status DIRECTORY [MIN_HEIGHT] | run DIRECTORY VALIDATOR_BINARY [--with-gateway] | monetary ELAPSED_MS".into())
    };
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(())
}
fn main() {
    if let Err(e) = execute() {
        eprintln!("operator rejected: {e}");
        std::process::exit(1);
    }
}
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    #[test]
    fn local_init_checks_and_refuses_overwrite() {
        let path = std::env::temp_dir().join(format!(
            "spider-native-ops-{}",
            hex::encode(random().unwrap())
        ));
        let n = initialize(&path, 28600).unwrap();
        assert_eq!(check(&path).unwrap().genesis_hash, n.genesis_hash);
        assert!(initialize(&path, 28600).is_err());
        let cfg = path.join("private/validator-0.json");
        let mut c: NodeConfig = load(&cfg).unwrap();
        c.listen = "0.0.0.0:28600".parse().unwrap();
        fs::remove_file(&cfg).unwrap();
        dump(&cfg, &c).unwrap();
        assert!(check(&path).is_err());
        fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn offline_money_only() {
        assert_eq!(monetary(0)["genesis_unlocked_atomic"], "0");
        assert_eq!(
            monetary(15 * YEAR_MS)["issued_model_atomic"],
            mp::MAX_SUPPLY.to_string()
        );
        assert_eq!(monetary(0)["live_issuance_authorized"], false);
    }
}
