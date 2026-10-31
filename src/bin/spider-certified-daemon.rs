//! Local integrated Block 3 research daemon: certified catch-up, read-only
//! evidence service, and a separate read-only Spider Wallet HTTP adapter.
//! It does NOT accept transactions or bind to public hosts.
use spider_chain::{
    certified_rpc::serve_wallet_rpc,
    certified_sync::{serve_live_sessions, sync_shared},
    consensus::ValidatorSet,
    finality_gate::FinalityJournal,
    ledger::Genesis,
};
use std::{
    error::Error,
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener},
    path::Path,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

fn read_config<T: serde::de::DeserializeOwned>(name: &str) -> Result<T, Box<dyn Error>> {
    let path = Path::new(name);
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > 4 * 1024 * 1024
    {
        return Err("unsafe or oversized configuration".into());
    }
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn port(raw: &str) -> Result<u16, Box<dyn Error>> {
    let port = raw.parse::<u16>()?;
    if port == 0 {
        return Err("port zero is forbidden".into());
    }
    Ok(port)
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 6 || args.len() > 20 {
        return Err("usage: spider-certified-daemon <journal-dir> <genesis.json> <validators.json> <evidence-port> <wallet-rpc-port> <peer-evidence-port>...".into());
    }
    let evidence_port = port(&args[3])?;
    let rpc_port = port(&args[4])?;
    let peer_ports: Vec<u16> = args[5..]
        .iter()
        .map(|p| port(p))
        .collect::<Result<_, _>>()?;
    if evidence_port == rpc_port
        || peer_ports
            .iter()
            .any(|p| *p == evidence_port || *p == rpc_port)
    {
        return Err("service ports and peer ports must be distinct".into());
    }
    let genesis: Genesis = read_config(&args[1])?;
    let validators: ValidatorSet = read_config(&args[2])?;
    let journal = Arc::new(Mutex::new(FinalityJournal::open(
        &args[0],
        genesis,
        validators.clone(),
    )?));
    let localhost = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let rpc_addr = SocketAddr::new(localhost, rpc_port);
    let evidence_addr = SocketAddr::new(localhost, evidence_port);
    let evidence_listener = TcpListener::bind(evidence_addr)?;
    let rpc_listener = TcpListener::bind(rpc_addr)?;
    let evidence_state = Arc::clone(&journal);
    let evidence_set = validators.clone();
    thread::spawn(move || {
        if let Err(error) =
            serve_live_sessions(evidence_listener, evidence_state, evidence_set, None)
        {
            eprintln!("FATAL certified evidence listener: {error}");
            std::process::exit(1);
        }
    });
    let rpc_state = Arc::clone(&journal);
    thread::spawn(move || {
        if let Err(error) = serve_wallet_rpc(rpc_listener, rpc_state, None) {
            eprintln!("FATAL certified wallet listener: {error}");
            std::process::exit(1);
        }
    });
    println!("SPIDER BLOCK3 DEVNET ONLY: evidence={evidence_addr}, wallet-read-only={rpc_addr}, peers={peer_ports:?}");
    // Bounded batch, cyclic static peers and reconnect. No unauthenticated
    // internet discovery, plaintext internet transport or automatic fork choice.
    let peers: Vec<_> = peer_ports
        .iter()
        .map(|p| SocketAddr::new(localhost, *p))
        .collect();
    let mut backoff = vec![1u64; peers.len()];
    loop {
        for (index, peer) in peers.iter().enumerate() {
            match sync_shared(&journal, &validators, *peer) {
                Ok(report) => {
                    backoff[index] = 1;
                    if report.imported > 0 {
                        println!("CERTIFIED_SYNC peer={peer} imported={} local_height={} remote_height={}",
                            report.imported, report.local_height, report.peer_height);
                    }
                }
                Err(error) => {
                    // Divergent, incompatible, or forged evidence must never be
                    // imported, silently fork-chosen or ignored as successful sync.
                    eprintln!("CERTIFIED_SYNC peer={peer} rejected: {error}");
                    backoff[index] = (backoff[index] * 2).min(16);
                }
            }
            thread::sleep(Duration::from_millis(100 * backoff[index]));
        }
        thread::sleep(Duration::from_millis(500));
    }
}
