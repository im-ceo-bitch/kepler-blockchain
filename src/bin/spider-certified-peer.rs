//! Read-only certified evidence service and independently verified peer sync.
//! Localhost research transport. NOT a public blockchain or production RPC.
use std::{
    error::Error,
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener},
    path::Path,
};

use spider_chain::{
    certified_sync::{serve_sessions, sync_once},
    consensus::ValidatorSet,
    finality_gate::FinalityJournal,
    ledger::Genesis,
};

fn read_config<T: serde::de::DeserializeOwned>(name: &str) -> Result<T, Box<dyn Error>> {
    let path = Path::new(name);
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > 4 * 1024 * 1024 {
        return Err("configuration must be a regular file no larger than 4 MiB".into());
    }
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 5 || !matches!(args[0].as_str(), "serve" | "sync") {
        return Err("usage: spider-certified-peer <serve|sync> <journal-dir> <genesis.json> <validators.json> <loopback-port>".into());
    }
    let port: u16 = args[4].parse()?;
    if port == 0 {
        return Err("port zero is not supported in the CLI".into());
    }
    let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let genesis: Genesis = read_config(&args[2])?;
    let validators: ValidatorSet = read_config(&args[3])?;
    let mut journal = FinalityJournal::open(&args[1], genesis, validators.clone())?;
    match args[0].as_str() {
        "serve" => {
            let listener = TcpListener::bind(address)?;
            println!("SPIDER CERTIFIED P2P devnet-only read-only service on {address}");
            serve_sessions(listener, journal, validators, None)?;
        }
        "sync" => {
            let report = sync_once(&mut journal, &validators, address)?;
            println!(
                "CERTIFIED DEVNET SYNC peer_height={} local_height={} imported={} tip={:?}",
                report.peer_height, report.local_height, report.imported, report.tip_hash
            );
        }
        _ => unreachable!(),
    }
    Ok(())
}
