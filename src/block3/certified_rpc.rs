//! Block 3: read-only, loopback-only HTTP wallet adapter over independently
//! verified FinalityJournal state. Never serves the LocalNode simulator state.
//! No transaction broadcast, coin issuance, signing keys, TLS, or public RPC.
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

use serde_json::{json, Value};

use crate::{
    address, bft_reactor::Reactor, finality_gate::FinalityJournal, BASE_TRANSFER_GAS, SPD,
};

const MAX_HEADER: usize = 8192;
const TIMEOUT: Duration = Duration::from_secs(3);
const MAX_ACTIVE_REQUESTS: usize = 16;

pub type SharedJournal = Arc<Mutex<FinalityJournal>>;

fn answer(method: &str, path: &str, journal: &FinalityJournal) -> (u16, Value) {
    if method != "GET" {
        return (
            405,
            json!({"error": "read-only certified RPC: GET required"}),
        );
    }
    if path == "/v1/status" {
        return (
            200,
            json!({
                "network": "SPIDER_CERTIFIED_DEVNET_RESEARCH",
                "chain_id": journal.ledger.chain_id,
                "genesis_hash": journal.ledger.genesis_hash,
                "height": journal.ledger.height(),
                "state_root": journal.ledger.state_root(),
                "latest_hash": journal.ledger.blocks.last().map(|b| b.hash.as_str()),
                "finality": "verified_bft_evidence_research",
                "wallet_broadcast": false,
                "real_spd": false,
                "real_usdt": false
            }),
        );
    }
    if path == "/v1/identity/snapshot" {
        let Some(registry) = journal.ledger.identity_registry() else {
            return (404, json!({"error": "identity protocol inactive"}));
        };
        if registry.height() == 0 {
            return (404, json!({"error": "no certified identity block yet"}));
        }
        return match registry
            .snapshot_bytes()
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
        {
            Some(snapshot) => (
                200,
                json!({"height": registry.height(), "state_root": registry.state_root(), "snapshot": snapshot, "proof_required": true, "fee_spd": 0}),
            ),
            None => (500, json!({"error": "identity snapshot unavailable"})),
        };
    }
    if let Some(raw) = path.strip_prefix("/v1/identity/evidence/") {
        if journal.ledger.identity_registry().is_none() {
            return (404, json!({"error": "identity protocol inactive"}));
        }
        let Ok(height) = raw.parse::<u64>() else {
            return (400, json!({"error": "invalid evidence height"}));
        };
        return match journal.evidence_at(height) {
            Ok(evidence) => (200, json!(evidence)),
            Err(_) => (404, json!({"error": "certified evidence unavailable"})),
        };
    }
    if let Some(id) = path.strip_prefix("/v1/identity/records/") {
        let Some(registry) = journal.ledger.identity_registry() else {
            return (404, json!({"error": "identity protocol inactive"}));
        };
        if id.len() != 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return (400, json!({"error": "invalid identity ID"}));
        }
        return match registry.identity(id) {
            Some(record) => (
                200,
                json!({"identity_id": id, "record": record, "height": registry.height(), "state_root": registry.state_root(), "proof_required": true, "fee_spd": 0}),
            ),
            None => (
                404,
                json!({"error": "identity not found", "proof_required": true}),
            ),
        };
    }
    if path == "/v1/assets" {
        return (
            200,
            json!({
                "chain_id": journal.ledger.chain_id,
                "height": journal.ledger.height(),
                "assets": journal.ledger.assets,
                "amounts": "atomic_unsigned_integer_units",
                "real_assets": false
            }),
        );
    }
    if path == "/v1/fees" {
        return (
            200,
            json!({
                "asset": SPD,
                "gas_for_transfer": BASE_TRANSFER_GAS,
                "minimum_gas_price_spd_atomic": 1,
                "usd_pegged": false
            }),
        );
    }
    // A bounded, block-height-paginated history. Every item is from the
    // FinalityJournal's verified ledger; pending local transfers never appear.
    // Pagination is by whole blocks to avoid losing transactions at a page
    // boundary when more than one transfer occurs in the same block.
    if let Some(rest) = path.strip_prefix("/v1/accounts/") {
        if let Some((account, tail)) = rest.split_once("/transactions") {
            if !address::validate(account) {
                return (400, json!({"error": "invalid Spider address"}));
            }
            let tip = journal.ledger.height();
            let before = if tail.is_empty() {
                tip
            } else if let Some(raw) = tail.strip_prefix('/') {
                match raw.parse::<u64>() {
                    Ok(value) if value > 0 && value <= tip => value,
                    _ => return (400, json!({"error": "invalid history cursor"})),
                }
            } else {
                return (404, json!({"error": "unknown account history path"}));
            };
            const BLOCKS_PER_PAGE: u64 = 20;
            let earliest = before.saturating_sub(BLOCKS_PER_PAGE - 1).max(1);
            let mut confirmed = Vec::new();
            for height in (earliest..=before).rev() {
                let index = match usize::try_from(height - 1) {
                    Ok(index) => index,
                    Err(_) => return (400, json!({"error": "history height overflow"})),
                };
                if let Some(block) = journal.ledger.blocks.get(index) {
                    for tx in &block.transactions {
                        if tx.payload.sender == account || tx.payload.recipient == account {
                            confirmed.push(json!({
                                "id": tx.id(), "height": block.height,
                                "block_hash": block.hash,
                                "transaction": tx,
                                "status": "included_in_verified_devnet_block"
                            }));
                        }
                    }
                }
            }
            let next_before_height = if earliest > 1 {
                Some(earliest - 1)
            } else {
                None
            };
            return (
                200,
                json!({
                    "chain_id": journal.ledger.chain_id,
                    "account": account,
                    "finality": "verified_bft_evidence_research",
                    "transactions": confirmed,
                    "next_before_height": next_before_height,
                    "tip_height": tip
                }),
            );
        }
    }
    if let Some(account) = path.strip_prefix("/v1/accounts/") {
        if !address::validate(account) {
            return (400, json!({"error": "invalid Spider address"}));
        }
        let state = journal.ledger.accounts.get(account);
        return (
            200,
            json!({
                "chain_id": journal.ledger.chain_id,
                "height": journal.ledger.height(),
                "address": account,
                "nonce": journal.ledger.nonce(account),
                "balances": state.map(|a| a.balances.clone()).unwrap_or_default(),
                "finality": "verified_bft_evidence_research"
            }),
        );
    }
    if let Some(raw) = path.strip_prefix("/v1/blocks/") {
        let Ok(height) = raw.parse::<u64>() else {
            return (400, json!({"error": "invalid block height"}));
        };
        let Some(index) = height.checked_sub(1).and_then(|h| usize::try_from(h).ok()) else {
            return (400, json!({"error": "invalid block height"}));
        };
        return match journal.ledger.blocks.get(index) {
            Some(block) => (
                200,
                json!({
                    "block": block,
                    "finality": "verified_bft_evidence_research"
                }),
            ),
            None => (404, json!({"error": "unknown certified height"})),
        };
    }
    if let Some(raw) = path.strip_prefix("/v1/transactions/") {
        // /status is a polling contract for Spider Wallet. An unknown ID is
        // explicitly NOT finalized; it must never be represented as pending
        // in a mempool that the certified reader cannot observe.
        let status_only = raw.ends_with("/status");
        let id = if status_only {
            raw.strip_suffix("/status").unwrap_or(raw)
        } else {
            raw
        };
        if id.len() != 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return (400, json!({"error": "invalid transaction id"}));
        }
        for block in journal.ledger.blocks.iter().rev() {
            for tx in &block.transactions {
                if tx.id() == id {
                    return (
                        200,
                        json!({
                            "id": id,
                            "chain_id": journal.ledger.chain_id,
                            "height": block.height,
                            "block_hash": block.hash,
                            "transaction": tx,
                            "finalized": true,
                            "status": "included_in_verified_devnet_block"
                        }),
                    );
                }
            }
        }
        if status_only {
            return (
                200,
                json!({
                    "id": id,
                    "chain_id": journal.ledger.chain_id,
                    "finalized": false,
                    "status": "not_in_certified_history",
                    "height": serde_json::Value::Null,
                    "block_hash": serde_json::Value::Null
                }),
            );
        }
        return (
            404,
            json!({"error": "transaction not found in certified history"}),
        );
    }
    (404, json!({"error": "unknown certified RPC endpoint"}))
}

fn read_http(stream: &mut TcpStream) -> Result<(String, String), String> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    let end = loop {
        let count = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        if count == 0 {
            return Err("incomplete HTTP headers".into());
        }
        buffer.extend_from_slice(&chunk[..count]);
        if buffer.len() > MAX_HEADER {
            return Err("HTTP header limit exceeded".into());
        }
        if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            break end + 4;
        }
    };
    // Never accept pipelined requests or a request body on a read-only adapter.
    if end != buffer.len() {
        return Err("request bodies and pipelining are forbidden".into());
    }
    let headers = std::str::from_utf8(&buffer).map_err(|e| e.to_string())?;
    let mut lines = headers.split("\r\n");
    let request = lines.next().ok_or("empty HTTP request")?;
    let mut parts = request.split(' ');
    let method = parts.next().ok_or("missing method")?;
    let path = parts.next().ok_or("missing path")?;
    let version = parts.next().ok_or("missing HTTP version")?;
    if parts.next().is_some() || !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return Err("invalid HTTP request line".into());
    }
    if path.len() > 512 || !path.starts_with('/') || (path.contains('?') || path.contains('#')) {
        return Err("invalid read-only RPC path".into());
    }
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (key, value) = line.split_once(':').ok_or("invalid HTTP header")?;
        if key.trim().eq_ignore_ascii_case("transfer-encoding") {
            return Err("chunked HTTP requests forbidden".into());
        }
        if key.trim().eq_ignore_ascii_case("content-length") && value.trim() != "0" {
            return Err("request bodies forbidden".into());
        }
    }
    Ok((method.into(), path.into()))
}

// Proof export is served only by the standalone certified read service.
// Keep full financial snapshot work out of the validator's BFT polling loop.
fn standalone_answer(method: &str, path: &str, journal: &FinalityJournal) -> (u16, Value) {
    if method == "GET" {
        if let Some(raw) = path.strip_prefix("/v1/light/evidence/") {
            let Ok(height) = raw.parse::<u64>() else {
                return (400, json!({"error": "invalid evidence height"}));
            };
            return match journal.evidence_at(height) {
                Ok(evidence) => (200, json!(evidence)),
                Err(_) => (404, json!({"error": "certified evidence unavailable"})),
            };
        }
        if path == "/v1/light/balances/snapshot" {
            return match crate::light_node::BalanceSnapshot::from_ledger(&journal.ledger)
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok())
            {
                Some(snapshot) => (200, json!({"snapshot": snapshot, "proof_required": true})),
                None => (
                    404,
                    json!({"error": "bounded certified financial snapshot unavailable"}),
                ),
            };
        }
    }
    answer(method, path, journal)
}

fn handle(stream: &mut TcpStream, journal: &SharedJournal) -> Result<(), String> {
    stream
        .set_read_timeout(Some(TIMEOUT))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(TIMEOUT))
        .map_err(|e| e.to_string())?;
    let (code, payload) = match read_http(stream) {
        Ok((method, path)) => {
            let state = journal
                .lock()
                .map_err(|_| "certified journal mutex poisoned")?;
            standalone_answer(&method, &path, &state)
        }
        Err(error) => (400, json!({"error": error})),
    };
    let body = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Error",
    };
    let headers = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(headers.as_bytes())
        .map_err(|e| e.to_string())?;
    stream.write_all(&body).map_err(|e| e.to_string())
}

/// Serve an independent read against the ACTUAL running SpiderBFT reactor.
/// This avoids opening its locked journal a second time, and prevents the
/// wallet from silently observing an unrelated simulated/mirrored ledger.
/// The listener MUST be nonblocking and loopback-only. At most one connection
/// is polled per reactor turn; read time is deliberately much shorter than
/// a consensus timeout. A request never signs, queues or finalizes a block.
pub fn poll_validator_wallet_rpc(listener: &TcpListener, reactor: &Reactor) -> Result<u64, String> {
    if !listener
        .local_addr()
        .map_err(|e| e.to_string())?
        .ip()
        .is_loopback()
    {
        return Err("validator wallet RPC listener must be loopback-only".into());
    }
    let (mut stream, remote) = match listener.accept() {
        Ok(peer) => peer,
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(0),
        Err(e) => return Err(e.to_string()),
    };
    if !remote.ip().is_loopback() {
        return Err("remote wallet RPC client rejected".into());
    }
    // Enforce a short, bounded read so stalled wallet connections cannot
    // indefinitely delay a validator's BFT round timers.
    stream
        .set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_millis(100)))
        .map_err(|e| e.to_string())?;
    let (code, payload) = match read_http(&mut stream) {
        Ok((method, path)) => answer(&method, &path, reactor.certified_journal()),
        Err(error) => (400, json!({"error": error})),
    };
    let body = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Error",
    };
    let headers = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(headers.as_bytes())
        .map_err(|e| e.to_string())?;
    stream.write_all(&body).map_err(|e| e.to_string())?;
    Ok(1)
}

/// Runs a read-only, sequential loopback RPC. The source journal must already
/// hold a verified chain; this server never creates or signs a transaction.
/// `max_connections` permits deterministic bounded tests.
pub fn serve_wallet_rpc(
    listener: TcpListener,
    journal: SharedJournal,
    max_connections: Option<usize>,
) -> Result<(), String> {
    if !listener
        .local_addr()
        .map_err(|e| e.to_string())?
        .ip()
        .is_loopback()
    {
        return Err("certified wallet RPC may bind only to loopback".into());
    }
    // A slow or malformed HTTP reader cannot monopolize the RPC listener.
    // Bound concurrent readers: this is still NOT a public-facing HTTP server.
    let mut workers: Vec<thread::JoinHandle<()>> = Vec::new();
    for (index, peer) in listener.incoming().enumerate() {
        if max_connections.is_some_and(|limit| index >= limit) {
            break;
        }
        let mut stream = peer.map_err(|e| e.to_string())?;
        if !stream
            .peer_addr()
            .map_err(|e| e.to_string())?
            .ip()
            .is_loopback()
        {
            return Err("non-local certified RPC request rejected".into());
        }
        let mut active = Vec::new();
        for worker in workers.drain(..) {
            if worker.is_finished() {
                worker
                    .join()
                    .map_err(|_| "certified wallet RPC worker panicked".to_owned())?;
            } else {
                active.push(worker);
            }
        }
        workers = active;
        if workers.len() == MAX_ACTIVE_REQUESTS {
            eprintln!("certified RPC capacity reached: dropping connection");
            continue;
        }
        let state = Arc::clone(&journal);
        workers.push(thread::spawn(move || {
            if let Err(error) = handle(&mut stream, &state) {
                eprintln!("certified wallet request rejected: {error}");
            }
        }));
        if max_connections.is_some_and(|limit| index + 1 >= limit) {
            break;
        }
    }
    for worker in workers {
        worker
            .join()
            .map_err(|_| "certified wallet RPC worker panicked".to_owned())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        address,
        consensus::{Validator, ValidatorSet},
        ledger::{Account, Asset, Genesis, Ledger},
    };
    use ed25519_dalek::SigningKey;
    use std::{
        collections::BTreeMap,
        fs,
        sync::atomic::{AtomicU64, Ordering},
        thread,
    };
    static SERIAL: AtomicU64 = AtomicU64::new(0);

    fn state() -> (FinalityJournal, String) {
        let key = SigningKey::from_bytes(&[91; 32]);
        let addr = address::from_public_key(&key.verifying_key().to_bytes());
        let genesis = Genesis {
            chain_id: "spider-devnet-1".into(),
            timestamp_ms: 45,
            assets: vec![Asset {
                id: SPD.into(),
                decimals: 9,
                initial_supply: 500,
            }],
            accounts: BTreeMap::from([(
                addr.clone(),
                Account {
                    nonce: 0,
                    balances: BTreeMap::from([(SPD.into(), 500)]),
                },
            )]),
        };
        let ledger = Ledger::from_genesis(genesis.clone()).unwrap();
        let members = (1u8..=4)
            .map(|n| {
                let key = SigningKey::from_bytes(&[n; 32]);
                Validator {
                    public_key: hex::encode(key.verifying_key().to_bytes()),
                    power: 1,
                }
            })
            .collect();
        let validators = ValidatorSet::new(ledger.chain_id, ledger.genesis_hash, members).unwrap();
        let directory = std::env::temp_dir().join(format!(
            "spider-certified-rpc-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).unwrap();
        // The advisory journal lock remains held; tests leave their unique
        // temporary directory behind only until the OS test run ends.
        (
            FinalityJournal::open(directory, genesis, validators).unwrap(),
            addr,
        )
    }

    #[test]
    fn only_verified_journal_state_is_exposed() {
        let (journal, addr) = state();
        let (status, body) = answer("GET", "/v1/status", &journal);
        assert_eq!(status, 200);
        assert_eq!(body["height"], json!(0));
        assert_eq!(body["wallet_broadcast"], false);
        assert_eq!(
            answer("GET", &format!("/v1/accounts/{addr}"), &journal).1["balances"][SPD],
            json!(500)
        );
        assert_eq!(answer("GET", "/v1/blocks/1", &journal).0, 404);
        assert_eq!(
            standalone_answer("GET", "/v1/light/evidence/1", &journal).0,
            404
        );
        assert_eq!(
            standalone_answer("GET", "/v1/light/balances/snapshot", &journal).0,
            404
        );
        assert_eq!(
            standalone_answer("POST", "/v1/light/evidence/1", &journal).0,
            405
        );
        assert_eq!(answer("GET", "/v1/light/evidence/1", &journal).0, 404);
        assert_eq!(answer("POST", "/v1/transactions", &journal).0, 405);
        let (history_code, history) = answer(
            "GET",
            &format!("/v1/accounts/{addr}/transactions"),
            &journal,
        );
        assert_eq!(history_code, 200);
        assert_eq!(history["transactions"].as_array().unwrap().len(), 0);
        assert!(history["next_before_height"].is_null());
        assert_eq!(
            answer(
                "GET",
                &format!("/v1/accounts/{addr}/transactions/0"),
                &journal
            )
            .0,
            400
        );
        assert_eq!(answer("GET", "/v1/accounts/forged", &journal).0, 400);
        let id = "a".repeat(64);
        let (code, tx_status) = answer("GET", &format!("/v1/transactions/{id}/status"), &journal);
        assert_eq!(code, 200);
        assert_eq!(tx_status["finalized"], false);
        assert_eq!(tx_status["status"], "not_in_certified_history");
        assert!(tx_status["block_hash"].is_null());
        assert_eq!(
            answer("GET", &format!("/v1/transactions/{id}"), &journal).0,
            404
        );
        assert_eq!(
            answer("GET", "/v1/transactions/not-a-hash/status", &journal).0,
            400
        );
    }

    #[test]
    fn loopback_http_rejects_mutating_requests_and_reads_status() {
        let (journal, _) = state();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shared = Arc::new(Mutex::new(journal));
        let server = thread::spawn(move || serve_wallet_rpc(listener, shared, Some(2)));
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        s.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK"));
        assert!(response.contains("SPIDER_CERTIFIED_DEVNET_RESEARCH"));
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(b"POST /v1/transactions HTTP/1.1\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        s.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 405 Method Not Allowed"));
        server.join().unwrap().unwrap();
    }
    #[test]
    fn stalled_http_peer_does_not_block_a_valid_wallet_request() {
        let (journal, _) = state();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            serve_wallet_rpc(listener, Arc::new(Mutex::new(journal)), Some(2))
        });
        let stalled = TcpStream::connect(addr).unwrap();
        let mut healthy = TcpStream::connect(addr).unwrap();
        healthy
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        healthy
            .write_all(b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut data = String::new();
        healthy.read_to_string(&mut data).unwrap();
        assert!(data.starts_with("HTTP/1.1 200 OK"));
        drop(stalled);
        server.join().unwrap().unwrap();
    }
}
