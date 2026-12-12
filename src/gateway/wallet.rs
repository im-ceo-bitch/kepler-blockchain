//! Native DEVNET-only Wallet Gateway. Signed requests are persisted before relay.
use super::{
    http, lower_hex,
    wallet_queue::{Queue, Record},
    RateWindow, Token,
};
use crate::{address, tx::SignedTransfer, BASE_TRANSFER_GAS, DEVNET_CHAIN_ID};
use serde_json::{json, Value};
use std::{
    collections::HashSet,
    io,
    net::{Ipv4Addr, TcpListener, TcpStream},
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

const MAX_BODY: usize = 64 * 1024;
const SUBMIT: &str = "/v1/transactions";
const CAPABILITIES: &str = "/v1/network-capabilities";
const MAX_CONNECTIONS: usize = 32;

type Reply = (u16, Vec<u8>);
type Result<T> = std::result::Result<T, http::Error>;
fn error(code: u16, msg: &'static str) -> http::Error {
    http::Error(code, msg)
}
fn unavailable() -> http::Error {
    error(503, "wallet queue unavailable")
}
fn json_reply(code: u16, value: Value) -> Reply {
    (code, value.to_string().into_bytes())
}
fn capabilities() -> Value {
    json!({"schema":1,"served_network":"DEVNET","served_chain_id":DEVNET_CHAIN_ID,
        "mainnet":{"policy":"M-01","status":"blocked","chain_id":null,"live_balance_available":false,"transfer_enabled":false,"live_issuance_authorized":false},"real_spd":false})
}
fn address_route(s: &str) -> bool {
    s.strip_prefix("spider1").is_some_and(|tail| {
        (20..=90).contains(&tail.len())
            && tail
                .bytes()
                .all(|b| b"023456789acdefghjklmnpqrstuvwxyz".contains(&b))
    })
}
fn positive_decimal(s: &str) -> bool {
    !s.is_empty() && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit())
}
pub fn allowed(method: &str, path: &str) -> bool {
    if method == "POST" {
        return path == SUBMIT;
    }
    if method != "GET" {
        return false;
    }
    if matches!(
        path,
        "/v1/status" | "/v1/assets" | "/v1/fees" | CAPABILITIES
    ) {
        return true;
    }
    if let Some(s) = path
        .strip_prefix("/v1/transactions/")
        .and_then(|s| s.strip_suffix("/status"))
    {
        return lower_hex(s, 64);
    }
    if let Some(s) = path.strip_prefix("/v1/blocks/") {
        return positive_decimal(s);
    }
    if let Some(s) = path.strip_prefix("/v1/accounts/") {
        let mut parts = s.split('/');
        if !parts.next().is_some_and(address_route) {
            return false;
        }
        return match parts.next() {
            None => true,
            Some("transactions") => match parts.next() {
                None => true,
                Some(n) => positive_decimal(n) && parts.next().is_none(),
            },
            _ => false,
        };
    }
    false
}

/// Reuse the chain's canonical signing codec, not a second implementation.
/// Parsing twice rejects both unknown keys and duplicate known fields.
fn transaction_id(body: &[u8]) -> Result<String> {
    let invalid = || error(400, "invalid devnet signed transfer or queue full");
    let value: Value = serde_json::from_slice(body).map_err(|_| invalid())?;
    let root = value.as_object().ok_or_else(invalid)?;
    let payload = root
        .get("payload")
        .and_then(Value::as_object)
        .ok_or_else(invalid)?;
    if root.len() != 3
        || !root.contains_key("public_key")
        || !root.contains_key("signature")
        || payload.len() != 9
    {
        return Err(invalid());
    }
    let tx: SignedTransfer = serde_json::from_slice(body).map_err(|_| invalid())?;
    let p = &tx.payload;
    if p.chain_id != DEVNET_CHAIN_ID
        || !address_route(&p.sender)
        || !address_route(&p.recipient)
        || !address::validate(&p.recipient)
        || p.asset_id.is_empty()
        || p.asset_id.chars().count() > 180
        || p.amount == 0
        || p.gas_limit < BASE_TRANSFER_GAS
        || p.max_fee_per_gas == 0
        || p.expiry_height == 0
        || !lower_hex(&tx.public_key, 64)
        || !lower_hex(&tx.signature, 128)
        || !tx.verify_signature()
    {
        return Err(invalid());
    }
    Ok(tx.id())
}

pub struct Config {
    pub listen: u16,
    pub read_port: u16,
    pub submit_port: u16,
    pub token: Token,
    pub db: PathBuf,
}
impl Config {
    fn validate(&self) -> io::Result<()> {
        if [self.listen, self.read_port, self.submit_port].contains(&0)
            || self.listen == self.read_port
            || self.listen == self.submit_port
            || self.read_port == self.submit_port
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "all three ports must be distinct nonzero values",
            ));
        }
        Ok(())
    }
}

struct Gateway {
    config: Config,
    queue: Mutex<Queue>,
    rate: Mutex<(RateWindow, RateWindow)>,
    in_flight: Mutex<HashSet<String>>,
}
struct Flight<'a> {
    set: &'a Mutex<HashSet<String>>,
    id: String,
}
impl Drop for Flight<'_> {
    fn drop(&mut self) {
        if let Ok(mut set) = self.set.lock() {
            set.remove(&self.id);
        }
    }
}
impl Gateway {
    fn new(config: Config) -> io::Result<Self> {
        config.validate()?;
        let queue = Queue::open(&config.db)?;
        Ok(Self {
            config,
            queue: Mutex::new(queue),
            rate: Mutex::new((
                RateWindow::new(120, Duration::from_secs(60)),
                RateWindow::new(20, Duration::from_secs(60)),
            )),
            in_flight: Mutex::new(HashSet::new()),
        })
    }
    fn flight(&self, id: &str) -> Result<Option<Flight<'_>>> {
        let mut set = self.in_flight.lock().map_err(|_| unavailable())?;
        if !set.insert(id.to_owned()) {
            return Ok(None);
        }
        Ok(Some(Flight {
            set: &self.in_flight,
            id: id.to_owned(),
        }))
    }
    fn relay(&self, port: u16, req: &http::Request) -> Result<(u16, Value)> {
        let (status, body) = http::upstream(port, req, MAX_BODY)?;
        let value: Value =
            serde_json::from_slice(&body).map_err(|_| error(503, "invalid validator response"))?;
        if !value.is_object() {
            return Err(error(503, "invalid validator response"));
        }
        Ok((status, value))
    }
    fn handle(&self, stream: &mut TcpStream) -> io::Result<()> {
        let result = self.process(&mut http::DeadlineStream::new(stream), |port, req| {
            self.relay(port, req)
        });
        let (status, body) = match result {
            Ok(r) => r,
            Err(http::Error(code, message)) => (code, http::error_body(message)),
        };
        http::reply(&mut http::DeadlineStream::new(stream), status, &body)
    }
    fn process(
        &self,
        input: &mut impl io::Read,
        relay: impl Fn(u16, &http::Request) -> Result<(u16, Value)>,
    ) -> Result<Reply> {
        let req = http::request(input, MAX_BODY)?;
        if !self.config.token.matches(&req.authorization) {
            return Err(error(401, "unauthorized"));
        }
        if !matches!(req.method.as_str(), "GET" | "POST") {
            return Err(error(405, "unsupported method"));
        }
        {
            let mut rate = self.rate.lock().map_err(|_| unavailable())?;
            let window = if req.method == "POST" {
                &mut rate.1
            } else {
                &mut rate.0
            };
            if !window.admit(Instant::now()) {
                return Err(error(429, "rate limit exceeded"));
            }
        }
        if !allowed(&req.method, &req.path) {
            return Err(error(404, "route not available"));
        }
        if req.path == CAPABILITIES {
            return Ok(json_reply(200, capabilities()));
        }
        if req.method == "GET" {
            return relay(self.config.read_port, &req)
                .map(|(s, v)| json_reply(s, v))
                .map_err(|_| error(503, "certified reader unavailable"));
        }
        let id = transaction_id(&req.body)?;
        let Some(_flight) = self.flight(&id)? else {
            return Ok(json_reply(
                503,
                json!({"error":"transfer already being relayed; safe to retry","id":id}),
            ));
        };
        let record = self
            .queue
            .lock()
            .map_err(|_| unavailable())?
            .record(&id, &req.body)
            .map_err(|_| unavailable())?;
        if matches!(record, Record::Full) {
            return Err(error(400, "invalid devnet signed transfer or queue full"));
        }
        match relay(self.config.submit_port, &req) {
            Ok((202, v))
                if v.get("id").and_then(Value::as_str) == Some(id.as_str())
                    && v.get("status").and_then(Value::as_str)
                        == Some("queued_locally_not_finalized")
                    && v.get("finalized").and_then(Value::as_bool) != Some(true)
                    && v.get("real_spd").and_then(Value::as_bool) == Some(false) =>
            {
                Ok(json_reply(202, v))
            }
            Ok((status @ (400 | 422), v)) => {
                // An initial explicit rejection may discard the provisional row.
                // A previously queued transfer may have been accepted during an outage.
                if matches!(record, Record::New) {
                    self.queue
                        .lock()
                        .map_err(|_| unavailable())?
                        .remove(&id)
                        .map_err(|_| unavailable())?;
                }
                Ok(json_reply(status, v))
            }
            Ok(_) => Ok(json_reply(
                503,
                json!({"error":"validator did not confirm queue receipt","id":id}),
            )),
            Err(_) => Ok(json_reply(
                503,
                json!({"error":"validator unavailable; safe to retry","id":id}),
            )),
        }
    }
    fn replay_once(
        &self,
        cursor: &mut String,
        relay: impl Fn(u16, &http::Request) -> Result<(u16, Value)>,
    ) -> Result<()> {
        let page = self
            .queue
            .lock()
            .map_err(|_| unavailable())?
            .page(cursor)
            .map_err(|_| unavailable())?;
        for entry in page {
            if !lower_hex(&entry.id, 64) {
                return Err(unavailable());
            }
            *cursor = entry.id.clone();
            let Some(_flight) = self.flight(&entry.id)? else {
                continue;
            };
            let body = self
                .queue
                .lock()
                .map_err(|_| unavailable())?
                .body(&entry.id)
                .map_err(|_| unavailable())?;
            let Some(body) = body else {
                continue;
            };
            // Never relay a corrupted/mismatched legacy row. Keep it for operator review.
            if !matches!(transaction_id(&body), Ok(id) if id == entry.id) {
                continue;
            }
            let status = http::Request {
                method: "GET".into(),
                path: format!("/v1/transactions/{}/status", entry.id),
                authorization: String::new(),
                body: Vec::new(),
            };
            if let Ok((200, value)) = relay(self.config.read_port, &status) {
                if value.get("id").and_then(Value::as_str) == Some(entry.id.as_str())
                    && value.get("chain_id").and_then(Value::as_str) == Some(DEVNET_CHAIN_ID)
                    && value.get("finalized").and_then(Value::as_bool) == Some(true)
                {
                    self.queue
                        .lock()
                        .map_err(|_| unavailable())?
                        .remove(&entry.id)
                        .map_err(|_| unavailable())?;
                    continue;
                }
            }
            let request = http::Request {
                method: "POST".into(),
                path: SUBMIT.into(),
                authorization: String::new(),
                body,
            };
            let _ = relay(self.config.submit_port, &request);
        }
        Ok(())
    }
}

struct Slot(Arc<AtomicUsize>);
impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}
pub fn serve(config: Config) -> io::Result<()> {
    config.validate()?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, config.listen))?;
    let gateway = Arc::new(Gateway::new(config)?);
    let worker = Arc::clone(&gateway);
    thread::Builder::new()
        .name("wallet-replay".into())
        .spawn(move || {
            let mut cursor = String::new();
            loop {
                thread::sleep(Duration::from_secs(3));
                if worker
                    .replay_once(&mut cursor, |port, req| worker.relay(port, req))
                    .is_err()
                {
                    eprintln!("Wallet gateway replay deferred: queue unavailable");
                }
            }
        })?;
    let active = Arc::new(AtomicUsize::new(0));
    println!(
        "Spider Wallet DEVNET gateway listening on 127.0.0.1:{} (NO TLS HERE)",
        gateway.config.listen
    );
    for next in listener.incoming() {
        let mut stream = match next {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if active
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < MAX_CONNECTIONS).then_some(n + 1)
            })
            .is_err()
        {
            continue;
        }
        let slot = Slot(Arc::clone(&active));
        let state = Arc::clone(&gateway);
        // Dropping the closure on spawn failure also releases its slot.
        if thread::Builder::new()
            .spawn(move || {
                let _slot = slot;
                let _ = state.handle(&mut stream);
            })
            .is_err()
        {
            eprintln!("Wallet gateway worker unavailable");
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{fs, io::Cursor, os::unix::fs::DirBuilderExt};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    struct TestDir(PathBuf);
    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "spider-wallet-native-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
        fn gateway(&self) -> Gateway {
            Gateway::new(Config {
                listen: 29080,
                read_port: 28982,
                submit_port: 28981,
                token: Token(format!("Bearer {}", "a".repeat(64))),
                db: self.0.join("queue.sqlite3"),
            })
            .unwrap()
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn fixture() -> (Value, String) {
        let vector: Value =
            serde_json::from_str(include_str!("../../test-vectors/transfer-v1.json")).unwrap();
        (
            json!({"payload": vector["payload"], "public_key":vector["public_key"], "signature":vector["signature"]}),
            vector["transaction_id"].as_str().unwrap().to_owned(),
        )
    }
    fn request(method: &str, path: &str, token: bool, body: &[u8]) -> Cursor<Vec<u8>> {
        let auth = if token {
            format!("Authorization: Bearer {}\r\n", "a".repeat(64))
        } else {
            String::new()
        };
        let content = if method == "POST" {
            format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body.len()
            )
        } else {
            String::new()
        };
        let mut out = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n{auth}{content}\r\n")
            .into_bytes();
        out.extend_from_slice(body);
        Cursor::new(out)
    }
    fn accepted(id: &str) -> (u16, Value) {
        (
            202,
            json!({"id":id,"status":"queued_locally_not_finalized","real_spd":false}),
        )
    }
    #[test]
    fn canonical_fixture_and_tamper_rejection() {
        let (tx, id) = fixture();
        assert_eq!(
            transaction_id(&serde_json::to_vec(&tx).unwrap()).unwrap(),
            id
        );
        for field in ["amount", "gas_limit", "expiry_height"] {
            let mut bad = tx.clone();
            bad["payload"][field] = json!(1);
            assert!(transaction_id(&serde_json::to_vec(&bad).unwrap()).is_err());
        }
        let mut bad = tx.clone();
        bad["payload"]["chain_id"] = json!("mainnet");
        assert!(transaction_id(&serde_json::to_vec(&bad).unwrap()).is_err());
        let mut bad = tx.clone();
        bad["secret"] = json!("unexpected");
        assert!(transaction_id(&serde_json::to_vec(&bad).unwrap()).is_err());
        let duplicate = tx.to_string().replacen(
            "\"public_key\":",
            "\"public_key\":\"bad\",\"public_key\":",
            1,
        );
        assert!(transaction_id(duplicate.as_bytes()).is_err());
        let mut bad = tx.clone();
        bad["signature"] = json!("00".repeat(64));
        assert!(transaction_id(&serde_json::to_vec(&bad).unwrap()).is_err());
    }
    #[test]
    fn routes_auth_and_mainnet_lock() {
        let dir = TestDir::new();
        let g = dir.gateway();
        let (tx, id) = fixture();
        let address = tx["payload"]["sender"].as_str().unwrap();
        for path in [
            format!("/v1/accounts/{address}"),
            format!("/v1/accounts/{address}/transactions/2"),
            format!("/v1/transactions/{id}/status"),
            "/v1/blocks/1".into(),
        ] {
            assert!(allowed("GET", &path));
        }
        for path in [
            "/v1/status?x=1",
            "/v1/blocks/0",
            "/v1/blocks/01",
            "/v1/identity/snapshot",
            "/v1/mainnet/status",
            "/v1/accounts/%2e%2e",
        ] {
            assert!(!allowed("GET", path));
        }
        let no_relay = |_: u16, _: &http::Request| -> Result<(u16, Value)> {
            panic!("must not reach validator")
        };
        assert_eq!(
            g.process(&mut request("GET", CAPABILITIES, false, b""), no_relay)
                .unwrap_err()
                .0,
            401
        );
        let (code, data) = g
            .process(&mut request("GET", CAPABILITIES, true, b""), no_relay)
            .unwrap();
        let info: Value = serde_json::from_slice(&data).unwrap();
        assert_eq!(code, 200);
        assert_eq!(info["served_chain_id"], DEVNET_CHAIN_ID);
        assert_eq!(info["real_spd"], false);
        assert_eq!(info["mainnet"]["transfer_enabled"], false);
        assert_eq!(info["mainnet"]["live_issuance_authorized"], false);
        assert_eq!(
            g.process(&mut request("POST", CAPABILITIES, true, b"{}"), no_relay)
                .unwrap_err()
                .0,
            404
        );
        assert_eq!(
            g.process(&mut request("POST", SUBMIT, true, b"{}"), no_relay)
                .unwrap_err()
                .0,
            400
        );
        assert!(g.queue.lock().unwrap().page("").unwrap().is_empty());
    }
    #[test]
    fn restart_replay_and_matching_devnet_finality_only() {
        let dir = TestDir::new();
        let (tx, id) = fixture();
        let data = serde_json::to_vec(&tx).unwrap();
        {
            let g = dir.gateway();
            let result = g
                .process(&mut request("POST", SUBMIT, true, &data), |port, req| {
                    assert_eq!(port, 28981);
                    assert_eq!(req.body, data);
                    // The database must already hold the exact original bytes before relay.
                    assert_eq!(g.queue.lock().unwrap().body(&id).unwrap().unwrap(), data);
                    Err(error(502, "test outage"))
                })
                .unwrap();
            assert_eq!(result.0, 503);
        }
        let g = dir.gateway();
        assert_eq!(g.queue.lock().unwrap().body(&id).unwrap().unwrap(), data);
        assert_eq!(
            g.process(&mut request("POST", SUBMIT, true, &data), |_, _| Ok(
                accepted(&id)
            ))
            .unwrap()
            .0,
            202
        );
        // Subsequent rejection cannot erase a previously queued transaction.
        assert_eq!(
            g.process(&mut request("POST", SUBMIT, true, &data), |_, _| Ok((
                422,
                json!({"error":"duplicate"})
            )))
            .unwrap()
            .0,
            422
        );
        let mut cursor = String::new();
        let posts = std::cell::Cell::new(0);
        for (wrong_id, chain) in [("wrong", DEVNET_CHAIN_ID), (id.as_str(), "other-chain")] {
            g.replay_once(&mut cursor, |_, req| {
                if req.method == "GET" {
                    Ok((
                        200,
                        json!({"id":wrong_id,"chain_id":chain,"finalized":true}),
                    ))
                } else {
                    posts.set(posts.get() + 1);
                    Ok((422, json!({"error":"rejected"})))
                }
            })
            .unwrap();
            assert!(g.queue.lock().unwrap().body(&id).unwrap().is_some());
        }
        assert_eq!(posts.get(), 2);
        g.replay_once(&mut cursor, |_, req| {
            assert_eq!(req.method, "GET");
            Ok((
                200,
                json!({"id":id,"chain_id":DEVNET_CHAIN_ID,"finalized":true}),
            ))
        })
        .unwrap();
        assert!(g.queue.lock().unwrap().page("").unwrap().is_empty());
    }
    #[test]
    fn initial_rejection_and_wrong_receipt() {
        let dir = TestDir::new();
        let g = dir.gateway();
        let (tx, id) = fixture();
        let data = serde_json::to_vec(&tx).unwrap();
        assert_eq!(
            g.process(&mut request("POST", SUBMIT, true, &data), |_, _| Ok((
                422,
                json!({"error":"invalid"})
            )))
            .unwrap()
            .0,
            422
        );
        assert!(g.queue.lock().unwrap().page("").unwrap().is_empty());
        assert_eq!(
            g.process(&mut request("POST", SUBMIT, true, &data), |_, _| Ok(
                accepted("wrong")
            ))
            .unwrap()
            .0,
            503
        );
        assert!(g.queue.lock().unwrap().body(&id).unwrap().is_some());
    }
    #[test]
    fn opens_python_sqlite_queue_without_migration() {
        let dir = TestDir::new();
        let (tx, id) = fixture();
        let data = serde_json::to_vec(&tx).unwrap();
        let status=std::process::Command::new("python3").arg("-c").arg("import os,sqlite3,sys; os.umask(0o077); c=sqlite3.connect(sys.argv[1]); c.execute('PRAGMA journal_mode=WAL'); c.execute('CREATE TABLE signed_pending(id TEXT PRIMARY KEY, body BLOB NOT NULL, created INTEGER NOT NULL)'); c.execute('INSERT INTO signed_pending VALUES(?,?,?)',(sys.argv[2],bytes.fromhex(sys.argv[3]),1)); c.commit(); c.close()")
            .arg(dir.0.join("queue.sqlite3")).arg(&id).arg(hex::encode(&data)).status().unwrap();
        assert!(status.success());
        let g = dir.gateway();
        assert_eq!(g.queue.lock().unwrap().body(&id).unwrap().unwrap(), data);
    }
}
