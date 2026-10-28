//! Small loopback-only HTTP/JSON adapter for the local DEVNET simulator.
//! Synchronous, one client at a time, no CORS, no TLS, not a production RPC.
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    time::Duration,
};

use crate::{
    address,
    node::{LocalNode, NodeError},
    tx::SignedTransfer,
    BASE_TRANSFER_GAS, SPD,
};
use serde_json::{json, Value};

const MAX_HEADERS: usize = 8192;
const MAX_BODY: usize = 64 * 1024;

struct Request {
    method: String,
    path: String,
    body: Vec<u8>,
}
struct Answer {
    code: u16,
    data: Value,
    fatal: bool,
}
fn response(code: u16, data: Value) -> Answer {
    Answer {
        code,
        data,
        fatal: false,
    }
}
fn failure(code: u16, message: impl Into<String>) -> Answer {
    response(code, json!({"error": message.into()}))
}

fn read_request(stream: &mut TcpStream) -> Result<Request, &'static str> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 2048];
    let end = loop {
        let read = stream
            .read(&mut chunk)
            .map_err(|_| "could not read request")?;
        if read == 0 {
            return Err("incomplete headers");
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(pos) = buffer.windows(4).position(|x| x == b"\r\n\r\n") {
            if pos + 4 > MAX_HEADERS {
                return Err("headers too large");
            }
            break pos + 4;
        }
        if buffer.len() > MAX_HEADERS {
            return Err("headers too large");
        }
    };
    let headers = std::str::from_utf8(&buffer[..end]).map_err(|_| "invalid header encoding")?;
    let mut lines = headers.split("\r\n");
    let request_line = lines.next().ok_or("missing request line")?;
    let mut parts = request_line.split(' ');
    let method = parts.next().ok_or("missing method")?;
    let path = parts.next().ok_or("missing path")?;
    let http_version = parts.next().ok_or("missing HTTP version")?;
    if parts.next().is_some() || http_version != "HTTP/1.1" && http_version != "HTTP/1.0" {
        return Err("unsupported HTTP request");
    }
    if !matches!(method, "GET" | "POST") {
        return Err("unsupported method");
    }
    if !path.starts_with('/') || path.contains('?') || path.contains('#') || path.len() > 512 {
        return Err("invalid RPC path");
    }
    let mut content_length = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':').ok_or("malformed header")?;
        if name.trim().eq_ignore_ascii_case("transfer-encoding") {
            return Err("chunked requests are not supported");
        }
        if name.trim().eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err("duplicate content-length");
            }
            let value = value
                .trim()
                .parse::<usize>()
                .map_err(|_| "invalid content-length")?;
            if value > MAX_BODY {
                return Err("request body too large");
            }
            content_length = Some(value);
        }
    }
    let length = content_length.unwrap_or(0);
    if method == "POST" && content_length.is_none() {
        return Err("content-length required");
    }
    if method == "GET" && length != 0 {
        return Err("GET must not include a body");
    }
    let mut body = buffer[end..].to_vec();
    if body.len() > length {
        return Err("request body is longer than content-length");
    }
    while body.len() < length {
        let n = stream
            .read(&mut chunk)
            .map_err(|_| "incomplete request body")?;
        if n == 0 || body.len() + n > length {
            return Err("invalid request body length");
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Ok(Request {
        method: method.into(),
        path: path.into(),
        body,
    })
}

fn process(request: Request, node: &mut LocalNode) -> Answer {
    let ledger = &node.store.ledger;
    if request.method == "GET" && request.path == "/v1/status" {
        return response(
            200,
            json!({
                "network": "LOCAL_DEVNET_NOT_FINAL",
                "chain_id": ledger.chain_id,
                "height": ledger.height(),
                "genesis_hash": ledger.genesis_hash,
                "state_root": ledger.state_root(),
                "latest_hash": ledger.blocks.last().map(|b| b.hash.as_str()),
                "pending": node.pending.len(),
                "consensus": false,
                "p2p": false,
                "real_usdt": false
            }),
        );
    }
    if request.method == "GET" && request.path == "/v1/fees" {
        return response(
            200,
            json!({
                "asset": SPD, "gas_for_transfer": BASE_TRANSFER_GAS,
                "minimum_gas_price_spd_atomic": 1,
                "formula": "gas_for_transfer * max_fee_per_gas",
                "usd_pegged": false,
                "note": "not a $1 peg"
            }),
        );
    }
    if request.method == "GET" && request.path.starts_with("/v1/accounts/") {
        let addr = &request.path["/v1/accounts/".len()..];
        if !address::validate(addr) {
            return failure(400, "invalid Spider address");
        }
        return response(
            200,
            json!({
                "chain_id": ledger.chain_id,
                "height": ledger.height(), "address": addr,
                "nonce": ledger.nonce(addr),
                "balances": ledger.accounts.get(addr).map(|a| a.balances.clone()).unwrap_or_default(),
                "finality": "local_only_not_consensus_final"
            }),
        );
    }
    if request.method == "GET" && request.path.starts_with("/v1/blocks/") {
        let value = &request.path["/v1/blocks/".len()..];
        let Ok(height) = value.parse::<u64>() else {
            return failure(400, "invalid height");
        };
        let Some(index) = height.checked_sub(1).and_then(|x| usize::try_from(x).ok()) else {
            return failure(400, "invalid height");
        };
        return match ledger.blocks.get(index) {
            Some(block) => response(200, json!({"block": block, "finality": "local_only"})),
            None => failure(404, "unknown block"),
        };
    }
    if request.method == "GET" && request.path.starts_with("/v1/transactions/") {
        let id = &request.path["/v1/transactions/".len()..];
        if id.len() != 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return failure(400, "invalid transaction id");
        }
        for block in &ledger.blocks {
            for transaction in &block.transactions {
                if transaction.id() == id {
                    return response(
                        200,
                        json!({
                            "id": id, "transaction": transaction,
                            "status": "local_block_not_finalized", "height": block.height
                        }),
                    );
                }
            }
        }
        for transaction in &node.pending {
            if transaction.id() == id {
                return response(
                    200,
                    json!({"id": id, "transaction": transaction, "status": "pending"}),
                );
            }
        }
        return failure(404, "transaction not found");
    }
    if request.method == "POST" && request.path == "/v1/transactions" {
        let tx: SignedTransfer = match serde_json::from_slice(&request.body) {
            Ok(tx) => tx,
            Err(_) => return failure(400, "invalid SignedTransfer JSON"),
        };
        return match node.submit(tx) {
            Ok(id) => response(202, json!({"id": id, "status": "pending", "final": false})),
            Err(e) => failure(422, e.to_string()),
        };
    }
    if request.method == "POST" && request.path == "/v1/dev/produce-block" {
        if !request.body.is_empty() {
            return failure(400, "endpoint accepts an empty body");
        }
        return match node.produce_block() {
            Ok(block) => response(
                200,
                json!({
                    "height": block.height, "hash": block.hash,
                    "transactions": block.transactions.len(), "final": false
                }),
            ),
            Err(NodeError::Storage(e)) => Answer {
                code: 500,
                data: json!({"error": e.to_string(), "fatal": true}),
                fatal: true,
            },
            Err(e) => failure(422, e.to_string()),
        };
    }
    failure(404, "unknown RPC endpoint")
}

fn send(stream: &mut TcpStream, answer: Answer) -> io::Result<()> {
    let body = serde_json::to_vec(&answer.data).unwrap_or_else(|_| b"{}".to_vec());
    let reason = match answer.code {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        404 => "Not Found",
        422 => "Unprocessable Entity",
        _ => "Internal Server Error",
    };
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        answer.code, reason, body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(&body)?;
    stream.flush()
}

pub fn serve(mut node: LocalNode, port: u16) -> Result<(), Box<dyn std::error::Error>> {
    // Loopback is intentionally hardcoded. Exposing this API publicly is unsafe.
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    println!("Spider local DEVNET at http://127.0.0.1:{port}");
    println!("No BFT, no P2P, no real USDT, no production keys. Never expose this port.");
    for accepted in listener.incoming() {
        let mut stream = accepted?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        stream.set_write_timeout(Some(Duration::from_secs(3)))?;
        let answer = match read_request(&mut stream) {
            Ok(request) => process(request, &mut node),
            Err(reason) => failure(400, reason),
        };
        let fatal = answer.fatal;
        let _ = send(&mut stream, answer);
        if fatal {
            return Err("block persistence failure; halting to avoid inconsistent state".into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn request_parsing_rejects_invalid_header_and_bodies() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let worker = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            assert!(read_request(&mut stream).is_err());
        });
        let mut client = TcpStream::connect(addr).unwrap();
        client.write_all(b"POST /v1/transactions HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
        client.flush().unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn response_has_correct_length() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let worker = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            send(&mut stream, response(200, json!({"ok": true}))).unwrap();
        });
        let mut client = TcpStream::connect(addr).unwrap();
        let mut out = String::new();
        client.read_to_string(&mut out).unwrap();
        assert!(out.contains("HTTP/1.1 200 OK"));
        assert!(out.contains("Content-Length: 11"));
        worker.join().unwrap();
    }
}
