//! Spider P2P v0.3: deliberately loopback-only, untrusted, one-hop devnet transport.
//!
//! This is NOT a consensus protocol. A received block can pass local state
//! validation without being globally finalized. Never connect real funds.
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    time::Duration,
};

use serde::{Deserialize, Serialize};

use crate::{block::Block, node::LocalNode, tx::SignedTransfer};

const WIRE_VERSION: u16 = 1;
const MAX_FRAME: usize = 4 * 1024 * 1024;
const MAX_SYNC_BLOCKS: u16 = 128;
const IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncReport {
    pub local_height: u64,
    pub peer_height: u64,
    pub imported_blocks: u16,
    pub local_tip_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum Message {
    Hello {
        version: u16,
        chain_id: String,
        genesis_hash: String,
    },
    Status {
        version: u16,
        chain_id: String,
        genesis_hash: String,
        height: u64,
    },
    GetBlock {
        height: u64,
    },
    Block {
        block: Option<Block>,
    },
    Submit {
        transaction: SignedTransfer,
    },
    Accepted {
        transaction_id: String,
        height: u64,
        block_hash: String,
    },
    Error {
        reason: String,
    },
}

fn check_loopback(address: SocketAddr) -> Result<(), String> {
    if address.ip().is_loopback() {
        Ok(())
    } else {
        Err("P2P v0.3 only permits loopback peers; no public networking".into())
    }
}

fn read_message(stream: &mut TcpStream) -> Result<Message, String> {
    let mut header = [0u8; 4];
    stream
        .read_exact(&mut header)
        .map_err(|e| format!("P2P header read: {e}"))?;
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err("P2P frame size outside allowed range".into());
    }
    let mut bytes = vec![0u8; len];
    stream
        .read_exact(&mut bytes)
        .map_err(|e| format!("P2P payload read: {e}"))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("invalid P2P message: {e}"))
}

fn write_message(stream: &mut TcpStream, message: &Message) -> Result<(), String> {
    let bytes = serde_json::to_vec(message).map_err(|e| e.to_string())?;
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        return Err("outgoing P2P frame too large".into());
    }
    let size = u32::try_from(bytes.len()).map_err(|_| "P2P frame length overflow")?;
    stream
        .write_all(&size.to_be_bytes())
        .map_err(|e| format!("P2P header write: {e}"))?;
    stream
        .write_all(&bytes)
        .map_err(|e| format!("P2P payload write: {e}"))?;
    stream.flush().map_err(|e| format!("P2P flush: {e}"))
}

fn configure(stream: &TcpStream) -> Result<(), String> {
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(IO_TIMEOUT))
        .map_err(|e| e.to_string())
}

fn incoming(stream: &mut TcpStream, node: &mut LocalNode) -> Result<(), String> {
    let first = read_message(stream)?;
    let ledger = &node.store.ledger;
    match first {
        Message::Hello {
            version,
            chain_id,
            genesis_hash,
        } if version == WIRE_VERSION
            && chain_id == ledger.chain_id
            && genesis_hash == ledger.genesis_hash => {}
        _ => {
            write_message(
                stream,
                &Message::Error {
                    reason: "protocol, chain ID or genesis mismatch".into(),
                },
            )?;
            return Ok(());
        }
    }
    write_message(
        stream,
        &Message::Status {
            version: WIRE_VERSION,
            chain_id: ledger.chain_id.clone(),
            genesis_hash: ledger.genesis_hash.clone(),
            height: ledger.height(),
        },
    )?;

    // A connection carries at most one command following its authenticated-by-
    // genesis handshake. There is no identity authentication in this devnet.
    let request = match read_message(stream) {
        Ok(message) => message,
        Err(_) => return Ok(()), // status-only connections close after Hello
    };
    let response = match request {
        Message::GetBlock { height } => {
            let block = height
                .checked_sub(1)
                .and_then(|index| usize::try_from(index).ok())
                .and_then(|index| node.store.ledger.blocks.get(index))
                .cloned();
            Message::Block { block }
        }
        Message::Submit { transaction } => {
            // UNSAFE for production: demo producer creates a local block without
            // BFT signatures. This is explicitly for two-node functional tests.
            match node.submit(transaction) {
                Ok(transaction_id) => match node.produce_block() {
                    Ok(block) => Message::Accepted {
                        transaction_id,
                        height: block.height,
                        block_hash: block.hash,
                    },
                    Err(error) => return Err(format!("fatal local block commit: {error}")),
                },
                Err(error) => Message::Error {
                    reason: format!("transaction rejected: {error}"),
                },
            }
        }
        _ => Message::Error {
            reason: "unsupported P2P request".into(),
        },
    };
    write_message(stream, &response)
}

/// One local test node, accepting only loopback connections. `max_sessions`
/// allows deterministic tests to stop the server without background threads.
pub fn serve_sessions(
    listener: TcpListener,
    mut node: LocalNode,
    max_sessions: Option<usize>,
) -> Result<(), String> {
    let address = listener.local_addr().map_err(|e| e.to_string())?;
    check_loopback(address)?;
    let mut accepted = 0usize;
    for connection in listener.incoming() {
        let mut stream = connection.map_err(|e| e.to_string())?;
        configure(&stream)?;
        if let Err(error) = incoming(&mut stream, &mut node) {
            if error.starts_with("fatal local block commit:") {
                return Err(error);
            }
            eprintln!("Spider P2P rejected connection: {error}");
        }
        accepted += 1;
        if max_sessions.is_some_and(|limit| accepted >= limit) {
            return Ok(());
        }
    }
    Ok(())
}

pub fn serve(node: LocalNode, port: u16) -> Result<(), String> {
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    println!("Spider P2P dev-only listener on 127.0.0.1:{port}; NO BFT finality, NO TLS.");
    serve_sessions(listener, node, None)
}

struct Client {
    stream: TcpStream,
    height: u64,
}
impl Client {
    fn connect(address: SocketAddr, node: &LocalNode) -> Result<Self, String> {
        check_loopback(address)?;
        let mut stream =
            TcpStream::connect_timeout(&address, IO_TIMEOUT).map_err(|e| e.to_string())?;
        configure(&stream)?;
        let ledger = &node.store.ledger;
        write_message(
            &mut stream,
            &Message::Hello {
                version: WIRE_VERSION,
                chain_id: ledger.chain_id.clone(),
                genesis_hash: ledger.genesis_hash.clone(),
            },
        )?;
        match read_message(&mut stream)? {
            Message::Status {
                version,
                chain_id,
                genesis_hash,
                height,
            } if version == WIRE_VERSION
                && chain_id == ledger.chain_id
                && genesis_hash == ledger.genesis_hash =>
            {
                Ok(Self { stream, height })
            }
            Message::Error { reason } => Err(format!("peer rejected handshake: {reason}")),
            _ => Err("invalid or mismatched peer status".into()),
        }
    }

    fn request(&mut self, message: Message) -> Result<Message, String> {
        write_message(&mut self.stream, &message)?;
        read_message(&mut self.stream)
    }
}

/// Pull one batch (up to 128) of locally validated, NOT finalized blocks.
/// Divergent tips and different genesis configurations are rejected; no fork choice.
pub fn sync_from(
    node: &mut LocalNode,
    peer: SocketAddr,
    max_blocks: u16,
) -> Result<SyncReport, String> {
    if !node.pending.is_empty() {
        return Err("refusing sync while pending local transactions exist".into());
    }
    if max_blocks == 0 || max_blocks > MAX_SYNC_BLOCKS {
        return Err("max_blocks must be between 1 and 128".into());
    }
    let status = Client::connect(peer, node)?;
    let remote_height = status.height;
    let old_height = node.store.ledger.height();
    drop(status);

    // Before taking any new block, make sure the peer extends our existing tip.
    if old_height > 0 {
        if remote_height < old_height {
            return Err("peer is behind local tip; cannot verify common history".into());
        }
        let mut client = Client::connect(peer, node)?;
        let reply = client.request(Message::GetBlock { height: old_height })?;
        let local_hash = &node.store.ledger.blocks[(old_height - 1) as usize].hash;
        match reply {
            Message::Block { block: Some(block) } if &block.hash == local_hash => {}
            _ => return Err("divergent chain tip: no fork resolution without SpiderBFT".into()),
        }
    }

    let mut imported = 0u16;
    while node.store.ledger.height() < remote_height && imported < max_blocks {
        let expected_height = node
            .store
            .ledger
            .height()
            .checked_add(1)
            .ok_or("height overflow")?;
        let mut client = Client::connect(peer, node)?;
        let response = client.request(Message::GetBlock {
            height: expected_height,
        })?;
        let block = match response {
            Message::Block { block: Some(block) } if block.height == expected_height => block,
            _ => return Err("peer omitted or altered requested block".into()),
        };
        // The durable storage layer independently validates signatures, roots,
        // heights and previous hashes before acknowledging the imported block.
        node.store
            .commit_block(block)
            .map_err(|e| format!("invalid peer block: {e}"))?;
        imported += 1;
    }
    let tip = node.store.ledger.blocks.last().map_or_else(
        || node.store.ledger.genesis_hash.clone(),
        |block| block.hash.clone(),
    );
    Ok(SyncReport {
        local_height: node.store.ledger.height(),
        peer_height: remote_height,
        imported_blocks: imported,
        local_tip_hash: tip,
    })
}

/// Submit a signed devnet transfer to a loopback peer. The peer creates a
/// local unfinalized block immediately; this is NOT consensus or mainnet relay.
pub fn submit_to_peer(
    node: &LocalNode,
    peer: SocketAddr,
    tx: SignedTransfer,
) -> Result<(String, u64), String> {
    let mut client = Client::connect(peer, node)?;
    match client.request(Message::Submit { transaction: tx })? {
        Message::Accepted {
            transaction_id,
            height,
            ..
        } => Ok((transaction_id, height)),
        Message::Error { reason } => Err(format!("peer transaction error: {reason}")),
        _ => Err("unexpected transaction acknowledgement".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn protects_against_non_loopback_addresses() {
        assert!(check_loopback("127.0.0.1:5500".parse().unwrap()).is_ok());
        assert!(check_loopback("8.8.8.8:5500".parse().unwrap()).is_err());
    }

    #[test]
    fn rejects_oversized_frame_before_reading_payload() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut connection, _) = listener.accept().unwrap();
            assert!(read_message(&mut connection)
                .unwrap_err()
                .contains("frame size"));
        });
        let mut client = TcpStream::connect(address).unwrap();
        client
            .write_all(&((MAX_FRAME as u32) + 1).to_be_bytes())
            .unwrap();
        handle.join().unwrap();
    }
}
