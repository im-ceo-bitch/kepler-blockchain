//! SpiderBFT v0.4.2: loopback-only, authenticated consensus message transport.
//!
//! A real TCP connection carries separately signed research prevotes,
//! precommits and timeouts. Each receiving process verifies membership,
//! signatures, height, round, chain and genesis before recording a message.
//!
//! WARNING: This is NOT consensus. No leader proposal protocol, no correct
//! cross-round BFT locking/unlocking, no durable received message WAL, no TLS,
//! no validator-to-validator membership authentication and NO block finality.
//! Do not expose this listener on a public interface or connect real money.
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    time::Duration,
};

use serde::{Deserialize, Serialize};

use crate::bft_proposal::SignedProposal;
use crate::bft_roundbook::RoundBook;
use crate::bft_session::JournalSession;
use crate::consensus::{
    Certificate, SignedTimeout, SignedVote, TimeoutCertificate, ValidatorSet, VoteStep,
    MAX_VOTE_ROUND,
};

pub const WIRE_VERSION: u16 = 1;
const MAX_FRAME_BYTES: usize = 16 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum BftMessage {
    Proposal(SignedProposal),
    Vote(SignedVote),
    Timeout(SignedTimeout),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum WireMessage {
    Hello {
        version: u16,
        chain_id: String,
        genesis_hash: String,
        validator_set_hash: String,
        height: u64,
        round: u32,
    },
    HelloAccepted,
    Payload(BftMessage),
    Recorded {
        is_new: bool,
    },
    Rejected {
        reason: String,
    },
}

fn ensure_loopback(address: SocketAddr) -> Result<(), String> {
    if !address.ip().is_loopback() {
        return Err("SpiderBFT research transport permits only localhost".into());
    }
    Ok(())
}

fn configure(stream: &TcpStream) -> Result<(), String> {
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(IO_TIMEOUT))
        .map_err(|e| e.to_string())
}

fn write_frame(stream: &mut TcpStream, packet: &WireMessage) -> Result<(), String> {
    let bytes = serde_json::to_vec(packet).map_err(|e| e.to_string())?;
    if bytes.is_empty() || bytes.len() > MAX_FRAME_BYTES {
        return Err("BFT frame exceeds maximum size".into());
    }
    let length = u32::try_from(bytes.len()).map_err(|_| "BFT frame length overflow")?;
    stream
        .write_all(&length.to_be_bytes())
        .map_err(|e| e.to_string())?;
    stream.write_all(&bytes).map_err(|e| e.to_string())
}

fn read_frame(stream: &mut TcpStream) -> Result<WireMessage, String> {
    let mut length = [0u8; 4];
    stream
        .read_exact(&mut length)
        .map_err(|e| format!("BFT frame header: {e}"))?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > MAX_FRAME_BYTES {
        return Err("BFT frame length out of bounds".into());
    }
    let mut data = vec![0u8; length];
    stream
        .read_exact(&mut data)
        .map_err(|e| format!("BFT frame body: {e}"))?;
    serde_json::from_slice(&data).map_err(|e| format!("invalid BFT frame: {e}"))
}

/// Bounded, in-memory *research inbox*, keyed to one height and one round.
/// Messages are validated individually. An inbox quorum is only evidence of
/// collected signatures, NOT a rule for durable ledger commitment.
#[derive(Clone)]
pub struct BftInbox {
    set: ValidatorSet,
    height: u64,
    round: u32,
    votes: BTreeMap<(bool, String), SignedVote>,
    timeouts: BTreeMap<String, SignedTimeout>,
    proposal: Option<SignedProposal>,
}

impl BftInbox {
    pub fn new(set: ValidatorSet, height: u64, round: u32) -> Result<Self, String> {
        set.ensure_valid().map_err(|e| e.to_string())?;
        if height == 0 || round > MAX_VOTE_ROUND {
            return Err("invalid inbox height or round".into());
        }
        Ok(Self {
            set,
            height,
            round,
            votes: BTreeMap::new(),
            timeouts: BTreeMap::new(),
            proposal: None,
        })
    }

    /// False means identical retransmission. Conflicting signed messages are
    /// rejected rather than quietly counted twice.
    pub fn record(&mut self, message: BftMessage) -> Result<bool, String> {
        match message {
            BftMessage::Proposal(proposal) => {
                if proposal.height != self.height || proposal.round != self.round {
                    return Err("proposal height/round does not match inbox".into());
                }
                proposal.verify(&self.set).map_err(|e| e.to_string())?;
                if let Some(existing) = &self.proposal {
                    return if existing == &proposal {
                        Ok(false)
                    } else {
                        Err("conflicting signed proposer block".into())
                    };
                }
                self.proposal = Some(proposal);
                Ok(true)
            }
            BftMessage::Vote(vote) => {
                if vote.height != self.height || vote.round != self.round {
                    return Err("vote height/round does not match inbox".into());
                }
                vote.verify(&self.set).map_err(|e| e.to_string())?;
                let key = (vote.step == VoteStep::Precommit, vote.signer.clone());
                if let Some(existing) = self.votes.get(&key) {
                    return if existing == &vote {
                        Ok(false)
                    } else {
                        Err("conflicting signed vote from validator".into())
                    };
                }
                if self.votes.len() >= self.set.members.len() * 2 {
                    return Err("vote inbox capacity exceeded".into());
                }
                self.votes.insert(key, vote);
                Ok(true)
            }
            BftMessage::Timeout(timeout) => {
                if timeout.height != self.height || timeout.round != self.round {
                    return Err("timeout height/round does not match inbox".into());
                }
                timeout.verify(&self.set).map_err(|e| e.to_string())?;
                if let Some(existing) = self.timeouts.get(&timeout.signer) {
                    return if existing == &timeout {
                        Ok(false)
                    } else {
                        Err("conflicting signed timeout from validator".into())
                    };
                }
                if self.timeouts.len() >= self.set.members.len() {
                    return Err("timeout inbox capacity exceeded".into());
                }
                self.timeouts.insert(timeout.signer.clone(), timeout);
                Ok(true)
            }
        }
    }

    pub fn proposal(&self) -> Option<&SignedProposal> {
        self.proposal.as_ref()
    }
    pub fn vote_count(&self) -> usize {
        self.votes.len()
    }
    pub fn timeout_count(&self) -> usize {
        self.timeouts.len()
    }

    /// Verify a certificate of already-collected votes. This certificate is
    /// NOT sufficient to finalize a block without a full BFT state machine.
    pub fn vote_certificate(&self, step: VoteStep, block_hash: &str) -> Option<Certificate> {
        let votes = self
            .votes
            .values()
            .filter(|v| v.step == step && v.block_hash == block_hash)
            .cloned()
            .collect();
        let certificate = Certificate { votes };
        certificate
            .verify(&self.set, step, self.height, self.round, block_hash)
            .ok()
            .map(|_| certificate)
    }

    pub fn timeout_certificate(&self) -> Option<TimeoutCertificate> {
        let certificate = TimeoutCertificate {
            votes: self.timeouts.values().cloned().collect(),
        };
        certificate
            .verify(&self.set, self.height, self.round)
            .ok()
            .map(|_| certificate)
    }
}

/// Accept a bounded number of connections on one loopback listener. Each
/// connection starts with a network/set-specific handshake, then one signed
/// message. No keys are ever transmitted over the wire.
pub fn serve_sessions(
    listener: TcpListener,
    set: ValidatorSet,
    height: u64,
    round: u32,
    max_sessions: usize,
) -> Result<BftInbox, String> {
    ensure_loopback(listener.local_addr().map_err(|e| e.to_string())?)?;
    if max_sessions == 0 || max_sessions > 10_000 {
        return Err("sessions must be between 1 and 10,000".into());
    }
    let mut inbox = BftInbox::new(set, height, round)?;
    for _ in 0..max_sessions {
        let (mut stream, remote) = listener.accept().map_err(|e| e.to_string())?;
        if ensure_loopback(remote).is_err() {
            continue;
        }
        configure(&stream)?;
        if let Err(reason) = receive_one(&mut stream, &mut inbox) {
            eprintln!("SpiderBFT research peer rejected: {reason}");
        }
    }
    Ok(inbox)
}

fn receive_one(stream: &mut TcpStream, inbox: &mut BftInbox) -> Result<(), String> {
    let set = inbox.set.clone();
    let height = inbox.height;
    let round = inbox.round;
    receive_one_with(stream, &set, height, round, |message| inbox.record(message))
}

fn receive_one_with<F>(
    stream: &mut TcpStream,
    set: &ValidatorSet,
    height: u64,
    round: u32,
    mut record: F,
) -> Result<(), String>
where
    F: FnMut(BftMessage) -> Result<bool, String>,
{
    let valid = matches!(read_frame(stream)?, WireMessage::Hello {
        version, chain_id, genesis_hash, validator_set_hash, height: h, round: r,
    } if version == WIRE_VERSION && chain_id == set.chain_id &&
         genesis_hash == set.genesis_hash &&
         validator_set_hash == set.hash() && h == height && r == round);
    if !valid {
        write_frame(
            stream,
            &WireMessage::Rejected {
                reason: "wrong BFT network or round".into(),
            },
        )?;
        return Ok(());
    }
    write_frame(stream, &WireMessage::HelloAccepted)?;
    match read_frame(stream)? {
        WireMessage::Payload(message) => {
            let reply = match record(message) {
                Ok(is_new) => WireMessage::Recorded { is_new },
                Err(reason) => WireMessage::Rejected { reason },
            };
            write_frame(stream, &reply)
        }
        _ => write_frame(
            stream,
            &WireMessage::Rejected {
                reason: "expected signed BFT payload".into(),
            },
        ),
    }
}

/// Research server with a durable, replay-verified receive journal. The
/// journal validates proposal execution and vote ordering; no block commits.
/// Still localhost-only, single-writer and NOT a production consensus node.
pub fn serve_journal_sessions(
    listener: TcpListener,
    mut journal: JournalSession,
    max_sessions: usize,
) -> Result<JournalSession, String> {
    ensure_loopback(listener.local_addr().map_err(|e| e.to_string())?)?;
    if max_sessions == 0 || max_sessions > 10_000 {
        return Err("sessions must be between 1 and 10,000".into());
    }
    for _ in 0..max_sessions {
        let (mut stream, remote) = listener.accept().map_err(|e| e.to_string())?;
        if ensure_loopback(remote).is_err() {
            continue;
        }
        configure(&stream)?;
        let set = journal.session().validators().clone();
        let height = journal.session().height();
        let round = journal.session().round();
        if let Err(reason) = receive_one_with(&mut stream, &set, height, round, |message| {
            journal.accept(message)
        }) {
            eprintln!("SpiderBFT journal peer rejected: {reason}");
        }
    }
    Ok(journal)
}

/// Receive authenticated research messages into the crash-replayable
/// multi-round journal. The caller, not this transport, decides whether to
/// advance a round; in particular no block is finalized or applied here.
/// Research-only loopback; one owner for the journal directory.
pub fn serve_round_book_sessions(
    listener: TcpListener,
    mut book: RoundBook,
    max_sessions: usize,
) -> Result<RoundBook, String> {
    ensure_loopback(listener.local_addr().map_err(|e| e.to_string())?)?;
    if max_sessions == 0 || max_sessions > 10_000 {
        return Err("sessions must be between 1 and 10,000".into());
    }
    for _ in 0..max_sessions {
        let (mut stream, remote) = listener.accept().map_err(|e| e.to_string())?;
        if ensure_loopback(remote).is_err() {
            continue;
        }
        configure(&stream)?;
        let set = book.validators().clone();
        let height = book.height();
        let round = book.round();
        if let Err(reason) = receive_one_with(&mut stream, &set, height, round, |message| {
            book.accept(message)
        }) {
            eprintln!("SpiderBFT round book peer rejected: {reason}");
        }
    }
    Ok(book)
}

/// Send a signed consensus research message over real TCP to another process.
/// This does not authorize finalizing a ledger block.
pub fn send(
    peer: SocketAddr,
    set: &ValidatorSet,
    height: u64,
    round: u32,
    message: BftMessage,
) -> Result<bool, String> {
    ensure_loopback(peer)?;
    set.ensure_valid().map_err(|e| e.to_string())?;
    let mut stream = TcpStream::connect_timeout(&peer, IO_TIMEOUT).map_err(|e| e.to_string())?;
    configure(&stream)?;
    write_frame(
        &mut stream,
        &WireMessage::Hello {
            version: WIRE_VERSION,
            chain_id: set.chain_id.clone(),
            genesis_hash: set.genesis_hash.clone(),
            validator_set_hash: set.hash(),
            height,
            round,
        },
    )?;
    match read_frame(&mut stream)? {
        WireMessage::HelloAccepted => {}
        WireMessage::Rejected { reason } => {
            return Err(format!("peer rejected handshake: {reason}"))
        }
        _ => return Err("unexpected BFT handshake reply".into()),
    }
    write_frame(&mut stream, &WireMessage::Payload(message))?;
    match read_frame(&mut stream)? {
        WireMessage::Recorded { is_new } => Ok(is_new),
        WireMessage::Rejected { reason } => Err(format!("peer rejected vote: {reason}")),
        _ => Err("unexpected BFT acknowledgement".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_non_localhost() {
        assert!(ensure_loopback("127.0.0.1:7744".parse().unwrap()).is_ok());
        assert!(ensure_loopback("8.8.8.8:7744".parse().unwrap()).is_err());
    }

    #[test]
    fn length_limit_rejected_before_allocating_payload() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let thread = std::thread::spawn(move || {
            let (mut server, _) = listener.accept().unwrap();
            assert!(read_frame(&mut server)
                .unwrap_err()
                .contains("length out of bounds"));
        });
        let mut client = TcpStream::connect(address).unwrap();
        client
            .write_all(&((MAX_FRAME_BYTES as u32) + 1).to_be_bytes())
            .unwrap();
        thread.join().unwrap();
    }
}
