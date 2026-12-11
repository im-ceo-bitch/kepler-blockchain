//! Separate native V3 rehearsal transport. No remote signing or live node entrypoint.
//! The caller must supply reviewed certificate/validator bindings, a locally
//! validated set and a single-owner consensus actor. No production activation.
#![forbid(unsafe_code)]
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    server::WebPkiClientVerifier,
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use serde::{Deserialize, Serialize};
use spider_chain::{
    bft_phase2::{Ballot, Phase2Quorum, Phase2Vote},
    codec,
    consensus::{ValidatorSet, VoteStep},
    secured_reactor::v3_round_change::{RoundCertificate, RoundReport, DOMAIN_PREFIX},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    sync::Arc,
    time::{Duration, Instant},
};

const ALPN: &[u8] = b"spider-m01-v3-vote/1";
const MAGIC: &[u8; 4] = b"M03V";
const MAX_FRAME: usize = 256 * 1024;
const ACK: [u8; 4] = *b"M03A";

fn err(e: impl std::fmt::Display) -> String { e.to_string() }

#[derive(Clone)]
pub struct ServerTls(Arc<ServerConfig>);
#[derive(Clone)]
pub struct ClientTls(Arc<ClientConfig>);

pub fn server_config(roots: RootCertStore, chain: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>) -> Result<ServerTls, String> {
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots)).build().map_err(err)?;
    let mut config = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key).map_err(err)?;
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.max_early_data_size = 0;
    Ok(ServerTls(Arc::new(config)))
}

pub fn client_config(roots: RootCertStore, chain: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>) -> Result<ClientTls, String> {
    let mut config = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key).map_err(err)?;
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.enable_early_data = false;
    Ok(ClientTls(Arc::new(config)))
}

#[derive(Clone, Debug)]
pub struct Peer {
    pub certificate_sha256: String,
    pub validator: String,
}

fn check_peers(peers: &[Peer], set: &ValidatorSet) -> Result<(), String> {
    set.ensure_valid().map_err(err)?;
    if !set.chain_id.starts_with(DOMAIN_PREFIX) || peers.is_empty() || peers.len() > set.members.len() {
        return Err("invalid V3 peer domain or count".into());
    }
    let mut pins = BTreeSet::new();
    let mut keys = BTreeSet::new();
    for peer in peers {
        if peer.certificate_sha256.len() != 64
            || !peer.certificate_sha256.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || set.voting_power(&peer.validator).is_none()
            || !pins.insert(&peer.certificate_sha256) || !keys.insert(&peer.validator) {
            return Err("invalid or duplicate certificate/validator binding".into());
        }
    }
    Ok(())
}

fn authenticated_peer<'a>(certs: Option<&[CertificateDer<'_>]>, alpn: Option<&[u8]>, peers: &'a [Peer]) -> Result<&'a Peer, String> {
    if alpn != Some(ALPN) { return Err("wrong V3 ALPN".into()); }
    let cert = certs.and_then(|chain| chain.first()).ok_or("peer certificate missing")?;
    let pin = codec::hex_hash(cert.as_ref());
    peers.iter().find(|peer| peer.certificate_sha256 == pin).ok_or_else(|| "unapproved TLS peer".into())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case", deny_unknown_fields)]
pub enum Message {
    Vote(Phase2Vote),
    RoundReport(RoundReport),
}

impl Message {
    /// No request-to-sign variant. Sender's consensus identity must match its
    /// authenticated TLS certificate. Receipt is not a finality certificate.
    pub fn verify(&self, set: &ValidatorSet, peer: &Peer, height: u64, round: u32) -> Result<(), String> {
        check_peers(std::slice::from_ref(peer), set)?;
        if height == 0 || round > spider_chain::consensus::MAX_VOTE_ROUND { return Err("invalid local consensus slot".into()); }
        match self {
            Self::Vote(vote) if vote.signer == peer.validator && vote.height == height && vote.round == round => { vote.verify(set).map_err(err)?; }
            Self::RoundReport(report) if report.signer == peer.validator && report.height == height && report.target_round == round => { report.verify(set)?; }
            _ => return Err("wrong validator or inactive consensus slot".into()),
        }
        Ok(())
    }
}

/// Bounded single-slot inbox for the future autonomous consensus actor. No
/// transport receipt can cause a signature or state transition. Equivocation
/// is reported as an error, not counted twice. Actor owns durable state.
pub struct RoundInbox {
    set: ValidatorSet,
    height: u64,
    round: u32,
    prevotes: BTreeMap<String, Phase2Vote>,
    precommits: BTreeMap<String, Phase2Vote>,
    reports: BTreeMap<String, RoundReport>,
}
impl RoundInbox {
    pub fn new(set: ValidatorSet, height: u64, round: u32) -> Result<Self, String> {
        set.ensure_valid().map_err(err)?;
        if !set.chain_id.starts_with(DOMAIN_PREFIX) || height == 0 || round > spider_chain::consensus::MAX_VOTE_ROUND {
            return Err("invalid V3 inbox slot".into());
        }
        Ok(Self { set, height, round, prevotes: BTreeMap::new(), precommits: BTreeMap::new(), reports: BTreeMap::new() })
    }
    pub fn observe(&mut self, peer: &Peer, message: Message) -> Result<bool, String> {
        message.verify(&self.set, peer, self.height, self.round)?;
        match message {
            Message::Vote(vote) => {
                let book = match vote.step { VoteStep::Prevote => &mut self.prevotes, VoteStep::Precommit => &mut self.precommits };
                if let Some(old) = book.get(&vote.signer) {
                    return if old == &vote { Ok(false) } else { Err("conflicting authenticated vote".into()) };
                }
                book.insert(vote.signer.clone(), vote);
            }
            Message::RoundReport(report) => {
                if let Some(old) = self.reports.get(&report.signer) {
                    return if old.signature == report.signature { Ok(false) } else { Err("conflicting authenticated round report".into()) };
                }
                self.reports.insert(report.signer.clone(), report);
            }
        }
        Ok(true)
    }
    pub fn vote_qc(&self, step: VoteStep, target: &Ballot) -> Result<Option<Phase2Quorum>, String> {
        let book = match step { VoteStep::Prevote => &self.prevotes, VoteStep::Precommit => &self.precommits };
        let votes: Vec<_> = book.values().filter(|v| &v.target == target).cloned().collect();
        let power: u128 = votes.iter().map(|v| u128::from(self.set.voting_power(&v.signer).unwrap_or(0))).sum();
        if power * 3 <= self.set.total_power() * 2 { return Ok(None); }
        let qc = Phase2Quorum { votes };
        qc.verify(&self.set, self.height, self.round, step, target).map_err(err)?;
        Ok(Some(qc))
    }
    pub fn round_certificate(&self) -> Result<Option<RoundCertificate>, String> {
        let power: u128 = self.reports.keys().map(|k| u128::from(self.set.voting_power(k).unwrap_or(0))).sum();
        if power * 3 <= self.set.total_power() * 2 { return Ok(None); }
        let cert = RoundCertificate { reports: self.reports.values().cloned().collect() };
        cert.highest(&self.set, self.height, self.round)?;
        Ok(Some(cert))
    }
}

struct DeadlineSocket { stream: TcpStream, end: Instant }
impl DeadlineSocket {
    fn remaining(&self) -> io::Result<Duration> {
        self.end.checked_duration_since(Instant::now()).filter(|time| !time.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "V3 absolute deadline"))
    }
}
impl Read for DeadlineSocket {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(bytes)
    }
}
impl Write for DeadlineSocket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.remaining()?;
        self.stream.flush()
    }
}

fn deadline(timeout: Duration) -> Result<Instant, String> {
    if timeout.is_zero() || timeout > Duration::from_secs(30) { return Err("invalid V3 timeout".into()); }
    Ok(Instant::now() + timeout)
}
fn write_frame(stream: &mut impl Write, message: &Message) -> Result<(), String> {
    let bytes = serde_json::to_vec(message).map_err(err)?;
    if bytes.is_empty() || bytes.len() > MAX_FRAME { return Err("V3 frame size".into()); }
    stream.write_all(MAGIC).map_err(err)?;
    stream.write_all(&(bytes.len() as u32).to_be_bytes()).map_err(err)?;
    stream.write_all(&bytes).map_err(err)?;
    stream.flush().map_err(err)
}
fn read_frame(stream: &mut impl Read) -> Result<Message, String> {
    let mut header = [0; 8];
    stream.read_exact(&mut header).map_err(err)?;
    let len = u32::from_be_bytes(header[4..].try_into().map_err(err)?) as usize;
    if &header[..4] != MAGIC || len == 0 || len > MAX_FRAME { return Err("V3 frame size or magic".into()); }
    let mut bytes = vec![0; len];
    stream.read_exact(&mut bytes).map_err(err)?;
    serde_json::from_slice(&bytes).map_err(err)
}

/// Receive one authenticated message. The returned message still needs local
/// actor processing, execution, deduplication and durable consensus rules.
pub fn receive(stream: TcpStream, config: ServerTls, peers: &[Peer], set: &ValidatorSet, height: u64, round: u32, timeout: Duration) -> Result<Message, String> {
    check_peers(peers, set)?;
    let mut socket = DeadlineSocket { stream, end: deadline(timeout)? };
    let mut conn = ServerConnection::new(config.0).map_err(err)?;
    while conn.is_handshaking() { conn.complete_io(&mut socket).map_err(err)?; }
    if conn.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) { return Err("TLS 1.3 required".into()); }
    let peer = authenticated_peer(conn.peer_certificates(), conn.alpn_protocol(), peers)?;
    let mut tls = StreamOwned::new(conn, socket);
    let message = read_frame(&mut tls)?;
    message.verify(set, peer, height, round)?;
    tls.write_all(&ACK).and_then(|_| tls.flush()).map_err(err)?;
    Ok(message)
}

/// Send one already signed message, not a remote signing command. An ACK only
/// proves the receiving transport accepted the frame; it is not a vote or QC.
pub fn send(address: SocketAddr, hostname: ServerName<'static>, config: ClientTls, destination: &Peer, set: &ValidatorSet, message: &Message, timeout: Duration) -> Result<(), String> {
    check_peers(std::slice::from_ref(destination), set)?;
    let end = deadline(timeout)?;
    let stream = TcpStream::connect_timeout(&address, end.saturating_duration_since(Instant::now())).map_err(err)?;
    let mut socket = DeadlineSocket { stream, end };
    let mut conn = ClientConnection::new(config.0, hostname).map_err(err)?;
    while conn.is_handshaking() { conn.complete_io(&mut socket).map_err(err)?; }
    if conn.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) { return Err("TLS 1.3 required".into()); }
    authenticated_peer(conn.peer_certificates(), conn.alpn_protocol(), std::slice::from_ref(destination))?;
    let mut tls = StreamOwned::new(conn, socket);
    write_frame(&mut tls, message)?;
    let mut ack = [0; 4];
    tls.read_exact(&mut ack).map_err(err)?;
    if ack != ACK { return Err("wrong V3 transport ACK".into()); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_remote_signing_commands_and_truncated_frames() {
        for bad in [b"M03V\0\0\0\x05{}".as_slice(), b"M01R\0\0\0\x02{}".as_slice(), b"M03V\xff\xff\xff\xff".as_slice()] {
            assert!(read_frame(&mut &bad[..]).is_err());
        }
        let payload = br#"{"type":"precommit","data":{}}"#;
        let mut frame = MAGIC.to_vec();
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(payload);
        assert!(read_frame(&mut frame.as_slice()).is_err());
    }
}
