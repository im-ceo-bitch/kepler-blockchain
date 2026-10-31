//! Block 3 / stage 1: bounded loopback transport for certified SpiderBFT evidence.
//!
//! The peer is UNTRUSTED. Matching chain/genesis/validator metadata is NOT peer
//! authentication. Every imported record is independently verified and durably
//! committed by FinalityJournal::append. No unsigned block import or remote
//! transaction creation is exposed here. Never expose this service publicly.
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

use serde::{Deserialize, Serialize};

use crate::{
    consensus::ValidatorSet,
    finality_gate::{FinalityEvidence, FinalityJournal},
};

const VERSION: u16 = 1;
const MAX_FRAME: usize = 5 * 1024 * 1024;
const MAX_IMPORT: u64 = 32;
const MAX_STAGED_BYTES: usize = 16 * 1024 * 1024;
const MAX_REQUESTS: usize = MAX_IMPORT as usize + 1;
const MAX_ACTIVE_SESSIONS: usize = 16;
const IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertifiedSyncReport {
    pub peer_height: u64,
    pub local_height: u64,
    pub imported: u64,
    pub tip_hash: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "payload",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum Frame {
    Hello {
        version: u16,
        chain_id: String,
        genesis_hash: String,
        validator_set_hash: String,
    },
    Status {
        version: u16,
        chain_id: String,
        genesis_hash: String,
        validator_set_hash: String,
        height: u64,
    },
    GetEvidence {
        height: u64,
    },
    Evidence {
        evidence: FinalityEvidence,
    },
    Done,
    Error {
        reason: String,
    },
}

fn require_loopback(address: SocketAddr) -> Result<(), String> {
    if address.ip().is_loopback() {
        Ok(())
    } else {
        Err("certified sync is loopback-only; remote exposure is disabled".into())
    }
}

fn configure(stream: &TcpStream) -> Result<(), String> {
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(IO_TIMEOUT))
        .map_err(|e| e.to_string())
}

fn send(stream: &mut TcpStream, message: &Frame) -> Result<(), String> {
    let body = serde_json::to_vec(message).map_err(|e| e.to_string())?;
    if body.is_empty() || body.len() > MAX_FRAME {
        return Err("outgoing certified frame size exceeded".into());
    }
    let len = u32::try_from(body.len()).map_err(|e| e.to_string())?;
    stream
        .write_all(&len.to_be_bytes())
        .map_err(|e| e.to_string())?;
    stream.write_all(&body).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())
}

fn receive(stream: &mut TcpStream) -> Result<Frame, String> {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).map_err(|e| e.to_string())?;
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err("incoming certified frame size exceeded".into());
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).map_err(|e| e.to_string())?;
    serde_json::from_slice(&body).map_err(|e| e.to_string())
}

fn validate_identity(journal: &FinalityJournal, validators: &ValidatorSet) -> Result<(), String> {
    validators.ensure_valid().map_err(|e| e.to_string())?;
    if journal.ledger.chain_id != validators.chain_id
        || journal.ledger.genesis_hash != validators.genesis_hash
    {
        return Err("certified journal and validator-set identity mismatch".into());
    }
    Ok(())
}

fn incoming(
    stream: &mut TcpStream,
    journal: &FinalityJournal,
    validators: &ValidatorSet,
) -> Result<(), String> {
    let first = receive(stream)?;
    match first {
        Frame::Hello {
            version,
            chain_id,
            genesis_hash,
            validator_set_hash,
        } if version == VERSION
            && chain_id == journal.ledger.chain_id
            && genesis_hash == journal.ledger.genesis_hash
            && validator_set_hash == validators.hash() => {}
        _ => {
            send(
                stream,
                &Frame::Error {
                    reason: "incompatible certified peer identity".into(),
                },
            )?;
            return Ok(());
        }
    }
    send(
        stream,
        &Frame::Status {
            version: VERSION,
            chain_id: journal.ledger.chain_id.clone(),
            genesis_hash: journal.ledger.genesis_hash.clone(),
            validator_set_hash: validators.hash(),
            height: journal.ledger.height(),
        },
    )?;
    for _ in 0..MAX_REQUESTS {
        match receive(stream)? {
            Frame::GetEvidence { height } if height > 0 && height <= journal.ledger.height() => {
                let evidence = journal.evidence_at(height)?;
                send(stream, &Frame::Evidence { evidence })?;
            }
            Frame::Done => return Ok(()),
            _ => {
                send(
                    stream,
                    &Frame::Error {
                        reason: "invalid or excessive certified proof request".into(),
                    },
                )?;
                return Ok(());
            }
        }
    }
    // Never allow an unbounded session, even if the peer keeps requesting data.
    Ok(())
}

/// Serve a read-only, immutable certified journal. A bounded `max_sessions`
/// permits deterministic integration tests; `None` serves indefinitely.
pub fn serve_sessions(
    listener: TcpListener,
    journal: FinalityJournal,
    validators: ValidatorSet,
    max_sessions: Option<usize>,
) -> Result<(), String> {
    require_loopback(listener.local_addr().map_err(|e| e.to_string())?)?;
    validate_identity(&journal, &validators)?;
    for (index, connection) in listener.incoming().enumerate() {
        if max_sessions.is_some_and(|limit| index >= limit) {
            break;
        }
        let mut stream = connection.map_err(|e| e.to_string())?;
        let remote = stream.peer_addr().map_err(|e| e.to_string())?;
        require_loopback(remote)?;
        configure(&stream)?;
        if let Err(error) = incoming(&mut stream, &journal, &validators) {
            eprintln!("certified P2P rejected session: {error}");
        }
        if max_sessions.is_some_and(|limit| index + 1 >= limit) {
            break;
        }
    }
    Ok(())
}

/// Live certified evidence service for the combined devnet daemon. Do not
/// hold the journal lock while awaiting inbound network frames: simultaneous
/// syncing peers would otherwise deadlock on each other's journal mutex.
fn incoming_live(
    stream: &mut TcpStream,
    journal: &Arc<Mutex<FinalityJournal>>,
    validators: &ValidatorSet,
) -> Result<(), String> {
    let first = receive(stream)?;
    let (chain_id, genesis_hash, height) = {
        let state = journal
            .lock()
            .map_err(|_| "certified journal lock poisoned")?;
        validate_identity(&state, validators)?;
        (
            state.ledger.chain_id.clone(),
            state.ledger.genesis_hash.clone(),
            state.ledger.height(),
        )
    };
    match first {
        Frame::Hello {
            version,
            chain_id: peer_chain,
            genesis_hash: peer_genesis,
            validator_set_hash,
        } if version == VERSION
            && peer_chain == chain_id
            && peer_genesis == genesis_hash
            && validator_set_hash == validators.hash() => {}
        _ => {
            send(
                stream,
                &Frame::Error {
                    reason: "incompatible certified peer identity".into(),
                },
            )?;
            return Ok(());
        }
    }
    send(
        stream,
        &Frame::Status {
            version: VERSION,
            chain_id,
            genesis_hash,
            validator_set_hash: validators.hash(),
            height,
        },
    )?;
    for _ in 0..MAX_REQUESTS {
        match receive(stream)? {
            Frame::GetEvidence { height: requested } if requested > 0 && requested <= height => {
                let evidence = {
                    let state = journal
                        .lock()
                        .map_err(|_| "certified journal lock poisoned")?;
                    state.evidence_at(requested)?
                };
                send(stream, &Frame::Evidence { evidence })?;
            }
            Frame::Done => return Ok(()),
            _ => {
                send(
                    stream,
                    &Frame::Error {
                        reason: "invalid or excessive certified proof request".into(),
                    },
                )?;
                return Ok(());
            }
        }
    }
    Ok(())
}

/// Serve a journal also being updated by an independent verified sync loop.
/// Each connection has bounded reads, frames, and evidence requests.
pub fn serve_live_sessions(
    listener: TcpListener,
    journal: Arc<Mutex<FinalityJournal>>,
    validators: ValidatorSet,
    max_sessions: Option<usize>,
) -> Result<(), String> {
    require_loopback(listener.local_addr().map_err(|e| e.to_string())?)?;
    validators.ensure_valid().map_err(|e| e.to_string())?;
    // A stalled inbound connection must not block a valid peer's catch-up.
    // Bound the total number of active TCP reader threads to prevent a
    // slow-client resource exhaustion. This remains local DEVNET transport.
    let mut workers: Vec<thread::JoinHandle<()>> = Vec::new();
    for (index, connection) in listener.incoming().enumerate() {
        if max_sessions.is_some_and(|limit| index >= limit) {
            break;
        }
        let mut stream = connection.map_err(|e| e.to_string())?;
        require_loopback(stream.peer_addr().map_err(|e| e.to_string())?)?;
        configure(&stream)?;
        // Join completed workers and free their capacity before admission.
        let mut active = Vec::new();
        for worker in workers.drain(..) {
            if worker.is_finished() {
                worker
                    .join()
                    .map_err(|_| "certified peer worker panicked".to_owned())?;
            } else {
                active.push(worker);
            }
        }
        workers = active;
        if workers.len() == MAX_ACTIVE_SESSIONS {
            eprintln!("certified P2P session capacity reached; dropping excess peer");
            continue;
        }
        let state = Arc::clone(&journal);
        let set = validators.clone();
        workers.push(thread::spawn(move || {
            if let Err(error) = incoming_live(&mut stream, &state, &set) {
                eprintln!("live certified peer session rejected: {error}");
            }
        }));
        if max_sessions.is_some_and(|limit| index + 1 >= limit) {
            break;
        }
    }
    // Deterministic integration tests return only after accepted sessions end.
    // For unbounded daemon mode, this branch is reached only when the listener
    // exits due to an error, which should be propagated by the caller.
    for worker in workers {
        worker
            .join()
            .map_err(|_| "certified peer worker panicked".to_owned())?;
    }
    Ok(())
}

/// One bounded catch-up batch. Network I/O takes place *outside* the journal
/// mutex, avoiding circular waiting between two bidirectional sync daemons.
/// Proofs are verified again under the lock before durable import; if the local
/// state changed during retrieval the batch is discarded and can be retried.
pub fn sync_shared(
    journal: &Arc<Mutex<FinalityJournal>>,
    validators: &ValidatorSet,
    address: SocketAddr,
) -> Result<CertifiedSyncReport, String> {
    require_loopback(address)?;
    let (chain_id, genesis_hash, existing_height) = {
        let state = journal
            .lock()
            .map_err(|_| "certified journal lock poisoned")?;
        validate_identity(&state, validators)?;
        (
            state.ledger.chain_id.clone(),
            state.ledger.genesis_hash.clone(),
            state.ledger.height(),
        )
    };
    let mut stream = TcpStream::connect_timeout(&address, IO_TIMEOUT).map_err(|e| e.to_string())?;
    configure(&stream)?;
    send(
        &mut stream,
        &Frame::Hello {
            version: VERSION,
            chain_id: chain_id.clone(),
            genesis_hash: genesis_hash.clone(),
            validator_set_hash: validators.hash(),
        },
    )?;
    let peer_height = match receive(&mut stream)? {
        Frame::Status {
            version,
            chain_id: peer_chain,
            genesis_hash: peer_genesis,
            validator_set_hash,
            height,
        } if version == VERSION
            && peer_chain == chain_id
            && peer_genesis == genesis_hash
            && validator_set_hash == validators.hash() =>
        {
            height
        }
        Frame::Error { reason } => return Err(format!("certified handshake refused: {reason}")),
        _ => return Err("invalid certified peer status or protocol version".into()),
    };
    let overlap = existing_height.min(peer_height);
    if overlap > 0 {
        let remote = request_evidence(&mut stream, overlap)?;
        let state = journal
            .lock()
            .map_err(|_| "certified journal lock poisoned")?;
        let index = usize::try_from(overlap - 1).map_err(|e| e.to_string())?;
        if state.ledger.blocks.get(index).map(|b| &b.hash) != Some(&remote.proposal.block.hash) {
            return Err("certified peer history diverges; fork choice is forbidden".into());
        }
    }
    let limit = peer_height.min(existing_height.saturating_add(MAX_IMPORT));
    let mut proofs = Vec::new();
    let mut staged_bytes = 0usize;
    if let Some(start) = existing_height.checked_add(1) {
        for height in start..=limit {
            let evidence = request_evidence(&mut stream, height)?;
            let bytes = serde_json::to_vec(&evidence)
                .map_err(|e| e.to_string())?
                .len();
            if bytes > MAX_FRAME || staged_bytes.saturating_add(bytes) > MAX_STAGED_BYTES {
                if proofs.is_empty() {
                    return Err("single certified evidence exceeds staging capacity".into());
                }
                break;
            }
            staged_bytes += bytes;
            proofs.push(evidence);
        }
    }
    let _ = send(&mut stream, &Frame::Done);
    let mut state = journal
        .lock()
        .map_err(|_| "certified journal lock poisoned")?;
    if state.ledger.height() != existing_height {
        return Err("local certified journal advanced during peer fetch; retry".into());
    }
    let mut imported = 0;
    for evidence in proofs {
        state.append(evidence)?;
        imported += 1;
    }
    Ok(CertifiedSyncReport {
        peer_height,
        local_height: state.ledger.height(),
        imported,
        tip_hash: state.ledger.blocks.last().map(|block| block.hash.clone()),
    })
}

fn request_evidence(stream: &mut TcpStream, height: u64) -> Result<FinalityEvidence, String> {
    send(stream, &Frame::GetEvidence { height })?;
    match receive(stream)? {
        Frame::Evidence { evidence } if evidence.proposal.height == height => Ok(evidence),
        Frame::Error { reason } => Err(format!("certified peer rejected request: {reason}")),
        _ => Err("unexpected or wrong-height evidence from peer".into()),
    }
}

/// Fetch at most 32 authenticated evidence bundles. Never import a bare block,
/// and reject diverging common history before mutating the local journal.
pub fn sync_once(
    journal: &mut FinalityJournal,
    validators: &ValidatorSet,
    address: SocketAddr,
) -> Result<CertifiedSyncReport, String> {
    require_loopback(address)?;
    validate_identity(journal, validators)?;
    let mut stream = TcpStream::connect_timeout(&address, IO_TIMEOUT).map_err(|e| e.to_string())?;
    configure(&stream)?;
    send(
        &mut stream,
        &Frame::Hello {
            version: VERSION,
            chain_id: journal.ledger.chain_id.clone(),
            genesis_hash: journal.ledger.genesis_hash.clone(),
            validator_set_hash: validators.hash(),
        },
    )?;
    let peer_height = match receive(&mut stream)? {
        Frame::Status {
            version,
            chain_id,
            genesis_hash,
            validator_set_hash,
            height,
        } if version == VERSION
            && chain_id == journal.ledger.chain_id
            && genesis_hash == journal.ledger.genesis_hash
            && validator_set_hash == validators.hash() =>
        {
            height
        }
        Frame::Error { reason } => return Err(format!("certified handshake refused: {reason}")),
        _ => return Err("invalid certified status or protocol version".into()),
    };
    let existing_height = journal.ledger.height();
    let overlap = existing_height.min(peer_height);
    if overlap > 0 {
        let remote = request_evidence(&mut stream, overlap)?;
        let index = usize::try_from(overlap - 1).map_err(|e| e.to_string())?;
        if remote.proposal.block.hash != journal.ledger.blocks[index].hash {
            return Err("certified peer history diverges; fork choice is forbidden".into());
        }
    }
    let mut imported = 0;
    let limit = peer_height.min(existing_height.saturating_add(MAX_IMPORT));
    if let Some(first_missing) = existing_height.checked_add(1) {
        for height in first_missing..=limit {
            let proof = request_evidence(&mut stream, height)?;
            journal.append(proof)?;
            imported += 1;
        }
    }
    // A remote peer never decides finality; the append operation verifies the
    // entire certificate and executes all transactions again before commitment.
    let _ = send(&mut stream, &Frame::Done);
    Ok(CertifiedSyncReport {
        peer_height,
        local_height: journal.ledger.height(),
        imported,
        tip_hash: journal.ledger.blocks.last().map(|block| block.hash.clone()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::BTreeMap,
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
        thread,
    };

    use ed25519_dalek::SigningKey;

    use crate::{
        address,
        bft_phase2::{Ballot, Phase2Quorum, Phase2VoteGuard},
        bft_proposal::SignedProposal,
        bft_rounds::proposer,
        consensus::{Validator, VoteGuard},
        ledger::{Account, Asset, Genesis, Ledger},
        SPD,
    };

    static SERIAL: AtomicU64 = AtomicU64::new(0);

    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "spider-block3-certsync-{}-{}",
                std::process::id(),
                SERIAL.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            Self(root)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn fixture() -> (Genesis, ValidatorSet, Vec<SigningKey>) {
        let owner = SigningKey::from_bytes(&[71; 32]);
        let genesis = Genesis {
            chain_id: "spider-devnet-1".into(),
            timestamp_ms: 42,
            assets: vec![Asset {
                id: SPD.into(),
                decimals: 9,
                initial_supply: 1_000_000,
            }],
            accounts: BTreeMap::from([(
                address::from_public_key(&owner.verifying_key().to_bytes()),
                Account {
                    nonce: 0,
                    balances: BTreeMap::from([(SPD.into(), 1_000_000)]),
                },
            )]),
        };
        let ledger = Ledger::from_genesis(genesis.clone()).unwrap();
        let keys: Vec<_> = (51u8..=54)
            .map(|id| SigningKey::from_bytes(&[id; 32]))
            .collect();
        let set = ValidatorSet::new(
            ledger.chain_id,
            ledger.genesis_hash,
            keys.iter()
                .map(|key| Validator {
                    public_key: hex::encode(key.verifying_key().to_bytes()),
                    power: 1,
                })
                .collect(),
        )
        .unwrap();
        (genesis, set, keys)
    }

    fn evidence(
        root: &Scratch,
        ledger: &Ledger,
        set: &ValidatorSet,
        keys: &[SigningKey],
        timestamp: u64,
    ) -> FinalityEvidence {
        let height = ledger.height() + 1;
        let nominated = proposer(set, height, 0).unwrap();
        let key = keys
            .iter()
            .find(|key| hex::encode(key.verifying_key().to_bytes()) == nominated)
            .unwrap();
        let proposal_guard = VoteGuard::open(root.0.join("proposals")).unwrap();
        let proposal = SignedProposal::sign(
            set,
            key,
            &proposal_guard,
            ledger,
            0,
            ledger.make_block(vec![], timestamp).unwrap(),
        )
        .unwrap();
        let vote_guard = Phase2VoteGuard::open(root.0.join("votes")).unwrap();
        let target = Ballot::Block(proposal.block.hash.clone());
        let prevotes = Phase2Quorum {
            votes: keys
                .iter()
                .take(3)
                .map(|key| {
                    vote_guard
                        .prevote(set, key, height, 0, target.clone())
                        .unwrap()
                })
                .collect(),
        };
        let precommits = Phase2Quorum {
            votes: keys
                .iter()
                .take(3)
                .map(|key| {
                    vote_guard
                        .precommit(set, key, height, 0, target.clone(), &prevotes)
                        .unwrap()
                })
                .collect(),
        };
        FinalityEvidence {
            proposal,
            prevotes,
            precommits,
            view_changes: Vec::new(),
        }
    }

    fn listen() -> TcpListener {
        TcpListener::bind("127.0.0.1:0").unwrap()
    }

    #[test]
    fn certified_evidence_sync_replays_independently_and_is_idempotent() {
        let root = Scratch::new();
        let (genesis, set, keys) = fixture();
        let mut source =
            FinalityJournal::open(root.0.join("source"), genesis.clone(), set.clone()).unwrap();
        for height in 1..=2 {
            let proof = evidence(&root, &source.ledger, &set, &keys, 55 + height);
            source.append(proof).unwrap();
        }
        let listener = listen();
        let address = listener.local_addr().unwrap();
        let server_set = set.clone();
        let server = thread::spawn(move || serve_sessions(listener, source, server_set, Some(2)));
        let mut target =
            FinalityJournal::open(root.0.join("target"), genesis, set.clone()).unwrap();
        let first = sync_once(&mut target, &set, address).unwrap();
        assert_eq!(first.imported, 2);
        assert_eq!(first.local_height, 2);
        let second = sync_once(&mut target, &set, address).unwrap();
        assert_eq!(second.imported, 0);
        assert_eq!(target.ledger.height(), 2);
        server.join().unwrap().unwrap();
    }

    #[test]
    fn validator_set_mismatch_is_rejected_without_ledger_mutation() {
        let root = Scratch::new();
        let (genesis, set, _) = fixture();
        let source =
            FinalityJournal::open(root.0.join("source"), genesis.clone(), set.clone()).unwrap();
        let listener = listen();
        let address = listener.local_addr().unwrap();
        let server_set = set.clone();
        let server = thread::spawn(move || serve_sessions(listener, source, server_set, Some(1)));
        let mut different = set.clone();
        different.members[0].power = 2;
        let mut target =
            FinalityJournal::open(root.0.join("target"), genesis, different.clone()).unwrap();
        assert!(sync_once(&mut target, &different, address).is_err());
        assert_eq!(target.ledger.height(), 0);
        server.join().unwrap().unwrap();
    }

    #[test]
    fn forged_quorum_is_never_imported_from_a_peer() {
        let root = Scratch::new();
        let (genesis, set, keys) = fixture();
        let reference = Ledger::from_genesis(genesis.clone()).unwrap();
        let mut forged = evidence(&root, &reference, &set, &keys, 61);
        forged.precommits.votes[0].signature = "00".repeat(64);
        let listener = listen();
        let address = listener.local_addr().unwrap();
        let server_set = set.clone();
        let server = thread::spawn(move || -> Result<(), String> {
            let (mut stream, _) = listener.accept().map_err(|e| e.to_string())?;
            configure(&stream)?;
            if !matches!(receive(&mut stream)?, Frame::Hello { .. }) {
                return Err("expected hello".into());
            }
            send(
                &mut stream,
                &Frame::Status {
                    version: VERSION,
                    chain_id: server_set.chain_id.clone(),
                    genesis_hash: server_set.genesis_hash.clone(),
                    validator_set_hash: server_set.hash(),
                    height: 1,
                },
            )?;
            if !matches!(receive(&mut stream)?, Frame::GetEvidence { height: 1 }) {
                return Err("expected first evidence request".into());
            }
            send(&mut stream, &Frame::Evidence { evidence: forged })
        });
        let mut target =
            FinalityJournal::open(root.0.join("target"), genesis, set.clone()).unwrap();
        assert!(sync_once(&mut target, &set, address).is_err());
        assert_eq!(target.ledger.height(), 0);
        server.join().unwrap().unwrap();
    }

    #[test]
    fn certified_history_divergence_fails_closed() {
        let root = Scratch::new();
        let (genesis, set, keys) = fixture();
        let mut source =
            FinalityJournal::open(root.0.join("source"), genesis.clone(), set.clone()).unwrap();
        let server_evidence_root = Scratch::new();
        let server_proof = evidence(&server_evidence_root, &source.ledger, &set, &keys, 80);
        source.append(server_proof).unwrap();
        let mut target =
            FinalityJournal::open(root.0.join("target"), genesis, set.clone()).unwrap();
        let target_evidence_root = Scratch::new();
        let target_proof = evidence(&target_evidence_root, &target.ledger, &set, &keys, 81);
        target.append(target_proof).unwrap();
        let before = target.ledger.state_root();
        let listener = listen();
        let address = listener.local_addr().unwrap();
        let server_set = set.clone();
        let server = thread::spawn(move || serve_sessions(listener, source, server_set, Some(1)));
        assert!(sync_once(&mut target, &set, address).is_err());
        assert_eq!(target.ledger.state_root(), before);
        server.join().unwrap().unwrap();
    }

    #[test]
    fn live_peer_syncs_a_shared_journal_without_deadlock() {
        let root = Scratch::new();
        let (genesis, set, keys) = fixture();
        let mut source =
            FinalityJournal::open(root.0.join("live-source"), genesis.clone(), set.clone())
                .unwrap();
        for height in 1..=2 {
            let proof = evidence(&root, &source.ledger, &set, &keys, 200 + height);
            source.append(proof).unwrap();
        }
        let source = Arc::new(Mutex::new(source));
        let listener = listen();
        let address = listener.local_addr().unwrap();
        let server_state = Arc::clone(&source);
        let server_set = set.clone();
        let server =
            thread::spawn(move || serve_live_sessions(listener, server_state, server_set, Some(1)));
        let target = Arc::new(Mutex::new(
            FinalityJournal::open(root.0.join("live-target"), genesis, set.clone()).unwrap(),
        ));
        let report = sync_shared(&target, &set, address).unwrap();
        assert_eq!(report.imported, 2);
        assert_eq!(report.local_height, 2);
        assert_eq!(target.lock().unwrap().ledger.height(), 2);
        server.join().unwrap().unwrap();
    }

    #[test]
    fn shared_sync_rejects_forged_precommit_without_commit() {
        let root = Scratch::new();
        let (genesis, set, keys) = fixture();
        let ledger = Ledger::from_genesis(genesis.clone()).unwrap();
        let mut forged = evidence(&root, &ledger, &set, &keys, 333);
        forged.precommits.votes[0].signature = "ab".repeat(64);
        let listener = listen();
        let address = listener.local_addr().unwrap();
        let peer_set = set.clone();
        let server = thread::spawn(move || -> Result<(), String> {
            let (mut stream, _) = listener.accept().map_err(|e| e.to_string())?;
            configure(&stream)?;
            if !matches!(receive(&mut stream)?, Frame::Hello { .. }) {
                return Err("expected hello".into());
            }
            send(
                &mut stream,
                &Frame::Status {
                    version: VERSION,
                    chain_id: peer_set.chain_id.clone(),
                    genesis_hash: peer_set.genesis_hash.clone(),
                    validator_set_hash: peer_set.hash(),
                    height: 1,
                },
            )?;
            if !matches!(receive(&mut stream)?, Frame::GetEvidence { height: 1 }) {
                return Err("expected height 1".into());
            }
            send(&mut stream, &Frame::Evidence { evidence: forged })
        });
        let target = Arc::new(Mutex::new(
            FinalityJournal::open(root.0.join("shared-forgery"), genesis, set.clone()).unwrap(),
        ));
        assert!(sync_shared(&target, &set, address).is_err());
        assert_eq!(target.lock().unwrap().ledger.height(), 0);
        server.join().unwrap().unwrap();
    }

    #[test]
    fn slow_client_cannot_block_healthy_certified_peer() {
        let root = Scratch::new();
        let (genesis, set, keys) = fixture();
        let mut source =
            FinalityJournal::open(root.0.join("parallel-source"), genesis.clone(), set.clone())
                .unwrap();
        let proof = evidence(&root, &source.ledger, &set, &keys, 310);
        source.append(proof).unwrap();
        let listener = listen();
        let address = listener.local_addr().unwrap();
        let server_state = Arc::new(Mutex::new(source));
        let server_set = set.clone();
        let server =
            thread::spawn(move || serve_live_sessions(listener, server_state, server_set, Some(2)));
        let blocker = TcpStream::connect(address).unwrap();
        let target = Arc::new(Mutex::new(
            FinalityJournal::open(root.0.join("parallel-target"), genesis, set.clone()).unwrap(),
        ));
        // The healthy peer must synchronize even with a stalled first client.
        let result = sync_shared(&target, &set, address).unwrap();
        assert_eq!(result.imported, 1);
        drop(blocker);
        server.join().unwrap().unwrap();
    }
}
