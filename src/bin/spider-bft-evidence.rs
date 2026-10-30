//! Block 02 / 03 boundary: independent verification of signed research evidence.
//!
//! Intentionally does NOT finalize blocks, mutate a ledger or claim safety
//! across BFT rounds. Loopback TCP is not a public network; private test keys
//! must never be used for live funds. This tool fails closed on invalid input.
use std::{
    error::Error,
    fs::File,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    thread,
    time::{Duration, Instant},
};

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use spider_chain::{
    bft_phase2::{Ballot, Phase2Quorum},
    bft_proposal::SignedProposal,
    consensus::{ValidatorSet, VoteStep},
    ledger::{Genesis, Ledger},
};

const MAX_INPUT_BYTES: u64 = 512 * 1024;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    proposal: SignedProposal,
    prevotes: Phase2Quorum,
    precommits: Phase2Quorum,
}

fn verify_evidence(
    ledger: &Ledger,
    validator_set: &ValidatorSet,
    evidence: &Evidence,
) -> Result<String, String> {
    validator_set.ensure_valid().map_err(|e| e.to_string())?;
    evidence
        .proposal
        .verify_candidate(validator_set, ledger)
        .map_err(|e| format!("candidate invalid: {e}"))?;
    let proposal = &evidence.proposal;
    let target = Ballot::Block(proposal.block.hash.clone());
    evidence
        .prevotes
        .verify(
            validator_set,
            proposal.height,
            proposal.round,
            VoteStep::Prevote,
            &target,
        )
        .map_err(|e| format!("prevote quorum invalid: {e}"))?;
    evidence
        .precommits
        .verify(
            validator_set,
            proposal.height,
            proposal.round,
            VoteStep::Precommit,
            &target,
        )
        .map_err(|e| format!("precommit quorum invalid: {e}"))?;
    // IMPORTANT: No consensus lock / historical valid-round safety proof is
    // inferred from two independent quorums. The result is NOT finality.
    Ok(proposal.block.hash.clone())
}

fn read_capped<T: DeserializeOwned>(path: &Path) -> Result<T, Box<dyn Error>> {
    let file = File::open(path)?;
    if file.metadata()?.len() > MAX_INPUT_BYTES {
        return Err("oversized verification input".into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_INPUT_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_INPUT_BYTES {
        return Err("verification input exceeded limit during read".into());
    }
    Ok(serde_json::from_slice(&bytes)?)
}

fn verify_document(
    genesis: &Genesis,
    validator_set: &ValidatorSet,
    evidence: &Evidence,
) -> Result<String, String> {
    let ledger = Ledger::from_genesis(genesis.clone()).map_err(|e| e.to_string())?;
    if ledger.chain_id != validator_set.chain_id
        || ledger.genesis_hash != validator_set.genesis_hash
    {
        return Err("validator set does not match genesis".into());
    }
    verify_evidence(&ledger, validator_set, evidence)
}

fn receive(stream: &mut TcpStream) -> Result<Evidence, Box<dyn Error>> {
    stream.set_read_timeout(Some(CONNECTION_TIMEOUT))?;
    let mut header = [0u8; 4];
    stream.read_exact(&mut header)?;
    let length = u32::from_be_bytes(header) as u64;
    if length == 0 || length > MAX_INPUT_BYTES {
        return Err("network evidence frame too large or empty".into());
    }
    let mut bytes = vec![0u8; length as usize];
    stream.read_exact(&mut bytes)?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn handle_session(
    mut stream: TcpStream,
    genesis: &Genesis,
    validator_set: &ValidatorSet,
) -> Result<(), Box<dyn Error>> {
    stream.set_write_timeout(Some(CONNECTION_TIMEOUT))?;
    let outcome = receive(&mut stream)
        .map_err(|e| e.to_string())
        .and_then(|evidence| verify_document(genesis, validator_set, &evidence));
    let response = match outcome {
        Ok(hash) => format!("VALID_RESEARCH_EVIDENCE {hash} NOT_FINAL\n"),
        Err(reason) => format!("REJECTED {}\n", reason.replace('\n', " ")),
    };
    stream.write_all(response.as_bytes())?;
    Ok(())
}

fn run_server(
    genesis: Genesis,
    validator_set: ValidatorSet,
    port: u16,
    sessions: usize,
) -> Result<(), Box<dyn Error>> {
    if sessions == 0 || sessions > 128 {
        return Err("sessions must be 1..128".into());
    }
    // Explicitly loopback, not Internet-exposed and not peer-authorized.
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut accepted = 0;
    println!("SPIDER_EVIDENCE_RESEARCH_ONLY 127.0.0.1:{port}");
    while accepted < sessions {
        if Instant::now() >= deadline {
            return Err("evidence listener timed out before all research sessions arrived".into());
        }
        match listener.accept() {
            Ok((stream, addr)) => {
                if !addr.ip().is_loopback() {
                    continue;
                }
                handle_session(stream, &genesis, &validator_set)?;
                accepted += 1;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(15));
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 4 && args.len() != 5 {
        return Err("usage: spider-bft-evidence verify <genesis.json> <set.json> <evidence.json> OR serve <genesis.json> <set.json> <port> <sessions>".into());
    }
    let genesis: Genesis = read_capped(Path::new(&args[1]))?;
    let set: ValidatorSet = read_capped(Path::new(&args[2]))?;
    match args[0].as_str() {
        "verify" if args.len() == 4 => {
            let evidence: Evidence = read_capped(Path::new(&args[3]))?;
            let hash = verify_document(&genesis, &set, &evidence)?;
            println!("VALID_RESEARCH_EVIDENCE {hash} NOT_FINAL");
        }
        "serve" if args.len() == 5 => {
            let port: u16 = args[3].parse()?;
            let sessions: usize = args[4].parse()?;
            run_server(genesis, set, port, sessions)?;
        }
        _ => return Err("invalid spider-bft-evidence command".into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use spider_chain::{
        address,
        bft_phase2::Phase2VoteGuard,
        block::Block,
        consensus::{Validator, VoteGuard},
        ledger::{Account, Asset},
        SPD,
    };
    use std::{
        collections::BTreeMap,
        fs,
        net::TcpStream,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
        thread,
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("spider-bft-evidence-{}-{id}", std::process::id()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn fixture() -> (Genesis, ValidatorSet, Evidence, Scratch) {
        let tmp = Scratch::new();
        let owner = SigningKey::from_bytes(&[42; 32]);
        let owner_addr = address::from_public_key(&owner.verifying_key().to_bytes());
        let genesis = Genesis {
            chain_id: "spider-devnet-1".into(),
            timestamp_ms: 10,
            assets: vec![Asset {
                id: SPD.into(),
                decimals: 9,
                initial_supply: 10_000,
            }],
            accounts: BTreeMap::from([(
                owner_addr,
                Account {
                    nonce: 0,
                    balances: BTreeMap::from([(SPD.into(), 10_000)]),
                },
            )]),
        };
        let ledger = Ledger::from_genesis(genesis.clone()).unwrap();
        let block: Block = ledger.make_block(Vec::new(), 11).unwrap();
        let keys: Vec<SigningKey> = (71u8..=74)
            .map(|seed| SigningKey::from_bytes(&[seed; 32]))
            .collect();
        let members = keys
            .iter()
            .map(|key| Validator {
                public_key: hex::encode(key.verifying_key().to_bytes()),
                power: 1,
            })
            .collect();
        let set = ValidatorSet::new(
            ledger.chain_id.clone(),
            ledger.genesis_hash.clone(),
            members,
        )
        .unwrap();
        let proposer = spider_chain::bft_rounds::proposer(&set, block.height, 0).unwrap();
        let index = keys
            .iter()
            .position(|key| hex::encode(key.verifying_key().to_bytes()) == proposer)
            .unwrap();
        let signed = SignedProposal::sign(
            &set,
            &keys[index],
            &VoteGuard::open(tmp.0.join("proposal")).unwrap(),
            &ledger,
            0,
            block.clone(),
        )
        .unwrap();
        let mut prevotes = Vec::new();
        let guards: Vec<Phase2VoteGuard> = (0..3)
            .map(|i| Phase2VoteGuard::open(tmp.0.join(format!("vote-{i}"))).unwrap())
            .collect();
        let target = Ballot::Block(block.hash.clone());
        for (i, guard) in guards.iter().enumerate() {
            prevotes.push(guard.prevote(&set, &keys[i], 1, 0, target.clone()).unwrap());
        }
        let prevotes = Phase2Quorum { votes: prevotes };
        let mut precommits = Vec::new();
        for (i, guard) in guards.iter().enumerate() {
            precommits.push(
                guard
                    .precommit(&set, &keys[i], 1, 0, target.clone(), &prevotes)
                    .unwrap(),
            );
        }
        let evidence = Evidence {
            proposal: signed,
            prevotes,
            precommits: Phase2Quorum { votes: precommits },
        };
        (genesis, set, evidence, tmp)
    }

    #[test]
    fn valid_research_certificate_is_not_a_commit() {
        let (genesis, set, evidence, _tmp) = fixture();
        let hash = verify_document(&genesis, &set, &evidence).unwrap();
        assert_eq!(hash, evidence.proposal.block.hash);
        let ledger = Ledger::from_genesis(genesis).unwrap();
        assert_eq!(ledger.height(), 0);
    }

    #[test]
    fn insufficient_prevotes_and_precommits_fail_closed() {
        let (genesis, set, mut evidence, _tmp) = fixture();
        evidence.prevotes.votes.pop();
        assert!(verify_document(&genesis, &set, &evidence).is_err());
        let (genesis, set, mut evidence, _tmp) = fixture();
        evidence.precommits.votes.pop();
        assert!(verify_document(&genesis, &set, &evidence).is_err());
    }

    #[test]
    fn altered_signature_and_genesis_are_rejected() {
        let (genesis, set, mut evidence, _tmp) = fixture();
        evidence.precommits.votes[0].signature = "00".repeat(64);
        assert!(verify_document(&genesis, &set, &evidence).is_err());
        let (mut genesis, set, evidence, _tmp) = fixture();
        genesis.timestamp_ms += 1;
        assert!(verify_document(&genesis, &set, &evidence).is_err());
    }

    #[test]
    fn conflicting_evidence_and_wrong_round_are_rejected() {
        let (genesis, set, mut evidence, _tmp) = fixture();
        evidence.precommits.votes[0].round = 1;
        assert!(verify_document(&genesis, &set, &evidence).is_err());
        let (genesis, set, mut evidence, _tmp) = fixture();
        evidence.proposal.block.hash = "ff".repeat(32);
        assert!(verify_document(&genesis, &set, &evidence).is_err());
    }

    #[test]
    fn loopback_network_accepts_signed_evidence_without_committing() {
        let (genesis, set, evidence, _tmp) = fixture();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            handle_session(stream, &genesis, &set).unwrap();
        });
        let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        client.set_read_timeout(Some(CONNECTION_TIMEOUT)).unwrap();
        let payload = serde_json::to_vec(&evidence).unwrap();
        client
            .write_all(&(payload.len() as u32).to_be_bytes())
            .unwrap();
        client.write_all(&payload).unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        server.join().unwrap();
        assert!(response.starts_with("VALID_RESEARCH_EVIDENCE "));
        assert!(response.ends_with(" NOT_FINAL\n"));
    }

    #[test]
    fn oversized_frame_is_rejected_before_allocation() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let result = receive(&mut stream);
            assert!(result.is_err());
        });
        let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        client
            .write_all(&((MAX_INPUT_BYTES + 1) as u32).to_be_bytes())
            .unwrap();
        drop(client);
        server.join().unwrap();
    }

    #[test]
    fn invalid_network_json_is_explicitly_rejected() {
        let (genesis, set, _evidence, _tmp) = fixture();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            handle_session(stream, &genesis, &set).unwrap();
        });
        let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        client.set_read_timeout(Some(CONNECTION_TIMEOUT)).unwrap();
        let payload = b"{not json}";
        client
            .write_all(&(payload.len() as u32).to_be_bytes())
            .unwrap();
        client.write_all(payload).unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        server.join().unwrap();
        assert!(response.starts_with("REJECTED "));
    }
}
