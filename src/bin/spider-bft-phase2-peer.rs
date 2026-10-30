//! SpiderBFT Phase-2 independent-process RESEARCH network.
//! NEVER connects to live ledger finalization, real funds or public network.
//! All signing keys are constant, public and unsafe outside this laboratory.
use std::{
    collections::BTreeMap,
    error::Error,
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use spider_chain::{
    address,
    bft_phase2::{Ballot, Phase2Quorum, Phase2Vote, Phase2VoteGuard},
    bft_proposal::SignedProposal,
    bft_rounds,
    block::Block,
    consensus::{Validator, ValidatorSet, VoteGuard, VoteStep},
    finality_gate::{FinalityEvidence, FinalityJournal},
    ledger::{Account, Asset, Genesis, Ledger},
    SPD,
};

const MAX_FRAME: usize = 32 * 1024;
const ROUND_TIMEOUT: Duration = Duration::from_secs(12);
const IO_TIMEOUT: Duration = Duration::from_millis(350);
const CONNECT_TIMEOUT: Duration = Duration::from_millis(40);

#[derive(Clone, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum Packet {
    Proposal(SignedProposal),
    Vote(Phase2Vote),
}

fn demo_fixture() -> Result<(Genesis, Ledger, Block, ValidatorSet, Vec<SigningKey>), Box<dyn Error>>
{
    let owner = SigningKey::from_bytes(&[42; 32]);
    let account = address::from_public_key(&owner.verifying_key().to_bytes());
    let genesis = Genesis {
        chain_id: "spider-devnet-1".into(),
        timestamp_ms: 10,
        assets: vec![Asset {
            id: SPD.into(),
            decimals: 9,
            initial_supply: 500_000,
        }],
        accounts: BTreeMap::from([(
            account,
            Account {
                nonce: 0,
                balances: BTreeMap::from([(SPD.into(), 500_000)]),
            },
        )]),
    };
    let ledger = Ledger::from_genesis(genesis.clone())?;
    let block = ledger.make_block(Vec::new(), 11)?;
    let keys: Vec<SigningKey> = (71u8..=74)
        .map(|n| SigningKey::from_bytes(&[n; 32]))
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
    )?;
    Ok((genesis, ledger, block, set, keys))
}

struct Peer {
    set: ValidatorSet,
    ledger: Ledger,
    candidate: Block,
    key: SigningKey,
    guard: Phase2VoteGuard,
    proposal: Option<SignedProposal>,
    incoming: BTreeMap<(bool, String), Phase2Vote>,
    own_prevote: Option<Phase2Vote>,
    own_precommit: Option<Phase2Vote>,
    certified: FinalityJournal,
}

impl Peer {
    fn new(index: usize, journal_root: &Path) -> Result<Self, Box<dyn Error>> {
        let (genesis, ledger, candidate, set, keys) = demo_fixture()?;
        let key = SigningKey::from_bytes(&keys[index].to_bytes());
        let signer_root = journal_root.join(format!("validator-{index}"));
        fs::create_dir_all(&signer_root)?;
        let guard = Phase2VoteGuard::open(signer_root.join("votes"))?;
        // Each validator independently replays and verifies the certified ledger.
        // The separate store is still a localhost, fixed-height research fixture.
        let certified = FinalityJournal::open(signer_root.join("certified"), genesis, set.clone())?;
        if certified.ledger.height() != 0 || certified.ledger.state_root() != ledger.state_root() {
            return Err("this research fixture has already committed its only height".into());
        }
        let proposer_id = bft_rounds::proposer(&set, candidate.height, 0)?;
        let own_id = hex::encode(key.verifying_key().to_bytes());
        let proposal = if own_id == proposer_id {
            Some(SignedProposal::sign(
                &set,
                &key,
                &VoteGuard::open(signer_root.join("proposals"))?,
                &ledger,
                0,
                candidate.clone(),
            )?)
        } else {
            None
        };
        let mut peer = Self {
            set,
            ledger,
            candidate,
            key,
            guard,
            proposal,
            incoming: BTreeMap::new(),
            own_prevote: None,
            own_precommit: None,
            certified,
        };
        peer.progress()?;
        Ok(peer)
    }

    fn accept(&mut self, packet: Packet) -> Result<bool, String> {
        match packet {
            Packet::Proposal(proposal) => {
                proposal
                    .verify_candidate(&self.set, &self.ledger)
                    .map_err(|e| e.to_string())?;
                if proposal.height != self.candidate.height
                    || proposal.round != 0
                    || proposal.block.hash != self.candidate.hash
                {
                    return Err("unexpected proposal height, round or block".into());
                }
                if let Some(existing) = &self.proposal {
                    if existing != &proposal {
                        return Err("conflicting signed proposal".into());
                    }
                    return Ok(false);
                }
                self.proposal = Some(proposal);
                Ok(true)
            }
            Packet::Vote(vote) => self.record_vote(vote),
        }
    }

    fn record_vote(&mut self, vote: Phase2Vote) -> Result<bool, String> {
        vote.verify(&self.set).map_err(|e| e.to_string())?;
        if vote.height != self.candidate.height
            || vote.round != 0
            || vote.target != Ballot::Block(self.candidate.hash.clone())
        {
            return Err("vote targets unexpected research block or round".into());
        }
        let key = (vote.step == VoteStep::Precommit, vote.signer.clone());
        if let Some(previous) = self.incoming.get(&key) {
            return if previous == &vote {
                Ok(false)
            } else {
                Err("conflicting signed vote".into())
            };
        }
        if self.incoming.len() >= self.set.members.len() * 2 {
            return Err("research vote inbox full".into());
        }
        self.incoming.insert(key, vote);
        Ok(true)
    }

    fn certificate(&self, step: VoteStep) -> Option<Phase2Quorum> {
        let target = Ballot::Block(self.candidate.hash.clone());
        let cert = Phase2Quorum {
            votes: self
                .incoming
                .values()
                .filter(|v| v.step == step && v.target == target)
                .cloned()
                .collect(),
        };
        cert.verify(&self.set, self.candidate.height, 0, step, &target)
            .ok()?;
        Some(cert)
    }

    fn progress(&mut self) -> Result<(), Box<dyn Error>> {
        if self.proposal.is_some() && self.own_prevote.is_none() {
            let vote = self.guard.prevote(
                &self.set,
                &self.key,
                self.candidate.height,
                0,
                Ballot::Block(self.candidate.hash.clone()),
            )?;
            self.record_vote(vote.clone())?;
            self.own_prevote = Some(vote);
        }
        if self.proposal.is_some() && self.own_precommit.is_none() {
            if let Some(prevotes) = self.certificate(VoteStep::Prevote) {
                let vote = self.guard.precommit(
                    &self.set,
                    &self.key,
                    self.candidate.height,
                    0,
                    Ballot::Block(self.candidate.hash.clone()),
                    &prevotes,
                )?;
                self.record_vote(vote.clone())?;
                self.own_precommit = Some(vote);
            }
        }
        // Only a fully authenticated, executed proposal plus BOTH independent
        // weighted quorums can cross the certified-ledger boundary.
        if self.certified.ledger.height() == 0 {
            if let (Some(proposal), Some(prevotes), Some(precommits)) = (
                self.proposal.clone(),
                self.certificate(VoteStep::Prevote),
                self.certificate(VoteStep::Precommit),
            ) {
                self.certified.append(FinalityEvidence {
                    proposal,
                    prevotes,
                    precommits,
                })?;
            }
        }
        Ok(())
    }

    fn packets(&self) -> Vec<Packet> {
        let mut output = Vec::new();
        if let Some(proposal) = &self.proposal {
            output.push(Packet::Proposal(proposal.clone()));
        }
        if let Some(vote) = &self.own_prevote {
            output.push(Packet::Vote(vote.clone()));
        }
        if let Some(vote) = &self.own_precommit {
            output.push(Packet::Vote(vote.clone()));
        }
        output
    }
}

fn encode(packet: &Packet) -> Result<Vec<u8>, Box<dyn Error>> {
    let data = serde_json::to_vec(packet)?;
    if data.is_empty() || data.len() > MAX_FRAME {
        return Err("research packet exceeds frame limit".into());
    }
    Ok(data)
}

fn receive(mut stream: TcpStream) -> Result<Packet, Box<dyn Error>> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    let mut header = [0u8; 4];
    stream.read_exact(&mut header)?;
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err("invalid research frame length".into());
    }
    let mut frame = vec![0u8; len];
    stream.read_exact(&mut frame)?;
    Ok(serde_json::from_slice(&frame)?)
}

fn transmit(to: SocketAddr, packet: &Packet) -> Result<(), Box<dyn Error>> {
    if !to.ip().is_loopback() {
        return Err("only loopback network allowed".into());
    }
    let frame = encode(packet)?;
    let mut stream = TcpStream::connect_timeout(&to, CONNECT_TIMEOUT)?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    stream.write_all(&(frame.len() as u32).to_be_bytes())?;
    stream.write_all(&frame)?;
    Ok(())
}

fn run_peer(index: usize, base_port: u16, journal: PathBuf) -> Result<(), Box<dyn Error>> {
    if index >= 4 || base_port == 0 || u32::from(base_port) + 3 > u32::from(u16::MAX) {
        return Err("usage: spider-bft-phase2-peer <0..3> <base-port> <journal-dir>".into());
    }
    let listener = TcpListener::bind(("127.0.0.1", base_port + index as u16))?;
    listener.set_nonblocking(true)?;
    let mut peer = Peer::new(index, &journal)?;
    let deadline = Instant::now() + ROUND_TIMEOUT;
    let mut certified_at: Option<Instant> = None;
    let mut last_broadcast = Instant::now() - Duration::from_secs(1);
    println!("SPIDER_BFT_PHASE2_RESEARCH validator={index} on localhost only");
    while Instant::now() < deadline {
        for _ in 0..48 {
            match listener.accept() {
                Ok((stream, remote)) => {
                    if !remote.ip().is_loopback() {
                        continue;
                    }
                    match receive(stream) {
                        Ok(packet) => {
                            if let Err(reason) = peer.accept(packet) {
                                eprintln!("research peer rejected: {reason}");
                            }
                        }
                        Err(err) => eprintln!("invalid research TCP frame: {err}"),
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error.into()),
            }
        }
        peer.progress()?;
        if peer.certified.ledger.height() == 1 && certified_at.is_none() {
            certified_at = Some(Instant::now());
        }
        // Keep retransmitting after own QC to allow slower peers to gather it.
        if let Some(first) = certified_at {
            if first.elapsed() >= Duration::from_millis(1200) {
                println!(
                    "CERTIFIED_LEDGER_COMMIT validator={index} height={} block={} root={}",
                    peer.certified.ledger.height(),
                    peer.candidate.hash,
                    peer.certified.ledger.state_root()
                );
                println!(
                    "LOCALHOST RESEARCH CERTIFICATE ONLY. NO PRODUCTION FINALITY. TEST KEYS ONLY."
                );
                return Ok(());
            }
        }
        if last_broadcast.elapsed() >= Duration::from_millis(170) {
            for offset in 0..4 {
                if offset == index {
                    continue;
                }
                let address: SocketAddr =
                    format!("127.0.0.1:{}", base_port + offset as u16).parse()?;
                for packet in peer.packets() {
                    // Transient peer downtime is expected in this bounded research run.
                    let _ = transmit(address, &packet);
                }
            }
            last_broadcast = Instant::now();
        }
        thread::sleep(Duration::from_millis(25));
    }
    Err("no signed Phase-2 precommit quorum before research deadline".into())
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 3 {
        return Err("usage: spider-bft-phase2-peer <0..3> <base-port> <journal-dir>".into());
    }
    let index: usize = args[0].parse()?;
    let port: u16 = args[1].parse()?;
    run_peer(index, port, PathBuf::from(&args[2]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let next = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "spider-phase2-native-{}-{next}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn authentic_votes_reach_quorum_and_certify_exactly_one_height() {
        let dir = Scratch::new();
        let (_, ledger, _, _, _) = demo_fixture().unwrap();
        let mut peers: Vec<_> = (0..4).map(|i| Peer::new(i, &dir.0).unwrap()).collect();
        let proposal = peers.iter().find_map(|p| p.proposal.clone()).unwrap();
        for p in &mut peers {
            p.accept(Packet::Proposal(proposal.clone())).unwrap();
            p.progress().unwrap();
        }
        let prevotes: Vec<_> = peers
            .iter()
            .take(3)
            .map(|p| p.own_prevote.clone().unwrap())
            .collect();
        for p in &mut peers {
            for v in &prevotes {
                p.accept(Packet::Vote(v.clone())).unwrap();
            }
            p.progress().unwrap();
            assert!(p.own_precommit.is_some());
        }
        let precommits: Vec<_> = peers
            .iter()
            .take(3)
            .map(|p| p.own_precommit.clone().unwrap())
            .collect();
        for p in &mut peers {
            for v in &precommits {
                p.accept(Packet::Vote(v.clone())).unwrap();
            }
            p.progress().unwrap();
            assert!(p.certificate(VoteStep::Precommit).is_some());
            assert_eq!(p.ledger.height(), ledger.height()); // untouched candidate snapshot
            assert_eq!(p.certified.ledger.height(), 1); // authenticated evidence store
            assert_eq!(p.certified.ledger.blocks[0].hash, proposal.block.hash);
        }
    }

    #[test]
    fn two_of_four_and_forged_votes_cannot_trigger_precommit() {
        let dir = Scratch::new();
        let mut peers: Vec<_> = (0..4).map(|i| Peer::new(i, &dir.0).unwrap()).collect();
        let proposal = peers.iter().find_map(|p| p.proposal.clone()).unwrap();
        for p in &mut peers {
            p.accept(Packet::Proposal(proposal.clone())).unwrap();
            p.progress().unwrap();
        }
        let votes: Vec<_> = peers
            .iter()
            .map(|p| p.own_prevote.clone().unwrap())
            .collect();
        let mut forged = votes[1].clone();
        forged.signature = "00".repeat(64);
        assert!(peers[0].accept(Packet::Vote(forged)).is_err());
        for vote in votes.iter().take(2) {
            peers[0].accept(Packet::Vote(vote.clone())).unwrap();
        }
        peers[0].progress().unwrap();
        assert!(peers[0].certificate(VoteStep::Prevote).is_none());
        assert!(peers[0].own_precommit.is_none());
        peers[0].accept(Packet::Vote(votes[2].clone())).unwrap();
        peers[0].progress().unwrap();
        assert!(peers[0].own_precommit.is_some());
        assert!(peers[0].certificate(VoteStep::Precommit).is_none());
        assert_eq!(peers[0].certified.ledger.height(), 0);
    }

    #[test]
    fn quorum_of_three_with_nominated_leader_commits_without_fourth() {
        let dir = Scratch::new();
        let mut peers: Vec<_> = (0..4).map(|i| Peer::new(i, &dir.0).unwrap()).collect();
        let leader = peers.iter().position(|p| p.proposal.is_some()).unwrap();
        let mut participating = vec![leader];
        participating.extend((0..4).filter(|i| *i != leader).take(2));
        let absent = (0..4).find(|i| !participating.contains(i)).unwrap();
        let proposal = peers[leader].proposal.clone().unwrap();
        for &index in &participating {
            peers[index]
                .accept(Packet::Proposal(proposal.clone()))
                .unwrap();
            peers[index].progress().unwrap();
        }
        let prevotes: Vec<_> = participating
            .iter()
            .map(|&i| peers[i].own_prevote.clone().unwrap())
            .collect();
        for &index in &participating {
            for vote in &prevotes {
                peers[index].accept(Packet::Vote(vote.clone())).unwrap();
            }
            peers[index].progress().unwrap();
        }
        let precommits: Vec<_> = participating
            .iter()
            .map(|&i| peers[i].own_precommit.clone().unwrap())
            .collect();
        for &index in &participating {
            for vote in &precommits {
                peers[index].accept(Packet::Vote(vote.clone())).unwrap();
            }
            peers[index].progress().unwrap();
            assert_eq!(peers[index].certified.ledger.height(), 1);
            assert_eq!(
                peers[index].certified.ledger.blocks[0].hash,
                proposal.block.hash
            );
        }
        assert_eq!(peers[absent].certified.ledger.height(), 0);
    }

    #[test]
    fn oversized_frame_rejected_before_payload_allocation() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap();
        let thread = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            assert!(receive(stream).is_err());
        });
        let mut stream = TcpStream::connect(port).unwrap();
        stream
            .write_all(&((MAX_FRAME as u32) + 1).to_be_bytes())
            .unwrap();
        thread.join().unwrap();
    }

    #[test]
    fn signed_vote_replay_and_mutation_are_rejected() {
        let dir = Scratch::new();
        let mut peers: Vec<_> = (0..4).map(|i| Peer::new(i, &dir.0).unwrap()).collect();
        let proposal = peers.iter().find_map(|p| p.proposal.clone()).unwrap();
        peers[0].accept(Packet::Proposal(proposal)).unwrap();
        peers[0].progress().unwrap();
        let vote = peers[0].own_prevote.clone().unwrap();
        assert!(!peers[0].accept(Packet::Vote(vote.clone())).unwrap());
        let mut tampered = vote;
        tampered.target = Ballot::Nil;
        assert!(peers[0].accept(Packet::Vote(tampered)).is_err());
    }
}
