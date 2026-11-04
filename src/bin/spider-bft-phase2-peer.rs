//! SpiderBFT Phase-2 independent-process RESEARCH network.
//! NEVER connects to live ledger finalization, real funds or public network.
//! Deterministic multi-height localhost fixture with signed timeout-certificate
//! round changes. NOT a complete Byzantine view-change protocol: only one fixed
//! candidate per height, no competing proposer values or valid-round transfer.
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
    bft_phase2::{Ballot, Phase2Quorum, Phase2Vote},
    bft_proposal::SignedProposal,
    bft_rounds,
    bft_safe_signer::Phase2SafeSigner,
    block::Block,
    consensus::{
        SignedTimeout, TimeoutCertificate, Validator, ValidatorSet, VoteGuard, VoteStep,
        MAX_VOTE_ROUND,
    },
    finality_gate::view_change::{JustifiedProposal, ProposalInbox},
    finality_gate::TimeoutQcJournal,
    finality_gate::{FinalityEvidence, FinalityJournal},
    ledger::{Account, Asset, Genesis, Ledger},
    SPD,
};

const MAX_FRAME: usize = 32 * 1024;
const RUN_TIMEOUT_PER_HEIGHT: Duration = Duration::from_secs(15);
// The finalizing replica must keep gossiping signed evidence so a slightly
// slower peer can catch up. This is NOT extra time to fabricate a quorum.
const CERTIFIED_GOSSIP_GRACE: Duration = Duration::from_secs(5);
const PACEMAKER_TIMEOUT: Duration = Duration::from_millis(2200);
const MAX_RESEARCH_ROUND: u32 = 8;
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
    Evidence(FinalityEvidence),
    Timeout(SignedTimeout),
    TimeoutQc(TimeoutCertificate),
}

type DemoFixture = (Genesis, Ledger, Block, ValidatorSet, Vec<SigningKey>);
fn demo_fixture() -> Result<DemoFixture, Box<dyn Error>> {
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
    round: u32,
    key: SigningKey,
    guard: Phase2SafeSigner,
    proposal: Option<SignedProposal>,
    proposal_inbox: ProposalInbox,
    incoming: BTreeMap<(bool, String), Phase2Vote>,
    timeouts: BTreeMap<String, SignedTimeout>,
    own_timeout: Option<SignedTimeout>,
    timeout_qcs: BTreeMap<u32, TimeoutCertificate>,
    timeout_journal: PathBuf,
    timeout_certificates: TimeoutQcJournal,
    own_prevote: Option<Phase2Vote>,
    own_precommit: Option<Phase2Vote>,
    certified: FinalityJournal,
    completed: BTreeMap<u64, FinalityEvidence>,
    proposer_journal: PathBuf,
}

impl Peer {
    fn new(index: usize, journal_root: &Path) -> Result<Self, Box<dyn Error>> {
        let (genesis, initial_ledger, _, set, keys) = demo_fixture()?;
        let key = SigningKey::from_bytes(&keys[index].to_bytes());
        let signer_root = journal_root.join(format!("validator-{index}"));
        fs::create_dir_all(&signer_root)?;
        let guard = Phase2SafeSigner::open(
            signer_root.join("safe-signer"),
            set.clone(),
            SigningKey::from_bytes(&key.to_bytes()),
        )?;
        let certified = FinalityJournal::open(signer_root.join("certified"), genesis, set.clone())?;
        if certified.ledger.height() == 0
            && certified.ledger.state_root() != initial_ledger.state_root()
        {
            return Err("genesis state differs after verified replay".into());
        }
        let mut completed = BTreeMap::new();
        for height in 1..=certified.ledger.height() {
            completed.insert(height, certified.evidence_at(height)?);
        }
        let ledger = certified.ledger.clone();
        let timeout_certificates =
            TimeoutQcJournal::open(signer_root.join("timeout-qcs"), set.clone())?;
        let recovered_qcs = timeout_certificates.load(ledger.height() + 1)?;
        let recovered_round = u32::try_from(recovered_qcs.len())?;
        if recovered_round > MAX_RESEARCH_ROUND {
            return Err("replayed timeout QCs exceed research round cap".into());
        }
        let candidate = ledger.make_block(Vec::new(), 10 + ledger.height() + 1)?;
        let proposer_journal = signer_root.join("proposals");
        let mut peer = Self {
            set,
            ledger,
            candidate,
            round: recovered_round,
            key,
            guard,
            proposal: None,
            proposal_inbox: ProposalInbox::default(),
            incoming: BTreeMap::new(),
            timeouts: BTreeMap::new(),
            own_timeout: None,
            timeout_qcs: recovered_qcs,
            timeout_journal: signer_root.join("timeouts"),
            timeout_certificates,
            own_prevote: None,
            own_precommit: None,
            certified,
            completed,
            proposer_journal,
        };
        peer.validate_timeout_history()?;
        peer.restore_own_votes()?;
        peer.nominate()?;
        peer.progress()?;
        Ok(peer)
    }

    /// Recover an already reserved timeout without creating a new signature.
    /// A corrupt or symlinked reservation must halt the peer before broadcasting.
    fn recover_timeout(&self) -> Result<Option<SignedTimeout>, Box<dyn Error>> {
        let filename = format!(
            "timeout-{:020}-{:07}.bin",
            self.candidate.height, self.round
        );
        let path = self.timeout_journal.join(filename);
        match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > 4096
                {
                    return Err("unsafe persisted timeout reservation".into());
                }
                let guard = VoteGuard::open(&self.timeout_journal)?;
                let signed =
                    guard.timeout(&self.set, &self.key, self.candidate.height, self.round)?;
                Ok(Some(signed))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Verify every old timeout reservation before the node may resume
    /// signing. Recovering only the active round would silently ignore a
    /// corrupted historic timeout after a certified round change.
    fn validate_timeout_history(&self) -> Result<(), Box<dyn Error>> {
        fs::create_dir_all(&self.timeout_journal)?;
        let guard = VoteGuard::open(&self.timeout_journal)?;
        for entry in fs::read_dir(&self.timeout_journal)? {
            let entry = entry?;
            let filename = entry
                .file_name()
                .into_string()
                .map_err(|_| "non-UTF8 timeout reservation filename")?;
            if filename.len() != 40
                || !filename.starts_with("timeout-")
                || !filename.ends_with(".bin")
                || filename.as_bytes()[28] != b'-'
                || !filename[8..28].bytes().all(|b| b.is_ascii_digit())
                || !filename[29..36].bytes().all(|b| b.is_ascii_digit())
            {
                return Err("malformed timeout reservation filename".into());
            }
            let height: u64 = filename[8..28].parse()?;
            let round: u32 = filename[29..36].parse()?;
            if height == 0
                || round > MAX_RESEARCH_ROUND
                || height > self.candidate.height
                || (height == self.candidate.height && round > self.round)
            {
                return Err("timeout reservation is outside verified history".into());
            }
            let meta = fs::symlink_metadata(entry.path())?;
            if !meta.is_file()
                || meta.file_type().is_symlink()
                || meta.len() == 0
                || meta.len() > 4096
            {
                return Err("unsafe historic timeout reservation".into());
            }
            // The existing file must contain exactly the expected canonical
            // signing bytes. VoteGuard rejects a different, partial or
            // substituted record, without creating a new reservation here.
            guard.timeout(&self.set, &self.key, height, round)?;
        }
        Ok(())
    }

    fn restore_own_votes(&mut self) -> Result<(), Box<dyn Error>> {
        // The signature guard owns the canonical reserved ballot. A restarted
        // process must not replace a prior NIL prevote with a block prevote.
        if let Some(vote) =
            self.guard
                .recover_prevote(self.candidate.height, self.round, &self.candidate.hash)?
        {
            self.record_vote(vote.clone())?;
            self.own_prevote = Some(vote);
        }
        if let Some(vote) =
            self.guard
                .recover_precommit(self.candidate.height, self.round, &self.candidate.hash)?
        {
            self.record_vote(vote.clone())?;
            self.own_precommit = Some(vote);
        }
        // Retain the original authenticated timeout across a crash. Without
        // this, a restarted node goes silent for another pacemaker interval
        // even though a signed timeout was already durably reserved.
        if let Some(vote) = self.recover_timeout()? {
            self.record_timeout(vote.clone())?;
            self.own_timeout = Some(vote);
        }
        Ok(())
    }

    fn nominate(&mut self) -> Result<(), Box<dyn Error>> {
        let proposer_id = bft_rounds::proposer(&self.set, self.candidate.height, self.round)?;
        let own_id = hex::encode(self.key.verifying_key().to_bytes());
        if own_id == proposer_id {
            self.proposal = Some(SignedProposal::sign(
                &self.set,
                &self.key,
                &VoteGuard::open(&self.proposer_journal)?,
                &self.ledger,
                self.round,
                self.candidate.clone(),
            )?);
        }
        Ok(())
    }

    fn next_height(&mut self) -> Result<(), Box<dyn Error>> {
        self.ledger = self.certified.ledger.clone();
        self.candidate = self
            .ledger
            .make_block(Vec::new(), 10 + self.ledger.height() + 1)?;
        self.round = 0;
        self.timeout_qcs.clear();
        self.proposal = None;
        self.proposal_inbox.reset_after_finality();
        self.incoming.clear();
        self.own_prevote = None;
        self.own_precommit = None;
        self.timeouts.clear();
        self.own_timeout = None;
        self.nominate()?;
        Ok(())
    }

    fn accept_evidence(&mut self, proof: FinalityEvidence) -> Result<bool, String> {
        let height = proof.proposal.height;
        if height <= self.certified.ledger.height() {
            // Do not trust conflicting stale evidence: independently verify its
            // block identity against the already authenticated local history.
            let previous = self
                .completed
                .get(&height)
                .ok_or_else(|| "missing replayed certified evidence".to_owned())?;
            if previous.proposal.block.hash != proof.proposal.block.hash {
                return Err("conflicting evidence for finalized height".into());
            }
            // A packet with a genuine finalized block hash can still contain
            // forged votes. Only a byte-for-byte match to the already
            // authenticated journal is an idempotent replay. Different
            // certificates, even if potentially valid, must not silently be
            // treated as authenticated without re-verification.
            let expected = serde_json::to_vec(previous).map_err(|e| e.to_string())?;
            let received = serde_json::to_vec(&proof).map_err(|e| e.to_string())?;
            if expected != received {
                return Err("unverified alternate evidence for finalized height".into());
            }
            return Ok(false);
        }
        if height != self.candidate.height {
            return Err("future evidence cannot skip a missing height".into());
        }
        self.certified.append(proof.clone())?;
        self.completed.insert(height, proof);
        self.next_height().map_err(|e| e.to_string())?;
        Ok(true)
    }

    fn accept(&mut self, packet: Packet) -> Result<bool, String> {
        match packet {
            Packet::Proposal(proposal) => {
                // All leader changes must have authenticated round-change
                // evidence; a valid signature alone cannot authorize a view.
                let mut view_changes = Vec::new();
                for round in 0..proposal.round {
                    view_changes.push(
                        self.timeout_qcs
                            .get(&round)
                            .ok_or("missing round-change proof for proposal")?
                            .clone(),
                    );
                }
                self.proposal_inbox.observe(
                    &JustifiedProposal {
                        proposal: proposal.clone(),
                        valid_round: None,
                        valid_round_qc: None,
                        view_changes,
                    },
                    &self.set,
                    &self.ledger,
                )?;
                if proposal.height != self.candidate.height
                    || proposal.round != self.round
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
            Packet::Evidence(proof) => self.accept_evidence(proof),
            Packet::Timeout(vote) => self.record_timeout(vote),
            Packet::TimeoutQc(cert) => self.accept_timeout_qc(cert),
        }
    }

    fn record_vote(&mut self, vote: Phase2Vote) -> Result<bool, String> {
        vote.verify(&self.set).map_err(|e| e.to_string())?;
        if vote.height != self.candidate.height
            || vote.round != self.round
            || (vote.target != Ballot::Block(self.candidate.hash.clone())
                && !(vote.step == VoteStep::Prevote && vote.target == Ballot::Nil))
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
        cert.verify(&self.set, self.candidate.height, self.round, step, &target)
            .ok()?;
        Some(cert)
    }

    fn record_timeout(&mut self, vote: SignedTimeout) -> Result<bool, String> {
        vote.verify(&self.set).map_err(|e| e.to_string())?;
        if vote.height != self.candidate.height {
            return Err("timeout outside active height".into());
        }
        if vote.round < self.round {
            // A quorum certificate already durably authorized our transition
            // beyond this round.  Retransmitted, authenticated timeouts from
            // that round are harmless (and normal on an asynchronous network).
            // Do not reinsert them into the new round's inbox or rewind state.
            return if self.timeout_qcs.contains_key(&vote.round) {
                Ok(false)
            } else {
                Err("stale timeout has no authenticated round certificate".into())
            };
        }
        if vote.round != self.round {
            return Err("timeout from future round".into());
        }
        if let Some(old) = self.timeouts.get(&vote.signer) {
            return if old == &vote {
                Ok(false)
            } else {
                Err("conflicting signed timeout".into())
            };
        }
        if self.timeouts.len() >= self.set.members.len() {
            return Err("timeout inbox full".into());
        }
        self.timeouts.insert(vote.signer.clone(), vote);
        self.try_advance_round().map_err(|e| e.to_string())?;
        Ok(true)
    }

    fn try_advance_round(&mut self) -> Result<(), Box<dyn Error>> {
        if self.round >= MAX_RESEARCH_ROUND
            || self.certified.ledger.height() >= self.candidate.height
        {
            return Ok(());
        }
        let certificate = TimeoutCertificate {
            votes: self.timeouts.values().cloned().collect(),
        };
        if certificate
            .verify(&self.set, self.candidate.height, self.round)
            .is_ok()
        {
            self.accept_timeout_qc(certificate)
                .map_err(|e| -> Box<dyn Error> { e.into() })?;
        }
        Ok(())
    }

    fn accept_timeout_qc(&mut self, certificate: TimeoutCertificate) -> Result<bool, String> {
        let first = certificate.votes.first().ok_or("empty timeout QC")?;
        let height = first.height;
        let round = first.round;
        certificate
            .verify(&self.set, height, round)
            .map_err(|e| e.to_string())?;
        if height != self.candidate.height || round > self.round {
            return Err("unexpected future round or height in timeout QC".into());
        }
        if round < self.round {
            return Ok(false);
        }
        if round >= MAX_RESEARCH_ROUND || round >= MAX_VOTE_ROUND {
            return Err("research pacemaker reached maximum round".into());
        }
        // Persist an authenticated round transition before updating the
        // active state. A restart must never roll back the pacemaker.
        self.timeout_certificates
            .record(height, round, &certificate)?;
        self.timeout_qcs.insert(round, certificate);
        self.round += 1;
        self.proposal = None;
        self.incoming.clear();
        self.own_prevote = None;
        self.own_precommit = None;
        self.timeouts.clear();
        self.own_timeout = None;
        self.nominate().map_err(|e| e.to_string())?;
        Ok(true)
    }

    /// Local timer is not consensus evidence; a verified >2/3 timeout QC is.
    /// A missing proposal reserves a signed NIL prevote before timing out.
    fn on_round_timeout(&mut self) -> Result<(), Box<dyn Error>> {
        if self.own_timeout.is_some() {
            return Ok(());
        }
        if self.proposal.is_none() && self.own_prevote.is_none() {
            let vote = self
                .guard
                .prevote(self.candidate.height, self.round, Ballot::Nil, None)?;
            self.record_vote(vote.clone())
                .map_err(|e| -> Box<dyn Error> { e.into() })?;
            self.own_prevote = Some(vote);
        }
        let vote = VoteGuard::open(&self.timeout_journal)?.timeout(
            &self.set,
            &self.key,
            self.candidate.height,
            self.round,
        )?;
        // Set this BEFORE recording the timeout; collecting the last vote can
        // immediately advance to the next round and clear round-local fields.
        self.own_timeout = Some(vote.clone());
        self.record_timeout(vote)
            .map_err(|e| -> Box<dyn Error> { e.into() })?;
        Ok(())
    }

    fn progress(&mut self) -> Result<(), Box<dyn Error>> {
        if self.proposal.is_some() && self.own_prevote.is_none() {
            let vote = self.guard.prevote(
                self.candidate.height,
                self.round,
                Ballot::Block(self.candidate.hash.clone()),
                None,
            )?;
            self.record_vote(vote.clone())?;
            self.own_prevote = Some(vote);
        }
        if self.proposal.is_some()
            && self.own_precommit.is_none()
            && self.own_prevote.as_ref().map(|v| &v.target)
                == Some(&Ballot::Block(self.candidate.hash.clone()))
        {
            if let Some(prevotes) = self.certificate(VoteStep::Prevote) {
                let vote = self.guard.precommit(
                    self.candidate.height,
                    self.round,
                    Ballot::Block(self.candidate.hash.clone()),
                    &prevotes,
                    None,
                )?;
                self.record_vote(vote.clone())?;
                self.own_precommit = Some(vote);
            }
        }
        // Only a fully authenticated, executed proposal plus BOTH independent
        // weighted quorums can cross the certified-ledger boundary.
        if self.certified.ledger.height() < self.candidate.height {
            if let (Some(proposal), Some(prevotes), Some(precommits)) = (
                self.proposal.clone(),
                self.certificate(VoteStep::Prevote),
                self.certificate(VoteStep::Precommit),
            ) {
                let view_changes = (0..self.round)
                    .map(|r| {
                        self.timeout_qcs
                            .get(&r)
                            .cloned()
                            .ok_or("missing signed view-change chain")
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let proof = FinalityEvidence {
                    proposal,
                    prevotes,
                    precommits,
                    view_changes,
                };
                let height = proof.proposal.height;
                self.certified.append(proof.clone())?;
                self.completed.insert(height, proof);
                self.next_height()?;
            }
        }
        Ok(())
    }

    fn packets(&self) -> Vec<Packet> {
        let mut output = Vec::new();
        // Certified evidence FIRST, earliest height first. A lagging replica
        // can only verify/append height N+1 after its authenticated height N;
        // advertising the newest proposal and votes ahead of the missing
        // certified parent caused unnecessary rejection storms on CI.
        // The journal itself verifies every block, QC and state transition.
        for evidence in self.completed.values().take(16) {
            output.push(Packet::Evidence(evidence.clone()));
        }
        // Old, signed round-change certificates let laggards verify the exact
        // history required before applying a later-round proposal.
        for certificate in self.timeout_qcs.values() {
            output.push(Packet::TimeoutQc(certificate.clone()));
        }
        if let Some(proposal) = &self.proposal {
            output.push(Packet::Proposal(proposal.clone()));
        }
        if let Some(vote) = &self.own_prevote {
            output.push(Packet::Vote(vote.clone()));
        }
        if let Some(vote) = &self.own_precommit {
            output.push(Packet::Vote(vote.clone()));
        }
        if let Some(vote) = &self.own_timeout {
            output.push(Packet::Timeout(vote.clone()));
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

fn run_peer(
    index: usize,
    base_port: u16,
    journal: PathBuf,
    target_height: u64,
) -> Result<(), Box<dyn Error>> {
    if index >= 4
        || base_port == 0
        || u32::from(base_port) + 3 > u32::from(u16::MAX)
        || target_height == 0
        || target_height > 16
    {
        return Err(
            "usage: spider-bft-phase2-peer <0..3> <base-port> <journal-dir> [1..16 heights]".into(),
        );
    }
    let listener = TcpListener::bind(("127.0.0.1", base_port + index as u16))?;
    listener.set_nonblocking(true)?;
    let mut peer = Peer::new(index, &journal)?;
    let commit_deadline = Instant::now() + RUN_TIMEOUT_PER_HEIGHT * u32::try_from(target_height)?;
    let deadline = commit_deadline + CERTIFIED_GOSSIP_GRACE;
    let mut current_round = (peer.candidate.height, peer.round);
    let mut round_started = Instant::now();
    let mut certified_at: Option<Instant> = None;
    let mut last_broadcast = Instant::now() - Duration::from_secs(1);
    let mut last_diagnostic = Instant::now();
    let mut rejected_packets: u64 = 0;
    let mut accepted_packets: u64 = 0;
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
                            if peer.certified.ledger.height() < target_height {
                                match peer.accept(packet) {
                                    Ok(_) => accepted_packets += 1,
                                    Err(reason) => {
                                        rejected_packets += 1;
                                        // Rejecting a stale or not-yet-verifiable
                                        // packet must not imply accepting it. Keep
                                        // bounded diagnostic output under replay.
                                        if rejected_packets <= 8 || rejected_packets % 100 == 0 {
                                            eprintln!("research peer rejected: {reason}");
                                        }
                                    }
                                }
                            }
                        }
                        Err(err) => eprintln!("invalid research TCP frame: {err}"),
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error.into()),
            }
        }
        if peer.certified.ledger.height() < target_height {
            if Instant::now() >= commit_deadline {
                break;
            }
            peer.progress()?;
            if current_round != (peer.candidate.height, peer.round) {
                current_round = (peer.candidate.height, peer.round);
                round_started = Instant::now();
            }
            if round_started.elapsed() >= PACEMAKER_TIMEOUT {
                peer.on_round_timeout()?;
                if current_round != (peer.candidate.height, peer.round) {
                    current_round = (peer.candidate.height, peer.round);
                    round_started = Instant::now();
                }
            }
        }
        if peer.certified.ledger.height() >= target_height && certified_at.is_none() {
            certified_at = Some(Instant::now());
        }
        // Keep retransmitting after own QC to allow slower peers to gather it.
        if let Some(first) = certified_at {
            if first.elapsed() >= CERTIFIED_GOSSIP_GRACE {
                println!(
                    "CERTIFIED_LEDGER_COMMIT validator={index} height={} block={} root={}",
                    peer.certified.ledger.height(),
                    peer.certified
                        .ledger
                        .blocks
                        .last()
                        .map(|b| b.hash.as_str())
                        .unwrap_or("none"),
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
        if last_diagnostic.elapsed() >= Duration::from_secs(5) {
            eprintln!(
                "research peer status index={index} height={} target={} round={} prevotes={} precommits={} timeout_qcs={} accepted={} rejected={}",
                peer.certified.ledger.height(),
                target_height,
                peer.round,
                peer.incoming.values().filter(|v| v.step == VoteStep::Prevote).count(),
                peer.incoming.values().filter(|v| v.step == VoteStep::Precommit).count(),
                peer.timeout_qcs.len(),
                accepted_packets,
                rejected_packets,
            );
            last_diagnostic = Instant::now();
        }
        thread::sleep(Duration::from_millis(25));
    }
    Err(std::io::Error::other(format!(
        "no signed Phase-2 precommit quorum before research deadline: validator={index}, height={}, target={target_height}, round={}, prevotes={}, precommits={}, timeout_qcs={}, accepted={accepted_packets}, rejected={rejected_packets}",
        peer.certified.ledger.height(),
        peer.round,
        peer.incoming.values().filter(|v| v.step == VoteStep::Prevote).count(),
        peer.incoming.values().filter(|v| v.step == VoteStep::Precommit).count(),
        peer.timeout_qcs.len(),
    )).into())
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 3 && args.len() != 4 {
        return Err(
            "usage: spider-bft-phase2-peer <0..3> <base-port> <journal-dir> [heights]".into(),
        );
    }
    let index: usize = args[0].parse()?;
    let port: u16 = args[1].parse()?;
    let heights = if args.len() == 4 { args[3].parse()? } else { 1 };
    run_peer(index, port, PathBuf::from(&args[2]), heights)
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
            assert_eq!(p.ledger.height(), 1); // next-height snapshot after certified transition
            assert_eq!(p.certified.ledger.height(), 1); // authenticated evidence store
            assert_eq!(p.candidate.height, 2);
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
    fn three_sequential_heights_recover_with_identical_certified_history() {
        let dir = Scratch::new();
        let mut peers: Vec<_> = (0..4).map(|i| Peer::new(i, &dir.0).unwrap()).collect();
        for height in 1..=3 {
            let proposal = peers.iter().find_map(|p| p.proposal.clone()).unwrap();
            assert_eq!(proposal.height, height);
            for peer in &mut peers {
                peer.accept(Packet::Proposal(proposal.clone())).unwrap();
                peer.progress().unwrap();
            }
            let prevotes: Vec<_> = peers
                .iter()
                .map(|p| p.own_prevote.clone().unwrap())
                .collect();
            for peer in &mut peers {
                for vote in &prevotes {
                    peer.accept(Packet::Vote(vote.clone())).unwrap();
                }
                peer.progress().unwrap();
            }
            let precommits: Vec<_> = peers
                .iter()
                .map(|p| p.own_precommit.clone().unwrap())
                .collect();
            for peer in &mut peers {
                for vote in &precommits {
                    peer.accept(Packet::Vote(vote.clone())).unwrap();
                }
                peer.progress().unwrap();
                assert_eq!(peer.certified.ledger.height(), height);
                assert_eq!(
                    peer.certified.ledger.blocks[(height - 1) as usize].hash,
                    proposal.block.hash
                );
            }
        }
        let expected = peers[0].certified.ledger.state_root();
        drop(peers);
        let reopened: Vec<_> = (0..4).map(|i| Peer::new(i, &dir.0).unwrap()).collect();
        for peer in &reopened {
            assert_eq!(peer.certified.ledger.height(), 3);
            assert_eq!(peer.certified.ledger.state_root(), expected);
            assert_eq!(peer.candidate.height, 4);
            assert_eq!(peer.completed.len(), 3);
        }
    }

    #[test]
    fn independently_verified_evidence_advances_lagging_validator() {
        let dir = Scratch::new();
        let mut peers: Vec<_> = (0..4).map(|i| Peer::new(i, &dir.0).unwrap()).collect();
        let proposal = peers.iter().find_map(|p| p.proposal.clone()).unwrap();
        for peer in &mut peers {
            peer.accept(Packet::Proposal(proposal.clone())).unwrap();
            peer.progress().unwrap();
        }
        let prevotes: Vec<_> = peers
            .iter()
            .take(3)
            .map(|p| p.own_prevote.clone().unwrap())
            .collect();
        for peer in peers.iter_mut().take(3) {
            for vote in &prevotes {
                peer.accept(Packet::Vote(vote.clone())).unwrap();
            }
            peer.progress().unwrap();
        }
        let precommits: Vec<_> = peers
            .iter()
            .take(3)
            .map(|p| p.own_precommit.clone().unwrap())
            .collect();
        for peer in peers.iter_mut().take(3) {
            for vote in &precommits {
                peer.accept(Packet::Vote(vote.clone())).unwrap();
            }
            peer.progress().unwrap();
        }
        assert_eq!(peers[3].certified.ledger.height(), 0);
        let proof = peers[0].completed.get(&1).unwrap().clone();
        let mut forged = proof.clone();
        forged.precommits.votes[0].signature = "00".repeat(64);
        assert!(peers[3].accept(Packet::Evidence(forged)).is_err());
        assert_eq!(peers[3].certified.ledger.height(), 0);
        assert!(peers[3].accept(Packet::Evidence(proof.clone())).unwrap());
        assert_eq!(peers[3].certified.ledger.height(), 1);
        assert!(!peers[3].accept(Packet::Evidence(proof.clone())).unwrap());
        let mut forged_stale = proof;
        forged_stale.precommits.votes[0].signature = "00".repeat(64);
        assert!(peers[3].accept(Packet::Evidence(forged_stale)).is_err());
        assert_eq!(peers[3].certified.ledger.height(), 1);
        let mut conflicting = peers[0].completed.get(&1).unwrap().clone();
        conflicting.proposal.block.hash = "00".repeat(32);
        assert!(peers[3].accept(Packet::Evidence(conflicting)).is_err());
    }

    #[test]
    fn timeout_qc_from_three_of_four_advances_round_without_committing() {
        let dir = Scratch::new();
        let mut peers: Vec<_> = (0..4).map(|i| Peer::new(i, &dir.0).unwrap()).collect();
        let first_leader = peers.iter().position(|p| p.proposal.is_some()).unwrap();
        let live: Vec<usize> = (0..4).filter(|i| *i != first_leader).collect();
        for &i in &live {
            peers[i].on_round_timeout().unwrap();
            assert_eq!(peers[i].own_prevote.as_ref().unwrap().target, Ballot::Nil);
        }
        let timeouts: Vec<_> = live
            .iter()
            .map(|&i| peers[i].own_timeout.clone().unwrap())
            .collect();
        for &i in &live {
            for t in &timeouts {
                peers[i].accept(Packet::Timeout(t.clone())).unwrap();
            }
            assert_eq!(peers[i].round, 1);
            assert_eq!(peers[i].certified.ledger.height(), 0);
        }
        let qc = peers[live[0]].timeout_qcs.get(&0).unwrap().clone();
        let mut tampered = qc.clone();
        tampered.votes[0].signature = "00".repeat(64);
        assert!(peers[first_leader]
            .accept(Packet::TimeoutQc(tampered))
            .is_err());
        assert_eq!(peers[first_leader].round, 0);
        assert!(peers[first_leader].accept(Packet::TimeoutQc(qc)).unwrap());
        assert_eq!(peers[first_leader].round, 1);
    }

    #[test]
    fn retransmitted_timeouts_from_certified_round_are_idempotent() {
        let dir = Scratch::new();
        let mut peers: Vec<_> = (0..4).map(|i| Peer::new(i, &dir.0).unwrap()).collect();
        let absent = peers.iter().position(|p| p.proposal.is_some()).unwrap();
        let live: Vec<usize> = (0..4).filter(|i| *i != absent).collect();
        for &i in &live {
            peers[i].on_round_timeout().unwrap();
        }
        let timeouts: Vec<_> = live
            .iter()
            .map(|&i| peers[i].own_timeout.clone().unwrap())
            .collect();
        let target = live[0];
        for timeout in &timeouts {
            peers[target]
                .accept(Packet::Timeout(timeout.clone()))
                .unwrap();
        }
        assert_eq!(peers[target].round, 1);
        // Deliver an old signed timeout AFTER the peer has already advanced.
        for timeout in &timeouts {
            assert!(!peers[target]
                .accept(Packet::Timeout(timeout.clone()))
                .unwrap());
            assert_eq!(peers[target].round, 1);
        }
        let mut forged = timeouts[0].clone();
        forged.signature = "00".repeat(64);
        assert!(peers[target].accept(Packet::Timeout(forged)).is_err());
        let mut future = timeouts[0].clone();
        future.round = 2;
        assert!(peers[target].accept(Packet::Timeout(future)).is_err());
        assert_eq!(peers[target].timeout_qcs.len(), 1);
        assert!(peers[target].timeouts.is_empty());

        drop(peers);
        let mut restarted = Peer::new(target, &dir.0).unwrap();
        assert_eq!(restarted.round, 1);
        for timeout in &timeouts {
            assert!(!restarted.accept(Packet::Timeout(timeout.clone())).unwrap());
        }
        assert!(restarted.timeouts.is_empty());
        assert_eq!(restarted.round, 1);
    }

    #[test]
    fn restart_restores_signed_timeout_and_broadcasts_it_immediately() {
        let dir = Scratch::new();
        let mut peers: Vec<_> = (0..4).map(|i| Peer::new(i, &dir.0).unwrap()).collect();
        let leader = peers.iter().position(|p| p.proposal.is_some()).unwrap();
        let follower = (0..4).find(|&i| i != leader).unwrap();
        peers[follower].on_round_timeout().unwrap();
        let expected = peers[follower].own_timeout.clone().unwrap();
        drop(peers);

        let mut restarted = Peer::new(follower, &dir.0).unwrap();
        assert_eq!(restarted.round, 0);
        assert_eq!(restarted.own_timeout, Some(expected.clone()));
        assert_eq!(restarted.own_prevote.as_ref().unwrap().target, Ballot::Nil);
        assert!(restarted
            .packets()
            .iter()
            .any(|p| { matches!(p, Packet::Timeout(timeout) if timeout == &expected) }));
        // Duplicate post-restart delivery is harmless and cannot sign again.
        assert!(!restarted.accept(Packet::Timeout(expected)).unwrap());
        assert_eq!(restarted.timeouts.len(), 1);
    }

    #[test]
    fn corrupt_prior_timeout_reservation_blocks_process_restart() {
        let dir = Scratch::new();
        let mut peers: Vec<_> = (0..4).map(|i| Peer::new(i, &dir.0).unwrap()).collect();
        let leader = peers.iter().position(|p| p.proposal.is_some()).unwrap();
        let follower = (0..4).find(|&i| i != leader).unwrap();
        peers[follower].on_round_timeout().unwrap();
        drop(peers);
        let path = dir.0.join(format!(
            "validator-{follower}/timeouts/timeout-00000000000000000001-0000000.bin"
        ));
        assert!(path.is_file());
        fs::write(path, b"corrupted-timeout-record").unwrap();
        assert!(Peer::new(follower, &dir.0).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_timeout_reservation_blocks_process_restart() {
        use std::os::unix::fs::symlink;
        let dir = Scratch::new();
        let mut peers: Vec<_> = (0..4).map(|i| Peer::new(i, &dir.0).unwrap()).collect();
        let leader = peers.iter().position(|p| p.proposal.is_some()).unwrap();
        let follower = (0..4).find(|&i| i != leader).unwrap();
        peers[follower].on_round_timeout().unwrap();
        drop(peers);
        let path = dir.0.join(format!(
            "validator-{follower}/timeouts/timeout-00000000000000000001-0000000.bin"
        ));
        let original = fs::read(&path).unwrap();
        let other = dir.0.join("reservation-backup.bin");
        fs::write(&other, original).unwrap();
        fs::remove_file(&path).unwrap();
        symlink(&other, &path).unwrap();
        assert!(Peer::new(follower, &dir.0).is_err());
    }

    #[test]
    fn damaged_historic_timeout_after_view_change_blocks_restart() {
        let dir = Scratch::new();
        let mut peers: Vec<_> = (0..4).map(|i| Peer::new(i, &dir.0).unwrap()).collect();
        let absent = peers.iter().position(|p| p.proposal.is_some()).unwrap();
        let live: Vec<usize> = (0..4).filter(|i| *i != absent).collect();
        for &index in &live {
            peers[index].on_round_timeout().unwrap();
        }
        let votes: Vec<_> = live
            .iter()
            .map(|&index| peers[index].own_timeout.clone().unwrap())
            .collect();
        let target = live[0];
        for timeout in &votes {
            peers[target]
                .accept(Packet::Timeout(timeout.clone()))
                .unwrap();
        }
        assert_eq!(peers[target].round, 1);
        drop(peers);
        let path = dir.0.join(format!(
            "validator-{target}/timeouts/timeout-00000000000000000001-0000000.bin"
        ));
        fs::write(path, b"damaged-historical-reservation").unwrap();
        assert!(Peer::new(target, &dir.0).is_err());
    }

    #[test]
    fn timeout_quorum_does_not_unlock_a_durable_precommit_lock() {
        let dir = Scratch::new();
        let mut peers: Vec<_> = (0..4).map(|i| Peer::new(i, &dir.0).unwrap()).collect();
        let proposal = peers.iter().find_map(|p| p.proposal.clone()).unwrap();
        for peer in &mut peers {
            peer.accept(Packet::Proposal(proposal.clone())).unwrap();
            peer.progress().unwrap();
        }
        let prevotes: Vec<_> = peers
            .iter()
            .take(3)
            .map(|p| p.own_prevote.clone().unwrap())
            .collect();
        for vote in &prevotes {
            peers[0].accept(Packet::Vote(vote.clone())).unwrap();
        }
        peers[0].progress().unwrap();
        assert_eq!(
            peers[0].own_precommit.as_ref().unwrap().target,
            Ballot::Block(proposal.block.hash)
        );
        let competing = Ballot::Block("ff".repeat(32));
        assert!(peers[0].guard.prevote(1, 1, competing, None).is_err());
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

    #[test]
    fn signed_round_change_survives_process_restart_and_can_finalize() {
        let dir = Scratch::new();
        let mut peers: Vec<_> = (0..4).map(|i| Peer::new(i, &dir.0).unwrap()).collect();
        let offline = peers.iter().position(|p| p.proposal.is_some()).unwrap();
        let live: Vec<usize> = (0..4).filter(|i| *i != offline).collect();
        for &i in &live {
            peers[i].on_round_timeout().unwrap();
        }
        let timeouts: Vec<_> = live
            .iter()
            .map(|&i| peers[i].own_timeout.clone().unwrap())
            .collect();
        for &i in &live {
            for timeout in &timeouts {
                peers[i].accept(Packet::Timeout(timeout.clone())).unwrap();
            }
            assert_eq!(peers[i].round, 1);
            assert_eq!(peers[i].timeout_qcs.len(), 1);
        }
        drop(peers); // release every OS journal lock like a full process restart
        let mut peers: Vec<_> = (0..4).map(|i| Peer::new(i, &dir.0).unwrap()).collect();
        for &i in &live {
            assert_eq!(peers[i].round, 1, "restarting must not go backward");
            assert_eq!(peers[i].timeout_qcs.len(), 1);
        }
        // The absent round-zero leader is still absent. No trust in its state.
        let leader = live
            .iter()
            .find(|&&i| peers[i].proposal.is_some())
            .copied()
            .expect("round-one leader must be online in fixed fixture");
        let proposal = peers[leader].proposal.clone().unwrap();
        assert_eq!(proposal.round, 1);
        for &i in &live {
            peers[i].accept(Packet::Proposal(proposal.clone())).unwrap();
            peers[i].progress().unwrap();
        }
        let prevotes: Vec<_> = live
            .iter()
            .map(|&i| peers[i].own_prevote.clone().unwrap())
            .collect();
        for &i in &live {
            for vote in &prevotes {
                peers[i].accept(Packet::Vote(vote.clone())).unwrap();
            }
            peers[i].progress().unwrap();
        }
        let precommits: Vec<_> = live
            .iter()
            .map(|&i| peers[i].own_precommit.clone().unwrap())
            .collect();
        for &i in &live {
            for vote in &precommits {
                peers[i].accept(Packet::Vote(vote.clone())).unwrap();
            }
            peers[i].progress().unwrap();
            assert_eq!(peers[i].certified.ledger.height(), 1);
            let proof = peers[i].completed.get(&1).unwrap();
            assert_eq!(proof.view_changes.len(), 1);
            proof
                .verify(&peers[i].set, &demo_fixture().unwrap().1)
                .unwrap();
        }
    }

    #[test]
    fn corrupt_persisted_round_change_fails_closed_on_peer_restart() {
        let dir = Scratch::new();
        let mut peers: Vec<_> = (0..4).map(|i| Peer::new(i, &dir.0).unwrap()).collect();
        for peer in peers.iter_mut().take(3) {
            peer.on_round_timeout().unwrap();
        }
        let signed: Vec<_> = peers
            .iter()
            .take(3)
            .map(|p| p.own_timeout.clone().unwrap())
            .collect();
        for timeout in &signed {
            peers[0].accept(Packet::Timeout(timeout.clone())).unwrap();
        }
        assert_eq!(peers[0].round, 1);
        drop(peers);
        let qc = dir
            .0
            .join("validator-0/timeout-qcs/00000000000000000001-0000000.json");
        assert!(qc.is_file());
        fs::write(qc, b"partially-written-qc").unwrap();
        assert!(Peer::new(0, &dir.0).is_err());
    }

    #[test]
    fn restart_after_nil_prevote_never_replaces_it_with_a_late_proposal() {
        let dir = Scratch::new();
        let mut peers: Vec<_> = (0..4).map(|i| Peer::new(i, &dir.0).unwrap()).collect();
        let leader = peers.iter().position(|p| p.proposal.is_some()).unwrap();
        let follower = (0..4).find(|&i| i != leader).unwrap();
        let proposal = peers[leader].proposal.clone().unwrap();
        peers[follower].on_round_timeout().unwrap();
        assert_eq!(
            peers[follower].own_prevote.as_ref().unwrap().target,
            Ballot::Nil
        );
        drop(peers);
        let mut restarted = Peer::new(follower, &dir.0).unwrap();
        assert_eq!(restarted.round, 0);
        assert_eq!(restarted.own_prevote.as_ref().unwrap().target, Ballot::Nil);
        restarted.accept(Packet::Proposal(proposal)).unwrap();
        restarted.progress().unwrap();
        assert_eq!(restarted.own_prevote.as_ref().unwrap().target, Ballot::Nil);
        assert!(restarted.own_precommit.is_none());
    }
}
