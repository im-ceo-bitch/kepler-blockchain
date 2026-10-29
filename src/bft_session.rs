//! SpiderBFT v0.4.3 research session: authenticated proposals, strict
//! prevote/precommit phase gates, signed timeout evidence, replayable WAL.
//!
//! NOT FULL CONSENSUS. No asynchronous pacemaker, nil votes, Byzantine
//! view-change safety proof, validator networking or live block commitment.
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::Path,
};

use serde::{Deserialize, Serialize};

use crate::{
    bft_wire::{BftInbox, BftMessage},
    consensus::{TimeoutCertificate, ValidatorSet, VoteStep},
    ledger::Ledger,
};

const MAX_JOURNAL_BYTES: u64 = 8 * 1024 * 1024;
const MAX_JOURNAL_RECORD: usize = 64 * 1024;
const MAX_JOURNAL_ENTRIES: usize = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResearchPhase {
    AwaitProposal,
    CollectPrevotes,
    CollectPrecommits,
    CandidateCertified,
    TimedOut,
}

#[derive(Clone)]
pub struct ResearchSession {
    validators: ValidatorSet,
    ledger: Ledger,
    inbox: BftInbox,
    height: u64,
    round: u32,
    phase: ResearchPhase,
}

impl ResearchSession {
    pub fn new(
        ledger: Ledger,
        validators: ValidatorSet,
        round: u32,
        previous_timeout: Option<&TimeoutCertificate>,
    ) -> Result<Self, String> {
        validators.ensure_valid().map_err(|e| e.to_string())?;
        if ledger.chain_id != validators.chain_id || ledger.genesis_hash != validators.genesis_hash
        {
            return Err("session validator set does not match ledger".into());
        }
        let height = ledger.height().checked_add(1).ok_or("height overflow")?;
        if round == 0 {
            if previous_timeout.is_some() {
                return Err("round zero cannot have timeout certificate".into());
            }
        } else {
            previous_timeout
                .ok_or("missing preceding timeout certificate")?
                .verify(&validators, height, round - 1)
                .map_err(|e| e.to_string())?;
        }
        let inbox = BftInbox::new(validators.clone(), height, round)?;
        Ok(Self {
            validators,
            ledger,
            inbox,
            height,
            round,
            phase: ResearchPhase::AwaitProposal,
        })
    }

    pub fn phase(&self) -> ResearchPhase {
        self.phase
    }
    pub fn height(&self) -> u64 {
        self.height
    }
    pub fn round(&self) -> u32 {
        self.round
    }
    pub fn validators(&self) -> &ValidatorSet {
        &self.validators
    }
    pub fn proposal_hash(&self) -> Option<&str> {
        self.inbox.proposal().map(|p| p.block.hash.as_str())
    }
    pub fn proposal_count(&self) -> usize {
        usize::from(self.inbox.proposal().is_some())
    }
    pub fn vote_count(&self) -> usize {
        self.inbox.vote_count()
    }
    pub fn timeout_count(&self) -> usize {
        self.inbox.timeout_count()
    }

    pub fn prevote_certificate(&self) -> Option<crate::consensus::Certificate> {
        self.proposal_hash()
            .and_then(|hash| self.inbox.vote_certificate(VoteStep::Prevote, hash))
    }
    pub fn precommit_certificate(&self) -> Option<crate::consensus::Certificate> {
        if self.phase != ResearchPhase::CandidateCertified {
            return None;
        }
        self.proposal_hash()
            .and_then(|hash| self.inbox.vote_certificate(VoteStep::Precommit, hash))
    }
    pub fn timeout_certificate(&self) -> Option<TimeoutCertificate> {
        if self.phase != ResearchPhase::TimedOut {
            return None;
        }
        self.inbox.timeout_certificate()
    }

    /// Accept a signed research message. A precommit is only accepted after
    /// the node has verified a full >2/3 prevote certificate for the candidate.
    /// This is deliberately strict and may lose liveness under message reorder.
    pub fn accept(&mut self, message: BftMessage) -> Result<bool, String> {
        if matches!(
            self.phase,
            ResearchPhase::CandidateCertified | ResearchPhase::TimedOut
        ) {
            return Err("round already closed; no further evidence accepted".into());
        }
        match &message {
            BftMessage::Proposal(proposal) => {
                if self.phase != ResearchPhase::AwaitProposal {
                    if self.inbox.proposal() == Some(proposal) {
                        return Ok(false);
                    }
                    return Err("proposal after voting began".into());
                }
                proposal
                    .verify_candidate(&self.validators, &self.ledger)
                    .map_err(|e| e.to_string())?;
            }
            BftMessage::Vote(vote) => {
                let hash = self
                    .proposal_hash()
                    .ok_or("no authenticated proposal yet")?;
                if vote.block_hash != hash {
                    return Err("vote does not match authenticated proposal".into());
                }
                match vote.step {
                    VoteStep::Prevote if self.phase != ResearchPhase::CollectPrevotes => {
                        return Err("prevote outside prevote phase".into());
                    }
                    VoteStep::Precommit if self.phase != ResearchPhase::CollectPrecommits => {
                        return Err("precommit before verified prevote quorum".into());
                    }
                    _ => {}
                }
            }
            BftMessage::Timeout(_) => {}
        }
        let fresh = self.inbox.record(message)?;
        if !fresh {
            return Ok(false);
        }
        if self.inbox.proposal().is_some() && self.phase == ResearchPhase::AwaitProposal {
            self.phase = ResearchPhase::CollectPrevotes;
        }
        if self.phase == ResearchPhase::CollectPrevotes && self.prevote_certificate().is_some() {
            self.phase = ResearchPhase::CollectPrecommits;
        }
        if self.phase == ResearchPhase::CollectPrecommits {
            if let Some(hash) = self.proposal_hash() {
                if self
                    .inbox
                    .vote_certificate(VoteStep::Precommit, hash)
                    .is_some()
                {
                    self.phase = ResearchPhase::CandidateCertified;
                }
            }
        }
        if self.phase != ResearchPhase::CandidateCertified
            && self.inbox.timeout_certificate().is_some()
        {
            self.phase = ResearchPhase::TimedOut;
        }
        Ok(true)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "payload",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum JournalRecord {
    Header {
        chain_id: String,
        genesis_hash: String,
        set_hash: String,
        height: u64,
        round: u32,
    },
    Message(BftMessage),
}

fn encode(record: &JournalRecord) -> Result<Vec<u8>, String> {
    let data = serde_json::to_vec(record).map_err(|e| e.to_string())?;
    if data.is_empty() || data.len() > MAX_JOURNAL_RECORD {
        return Err("research journal record exceeds bound".into());
    }
    let mut result = Vec::with_capacity(4 + data.len());
    result.extend_from_slice(&(data.len() as u32).to_be_bytes());
    result.extend_from_slice(&data);
    Ok(result)
}

fn decode_all(bytes: &[u8]) -> Result<Vec<JournalRecord>, String> {
    let mut records = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        if records.len() >= MAX_JOURNAL_ENTRIES || bytes.len() - offset < 4 {
            return Err("corrupted or oversized research journal".into());
        }
        let length = u32::from_be_bytes(
            bytes[offset..offset + 4]
                .try_into()
                .map_err(|_| "bad length")?,
        ) as usize;
        offset += 4;
        if length == 0 || length > MAX_JOURNAL_RECORD || bytes.len() - offset < length {
            return Err("truncated or excessive journal record".into());
        }
        let record: JournalRecord = serde_json::from_slice(&bytes[offset..offset + length])
            .map_err(|e| format!("journal payload corrupted: {e}"))?;
        records.push(record);
        offset += length;
    }
    Ok(records)
}

/// Local single-writer research journal. Every accepted signed message is
/// synced BEFORE it changes the publicly visible session state. Corruption
/// fails closed. This is NOT a production validator database or OS file lock.
pub struct JournalSession {
    session: ResearchSession,
    file: File,
    entries: usize,
}
impl JournalSession {
    pub fn open(
        path: impl AsRef<Path>,
        ledger: Ledger,
        set: ValidatorSet,
        round: u32,
        previous_timeout: Option<&TimeoutCertificate>,
    ) -> Result<Self, String> {
        let path = path.as_ref();
        if let Some(dir) = path.parent() {
            if !dir.as_os_str().is_empty() {
                fs::create_dir_all(dir).map_err(|e| e.to_string())?;
            }
        }
        let mut session = ResearchSession::new(ledger, set, round, previous_timeout)?;
        let header = JournalRecord::Header {
            chain_id: session.validators().chain_id.clone(),
            genesis_hash: session.validators().genesis_hash.clone(),
            set_hash: session.validators().hash(),
            height: session.height(),
            round: session.round(),
        };
        match OpenOptions::new().write(true).create_new(true).open(path) {
            Ok(mut file) => {
                file.write_all(&encode(&header)?)
                    .map_err(|e| e.to_string())?;
                file.sync_all().map_err(|e| e.to_string())?;
                // Persist the newly created directory entry before accepting
                // any vote evidence. Supported by our Linux Devnet runner.
                let parent = path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                File::open(parent)
                    .and_then(|dir| dir.sync_all())
                    .map_err(|e| e.to_string())?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.to_string()),
        }
        let metadata = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
        if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
            return Err("research journal must be a regular file, not a symlink".into());
        }
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .open(path)
            .map_err(|e| e.to_string())?;
        if file.metadata().map_err(|e| e.to_string())?.len() > MAX_JOURNAL_BYTES {
            return Err("research journal exceeds size limit".into());
        }
        let mut data = Vec::new();
        file.read_to_end(&mut data).map_err(|e| e.to_string())?;
        let records = decode_all(&data)?;
        if records.is_empty() {
            return Err("missing research journal header".into());
        }
        let expected = serde_json::to_vec(&header).map_err(|e| e.to_string())?;
        let actual = serde_json::to_vec(&records[0]).map_err(|e| e.to_string())?;
        if expected != actual {
            return Err("journal belongs to a different session".into());
        }
        for record in records.iter().skip(1) {
            match record {
                JournalRecord::Message(m) => {
                    if !session.accept(m.clone())? {
                        return Err("duplicate recorded journal message".into());
                    }
                }
                JournalRecord::Header { .. } => {
                    return Err("unexpected second journal header".into())
                }
            }
        }
        Ok(Self {
            session,
            file,
            entries: records.len(),
        })
    }

    pub fn session(&self) -> &ResearchSession {
        &self.session
    }

    pub fn accept(&mut self, message: BftMessage) -> Result<bool, String> {
        let mut staged = self.session.clone();
        let fresh = staged.accept(message.clone())?;
        if !fresh {
            return Ok(false);
        }
        if self.entries >= MAX_JOURNAL_ENTRIES {
            return Err("research journal entry cap reached".into());
        }
        let frame = encode(&JournalRecord::Message(message))?;
        if self
            .file
            .metadata()
            .map_err(|e| e.to_string())?
            .len()
            .saturating_add(frame.len() as u64)
            > MAX_JOURNAL_BYTES
        {
            return Err("research journal size cap reached".into());
        }
        self.file.write_all(&frame).map_err(|e| e.to_string())?;
        self.file.sync_all().map_err(|e| e.to_string())?;
        self.entries += 1;
        self.session = staged;
        Ok(true)
    }
}
