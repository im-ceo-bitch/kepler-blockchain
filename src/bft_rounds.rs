//! Deterministic four-validator SpiderBFT *research simulation*.
//!
//! This is NOT distributed consensus: all actors share one ledger snapshot,
//! messages are delivered through an in-memory fault model, and no blocks are
//! durably committed by this module. Nil votes, proper locks/unlock rules,
//! asynchronous delivery and Byzantine live-network safety are NOT proven.
use std::collections::BTreeSet;

use ed25519_dalek::SigningKey;

use crate::{
    block::Block,
    consensus::{
        Certificate, ConsensusError, SignedTimeout, TimeoutCertificate, ValidatorSet, VoteGuard,
        VoteStep,
    },
    ledger::Ledger,
};

fn invalid(msg: impl Into<String>) -> ConsensusError {
    ConsensusError::Invalid(msg.into())
}

/// Testing-only signer. Never initialize with real validator keys.
pub struct ResearchValidator {
    pub key: SigningKey,
    pub guard: VoteGuard,
}

impl ResearchValidator {
    pub fn key_id(&self) -> String {
        hex::encode(self.key.verifying_key().to_bytes())
    }
}

/// Deterministic message loss. This models some failures but not a real P2P network.
#[derive(Clone, Debug, Default)]
pub struct DeliveryFaults {
    pub offline: BTreeSet<String>,
    pub drop_prevotes: BTreeSet<String>,
    pub drop_precommits: BTreeSet<String>,
    pub drop_timeouts: BTreeSet<String>,
}

pub enum RoundOutcome {
    /// Offline certificate only. This is NOT a finalized on-chain block.
    CandidateCertified {
        prevotes: Certificate,
        precommits: Certificate,
    },
    TimedOut {
        certificate: Option<TimeoutCertificate>,
    },
}

pub struct RoundReport {
    pub height: u64,
    pub round: u32,
    pub expected_proposer: String,
    pub outcome: RoundOutcome,
}

/// Sorted-member round-robin proposer selection for research, not mainnet.
pub fn proposer(set: &ValidatorSet, height: u64, round: u32) -> Result<String, ConsensusError> {
    set.ensure_valid()?;
    if height == 0 || round > crate::consensus::MAX_VOTE_ROUND {
        return Err(invalid("invalid height/round"));
    }
    let index = ((height - 1) as u128 + u128::from(round)) % set.members.len() as u128;
    Ok(set.members[index as usize].public_key.clone())
}

fn all_participants_are_valid(
    set: &ValidatorSet,
    actors: &[ResearchValidator],
) -> Result<(), ConsensusError> {
    set.ensure_valid()?;
    if actors.len() != set.members.len() {
        return Err(invalid(
            "simulation requires exactly one actor per validator",
        ));
    }
    let actual: BTreeSet<_> = actors.iter().map(ResearchValidator::key_id).collect();
    let expected: BTreeSet<_> = set.members.iter().map(|v| v.public_key.clone()).collect();
    if actual != expected {
        return Err(invalid("missing/duplicate/unknown test validator"));
    }
    Ok(())
}

fn timed_out(
    set: &ValidatorSet,
    actors: &[ResearchValidator],
    faults: &DeliveryFaults,
    height: u64,
    round: u32,
    expected_proposer: String,
) -> Result<RoundReport, ConsensusError> {
    let mut votes: Vec<SignedTimeout> = Vec::new();
    for actor in actors {
        let id = actor.key_id();
        if faults.offline.contains(&id) || faults.drop_timeouts.contains(&id) {
            continue;
        }
        votes.push(actor.guard.timeout(set, &actor.key, height, round)?);
    }
    let tentative = TimeoutCertificate { votes };
    let certificate = if tentative.verify(set, height, round).is_ok() {
        Some(tentative)
    } else {
        None
    };
    Ok(RoundReport {
        height,
        round,
        expected_proposer,
        outcome: RoundOutcome::TimedOut { certificate },
    })
}

/// One bounded logical round. Caller MUST supply a verified timeout certificate
/// from the immediately preceding round when advancing beyond round zero.
/// `candidate` comes from the deterministic elected leader *in the simulation*;
/// real P2P proposal authentication is deliberately not claimed here.
#[allow(clippy::too_many_arguments)] // Existing explicit research simulator API.
pub fn simulate_round(
    ledger: &Ledger,
    set: &ValidatorSet,
    actors: &[ResearchValidator],
    height: u64,
    round: u32,
    candidate: Option<&Block>,
    previous_timeout: Option<&TimeoutCertificate>,
    faults: &DeliveryFaults,
) -> Result<RoundReport, ConsensusError> {
    all_participants_are_valid(set, actors)?;
    if set.chain_id != ledger.chain_id
        || set.genesis_hash != ledger.genesis_hash
        || height
            != ledger
                .height()
                .checked_add(1)
                .ok_or_else(|| invalid("height overflow"))?
    {
        return Err(invalid("candidate height/chain/genesis mismatch"));
    }
    if round == 0 {
        if previous_timeout.is_some() {
            return Err(invalid("round zero must not have a timeout certificate"));
        }
    } else {
        previous_timeout
            .ok_or_else(|| invalid("missing previous timeout certificate"))?
            .verify(set, height, round - 1)?;
    }
    let leader = proposer(set, height, round)?;
    if faults.offline.contains(&leader) || candidate.is_none() {
        return timed_out(set, actors, faults, height, round, leader);
    }
    let block = candidate.ok_or_else(|| invalid("missing block"))?;
    let mut staged = ledger.clone();
    staged
        .apply_block(block.clone())
        .map_err(|e| invalid(format!("candidate ledger transition rejected: {e}")))?;

    let mut prevotes = Vec::new();
    for actor in actors {
        let id = actor.key_id();
        if !faults.offline.contains(&id) && !faults.drop_prevotes.contains(&id) {
            // Fail closed on any conflict with a previously signed block hash.
            prevotes.push(
                actor
                    .guard
                    .prevote(set, &actor.key, height, round, &block.hash)?,
            );
        }
    }
    let prevote_certificate = Certificate { votes: prevotes };
    if prevote_certificate
        .verify(set, VoteStep::Prevote, height, round, &block.hash)
        .is_err()
    {
        return timed_out(set, actors, faults, height, round, leader);
    }
    let mut precommits = Vec::new();
    for actor in actors {
        let id = actor.key_id();
        if !faults.offline.contains(&id) && !faults.drop_precommits.contains(&id) {
            precommits.push(actor.guard.precommit(
                set,
                &actor.key,
                &prevote_certificate,
                height,
                round,
                &block.hash,
            )?);
        }
    }
    let precommit_certificate = Certificate { votes: precommits };
    if precommit_certificate
        .verify(set, VoteStep::Precommit, height, round, &block.hash)
        .is_err()
    {
        return timed_out(set, actors, faults, height, round, leader);
    }
    Ok(RoundReport {
        height,
        round,
        expected_proposer: leader,
        outcome: RoundOutcome::CandidateCertified {
            prevotes: prevote_certificate,
            precommits: precommit_certificate,
        },
    })
}
