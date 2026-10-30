//! Block 02, stage 01: executable, non-finalizing SpiderBFT research gate.
//!
//! All validators below run in ONE PROCESS under a test coordinator. The test
//! keys are public and unsafe. No block is committed or declared final.
use std::{
    collections::BTreeMap,
    error::Error,
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use ed25519_dalek::SigningKey;
use spider_chain::{
    address,
    bft_phase2::{Ballot, Phase2Quorum, Phase2Round, Phase2VoteGuard},
    bft_proposal::SignedProposal,
    bft_rounds::proposer,
    block::Block,
    consensus::{TimeoutCertificate, Validator, ValidatorSet, VoteGuard, VoteStep},
    ledger::{Account, Asset, Genesis, Ledger},
    SPD,
};

static NEXT_RUN: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, PartialEq, Eq)]
enum ResultKind {
    CertifiedResearchCandidate,
    RoundAdvanced,
    NoQuorum,
}

struct Lab {
    directory: PathBuf,
    ledger: Ledger,
    set: ValidatorSet,
    keys: Vec<SigningKey>,
    block: Block,
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

impl Lab {
    fn new() -> Result<Self, Box<dyn Error>> {
        let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "spider-block2-bft-lab-{}-{stamp}-{}",
            std::process::id(),
            NEXT_RUN.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory)?;
        let owner = SigningKey::from_bytes(&[42; 32]);
        let owner_address = address::from_public_key(&owner.verifying_key().to_bytes());
        let genesis = Genesis {
            chain_id: "spider-devnet-1".into(),
            timestamp_ms: 10,
            assets: vec![Asset {
                id: SPD.into(),
                decimals: 9,
                initial_supply: 500_000,
            }],
            accounts: BTreeMap::from([(
                owner_address,
                Account {
                    nonce: 0,
                    balances: BTreeMap::from([(SPD.into(), 500_000)]),
                },
            )]),
        };
        let ledger = Ledger::from_genesis(genesis)?;
        let block = ledger.make_block(Vec::new(), 11)?;
        let keys: Vec<_> = (71_u8..=74)
            .map(|b| SigningKey::from_bytes(&[b; 32]))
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
        Ok(Self {
            directory,
            ledger,
            set,
            keys,
            block,
        })
    }

    fn index_for_proposer(&self, round: u32) -> Result<usize, Box<dyn Error>> {
        let proposer_key = proposer(&self.set, self.block.height, round)?;
        Ok(self
            .keys
            .iter()
            .position(|key| hex::encode(key.verifying_key().to_bytes()) == proposer_key)
            .ok_or("test proposer not found")?)
    }

    fn round(&self, online: &[usize]) -> Result<ResultKind, Box<dyn Error>> {
        if online.iter().any(|&index| index >= self.keys.len()) {
            return Err("unknown research validator index".into());
        }
        let mut unique = online.to_vec();
        unique.sort_unstable();
        unique.dedup();
        if unique.len() != online.len() {
            return Err("duplicate research validator index".into());
        }
        let leader = self.index_for_proposer(0)?;
        if !unique.contains(&leader) {
            // No proposal: require a real, signed >2/3 timeout certificate.
            let votes = unique
                .iter()
                .map(|&i| {
                    VoteGuard::open(self.directory.join(format!("timeout-guard-{i}")))?.timeout(
                        &self.set,
                        &self.keys[i],
                        self.block.height,
                        0,
                    )
                })
                .collect::<Result<Vec<_>, _>>()?;
            let certificate = TimeoutCertificate { votes };
            if certificate.verify(&self.set, self.block.height, 0).is_err() {
                return Ok(ResultKind::NoQuorum);
            }
            for _ in &unique {
                let mut state = Phase2Round::new(self.block.height)?;
                state.advance_round(&self.set, &certificate)?;
                if state.round != 1 {
                    return Err("round advancement failed".into());
                }
            }
            return Ok(ResultKind::RoundAdvanced);
        }
        let proposal = SignedProposal::sign(
            &self.set,
            &self.keys[leader],
            &VoteGuard::open(self.directory.join(format!("proposal-guard-{leader}")))?,
            &self.ledger,
            0,
            self.block.clone(),
        )?;
        let target = Ballot::Block(proposal.block.hash.clone());
        let mut votes = Vec::new();
        let mut states = Vec::new();
        for &i in &unique {
            // Each signer independently authenticates and executes the block.
            proposal.verify_candidate(&self.set, &self.ledger)?;
            let state = Phase2Round::new(self.block.height)?;
            let selected = state.eligible_prevote(&self.set, &proposal.block.hash, None)?;
            let guard = Phase2VoteGuard::open(self.directory.join(format!("phase2-guard-{i}")))?;
            votes.push(guard.prevote(&self.set, &self.keys[i], self.block.height, 0, selected)?);
            states.push(state);
        }
        let prevotes = Phase2Quorum { votes };
        if prevotes
            .verify(&self.set, self.block.height, 0, VoteStep::Prevote, &target)
            .is_err()
        {
            return Ok(ResultKind::NoQuorum);
        }
        let mut precommits = Vec::new();
        for (&i, state) in unique.iter().zip(states.iter_mut()) {
            state.observe_prevote_quorum(&self.set, &prevotes, &target)?;
            let guard = Phase2VoteGuard::open(self.directory.join(format!("phase2-guard-{i}")))?;
            precommits.push(guard.precommit(
                &self.set,
                &self.keys[i],
                self.block.height,
                0,
                target.clone(),
                &prevotes,
            )?);
        }
        Phase2Quorum { votes: precommits }.verify(
            &self.set,
            self.block.height,
            0,
            VoteStep::Precommit,
            &target,
        )?;
        // IMPORTANT: even with a certificate we do not finalize the block.
        Ok(ResultKind::CertifiedResearchCandidate)
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let all: Vec<usize> = (0..4).collect();
    let normal = Lab::new()?;
    assert_eq!(normal.round(&all)?, ResultKind::CertifiedResearchCandidate);
    // Use fresh, isolated journals for each independent fault scenario.
    let missing_leader = Lab::new()?;
    let leader = missing_leader.index_for_proposer(0)?;
    let three: Vec<usize> = all.iter().copied().filter(|&i| i != leader).collect();
    assert_eq!(missing_leader.round(&three)?, ResultKind::RoundAdvanced);
    let two_online = Lab::new()?;
    assert_eq!(two_online.round(&[0, 1])?, ResultKind::NoQuorum);
    println!("Spider Block 02 stage 01 research gate: PASS");
    println!(
        "4/4 signed proposal + prevote + precommit QCs; 3/4 timeout round change; 2/4 no quorum"
    );
    println!("NOT LIVE CONSENSUS. NO FINALITY. PUBLIC TEST KEYS ONLY.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_quorum_has_no_ledger_side_effect() {
        let lab = Lab::new().unwrap();
        let before_height = lab.ledger.height();
        let before_balance = lab.ledger.fee_pool_spd;
        assert_eq!(
            lab.round(&[0, 1, 2, 3]).unwrap(),
            ResultKind::CertifiedResearchCandidate
        );
        assert_eq!(lab.ledger.height(), before_height);
        assert_eq!(lab.ledger.fee_pool_spd, before_balance);
    }

    #[test]
    fn absent_proposer_can_advance_with_three_signed_timeouts() {
        let lab = Lab::new().unwrap();
        let leader = lab.index_for_proposer(0).unwrap();
        let others: Vec<_> = (0..4).filter(|&i| i != leader).collect();
        assert_eq!(lab.round(&others).unwrap(), ResultKind::RoundAdvanced);
    }

    #[test]
    fn two_validators_never_reach_a_quorum() {
        for a in 0..4 {
            for b in (a + 1)..4 {
                let lab = Lab::new().unwrap();
                assert_eq!(lab.round(&[a, b]).unwrap(), ResultKind::NoQuorum);
            }
        }
    }

    #[test]
    fn duplicated_validator_is_rejected() {
        let lab = Lab::new().unwrap();
        assert!(lab.round(&[0, 0, 1, 2]).is_err());
    }

    #[test]
    fn altered_proposal_does_not_pass_independent_execution() {
        let lab = Lab::new().unwrap();
        let leader = lab.index_for_proposer(0).unwrap();
        let mut proposal = SignedProposal::sign(
            &lab.set,
            &lab.keys[leader],
            &VoteGuard::open(lab.directory.join("proposal-negative")).unwrap(),
            &lab.ledger,
            0,
            lab.block.clone(),
        )
        .unwrap();
        proposal.block.hash = "00".repeat(32);
        assert!(proposal.verify_candidate(&lab.set, &lab.ledger).is_err());
    }

    #[test]
    fn guard_refuses_conflicting_signed_prevote_after_reopen() {
        let lab = Lab::new().unwrap();
        let path = lab.directory.join("guard-reopen-negative");
        let first = Phase2VoteGuard::open(&path).unwrap();
        first
            .prevote(&lab.set, &lab.keys[0], 1, 0, Ballot::Nil)
            .unwrap();
        drop(first);
        let reopened = Phase2VoteGuard::open(&path).unwrap();
        assert!(reopened
            .prevote(
                &lab.set,
                &lab.keys[0],
                1,
                0,
                Ballot::Block(lab.block.hash.clone()),
            )
            .is_err());
    }

    #[test]
    fn same_signatures_replay_consistently_across_guard_reopen() {
        let lab = Lab::new().unwrap();
        assert_eq!(
            lab.round(&[0, 1, 2, 3]).unwrap(),
            ResultKind::CertifiedResearchCandidate
        );
        assert_eq!(
            lab.round(&[0, 1, 2, 3]).unwrap(),
            ResultKind::CertifiedResearchCandidate
        );
    }
}
