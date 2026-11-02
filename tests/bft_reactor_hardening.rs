//! Block 2 safety/recovery regressions. These tests need a real Rust runner;
//! they are part of the ZIP installer's mandatory cargo test gate.
use ed25519_dalek::SigningKey;
use spider_chain::{
    address,
    bft_reactor::{Message, Reactor},
    bft_rounds,
    consensus::{TimeoutCertificate, Validator, ValidatorSet, VoteStep},
    ledger::{Account, Asset, Genesis, Ledger},
    SPD,
};
use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Cluster {
    root: PathBuf,
    genesis: Genesis,
    set: ValidatorSet,
    keys: Vec<SigningKey>,
    nodes: Vec<Option<Reactor>>,
}

impl Cluster {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "spider-bft-harden-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let keys: Vec<_> = (191..195)
            .map(|b| SigningKey::from_bytes(&[b; 32]))
            .collect();
        let genesis = Genesis {
            chain_id: "spider-bft-hardening-devnet".into(),
            timestamp_ms: 10,
            assets: vec![Asset {
                id: SPD.into(),
                decimals: 9,
                initial_supply: 100000,
            }],
            accounts: BTreeMap::from([(
                address::from_public_key(&keys[0].verifying_key().to_bytes()),
                Account {
                    nonce: 0,
                    balances: BTreeMap::from([(SPD.into(), 100000)]),
                },
            )]),
        };
        let ledger = Ledger::from_genesis(genesis.clone()).unwrap();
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
        let mut result = Self {
            root,
            genesis,
            set,
            keys,
            nodes: vec![],
        };
        for i in 0..4 {
            result.nodes.push(Some(result.open(i)));
        }
        result
    }
    fn open(&self, i: usize) -> Reactor {
        Reactor::open(
            self.root.join(i.to_string()),
            self.genesis.clone(),
            self.set.clone(),
            SigningKey::from_bytes(&self.keys[i].to_bytes()),
        )
        .unwrap()
    }
    fn leader(&self) -> usize {
        let id = bft_rounds::proposer(&self.set, 1, 0).unwrap();
        self.keys
            .iter()
            .position(|k| hex::encode(k.verifying_key().to_bytes()) == id)
            .unwrap()
    }
    fn node(&mut self, index: usize) -> &mut Reactor {
        self.nodes[index].as_mut().unwrap()
    }
}
impl Drop for Cluster {
    fn drop(&mut self) {
        self.nodes.clear();
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn historical_proposal_recovery_can_complete_delayed_finality_after_restart() {
    let mut cluster = Cluster::new();
    let leader = cluster.leader();
    let lagging = (leader + 1) % 4;
    let proposal = cluster
        .node(leader)
        .tick(10)
        .unwrap()
        .into_iter()
        .find(|m| matches!(m, Message::Proposal(_)))
        .unwrap();

    let mut prevotes = Vec::new();
    for i in 0..4 {
        if i == lagging {
            continue;
        }
        cluster.node(i).receive(proposal.clone()).unwrap();
        prevotes.extend(
            cluster
                .node(i)
                .tick(10)
                .unwrap()
                .into_iter()
                .filter(|m| matches!(m, Message::Vote(v) if v.step == VoteStep::Prevote)),
        );
    }
    assert_eq!(prevotes.len(), 3);
    let mut precommits = Vec::new();
    for i in 0..4 {
        if i == lagging {
            continue;
        }
        for vote in &prevotes {
            cluster.node(i).receive(vote.clone()).unwrap();
        }
        precommits.extend(
            cluster
                .node(i)
                .tick(11)
                .unwrap()
                .into_iter()
                .filter(|m| matches!(m, Message::Vote(v) if v.step == VoteStep::Precommit)),
        );
    }
    assert_eq!(precommits.len(), 3);
    // The lagging validator sees only a signed timeout QC at first, not the
    // old proposal or its votes. It must advance WITHOUT inventing a ballot.
    let mut timeouts = Vec::new();
    for i in 0..4 {
        cluster.node(i).timeout().unwrap();
        timeouts.extend(
            cluster
                .node(i)
                .tick(12)
                .unwrap()
                .into_iter()
                .filter_map(|m| {
                    if let Message::Timeout(t) = m {
                        Some(t)
                    } else {
                        None
                    }
                }),
        );
    }
    assert_eq!(timeouts.len(), 4);
    cluster
        .node(lagging)
        .receive(Message::Round(TimeoutCertificate { votes: timeouts }))
        .unwrap();
    assert_eq!(cluster.node(lagging).round(), 1);
    assert_eq!(cluster.node(lagging).height(), 0);
    // Previous-round proposals are signed and execute independently. A node
    // must retain them so late QCs can be independently verified and committed.
    cluster.node(lagging).receive(proposal.clone()).unwrap();
    cluster.nodes[lagging] = None;
    cluster.nodes[lagging] = Some(cluster.open(lagging));
    assert_eq!(cluster.node(lagging).round(), 1);
    for message in prevotes.into_iter().chain(precommits) {
        cluster.node(lagging).receive(message).unwrap();
    }
    assert!(cluster
        .node(lagging)
        .tick(13)
        .unwrap()
        .iter()
        .any(|m| matches!(m, Message::Commit(_))));
    assert_eq!(cluster.node(lagging).height(), 1);
    assert_eq!(cluster.node(lagging).evidence(1).unwrap().proposal.round, 0);
}

#[test]
fn snapshot_with_duplicate_authenticated_vote_fails_closed_on_restart() {
    let mut cluster = Cluster::new();
    let leader = cluster.leader();
    cluster.node(leader).tick(10).unwrap();
    cluster.nodes[leader] = None;
    let path = cluster.root.join(format!("{leader}/reactor.json"));
    let mut saved: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let votes = saved["votes"].as_array_mut().unwrap();
    assert_eq!(votes.len(), 1);
    let duplicate = votes[0].clone();
    votes.push(duplicate);
    fs::write(&path, serde_json::to_vec(&saved).unwrap()).unwrap();
    assert!(Reactor::open(
        cluster.root.join(leader.to_string()),
        cluster.genesis.clone(),
        cluster.set.clone(),
        SigningKey::from_bytes(&cluster.keys[leader].to_bytes()),
    )
    .is_err());
}

#[test]
fn snapshot_with_duplicate_authenticated_timeout_fails_closed_on_restart() {
    let mut cluster = Cluster::new();
    cluster.node(0).timeout().unwrap();
    cluster.node(0).tick(10).unwrap();
    cluster.nodes[0] = None;
    let path = cluster.root.join("0/reactor.json");
    let mut saved: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let votes = saved["timeouts"].as_array_mut().unwrap();
    assert_eq!(votes.len(), 1);
    let duplicate = votes[0].clone();
    votes.push(duplicate);
    fs::write(&path, serde_json::to_vec(&saved).unwrap()).unwrap();
    assert!(Reactor::open(
        cluster.root.join("0"),
        cluster.genesis.clone(),
        cluster.set.clone(),
        SigningKey::from_bytes(&cluster.keys[0].to_bytes()),
    )
    .is_err());
}

#[test]
fn failed_snapshot_durability_barrier_poison_validator_until_restart() {
    let mut cluster = Cluster::new();
    let leader = cluster.leader();
    let follower = (leader + 1) % 4;
    let proposal = cluster
        .node(leader)
        .tick(10)
        .unwrap()
        .into_iter()
        .find(|m| matches!(m, Message::Proposal(_)))
        .unwrap();
    // An undeletable staging *directory* forces the snapshot rename path to
    // fail, simulating a disk/permission failure without OS-specific chmod.
    fs::create_dir(cluster.root.join(format!("{follower}/reactor.tmp"))).unwrap();
    assert!(cluster.node(follower).receive(proposal).is_err());
    assert!(cluster.node(follower).tick(11).is_err());
    assert!(cluster.node(follower).timeout().is_err());
    // Once storage is repaired, only a fresh replay may resume consensus.
    cluster.nodes[follower] = None;
    fs::remove_dir(cluster.root.join(format!("{follower}/reactor.tmp"))).unwrap();
    cluster.nodes[follower] = Some(cluster.open(follower));
    assert_eq!(cluster.node(follower).height(), 0);
}

#[test]
fn independently_authenticated_polka_recovers_missing_proposal_and_prevotes() {
    use spider_chain::bft_phase2::Phase2Quorum;
    let mut cluster = Cluster::new();
    let leader = cluster.leader();
    let lagging = (leader + 1) % 4;
    let proposal = cluster
        .node(leader)
        .tick(10)
        .unwrap()
        .into_iter()
        .find(|m| matches!(m, Message::Proposal(_)))
        .unwrap();
    let signed = match proposal.clone() {
        Message::Proposal(p) => p,
        _ => unreachable!(),
    };
    let mut prevotes = Vec::new();
    for i in 0..4 {
        if i == lagging {
            continue;
        }
        cluster.node(i).receive(proposal.clone()).unwrap();
        prevotes.extend(
            cluster
                .node(i)
                .tick(10)
                .unwrap()
                .into_iter()
                .filter_map(|m| {
                    if let Message::Vote(v) = m {
                        if v.step == VoteStep::Prevote {
                            return Some(v);
                        }
                    }
                    None
                }),
        );
    }
    assert_eq!(prevotes.len(), 3);
    let mut precommits = Vec::new();
    for i in 0..4 {
        if i == lagging {
            continue;
        }
        for v in &prevotes {
            cluster.node(i).receive(Message::Vote(v.clone())).unwrap();
        }
        precommits.extend(
            cluster
                .node(i)
                .tick(11)
                .unwrap()
                .into_iter()
                .filter_map(|m| {
                    if let Message::Vote(v) = m {
                        if v.step == VoteStep::Precommit {
                            return Some(v);
                        }
                    }
                    None
                }),
        );
    }
    assert_eq!(precommits.len(), 3);
    // The lagging node never saw either the initial proposal or any prevote.
    // A valid Polka contains both, and must be durable across restart.
    cluster
        .node(lagging)
        .receive(Message::Polka(signed, Phase2Quorum { votes: prevotes }))
        .unwrap();
    let saved_path = cluster.root.join(format!("{lagging}/reactor.json"));
    let saved: serde_json::Value = serde_json::from_slice(&fs::read(&saved_path).unwrap()).unwrap();
    assert_eq!(
        saved["proposals"]["0"]["proposal"]["height"],
        serde_json::json!(1)
    );
    assert_eq!(saved["votes"].as_array().unwrap().len(), 3);
    // Emulate a previously released reactor snapshot that saved its valid QC
    // but did not retain the corresponding proposal and individual prevotes.
    let mut legacy = saved;
    legacy["proposals"] = serde_json::json!({});
    legacy["votes"] = serde_json::json!([]);
    cluster.nodes[lagging] = None;
    fs::write(&saved_path, serde_json::to_vec(&legacy).unwrap()).unwrap();
    cluster.nodes[lagging] = Some(cluster.open(lagging));
    let migrated: serde_json::Value =
        serde_json::from_slice(&fs::read(&saved_path).unwrap()).unwrap();
    assert_eq!(migrated["votes"].as_array().unwrap().len(), 3);
    assert!(migrated["proposals"]["0"].is_object());
    for vote in precommits {
        cluster.node(lagging).receive(Message::Vote(vote)).unwrap();
    }
    assert!(cluster
        .node(lagging)
        .tick(12)
        .unwrap()
        .iter()
        .any(|m| matches!(m, Message::Commit(_))));
    assert_eq!(cluster.node(lagging).height(), 1);
}

#[test]
fn duplicated_signed_proposal_can_upgrade_to_newer_verified_valid_round_qc() {
    use spider_chain::bft_phase2::Phase2Quorum;
    let mut cluster = Cluster::new();
    let leader0 = cluster.leader();
    let proposer1 = bft_rounds::proposer(&cluster.set, 1, 1).unwrap();
    let leader1 = cluster
        .keys
        .iter()
        .position(|key| hex::encode(key.verifying_key().to_bytes()) == proposer1)
        .unwrap();
    let follower = (leader1 + 1) % 4;
    let initial = cluster
        .node(leader0)
        .tick(10)
        .unwrap()
        .into_iter()
        .find(|m| matches!(m, Message::Proposal(_)))
        .unwrap();
    let signed = match initial.clone() {
        Message::Proposal(p) => p,
        _ => unreachable!(),
    };
    let mut votes = Vec::new();
    for i in 0..4 {
        cluster.node(i).receive(initial.clone()).unwrap();
        votes.extend(
            cluster
                .node(i)
                .tick(10)
                .unwrap()
                .into_iter()
                .filter_map(|m| match m {
                    Message::Vote(v) if v.step == VoteStep::Prevote => Some(v),
                    _ => None,
                }),
        );
    }
    assert_eq!(votes.len(), 4);
    cluster
        .node(leader1)
        .receive(Message::Polka(
            signed,
            Phase2Quorum {
                votes: votes.into_iter().take(3).collect(),
            },
        ))
        .unwrap();
    let mut timeouts = Vec::new();
    for i in 0..4 {
        cluster.node(i).timeout().unwrap();
        timeouts.extend(
            cluster
                .node(i)
                .tick(11)
                .unwrap()
                .into_iter()
                .filter_map(|m| match m {
                    Message::Timeout(t) => Some(t),
                    _ => None,
                }),
        );
    }
    assert_eq!(timeouts.len(), 4);
    cluster
        .node(leader1)
        .receive(Message::Round(TimeoutCertificate { votes: timeouts }))
        .unwrap();
    let advanced = cluster
        .node(leader1)
        .tick(12)
        .unwrap()
        .into_iter()
        .find(|m| matches!(m, Message::Proposal(p) if p.proposal.round == 1))
        .unwrap();
    let complete = match advanced {
        Message::Proposal(p) => p,
        _ => unreachable!(),
    };
    assert_eq!(complete.valid_round, Some(0));
    let mut stripped = complete.clone();
    stripped.valid_round = None;
    stripped.valid_round_qc = None;
    cluster
        .node(follower)
        .receive(Message::Proposal(stripped.clone()))
        .unwrap();
    cluster
        .node(follower)
        .receive(Message::Proposal(complete.clone()))
        .unwrap();
    // A later stripped replay must not downgrade previously verified metadata.
    cluster
        .node(follower)
        .receive(Message::Proposal(stripped))
        .unwrap();
    let path = cluster.root.join(format!("{follower}/reactor.json"));
    let saved: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(saved["proposals"]["1"]["valid_round"], serde_json::json!(0));
    cluster.nodes[follower] = None;
    cluster.nodes[follower] = Some(cluster.open(follower));
    let persisted: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        persisted["proposals"]["1"]["valid_round"],
        serde_json::json!(0)
    );
}

#[test]
fn unsafe_candidate_reservation_poison_validator_until_reopen() {
    let mut cluster = Cluster::new();
    let leader = cluster.leader();
    let path = cluster.root.join(format!("{leader}/candidate-1-0.json"));
    // Preexisting directory simulates an unsafe or interrupted reservation.
    // It must not be ignored or replaced with a different signed candidate.
    fs::create_dir(&path).unwrap();
    assert!(cluster.node(leader).tick(10).is_err());
    fs::remove_dir(&path).unwrap();
    assert!(cluster.node(leader).tick(11).is_err());
    assert!(cluster.node(leader).timeout().is_err());
    cluster.nodes[leader] = None;
    cluster.nodes[leader] = Some(cluster.open(leader));
    assert!(cluster
        .node(leader)
        .tick(12)
        .unwrap()
        .iter()
        .any(|m| { matches!(m, Message::Proposal(p) if p.proposal.round == 0) }));
}

// Regression for the old 32-round split-brain boundary. A timeout QC is an
// independently authenticated authorization to change rounds, not finality.
// The entire validator set advances to round 34, replays its durable state,
// then signs and finalizes only the nominated height-one block.
#[test]
fn signed_round_changes_beyond_32_survive_restarts_and_finalize() {
    let mut cluster = Cluster::new();
    for round in 0..34_u32 {
        let mut votes = Vec::new();
        for i in 0..4 {
            assert_eq!(cluster.node(i).round(), round);
            cluster.node(i).timeout().unwrap();
            let packets = cluster.node(i).tick(100 + u64::from(round)).unwrap();
            let timeout = packets
                .into_iter()
                .find_map(|msg| match msg {
                    Message::Timeout(t) if t.round == round => Some(t),
                    _ => None,
                })
                .expect("honest validator must persist and broadcast its timeout");
            votes.push(timeout);
        }
        let certificate = TimeoutCertificate { votes };
        certificate.verify(&cluster.set, 1, round).unwrap();
        // Deliberate minority censorship: even at round 33 two signed votes
        // must not move a validator; verification failure must not poison it.
        if round == 33 {
            let weak = TimeoutCertificate {
                votes: certificate.votes.iter().take(2).cloned().collect(),
            };
            let old = cluster.node(0).round();
            assert!(cluster.node(0).receive(Message::Round(weak)).is_err());
            assert_eq!(cluster.node(0).round(), old);
        }
        for i in 0..4 {
            cluster
                .node(i)
                .receive(Message::Round(certificate.clone()))
                .unwrap();
        }
        if round == 32 {
            for i in 0..4 {
                cluster.nodes[i] = None;
                cluster.nodes[i] = Some(cluster.open(i));
                assert_eq!(cluster.node(i).round(), 33);
            }
        }
    }
    for i in 0..4 {
        assert_eq!(cluster.node(i).round(), 34);
        assert_eq!(cluster.node(i).height(), 0);
    }
    // Shuffle message delivery and duplicate transport packets. Neither
    // reordered gossip nor retransmissions may produce conflicting finality.
    for turn in 0..14_u64 {
        let mut packets = Vec::new();
        for i in 0..4 {
            packets.extend(cluster.node(i).tick(200 + turn).unwrap());
        }
        if turn % 2 == 0 {
            packets.reverse();
        }
        for packet in packets {
            for i in 0..4 {
                let _ = cluster.node(i).receive(packet.clone());
            }
        }
        if (0..4).all(|i| cluster.node(i).height() >= 1) {
            break;
        }
    }
    let mut hashes = Vec::new();
    for i in 0..4 {
        assert!(cluster.node(i).height() >= 1, "validator {i} must finalize");
        let proof = cluster.node(i).evidence(1).unwrap();
        assert_eq!(proof.proposal.round, 34);
        assert_eq!(proof.view_changes.len(), 34);
        hashes.push(proof.proposal.block.hash);
    }
    assert!(hashes.iter().all(|hash| *hash == hashes[0]));
    let baseline = Ledger::from_genesis(cluster.genesis.clone()).unwrap();
    let certified = cluster.node(0).evidence(1).unwrap();
    assert!(certified.verify(&cluster.set, &baseline).is_ok());
    let mut missing_round = certified.clone();
    missing_round.view_changes.remove(32);
    assert!(missing_round.verify(&cluster.set, &baseline).is_err());
    let mut forged_timeout = certified;
    forged_timeout.view_changes[32].votes[0].signature = "00".repeat(64);
    assert!(forged_timeout.verify(&cluster.set, &baseline).is_err());
    // Cross-check the finalized certificate is still accepted during replay.
    for i in 0..4 {
        cluster.nodes[i] = None;
        cluster.nodes[i] = Some(cluster.open(i));
        assert!(cluster.node(i).height() >= 1);
        assert_eq!(cluster.node(i).evidence(1).unwrap().proposal.round, 34);
    }
}
