use ed25519_dalek::SigningKey;
use spider_chain::{
    address,
    bft_reactor::{Message, Reactor},
    bft_rounds,
    consensus::{Validator, ValidatorSet},
    ledger::{Account, Asset, Genesis, Ledger},
    SPD,
};
use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
static SERIAL: AtomicU64 = AtomicU64::new(0);
struct Lab {
    root: PathBuf,
    genesis: Genesis,
    set: ValidatorSet,
    keys: Vec<SigningKey>,
    nodes: Vec<Option<Reactor>>,
}
impl Lab {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "spider-reactor-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let keys: Vec<_> = (71..75).map(|b| SigningKey::from_bytes(&[b; 32])).collect();
        let genesis = Genesis {
            chain_id: "spider-devnet-1".into(),
            timestamp_ms: 10,
            assets: vec![Asset {
                id: SPD.into(),
                decimals: 9,
                initial_supply: 500000,
            }],
            accounts: BTreeMap::from([(
                address::from_public_key(&keys[0].verifying_key().to_bytes()),
                Account {
                    nonce: 0,
                    balances: BTreeMap::from([(SPD.into(), 500000)]),
                },
            )]),
        };
        let ledger = Ledger::from_genesis(genesis.clone()).unwrap();
        let set = ValidatorSet::new(
            ledger.chain_id,
            ledger.genesis_hash,
            keys.iter()
                .map(|k| Validator {
                    public_key: hex::encode(k.verifying_key().to_bytes()),
                    power: 1,
                })
                .collect(),
        )
        .unwrap();
        let mut lab = Self {
            root,
            genesis,
            set,
            keys,
            nodes: vec![],
        };
        for i in 0..4 {
            lab.nodes.push(Some(lab.open(i)));
        }
        lab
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
    fn leader(&self, r: u32) -> usize {
        let id = bft_rounds::proposer(&self.set, 1, r).unwrap();
        self.keys
            .iter()
            .position(|k| hex::encode(k.verifying_key().to_bytes()) == id)
            .unwrap()
    }
    fn exchange(&mut self, groups: &[usize], turn: u64) {
        let mut messages = vec![];
        for (i, n) in self.nodes.iter_mut().enumerate() {
            if let Some(n) = n {
                for m in n.tick(1000 + turn).unwrap() {
                    messages.push((i, m));
                }
            }
        }
        if turn.is_multiple_of(2) {
            messages.reverse();
        }
        for (i, m) in messages {
            for (j, n) in self.nodes.iter_mut().enumerate() {
                if groups[i] == groups[j] {
                    if let Some(n) = n {
                        let _ = n.receive(m.clone());
                    }
                }
            }
        }
    }
    fn agree(&self, height: u64) {
        let hashes: Vec<_> = self
            .nodes
            .iter()
            .flatten()
            .map(|n| n.evidence(height).unwrap().proposal.block.hash)
            .collect();
        assert!(hashes.iter().all(|h| h == &hashes[0]));
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        self.nodes.clear();
        let _ = fs::remove_dir_all(&self.root);
    }
}
#[test]
fn multiheight_reactor_restarts_and_replays_certified_ledger() {
    let mut l = Lab::new();
    for t in 0..16 {
        l.exchange(&[0; 4], t);
    }
    l.agree(2);
    for i in 0..4 {
        l.nodes[i] = None;
        l.nodes[i] = Some(l.open(i));
    }
    for t in 16..28 {
        l.exchange(&[0; 4], t);
    }
    l.agree(3);
}
#[test]
fn offline_leader_changes_round_and_new_candidate_commits() {
    let mut l = Lab::new();
    let leader = l.leader(0);
    l.nodes[leader] = None;
    for n in l.nodes.iter_mut().flatten() {
        n.timeout().unwrap();
    }
    for t in 0..18 {
        l.exchange(&[0; 4], t);
    }
    l.agree(1);
    assert!(l
        .nodes
        .iter()
        .flatten()
        .all(|n| n.evidence(1).unwrap().proposal.round >= 1));
}
#[test]
fn two_two_partition_cannot_finalize_and_heals() {
    let mut l = Lab::new();
    for t in 0..8 {
        l.exchange(&[0, 0, 1, 1], t);
    }
    assert!(l.nodes.iter().flatten().all(|n| n.height() == 0));
    for n in l.nodes.iter_mut().flatten() {
        n.timeout().unwrap();
    }
    for t in 8..24 {
        l.exchange(&[0; 4], t);
    }
    l.agree(1);
}
#[test]
fn competing_round_proposals_without_qc_recover_after_crash() {
    let mut l = Lab::new();
    let leader = l.leader(0);
    let packets = l.nodes[leader].as_mut().unwrap().tick(11).unwrap();
    let p = packets
        .into_iter()
        .find(|m| matches!(m, Message::Proposal(_)))
        .unwrap();
    let first_hash = match &p {
        Message::Proposal(p) => p.proposal.block.hash.clone(),
        _ => unreachable!(),
    };
    let follower = (leader + 1) % 4;
    l.nodes[follower].as_mut().unwrap().receive(p).unwrap();
    l.nodes[follower].as_mut().unwrap().tick(12).unwrap();
    for n in l.nodes.iter_mut().flatten() {
        n.timeout().unwrap();
    }
    for i in 0..4 {
        l.nodes[i] = None;
        l.nodes[i] = Some(l.open(i));
    }
    for t in 0..20 {
        l.exchange(&[0; 4], t);
    }
    l.agree(1);
    assert_ne!(
        l.nodes[0]
            .as_ref()
            .unwrap()
            .evidence(1)
            .unwrap()
            .proposal
            .block
            .hash,
        first_hash
    );
}
// Regression: a 2+2 split must not finalize. After all four independent
// durable reactors restart and the network heals, a 3-of-4 quorum must make
// progress without clearing signing reservations or rewriting genesis.
#[test]
fn partition_heals_after_all_validators_restart_with_durable_timeout_votes() {
    let mut l = Lab::new();
    for t in 0..6 {
        l.exchange(&[0, 0, 1, 1], t);
    }
    for n in l.nodes.iter_mut().flatten() {
        n.timeout().unwrap();
    }
    for t in 6..10 {
        l.exchange(&[0, 0, 1, 1], t);
    }
    assert!(l.nodes.iter().flatten().all(|n| n.height() == 0));
    for i in 0..4 {
        l.nodes[i] = None;
        l.nodes[i] = Some(l.open(i));
    }
    for t in 10..50 {
        l.exchange(&[0; 4], t);
    }
    l.agree(1);
}

#[test]
fn corrupt_snapshot_fails_closed() {
    let mut l = Lab::new();
    l.nodes[0] = None;
    fs::write(l.root.join("0/reactor.json"), b"{").unwrap();
    assert!(Reactor::open(
        l.root.join("0"),
        l.genesis.clone(),
        l.set.clone(),
        SigningKey::from_bytes(&l.keys[0].to_bytes())
    )
    .is_err());
}
#[test]
fn delayed_precommit_certificate_finalizes_previous_round() {
    let mut l = Lab::new();
    let mut held = vec![];
    for t in 0..4 {
        let mut all = vec![];
        for n in l.nodes.iter_mut().flatten() {
            all.extend(n.tick(11 + t).unwrap());
        }
        for m in all {
            if matches!(&m,Message::Vote(v) if v.step==spider_chain::consensus::VoteStep::Precommit)
            {
                held.push(m);
            } else {
                for n in l.nodes.iter_mut().flatten() {
                    let _ = n.receive(m.clone());
                }
            }
        }
    }
    assert!(!held.is_empty());
    for n in l.nodes.iter_mut().flatten() {
        n.timeout().unwrap();
    }
    for m in held {
        for n in l.nodes.iter_mut().flatten() {
            let _ = n.receive(m.clone());
        }
    }
    for t in 10..16 {
        l.exchange(&[0; 4], t);
    }
    l.agree(1);
}

struct Processes(Vec<std::process::Child>);
impl Drop for Processes {
    fn drop(&mut self) {
        for c in &mut self.0 {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}
fn processes(l: &Lab, members: &[usize], partition: bool, target: u64) -> Processes {
    use std::net::TcpListener;
    let listeners: Vec<_> = (0..4)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let addresses: Vec<_> = listeners.iter().map(|x| x.local_addr().unwrap()).collect();
    drop(listeners);
    let mut result = Processes(vec![]);
    for &i in members {
        let peers: Vec<_> = members
            .iter()
            .copied()
            .filter(|j| *j != i && (!partition || j / 2 == i / 2))
            .map(|j| addresses[j])
            .collect();
        let cfg = serde_json::json!({"genesis":l.genesis,"validators":l.set,"key_hex":hex::encode(l.keys[i].to_bytes()),"directory":l.root.join(format!("process-{i}")),"listen":addresses[i],"peers":peers,"target_height":target,"timeout_ms":1500,"duration_ms":45000});
        let path = l.root.join(format!("config-{i}.json"));
        fs::write(&path, serde_json::to_vec(&cfg).unwrap()).unwrap();
        let out = fs::File::create(l.root.join(format!("process-{i}.log"))).unwrap();
        result.0.push(
            std::process::Command::new(env!("CARGO_BIN_EXE_spider-validator"))
                .arg(path)
                .stdout(out.try_clone().unwrap())
                .stderr(out)
                .spawn()
                .unwrap(),
        );
    }
    result
}
fn wait_processes(l: &Lab, p: &mut Processes, members: &[usize], height: u64) {
    let start = std::time::Instant::now();
    loop {
        let mut done = true;
        for (i, c) in members.iter().zip(&mut p.0) {
            match c.try_wait().unwrap() {
                Some(s) => assert!(
                    s.success(),
                    "validator {i}: {}; peer logs: {:?}",
                    fs::read_to_string(l.root.join(format!("process-{i}.log"))).unwrap(),
                    members
                        .iter()
                        .map(|j| (
                            *j,
                            fs::read_to_string(l.root.join(format!("process-{j}.log")))
                                .unwrap_or_default()
                        ))
                        .collect::<Vec<_>>()
                ),
                None => done = false,
            }
        }
        if done {
            break;
        }
        assert!(start.elapsed().as_secs() < 50, "process test deadline");
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let mut hashes = vec![];
    for i in members {
        let evidence: spider_chain::finality_gate::FinalityEvidence = serde_json::from_slice(
            &fs::read(
                l.root
                    .join(format!("process-{i}/certified/{height:020}.json")),
            )
            .unwrap(),
        )
        .unwrap();
        hashes.push(evidence.proposal.block.hash);
    }
    assert!(
        hashes.iter().all(|h| h == &hashes[0]),
        "process histories diverged"
    );
}
#[test]
fn independent_process_partition_restart_and_leader_failure() {
    let l = Lab::new();
    eprintln!("phase 1: independent validators reach height 2");
    {
        let mut p = processes(&l, &[0, 1, 2, 3], false, 2);
        wait_processes(&l, &mut p, &[0, 1, 2, 3], 2);
    }
    eprintln!("phase 2: validators restart and reach height 4");
    {
        let mut p = processes(&l, &[0, 1, 2, 3], false, 4);
        wait_processes(&l, &mut p, &[0, 1, 2, 3], 4);
    }
    let l = Lab::new();
    eprintln!("phase 3: partition 2+2 cannot reach finality");
    {
        let _p = processes(&l, &[0, 1, 2, 3], true, 1);
        std::thread::sleep(std::time::Duration::from_secs(4));
        for i in 0..4 {
            assert!(!l
                .root
                .join(format!("process-{i}/certified/00000000000000000001.json"))
                .exists());
        }
    }
    eprintln!("phase 4: heal partition and reach height 2");
    {
        let mut p = processes(&l, &[0, 1, 2, 3], false, 2);
        wait_processes(&l, &mut p, &[0, 1, 2, 3], 2);
    }
    let l = Lab::new();
    eprintln!("phase 5: leader offline and three validators progress");
    let leader = l.leader(0);
    let members: Vec<_> = (0..4).filter(|i| *i != leader).collect();
    let mut p = processes(&l, &members, false, 1);
    wait_processes(&l, &mut p, &members, 1);
}

#[test]
fn bounded_two_value_model_gate() {
    let status = std::process::Command::new("python3")
        .arg("tools/bft_reactor_model.py")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn submitted_transfer_executes_only_after_consensus_and_survives_restart() {
    let mut l = Lab::new();
    let sender = address::from_public_key(&l.keys[0].verifying_key().to_bytes());
    let recipient = address::from_public_key(&l.keys[1].verifying_key().to_bytes());
    let tx = spider_chain::tx::Transfer {
        chain_id: l.genesis.chain_id.clone(),
        sender,
        recipient: recipient.clone(),
        asset_id: SPD.into(),
        amount: 1000,
        nonce: 0,
        gas_limit: spider_chain::BASE_TRANSFER_GAS,
        max_fee_per_gas: 1,
        expiry_height: 100,
    }
    .sign(&l.keys[0]);
    let leader = l.leader(0);
    l.nodes[leader].as_mut().unwrap().submit(tx, 11).unwrap();
    assert!(l.nodes.iter().flatten().all(|n| n.height() == 0));
    for t in 0..10 {
        l.exchange(&[0; 4], t);
    }
    l.agree(1);
    for i in 0..4 {
        l.nodes[i] = None;
        l.nodes[i] = Some(l.open(i));
        let evidence = l.nodes[i].as_ref().unwrap().evidence(1).unwrap();
        assert_eq!(evidence.proposal.block.transactions.len(), 1);
        let ledger = Ledger::from_genesis(l.genesis.clone()).unwrap();
        let applied = evidence.verify(&l.set, &ledger).unwrap();
        assert_eq!(applied.balance(&recipient, SPD), 1000);
    }
}

#[test]
fn valid_round_qc_carries_locked_value_to_new_leader_after_restart() {
    let mut l = Lab::new();
    let leader = l.leader(0);
    let proposal = l.nodes[leader]
        .as_mut()
        .unwrap()
        .tick(11)
        .unwrap()
        .into_iter()
        .find(|m| matches!(m, Message::Proposal(_)))
        .unwrap();
    let hash = match &proposal {
        Message::Proposal(p) => p.proposal.block.hash.clone(),
        _ => unreachable!(),
    };
    let mut prevotes = vec![];
    for n in l.nodes.iter_mut().flatten() {
        n.receive(proposal.clone()).unwrap();
        prevotes.extend(n.tick(11).unwrap().into_iter().filter(
            |m| matches!(m,Message::Vote(v) if v.step==spider_chain::consensus::VoteStep::Prevote),
        ));
    }
    for m in prevotes {
        l.nodes[0].as_mut().unwrap().receive(m).unwrap();
    }
    let polka = l.nodes[0]
        .as_mut()
        .unwrap()
        .tick(11)
        .unwrap()
        .into_iter()
        .find(|m| matches!(m, Message::Polka(..)))
        .unwrap();
    for n in l.nodes.iter_mut().flatten() {
        n.receive(polka.clone()).unwrap();
        n.timeout().unwrap();
    }
    // Deliver only timeout traffic so the old round never obtains three precommits.
    let mut timeouts = vec![];
    for n in l.nodes.iter_mut().flatten() {
        timeouts.extend(
            n.tick(11)
                .unwrap()
                .into_iter()
                .filter(|m| matches!(m, Message::Timeout(_))),
        );
    }
    for m in timeouts {
        for n in l.nodes.iter_mut().flatten() {
            let _ = n.receive(m.clone());
        }
    }
    for n in l.nodes.iter_mut().flatten() {
        n.tick(12).unwrap();
        assert_eq!(n.round(), 1);
    }
    for i in 0..4 {
        l.nodes[i] = None;
        l.nodes[i] = Some(l.open(i));
    }
    // Check the *actual* valid-round recovery after a durable restart, before
    // replaying the old precommits. These authenticated precommits are allowed
    // to finish round 0 later, so finality need not have proposal.round == 1.
    let new_leader = l.leader(1);
    let carried = l.nodes[new_leader]
        .as_mut()
        .unwrap()
        .tick(20)
        .unwrap()
        .into_iter()
        .find_map(|m| match m {
            Message::Proposal(p) if p.proposal.round == 1 => Some(p),
            _ => None,
        })
        .expect("round-1 leader must preserve the locked block after restart");
    assert_eq!(carried.proposal.block.hash, hash);
    assert_eq!(carried.valid_round, Some(0));
    assert!(carried.valid_round_qc.is_some());
    let genesis_ledger = Ledger::from_genesis(l.genesis.clone()).unwrap();
    carried.verify(&l.set, &genesis_ledger).unwrap();
    let mut forged = carried.clone();
    forged.valid_round_qc.as_mut().unwrap().votes[0].signature = "00".repeat(64);
    assert!(forged.verify(&l.set, &genesis_ledger).is_err());

    for t in 20..30 {
        l.exchange(&[0; 4], t);
    }
    l.agree(1);
    for n in l.nodes.iter().flatten() {
        let e = n.evidence(1).unwrap();
        // A valid old precommit QC may commit in round 0; otherwise the
        // new leader's justified round-1 proposal may be certified.
        assert!(matches!(e.proposal.round, 0 | 1));
        assert_eq!(e.proposal.block.hash, hash);
        e.verify(&l.set, &genesis_ledger).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn duplicate_authenticated_messages_do_not_rewrite_durable_state() {
    use std::os::unix::fs::MetadataExt;
    let mut l = Lab::new();
    let leader = l.leader(0);
    let proposal = l.nodes[leader]
        .as_mut()
        .unwrap()
        .tick(11)
        .unwrap()
        .into_iter()
        .find(|m| matches!(m, Message::Proposal(_)))
        .unwrap();
    let follower = (leader + 1) % 4;
    let state = l.root.join(format!("{follower}/reactor.json"));
    let node = l.nodes[follower].as_mut().unwrap();
    node.receive(proposal.clone()).unwrap();
    let before = fs::metadata(&state).unwrap().ino();
    node.receive(proposal).unwrap();
    assert_eq!(before, fs::metadata(&state).unwrap().ino());

    let vote = node
        .tick(12)
        .unwrap()
        .into_iter()
        .find(|m| matches!(m, Message::Vote(_)))
        .unwrap();
    let before = fs::metadata(&state).unwrap().ino();
    node.receive(vote).unwrap();
    assert_eq!(before, fs::metadata(&state).unwrap().ino());

    // A no-op reactor tick is also idempotent with respect to the journal.
    let before = fs::metadata(&state).unwrap().ino();
    node.tick(13).unwrap();
    assert_eq!(before, fs::metadata(&state).unwrap().ino());
}

#[test]
fn late_validator_recovers_round_from_authenticated_proposal() {
    let mut l = Lab::new();
    let lagging = l.leader(0);
    l.nodes[lagging] = None;
    for node in l.nodes.iter_mut().flatten() {
        node.timeout().unwrap();
    }
    let mut timeout_messages = Vec::new();
    for node in l.nodes.iter_mut().flatten() {
        timeout_messages.extend(
            node.tick(11)
                .unwrap()
                .into_iter()
                .filter(|m| matches!(m, Message::Timeout(_))),
        );
    }
    let delayed_timeout = timeout_messages[0].clone();
    for message in timeout_messages {
        for node in l.nodes.iter_mut().flatten() {
            node.receive(message.clone()).unwrap();
        }
    }
    for node in l.nodes.iter_mut().flatten() {
        node.tick(12).unwrap();
        assert_eq!(node.round(), 1);
    }
    let next_leader = l.leader(1);
    assert_ne!(lagging, next_leader);
    let next_proposal = l.nodes[next_leader]
        .as_mut()
        .unwrap()
        .tick(13)
        .unwrap()
        .into_iter()
        .find(|m| matches!(m, Message::Proposal(ref p) if p.proposal.round == 1))
        .unwrap();
    l.nodes[lagging] = Some(l.open(lagging));
    assert_eq!(l.nodes[lagging].as_ref().unwrap().round(), 0);
    // A proposal without the intermediate certificates must not advance state.
    let mut incomplete = next_proposal.clone();
    if let Message::Proposal(ref mut p) = incomplete {
        p.view_changes.clear();
    }
    assert!(l.nodes[lagging]
        .as_mut()
        .unwrap()
        .receive(incomplete)
        .is_err());
    assert_eq!(l.nodes[lagging].as_ref().unwrap().round(), 0);
    // A proposal containing all authenticated round-change certificates can
    // safely catch up without receiving the preceding standalone Round packet.
    l.nodes[lagging]
        .as_mut()
        .unwrap()
        .receive(next_proposal.clone())
        .unwrap();
    assert_eq!(l.nodes[lagging].as_ref().unwrap().round(), 1);
    // A duplicate proposal and an old, correctly signed round-zero timeout
    // must not rewind the now-durable state.
    l.nodes[lagging]
        .as_mut()
        .unwrap()
        .receive(next_proposal)
        .unwrap();
    l.nodes[lagging]
        .as_mut()
        .unwrap()
        .receive(delayed_timeout)
        .unwrap();
    assert_eq!(l.nodes[lagging].as_ref().unwrap().round(), 1);
    l.nodes[lagging] = None;
    l.nodes[lagging] = Some(l.open(lagging));
    assert_eq!(l.nodes[lagging].as_ref().unwrap().round(), 1);
}

// Block 3 relay regression tests share the existing Block 2 reactor suite so
// the immutable Block 1 manifest does not require an unsafe baseline rewrite.
mod block3_tx_relay {
    //! Block 3 devnet: signed transactions reach the leader's *real* proposal
    //! queue through local validator gossip. Broadcast is not finality.
    use ed25519_dalek::SigningKey;
    use spider_chain::{
        address,
        bft_reactor::{Message, Reactor},
        bft_rounds,
        bft_runtime::import_signed_batch,
        consensus::{Validator, ValidatorSet},
        ledger::{Account, Asset, Genesis, Ledger},
        tx::Transfer,
        BASE_TRANSFER_GAS, SPD,
    };
    use std::{
        collections::BTreeMap,
        fs,
        sync::atomic::{AtomicU64, Ordering},
    };
    static SERIAL: AtomicU64 = AtomicU64::new(0);

    fn fixture() -> (Reactor, SigningKey, String) {
        let owner = SigningKey::from_bytes(&[62; 32]);
        let addr = address::from_public_key(&owner.verifying_key().to_bytes());
        let genesis = Genesis {
            chain_id: "spider-devnet-1".into(),
            timestamp_ms: 1,
            assets: vec![Asset {
                id: SPD.into(),
                decimals: 9,
                initial_supply: 1_000_000,
            }],
            accounts: BTreeMap::from([(
                addr.clone(),
                Account {
                    nonce: 0,
                    balances: BTreeMap::from([(SPD.into(), 1_000_000)]),
                },
            )]),
        };
        let ledger = Ledger::from_genesis(genesis.clone()).unwrap();
        let keys: Vec<_> = (1..=4).map(|n| SigningKey::from_bytes(&[n; 32])).collect();
        let set = ValidatorSet::new(
            ledger.chain_id,
            ledger.genesis_hash,
            keys.iter()
                .map(|k| Validator {
                    public_key: hex::encode(k.verifying_key().to_bytes()),
                    power: 1,
                })
                .collect(),
        )
        .unwrap();
        let leader_id = bft_rounds::proposer(&set, 1, 0).unwrap();
        let leader = keys
            .iter()
            .find(|k| hex::encode(k.verifying_key().to_bytes()) == leader_id)
            .unwrap();
        let root = std::env::temp_dir().join(format!(
            "spider-block3-relay-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let reactor = Reactor::open(
            root,
            genesis,
            set,
            SigningKey::from_bytes(&leader.to_bytes()),
        )
        .unwrap();
        (reactor, owner, addr)
    }

    fn transfer(owner: &SigningKey, addr: &str) -> spider_chain::tx::SignedTransfer {
        Transfer {
            chain_id: "spider-devnet-1".into(),
            sender: addr.into(),
            recipient: addr.into(),
            asset_id: SPD.into(),
            amount: 10,
            nonce: 0,
            gas_limit: BASE_TRANSFER_GAS,
            max_fee_per_gas: 1,
            expiry_height: 20,
        }
        .sign(owner)
    }

    #[test]
    fn gossip_submitted_tx_is_proposed_by_current_leader_and_never_autofinalized() {
        let (mut leader, owner, addr) = fixture();
        let tx = transfer(&owner, &addr);
        let id = tx.id();
        assert_eq!(
            import_signed_batch(&mut leader, vec![tx.clone()], 10).unwrap(),
            (1, 0)
        );
        assert_eq!(
            import_signed_batch(&mut leader, vec![tx], 10).unwrap(),
            (0, 0)
        );
        assert_eq!(leader.pending_transfers().len(), 1);
        assert_eq!(leader.height(), 0);
        let messages = leader.tick(10).unwrap();
        assert!(messages.iter().any(|m| match m {
            Message::Proposal(p) => p.proposal.block.transactions.iter().any(|t| t.id() == id),
            _ => false,
        }));
        assert_eq!(leader.height(), 0); // proposer signature != finality certificate
    }

    #[test]
    fn relay_rejects_invalid_signature_foreign_chain_and_unbounded_batch() {
        let (mut leader, owner, addr) = fixture();
        let tx = transfer(&owner, &addr);
        let mut forged = tx.clone();
        forged.signature = "00".repeat(64);
        let mut foreign = tx.clone();
        foreign.payload.chain_id = "foreign-devnet".into();
        // No Ed25519 signing key is sent over the network.
        assert_eq!(
            import_signed_batch(&mut leader, vec![forged, foreign], 10).unwrap(),
            (0, 2)
        );
        assert!(leader.pending_transfers().is_empty());
        assert!(import_signed_batch(&mut leader, vec![], 10).is_err());
        assert!(import_signed_batch(&mut leader, vec![tx; 9], 10).is_err());
        assert!(leader.pending_transfers().is_empty());
    }

    #[test]
    fn active_validator_read_rpc_never_confuses_pending_with_finalized() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::thread;
        use std::time::Duration;
        let (mut leader, owner, addr) = fixture();
        let tx = transfer(&owner, &addr);
        let id = tx.id();
        assert_eq!(
            import_signed_batch(&mut leader, vec![tx], 10).unwrap(),
            (1, 0)
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let client = thread::spawn(move || {
            let mut socket = TcpStream::connect(address).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            socket
                .write_all(
                    format!("GET /v1/transactions/{id}/status HTTP/1.1\r\nHost: localhost\r\n\r\n")
                        .as_bytes(),
                )
                .unwrap();
            let mut response = String::new();
            socket.read_to_string(&mut response).unwrap();
            response
        });
        let mut served = false;
        for _ in 0..100 {
            if spider_chain::certified_rpc::poll_validator_wallet_rpc(&listener, &leader).unwrap()
                == 1
            {
                served = true;
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        assert!(served);
        let text = client.join().unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK"));
        assert!(text.contains("not_in_certified_history"));
        assert!(text.contains("\"finalized\":false"));
        assert_eq!(leader.height(), 0);
    }
}

#[test]
fn wallet_gateway_devnet_contract_python_gate() {
    // Run the actual signed-transfer gateway security/compatibility tests as
    // part of cargo test --all-targets in the existing ZIP Installer.
    let output = std::process::Command::new("python3")
        .args([
            "-m",
            "unittest",
            "discover",
            "-s",
            "gateway/tests",
            "-p",
            "test_*.py",
        ])
        .output()
        .expect("GitHub runner must provide Python 3 for the wallet gateway tests");
    assert!(
        output.status.success(),
        "wallet gateway contract tests failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
