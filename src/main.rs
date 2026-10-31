//! Local Spider Devnet simulator (not a validator; never expose RPC publicly).
use std::{collections::BTreeMap, io, net::SocketAddr, process::ExitCode};

use ed25519_dalek::SigningKey;
use spider_chain::{
    address,
    bft_proposal::SignedProposal,
    bft_rounds,
    bft_session::JournalSession,
    bft_wire::{self, BftMessage},
    consensus::{Certificate, Validator, ValidatorSet, VoteGuard, VoteStep},
    ledger::{Account, Asset, Genesis, Ledger},
    node::LocalNode,
    p2p, rpc,
    tx::Transfer,
    BASE_TRANSFER_GAS, DEVNET_CHAIN_ID, SPD, SPD_DECIMALS, TEST_DOLLAR, TEST_DOLLAR_DECIMALS,
};

/// Public test keys (0x11/0x22) are intentionally unsafe outside devnet.
fn test_genesis() -> Genesis {
    let alice = SigningKey::from_bytes(&[0x11; 32]);
    let bob = SigningKey::from_bytes(&[0x22; 32]);
    let alice_addr = address::from_public_key(&alice.verifying_key().to_bytes());
    let bob_addr = address::from_public_key(&bob.verifying_key().to_bytes());
    let mut accounts = BTreeMap::new();
    let mut initial = BTreeMap::new();
    initial.insert(SPD.to_string(), 1_000_000 * 1_000_000_000);
    initial.insert(TEST_DOLLAR.to_string(), 500_000 * 1_000_000);
    accounts.insert(
        alice_addr,
        Account {
            nonce: 0,
            balances: initial,
        },
    );
    accounts.insert(bob_addr, Account::default());
    Genesis {
        chain_id: DEVNET_CHAIN_ID.into(),
        timestamp_ms: 1_800_000_000_000,
        assets: vec![
            Asset {
                id: SPD.into(),
                decimals: SPD_DECIMALS,
                initial_supply: 1_000_000 * 1_000_000_000,
            },
            Asset {
                id: TEST_DOLLAR.into(),
                decimals: TEST_DOLLAR_DECIMALS,
                initial_supply: 500_000 * 1_000_000,
            },
        ],
        accounts,
    }
}

fn demo() -> Result<(), Box<dyn std::error::Error>> {
    let alice = SigningKey::from_bytes(&[0x11; 32]);
    let bob = SigningKey::from_bytes(&[0x22; 32]);
    let alice_addr = address::from_public_key(&alice.verifying_key().to_bytes());
    let bob_addr = address::from_public_key(&bob.verifying_key().to_bytes());
    let mut ledger = Ledger::from_genesis(test_genesis())?;
    let transfer = Transfer {
        chain_id: DEVNET_CHAIN_ID.to_string(),
        sender: alice_addr.clone(),
        recipient: bob_addr.clone(),
        asset_id: TEST_DOLLAR.into(),
        amount: 100_000 * 1_000_000,
        nonce: 0,
        gas_limit: BASE_TRANSFER_GAS,
        max_fee_per_gas: 1,
        expiry_height: 100,
    }
    .sign(&alice);
    let block = ledger.make_block(vec![transfer], 1_800_000_003_000)?;
    ledger.apply_block(block)?;
    println!("SPIDER CHAIN v0.5.2 — LOCAL DEMO ONLY");
    println!("NOT distributed BFT finality, not audited, no real USDT or monetary value.");
    println!("Chain: {} | Height: {}", DEVNET_CHAIN_ID, ledger.height());
    println!("Alice: {alice_addr} | Bob: {bob_addr}");
    println!(
        "Bob received {} tUSD atomic units",
        ledger.balance(&bob_addr, TEST_DOLLAR)
    );
    println!("Fee paid: {} SPD atomic units", ledger.fee_pool_spd);
    println!("This fee is not pegged to USD.");
    Ok(())
}

/// Research-only deterministic validator keys (71..=74); NEVER use in a real network.
fn bft_test_context() -> Result<(ValidatorSet, String), Box<dyn std::error::Error>> {
    let ledger = Ledger::from_genesis(test_genesis())?;
    let block = ledger.make_block(Vec::new(), 1_800_000_003_000)?;
    let members = (71u8..=74)
        .map(|byte| {
            let key = SigningKey::from_bytes(&[byte; 32]);
            Validator {
                public_key: hex::encode(key.verifying_key().to_bytes()),
                power: 1,
            }
        })
        .collect();
    let set = ValidatorSet::new(ledger.chain_id, ledger.genesis_hash, members)?;
    Ok((set, block.hash))
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("demo") => demo(),
        Some("validator") => {
            let config = args
                .next()
                .ok_or("usage: spider-node validator <private-lab-config.json>")?;
            if args.next().is_some() {
                return Err("too many arguments".into());
            }
            spider_chain::bft_runtime::run(&config)
        }
        Some("dev-block") => {
            let dir = args
                .next()
                .ok_or("usage: spider-node dev-block <storage-dir>")?;
            if args.next().is_some() {
                return Err("too many arguments".into());
            }
            let mut node = LocalNode::open(dir, test_genesis())?;
            let block = node.produce_block()?;
            println!(
                "Local UNFINALIZED block #{} hash={}",
                block.height, block.hash
            );
            Ok(())
        }
        Some("dev-send") => {
            let dir = args
                .next()
                .ok_or("usage: spider-node dev-send <storage-dir>")?;
            if args.next().is_some() {
                return Err("too many arguments".into());
            }
            let mut node = LocalNode::open(dir, test_genesis())?;
            let sender = SigningKey::from_bytes(&[0x11; 32]);
            let receiver = SigningKey::from_bytes(&[0x22; 32]);
            let sender_addr = address::from_public_key(&sender.verifying_key().to_bytes());
            let receiver_addr = address::from_public_key(&receiver.verifying_key().to_bytes());
            let tx = Transfer {
                chain_id: DEVNET_CHAIN_ID.into(),
                sender: sender_addr.clone(),
                recipient: receiver_addr,
                asset_id: TEST_DOLLAR.into(),
                amount: 100_000 * 1_000_000,
                nonce: node.store.ledger.nonce(&sender_addr),
                gas_limit: BASE_TRANSFER_GAS,
                max_fee_per_gas: 1,
                expiry_height: node.store.ledger.height() + 100,
            }
            .sign(&sender);
            node.submit(tx)?;
            let block = node.produce_block()?;
            println!(
                "Dev-only unsigned-by-consensus block #{} hash={}",
                block.height, block.hash
            );
            Ok(())
        }
        Some("peer-serve") => {
            let dir = args
                .next()
                .ok_or("usage: spider-node peer-serve <storage-dir> [port]")?;
            let port = match args.next() {
                Some(p) => p.parse::<u16>()?,
                None => 7742,
            };
            if args.next().is_some() {
                return Err("too many arguments".into());
            }
            let node = LocalNode::open(dir, test_genesis())?;
            p2p::serve(node, port).map_err(io::Error::other)?;
            Ok(())
        }
        Some("peer-sync") => {
            let dir = args
                .next()
                .ok_or("usage: spider-node peer-sync <storage-dir> <port> [max-blocks]")?;
            let port = args.next().ok_or("missing peer port")?.parse::<u16>()?;
            let max_blocks = match args.next() {
                Some(n) => n.parse::<u16>()?,
                None => 128,
            };
            if args.next().is_some() {
                return Err("too many arguments".into());
            }
            let mut node = LocalNode::open(dir, test_genesis())?;
            let peer: SocketAddr = format!("127.0.0.1:{port}").parse()?;
            let report = p2p::sync_from(&mut node, peer, max_blocks).map_err(io::Error::other)?;
            println!(
                "Synced {} unfinalized blocks. Local height {}/{}; tip {}",
                report.imported_blocks,
                report.local_height,
                report.peer_height,
                report.local_tip_hash
            );
            Ok(())
        }
        Some("bft-research-serve") => {
            let path = args
                .next()
                .ok_or("usage: spider-node bft-research-serve <journal-file> <port> <sessions>")?;
            let port = args.next().ok_or("missing research port")?.parse::<u16>()?;
            let sessions = args
                .next()
                .ok_or("missing session count")?
                .parse::<usize>()?;
            if args.next().is_some() {
                return Err("too many arguments".into());
            }
            let ledger = Ledger::from_genesis(test_genesis())?;
            let (set, _) = bft_test_context()?;
            let journal =
                JournalSession::open(path, ledger, set, 0, None).map_err(io::Error::other)?;
            let listener = std::net::TcpListener::bind(("127.0.0.1", port))?;
            println!("SpiderBFT v0.5.0 RESEARCH receiver; public TEST keys, localhost only.");
            let saved = bft_wire::serve_journal_sessions(listener, journal, sessions)
                .map_err(io::Error::other)?;
            println!(
                "Research phase {:?}, proposal count {}, votes {}, timeouts {}.",
                saved.session().phase(),
                saved.session().proposal_count(),
                saved.session().vote_count(),
                saved.session().timeout_count()
            );
            println!("NO LEDGER FINALITY; this is a research journal, not production consensus.");
            Ok(())
        }
        Some("bft-send-proposal") => {
            let port = args
                .next()
                .ok_or("usage: spider-node bft-send-proposal <port> <guard-dir>")?
                .parse::<u16>()?;
            let dir = args
                .next()
                .ok_or("missing durable proposer guard directory")?;
            if args.next().is_some() {
                return Err("too many arguments".into());
            }
            let ledger = Ledger::from_genesis(test_genesis())?;
            let candidate = ledger.make_block(Vec::new(), 1_800_000_003_000)?;
            let (set, _) = bft_test_context()?;
            let expected = bft_rounds::proposer(&set, 1, 0)?;
            let key = (71u8..=74)
                .map(|byte| SigningKey::from_bytes(&[byte; 32]))
                .find(|key| hex::encode(key.verifying_key().to_bytes()) == expected)
                .ok_or("missing test proposer")?;
            let proposal =
                SignedProposal::sign(&set, &key, &VoteGuard::open(dir)?, &ledger, 0, candidate)?;
            let address: SocketAddr = format!("127.0.0.1:{port}").parse()?;
            let fresh = bft_wire::send(address, &set, 1, 0, BftMessage::Proposal(proposal))
                .map_err(io::Error::other)?;
            println!("Authenticated RESEARCH proposal delivered; newly recorded: {fresh}");
            Ok(())
        }
        Some("bft-receive") => {
            let port = args
                .next()
                .ok_or("usage: spider-node bft-receive <port> <sessions>")?
                .parse::<u16>()?;
            let sessions = args
                .next()
                .ok_or("missing session count")?
                .parse::<usize>()?;
            if args.next().is_some() {
                return Err("too many arguments".into());
            }
            let (set, hash) = bft_test_context()?;
            let listener = std::net::TcpListener::bind(("127.0.0.1", port))?;
            println!(
                "SpiderBFT research listener 127.0.0.1:{port}; public TEST keys, NO finality."
            );
            let inbox = bft_wire::serve_sessions(listener, set, 1, 0, sessions)
                .map_err(io::Error::other)?;
            println!(
                "Recorded {} votes and {} timeouts; 3-of-4 prevote QC: {}",
                inbox.vote_count(),
                inbox.timeout_count(),
                inbox.vote_certificate(VoteStep::Prevote, &hash).is_some()
            );
            Ok(())
        }
        Some("bft-send-vote") => {
            let port = args
                .next()
                .ok_or(
                    "usage: spider-node bft-send-vote <port> <validator-index-1..4> <guard-dir>",
                )?
                .parse::<u16>()?;
            let index = args
                .next()
                .ok_or("missing validator index")?
                .parse::<u8>()?;
            if !(1..=4).contains(&index) {
                return Err("validator index must be 1..4".into());
            }
            let dir = args.next().ok_or("missing signing guard directory")?;
            if args.next().is_some() {
                return Err("too many arguments".into());
            }
            let key = SigningKey::from_bytes(&[70u8 + index; 32]);
            let (set, hash) = bft_test_context()?;
            let guard = VoteGuard::open(dir)?;
            let vote = guard.prevote(&set, &key, 1, 0, &hash)?;
            let address: SocketAddr = format!("127.0.0.1:{port}").parse()?;
            let fresh = bft_wire::send(address, &set, 1, 0, BftMessage::Vote(vote.clone()))
                .map_err(io::Error::other)?;
            println!("Authenticated research prevote delivered, newly recorded: {fresh}");
            // Emit the signed evidence only after successful network delivery.
            // This fixture uses publicly known Devnet keys; never use it with funds.
            println!("SPIDER_PREVOTE_JSON={}", serde_json::to_string(&vote)?);
            Ok(())
        }
        Some("bft-send-precommit") => {
            // Deliberately a research-only CLI. This signer requires a full,
            // externally supplied and independently verified prevote QC.
            let port = args
                .next()
                .ok_or("usage: spider-node bft-send-precommit <port> <validator-index-1..4> <guard-dir> <prevote-qc-json>")?
                .parse::<u16>()?;
            let index = args
                .next()
                .ok_or("missing validator index")?
                .parse::<u8>()?;
            if !(1..=4).contains(&index) {
                return Err("validator index must be 1..4".into());
            }
            let dir = args
                .next()
                .ok_or("missing durable signing guard directory")?;
            let path = args.next().ok_or("missing prevote certificate file")?;
            if args.next().is_some() {
                return Err("too many arguments".into());
            }
            // Bound certificate size before parsing untrusted JSON.
            let metadata = std::fs::symlink_metadata(&path)?;
            if !metadata.file_type().is_file() || metadata.len() > 32 * 1024 {
                return Err("invalid or oversized prevote certificate file".into());
            }
            let bytes = std::fs::read(&path)?;
            let cert: Certificate = serde_json::from_slice(&bytes)?;
            let key = SigningKey::from_bytes(&[70u8 + index; 32]);
            let (set, hash) = bft_test_context()?;
            // VoteGuard authenticates the QC, checks the round and retains the
            // height lock on disk *before* a precommit is signed.
            let guard = VoteGuard::open(dir)?;
            let precommit = guard.precommit(&set, &key, &cert, 1, 0, &hash)?;
            let address: SocketAddr = format!("127.0.0.1:{port}").parse()?;
            let fresh = bft_wire::send(address, &set, 1, 0, BftMessage::Vote(precommit))
                .map_err(io::Error::other)?;
            println!("Authenticated research precommit delivered, newly recorded: {fresh}");
            println!("NO ledger finality; candidate evidence only.");
            Ok(())
        }
        Some("serve") => {
            let dir = args
                .next()
                .ok_or("usage: spider-node serve <storage-dir> [port]")?;
            let port = match args.next() {
                Some(port) => port.parse::<u16>()?,
                None => 7741,
            };
            if args.next().is_some() {
                return Err("too many arguments".into());
            }
            let node = LocalNode::open(dir, test_genesis())?;
            rpc::serve(node, port)
        }
        _ => {
            println!("SPIDER CHAIN v0.5.2 — research/devnet only");
            println!("  spider-node demo");
            println!("  spider-node serve ./spider-devnet-data [7741]");
            println!("  spider-node dev-send ./peer-a");
            println!("  spider-node dev-block ./peer-a");
            println!("  spider-node peer-serve ./peer-a [7742]");
            println!("  spider-node peer-sync ./peer-b 7742 [128]");
            println!("  spider-node bft-receive 7755 3");
            println!("  spider-node bft-research-serve ./research-session.wal 7756 4");
            println!("  spider-node bft-send-proposal 7756 ./leader-signing-guard");
            println!("  spider-node bft-send-vote 7755 1 ./research-guard-1");
            println!("  spider-node bft-send-vote 7755 2 ./research-guard-2");
            println!("  spider-node bft-send-vote 7755 3 ./research-guard-3");
            println!(
                "  spider-node bft-send-precommit 7756 3 ./research-guard-3 ./prevote-qc.json"
            );
            println!("All listeners bind 127.0.0.1; P2P has no BFT finality, no real money.");
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Spider Node: {err}");
            ExitCode::FAILURE
        }
    }
}
