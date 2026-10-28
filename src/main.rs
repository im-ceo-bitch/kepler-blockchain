//! Local Spider Devnet simulator (not a validator; never expose RPC publicly).
use std::{collections::BTreeMap, io, net::SocketAddr, process::ExitCode};

use ed25519_dalek::SigningKey;
use spider_chain::{
    address,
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
    println!("SPIDER CHAIN v0.3 — LOCAL DEMO ONLY");
    println!("NOT a network, not audited, no BFT/P2P, no real USDT or monetary value.");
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

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("demo") => demo(),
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
            println!("SPIDER CHAIN v0.3 — research/devnet only");
            println!("  spider-node demo");
            println!("  spider-node serve ./spider-devnet-data [7741]");
            println!("  spider-node dev-send ./peer-a");
            println!("  spider-node dev-block ./peer-a");
            println!("  spider-node peer-serve ./peer-a [7742]");
            println!("  spider-node peer-sync ./peer-b 7742 [128]");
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
