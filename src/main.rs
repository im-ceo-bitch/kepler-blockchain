//! spider-node currently supports only a deterministic local demo, not a server.
use std::{collections::BTreeMap, process::ExitCode};

use ed25519_dalek::SigningKey;
use spider_chain::{
    address,
    ledger::{Account, Asset, Genesis, Ledger},
    tx::Transfer,
    BASE_TRANSFER_GAS, DEVNET_CHAIN_ID, SPD, SPD_DECIMALS,
    TEST_DOLLAR, TEST_DOLLAR_DECIMALS,
};

fn demo() -> Result<(), Box<dyn std::error::Error>> {
    // FIXED, PUBLICLY KNOWN TEST KEYS. NEVER use for actual money.
    let alice = SigningKey::from_bytes(&[0x11; 32]);
    let bob = SigningKey::from_bytes(&[0x22; 32]);
    let alice_addr = address::from_public_key(&alice.verifying_key().to_bytes());
    let bob_addr = address::from_public_key(&bob.verifying_key().to_bytes());

    let mut accounts = BTreeMap::new();
    let mut initial = BTreeMap::new();
    initial.insert(SPD.to_string(), 1_000_000 * 1_000_000_000);
    initial.insert(TEST_DOLLAR.to_string(), 500_000 * 1_000_000);
    accounts.insert(alice_addr.clone(), Account { nonce: 0, balances: initial });
    accounts.insert(bob_addr.clone(), Account::default());

    let genesis = Genesis {
        chain_id: DEVNET_CHAIN_ID.to_string(),
        timestamp_ms: 1_800_000_000_000,
        assets: vec![
            Asset { id: SPD.into(), decimals: SPD_DECIMALS, initial_supply: 1_000_000 * 1_000_000_000 },
            Asset { id: TEST_DOLLAR.into(), decimals: TEST_DOLLAR_DECIMALS, initial_supply: 500_000 * 1_000_000 },
        ],
        accounts,
    };
    let mut ledger = Ledger::from_genesis(genesis)?;
    let transfer = Transfer {
        chain_id: DEVNET_CHAIN_ID.to_string(),
        sender: alice_addr.clone(), recipient: bob_addr.clone(), asset_id: TEST_DOLLAR.into(),
        amount: 100_000 * 1_000_000, nonce: 0,
        gas_limit: BASE_TRANSFER_GAS, max_fee_per_gas: 1, expiry_height: 100,
    }.sign(&alice);
    let block = ledger.make_block(vec![transfer], 1_800_000_003_000)?;
    ledger.apply_block(block)?;

    println!("SPIDER CHAIN v0.1 — LOCAL DEMO ONLY");
    println!("WARNING: Not a network, not audited, no real USDT, no monetary value.");
    println!("Chain ID: {}", DEVNET_CHAIN_ID);
    println!("Height: {}", ledger.height());
    println!("Latest block: {}", ledger.blocks[0].hash);
    println!("State commitment: {}", ledger.state_root());
    println!("Sender: {}", alice_addr);
    println!("Recipient: {}", bob_addr);
    println!("Received: {} tUSD atomic units (100,000.000000 tUSD)", ledger.balance(&bob_addr, TEST_DOLLAR));
    println!("Network fee: {} SPD atomic units (0.000021000 SPD)", ledger.fee_pool_spd);
    println!("Fee is NOT $1; USD-denominated fee pricing requires a verified price mechanism.");
    Ok(())
}

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("demo") => match demo() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => { eprintln!("Spider demo failed: {e}"); ExitCode::FAILURE }
        },
        _ => {
            println!("spider-node v0.1 — Spider Chain research prototype");
            println!("Usage: cargo run --bin spider-node -- demo");
            println!("There is no P2P/BFT node yet. Do not use for real funds.");
            ExitCode::SUCCESS
        }
    }
}
