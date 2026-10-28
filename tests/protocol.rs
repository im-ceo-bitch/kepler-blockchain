use ed25519_dalek::SigningKey;
use spider_chain::{
    address,
    block::transaction_root,
    ledger::{Account, Asset, Genesis, Ledger, LedgerError},
    tx::{SignedTransfer, Transfer},
    BASE_TRANSFER_GAS, DEVNET_CHAIN_ID, SPD, TEST_DOLLAR,
};
use std::collections::BTreeMap;

fn setup() -> (Ledger, SigningKey, String, String) {
    let sender = SigningKey::from_bytes(&[5; 32]);
    let receiver = SigningKey::from_bytes(&[6; 32]);
    let sender_addr = address::from_public_key(&sender.verifying_key().to_bytes());
    let receiver_addr = address::from_public_key(&receiver.verifying_key().to_bytes());
    let mut accounts = BTreeMap::new();
    accounts.insert(
        sender_addr.clone(),
        Account {
            nonce: 0,
            balances: BTreeMap::from([
                (SPD.into(), 1_000_000_000),
                (TEST_DOLLAR.into(), 250_000_000_000),
            ]),
        },
    );
    accounts.insert(receiver_addr.clone(), Account::default());
    let genesis = Genesis {
        chain_id: DEVNET_CHAIN_ID.into(),
        timestamp_ms: 1,
        assets: vec![
            Asset {
                id: SPD.into(),
                decimals: 9,
                initial_supply: 1_000_000_000,
            },
            Asset {
                id: TEST_DOLLAR.into(),
                decimals: 6,
                initial_supply: 250_000_000_000,
            },
        ],
        accounts,
    };
    (
        Ledger::from_genesis(genesis).unwrap(),
        sender,
        sender_addr,
        receiver_addr,
    )
}

fn transfer(
    key: &SigningKey,
    sender: &str,
    recipient: &str,
    asset: &str,
    amount: u64,
    nonce: u64,
) -> SignedTransfer {
    Transfer {
        chain_id: DEVNET_CHAIN_ID.into(),
        sender: sender.into(),
        recipient: recipient.into(),
        asset_id: asset.into(),
        amount,
        nonce,
        gas_limit: BASE_TRANSFER_GAS,
        max_fee_per_gas: 1,
        expiry_height: 100,
    }
    .sign(key)
}

#[test]
fn address_checksum_and_prefix() {
    let (_, key, addr, _) = setup();
    assert!(address::validate(&addr));
    assert!(addr.starts_with("spider1"));
    assert_eq!(
        address::from_public_key(&key.verifying_key().to_bytes()),
        addr
    );
    let mut broken = addr.clone().into_bytes();
    let end = broken.len() - 1;
    broken[end] = if broken[end] == b'q' { b'p' } else { b'q' };
    assert!(!address::validate(&String::from_utf8(broken).unwrap()));
}

#[test]
fn full_token_amount_with_fee_only_in_spd() {
    let (mut ledger, key, alice, bob) = setup();
    let tx = transfer(&key, &alice, &bob, TEST_DOLLAR, 100_000_000_000, 0);
    let block = ledger.make_block(vec![tx.clone()], 4).unwrap();
    assert_eq!(block.transactions_root, transaction_root(&[tx]));
    ledger.apply_block(block).unwrap();
    assert_eq!(ledger.balance(&bob, TEST_DOLLAR), 100_000_000_000);
    assert_eq!(ledger.balance(&alice, TEST_DOLLAR), 150_000_000_000);
    assert_eq!(ledger.balance(&bob, SPD), 0);
    assert_eq!(ledger.balance(&alice, SPD), 1_000_000_000 - 21_000);
    assert_eq!(ledger.fee_pool_spd, 21_000);
    assert_eq!(ledger.nonce(&alice), 1);
    assert_eq!(ledger.height(), 1);
}

#[test]
fn replay_and_wrong_nonce_rejected_without_state_changes() {
    let (mut ledger, key, alice, bob) = setup();
    let tx = transfer(&key, &alice, &bob, SPD, 20_000, 0);
    ledger
        .apply_block(ledger.make_block(vec![tx.clone()], 2).unwrap())
        .unwrap();
    let before = ledger.state_root();
    assert_eq!(
        ledger.make_block(vec![tx], 3).unwrap_err(),
        LedgerError::InvalidNonce
    );
    assert_eq!(ledger.state_root(), before);
}

#[test]
fn invalid_signature_and_tampering_rejected() {
    let (mut ledger, key, alice, bob) = setup();
    let mut tx = transfer(&key, &alice, &bob, SPD, 50_000, 0);
    tx.payload.amount = 10_000;
    assert_eq!(
        ledger.apply_transfer(&tx, 1).unwrap_err(),
        LedgerError::InvalidSignature
    );
    let mut tx = transfer(&key, &alice, &bob, SPD, 50_000, 0);
    let original = &tx.signature[..1];
    let replacement = if original == "a" { "b" } else { "a" };
    tx.signature.replace_range(0..1, replacement);
    assert_eq!(
        ledger.apply_transfer(&tx, 1).unwrap_err(),
        LedgerError::InvalidSignature
    );
    assert_eq!(ledger.balance(&bob, SPD), 0);
}

#[test]
fn no_double_spend_or_partial_balance_mutation() {
    let (mut ledger, key, alice, bob) = setup();
    let before = ledger.state_root();
    let tx = transfer(&key, &alice, &bob, SPD, 1_000_000_000, 0);
    assert_eq!(
        ledger.apply_transfer(&tx, 1).unwrap_err(),
        LedgerError::InsufficientFunds
    );
    assert_eq!(ledger.state_root(), before);
}

#[test]
fn wrong_chain_and_expired_transactions_rejected() {
    let (mut ledger, key, alice, bob) = setup();
    let mut payload = Transfer {
        chain_id: "another-chain-1".into(),
        sender: alice.clone(),
        recipient: bob.clone(),
        asset_id: SPD.into(),
        amount: 10,
        nonce: 0,
        gas_limit: BASE_TRANSFER_GAS,
        max_fee_per_gas: 1,
        expiry_height: 1,
    };
    assert_eq!(
        ledger
            .apply_transfer(&payload.clone().sign(&key), 1)
            .unwrap_err(),
        LedgerError::WrongChain
    );
    payload.chain_id = DEVNET_CHAIN_ID.into();
    assert_eq!(
        ledger.apply_transfer(&payload.sign(&key), 2).unwrap_err(),
        LedgerError::Expired
    );
}

#[test]
fn block_roots_are_verified_and_invalid_blocks_atomic() {
    let (mut ledger, key, alice, bob) = setup();
    let tx = transfer(&key, &alice, &bob, SPD, 2_000, 0);
    let good = ledger.make_block(vec![tx], 2).unwrap();
    let mut bad = good.clone();
    bad.state_root = "fake".into();
    bad.hash = bad.calculate_hash();
    assert_eq!(
        ledger.apply_block(bad).unwrap_err(),
        LedgerError::InvalidBlock
    );
    assert_eq!(ledger.height(), 0);
    ledger.apply_block(good).unwrap();
    assert_eq!(ledger.height(), 1);
}

#[test]
fn recipient_public_key_mismatch_rejected() {
    let (mut ledger, key, _, bob) = setup();
    let wrong =
        address::from_public_key(&SigningKey::from_bytes(&[33; 32]).verifying_key().to_bytes());
    let tx = transfer(&key, &wrong, &bob, SPD, 100, 0);
    assert_eq!(
        ledger.apply_transfer(&tx, 1).unwrap_err(),
        LedgerError::InvalidSignature
    );
}

#[test]
fn invalid_genesis_minting_rejected() {
    let (ledger, _, _, _) = setup();
    let mut accounts = ledger.accounts.clone();
    let address = accounts.keys().next().unwrap().clone();
    accounts
        .get_mut(&address)
        .unwrap()
        .balances
        .insert(SPD.into(), 15);
    let bad = Genesis {
        chain_id: DEVNET_CHAIN_ID.into(),
        timestamp_ms: 1,
        assets: ledger.assets.values().cloned().collect(),
        accounts,
    };
    assert_eq!(
        Ledger::from_genesis(bad).unwrap_err(),
        LedgerError::BadGenesis
    );
}

#[test]
fn zero_fee_unknown_asset_and_excessive_gas_price_rejected() {
    let (mut ledger, key, alice, bob) = setup();
    let mut payload = Transfer {
        chain_id: DEVNET_CHAIN_ID.into(),
        sender: alice,
        recipient: bob,
        asset_id: SPD.into(),
        amount: 2,
        nonce: 0,
        gas_limit: BASE_TRANSFER_GAS,
        max_fee_per_gas: 0,
        expiry_height: 100,
    };
    assert_eq!(
        ledger
            .apply_transfer(&payload.clone().sign(&key), 1)
            .unwrap_err(),
        LedgerError::InsufficientGas
    );
    payload.max_fee_per_gas = u64::MAX;
    assert_eq!(
        ledger
            .apply_transfer(&payload.clone().sign(&key), 1)
            .unwrap_err(),
        LedgerError::ArithmeticOverflow
    );
    payload.max_fee_per_gas = 1;
    payload.asset_id = "USDT".into();
    assert_eq!(
        ledger.apply_transfer(&payload.sign(&key), 1).unwrap_err(),
        LedgerError::UnknownAsset
    );
}

#[test]
fn noncanonical_hex_does_not_create_alternate_transaction_ids() {
    let (_, key, alice, bob) = setup();
    let tx = transfer(&key, &alice, &bob, SPD, 15_000, 0);
    let mut alternate = tx.clone();
    alternate.public_key.make_ascii_uppercase();
    assert!(!alternate.verify_signature());
    let mut alternate = tx;
    alternate.signature.make_ascii_uppercase();
    assert!(!alternate.verify_signature());
}
