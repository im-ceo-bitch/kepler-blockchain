//! Spider Protocol v0.1 research implementation.
//! NOT production ready: no P2P, no BFT, no persistence, no VM and no live USDT.
#![forbid(unsafe_code)]

pub mod address;
pub mod block;
pub mod codec;
pub mod crypto;
pub mod ledger;
pub mod tx;

pub const SPD: &str = "SPD";
pub const TEST_DOLLAR: &str = "tUSD";
pub const SPD_DECIMALS: u8 = 9;
pub const TEST_DOLLAR_DECIMALS: u8 = 6;
pub const BASE_TRANSFER_GAS: u64 = 21_000;
pub const DEVNET_CHAIN_ID: &str = "spider-devnet-1";
