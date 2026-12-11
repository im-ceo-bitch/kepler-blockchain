//! Approved M-01 arithmetic, not an activated issuance or settlement engine.
pub const MAX_SUPPLY: u64 = 9_999_999_999_000_000_000;
pub const GENESIS_SUPPLY: u64 = 7_499_999_999_250_000_000;
pub const VALIDATOR_RESERVE: u64 = 2_499_999_999_750_000_000;
pub const MAINNET_PREFIX: &str = "spider-mainnet-v1-";
pub const ALLOCATION_PERCENT: [u64; 6] = [35, 15, 10, 5, 5, 5];
pub const ROLES: [&str; 6] = [
    "community",
    "treasury",
    "team",
    "founder",
    "partners",
    "security",
];
pub fn allocation_amount(index: usize) -> u64 {
    MAX_SUPPLY / 100 * ALLOCATION_PERCENT[index]
}
/// Year 0 = genesis, years 1..15 cumulative authorized reward budget, never mint authority.
pub fn cumulative_reward_budget(year: u32) -> Option<u64> {
    if year > 15 {
        return None;
    }
    let weight = |i: u32| 9u128.pow(i) * 10u128.pow(14 - i);
    let total: u128 = (0..15).map(weight).sum();
    let elapsed: u128 = (0..year).map(weight).sum();
    Some((u128::from(VALIDATOR_RESERVE) * elapsed / total) as u64)
}
pub fn annual_reward_budget(year: u32) -> Option<u64> {
    if year == 0 {
        return None;
    }
    Some(cumulative_reward_budget(year)? - cumulative_reward_budget(year - 1)?)
}
/// Reference fee split: atomic remainder belongs to validators. No burn.
pub fn fee_budget(fee: u64) -> (u64, u64) {
    let treasury = fee / 10;
    (fee - treasury, treasury)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_cap() {
        assert_eq!((0..6).map(allocation_amount).sum::<u64>(), GENESIS_SUPPLY);
        assert_eq!(GENESIS_SUPPLY + VALIDATOR_RESERVE, MAX_SUPPLY);
        assert_eq!(
            (1..=15)
                .map(|y| annual_reward_budget(y).unwrap())
                .sum::<u64>(),
            VALIDATOR_RESERVE
        );
        assert_eq!(cumulative_reward_budget(0), Some(0));
        assert_eq!(annual_reward_budget(16), None);
        assert_eq!(annual_reward_budget(0), None);
        assert!((1..15).all(|y| annual_reward_budget(y) > annual_reward_budget(y + 1)));
        assert_eq!(fee_budget(u64::MAX).0 + fee_budget(u64::MAX).1, u64::MAX);
    }
}
