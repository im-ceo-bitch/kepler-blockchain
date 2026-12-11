import json
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import monetary_policy as p
from monetary_engine import YEAR_MS
from monetary_genesis_funding import funded_snapshot, timed_reward_shares, split_reward_interval


class FundedGenesisTests(unittest.TestCase):
    def setUp(self):
        root = Path(__file__).resolve().parents[2]
        self.plan = json.loads((root / 'docs/MAINNET_SECURITY_POLICY.proposal.json').read_text())
        self.unlock = self.plan['initial_community_unlock_total_atomic']
        self.bond = self.plan['initial_bond_per_validator_atomic']

    def test_proposed_genesis(self):
        s = funded_snapshot(self.unlock, self.bond)
        self.assertEqual(s['community_spendable_before_transfers'], self.plan['initial_controlled_community_liquidity_atomic'])
        self.assertEqual(s['community_locked'], self.plan['remaining_locked_community_atomic'])
        self.assertEqual(s['community_balance'] + sum(s['validator_bonds']) + sum(s['other_role_balances']), p.GENESIS_SUPPLY)
        self.assertFalse(s['live_issuance_authorized'])

    def test_vesting_does_not_unlock_initial_tranche_twice(self):
        previous = self.unlock - 4 * self.bond
        for year in range(16):
            s = funded_snapshot(self.unlock, self.bond, year * YEAR_MS)
            self.assertGreaterEqual(s['community_spendable_before_transfers'], previous)
            self.assertEqual(s['community_spendable_before_transfers'] + s['community_locked'], s['community_balance'])
            previous = s['community_spendable_before_transfers']
        self.assertEqual(previous, p.AMOUNTS[0] - 4 * self.bond)

    def test_invalid_funding(self):
        for unlock, bond, elapsed in [(0, 1, 0), (3, 1, 0), (p.AMOUNTS[0]+1, 1, 0), (10, 0, 0), (10, -1, 0), (10, 1, -1), (True, 1, 0), (10, 1, 1.5)]:
            with self.subTest(unlock=unlock, bond=bond, elapsed=elapsed), self.assertRaises(ValueError):
                funded_snapshot(unlock, bond, elapsed)

    def test_atomic_remainders(self):
        for unlock, bond in [(4, 1), (5, 1), (p.AMOUNTS[0], 1)]:
            s = funded_snapshot(unlock, bond, YEAR_MS // 3)
            self.assertEqual(s['community_balance'], s['community_locked'] + s['community_spendable_before_transfers'])

class TimedRewardTests(unittest.TestCase):
    def test_all_years_conserve_budget(self):
        for budget in (p.annual_reward_budget(y) for y in range(1, 16)):
            for weights in ([YEAR_MS] * 4, [YEAR_MS, YEAR_MS // 2, 0, 0], [0] * 4, [1, 2, 3, 4]):
                shares, retained = timed_reward_shares(budget, weights)
                self.assertEqual(sum(shares) + retained, budget)
                self.assertTrue(all(0 <= s <= budget // 4 for s in shares))
                if weights == [YEAR_MS] * 4:
                    self.assertEqual(retained, budget % 4)

    def test_boundary_split_and_end(self):
        self.assertEqual(split_reward_interval(YEAR_MS - 10, 40), (10, 30))
        self.assertEqual(split_reward_interval(15 * YEAR_MS - 10, 40), (10, 0))
        self.assertEqual(split_reward_interval(15 * YEAR_MS, 40), (0, 0))
        self.assertEqual(split_reward_interval(1, 40), (40, 0))

    def test_bad_values_rejected(self):
        for budget, weights in [(1, [0] * 3), (1, [0, 0, 0, YEAR_MS + 1]), (1, [True, 0, 0, 0]), (-1, [0] * 4)]:
            with self.assertRaises(ValueError):
                timed_reward_shares(budget, weights)
        for delta in [0, -1, 60001, True]:
            with self.assertRaises(ValueError):
                split_reward_interval(0, delta)

if __name__ == '__main__':
    unittest.main()
