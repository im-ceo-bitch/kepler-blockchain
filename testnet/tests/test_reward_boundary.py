import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import monetary_policy as p
from reward_boundary_oracle import transition

class RewardBoundaryTests(unittest.TestCase):
    def test_exact_full_budget(self):
        pool = paid = 0
        for year in range(1, 16):
            pool, rewards = transition(year-1,year,pool,'abcd','abcd')
            self.assertEqual(sum(rewards.values()), p.annual_reward_budget(year))
            self.assertLessEqual(max(rewards.values())-min(rewards.values()),1)
            paid += sum(rewards.values())
        self.assertEqual(paid, p.VALIDATOR_RESERVE)
        self.assertEqual(pool, 0)
    def test_no_double_payment(self):
        pool, rewards = transition(1,1,0,'a','a')
        self.assertEqual(sum(rewards.values()),0)
        self.assertEqual(pool,0)
    def test_new_bond_and_unbond(self):
        pool, rewards = transition(0,1,0,'ab','bc')
        self.assertEqual(rewards, {'b':p.annual_reward_budget(1)})
        self.assertEqual(pool,0)
    def test_no_eligible_no_retroactive_payment(self):
        pool, rewards = transition(0,1,0,'a','b')
        self.assertEqual(rewards,{})
        self.assertEqual(pool,p.annual_reward_budget(1))
        next_pool, rewards = transition(1,2,pool,'b','b')
        self.assertEqual(next_pool,pool)
        self.assertEqual(sum(rewards.values()),p.annual_reward_budget(2))
    def test_invalid_state(self):
        for args in [(2,1,0,'a','a'),(0,2,0,'a','a'),(0,1,1,'a','a'),(15,16,0,'a','a'),(0,1,0,'abcde','abcde')]:
            with self.assertRaises(ValueError): transition(*args)
