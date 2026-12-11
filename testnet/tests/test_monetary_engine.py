import sys, unittest, random
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import monetary_engine as e
import monetary_policy as p

class MonetaryEngineTests(unittest.TestCase):
    def test_genesis(self):
        s = e.snapshot(0)
        self.assertEqual(s['issued'], p.GENESIS_SUPPLY)
        self.assertEqual(s['locked'], list(p.AMOUNTS))
        self.assertEqual(s['genesis_unlocked'], 0)
        self.assertEqual(s['reward_pool'], 0)
    def test_founder_cliff(self):
        a = p.AMOUNTS[3]
        self.assertEqual(e.locked_amount(3, 2 * e.YEAR_MS - 1), a)
        self.assertEqual(e.locked_amount(3, 2 * e.YEAR_MS), a)
        self.assertEqual(e.locked_amount(3, 4 * e.YEAR_MS), a // 2)
        self.assertEqual(e.locked_amount(3, 6 * e.YEAR_MS), 0)
    def test_all_funds(self):
        for role, years in enumerate(e.YEARS):
            self.assertGreater(e.locked_amount(role, years * e.YEAR_MS - 1), 0)
            self.assertEqual(e.locked_amount(role, years * e.YEAR_MS), 0)
            rng = random.Random(role)
            times = sorted(rng.randrange(16 * e.YEAR_MS) for _ in range(200))
            amounts = [e.locked_amount(role, t) for t in times]
            self.assertTrue(all(a >= b for a, b in zip(amounts, amounts[1:])))
    def test_reward_boundaries(self):
        for y in range(1, 16):
            before = e.snapshot(y * e.YEAR_MS - 1)
            after = e.snapshot(y * e.YEAR_MS)
            self.assertEqual(after['reward_pool'] - before['reward_pool'], p.annual_reward_budget(y))
            self.assertLessEqual(after['issued'], p.MAX_SUPPLY)
        self.assertEqual(e.snapshot(15 * e.YEAR_MS), e.snapshot(100 * e.YEAR_MS))
        self.assertEqual(e.snapshot(15 * e.YEAR_MS)['issued'], p.MAX_SUPPLY)
    def test_fees(self):
        self.assertEqual(e.settle_fees([21000]), ((4725,)*4, 2100))
        self.assertEqual(e.settle_fees([9, 1]), ((3,3,2,2), 0))
        rng = random.Random(1)
        for _ in range(100):
            fees = [rng.randrange(1_000_000) for _ in range(25)]
            v,t = e.settle_fees(fees)
            self.assertEqual(sum(v)+t, sum(fees))
            self.assertEqual(t, sum(f//10 for f in fees))
            self.assertLessEqual(max(v)-min(v), 1)
    def test_invalid(self):
        for role, elapsed in ((-1,0),(6,0),(0,-1),(True,0),(0,True)):
            with self.assertRaises(ValueError): e.locked_amount(role, elapsed)
        with self.assertRaises(ValueError): e.snapshot(-1)
        with self.assertRaises(ValueError): e.settle_fees([p.MAX_SUPPLY, 1])

if __name__ == '__main__': unittest.main()
