import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from mainnet_cross_round_model import eligible, explore

class CrossRoundModelTests(unittest.TestCase):
    def test_lock_rejects_timeout_as_unlock(self):
        self.assertFalse(eligible((0,'A'), 1, 'B', None))
        self.assertTrue(eligible((0,'A'), 1, 'A', None))

    def test_proof_must_be_strictly_between_lock_and_round(self):
        for proof in (None,0,2,3):
            self.assertFalse(eligible((0,'A'), 2, 'B', proof))
        self.assertTrue(eligible((0,'A'), 2, 'B', 1))

    def test_bounded_conflicting_finality_search(self):
        states = explore(3)
        self.assertGreater(len(states), 100)
        self.assertTrue(any(decided == {'A'} for _,_,decided in states))
        self.assertTrue(any(decided == {'B'} for _,_,decided in states))
        self.assertTrue(all(len(decided) <= 1 for _,_,decided in states))

    def test_split_without_qc_can_recover_in_model(self):
        # A/B/NIL -> no honest two-vote quorum, hence no lock.
        votes = ('A','B','N')
        self.assertTrue(all(votes.count(v) < 2 for v in ('A','B')))
        self.assertTrue(all(eligible(None,1,'A',None) for _ in votes))
