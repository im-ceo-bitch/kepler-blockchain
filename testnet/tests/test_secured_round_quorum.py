"""Independent, finite model of the conservative four-member timeout rule.
This does not execute Rust, prove storage durability or model a full pacemaker.
"""
from itertools import combinations, product
import unittest

MEMBERS = frozenset(range(4))
SUBSETS = [frozenset(s) for n in range(5) for s in combinations(MEMBERS, n)]
QUORUMS = [s for s in SUBSETS if len(s) >= 3]


class ConservativeTimeoutTests(unittest.TestCase):
    def test_quorum_intersection_contains_honest_validator(self):
        for byzantine in SUBSETS:
            if len(byzantine) > 1:
                continue
            for a, b in product(QUORUMS, repeat=2):
                self.assertTrue((a & b) - byzantine)

    def test_timeout_and_block_prevote_quorum_cannot_coexist(self):
        # Each honest validator signs at most one of NIL timeout or block PV.
        # Byzantine participants may sign both. Enumerate all assignments.
        for faulty in MEMBERS:
            for states in product(('absent', 'timeout', 'block'), repeat=3):
                honest = [m for m in MEMBERS if m != faulty]
                timeouts = {faulty} | {m for m, s in zip(honest, states) if s == 'timeout'}
                blocks = {faulty} | {m for m, s in zip(honest, states) if s == 'block'}
                self.assertFalse(len(timeouts) >= 3 and len(blocks) >= 3)

    def test_one_missing_leader_allows_timeout_quorum(self):
        for leader in MEMBERS:
            self.assertIn(MEMBERS - {leader}, QUORUMS)

    def test_two_two_partition_cannot_finalize_or_change_round(self):
        for side in SUBSETS:
            if len(side) == 2:
                self.assertNotIn(side, QUORUMS)
                self.assertNotIn(MEMBERS - side, QUORUMS)

    def test_split_votes_can_stall_without_unlock_protocol(self):
        # This is intentionally a documented liveness gap, not a success claim.
        block_votes, timeouts = {0, 1}, {2, 3}
        self.assertNotIn(block_votes, QUORUMS)
        self.assertNotIn(timeouts, QUORUMS)


if __name__ == '__main__':
    unittest.main()
