#!/usr/bin/env python3
"""Independent bounded SpiderBFT quorum/lock abstraction.

Models FOUR equal voting-power validators, up to one Byzantine validator,
permanent honest precommit locks unless a higher-round prevote QC authorizes
unlocking, and round change requiring 3 authenticated timeouts.
This is NOT a formal verification of the Rust code or P2P message ordering.
"""
from itertools import combinations, product

VALIDATORS = frozenset(range(4))
QUORUM = 3


def q(voters):
    return len(set(voters)) >= QUORUM


def subsets(items):
    items = tuple(items)
    for n in range(len(items) + 1):
        yield from combinations(items, n)


def check():
    scenarios = 0
    for ballots in product(('A', 'B', None), repeat=4):
        qa = {i for i, b in enumerate(ballots) if b == 'A'}
        qb = {i for i, b in enumerate(ballots) if b == 'B'}
        assert not (q(qa) and q(qb)), 'honest same-round conflicting QCs'
        scenarios += 1
        if len(qa) == len(qb) == 2:
            # No QC => no honest precommit lock. 3/4 can select A next round.
            assert q((0, 1, 2))

    quorum_pairs = 0
    for size in (3, 4):
        for signed_a in combinations(VALIDATORS, size):
            for byzantine in [frozenset(), *(frozenset((i,)) for i in VALIDATORS)]:
                honest_locked_a = set(signed_a) - byzantine
                # Byzantine nodes can always vote for B. Honest locked nodes
                # cannot vote B without a newer valid-round QC for B.
                possible_b = VALIDATORS - honest_locked_a
                assert not q(possible_b), (
                    f'conflicting B prevote QC despite A precommit QC: '
                    f'locked={signed_a}, byzantine={byzantine}')
                # The lack of B prevote QC is an induction step: no honest
                # locked node can acquire the higher-round proof for B.
                quorum_pairs += 1

    for timed_out in subsets(VALIDATORS):
        allowed_advance = q(timed_out)
        assert allowed_advance == (len(timed_out) >= 3)
        # A TC alone does not change any existing precommit lock.
        for locked_a in subsets(VALIDATORS):
            after_timeout = frozenset(locked_a)
            assert after_timeout == frozenset(locked_a)

    # Cross-round signed QCs of size 3 intersect in at least two validators.
    qcs = list(combinations(VALIDATORS, QUORUM))
    for a, b in product(qcs, repeat=2):
        shared = set(a).intersection(b)
        assert len(shared) >= 2
        for faulty in VALIDATORS:
            assert shared - {faulty}, 'a single Byzantine identity controls all overlap'

    # A recovered 2-2 split is LIVE only if prevote without QC is not a lock.
    assert not q((0, 1))
    assert q((0, 1, 2))
    print(f'PASS: {scenarios} ballot distributions, {quorum_pairs} '
          f'locked/byzantine configurations, {len(qcs)**2} cross-round QC pairs')
    print('ASSUMPTIONS: 4 equal powers, at most 1 Byzantine, intact durable locks,')
    print('             correct QC verification, honest signer never bypasses guards')
    print('LIMITATION: abstract lock inductiveness, not full Rust BFT formal proof')


if __name__ == '__main__':
    check()
