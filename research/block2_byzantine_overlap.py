#!/usr/bin/env python3
"""Exhaustive static quorum-overlap gate for 4 validators, <=1 Byzantine.

The check demonstrates the impossibility of assembling a competing 3-of-4
prevote QC using only voters not honestly locked on a previously committed
value, absent an independently established unlock QC. It is not a temporal
model of network scheduling or a formal proof of the entire Rust protocol.
"""
from itertools import combinations

validators = range(4)
quorums = tuple(frozenset(q) for q in combinations(validators, 3))
checked = 0
for bad in (None, *validators):
    for locked_quorum in quorums:
        honest_locked = locked_quorum - ({bad} if bad is not None else set())
        assert len(honest_locked) >= 2
        for competing_quorum in quorums:
            overlap = locked_quorum & competing_quorum
            assert len(overlap) >= 2
            # Any competing quorum has at least one honest validator
            # locked on the first value. The *first* conflicting QC would
            # require that honest validator to vote without an unlock QC.
            assert bool(competing_quorum & honest_locked)
            checked += 1
print(f'PASS {checked} quorum-pair/byzantine identity configurations')
print('SCOPE: static 4-validator safety precondition; no timeouts, crashes, or network model')
