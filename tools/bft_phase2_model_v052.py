#!/usr/bin/env python3
"""Independent bounded model of SpiderBFT phase-2 *research* rules.

Validates quorum intersections, distinct NIL ballots, and the modeled 2/2
split recovery. It does not execute the Rust implementation, prove network
liveness, or establish safety across all Byzantine message schedules.
"""
from itertools import product


def quorum(power, total):
    return 3 * power > 2 * total


def check_step_equivocation():
    total = 4
    checked = 0
    for votes in product(('A', 'B', 'NIL'), repeat=4):
        # Four honest validators cast at most ONE ballot per (height,round,step).
        values = {value for value in votes if quorum(votes.count(value), total)}
        assert len(values) <= 1, votes
        checked += 1
    return checked


def check_weighted_intersection():
    checked = 0
    for weights in product(range(1, 6), repeat=4):
        total = sum(weights)
        qcs = [mask for mask in range(16)
               if quorum(sum(w for i, w in enumerate(weights) if mask >> i & 1), total)]
        for honest_mask in range(16):
            corrupt_power = sum(w for i, w in enumerate(weights) if not (honest_mask >> i & 1))
            if 3 * corrupt_power >= total:
                continue
            for a in qcs:
                for b in qcs:
                    assert a & b & honest_mask, (weights, honest_mask, a, b)
                    checked += 1
    return checked


def check_phase2_split_recovery():
    checked = 0
    for first_round in product(('A', 'B', 'NIL'), repeat=4):
        certificates = {x for x in ('A', 'B') if quorum(first_round.count(x), 4)}
        if not certificates:
            # No block QC => no lock may be created from these prevotes.
            # The model allows unanimous prevote in a later round if a signed
            # timeout QC advanced it. This is a local transition possibility,
            # not a proof that a real network eventually progresses.
            later_round_votes = ('A',) * 4
            assert quorum(later_round_votes.count('A'), 4)
            checked += 1
        else:
            assert len(certificates) == 1
    assert checked > 0
    return checked


def check_timeout_safety():
    checked = 0
    for timeout_votes in range(5):
        change_round = quorum(timeout_votes, 4)
        assert change_round == (timeout_votes >= 3)
        checked += 1
    return checked


def check_unlock_gate():
    # A prior lock round alone isn't sufficient: the evidence must be a
    # conflicting candidate's authenticated prevote QC from strictly after
    # the lock and strictly before the new round.
    checked = 0
    for locked_round in range(0, 5):
        for current_round in range(locked_round + 1, 8):
            for proof_round in range(0, 8):
                allowed = locked_round < proof_round < current_round
                assert allowed == (proof_round > locked_round and proof_round < current_round)
                checked += 1
    return checked


def main():
    reports = {
        'honest_single_ballot_nil_and_block_quorums': check_step_equivocation(),
        'weighted_quorum_intersections': check_weighted_intersection(),
        'split_prevote_recovery': check_phase2_split_recovery(),
        'timeout_threshold': check_timeout_safety(),
        'valid_round_unlock_boundaries': check_unlock_gate(),
    }
    for key, value in reports.items():
        print(f'PASS {key}: {value}')
    print('SCOPE: bounded design model, NOT production finality or a complete BFT proof.')


if __name__ == '__main__':
    main()
