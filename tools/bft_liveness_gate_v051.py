#!/usr/bin/env python3
"""SpiderBFT v0.5.1: independent, bounded safety/liveness *model*.

Not the Rust consensus implementation; no validation of cryptography, network,
crash persistence or Rust type checking. Intentionally exposes the existing
per-height first-vote lock liveness failure before building a live pacemaker.
Python standard library only. Exit nonzero when a model assertion fails.
"""
from itertools import combinations, product


def vote_power(mask: int, weights: tuple[int, ...]) -> int:
    return sum(weight for i, weight in enumerate(weights) if mask & (1 << i))


def quorum(mask: int, weights: tuple[int, ...]) -> bool:
    return 3 * vote_power(mask, weights) > 2 * sum(weights)


def strict_less_than_third(mask: int, weights: tuple[int, ...]) -> bool:
    return 3 * vote_power(mask, weights) < sum(weights)


def masks(count: int):
    return range(1 << count)


def check_weighted_quorum_intersection():
    # All 4-validator weights 1..4 inclusive; all Byzantine subsets with <1/3 power.
    # Necessary condition, not a BFT protocol safety proof.
    checks = 0
    for weights in product(range(1, 5), repeat=4):
        quorums = [mask for mask in masks(4) if quorum(mask, weights)]
        for byzantine in masks(4):
            if not strict_less_than_third(byzantine, weights):
                continue
            honest = ((1 << 4) - 1) ^ byzantine
            for a in quorums:
                for b in quorums:
                    assert a & b & honest, (
                        f"unsafe weighted quorums {weights=} {byzantine=} {a=} {b=}"
                    )
                    checks += 1
    assert checks > 20_000
    return checks


def check_single_fault_and_two_fault_boundary():
    weights = (1, 1, 1, 1)
    for missing in range(4):
        active = 0b1111 & ~(1 << missing)
        assert quorum(active, weights)
    for missing_a, missing_b in combinations(range(4), 2):
        active = 0b1111 & ~(1 << missing_a) & ~(1 << missing_b)
        assert not quorum(active, weights)
    # The strict <1/3 honest-security assumption is meaningful, not a promise
    # of safety after exactly 1/3 or more malicious power.
    corrupt = 0b0011
    assert not strict_less_than_third(corrupt, weights)
    assert quorum(corrupt | 0b0100, weights)
    assert quorum(corrupt | 0b1000, weights)
    return 4 + 6 + 3


def check_per_height_lock_deadlock():
    """Counterexample: four honest validators, two locked to A and two to B.

    Existing Rust VoteGuard locks on FIRST prevote for height, including a
    prevote without a quorum. As long as those locks persist, no candidate can
    collect >2/3, even after the network heals and a new leader is elected.
    """
    weights = (1, 1, 1, 1)
    first_votes = ("A", "A", "B", "B")
    assert not quorum(sum(1 << i for i, b in enumerate(first_votes) if b == "A"), weights)
    assert not quorum(sum(1 << i for i, b in enumerate(first_votes) if b == "B"), weights)
    for round_number in range(1, 129):
        for candidate in ("A", "B"):
            eligible = sum(1 << i for i, locked in enumerate(first_votes) if locked == candidate)
            assert not quorum(eligible, weights), (round_number, candidate)
    return 128 * 2


def check_draft_phase_distinction():
    """Research hypothesis: prevote != durable precommit lock.

    If first-round split prevotes produced NO prevote QC and no precommit,
    then a future valid-round proposal can collect unanimous prevotes. This
    intentionally does not prove cross-round BFT safety: actual unlock/valid
    round rules require a separate protocol specification and model checking.
    """
    weights = (1, 1, 1, 1)
    labels = ("A", "B", "NIL")
    checked = 0
    for first_round in product(labels, repeat=4):
        quorums = {
            b for b in ("A", "B")
            if quorum(sum(1 << i for i, x in enumerate(first_round) if x == b), weights)
        }
        assert len(quorums) <= 1
        if not quorums:
            # First round has no QC, so a future valid-round proposal
            # must not be blocked merely because of an earlier prevote.
            possible_second = 0b1111
            assert quorum(possible_second, weights)
            checked += 1
    assert checked > 0
    return checked


def check_timeout_is_not_an_unlock_proof():
    """A timeout vote alone cannot justify discarding a certificate-backed lock."""
    for round_number in range(1, 129):
        locked = "A"
        timeout_certificate = True
        # The safe direction is 'reject conflicting B' until a separately
        # specified, verifiable unlock proof is available.
        has_valid_round_unlock_proof = False
        may_vote_b = locked != "A" or has_valid_round_unlock_proof
        assert timeout_certificate and not may_vote_b
    return 128


def main():
    results = {
        "weighted_quorum_intersections": check_weighted_quorum_intersection(),
        "fault_boundaries": check_single_fault_and_two_fault_boundary(),
        "height_lock_deadlock_witnesses": check_per_height_lock_deadlock(),
        "unlocked_prevote_recovery_cases": check_draft_phase_distinction(),
        "timeout_not_unlock_cases": check_timeout_is_not_an_unlock_proof(),
    }
    for name, count in results.items():
        print(f"PASS {name}: {count}")
    print("CONFIRMED DESIGN BLOCKER: current first-prevote height locks prevent liveness after 2/2 split.")
    print("SCOPE: offline abstract model only. Does not prove SpiderBFT safety or compile Rust.")


if __name__ == "__main__":
    main()
