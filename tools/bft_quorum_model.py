#!/usr/bin/env python3
"""Bounded, independent SpiderBFT QUORUM precondition model.

Explores strict >2/3 weighted quorum intersection and one-vote-per-height
for four validators, including cross-round attempts to certify two candidates.

THIS DOES NOT MODEL/PROVE the actual Rust BFT protocol, durable storage,
network scheduling or liveness. No cryptography or funds are involved.
Standard-library only. Run: python3 tools/bft_quorum_model.py
"""
from itertools import product


def weight(mask: int, powers: tuple[int, ...]) -> int:
    return sum(p for i, p in enumerate(powers) if mask & (1 << i))


def strictly_supermajority(mask: int, powers: tuple[int, ...]) -> bool:
    return 3 * weight(mask, powers) > 2 * sum(powers)


def check_four_validator_model() -> tuple[int, int, int]:
    checked_configurations = 0
    checked_fault_sets = 0
    checked_honest_assignments = 0
    for powers in product(range(1, 5), repeat=4):
        checked_configurations += 1
        all_mask = (1 << len(powers)) - 1
        quorum_masks = [m for m in range(all_mask + 1) if strictly_supermajority(m, powers)]
        for byzantine in range(all_mask + 1):
            # Conservative security assumption: strictly LESS than one third faulty.
            if 3 * weight(byzantine, powers) >= sum(powers):
                continue
            checked_fault_sets += 1
            honest = all_mask & ~byzantine
            # A correct signer can sign A, B or neither at this HEIGHT, irrespective
            # of round. Byzantine signers may sign both candidate hashes.
            honest_indices = [i for i in range(4) if honest & (1 << i)]
            for choices in product((0, 1, 2), repeat=len(honest_indices)):
                checked_honest_assignments += 1
                signed_a = byzantine
                signed_b = byzantine
                for index, choice in zip(honest_indices, choices):
                    if choice == 1:
                        signed_a |= 1 << index
                    elif choice == 2:
                        signed_b |= 1 << index
                if strictly_supermajority(signed_a, powers) and strictly_supermajority(signed_b, powers):
                    raise AssertionError(f"Conflicting quorum under <1/3 Byzantine: {powers=} {byzantine=} {choices=}")
            # Independent quorum intersection property: each pair of quorum
            # signer sets contains an honest intersection.
            for left in quorum_masks:
                for right in quorum_masks:
                    if not (left & right & honest):
                        raise AssertionError(f"Quorum intersection violated: {powers=} {byzantine=} {left=} {right=}")
    # Boundary sanity: once the <1/3 assumption is broken, conflicting
    # certificates can be constructed, so the checker is not vacuous.
    equal = (1, 1, 1, 1)
    malicious = 0b0011  # two Byzantine signers => half total weight
    signed_a = malicious | 0b0100
    signed_b = malicious | 0b1000
    assert strictly_supermajority(signed_a, equal)
    assert strictly_supermajority(signed_b, equal)
    assert (signed_a & signed_b) == malicious
    return checked_configurations, checked_fault_sets, checked_honest_assignments


if __name__ == "__main__":
    configs, fault_sets, assignments = check_four_validator_model()
    print(f"OK: {configs} weighted configurations, {fault_sets} fault sets, {assignments} honest vote assignments")
    print("BOUNDARY: explicit conflicting-certificate witness when two of four signers are Byzantine")
    print("LIMITATION: necessary quorum/height-lock precondition only; NOT a proof of SpiderBFT safety")
