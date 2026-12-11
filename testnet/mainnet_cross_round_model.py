"""Finite equal-power, one Byzantine, two-value synchronous-round abstraction.
Not a native protocol or asynchronous proof. Quorum proofs are assumed genuine.
"""
from itertools import product

VALUES = ('A', 'B')


def eligible(lock, round_no, value, proof_round):
    if value not in VALUES or (proof_round is not None and not 0 <= proof_round < round_no):
        return False
    return lock is None or lock[1] == value or (proof_round is not None and lock[0] < proof_round)


def explore(rounds=3):
    if not 1 <= rounds <= 3:
        raise ValueError('bounded model only')
    # Three honest members, fourth Byzantine votes for both values at all steps.
    # A quorum therefore needs at least two honest votes. A/B prevote quorum
    # cannot coexist; each honest member emits at most one prevote per round.
    # State: three durable locks, latest QC rounds, set of decided values.
    states = {((None,)*3, (-1,-1), frozenset())}
    for r in range(rounds):
        next_states = set()
        for locks, proofs, decided in states:
            choices = [('N',) + tuple(v for i, v in enumerate(VALUES)
                       if eligible(lock, r, v, proofs[i] if proofs[i] >= 0 else None)) for lock in locks]
            for votes in product(*choices):
                qcs = [v for v in VALUES if votes.count(v) >= 2]
                if len(qcs) > 1:
                    raise AssertionError('conflicting prevote QCs')
                if not qcs:
                    next_states.add((locks, proofs, decided))
                    continue
                value = qcs[0]
                updated = list(proofs); updated[VALUES.index(value)] = r
                # Safe signer requires matching prevote before block precommit.
                # Arbitrarily omit delivery of the QC to any eligible signer.
                for received in product((False, True), repeat=3):
                    commits = [i for i in range(3) if received[i] and votes[i] == value]
                    new_locks = tuple((r,value) if i in commits else locks[i] for i in range(3))
                    final = decided | {value} if len(commits) >= 2 else decided
                    if len(final) > 1:
                        raise AssertionError('conflicting finality in bounded model')
                    next_states.add((new_locks, tuple(updated), frozenset(final)))
        states = next_states
    return states
