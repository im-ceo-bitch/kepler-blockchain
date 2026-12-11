"""Independent integer oracle for offline M-01 engine; not an issuer or node."""
import monetary_policy as p

YEAR_MS = 365 * 24 * 60 * 60 * 1000
YEARS = (12, 12, 4, 6, 8, 10)
CLIFF = (0, 0, 1, 2, 0, 0)

def locked_amount(role, elapsed_ms):
    if type(role) is not int or not 0 <= role < 6 or type(elapsed_ms) is not int or elapsed_ms < 0:
        raise ValueError('invalid role or time')
    start, end = CLIFF[role] * YEAR_MS, YEARS[role] * YEAR_MS
    progress = min(max(elapsed_ms - start, 0), end - start)
    return p.AMOUNTS[role] - p.AMOUNTS[role] * progress // (end - start)

def snapshot(elapsed_ms):
    if type(elapsed_ms) is not int or elapsed_ms < 0:
        raise ValueError('invalid time')
    reward = p.cumulative_reward_budget(min(elapsed_ms // YEAR_MS, 15))
    locked = [locked_amount(i, elapsed_ms) for i in range(6)]
    return {'issued': p.GENESIS_SUPPLY + reward, 'reward_pool': reward,
            'locked': locked, 'genesis_unlocked': p.GENESIS_SUPPLY - sum(locked)}

def settle_fees(fees):
    # Per-transaction rounding, then equally split aggregated fees.
    parts = [p.fee_budget(fee) for fee in fees]
    validators = sum(v for v, _ in parts)
    treasury = sum(t for _, t in parts)
    if validators + treasury > p.MAX_SUPPLY:
        raise ValueError('fees exceed supply')
    q, r = divmod(validators, 4)
    return tuple(q + int(i < r) for i in range(4)), treasury
