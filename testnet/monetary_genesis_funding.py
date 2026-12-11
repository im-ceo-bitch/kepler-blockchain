"""Independent arithmetic for funded M-01 rehearsal. Never creates a genesis."""
import monetary_policy as p
from monetary_engine import YEAR_MS


def funded_snapshot(unlock, bond, elapsed_ms=0):
    if any(type(n) is not int for n in (unlock, bond, elapsed_ms)):
        raise ValueError('atomic integers required')
    if not 0 < bond <= unlock // 4 or not 0 <= unlock <= p.AMOUNTS[0] or not 0 <= elapsed_ms <= 2**64 - 1:
        raise ValueError('invalid funded genesis terms')
    locked_principal = p.AMOUNTS[0] - unlock
    vested = locked_principal * min(elapsed_ms, 12 * YEAR_MS) // (12 * YEAR_MS)
    locked = locked_principal - vested
    return {
        'genesis_issued': p.GENESIS_SUPPLY,
        'community_balance': p.AMOUNTS[0] - 4 * bond,
        'community_locked': locked,
        'community_spendable_before_transfers': unlock - 4 * bond + vested,
        'validator_bonds': [bond] * 4,
        'other_role_balances': list(p.AMOUNTS[1:]),
        'live_issuance_authorized': False,
    }


def timed_reward_shares(budget, bonded_ms):
    """Independent exact arithmetic oracle, not validator attendance tracking."""
    if type(budget) is not int or not 0 <= budget <= p.MAX_SUPPLY:
        raise ValueError('invalid budget')
    if len(bonded_ms) != 4 or any(type(w) is not int or not 0 <= w <= YEAR_MS for w in bonded_ms):
        raise ValueError('invalid four-validator weights')
    shares = [budget * w // (4 * YEAR_MS) for w in bonded_ms]
    return shares, budget - sum(shares)


def split_reward_interval(elapsed, delta):
    """Split one bounded positive finalized timestamp interval at a year boundary."""
    if type(elapsed) is not int or type(delta) is not int or not 0 <= elapsed <= 2**64 - 1 or not 0 < delta <= 60_000 or elapsed + delta > 2**64 - 1:
        raise ValueError('invalid elapsed interval')
    year = elapsed // YEAR_MS
    if year >= 15:
        return 0, 0
    first = min(delta, YEAR_MS - elapsed % YEAR_MS)
    return first, delta - first if year < 14 else 0
