"""Independent draft annual payout arithmetic; no authorization to issue SPD."""
import monetary_policy as p


def transition(old_year, new_year, pool, eligible_before, eligible_after):
    if not 0 <= old_year <= new_year <= 15 or not 0 <= pool <= p.cumulative_reward_budget(old_year):
        raise ValueError('invalid reward state')
    if new_year - old_year > 1:
        raise ValueError('cannot skip annual boundary in secured rehearsal')
    delta = p.cumulative_reward_budget(new_year) - p.cumulative_reward_budget(old_year)
    recipients = sorted(set(eligible_before) & set(eligible_after))
    if len(recipients) > 4:
        raise ValueError('invalid recipient set')
    if not recipients:
        return pool + delta, {}
    q, r = divmod(delta, len(recipients))
    return pool, {a: q + (i < r) for i, a in enumerate(recipients)}
