"""M-01 exact integer reference policy; no issuance or network startup."""
MAX_SUPPLY = 9_999_999_999_000_000_000
GENESIS_SUPPLY = MAX_SUPPLY * 75 // 100
VALIDATOR_RESERVE = MAX_SUPPLY - GENESIS_SUPPLY
MAINNET_PREFIX = 'spider-mainnet-v1-'
ROLES = ('community', 'treasury', 'team', 'founder', 'partners', 'security')
PERCENT = (35, 15, 10, 5, 5, 5)
AMOUNTS = tuple(MAX_SUPPLY * p // 100 for p in PERCENT)
STATUS = 'MAINNET_POLICY_CANDIDATE_NOT_ACTIVATED'

def cumulative_reward_budget(year):
    if type(year) is not int or not 0 <= year <= 15:
        raise ValueError('year outside 0..15')
    weights = [9**i * 10**(14-i) for i in range(15)]
    return VALIDATOR_RESERVE * sum(weights[:year]) // sum(weights)

def annual_reward_budget(year):
    if type(year) is not int or not 1 <= year <= 15:
        raise ValueError('year outside 1..15')
    return cumulative_reward_budget(year) - cumulative_reward_budget(year - 1)

def fee_budget(fee):
    if type(fee) is not int or not 0 <= fee <= 2**64-1:
        raise ValueError('invalid atomic fee')
    treasury = fee // 10
    return fee - treasury, treasury

def validate_spec(spec):
    if spec['total_supply_atomic'] != GENESIS_SUPPLY:
        raise ValueError('M-01 genesis supply mismatch')
    allocations = spec['allocations']
    if tuple(a['amount_atomic'] for a in allocations) != AMOUNTS:
        raise ValueError('M-01 genesis role allocations must be in canonical order')
    if allocations[1]['public_key'] != spec['treasury_public_key']:
        raise ValueError('M-01 treasury allocation key mismatch')
