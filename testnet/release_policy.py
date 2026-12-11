"""Audit the published M-01 policy against the integer reference, not activation."""
import monetary_policy as p
from monetary_engine import YEARS, CLIFF


def expected_policy():
    return dict(protocol='Spyder Monetary Protocol 1.0', model='M-01',
                status='APPROVED_POLICY_NOT_ACTIVATED', network='Spyder Internal Mainnet',
                asset='SPD', decimals=9, max_supply_atomic=str(p.MAX_SUPPLY),
                genesis_supply_atomic=str(p.GENESIS_SUPPLY),
                validator_reserve_atomic=str(p.VALIDATOR_RESERVE),
                genesis_allocations=[dict(role=role, percent_of_max=percent,
                    amount_atomic=str(amount), vesting_years=years,
                    cliff_years=cliff if cliff else None)
                    for role, percent, amount, years, cliff in zip(p.ROLES, p.PERCENT, p.AMOUNTS, YEARS, CLIFF)],
                validator_reward_years=15, reward_decay_ratio=[9,10],
                annual_reward_budget_atomic=[str(p.annual_reward_budget(y)) for y in range(1,16)],
                fee_percent=dict(validators=90, treasury=10, burn=0),
                arbitrary_mint=False, activation_allowed=False,
                pending=['on-chain vesting and beneficiary registry',
                    'reward epochs and eligible validator distribution',
                    'staking and slashing', 'fee settlement', 'treasury multisig and custody',
                    'independent consensus and recovery tests', 'wallet and gateway network pinning',
                    'public legal and security review'])


def audit_policy(document):
    # JSON comparison preserves type distinctions (False vs 0, 9 vs 9.0).
    import json
    if json.dumps(document, sort_keys=True, allow_nan=False) != json.dumps(expected_policy(), sort_keys=True):
        raise ValueError('published policy differs from approved M-01 reference')
    if sum(p.AMOUNTS) != p.GENESIS_SUPPLY or sum(p.annual_reward_budget(y) for y in range(1,16)) != p.VALIDATOR_RESERVE:
        raise ValueError('M-01 conservation failure')
