import json
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from monetary_policy import AMOUNTS, GENESIS_SUPPLY, MAX_SUPPLY, VALIDATOR_RESERVE

class SecurityProposalTests(unittest.TestCase):
    def test_no_mint_or_approval(self):
        root=Path(__file__).resolve().parents[2]
        p=json.loads((root/'docs/MAINNET_SECURITY_POLICY.proposal.json').read_text())
        self.assertFalse(p['activation_allowed'])
        self.assertEqual(p['status'],'PROPOSAL_NOT_APPROVED_NOT_GENESIS')
        self.assertEqual(p['initial_community_allocation_atomic'],AMOUNTS[0])
        self.assertEqual(p['initial_bond_total_atomic'],p['initial_validator_count']*p['initial_bond_per_validator_atomic'])
        self.assertEqual(p['initial_community_unlock_total_atomic'],p['initial_bond_total_atomic']+p['initial_controlled_community_liquidity_atomic'])
        self.assertEqual(AMOUNTS[0],p['remaining_locked_community_atomic']+p['initial_community_unlock_total_atomic'])
        self.assertEqual(sum(AMOUNTS),GENESIS_SUPPLY)
        self.assertEqual(GENESIS_SUPPLY+VALIDATOR_RESERVE,MAX_SUPPLY)
        self.assertEqual(p['initial_public_sale_allocation_atomic'],0)
        self.assertGreater(p['unbonding_days'],p['evidence_window_days'])
        self.assertEqual(p['slash_destination_role'],'security')
