import copy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from release_policy import audit_policy, expected_policy


class ReleasePolicyTests(unittest.TestCase):
    def test_published_policy_exact(self):
        doc=json.loads((Path(__file__).resolve().parents[2]/'docs/MONETARY_POLICY_1.0.json').read_text())
        audit_policy(doc)
    def test_monetary_drift_and_false_readiness(self):
        for field,value in [('max_supply_atomic','9999999999000000001'),('decimals',9.0),('activation_allowed',True),('arbitrary_mint',0),('fee_percent',{'validators':90,'treasury':9,'burn':1}),('annual_reward_budget_atomic',[]),('pending',[])]:
            with self.subTest(field=field),self.assertRaises(ValueError):
                audit_policy(dict(expected_policy(),**{field:value}))
    def test_role_and_cliff_drift(self):
        for field,value in [('cliff_years',1),('role','partners'),('amount_atomic',499999999950000000)]:
            doc=copy.deepcopy(expected_policy());doc['genesis_allocations'][3][field]=value
            with self.assertRaises(ValueError):audit_policy(doc)
