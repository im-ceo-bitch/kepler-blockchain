import sys, unittest, copy, json
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import monetary_policy as m
from private_spd import build, verify, pubkey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

class MonetaryPolicyTests(unittest.TestCase):
    def setUp(self):
        self.keys = {pubkey(k).hex(): k for k in [Ed25519PrivateKey.generate() for _ in range(11)]}
        owner, *rest = self.keys
        funds, vs = rest[:6], rest[6:]
        self.spec = dict(timestamp_ms=1800000000000, total_supply_atomic=m.GENESIS_SUPPLY, owner_public_key=owner, treasury_public_key=funds[1], allocations=[dict(public_key=k, amount_atomic=a) for k,a in zip(funds,m.AMOUNTS)], validator_public_keys=vs)
    def proofs(self,c):
        return {k:self.keys[k].sign(bytes.fromhex(c['proof_message_hex'])).hex() for k in c['required_signers']}
    def test_budget(self):
        rewards = [m.annual_reward_budget(y) for y in range(1,16)]
        self.assertEqual(sum(rewards),m.VALIDATOR_RESERVE)
        self.assertEqual(sum(m.AMOUNTS)+sum(rewards),m.MAX_SUPPLY)
        self.assertTrue(all(a>b for a,b in zip(rewards,rewards[1:])))
        policy=json.loads((Path(__file__).resolve().parents[2]/'docs/MONETARY_POLICY_1.0.json').read_text())
        self.assertEqual(rewards,list(map(int,policy['annual_reward_budget_atomic'])))
        for y in (0,16,-1,True):
            with self.assertRaises(ValueError): m.annual_reward_budget(y)
    def test_fee(self):
        for v in (0,1,9,10,2**64-1):
            a,b=m.fee_budget(v); self.assertEqual(a+b,v); self.assertEqual(b,v//10)
    def test_mainnet(self):
        c=build(self.spec,mainnet=True); verify(c,self.proofs(c)); self.assertTrue(c['genesis']['chain_id'].startswith(m.MAINNET_PREFIX)); self.assertNotEqual(c['genesis']['chain_id'],build(self.spec)['genesis']['chain_id'])
        self.assertEqual(c['genesis']['assets'][0]['initial_supply'],m.GENESIS_SUPPLY)
    def test_role_swap_proofs(self):
        c=build(self.spec,mainnet=True); s=copy.deepcopy(self.spec); s['allocations'][3],s['allocations'][4]=s['allocations'][4],s['allocations'][3]; other=build(s,mainnet=True)
        self.assertNotEqual(c['proof_message_hex'],other['proof_message_hex'])
        with self.assertRaises(ValueError): verify(other,self.proofs(c))
    def test_wrong_amount(self):
        s=copy.deepcopy(self.spec); s['allocations'][0]['amount_atomic']+=1; s['allocations'][1]['amount_atomic']-=1
        with self.assertRaises(ValueError): build(s,mainnet=True)
    def test_wrong_treasury(self):
        s=dict(self.spec,treasury_public_key=self.spec['allocations'][0]['public_key'])
        with self.assertRaises(ValueError): build(s,mainnet=True)
    def test_replay(self):
        c=build(self.spec,mainnet=True); d=build(self.spec)
        with self.assertRaises(ValueError): verify(c,self.proofs(d))
if __name__ == '__main__': unittest.main()
