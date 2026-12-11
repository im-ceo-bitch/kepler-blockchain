import copy, sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from private_spd import build, pubkey
import monetary_policy as p
from monetary_replay_oracle import describe, evidence, addr, two_records, checkpoint
from monetary_engine import locked_amount

class ReplayTests(unittest.TestCase):
    def setUp(self):
        self.keys={pubkey(k).hex():k for k in [Ed25519PrivateKey.generate() for _ in range(11)]}
        owner,*rest=self.keys
        funds,vs=rest[:6],rest[6:]
        self.spec=dict(timestamp_ms=1800000000000,total_supply_atomic=p.GENESIS_SUPPLY,owner_public_key=owner,treasury_public_key=funds[1],allocations=[dict(public_key=k,amount_atomic=a) for k,a in zip(funds,p.AMOUNTS)],validator_public_keys=vs)
        self.c=build(self.spec,mainnet=True)
    def test_role_swap_isolated(self):
        s=copy.deepcopy(self.spec); s['allocations'][3],s['allocations'][4]=s['allocations'][4],s['allocations'][3]
        other=build(s,mainnet=True)
        self.assertEqual(self.c['genesis']['chain_id'],other['genesis']['chain_id'])
        self.assertNotEqual(describe(self.c)['chain_id'],describe(other)['chain_id'])
    def test_validator_swap_isolated(self):
        s=copy.deepcopy(self.spec); s['validator_public_keys'][0]=pubkey(Ed25519PrivateKey.generate()).hex()
        self.assertNotEqual(describe(self.c)['chain_id'],describe(build(s,mainnet=True))['chain_id'])
    def test_validator_order_canonical(self):
        s=copy.deepcopy(self.spec); s['validator_public_keys'].reverse()
        self.assertEqual(describe(self.c),describe(build(s,mainnet=True)))
    def test_owner_bound(self):
        s=copy.deepcopy(self.spec); s['owner_public_key']=pubkey(Ed25519PrivateKey.generate()).hex()
        self.assertNotEqual(describe(self.c)['chain_id'],describe(build(s,mainnet=True))['chain_id'])
    def test_vector(self):
        e=evidence(self.c,self.keys); d=describe(self.c); b=e['proposal']['block']
        self.assertEqual(b['prev_hash'],d['genesis_hash']); self.assertEqual(len(e['prevotes']['votes']),3)
        self.assertEqual(b['transactions'][0]['payload']['chain_id'],d['chain_id'])
        self.assertGreaterEqual(p.AMOUNTS[0]-locked_amount(0,1000),21100)
        self.assertEqual(p.AMOUNTS[3]-locked_amount(3,1000),0)
    def test_checkpoint_multiheight(self):
        records=two_records(self.c,self.keys)
        a,b=[r['proposal']['block'] for r in records]
        self.assertEqual(b['prev_hash'],a['hash'])
        self.assertEqual(b['height'],2)
        self.assertEqual(checkpoint(self.c,records)['state_root'],b['state_root'])
        self.assertNotEqual(checkpoint(self.c,records[:1]),checkpoint(self.c,records))
        self.assertEqual(checkpoint(self.c,[])['height'],0)
        self.assertNotEqual(records[0]['proposal']['proposer'],records[1]['proposal']['proposer'])
        for e in records:
            for qc in ('prevotes','precommits'):
                self.assertEqual(len(e[qc]['votes']),3)
                self.assertTrue(all(v['height']==e['proposal']['block']['height'] for v in e[qc]['votes']))

    def test_negative_vectors(self):
        for arg in ({'invalid_root':True},{'legacy_tx':True},{'short':True},{'locked':True},{'timestamp_offset':60001},{'parent':'00'*32}):
            self.assertNotEqual(evidence(self.c,self.keys,**arg),evidence(self.c,self.keys))
if __name__=='__main__': unittest.main()
