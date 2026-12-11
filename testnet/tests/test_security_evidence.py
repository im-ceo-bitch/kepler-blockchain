import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
from local_testnet import encode_str as text,u64,pubkey
from security_evidence import equivocation_id

class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.keys=[Ed25519PrivateKey.generate() for _ in range(2)]
        self.domain=dict(chain_id='offline-security',genesis_hash='ab'*32,validator_set_hash='cd'*32,signers=[pubkey(k).hex() for k in self.keys])
    def vote(self, target, *, h=1,r=0,step='prevote',key=0,domain=None):
        d=self.domain if domain is None else domain
        signer=pubkey(self.keys[key]).hex()
        v={f:d[f] for f in ('chain_id','genesis_hash','validator_set_hash')}
        v.update(height=h,round=r,step=step,target=target,signer=signer)
        common=b''.join(text(v[f]) for f in ('chain_id','genesis_hash','validator_set_hash'))+u64(h)+u64(r)
        ballot=b'\x00' if target=='nil' else b'\x01'+text(target['block'])
        v['signature']=self.keys[key].sign(b'SPIDER/BFT/PHASE2/VOTE/V1\0'+common+bytes([1 if step=='prevote' else 2])+ballot+text(signer)).hex()
        return v
    def test_conflict_slot_id_stable(self):
        a=self.vote({'block':'11'*32}); b=self.vote('nil'); c=self.vote({'block':'22'*32})
        self.assertEqual(equivocation_id(a,b,self.domain),equivocation_id(b,a,self.domain))
        self.assertEqual(equivocation_id(a,b,self.domain),equivocation_id(a,c,self.domain))
    def test_not_conflict(self):
        a=self.vote({'block':'11'*32})
        for b in (a,self.vote('nil',h=2),self.vote('nil',r=1),self.vote('nil',step='precommit'),self.vote('nil',key=1)):
            with self.assertRaises(ValueError): equivocation_id(a,b,self.domain)
    def test_forgery(self):
        a=self.vote({'block':'11'*32}); b=self.vote('nil'); b['signature']='00'*64
        with self.assertRaises(InvalidSignature): equivocation_id(a,b,self.domain)
    def test_cross_network(self):
        a=self.vote({'block':'11'*32}); d=dict(self.domain,chain_id='other')
        with self.assertRaises(ValueError): equivocation_id(a,self.vote('nil',domain=d),self.domain)
    def test_target_mutation(self):
        a=self.vote({'block':'11'*32}); b=self.vote('nil'); b['target']={'block':'22'*32}
        with self.assertRaises(InvalidSignature): equivocation_id(a,b,self.domain)
    def test_slot_mutation(self):
        a=self.vote({'block':'11'*32}); b=self.vote('nil'); b['height']=2
        with self.assertRaises(InvalidSignature): equivocation_id(a,b,self.domain)
    def test_canonical_signature(self):
        a=self.vote({'block':'11'*32}); b=self.vote('nil'); b['signature']=b['signature'].upper()
        with self.assertRaises(ValueError): equivocation_id(a,b,self.domain)
