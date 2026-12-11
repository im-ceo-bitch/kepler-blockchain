import sys,unittest,copy
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
from local_testnet import pubkey, encode_str as text, u64
from security_rehearsal import StakeOracle, policy_hash, stake_message, treasury_message, treasury_quorum

class SecurityRehearsalTests(unittest.TestCase):
    def setUp(self):
        self.keys=[Ed25519PrivateKey.from_private_bytes(bytes([i])*32) for i in range(11,18)]
        self.pks=[pubkey(k).hex() for k in self.keys]
        self.domain=dict(chain_id='offline-m01',genesis_hash='ab'*32,validator_set_hash='cd'*32,signers=self.pks[:4])
        self.policy=policy_hash(self.domain,'ef'*32,100,3,2500,2,self.pks[4:]);self.s=self.pks[0]
        self.m=StakeOracle(self.domain,self.policy,100,3,2500,{self.s:200,'security':0},'security')
    def command(self,h,action,amount=None,nonce=None):
        n=self.m.nonces.get(self.s,0) if nonce is None else nonce
        return self.s,h,n,action,amount,self.keys[0].sign(stake_message(self.policy,self.s,h,n,action,amount)).hex()
    def vote(self,h,target):
        d={k:self.domain[k] for k in ('chain_id','genesis_hash','validator_set_hash')}
        v=dict(d,signer=self.s,height=h,round=0,step='prevote',target=target)
        payload=b'SPIDER/BFT/PHASE2/VOTE/V1\0'+b''.join(text(d[k]) for k in d)+u64(h)+u64(0)+b'\x01'+(b'\x00' if target=='nil' else b'\x01'+text(target['block']))+text(self.s)
        v['signature']=self.keys[0].sign(payload).hex();return v
    def bond(self): self.m.apply(1,commands=[self.command(1,'bond',100)])
    def test_bond_and_available_balance(self):
        self.bond();self.assertTrue(self.m.eligible(self.s));self.assertEqual(self.m.locked(self.s),100)
        with self.assertRaises(ValueError):self.m.apply(2,transfers=[(self.s,'other',101)])
        self.m.apply(2,transfers=[(self.s,'other',100)]);self.assertEqual(self.m.balances[self.s],100)
    def test_unbond_delay_and_spend_next_block(self):
        self.bond();self.m.apply(2,commands=[self.command(2,'unbond')]);self.assertFalse(self.m.eligible(self.s))
        with self.assertRaises(ValueError):self.m.apply(3,commands=[self.command(3,'release')])
        self.m.apply(3);self.m.apply(4)
        with self.assertRaises(ValueError):self.m.apply(5,transfers=[(self.s,'other',200)],commands=[self.command(5,'release')])
        self.m.apply(5,commands=[self.command(5,'release')]);self.m.apply(6,transfers=[(self.s,'other',200)]);self.assertEqual(self.m.balances[self.s],0)
    def test_slash_and_deduplicate(self):
        self.bond();self.m.apply(2);a,b=self.vote(2,'nil'),self.vote(2,{'block':'11'*32});old=copy.deepcopy(self.m.__dict__)
        with self.assertRaises(ValueError):self.m.apply(3,evidence=[(a,b),(b,a)])
        self.assertEqual(old,self.m.__dict__);self.m.apply(3,evidence=[(a,b)])
        self.assertEqual(self.m.locked(self.s),75);self.assertEqual(self.m.balances['security'],25);self.assertEqual(sum(self.m.balances.values()),200)
        with self.assertRaises(ValueError):self.m.apply(4,evidence=[(b,a)])
    def test_prebond_and_future_evidence(self):
        self.bond()
        for h in (1,2,3):
            with self.assertRaises(ValueError):self.m.apply(2,evidence=[(self.vote(h,'nil'),self.vote(h,{'block':'11'*32}))])
    def test_slash_during_unbond(self):
        self.bond();self.m.apply(2,commands=[self.command(2,'unbond')]);self.m.apply(3);self.m.apply(4)
        self.m.apply(5,evidence=[(self.vote(2,'nil'),self.vote(2,{'block':'11'*32}))],commands=[self.command(5,'release')]);self.assertEqual(self.m.balances['security'],25);self.assertEqual(self.m.locked(self.s),0)
    def test_bad_stake_command_rolls_back_transfers(self):
        c=list(self.command(1,'bond',100));c[4]=101;old=copy.deepcopy(self.m.__dict__)
        with self.assertRaises(InvalidSignature):self.m.apply(1,transfers=[(self.s,'other',10)],commands=[c])
        self.assertEqual(old,self.m.__dict__)
    def test_replay_and_duplicate_commands(self):
        c=self.command(1,'bond',100)
        with self.assertRaises(ValueError):self.m.apply(1,commands=[c,c])
        self.m.apply(1,commands=[c]);
        with self.assertRaises(ValueError):self.m.apply(2,commands=[c])
    def approvals(self,tx):return [(self.pks[i],self.keys[i].sign(treasury_message(self.policy,tx)).hex()) for i in (4,5)]
    def test_treasury_quorum(self):
        tx='01'*32; a=self.approvals(tx);treasury_quorum(self.policy,tx,a,self.pks[4:],2)
        for bad in (a[:1],[a[0],a[0]]):
            with self.assertRaises(ValueError):treasury_quorum(self.policy,tx,bad,self.pks[4:],2)
        with self.assertRaises(InvalidSignature):treasury_quorum(self.policy,'02'*32,a,self.pks[4:],2)
        with self.assertRaises(InvalidSignature):treasury_quorum('ff'*32,tx,a,self.pks[4:],2)
    def test_policy_commitment(self):
        self.assertEqual(self.policy,policy_hash(self.domain,'ef'*32,100,3,2500,2,list(reversed(self.pks[4:]))))
        self.assertNotEqual(self.policy,policy_hash(self.domain,'ef'*32,100,4,2500,2,self.pks[4:]))
        for signers in ([self.pks[4]]*2,[self.pks[0],self.pks[4]]):
            with self.assertRaises(ValueError):policy_hash(self.domain,'ef'*32,100,3,2500,2,signers)
    def test_no_bond_from_unfunded_or_below_minimum(self):
        for amount in (99,201):
            with self.assertRaises(ValueError):self.m.apply(1,commands=[self.command(1,'bond',amount)])
        self.assertEqual(self.m.height,0)
