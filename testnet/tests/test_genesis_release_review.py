import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from local_testnet import pubkey
from private_spd import build
from monetary_replay_oracle import checkpoint, two_records
from release_policy import expected_policy
import monetary_policy as m
import genesis_release_review as gate


class GenesisReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys={pubkey(k).hex():k for k in [Ed25519PrivateKey.generate() for _ in range(11)]}
        owner,*rest=cls.keys; funds,validators=rest[:6],rest[6:]
        cls.spec=dict(timestamp_ms=1800000000000,total_supply_atomic=m.GENESIS_SUPPLY,owner_public_key=owner,
                      treasury_public_key=funds[1],allocations=[dict(public_key=k,amount_atomic=n) for k,n in zip(funds,m.AMOUNTS)],
                      validator_public_keys=validators)
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup); self.base=Path(tmp.name)
        self.paths=[self.base/n for n in ('verifier','policy','candidate','proofs','pin')]
        self.paths[0].write_bytes(b'mock binary not executable')
        self.put(1,expected_policy());self.install_candidate(self.spec)
        self.kw=dict(binary_sha256=gate.digest(self.paths[0].read_bytes()),policy_sha256=gate.digest(self.paths[1].read_bytes()),
                     candidate_sha256=gate.digest(self.paths[2].read_bytes()),checkpoint_sha256=gate.digest(self.paths[4].read_bytes()),trusted_max_ms=1800000060000)
    def put(self,i,v):self.paths[i].write_text(json.dumps(v))
    def install_candidate(self,spec):
        self.c=build(spec,mainnet=True); self.pin=checkpoint(self.c,[])
        self.put(2,self.c);self.put(3,{k:self.keys[k].sign(bytes.fromhex(self.c['proof_message_hex'])).hex() for k in self.c['required_signers']});self.put(4,self.pin)
    def invoke(self):return gate.review(*self.paths,**self.kw)
    def fake_native(self,args,**kwargs):
        result=dict(status='OFFLINE_REHEARSAL_ONLY',height=0,state_root=self.pin['state_root'],tip=self.pin['tip'],
                    issued_atomic=str(m.GENESIS_SUPPLY),reward_pool_atomic='0',checkpoint=self.pin,live_issuance_authorized=False)
        self.assertEqual(Path(args[3]).read_bytes(),b'[]')
        return subprocess.CompletedProcess(args,0,b'OFFLINE_CANDIDATE_VERIFIED fixture\n'+json.dumps(result).encode()+b'\n',b'')
    def test_complete_review_never_activation(self):
        before=[p.read_bytes() for p in self.paths]
        with patch('mainnet_preflight.subprocess.run',side_effect=self.fake_native) as native:
            report=self.invoke()
        native.assert_called_once();self.assertEqual(before,[p.read_bytes() for p in self.paths]);self.assertIs(report['live_issuance_authorized'],False)
        self.assertIs(report['production_genesis_created'],False);self.assertEqual(report['required_signer_count'],11)
        self.assertEqual(report['rehearsal_unlocked_atomic'],'0');self.assertEqual(sum(int(a['amount_atomic']) for a in report['allocation_review']),m.GENESIS_SUPPLY)
        self.assertEqual(report['rehearsal_checkpoint'],self.pin)
    def test_pin_drift(self):
        for field in ('binary_sha256','policy_sha256','candidate_sha256','checkpoint_sha256'):
            with self.subTest(field=field),patch('mainnet_preflight.subprocess.run') as native:
                old=self.kw[field];self.kw[field]='0'*64
                with self.assertRaises(ValueError): self.invoke()
                self.kw[field]=old;native.assert_not_called()
    def test_policy_drift_even_if_repinned(self):
        self.put(1,dict(expected_policy(),activation_allowed=True));self.kw['policy_sha256']=gate.digest(self.paths[1].read_bytes())
        with patch('mainnet_preflight.subprocess.run') as native:
            with self.assertRaises(ValueError):self.invoke()
            native.assert_not_called()
    def test_forged_proof(self):
        proofs=json.loads(self.paths[3].read_text());proofs[next(iter(proofs))]='0'*128;self.put(3,proofs)
        with patch('mainnet_preflight.subprocess.run') as native:
            with self.assertRaises(ValueError):self.invoke()
            native.assert_not_called()
    def test_role_swap_even_with_new_pin_needs_signatures(self):
        changed=copy.deepcopy(self.spec);changed['allocations'][3],changed['allocations'][4]=changed['allocations'][4],changed['allocations'][3]
        self.put(2,build(changed,mainnet=True));self.kw['candidate_sha256']=gate.digest(self.paths[2].read_bytes())
        with patch('mainnet_preflight.subprocess.run') as native:
            with self.assertRaises(ValueError):self.invoke()
            native.assert_not_called()
    def test_admin_and_custody_overlap(self):
        self.install_candidate(dict(self.spec,owner_public_key=self.spec['allocations'][3]['public_key']))
        for i,k in [(2,'candidate_sha256'),(4,'checkpoint_sha256')]:self.kw[k]=gate.digest(self.paths[i].read_bytes())
        with patch('mainnet_preflight.subprocess.run') as native:
            with self.assertRaises(ValueError):self.invoke()
            native.assert_not_called()
    def test_non_genesis_checkpoint(self):
        self.put(4,checkpoint(self.c,two_records(self.c,self.keys)));self.kw['checkpoint_sha256']=gate.digest(self.paths[4].read_bytes())
        with patch('mainnet_preflight.subprocess.run') as native:
            with self.assertRaises(ValueError):self.invoke()
            native.assert_not_called()
    def test_native_failure(self):
        with patch('mainnet_preflight.subprocess.run',return_value=subprocess.CompletedProcess([],1,b'',b'fail')):
            with self.assertRaises(ValueError):self.invoke()
    def test_future_genesis(self):
        self.kw['trusted_max_ms']=self.spec['timestamp_ms']-1
        with patch('mainnet_preflight.subprocess.run') as native:
            with self.assertRaises(ValueError):self.invoke()
            native.assert_not_called()
