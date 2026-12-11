import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from block18_native_genesis_gate import fixture
import block18_genesis_ceremony as gate
from release_policy import expected_policy
from monetary_replay_oracle import addr
import monetary_policy as m


class CeremonyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys, cls.candidate, cls.proofs, cls.funding = fixture()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.paths = {k:self.base/k for k in gate.PIN_NAMES}
        self.paths['binary'].write_bytes(b'mock only')
        for name,value in [('policy',expected_policy()),('candidate',self.candidate),('proofs',self.proofs),('funding',self.funding)]:
            self.put(name,value)
        self.bound = self.candidate['spec']['timestamp_ms']
        self.pin = dict(chain_id=m.MAINNET_PREFIX+'a'*64,genesis_hash='b'*64,tip='b'*64,state_root='c'*64,height=0)
        self.required,self.accounts=gate.terms_review(self.candidate,self.funding)
        self.preview=dict(status='OFFLINE_SIGNING_PREVIEW_ONLY',checkpoint=self.pin,signing_message_hex=gate.signing_message(self.pin).hex(),live_issuance_authorized=False)
        self.approvals=[dict(signer=k,signature=self.keys[k].sign(gate.signing_message(self.pin)).hex()) for k in self.required]

    def put(self,k,v): self.paths[k].write_text(json.dumps(v))
    def pins(self): return {k:gate.digest(p.read_bytes()) for k,p in self.paths.items()}
    def review_inputs(self):
        self.put('funding',dict(self.funding,approvals=self.approvals))
        path=self.base/'checkpoint';path.write_text(json.dumps(self.pin))
        return dict(checkpoint_path=path,checkpoint_sha256=gate.digest(path.read_bytes()))
    def fake_native(self,args):
        if args[3]=='--preview-signed-funding': return self.preview
        key=next(k for k in self.accounts if addr(k)==args[-1])
        balance,locked,bond,available=self.accounts[key]
        return dict(schema=1,status='OFFLINE_SIGNED_FUNDED_REHEARSAL_ONLY',asset='SPD',decimals=9,checkpoint=self.pin,address=addr(key),timestamp_ms=str(self.bound),nonce='0',issued_atomic=str(m.GENESIS_SUPPLY),unpaid_reward_pool_atomic='0',max_supply_atomic=str(m.MAX_SUPPLY),live_issuance_authorized=False,transfer_enabled=False,live_balance_available=False,balance_atomic=str(balance),vesting_locked_atomic=str(locked),bonded_atomic=str(bond),model_available_atomic=str(available))
    def test_preview_only(self):
        with patch.object(gate,'native',side_effect=self.fake_native) as native:
            report=gate.ceremony(self.paths,self.pins(),trusted_max_ms=self.bound)
        self.assertEqual(len(report['required_signers']),16); self.assertFalse(report['production_genesis_created']); native.assert_called_once()
    def test_full_review(self):
        cp=self.review_inputs(); before=self.pins()
        with patch.object(gate,'native',side_effect=self.fake_native) as native:
            report=gate.ceremony(self.paths,before,trusted_max_ms=self.bound,**cp)
        self.assertEqual(native.call_count,12);self.assertEqual(report['verified_account_count'],11);self.assertEqual(self.pins(),before)
        self.assertEqual(sum(int(report[k]) for k in ('bonded_atomic','liquidity_atomic','locked_vesting_atomic')),m.GENESIS_SUPPLY)
        self.assertIs(report['live_issuance_authorized'],False)
    def test_pin_drift(self):
        pins=self.pins();pins['funding']='0'*64
        with patch.object(gate,'native') as native:
            with self.assertRaises(ValueError):gate.ceremony(self.paths,pins,trusted_max_ms=self.bound)
            native.assert_not_called()
    def test_tampered_signature(self):
        cp=self.review_inputs();self.put('funding',dict(self.funding,approvals=self.approvals[:-1]))
        with patch.object(gate,'native') as native:
            with self.assertRaises(ValueError):gate.ceremony(self.paths,self.pins(),trusted_max_ms=self.bound,**cp)
            native.assert_not_called()
    def test_duplicate_approval(self):
        cp=self.review_inputs();self.put('funding',dict(self.funding,approvals=self.approvals[:-1]+self.approvals[:1]))
        with self.assertRaises(ValueError):gate.ceremony(self.paths,self.pins(),trusted_max_ms=self.bound,**cp)
    def test_unsafe_terms(self):
        for field,value in [('evidence_ms',self.funding['terms']['unbond_ms']),('liquidity_key',list(bytes.fromhex(self.candidate['spec']['owner_public_key']))),('treasury_recovery_ms',True)]:
            f=copy.deepcopy(self.funding);f['terms'][field]=value
            with self.subTest(field=field), self.assertRaises(ValueError): gate.terms_review(self.candidate,f)
    def test_tampered_native_balance(self):
        cp=self.review_inputs()
        def bad(args):
            out=self.fake_native(args)
            if args[3]!='--preview-signed-funding':out['balance_atomic']='1'
            return out
        with patch.object(gate,'native',side_effect=bad):
            with self.assertRaises(ValueError):gate.ceremony(self.paths,self.pins(),trusted_max_ms=self.bound,**cp)
    def test_different_native_checkpoint(self):
        cp=self.review_inputs();self.preview=copy.deepcopy(self.preview);self.preview['checkpoint']['state_root']='d'*64;self.preview['signing_message_hex']=gate.signing_message(self.preview['checkpoint']).hex()
        with patch.object(gate,'native',side_effect=self.fake_native):
            with self.assertRaises(ValueError):gate.ceremony(self.paths,self.pins(),trusted_max_ms=self.bound,**cp)
    def test_future_genesis(self):
        with self.assertRaises(ValueError):gate.ceremony(self.paths,self.pins(),trusted_max_ms=self.bound-1)
    def test_forged_preview_message(self):
        self.preview['signing_message_hex']='00'
        with patch.object(gate,'native',side_effect=self.fake_native):
            with self.assertRaises(ValueError):gate.ceremony(self.paths,self.pins(),trusted_max_ms=self.bound)
