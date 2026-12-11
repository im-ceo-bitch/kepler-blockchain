import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from local_testnet import pubkey
from private_spd import build
from monetary_replay_oracle import checkpoint, two_records
import monetary_policy as m
import mainnet_preflight as gate


class PreflightTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        keys = {pubkey(k).hex(): k for k in [Ed25519PrivateKey.generate() for _ in range(11)]}
        owner, *rest = keys
        funds, validators = rest[:6], rest[6:]
        cls.c = build(dict(timestamp_ms=1800000000000, total_supply_atomic=m.GENESIS_SUPPLY,
                           owner_public_key=owner, treasury_public_key=funds[1],
                           allocations=[dict(public_key=k, amount_atomic=n) for k,n in zip(funds,m.AMOUNTS)],
                           validator_public_keys=validators), mainnet=True)
        cls.proofs = {k: keys[k].sign(bytes.fromhex(cls.c['proof_message_hex'])).hex() for k in cls.c['required_signers']}
        cls.records = two_records(cls.c, keys)
        cls.pin = checkpoint(cls.c, cls.records)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.binary = self.base/'checker'
        self.binary.write_bytes(b'fixture: never a real executable')
        self.paths = [self.base/n for n in ('c.json','p.json','e.json','pin.json')]
        for p, v in zip(self.paths, (self.c,self.proofs,self.records,self.pin)):
            p.write_text(json.dumps(v))
        self.kw = dict(binary_sha256=gate.digest(self.binary.read_bytes()),
                       checkpoint_sha256=gate.digest(self.paths[-1].read_bytes()),
                       trusted_max_ms=1800000060000)

    def invoke(self):
        return gate.preflight(self.binary, *self.paths, **self.kw)

    def native_report(self):
        return dict(status='OFFLINE_REHEARSAL_ONLY', live_issuance_authorized=False,
                    height=self.pin['height'], tip=self.pin['tip'], state_root=self.pin['state_root'],
                    checkpoint=self.pin, issued_atomic=str(m.GENESIS_SUPPLY), reward_pool_atomic='0')

    def fake_result(self, **changes):
        data=self.native_report();data.update(changes)
        return subprocess.CompletedProcess([], 0, b'OFFLINE_CANDIDATE_VERIFIED fixture\n'+json.dumps(data).encode()+b'\n', b'')

    def test_verified_report_is_never_authorization_and_inputs_unchanged(self):
        before = [p.read_bytes() for p in [self.binary,*self.paths]]
        def runner(args, **kwargs):
            self.assertEqual(Path(args[0]).read_bytes(), before[0])
            self.assertEqual([Path(args[i]).read_bytes() for i in (1,2,3,5)], before[1:])
            self.assertEqual(args[4], str(self.kw['trusted_max_ms']))
            self.assertEqual(Path(args[0]).stat().st_mode & 0o777, 0o700)
            return self.fake_result()
        with patch.object(gate.subprocess,'run',side_effect=runner) as native:
            result=self.invoke()
        self.assertEqual(native.call_count, 1)
        self.assertEqual(result['status'], 'OFFLINE_REHEARSAL_VERIFIED')
        self.assertIs(result['live_issuance_authorized'], False)
        self.assertEqual([p.read_bytes() for p in [self.binary,*self.paths]], before)

    def test_pin_mismatch_and_forged_proof_fail_before_native(self):
        with patch.object(gate.subprocess,'run') as native:
            self.binary.write_bytes(b'changed')
            with self.assertRaises(ValueError):self.invoke()
            self.binary.write_bytes(b'fixture: never a real executable')
            self.paths[-1].write_text('{}')
            with self.assertRaises(ValueError):self.invoke()
            self.paths[-1].write_text(json.dumps(self.pin))
            proofs=dict(self.proofs);proofs[next(iter(proofs))]='00'*64
            self.paths[1].write_text(json.dumps(proofs))
            with self.assertRaises(ValueError):self.invoke()
            native.assert_not_called()

    def test_truncated_history_and_wrong_domain_are_rejected(self):
        with patch.object(gate.subprocess,'run') as native:
            self.paths[2].write_text(json.dumps(self.records[:-1]))
            with self.assertRaises(ValueError):self.invoke()
            self.paths[2].write_text(json.dumps(self.records))
            self.paths[-1].write_text(json.dumps(dict(self.pin,chain_id='spider-devnet-1')))
            self.kw['checkpoint_sha256']=gate.digest(self.paths[-1].read_bytes())
            with self.assertRaises(ValueError):self.invoke()
            native.assert_not_called()

    def test_untrusted_native_status_and_oversupply_are_rejected(self):
        for changes in ({'live_issuance_authorized':True}, {'issued_atomic':str(m.MAX_SUPPLY+1)},
                        {'reward_pool_atomic':'1'}, {'status':'MAINNET_READY'}, {'height':True},
                        {'checkpoint':dict(self.pin,tip='0'*64)}):
            with self.subTest(changes=changes), patch.object(gate.subprocess,'run',return_value=self.fake_result(**changes)):
                with self.assertRaises(ValueError):self.invoke()

    def test_native_timeout_and_nonzero_exit_do_not_return_report(self):
        with patch.object(gate.subprocess,'run',side_effect=subprocess.TimeoutExpired([],60)):
            with self.assertRaises(subprocess.TimeoutExpired):self.invoke()
        with patch.object(gate.subprocess,'run',return_value=subprocess.CompletedProcess([],1,b'',b'fail')):
            with self.assertRaises(ValueError):self.invoke()

    def test_symlink_fifo_oversize_duplicate_and_nonfinite_are_rejected(self):
        alias=self.base/'alias';alias.symlink_to(self.paths[0])
        with self.assertRaises(OSError):gate.read_regular(alias,gate.JSON_CAP)
        fifo=self.base/'fifo';os.mkfifo(fifo)
        with self.assertRaises(ValueError):gate.read_regular(fifo,gate.JSON_CAP)
        with self.assertRaises(ValueError):gate.read_regular(self.paths[0],1)
        for data in (b'{"x":1,"x":2}',b'{"x":NaN}'):
            with self.assertRaises(ValueError):gate.parse(data)

    def test_time_bound_is_required(self):
        self.kw['trusted_max_ms']=self.c['spec']['timestamp_ms']+1
        with patch.object(gate.subprocess,'run') as native:
            with self.assertRaises(ValueError):self.invoke()
            native.assert_not_called()
