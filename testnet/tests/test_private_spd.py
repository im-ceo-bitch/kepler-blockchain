import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from private_spd import build, verify, MAX, DEMO_KEYS, PREFIX, pubkey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


class PrivateSpdTests(unittest.TestCase):
    def setUp(self):
        self.keys = {pubkey(k).hex(): k for k in [Ed25519PrivateKey.generate() for _ in range(7)]}
        owner, treasury, recipient, *validators = self.keys
        self.spec = {'timestamp_ms': 1800000000000, 'total_supply_atomic': 1000000001,
                     'owner_public_key': owner, 'treasury_public_key': treasury,
                     'allocations': [{'public_key': treasury, 'amount_atomic': 1000000000},
                                     {'public_key': recipient, 'amount_atomic': 1}],
                     'validator_public_keys': validators}

    def proofs(self, candidate):
        message = bytes.fromhex(candidate['proof_message_hex'])
        return {k: self.keys[k].sign(message).hex() for k in candidate['required_signers']}

    def test_build_and_verify(self):
        c = build(self.spec)
        verify(c, self.proofs(c))
        self.assertTrue(c['genesis']['chain_id'].startswith(PREFIX))
        self.assertEqual(len(c['genesis']['assets']), 1)
        self.assertEqual(c['genesis']['assets'][0]['initial_supply'], self.spec['total_supply_atomic'])
        self.assertEqual(c, build(self.spec))

    def test_supply_mismatch_and_types(self):
        for amount in [0, -1, True, 1.0, MAX+1, 1000000002]:
            with self.subTest(amount=amount), self.assertRaises(ValueError):
                build(dict(self.spec, total_supply_atomic=amount))

    def test_chain_binds_timestamp_and_distribution(self):
        c = build(self.spec)
        changed = build(dict(self.spec, timestamp_ms=self.spec['timestamp_ms']+1))
        self.assertNotEqual(c['genesis']['chain_id'], changed['genesis']['chain_id'])
        spec = copy.deepcopy(self.spec)
        spec['allocations'][0]['amount_atomic'] -= 1
        spec['allocations'][1]['amount_atomic'] += 1
        self.assertNotEqual(c['genesis']['chain_id'], build(spec)['genesis']['chain_id'])
        with self.assertRaises(ValueError):
            verify(changed, self.proofs(c))

    def test_tampered_candidate_and_signatures(self):
        c = build(self.spec)
        proofs = self.proofs(c)
        tampered = copy.deepcopy(c)
        tampered['genesis']['assets'][0]['initial_supply'] += 1
        with self.assertRaises(ValueError):
            verify(tampered, proofs)
        bad = dict(proofs)
        bad[next(iter(bad))] = '00'*64
        with self.assertRaises(ValueError):
            verify(c, bad)
        bad.pop(next(iter(bad)))
        with self.assertRaises(ValueError):
            verify(c, bad)

    def test_demo_and_overlapping_keys(self):
        with self.assertRaises(ValueError):
            build(dict(self.spec, owner_public_key=next(iter(DEMO_KEYS))))
        with self.assertRaises(ValueError):
            build(dict(self.spec, owner_public_key=self.spec['treasury_public_key']))
        with self.assertRaises(ValueError):
            build(dict(self.spec, validator_public_keys=[self.spec['owner_public_key']]*4))

    def test_duplicates_and_missing_treasury(self):
        spec = copy.deepcopy(self.spec)
        spec['allocations'][1]['public_key'] = spec['allocations'][0]['public_key']
        with self.assertRaises(ValueError):
            build(spec)
        with self.assertRaises(ValueError):
            build(dict(self.spec, treasury_public_key=self.spec['validator_public_keys'][0]))

    def test_validator_change_requires_new_proofs(self):
        c = build(self.spec)
        spec = copy.deepcopy(self.spec)
        spec['validator_public_keys'][0] = pubkey(Ed25519PrivateKey.generate()).hex()
        other = build(spec)
        self.assertNotEqual(c['validator_set_hash'], other['validator_set_hash'])
        with self.assertRaises(ValueError):
            verify(other, self.proofs(c))


if __name__ == '__main__':
    unittest.main()
