"""Offline regression tests for local Spider validator provisioning and diagnostics.

These verify tooling only. They do not claim the Rust BFT protocol is safe.
"""
import importlib.util
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / 'local_testnet.py'
spec = importlib.util.spec_from_file_location('local_testnet', SOURCE)
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


class TestLocalTestnet(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.dir = Path(self.temp.name) / 'lab'
        self.manifest = lab.initialize(self.dir, 30600)

    def tearDown(self):
        self.temp.cleanup()

    def test_genesis_hash_and_keys_are_consistent(self):
        self.assertEqual(len(self.manifest['validators']), 4)
        self.assertEqual(len({x['public_key'] for x in self.manifest['validators']}), 4)
        self.assertEqual(lab.check_instance(self.dir), self.manifest)
        self.assertEqual((self.dir / 'private' / 'faucet.seed').stat().st_mode & 0o077, 0)
        self.assertEqual((self.dir / 'private' / 'validator-0.json').stat().st_mode & 0o077, 0)
        cfg = json.loads((self.dir / 'private' / 'validator-0.json').read_text())
        self.assertEqual(lab.canonical_genesis(cfg['genesis']), self.manifest['genesis_hash'])
        self.assertEqual(sum(a['balances'].get('SPD', 0) for a in cfg['genesis']['accounts'].values()),
                         cfg['genesis']['assets'][0]['initial_supply'])
        self.assertEqual(len(self.manifest['wallet_ports'] + self.manifest['tx_ports'] + self.manifest['gossip_ports']),
                         len(set(self.manifest['wallet_ports'] + self.manifest['tx_ports'] + self.manifest['gossip_ports'])))

    def test_never_overwrites_private_keys(self):
        before = (self.dir / 'private' / 'validator-0.json').read_bytes()
        with self.assertRaises(ValueError):
            lab.initialize(self.dir, 30600)
        self.assertEqual((self.dir / 'private' / 'validator-0.json').read_bytes(), before)

    def test_invalid_ports_rejected(self):
        with self.assertRaises(ValueError):
            lab.initialize(Path(self.temp.name) / 'invalid', 65525)
        with self.assertRaises(ValueError):
            lab.initialize(Path(self.temp.name) / 'privileged', 80)

    def test_weak_permissions_fail_closed(self):
        config = self.dir / 'private' / 'validator-0.json'
        os.chmod(config, 0o644)
        with self.assertRaisesRegex(ValueError, 'unsafe permissions'):
            lab.check_instance(self.dir)

    def test_tampered_genesis_refused(self):
        config = self.dir / 'private' / 'validator-0.json'
        value = json.loads(config.read_text())
        value['genesis']['assets'][0]['initial_supply'] += 1
        config.write_text(json.dumps(value))
        with self.assertRaisesRegex(ValueError, 'different genesis|fingerprint'):
            lab.check_instance(self.dir)

    def test_duplicate_validator_key_refused(self):
        a = json.loads((self.dir / 'private' / 'validator-0.json').read_text())
        config = self.dir / 'private' / 'validator-1.json'
        value = json.loads(config.read_text())
        value['key_hex'] = a['key_hex']
        config.write_text(json.dumps(value))
        with self.assertRaisesRegex(ValueError, 'duplicate validator key'):
            lab.check_instance(self.dir)

    def test_symlinked_seed_refused(self):
        seed = self.dir / 'private' / 'faucet.seed'
        renamed = seed.with_suffix('.bak')
        seed.rename(renamed)
        seed.symlink_to(renamed)
        with self.assertRaisesRegex(ValueError, 'unsafe faucet'):
            lab.check_instance(self.dir)

    def test_real_ed25519_signer_preimage_matches_gateway(self):
        from spider_wallet_gateway import transaction_id
        fake = {
            'nonce': 0, 'balances': {'SPD': 1_000_000 * 10**9}
        }
        statuses = [dict(chain_id=lab.CHAIN_ID, genesis_hash=self.manifest['genesis_hash'], height=3), fake]
        def rpc(port, path, method='GET', body=None):
            if path == '/v1/status':
                return statuses[0]
            if path.startswith('/v1/accounts/'):
                return statuses[1]
            raise AssertionError(path)
        with patch.object(lab, 'rpc', side_effect=rpc):
            signed = lab.sign_test_transfer(self.dir, amount=10**9)
        self.assertEqual(signed['payload']['expiry_height'], 1003)
        self.assertEqual(signed['payload']['gas_limit'], 21000)
        self.assertEqual(signed['payload']['nonce'], 0)
        self.assertEqual(len(transaction_id(signed)), 64)
        invalid = json.loads(json.dumps(signed))
        invalid['payload']['amount'] = 123
        with self.assertRaises(ValueError):
            transaction_id(invalid)

    @staticmethod
    def empty_block(genesis_hash, state_root, height=1, prev_hash=None):
        import hashlib
        prev_hash = prev_hash or genesis_hash
        empty_root = hashlib.sha256(b'SPIDER/TX_TREE/EMPTY/V1\0').hexdigest()
        timestamp = 1_800_000_003_000
        fingerprint = (b'SPIDER/BLOCK/V1\0' + lab.u64(height)
                       + lab.encode_str(prev_hash) + lab.u64(timestamp)
                       + lab.encode_str(empty_root) + lab.encode_str(state_root))
        return {'height': height, 'prev_hash': prev_hash, 'timestamp_ms': timestamp,
                'transactions': [], 'transactions_root': empty_root,
                'state_root': state_root, 'hash': hashlib.sha256(fingerprint).hexdigest()}

    def test_block_commitment_oracle_rejects_hash_tampering(self):
        block = self.empty_block(self.manifest['genesis_hash'], 'bb'*32)
        lab.verify_block(block, genesis_hash=self.manifest['genesis_hash'])
        bad = dict(block, hash='11'*32)
        with self.assertRaisesRegex(ValueError, 'block hash'):
            lab.verify_block(bad, genesis_hash=self.manifest['genesis_hash'])
        bad = dict(block, transactions_root='22'*32)
        with self.assertRaisesRegex(ValueError, 'Merkle root'):
            lab.verify_block(bad, genesis_hash=self.manifest['genesis_hash'])
        bad = dict(block, prev_hash='ff'*32)
        with self.assertRaisesRegex(ValueError, 'genesis'):
            lab.verify_block(bad, genesis_hash=self.manifest['genesis_hash'])

    def test_merkle_root_verifies_real_signed_transaction(self):
        import hashlib
        from spider_wallet_gateway import transaction_id
        with patch.object(lab, 'rpc', side_effect=lambda port, path, method='GET', body=None:
                          {'nonce': 0, 'balances': {'SPD': 10**15}} if path.startswith('/v1/accounts/')
                          else {'height': 2}):
            transfer = lab.sign_test_transfer(self.dir, amount=10**9)
        txid = transaction_id(transfer)
        merkle = hashlib.sha256(b'SPIDER/TX_TREE/LEAF/V1\0' + lab.encode_str(txid)).hexdigest()
        block = self.empty_block(self.manifest['genesis_hash'], 'bb'*32)
        block['transactions'] = [transfer]
        block['transactions_root'] = merkle
        fingerprint = (b'SPIDER/BLOCK/V1\0' + lab.u64(1)
                       + lab.encode_str(block['prev_hash']) + lab.u64(block['timestamp_ms'])
                       + lab.encode_str(merkle) + lab.encode_str(block['state_root']))
        block['hash'] = hashlib.sha256(fingerprint).hexdigest()
        lab.verify_block(block, genesis_hash=self.manifest['genesis_hash'])
        block['transactions'][0]['signature'] = '00'*64
        with self.assertRaises(ValueError):
            lab.verify_block(block, genesis_hash=self.manifest['genesis_hash'])

    def test_same_height_fork_fails_closed(self):
        genesis = self.manifest['genesis_hash']
        ports = self.manifest['wallet_ports']
        blocks = [self.empty_block(genesis, 'bb'*32) for _ in range(3)]
        blocks.append(self.empty_block(genesis, 'cc'*32))
        def rpc(port, path, method='GET', body=None):
            block = blocks[ports.index(port)]
            if path == '/v1/status':
                return {'chain_id': lab.CHAIN_ID, 'genesis_hash': genesis,
                        'finality': 'verified_bft_evidence_research', 'real_spd': False,
                        'height': 1, 'latest_hash': block['hash'],
                        'state_root': block['state_root']}
            if path == '/v1/blocks/1':
                return {'block': block}
            raise AssertionError(path)
        with patch.object(lab, 'rpc', side_effect=rpc):
            with self.assertRaisesRegex(ValueError, 'CONSENSUS DIVERGENCE'):
                lab.chain_state(self.dir, min_height=1)

    def test_mismatched_network_rejected(self):
        status = {'chain_id': 'rogue', 'genesis_hash': self.manifest['genesis_hash'],
                  'finality': 'verified_bft_evidence_research', 'real_spd': False,
                  'height': 1}
        with patch.object(lab, 'rpc', return_value=status):
            with self.assertRaisesRegex(ValueError, 'different network'):
                lab.chain_state(self.dir)

if __name__ == '__main__':
    unittest.main()
