"""Runner/oracle regressions; no mock result is native E2E evidence."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import reliability as r


class ReliabilityTests(unittest.TestCase):
    def setUp(self):
        v = json.loads((r.ROOT / 'test-vectors/transfer-v1.json').read_text())
        self.tx = {k: v[k] for k in ('payload', 'public_key', 'signature')}
        self.txid = v['transaction_id']
        self.final = {'id': self.txid, 'chain_id': r.CHAIN_ID, 'finalized': True,
                      'height': 2, 'block_hash': 'a'*64, 'transaction': self.tx}
        self.pending = {'id': self.txid, 'chain_id': r.CHAIN_ID, 'finalized': False}

    def test_receipt_agreement(self):
        self.assertEqual(r.common_receipt([self.final]*4, self.txid), self.final)

    def test_pending_not_finality(self):
        self.assertIsNone(r.common_receipt([self.final, self.pending], self.txid))
        self.assertIsNone(r.common_receipt([self.pending]*4, self.txid))

    def test_conflict_rejected_even_with_pending(self):
        other = dict(self.final, block_hash='b'*64)
        with self.assertRaisesRegex(RuntimeError, 'conflicting'):
            r.common_receipt([self.final, other, self.pending], self.txid)

    def test_wrong_chain_and_non_boolean_rejected(self):
        for bad in (dict(self.final, chain_id='other'), dict(self.final, finalized=1)):
            with self.assertRaises(RuntimeError):
                r.common_receipt([bad], self.txid)

    def test_tampered_receipt_rejected(self):
        bad = copy.deepcopy(self.final)
        bad['transaction']['payload']['amount'] += 1
        with self.assertRaises(Exception):
            r.common_receipt([bad], self.txid)

    def test_missing_binary_does_not_create_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaisesRegex(RuntimeError, 'missing compiled'):
                r.run(root/'new', root, 31600, 20, 30)
            self.assertFalse((root/'new').exists())

    def test_existing_instance_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(RuntimeError, 'new instance'):
                r.run(Path(tmp), Path(tmp), 31600, 20, 30)

    def test_crash_reaps_only_owned_child(self):
        lab = r.Lab.__new__(r.Lab)
        child = Mock()
        child.poll.return_value = None
        lab.children = {3: child}
        lab.stop(3, crash=True)
        child.kill.assert_called_once()
        child.wait.assert_called_once_with(timeout=5)
        self.assertEqual(lab.children, {})

    def test_invariant_failure_not_retried(self):
        lab = r.Lab.__new__(r.Lab)
        lab.timeout = 15
        lab.children = {}
        action = Mock(side_effect=RuntimeError('divergence'))
        with self.assertRaisesRegex(RuntimeError, 'divergence'):
            lab.wait(action, 'timeout')
        action.assert_called_once()

    def test_percentile(self):
        self.assertEqual(r.percentile(list(range(1, 101)), .95), 95)
        self.assertIsNone(r.percentile([], .95))


if __name__ == '__main__':
    unittest.main()
