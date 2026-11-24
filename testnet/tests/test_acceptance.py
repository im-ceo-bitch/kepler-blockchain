"""Acceptance runner control-plane tests (not substitutes for Rust E2E)."""
import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

TOOL_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOL_DIR))
spec = importlib.util.spec_from_file_location('testnet_acceptance', TOOL_DIR / 'acceptance.py')
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


class AcceptanceControlTests(unittest.TestCase):
    def test_rejects_missing_rust_binary_before_creating_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / 'not-created'
            with self.assertRaisesRegex(RuntimeError, 'Rust validator binary missing'):
                lab.run_acceptance(directory, Path(tmp) / 'no-such-binary', 28700, 20)
            self.assertFalse(directory.exists())

    def test_wait_ready_rejects_crashed_supervisor(self):
        proc = Mock()
        proc.poll.return_value = 4
        proc.returncode = 4
        with self.assertRaisesRegex(RuntimeError, 'supervisor exited'):
            lab.wait_ready(Path('unused'), 1, proc, timeout=5)

    def test_wait_ready_passes_verified_state(self):
        proc = Mock()
        proc.poll.return_value = None
        states = [{'height': 4} for _ in range(4)]
        with patch.object(lab, 'chain_state', return_value=states) as check:
            self.assertEqual(lab.wait_ready(Path('unused'), 4, proc, timeout=5), states)
        check.assert_called_once()

    def test_stop_sends_sigint_to_supervisor_only(self):
        proc = Mock()
        proc.poll.return_value = None
        lab.stop(proc)
        proc.send_signal.assert_called_once_with(lab.signal.SIGINT)
        proc.wait.assert_called_once_with(timeout=12)

if __name__ == '__main__':
    unittest.main()
