"""Regression tests for the explicit M-01 baseline transition."""
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import block1_release_gate as gate


class MainnetBaselineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        paths = (gate.required_paths(ROOT) | gate.REVIEWED_PATHS |
                 {gate.MANIFEST, gate.HISTORICAL_MANIFEST, 'README.md'})
        for name in paths:
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, target)

    def test_current_baseline(self):
        gate.verify(self.root)

    def test_missing_reviewed_module(self):
        (self.root / 'src/monetary_policy.rs').unlink()
        with self.assertRaisesRegex(AssertionError, 'missing or unsafe reviewed source'):
            gate.verify(self.root)

    def test_unreviewed_module(self):
        (self.root / 'src/unreviewed.rs').write_text('// unexpected source\n')
        with self.assertRaisesRegex(AssertionError, 'baseline file set drift'):
            gate.verify(self.root)

    def test_tampered_legacy_file(self):
        target = self.root / 'src/address.rs'
        target.write_bytes(target.read_bytes() + b'\n// unauthorized change\n')
        with self.assertRaisesRegex(AssertionError, 'SHA-256 mismatch'):
            gate.verify(self.root)

    def test_changed_manifest_digest(self):
        target = self.root / gate.MANIFEST
        old = gate.read_manifest(target)['src/address.rs']
        target.write_text(target.read_text().replace(old, '0' * 64))
        with self.assertRaisesRegex(AssertionError, 'preserve all remaining historical digests'):
            gate.verify(self.root)

    def test_symlink_reviewed_module(self):
        target = self.root / 'src/monetary_policy.rs'
        target.unlink()
        target.symlink_to(ROOT / 'src/monetary_policy.rs')
        with self.assertRaisesRegex(AssertionError, 'missing or unsafe reviewed source'):
            gate.verify(self.root)

    def test_cloud_tool_tampering(self):
        for name in gate.CLOUD_FROZEN:
            with self.subTest(name=name):
                target = self.root / name
                original = target.read_bytes()
                try:
                    target.write_bytes(original + b'\n# unauthorized change\n')
                    with self.assertRaisesRegex(AssertionError, 'SHA-256 mismatch'):
                        gate.verify(self.root)
                finally:
                    target.write_bytes(original)

    def test_missing_cloud_tool(self):
        (self.root / 'tools/spider_cloud_migrate.py').unlink()
        with self.assertRaisesRegex(AssertionError, 'baseline file set drift'):
            gate.verify(self.root)

    def test_unknown_cloud_tool(self):
        (self.root / 'tools/spider_cloud_unreviewed.py').write_text('# unexpected\n')
        with self.assertRaisesRegex(AssertionError, 'baseline file set drift'):
            gate.verify(self.root)

    def test_symlink_cloud_tool(self):
        target = self.root / 'tools/spider_cloud_release.py'
        target.unlink()
        target.symlink_to(ROOT / 'tools/spider_cloud_release.py')
        with self.assertRaisesRegex(AssertionError, 'not a regular baseline file'):
            gate.verify(self.root)


if __name__ == '__main__':
    unittest.main()
