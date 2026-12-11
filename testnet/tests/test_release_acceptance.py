import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import release_acceptance as gate


class ReleaseDiagnosticsTests(unittest.TestCase):
    def test_source_fingerprint_detects_content_changes_not_cache(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d); (p/'src').mkdir(); f = p/'src/a.rs'; f.write_text('a')
            before = gate.fingerprint(p, ('src',))
            (p/'src/__pycache__').mkdir(); (p/'src/__pycache__/a.pyc').write_bytes(b'cache')
            self.assertEqual(before, gate.fingerprint(p, ('src',)))
            f.write_text('b'); self.assertNotEqual(before, gate.fingerprint(p, ('src',)))
            (p/'src/link.rs').symlink_to(f)
            with self.assertRaises(ValueError): gate.fingerprint(p, ('src',))

    def test_engine_comparison_detects_drift_and_untracked(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d); chain=p/'chain'; root=p/'root'; (chain/'src').mkdir(parents=True)
            (root/'Engine/src').mkdir(parents=True); (root/'ci').mkdir()
            for name, data in [('a.rs', b'a'),('b.rs',b'b')]:
                (root/'Engine/src'/name).write_bytes(data)
            (chain/'src/a.rs').write_bytes(b'a'); (chain/'src/b.rs').write_bytes(b'x')
            (chain/'src/c.rs').write_bytes(b'new')
            manifest={'files':{'src/a.rs':hashlib.sha256(b'a').hexdigest(),'src/b.rs':hashlib.sha256(b'b').hexdigest()}}
            (root/'ci/engine_snapshot.json').write_text(json.dumps(manifest))
            r=gate.compare_engine(chain,root)
            self.assertEqual(r['matching'],1); self.assertEqual(r['different'],['src/b.rs'])
            self.assertEqual(r['untracked_upstream_runtime'],['src/c.rs']);self.assertEqual(r['snapshot_mismatch'],[])
            (root/'Engine/src/a.rs').write_bytes(b'bad')
            self.assertEqual(gate.compare_engine(chain,root)['snapshot_mismatch'],['src/a.rs'])
            manifest['files']['../bad']='0'*64
            (root/'ci/engine_snapshot.json').write_text(json.dumps(manifest))
            with self.assertRaises(ValueError): gate.compare_engine(chain,root)

    def test_step_failure_and_missing_command(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(gate.run_step('fail',[sys.executable,'-c','raise SystemExit(7)'],Path(d),3)['exit_code'],7)
            self.assertEqual(gate.run_step('missing',[str(Path(d)/'absent')],Path(d),3)['status'],'unavailable')
