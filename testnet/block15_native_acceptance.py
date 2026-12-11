#!/usr/bin/env python3
"""Explicit Block 15 native component checks. Never authorizes Mainnet.
Run on an isolated Rust/OpenSSL build host. Separate TLS crate needs crates.io
and will generate its own lockfile. Review and pin it before production use.
"""
from pathlib import Path
import json
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
NATIVE = ROOT / 'research/native_mtls/Cargo.toml'


def main():
    steps = []
    commands = [
        ('baseline', [sys.executable, 'tools/block1_core_gate.py']),
        ('core_format', ['cargo', 'fmt', '--all', '--', '--check']),
        ('core_check', ['cargo', 'check', '--locked', '--all-targets']),
        ('core_test', ['cargo', 'test', '--locked', '--all-targets']),
        ('core_clippy', ['cargo', 'clippy', '--locked', '--all-targets']),
        ('tls_dependencies', ['cargo', 'generate-lockfile', '--manifest-path', str(NATIVE)]),
        ('tls_format', ['cargo', 'fmt', '--manifest-path', str(NATIVE), '--', '--check']),
        ('tls_check', ['cargo', 'check', '--locked', '--manifest-path', str(NATIVE), '--all-targets']),
        ('tls_test', ['cargo', 'test', '--locked', '--manifest-path', str(NATIVE), '--all-targets']),
        ('tls_clippy', ['cargo', 'clippy', '--locked', '--manifest-path', str(NATIVE), '--all-targets']),
    ]
    for name, command in commands:
        if not shutil.which(command[0]):
            steps.append({'name': name, 'status': 'not_run', 'reason': 'tool unavailable'})
            continue
        try:
            result = subprocess.run(command, cwd=ROOT, timeout=900, stdout=sys.stderr, stderr=sys.stderr, check=False)
            steps.append({'name': name, 'status': 'pass' if result.returncode == 0 else 'fail', 'exit_code': result.returncode})
        except (OSError, subprocess.TimeoutExpired) as exc:
            steps.append({'name': name, 'status': 'fail', 'reason': type(exc).__name__})
    report = {'status': 'BLOCKED_REHEARSAL_ONLY', 'checks': steps, 'production_authorized': False,
              'remaining': ['durable_v3_round_report_and_signer_integration', 'v3_proposal_finality_replay_and_autonomous_actor', 'four_independent_hosts_partition_and_crash_tests', 'independent_security_review']}
    print(json.dumps(report, indent=2))
    return 2 if all(s['status'] == 'pass' for s in steps) else 1


if __name__ == '__main__':
    raise SystemExit(main())
