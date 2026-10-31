#!/usr/bin/env python3
"""Read-only acceptance inventory for Spider Blocks 02/03. Never claims finality.

Use --require-complete to fail the job until every safety gate has evidence.
The default audit returns 0 for tooling execution, NOT for block completion.
"""
from __future__ import annotations
import argparse
import json
import pathlib
import shutil
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]


def run_check(*args: str) -> dict:
    started = time.monotonic()
    result = subprocess.run([sys.executable, *args], cwd=ROOT,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, timeout=75, check=False)
    return {'passed': result.returncode == 0, 'exit_code': result.returncode,
            'seconds': round(time.monotonic() - started, 2),
            'last_output_lines': result.stdout.strip().splitlines()[-6:]}


def audit() -> dict:
    code = (ROOT / 'src/p2p.rs').read_text(encoding='utf-8')
    phase = (ROOT / 'src/bft_phase2.rs').read_text(encoding='utf-8')
    peer = (ROOT / 'src/bin/spider-bft-phase2-peer.rs').read_text(encoding='utf-8')
    research = (ROOT / 'src/bin/spider-bft-evidence.rs').read_text(encoding='utf-8')
    checks = {
        'baseline': run_check('tools/block1_core_gate.py'),
        'quorum_model': run_check('tools/bft_quorum_model.py'),
        'phase2_model': run_check('tools/bft_phase2_model_v052.py'),
        'independent_python_processes': run_check('research/block2_autonomous_lab.py', '--selftest'),
        'round_change_model': run_check('research/phase2_round_change_model.py'),
        'p2p_fail_closed': run_check('research/check_p2p_fail_closed.py'),
    }
    blockers = {
        'all_native_validator_state_machine':
            'localhost signed-timeout pacemaker and durable QC replay implemented; competing values, unlock proof transfer, heterogeneous multi-round finality unproven',
        'formal_safety_proof':
            'no independent checked formal specification showing conflicting commits impossible',
        'cross_host_authenticated_transport':
            'current P2P and Phase-2 research binaries are localhost-only',
        'verified_state_sync':
            'P2P Submit is disabled, but certified evidence import is not integrated into the public node sync path',
        'peer_lifecycle_and_dos':
            'no audited production peer authentication, scoring, resource quotas or discovery',
        'fault_injected_testnet':
            'no measured cross-host 4-node Byzantine and partition/recovery run',
        'independent_audit':
            'consensus and node integration not independently security-audited',
    }
    assert 'Message::Submit { transaction: _ } =>' in code
    assert 'node.produce_block()' not in code, 'unsafe unsigned P2P block production'
    assert 'PACEMAKER_TIMEOUT' in peer and 'TimeoutQc' in peer
    assert 'is_loopback' in code and '127.0.0.1' in peer
    assert 'NOT FINALITY' in research.upper() or 'NOT_FINAL' in research
    assert 'Phase2Quorum' in phase
    return {
        'project': 'Spider Chain', 'scope': 'blocks_02_and_03',
        'assessment': 'NOT_COMPLETE',
        'model_checks': checks,
        'rust_compilation_here': 'NOT_EXECUTED (rustc/cargo unavailable)' if not shutil.which('cargo') else 'AVAILABLE: execute cargo checks separately',
        'open_gates': blockers,
        'note': 'The existence of a Rust executable or green cargo test is not proof of Byzantine finality.',
    }


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--require-complete', action='store_true')
    p.add_argument('--json', type=pathlib.Path)
    args = p.parse_args()
    try:
        report = audit()
    except Exception as exc:
        print(f'AUDIT FAILED TO RUN: {exc}', file=sys.stderr)
        sys.exit(1)
    document = json.dumps(report, ensure_ascii=False, indent=2) + '\n'
    if args.json:
        args.json.write_text(document, encoding='utf-8')
    print(document)
    if not all(row['passed'] for row in report['model_checks'].values()):
        sys.exit(1)
    if args.require_complete and report['assessment'] != 'COMPLETE':
        print('BLOCKS 02/03 NOT ACCEPTED: requirements remain unmet', file=sys.stderr)
        sys.exit(2)
