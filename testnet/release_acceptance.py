#!/usr/bin/env python3
"""Run reproducible release diagnostics on reviewed source. Never activate Mainnet.
Run on an isolated build host, not a production validator. No genesis or key creation
except disposable fixtures inside existing tests. Reports are not attestations.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from mainnet_preflight import parse
from release_policy import audit_policy

ROOT = Path(__file__).resolve().parents[1]
BLOCKERS = (
    'cross_round_lock_transfer_and_pacemaker',
    'authenticated_multihost_mainnet_runtime',
    'production_security_and_liquidity_policy',
    'production_rewards_and_validator_membership',
    'root_engine_sync_and_live_wallet',
    'independent_mainnet_fault_and_security_review',
    'permanent_genesis_custody_and_approval',
)
CHAIN_PATHS = ('Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', 'src', 'tests',
               'testnet', 'tools', 'gateway', 'research', 'test-vectors', 'docs', '.github/workflows')
ROOT_PATHS = ('App', 'Tests', 'Node', 'Engine', 'ci', 'Config', 'OSLab',
              'project.yml', 'project-ios.yml', 'project-lab.yml', '.github/workflows')
EXCLUDED = {'__pycache__', 'target', '.git', '.pytest_cache', 'node-data', 'Generated', '.build', 'build'}


def fingerprint(base, scopes):
    """Hash the reviewed source scopes only, not runtime files or secrets outside them."""
    h = hashlib.sha256()
    count = 0
    for scope in sorted(scopes):
        start = base / scope
        if not start.exists() or start.is_symlink():
            raise ValueError(f'missing or unsafe source scope: {scope}')
        paths = [start] if start.is_file() else sorted(start.rglob('*'))
        for p in paths:
            rel = p.relative_to(base)
            if EXCLUDED.intersection(rel.parts) or p.suffix in {'.pyc', '.zip'}:
                continue
            if p.is_symlink():
                # Root's Swift harness deliberately links to reviewed App sources.
                target = p.resolve(strict=True)
                if not (rel.parts[:2] == ('ci', 'swift-harness') and
                        (target.is_relative_to(base / 'App') or target.is_relative_to(base / 'Tests')) and target.is_file()):
                    raise ValueError(f'symlink in source: {rel}')
                h.update(str(rel).encode('utf8') + b'\0link\0' + os.readlink(p).encode('utf8') + b'\0' + hashlib.sha256(target.read_bytes()).digest())
                count += 1
                continue
            if not p.is_file():
                continue
            data = p.read_bytes()
            h.update(str(rel).encode('utf8') + b'\0' + hashlib.sha256(data).digest())
            count += 1
    return {'sha256': h.hexdigest(), 'files': count}


def compare_engine(chain, root):
    manifest = parse((root / 'ci/engine_snapshot.json').read_bytes())['files']
    root_only = {'src/bin/spider-root-validate.rs', 'tests/mainnet_domain_guard.rs'}
    result = {'matching': 0, 'root_only': [], 'different': [], 'missing_upstream': [],
              'untracked_upstream_runtime': [], 'snapshot_mismatch': []}
    for name, expected in sorted(manifest.items()):
        rel = Path(name)
        if rel.is_absolute() or '..' in rel.parts or rel.as_posix() != name:
            raise ValueError('unsafe snapshot path')
        embedded = root / 'Engine' / rel
        if not embedded.is_file() or embedded.is_symlink() or hashlib.sha256(embedded.read_bytes()).hexdigest() != expected:
            result['snapshot_mismatch'].append(name)
        if name in root_only:
            result['root_only'].append(name)
            continue
        upstream = chain / rel
        if not upstream.is_file() or upstream.is_symlink():
            result['missing_upstream'].append(name)
        elif not embedded.is_file() or embedded.is_symlink() or upstream.read_bytes() != embedded.read_bytes():
            result['different'].append(name)
        else:
            result['matching'] += 1
    for folder in ('src', 'tests', 'testnet'):
        for p in sorted((chain / folder).rglob('*')):
            name = p.relative_to(chain).as_posix()
            if p.is_file() and p.suffix in {'.rs','.py','.json','.sh'} and '__pycache__' not in p.parts and name not in manifest:
                result['untracked_upstream_runtime'].append(name)
    return result


def run_step(name, command, cwd, timeout):
    # Do not echo raw logs into the report (test output may contain local paths).
    # Temporary files avoid retaining unbounded output in RAM.
    with tempfile.TemporaryFile() as log:
        try:
            p = subprocess.run(command, cwd=cwd, stdin=subprocess.DEVNULL,
                               stdout=log, stderr=subprocess.STDOUT, timeout=timeout, check=False)
            status, code = ('pass' if p.returncode == 0 else 'fail'), p.returncode
        except subprocess.TimeoutExpired:
            status, code = 'timeout', None
        except OSError:
            status, code = 'unavailable', None
        log.seek(0)
        h = hashlib.sha256()
        while chunk := log.read(65536):
            h.update(chunk)
    print(f'{name}: {status}', file=sys.stderr)
    return {'name': name, 'status': status, 'exit_code': code, 'output_sha256': h.hexdigest()}


def skip(name, reason):
    return {'name': name, 'status': 'not_run', 'reason': reason}


def collect(chain, root=None, native=False):
    before = fingerprint(chain, CHAIN_PATHS)
    root_before = fingerprint(root, ROOT_PATHS) if root else None
    policy_raw = (chain / 'docs/MONETARY_POLICY_1.0.json').read_bytes()
    audit_policy(parse(policy_raw))
    steps = []
    def run(name, command, cwd=chain, timeout=180):
        result = run_step(name, command, cwd, timeout)
        steps.append(result)
        return result['status'] == 'pass'
    py = sys.executable
    for file in ('block1_release_gate.py','bft_quorum_model.py','bft_phase2_model_v052.py','bft_reactor_model.py'):
        run(file, [py, 'tools/'+file])
    for folder in ('testnet/tests','gateway/tests','research/tests'):
        run(folder, [py, '-m','unittest','discover','-s',folder,'-p','test*.py'])
    native_steps = [('rustfmt', ['cargo','fmt','--all','--','--check']),
                    ('cargo_check', ['cargo','check','--locked','--all-targets']),
                    ('cargo_test', ['cargo','test','--locked','--all-targets','--','--test-threads=1']),
                    ('clippy', ['cargo','clippy','--locked','--all-targets','--','-D','warnings']),
                    ('release_build', ['cargo','build','--locked','--release','--bin','spider-validator','--bin','spider-issuance-check']),
                    ('disposable_genesis_native', [py,'testnet/private_spd_gate.py','target/release/spider-issuance-check']),
                    ('signed_funded_genesis_native', [py,'testnet/block18_native_genesis_gate.py','target/release/spider-issuance-check'])]
    can_run = native and shutil.which('cargo') is not None
    for name, command in native_steps:
        if can_run:
            can_run = run(name, command, timeout=900)
        else:
            steps.append(skip(name, 'native not requested, toolchain missing or previous gate failed'))
    engine = None
    if root:
        engine = compare_engine(chain, root)
        run('root_source_checks', [py,'ci/verify.py'], root)
        run('root_node_tests', [py,'-m','unittest','discover','-s','Node/tests','-p','test*.py'], root)
        root_policy = (root / 'Engine/docs/MONETARY_POLICY_1.0.json').read_bytes()
        if root_policy != policy_raw:
            raise ValueError('Root and Blockchain monetary policies differ')
    after = fingerprint(chain, CHAIN_PATHS)
    root_after = fingerprint(root, ROOT_PATHS) if root else None
    stable = before == after and root_before == root_after
    return {'schema': 1, 'status': 'BLOCKED_REHEARSAL_ONLY', 'live_issuance_authorized': False,
            'production_genesis_created': False, 'policy_sha256': hashlib.sha256(policy_raw).hexdigest(),
            'chain_source_before': before, 'chain_source_after': after,
            'root_source_before': root_before, 'root_source_after': root_after,
            'source_stable': stable, 'steps': steps, 'engine_comparison': engine,
            'remaining_blockers': list(BLOCKERS), 'xcode_build': 'not_run',
            'live_mainnet_acceptance': 'not_run'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, help='optional extracted Root repository')
    parser.add_argument('--native', action='store_true', help='run native compilation and disposable genesis checks')
    a = parser.parse_args()
    try:
        report = collect(ROOT, a.root.resolve() if a.root else None, a.native)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError) as exc:
        print(json.dumps({'schema':1,'status':'BLOCKED_DIAGNOSTIC_FAILED','live_issuance_authorized':False,'error_type':type(exc).__name__}))
        return 1
    print(json.dumps(report, sort_keys=True, indent=2))
    # Never provide a successful activation exit status. 2 = blocked diagnostics;
    # 1 = execution failure/drift; no exit 0 or activation command exists.
    return 1 if not report['source_stable'] or any(s['status'] in {'fail','timeout','unavailable'} for s in report['steps']) else 2


if __name__ == '__main__':
    sys.exit(main())
