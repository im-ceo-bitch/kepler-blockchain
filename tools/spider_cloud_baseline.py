#!/usr/bin/env python3
"""Read-only source baseline + opt-in isolated Linux builds. No deployment or state access."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import subprocess
import sys
import time

CHAIN = ('spider-validator', 'spider-identity-gateway')
MESSENGER = ('spyder-relay', 'spyder-mailbox', 'spyder-push')


def command(root, args, output, name, timeout, extra_env=None):
    start = time.monotonic()
    env = dict(os.environ)
    env.update(extra_env or {})
    # The existing nginx integration fixture expects its synthetic public
    # directory to be traversable by nginx workers. Report files stay private.
    with (output / (name + '.log')).open('x') as log:
        try:
            with subprocess.Popen(args, cwd=root, env=env, stdout=log, stderr=subprocess.STDOUT,
                                  start_new_session=True,
                                  umask=0o022 if name == "chain_python" else 0o077) as p:
                try:
                    rc = p.wait(timeout=timeout)
                    state = 'passed' if rc == 0 else 'failed'
                except subprocess.TimeoutExpired:
                    os.killpg(p.pid, signal.SIGKILL)
                    p.wait()
                    state, rc = 'timeout', None
        except OSError:
            state, rc = 'unavailable', None
    print(f'{name}: {state}', flush=True)
    return {'state': state, 'exit_code': rc, 'seconds': round(time.monotonic() - start, 2)}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--chain', required=True, type=Path)
    p.add_argument('--messenger', required=True, type=Path)
    p.add_argument('--output', required=True, type=Path, help='New private directory outside both source trees')
    p.add_argument('--build', action='store_true', help='Run locked Rust tests and release builds on a trusted Linux machine')
    p.add_argument('--timeout', type=int, default=3600)
    a = p.parse_args()
    chain, messenger, out = (v.resolve() for v in (a.chain, a.messenger, a.output))
    if not 1 <= a.timeout <= 14400 or chain == messenger or any(out == r or r in out.parents for r in (chain, messenger)):
        p.error('invalid source/output paths or timeout')
    manifests = {'chain': chain/'Cargo.toml', 'chain_lock': chain/'Cargo.lock',
                 'messenger': messenger/'modules/spyder-communication/Cargo.toml',
                 'messenger_lock': messenger/'modules/spyder-communication/Cargo.lock',
                 'light_node': messenger/'modules/spyder-light-node/chain/Cargo.toml'}
    if not all(x.is_file() for x in manifests.values()):
        p.error('both repository roots and committed lockfiles required')
    os.umask(0o077)
    out.mkdir(mode=0o700, exist_ok=False)
    before = {k:digest(v) for k,v in manifests.items()}
    report = {'schema':1, 'system':platform.system(), 'machine':platform.machine(),
              'manifest_sha256':before, 'tools':{t:bool(shutil.which(t)) for t in ('cargo','rustc','cc','git','openssl','curl','python3')},
              'checks':{}, 'production_ready':False, 'state_migration':'not_run', 'live_network':'not_run'}
    checks = report['checks']
    def check(name, root, args, env=None):
        checks[name] = command(root, args, out, name, a.timeout, env)
    check('chain_python', chain, [sys.executable,'-m','unittest','discover','-s','testnet/tests','-p','test_*.py'])
    for name, script in [('messenger_integrity','ci/verify_production_snapshot.py'), ('inventory','deploy/messenger/test_inventory.py'), ('provision','deploy/messenger/test_provision_batch.py'), ('mailbox_sql','modules/spyder-communication/tools/verify_mailbox_sql.py')]:
        check(name, messenger, [sys.executable, script])
    rust_names = ('chain_rust_tests','chain_release','messenger_rust_tests','messenger_release')
    if a.build and platform.system() == 'Linux' and report['tools']['cargo'] and report['tools']['rustc']:
        check('rust_version', chain, ['rustc','--version'])
        for prefix, root, manifest, bins in [('chain',chain,manifests['chain'],CHAIN),('messenger',messenger,manifests['messenger'],MESSENGER)]:
            common = ['--locked','--manifest-path',str(manifest)]
            if prefix == 'messenger': common += ['--no-default-features','--features','transport']
            env = {'CARGO_TARGET_DIR':str(out/(prefix+'-target')), 'CARGO_INCREMENTAL':'0'}
            test_args = ['cargo','test',*common,'--all-targets']
            if prefix == 'chain': test_args = ['cargo','test',*common,'--test','messenger_names','--test','messenger_light_node']
            check(prefix+'_rust_tests',root,test_args,env)
            check(prefix+'_release',root,['cargo','build',*common,'--release',*[v for b in bins for v in ('--bin',b)]],env)
    else:
        for name in rust_names:
            checks[name] = {'state':'unavailable' if a.build else 'not_run'}
    report['manifests_unchanged'] = before == {k:digest(v) for k,v in manifests.items()}
    report['linux_build_verified'] = bool(a.build and platform.system()=='Linux' and report['manifests_unchanged'] and all(v['state']=='passed' for v in checks.values()))
    (out/'report.json').write_text(json.dumps(report,indent=2)+'\n')
    print('Linux build verified:', report['linux_build_verified'], '; production approval: false')
    return 0 if report['linux_build_verified'] else 2

if __name__ == '__main__':
    raise SystemExit(main())
