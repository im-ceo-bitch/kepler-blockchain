#!/usr/bin/env python3
"""Opt-in native Rust four-validator local testnet acceptance test.

Run AFTER cargo build --locked --release --bin spider-validator --bin spider-wallet-gateway. Creates new
random test-only identities, starts real Rust BFT validator processes, verifies
certified heights and signed asset transfer via authenticated wallet gateway,
restarts ALL four processes preserving on-disk journals, verifies receipts,
then commits an independent second transfer. No remote WAN exposure.

This is an engineering acceptance gate, NOT an external audit or formal proof.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

from local_testnet import (ROOT, chain_state, check_instance, initialize, rpc,
                           sign_test_transfer, transaction_id, transfer)


def wait_ready(directory: Path, min_height: int, proc: subprocess.Popen, *, timeout: int):
    until = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < until:
        if proc.poll() is not None:
            raise RuntimeError(f'validator supervisor exited: code={proc.returncode}; inspect logs')
        try:
            return chain_state(directory, min_height=min_height)
        except (OSError, ValueError) as exc:
            if 'DIVERGENCE' in str(exc) or 'different network' in str(exc):
                raise
            last_error = exc
        time.sleep(.7)
    raise TimeoutError(f'four validator readiness failed: {last_error}')


def start(directory: Path, binary: Path) -> subprocess.Popen:
    process = subprocess.Popen([sys.executable, str(ROOT / 'testnet' / 'local_testnet.py'),
                                'run', '--directory', str(directory),
                                '--binary', str(binary), '--with-gateway'],
                               stdin=subprocess.DEVNULL,
                               stdout=(directory / 'logs' / 'supervisor.log').open('ab'),
                               stderr=subprocess.STDOUT,
                               close_fds=True)
    return process


def stop(process: subprocess.Popen) -> None:
    if process.poll() is not None:
        return
    # SIGINT only to the Python supervisor: its finally block shuts down
    # every child, preserving journals. Never kill external PIDs by guess.
    process.send_signal(signal.SIGINT)
    try:
        process.wait(timeout=12)
    except subprocess.TimeoutExpired:
        raise RuntimeError('supervisor failed to stop child nodes safely; manual inspection required')


def run_acceptance(directory: Path, binary: Path, base_port: int, timeout: int) -> dict:
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise RuntimeError(f'Rust validator binary missing: {binary}')
    public = initialize(directory, base_port)
    check_instance(directory)
    report = {'scope': '4 separate Rust validator processes on one host',
              'chain_id': public['chain_id'], 'genesis_hash': public['genesis_hash'],
              'real_assets': False, 'stages': []}
    proc = None
    try:
        proc = start(directory, binary)
        heights = wait_ready(directory, 2, proc, timeout=timeout)
        report['stages'].append({'step': 'four-independent-nodes-certify',
                                 'heights': [s['height'] for s in heights], 'pass': True})
        # Unauthorized gateway read must fail with 401. The test never prints
        # the token in stdout, command arguments or resulting JSON report.
        try:
            rpc(public['gateway_port'], '/v1/status')
        except ValueError as error:
            if '401' not in str(error):
                raise
        else:
            raise AssertionError('gateway exposed private certified read without bearer token')
        report['stages'].append({'step': 'gateway-rejects-unauthorized', 'pass': True})
        token = (directory / 'private' / 'gateway.token').read_text().strip()
        gateway_state = rpc(public['gateway_port'], '/v1/status', token=token)
        if gateway_state['genesis_hash'] != public['genesis_hash']:
            raise AssertionError('gateway certificate source mismatch')
        report['stages'].append({'step': 'wallet-gateway-identity', 'pass': True})
        signed = sign_test_transfer(directory, amount=123456789)
        signed['payload']['amount'] += 1  # same signature must fail at gateway
        try:
            rpc(public['gateway_port'], '/v1/transactions', method='POST',
                body=signed, token=token)
        except ValueError as error:
            if '400' not in str(error):
                raise
        else:
            raise AssertionError('gateway accepted a tampered signed transaction')
        report['stages'].append({'step': 'gateway-rejects-tampered-signature', 'pass': True})
        final1 = transfer(directory, 1_000_000_000, timeout, via_gateway=True)
        report['stages'].append({'step': 'signed-transfer-all-four-certified', 'pass': True,
                                 'height': final1['height'], 'txid': final1['txid']})
        stop(proc)
        proc = None
        # Restarts from the original signer reservations / certified journals;
        # do not regenerate genesis or keys after a restart.
        proc = start(directory, binary)
        wait_ready(directory, final1['height'], proc, timeout=timeout)
        receipts = [rpc(p, f'/v1/transactions/{final1["txid"]}/status')
                    for p in public['wallet_ports']]
        if not all(r.get('finalized') is True and
                   r.get('block_hash') == final1['block_hash'] for r in receipts):
            raise AssertionError('replay changed or lost a certified transaction')
        report['stages'].append({'step': 'restart-replays-identical-finality', 'pass': True,
                                 'height': final1['height']})
        final2 = transfer(directory, 100_000_000, timeout, via_gateway=True)
        if final2['txid'] == final1['txid'] or final2['height'] <= final1['height']:
            raise AssertionError('continued consensus did not advance after restart')
        report['stages'].append({'step': 'post-restart-second-transfer', 'pass': True,
                                 'height': final2['height'], 'txid': final2['txid']})
        report['pass'] = True
        return report
    finally:
        if proc is not None:
            stop(proc)
        # Operators may inspect actual validator logs and certified WALs.
        if directory.exists():
            out = directory / 'acceptance.json'
            fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w') as handle:
                json.dump(report, handle, indent=2)
                handle.write('\n')


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--directory', required=True, type=Path, help='NEW private directory; will not be overwritten')
    p.add_argument('--binary', type=Path, default=ROOT / 'target/release/spider-validator')
    p.add_argument('--base-port', type=int, default=28600)
    p.add_argument('--timeout', type=int, default=120)
    a = p.parse_args()
    if not 15 <= a.timeout <= 600:
        p.error('timeout must be 15..600 seconds')
    result = run_acceptance(a.directory.expanduser().absolute(), a.binary.expanduser().absolute(),
                            a.base_port, a.timeout)
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    os.umask(0o077)
    try:
        main()
    except (OSError, ValueError, RuntimeError, TimeoutError, AssertionError, KeyboardInterrupt) as error:
        raise SystemExit(f'REJECTED: {error}') from error
