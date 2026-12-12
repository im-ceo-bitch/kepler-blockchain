#!/usr/bin/env python3
"""Opt-in LOCAL research reliability gate; never operates on an existing instance.
Python is the independent test driver, all nodes and gateway are Rust binaries.
"""
from __future__ import annotations
import argparse
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
import fcntl
import http.client
import json
import math
import os
from pathlib import Path
import signal
import socket
import sqlite3
import subprocess
import time

from local_testnet import (ROOT, CHAIN_ID, assert_instance_dir, check_instance,
                           rpc, sign_test_transfer, transaction_id, verify_block)

ALL = (0, 1, 2, 3)


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def http_call(port, path, token=None, body=None):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=8)
    try:
        headers = {} if token is None else {'Authorization': 'Bearer ' + token}
        payload = None if body is None else json.dumps(body).encode()
        if payload is not None:
            headers['Content-Type'] = 'application/json'
        conn.request('GET' if body is None else 'POST', path, payload, headers)
        response = conn.getresponse()
        data = response.read(65537)
        require(len(data) <= 65536, 'oversized response')
        value = json.loads(data)
        require(isinstance(value, dict), 'non-object response')
        return response.status, value
    finally:
        conn.close()


def common_receipt(rows, txid):
    for r in rows:
        require(r.get('id') == txid and r.get('chain_id') == CHAIN_ID,
                'receipt domain mismatch')
        require(type(r.get('finalized')) is bool, 'invalid receipt flag')
    final = [r for r in rows if r['finalized']]
    fingerprints = {(r.get('height'), r.get('block_hash')) for r in final}
    require(len(fingerprints) <= 1, 'conflicting finalized receipts')
    for r in final:
        require(type(r['height']) is int and r['height'] > 0 and
                isinstance(r['block_hash'], str) and len(r['block_hash']) == 64 and
                transaction_id(r['transaction']) == txid, 'invalid finalized receipt')
    return final[0] if len(final) == len(rows) and final else None


def percentile(values, q):
    return sorted(values)[max(0, math.ceil(len(values) * q) - 1)] if values else None


class Lab:
    def __init__(self, directory, binaries, public, timeout):
        self.directory, self.binaries, self.public, self.timeout = directory, binaries, public, timeout
        self.children = {}
        self.token = (directory / 'private/gateway.token').read_text().strip()
        self.anchors = {}
        self.receipts = {}
        self.total = 0
        self.latencies = []

    def start(self, name):
        require(name not in self.children, 'refusing duplicate process')
        if name == 'gateway':
            p = self.public
            args = [self.binaries / 'spider-wallet-gateway', '--listen-port', str(p['gateway_port']),
                    '--read-port', str(p['wallet_ports'][0]), '--submit-port', str(p['tx_ports'][0]),
                    '--token-file', self.directory / 'private/gateway.token',
                    '--db', self.directory / 'private/gateway.sqlite3']
        else:
            args = [self.binaries / 'spider-validator', self.directory / 'private' / f'validator-{name}.json']
        with (self.directory / 'logs' / f'{name}.log').open('ab') as log:
            self.children[name] = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=log,
                                                    stderr=subprocess.STDOUT, close_fds=True)

    def stop(self, name, crash=False):
        child = self.children[name]
        if child.poll() is None:
            child.kill() if crash else child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)
        del self.children[name]

    def close(self):
        # Kill only the exact child handles created by this runner; reap all.
        for child in self.children.values():
            if child.poll() is None:
                child.kill()
        for name in list(self.children):
            self.stop(name)

    def alive(self):
        require(all(c.poll() is None for c in self.children.values()), 'unexpected child exit; inspect private logs')

    def wait(self, action, label):
        end = time.monotonic() + self.timeout
        while time.monotonic() < end:
            self.alive()
            try:
                result = action()
                if result is not None and result is not False:
                    return result
            except (OSError, http.client.HTTPException):
                pass  # Connection startup only; invariant violations are not retried.
            time.sleep(.5)
        raise TimeoutError(label)

    def node_rpc(self, index, path):
        return rpc(self.public['wallet_ports'][index], path)

    def gateway(self, path, body=None, authorized=True):
        return http_call(self.public['gateway_port'], path, self.token if authorized else None, body)

    def checkpoint(self, nodes, minimum=1):
        statuses = [self.node_rpc(i, '/v1/status') for i in nodes]
        for s in statuses:
            require((s.get('chain_id'), s.get('genesis_hash'), s.get('finality'), s.get('real_spd')) ==
                    (CHAIN_ID, self.public['genesis_hash'], 'verified_bft_evidence_research', False), 'wrong research chain')
            require(type(s.get('height')) is int and s['height'] >= 0, 'invalid height')
        h = min(s['height'] for s in statuses)
        if h < minimum:
            return None
        blocks = [self.node_rpc(i, f'/v1/blocks/{h}')['block'] for i in nodes]
        for i, b, status in zip(nodes, blocks, statuses):
            prior = self.node_rpc(i, f'/v1/blocks/{h-1}')['block'] if h > 1 else None
            if prior is not None:
                verify_block(prior, genesis_hash=self.public['genesis_hash'])
            verify_block(b, genesis_hash=self.public['genesis_hash'], preceding=prior)
            require(b['height'] == h, 'wrong checkpoint height')
            if status['height'] == h:
                require(status['state_root'] == b['state_root'] and status['latest_hash'] == b['hash'], 'tip mismatch')
        require(len({(b['hash'], b['state_root']) for b in blocks}) == 1, 'common-height divergence')
        old = self.anchors.setdefault(h, blocks[0]['hash'])
        require(old == blocks[0]['hash'], 'previously observed checkpoint changed')
        return h

    def receipt(self, txid, nodes):
        rows = [self.node_rpc(i, f'/v1/transactions/{txid}/status') for i in nodes]
        result = common_receipt(rows, txid)
        if result:
            h = result['height']
            for i in nodes:
                b = self.node_rpc(i, f'/v1/blocks/{h}')['block']
                verify_block(b, genesis_hash=self.public['genesis_hash'])
                require(b['height'] == h and b['hash'] == result['block_hash'] and
                        sum(transaction_id(t) == txid for t in b['transactions']) == 1, 'receipt not included exactly once')
            old = self.receipts.setdefault(txid, (h, result['block_hash']))
            require(old == (h, result['block_hash']), 'receipt changed after recovery')
        return result

    def balance(self, nodes):
        for i in nodes:
            row = self.node_rpc(i, f'/v1/accounts/{self.public["recipient_address"]}')
            require(row['balances'].get('SPD', 0) == self.total, 'recipient balance mismatch (loss or duplicate)')

    def submit(self, signed, accepted=202):
        txid = transaction_id(signed)
        code, value = self.gateway('/v1/transactions', signed)
        require(code == accepted and value.get('id') == txid and value.get('finalized') is not True,
                'unexpected submission acknowledgement')
        if accepted == 202:
            require(value.get('status') == 'queued_locally_not_finalized' and value.get('real_spd') is False, 'incorrect ingress scope')
        return txid

    def transfer(self, nodes=ALL):
        signed = sign_test_transfer(self.directory, amount=1000)
        start = time.monotonic()
        txid = self.submit(signed)
        self.wait(lambda: self.receipt(txid, nodes), 'transfer not finalized (UNKNOWN)')
        self.total += 1000
        self.balance(nodes)
        self.latencies.append(time.monotonic() - start)
        return txid

    def queue_has(self, txid):
        db = self.directory / 'private/gateway.sqlite3'
        with closing(sqlite3.connect(db.as_uri() + '?mode=ro', uri=True, timeout=3)) as conn:
            row = conn.execute('SELECT body FROM signed_pending WHERE id=?', (txid,)).fetchone()
        return row is not None and transaction_id(json.loads(row[0])) == txid

    def load_batch(self):
        def read(_):
            start = time.monotonic()
            code, value = self.gateway('/v1/status')
            require(code == 200 and value.get('chain_id') == CHAIN_ID and
                    value.get('genesis_hash') == self.public['genesis_hash'] and value.get('real_spd') is False,
                    'authenticated read failed during load')
            return time.monotonic() - start
        with ThreadPoolExecutor(max_workers=4) as pool:
            return list(pool.map(read, range(4)))


def run(directory, binaries, base, timeout, soak_seconds):
    directory = assert_instance_dir(directory)
    require(not directory.exists(), 'new instance required; never overwrite')
    binaries = binaries.resolve()
    for name in ('spider-ops', 'spider-validator', 'spider-wallet-gateway'):
        require(os.access(binaries / name, os.X_OK) and (binaries / name).is_file(), 'missing compiled ' + name)
    require(directory.parent.is_dir(), 'create parent directory first')
    require(1024 <= base <= 65490 and 15 <= timeout <= 600 and 30 <= soak_seconds <= 86400, 'invalid limits')
    for offset in (0, 1, 2, 3, 10, 11, 12, 13, 20, 21, 22, 23, 40):
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', base + offset))
    # Native initialization, independently check the generated network and keys.
    subprocess.run([binaries / 'spider-ops', 'init', directory, str(base)], check=True,
                   stdout=subprocess.DEVNULL, timeout=30)
    public = check_instance(directory)
    report = {'schema': 1, 'scope': 'four local Rust processes; research only; test assets',
              'independent_security_audit': False, 'pass': False, 'stages': [], 'requested_soak_s': soak_seconds}
    lock = os.open(directory / 'private/supervisor.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    lab = Lab(directory, binaries, public, timeout)
    def stage(name, **data):
        report['stages'].append({'step': name, 'pass': True, **data})
        print('PASS', name, flush=True)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for i in (*ALL, 'gateway'):
            lab.start(i)
        lab.wait(lambda: lab.checkpoint(ALL, 2), 'initial consensus unavailable')
        lab.wait(lambda: lab.gateway('/v1/status')[0] == 200, 'gateway unavailable')
        require(lab.gateway('/v1/status', authorized=False)[0] == 401, 'unauthorized read accepted')
        bad = sign_test_transfer(directory, amount=1000)
        bad['payload']['amount'] += 1
        require(lab.gateway('/v1/transactions', bad)[0] == 400, 'tampered signature accepted')
        first = lab.transfer()
        stage('authenticated-transfer-and-negative-controls')
        lab.stop(3, crash=True)
        second = lab.transfer((0, 1, 2))
        lab.start(3)
        lab.wait(lambda: lab.receipt(second, ALL), 'single crashed validator did not catch up')
        lab.balance(ALL)
        stage('one-validator-crash-and-catchup')
        # Two of four are below >2/3 quorum. Submit a NEW transaction only after both stop.
        lab.stop(2, crash=True)
        lab.stop(3, crash=True)
        blocked = lab.submit(sign_test_transfer(directory, amount=1000))
        until = time.monotonic() + 12
        while time.monotonic() < until:
            lab.alive()
            for i in (0, 1):
                r = lab.node_rpc(i, f'/v1/transactions/{blocked}/status')
                require(r.get('id') == blocked and r.get('chain_id') == CHAIN_ID and
                        r.get('finalized') is False, 'new transfer finalized without quorum or invalid response')
            time.sleep(.5)
        stage('no-new-test-transfer-finality-with-two-offline', observation_s=12)
        for i in (2, 3):
            lab.start(i)
        lab.wait(lambda: lab.receipt(blocked, ALL), 'quorum restoration failed')
        lab.total += 1000
        lab.balance(ALL)
        stage('quorum-restored')
        # Submit while all validators offline, crash gateway, confirm durable row BEFORE restart.
        pending = sign_test_transfer(directory, amount=1000)
        for i in ALL:
            lab.stop(i, crash=True)
        queued = lab.submit(pending, accepted=503)
        lab.stop('gateway', crash=True)
        require(lab.queue_has(queued), 'signed transaction lost in SQLite after crash')
        for i in (*ALL, 'gateway'):
            lab.start(i)
        lab.wait(lambda: lab.receipt(queued, ALL), 'durable queue did not replay')
        lab.total += 1000
        lab.balance(ALL)
        lab.wait(lambda: not lab.queue_has(queued), 'finalized queue row not cleared')
        for txid in (first, second, blocked):
            require(lab.receipt(txid, ALL), 'historical receipt lost after restart')
        stage('all-validator-and-gateway-crash-durable-replay')
        # The native gateway limits GET to 120/min and POST to 20/min.
        # 4 concurrent reads every >=5s plus a serial transfer every >=10s.
        start = time.monotonic()
        reads = []
        next_tx = start + 10
        while time.monotonic() - start < soak_seconds:
            tick = time.monotonic()
            lab.alive()
            reads.extend(lab.load_batch())
            require(lab.checkpoint(ALL), 'missing common checkpoint during soak')
            if tick >= next_tx:
                lab.transfer()
                next_tx = time.monotonic() + 10
            time.sleep(max(0, min(5 - (time.monotonic() - tick), soak_seconds - (time.monotonic() - start))))
        # Final transfer requires ongoing progress, then compare historical receipts.
        lab.transfer()
        for txid in list(lab.receipts):
            require(lab.receipt(txid, ALL), 'historical receipt disappeared')
        lab.balance(ALL)
        for h, expected in lab.anchors.items():
            for i in ALL:
                block = lab.node_rpc(i, f'/v1/blocks/{h}')['block']
                verify_block(block, genesis_hash=public['genesis_hash'])
                require(block['height'] == h and block['hash'] == expected, 'historical checkpoint changed')
        stage('bounded-load-and-soak', elapsed_s=round(time.monotonic()-start, 3), reads=len(reads),
              read_p95_s=percentile(reads,.95), serial_transfer_p95_s=percentile(lab.latencies,.95),
              timed_serial_transfers=len(lab.latencies), observed_finalized_transfers=len(lab.receipts))
        lab.close()
        report['pass'] = True
    finally:
        try:
            lab.close()
        finally:
            os.close(lock)
            with (directory / 'reliability.json').open('x') as out:
                json.dump(report, out, indent=2)
                out.write('\n')
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--directory', required=True, type=Path)
    p.add_argument('--binaries', type=Path, default=ROOT / 'target/release')
    p.add_argument('--base-port', type=int, default=31600)
    p.add_argument('--timeout', type=int, default=150)
    p.add_argument('--soak-seconds', type=int, default=300)
    a = p.parse_args()
    if not (1024 <= a.base_port <= 65490 and 15 <= a.timeout <= 600 and 30 <= a.soak_seconds <= 86400):
        p.error('invalid port, timeout (15..600) or soak (30..86400 seconds)')
    os.umask(0o077)
    def interrupt(_sig, _frame):
        raise KeyboardInterrupt()
    signal.signal(signal.SIGTERM, interrupt)
    result = run(a.directory, a.binaries, a.base_port, a.timeout, a.soak_seconds)
    require(result['pass'], 'NO GO')
    print('PASS LOCAL RELIABILITY ONLY — NOT MAINNET')


if __name__ == '__main__':
    main()
