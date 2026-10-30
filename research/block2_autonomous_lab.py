#!/usr/bin/env python3
"""Spider Block 02, stage 02: independent-process BFT *reference laboratory*.

NOT Spider Chain consensus and NOT wire-compatible with the Rust Phase-2 protocol.
Four OS processes independently verify Ed25519 signatures, emit votes,
collect weighted >2/3 quorums, and create non-finalizing research certificates.
The parent process merely starts/stops peers and checks their results; it does
not instruct any process to prevote or precommit. PUBLIC FIXTURE KEYS ONLY.

Requires 'cryptography' for a well-tested Ed25519 implementation. Test-only;
not imported by the Rust node, wallet, or financial transaction path.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
except ImportError as exc:
    raise SystemExit("Install test-only dependency: python3 -m pip install cryptography") from exc

CHAIN = 'spider-devnet-1'
GENESIS = '74' * 32
HEIGHT = 1
ROUND = 0
BLOCK = hashlib.sha256(b'SPIDER/RESEARCH/BLOCK/ONE').hexdigest()
DOMAIN = b'SPIDER/BLOCK02/REFERENCE/V1\x00'
MAX_WIRE_BYTES = 8192
PEER_DEADLINE = 3.0


def canonical(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def key_for(index: int) -> Ed25519PrivateKey:
    if not 0 <= index < 4:
        raise ValueError('invalid fixture validator')
    return Ed25519PrivateKey.from_private_bytes(bytes([71 + index]) * 32)


def public_keys() -> list[str]:
    return [key_for(i).public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw).hex() for i in range(4)]


PUBLIC_KEYS = public_keys()
SET_HASH = hashlib.sha256(canonical({'chain': CHAIN, 'genesis': GENESIS, 'validators': PUBLIC_KEYS})).hexdigest()


def signed(index: int, step: str, block: str) -> dict[str, Any]:
    payload = {'chain': CHAIN, 'genesis': GENESIS, 'set_hash': SET_HASH,
               'height': HEIGHT, 'round': ROUND, 'step': step,
               'block': block, 'signer': index}
    signature = key_for(index).sign(DOMAIN + canonical(payload)).hex()
    return {'payload': payload, 'signature': signature}


def verify(envelope: Any) -> tuple[str, int, str]:
    if not isinstance(envelope, dict) or set(envelope) != {'payload', 'signature'}:
        raise ValueError('bad envelope fields')
    payload, signature = envelope['payload'], envelope['signature']
    if not isinstance(payload, dict) or set(payload) != {
        'chain', 'genesis', 'set_hash', 'height', 'round', 'step', 'block', 'signer'
    }:
        raise ValueError('invalid payload schema')
    index = payload['signer']
    if type(index) is not int or index not in range(4):
        raise ValueError('unknown validator')
    if (payload['chain'], payload['genesis'], payload['set_hash'],
        payload['height'], payload['round']) != (CHAIN, GENESIS, SET_HASH, HEIGHT, ROUND):
        raise ValueError('wrong network or round')
    step, block = payload['step'], payload['block']
    if step not in ('proposal', 'prevote', 'precommit') or block != BLOCK:
        raise ValueError('unknown step or block')
    if step == 'proposal' and index != 0:
        raise ValueError('wrong proposer')
    if not isinstance(signature, str) or len(signature) != 128 or signature != signature.lower():
        raise ValueError('bad signature encoding')
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(PUBLIC_KEYS[index])).verify(
            bytes.fromhex(signature), DOMAIN + canonical(payload))
    except (InvalidSignature, ValueError) as exc:
        raise ValueError('invalid signature') from exc
    return step, index, block


def unique_quorum(items: dict[int, dict[str, Any]]) -> bool:
    return sum(1 for item in items.values() if verify(item)) * 3 > 4 * 2


def write_json_atomic(path: Path, value: dict[str, Any]) -> None:
    temporary = path.with_suffix('.tmp')
    with temporary.open('x', encoding='utf-8') as output:
        json.dump(value, output, sort_keys=True)
        output.flush()
        os.fsync(output.fileno())
    os.replace(temporary, path)
    directory_fd = os.open(str(path.parent), os.O_RDONLY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


class Validator:
    def __init__(self, index: int, ports: list[int], work: Path):
        self.index, self.ports, self.work = index, ports, work
        self.inbox: dict[str, dict[int, dict[str, Any]]] = {
            'proposal': {}, 'prevote': {}, 'precommit': {}}
        self.rejections = 0
        self.outcome = 'no_quorum'
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(('127.0.0.1', ports[index]))
        self.listener.listen(32)
        self.listener.settimeout(.06)
        work.mkdir(parents=True, exist_ok=True)

    def sign_once(self, step: str) -> dict[str, Any]:
        # Signing record persisted before a signature is used on the network.
        # This model is single-owner, loopback-only and not suitable as a real key vault.
        path = self.work / f'{step}.json'
        message = signed(self.index, step, BLOCK)
        if path.exists():
            old = json.loads(path.read_text(encoding='utf-8'))
            if old != message:
                raise ValueError('equivocation attempt: journal conflict')
        else:
            write_json_atomic(path, message)
        return message

    def deliver(self, envelope: dict[str, Any]) -> None:
        blob = canonical(envelope)
        if len(blob) > MAX_WIRE_BYTES:
            raise ValueError('oversized message')
        for index, port in enumerate(self.ports):
            if index == self.index:
                self.accept(envelope)
                continue
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=.14) as stream:
                    stream.settimeout(.14)
                    stream.sendall(len(blob).to_bytes(4, 'big') + blob)
            except (ConnectionError, OSError, TimeoutError):
                # Offline validator. Liveness is not assumed in a partition.
                pass

    def accept(self, envelope: dict[str, Any]) -> None:
        try:
            step, signer, _ = verify(envelope)
            prior = self.inbox[step].get(signer)
            if prior is not None:
                if prior != envelope:
                    raise ValueError('conflicting vote')
                return
            self.inbox[step][signer] = envelope
        except (ValueError, TypeError, KeyError):
            self.rejections += 1

    def progress(self) -> None:
        if 0 not in self.inbox['proposal']:
            return
        if self.index not in self.inbox['prevote']:
            self.deliver(self.sign_once('prevote'))
        if unique_quorum(self.inbox['prevote']) and self.index not in self.inbox['precommit']:
            self.deliver(self.sign_once('precommit'))
        if unique_quorum(self.inbox['precommit']):
            self.outcome = 'research_certificate_only'

    def read_one(self) -> None:
        try:
            stream, remote = self.listener.accept()
        except socket.timeout:
            return
        with stream:
            if remote[0] != '127.0.0.1':
                self.rejections += 1
                return
            stream.settimeout(.25)
            try:
                length = int.from_bytes(recv_exact(stream, 4), 'big')
                if length <= 0 or length > MAX_WIRE_BYTES:
                    raise ValueError('frame length out of range')
                value = json.loads(recv_exact(stream, length))
                self.accept(value)
            except (OSError, ValueError, UnicodeDecodeError, json.JSONDecodeError):
                self.rejections += 1

    def run(self, start: Path, result: Path) -> None:
        (self.work / 'ready').write_text('ready', encoding='ascii')
        try:
            deadline = time.monotonic() + 10
            while not start.exists() and time.monotonic() < deadline:
                time.sleep(.015)
            if not start.exists():
                raise RuntimeError('test start barrier timed out')
            if self.index == 0:
                self.deliver(self.sign_once('proposal'))
            until = time.monotonic() + PEER_DEADLINE
            while time.monotonic() < until and self.outcome == 'no_quorum':
                self.read_one()
                self.progress()
            result_data = {'validator': self.index, 'outcome': self.outcome,
                           'rejections': self.rejections,
                           'counts': {k: len(v) for k, v in self.inbox.items()},
                           'prevote': list(self.inbox['prevote'].values()),
                           'precommit': list(self.inbox['precommit'].values()),
                           'ledger_committed': False}
            write_json_atomic(result, result_data)
        finally:
            self.listener.close()


def recv_exact(stream: socket.socket, n: int) -> bytes:
    chunks = []
    while n:
        chunk = stream.recv(n)
        if not chunk:
            raise ValueError('truncated frame')
        chunks.append(chunk)
        n -= len(chunk)
    return b''.join(chunks)


def free_ports(n: int) -> list[int]:
    ports = []
    sockets = []
    try:
        for _ in range(n):
            sock = socket.socket()
            sock.bind(('127.0.0.1', 0))
            sockets.append(sock)
            ports.append(sock.getsockname()[1])
    finally:
        for sock in sockets:
            sock.close()
    return ports


def inject_bad_signature(port: int) -> None:
    message = signed(2, 'prevote', BLOCK)
    message['signature'] = '0' * 128
    blob = canonical(message)
    for _ in range(20):
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=.2) as stream:
                stream.sendall(len(blob).to_bytes(4, 'big') + blob)
                return
        except (ConnectionError, OSError):
            time.sleep(.015)
    raise AssertionError('could not inject invalid signature into ready receiver')


def trial(online: list[int], *, inject_bad: bool = False) -> dict[int, dict[str, Any]]:
    root = Path(tempfile.mkdtemp(prefix='spider-bft-reference-'))
    import shutil
    processes: list[subprocess.Popen[bytes]] = []
    try:
        ports = free_ports(4)
        start = root / 'start'
        config = root / 'config.json'
        config.write_text(json.dumps({'ports': ports, 'start': str(start)}), encoding='utf-8')
        for index in online:
            proc = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), '--peer',
                                     str(index), str(config), str(root)],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            processes.append(proc)
        end = time.monotonic() + 8
        while time.monotonic() < end and any(not (root / f'v{i}' / 'ready').exists() for i in online):
            if any(proc.poll() is not None for proc in processes):
                raise AssertionError('validator exited before startup')
            time.sleep(.015)
        assert all((root / f'v{i}' / 'ready').exists() for i in online), 'validator did not bind TCP port'
        if inject_bad:
            inject_bad_signature(ports[0])
        start.touch()
        for proc in processes:
            _, stderr = proc.communicate(timeout=10)
            if proc.returncode != 0:
                raise AssertionError(f'validator failed: {stderr.decode(errors="replace")}')
        results = {i: json.loads((root / f'v{i}.result.json').read_text()) for i in online}
        return results
    finally:
        for proc in processes:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
        shutil.rmtree(root, ignore_errors=True)


def assert_trial(online: list[int], expect_certificate: bool, *, inject_bad: bool = False) -> None:
    results = trial(online, inject_bad=inject_bad)
    for node in results.values():
        if expect_certificate:
            assert node['outcome'] == 'research_certificate_only', node
            assert node['counts']['prevote'] >= 3, node
            assert node['counts']['precommit'] >= 3, node
            for phase in ('prevote', 'precommit'):
                distinct = {}
                for envelope in node[phase]:
                    step, signer, _ = verify(envelope)
                    assert step == phase
                    assert signer not in distinct
                    distinct[signer] = envelope
                assert unique_quorum(distinct)
        else:
            assert node['outcome'] == 'no_quorum', node
        assert not node['ledger_committed']
    if inject_bad:
        assert results[0]['rejections'] >= 1, results[0]


def selftest() -> None:
    assert_trial([0, 1, 2, 3], True)
    print('PASS: four independent automatic validators collect 2 signed quorums')
    assert_trial([0, 1, 2], True)
    print('PASS: one offline validator still permits a research quorum')
    assert_trial([0, 1], False)
    print('PASS: two online validators cannot reach a quorum')
    assert_trial([0, 1, 2, 3], True, inject_bad=True)
    print('PASS: invalid signature is rejected without preventing progress')
    vote = signed(1, 'prevote', BLOCK)
    verify(vote)
    for mutate in ('chain', 'genesis', 'round', 'block'):
        forged = json.loads(json.dumps(vote))
        forged['payload'][mutate] = 'evil' if isinstance(forged['payload'][mutate], str) else 1
        try:
            verify(forged)
            raise AssertionError(f'forged {mutate} accepted')
        except ValueError:
            pass
    print('PASS: changed network, round and candidate commitments rejected')
    with tempfile.TemporaryDirectory(prefix='spider-signing-replay-') as temp:
        work = Path(temp) / 'signer'
        v = Validator(0, free_ports(4), work)
        first = v.sign_once('prevote')
        v.listener.close()
        # Reopening the same research signing directory must reproduce the
        # same message without inventing a second, incompatible signature.
        v2 = Validator(0, free_ports(4), work)
        assert v2.sign_once('prevote') == first
        v2.listener.close()
        journal = work / 'prevote.json'
        corrupted = json.loads(journal.read_text(encoding='utf-8'))
        corrupted['payload']['block'] = 'ab' * 32
        journal.write_text(json.dumps(corrupted), encoding='utf-8')
        v3 = Validator(0, free_ports(4), work)
        try:
            v3.sign_once('prevote')
            raise AssertionError('corrupt journal was silently accepted')
        except ValueError:
            pass
        finally:
            v3.listener.close()
    print('PASS: signing journal replay and corruption detection')
    print('RESEARCH ONLY: distinct processes, Ed25519, TCP, no Rust node finality')


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--selftest', action='store_true')
    parser.add_argument('--peer', type=int)
    parser.add_argument('args', nargs='*')
    args = parser.parse_args()
    if args.peer is not None:
        if len(args.args) != 2:
            parser.error('--peer requires CONFIG_JSON and WORK_DIR')
        cfg = json.loads(Path(args.args[0]).read_text())
        root = Path(args.args[1])
        index = args.peer
        Validator(index, cfg['ports'], root / f'v{index}').run(
            Path(cfg['start']), root / f'v{index}.result.json')
    elif args.selftest:
        selftest()
    else:
        parser.error('use --selftest to run reference network scenarios')


if __name__ == '__main__':
    main()
