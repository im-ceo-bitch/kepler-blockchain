#!/usr/bin/env python3
"""Read-only offline M-01 rehearsal verification. Never authorizes live SPD.

Run on a trusted offline workstation. The operator must obtain the verifier SHA
and checkpoint SHA independently, not from the candidate/history supplier.
The binary is trusted local code; this is not a sandbox for untrusted executables.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

import monetary_policy as policy
from private_spd import verify
from monetary_replay_oracle import describe
from monetary_engine import snapshot

JSON_CAP = 2 * 1024 * 1024
BINARY_CAP = 128 * 1024 * 1024
HEX = re.compile(r'[0-9a-f]{64}')
ATOMIC = re.compile(r'0|[1-9][0-9]{0,19}')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_regular(path, cap):
    # POSIX offline operator tool: reject final symlinks, devices and FIFOs.
    # Parent directories must be owned/controlled by the trusted operator.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        meta = os.fstat(stream.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_size > cap:
            raise ValueError('unsafe or oversized input')
        data = stream.read(cap + 1)
        if len(data) > cap:
            raise ValueError('oversized input')
        return data


def parse(data):
    def unique(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError('duplicate JSON field')
            obj[key] = value
        return obj
    def invalid_constant(value):
        raise ValueError('non-finite JSON number')
    return json.loads(data.decode('utf8'), object_pairs_hook=unique,
                      parse_constant=invalid_constant)


def pin_digest(data, expected):
    if not isinstance(expected, str) or not HEX.fullmatch(expected) or digest(data) != expected:
        raise ValueError('independent SHA-256 pin mismatch')


def validate_checkpoint(pin, candidate, records, bound):
    if type(bound) is not int or not candidate['spec']['timestamp_ms'] <= bound <= 2**64-1:
        raise ValueError('invalid trusted time bound')
    if not isinstance(pin, dict) or set(pin) != {'chain_id', 'genesis_hash', 'height', 'tip', 'state_root'}:
        raise ValueError('bad checkpoint shape')
    if not isinstance(records, list) or len(records) > 1024 or type(pin['height']) is not int or pin['height'] != len(records):
        raise ValueError('history length differs from checkpoint')
    domain = describe(candidate)
    if pin['chain_id'] != domain['chain_id'] or pin['genesis_hash'] != domain['genesis_hash']:
        raise ValueError('checkpoint network mismatch')
    if any(not isinstance(pin[k], str) or not HEX.fullmatch(pin[k]) for k in ('tip','state_root','genesis_hash')):
        raise ValueError('bad checkpoint hash')
    if records:
        block = records[-1]['proposal']['block']
        if block['hash'] != pin['tip'] or block['state_root'] != pin['state_root'] or block['height'] != pin['height']:
            raise ValueError('history tip differs from checkpoint')
        stamp = block['timestamp_ms']
    else:
        if pin['tip'] != domain['genesis_hash'] or pin['state_root'] != domain['state_root']:
            raise ValueError('invalid genesis checkpoint')
        stamp = candidate['spec']['timestamp_ms']
    if type(stamp) is not int or not candidate['spec']['timestamp_ms'] <= stamp <= bound:
        raise ValueError('invalid final timestamp')
    return snapshot(stamp - candidate['spec']['timestamp_ms'])


def check_native(output, pin, expected):
    # Native checker emits a human-readable verification line, then exact JSON.
    lines = output.splitlines()
    if len(lines) != 2 or not lines[0].startswith(b'OFFLINE_CANDIDATE_VERIFIED '):
        raise ValueError('unexpected native verifier output')
    report = parse(lines[1])
    fields = {'status','height','state_root','tip','issued_atomic','reward_pool_atomic','checkpoint','live_issuance_authorized'}
    if not isinstance(report, dict) or set(report) != fields:
        raise ValueError('unexpected native report schema')
    if (report['status'] != 'OFFLINE_REHEARSAL_ONLY' or report['live_issuance_authorized'] is not False
            or type(report['height']) is not int or report['height'] != pin['height']
            or report['tip'] != pin['tip'] or report['state_root'] != pin['state_root']
            or report['checkpoint'] != pin):
        raise ValueError('native replay commitment mismatch')
    for key, value in [('issued_atomic', expected['issued']), ('reward_pool_atomic', expected['reward_pool'])]:
        if not isinstance(report[key], str) or not ATOMIC.fullmatch(report[key]) or int(report[key]) != value:
            raise ValueError('native monetary policy mismatch')
    return report


def preflight(binary, candidate_path, proofs_path, evidence_path, checkpoint_path,
              *, binary_sha256, checkpoint_sha256, trusted_max_ms):
    # Copy exact checked bytes into private staging. No data directories, secrets,
    # production ports, wallet submissions or live signer operations are involved.
    program = read_regular(binary, BINARY_CAP)
    pin_digest(program, binary_sha256)
    inputs = [read_regular(p, JSON_CAP) for p in (candidate_path, proofs_path, evidence_path, checkpoint_path)]
    pin_digest(inputs[-1], checkpoint_sha256)
    candidate, proofs, records, pin = map(parse, inputs)
    if not isinstance(candidate, dict) or candidate.get('status') != policy.STATUS:
        raise ValueError('only M-01 candidates accepted')
    verify(candidate, proofs)
    expected = validate_checkpoint(pin, candidate, records, trusted_max_ms)
    with tempfile.TemporaryDirectory(prefix='spyder-offline-preflight-') as folder:
        base = Path(folder)
        native = base / 'spider-issuance-check'
        native.write_bytes(program)
        native.chmod(0o700)
        paths = [base / n for n in ('candidate.json','proofs.json','evidence.json','checkpoint.json')]
        for path, raw in zip(paths, inputs):
            path.write_bytes(raw)
            path.chmod(0o600)
        result = subprocess.run([str(native), str(paths[0]), str(paths[1]), str(paths[2]),
                                 str(trusted_max_ms), str(paths[3])], cwd=base,
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
                                env={'PATH': '/usr/bin:/bin', 'LANG': 'C'}, check=False)
        if result.returncode != 0 or len(result.stdout) > JSON_CAP or len(result.stderr) > JSON_CAP:
            raise ValueError('native replay failed')
        report = check_native(result.stdout, pin, expected)
    return dict(schema=1, status='OFFLINE_REHEARSAL_VERIFIED', live_issuance_authorized=False,
                checkpoint=pin, verifier_sha256=binary_sha256, checkpoint_sha256=checkpoint_sha256,
                candidate_sha256=digest(inputs[0]), proofs_sha256=digest(inputs[1]),
                evidence_sha256=digest(inputs[2]), trusted_max_ms=trusted_max_ms,
                issued_atomic=report['issued_atomic'], reward_pool_atomic=report['reward_pool_atomic'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('binary','candidate','proofs','evidence','checkpoint'):
        parser.add_argument('--'+name, required=True, type=Path)
    parser.add_argument('--binary-sha256', required=True)
    parser.add_argument('--checkpoint-sha256', required=True)
    parser.add_argument('--trusted-max-ms', required=True, type=int)
    a = parser.parse_args()
    try:
        report = preflight(a.binary, a.candidate, a.proofs, a.evidence, a.checkpoint,
                           binary_sha256=a.binary_sha256, checkpoint_sha256=a.checkpoint_sha256,
                           trusted_max_ms=a.trusted_max_ms)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError,
            subprocess.SubprocessError) as exc:
        parser.exit(1, f'BLOCKED: {type(exc).__name__}: offline verification failed\n')
    print(json.dumps(report, sort_keys=True))


if __name__ == '__main__':
    main()
