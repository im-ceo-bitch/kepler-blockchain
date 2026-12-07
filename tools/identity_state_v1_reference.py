#!/usr/bin/env python3
"""Independent public fixture model for Block 02; not an execution of Rust code."""
import argparse
import hashlib
import json
import struct
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from identity_v1_reference import preimage, sized

BASE = Path(__file__).resolve().parents[1]
VECTORS = BASE / 'test-vectors'

def u64(n):
    return struct.pack('>Q', n)

def string(s):
    return sized(s.encode('ascii'))

def root(state, height):
    result = bytearray(b'SPIDER/IDENTITY/STATE/V1\0\1')
    result += string('spider-devnet-1') + string('ab'*32) + u64(height) + u64(len(state))
    for identity, entry in sorted(state.items()):
        result += string(identity) + string(entry['controller']) + u64(entry['sequence']) + u64(entry['registered'])
        result += u64(len(entry['retired']))
        for retired in sorted(entry['retired']):
            result += string(retired)
        result += u64(len(entry['devices']))
        for device, info in sorted(entry['devices'].items()):
            result += string(device) + bytes([{'wallet':1,'kelvin':2,'os':3}[info['role']]]) + u64(info['enrolled'])
            result += b'\0' if info['revoked'] is None else b'\1' + u64(info['revoked'])
    return hashlib.sha256(result).hexdigest()

def generate():
    state = {}
    roots = [root(state, 124)]
    for height, case in enumerate(json.loads((VECTORS/'identity-v1.json').read_text())['cases'], 125):
        envelope = case['envelope']; p = envelope['payload']; op = p['operation']
        identity = p['identity_id']; author = p['author_key']; kind = op['kind']
        assert p['valid_from'] <= height <= p['valid_until']
        message = preimage(p)
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(author)).verify(bytes.fromhex(envelope['signature']), message)
        if envelope['key_proof'] is not None:
            new = op[{'identity_register':'controller_key','device_enroll':'device_key','key_rotation':'new_controller_key'}[kind]]
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(new)).verify(bytes.fromhex(envelope['key_proof']), b'SPIDER/IDENTITY/KEY-PROOF/V1\0'+sized(message))
        if kind == 'identity_register':
            assert identity not in state and p['sequence'] == 0 and author == identity
            state[identity] = dict(controller=op['controller_key'], sequence=1, registered=height, retired=[], devices={})
        else:
            entry = state[identity]
            assert p['sequence'] == entry['sequence']
            assert author in (identity, entry['controller'])
            if kind == 'device_enroll':
                assert op['device_key'] not in entry['devices']
                entry['devices'][op['device_key']] = dict(role=op['role'], enrolled=height, revoked=None)
            elif kind == 'device_revoke':
                device = entry['devices'][op['device_key']]; assert device['revoked'] is None
                device['revoked'] = height
            elif kind == 'key_rotation':
                assert author == identity
                entry['retired'].append(entry['controller']); entry['controller'] = op['new_controller_key']
            entry['sequence'] += 1
        roots.append(root(state, height))
    assert len(set(roots)) == 5
    assert root(state, 129) != roots[-1]
    return {'description':'Independent SHA-256 state commitments; empty anchor then register/enroll/revoke/rotate', 'heights':list(range(124,129)), 'roots':roots}

if __name__ == '__main__':
    parser = argparse.ArgumentParser(); parser.add_argument('--write', action='store_true'); args = parser.parse_args()
    result = generate(); path = VECTORS/'identity-state-v1.json'
    if args.write: path.write_text(json.dumps(result, indent=2)+'\n')
    else: assert result == json.loads(path.read_text())
    print('PASS: 5 independent state commitments; 4 signed envelopes verified; empty height changes root')
