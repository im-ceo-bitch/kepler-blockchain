#!/usr/bin/env python3
"""Operator-only publication of a signed Messenger device record.
Checks signature, domain and expiry, NOT blockchain enrollment/finality.
Use only after independent verification of current device enrollment.
The iOS Light Node must still verify enrollment and the signed binding.
"""
import argparse
import json
import os
from pathlib import Path
import re
import tempfile
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

CHAIN = 'spider-names-devnet-1'
SUITE = 'signal-pqxdh-ratchet-v1'
LIMIT = 16 * 1024


def hexstr(v, n):
    return isinstance(v, str) and re.fullmatch('[0-9a-f]{%d}' % n, v) is not None


def unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError('duplicate field')
        result[k] = v
    return result


def validate(raw, genesis, now):
    if not 0 < len(raw) <= LIMIT or not hexstr(genesis, 64):
        raise ValueError('invalid input')
    obj = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(obj, dict) or set(obj) != {'version','signed','addresses'} or type(obj['version']) is not int or obj['version'] != 1:
        raise ValueError('invalid directory record')
    signed = obj['signed']
    if not isinstance(signed, dict) or set(signed) != {'binding','signature'} or not hexstr(signed['signature'], 128):
        raise ValueError('invalid signature envelope')
    b = signed['binding']
    fields = ['chain_id','genesis_hash','identity_id','device_key','transport_public_key','signal_identity','suite']
    if not isinstance(b, dict) or set(b) != set(fields + ['issued_ms','expires_ms']):
        raise ValueError('invalid binding')
    if b['chain_id'] != CHAIN or b['genesis_hash'] != genesis or b['suite'] != SUITE:
        raise ValueError('wrong network or suite')
    for k in ('identity_id','device_key','transport_public_key'):
        if not hexstr(b[k],64) or b[k] in ('00'*32, '01'+'00'*31):
            raise ValueError('invalid public key')
    if b['transport_public_key'] in (b['identity_id'],b['device_key']):
        raise ValueError('transport key must be separate')
    if not hexstr(b['signal_identity'],66) or not b['signal_identity'].startswith('05') or b['signal_identity'][2:] == '00'*32:
        raise ValueError('invalid signal key')
    i,e = b['issued_ms'],b['expires_ms']
    if type(i) is not int or type(e) is not int or not 0 <= i <= now < e < 2**64 or e-i > 86400000:
        raise ValueError('expired or invalid binding')
    addresses = obj['addresses']
    if not isinstance(addresses,list) or len(addresses)>16 or any(not isinstance(a,str) or not re.fullmatch(r'/[!-~]{1,511}',a) for a in addresses) or len(set(addresses))!=len(addresses):
        raise ValueError('invalid address hints')
    message = b'SPYDER-COMM-BINDING-V1\0'
    for k in fields:
        v = b[k].encode('ascii'); message += len(v).to_bytes(2,'big')+v
    message += i.to_bytes(8,'big')+e.to_bytes(8,'big')
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(b['device_key'])).verify(bytes.fromhex(signed['signature']),message)
    return obj


def publish(root, obj, expected_identity):
    if obj['signed']['binding']['identity_id'] != expected_identity or not hexstr(expected_identity,64):
        raise ValueError('operator identity mismatch')
    if not root.is_absolute() or '..' in root.parts or not root.is_dir():
        raise ValueError('existing absolute directory root required')
    folder = root / 'v1/messenger/devices'
    if any(p.is_symlink() for p in (folder,*folder.parents)):
        raise ValueError('symlink directory forbidden')
    folder.mkdir(parents=True,exist_ok=True,mode=0o755)
    path = folder / expected_identity
    if path.is_symlink():
        raise ValueError('symlink record forbidden')
    if path.exists():
        if not path.is_file() or path.stat().st_size > LIMIT:
            raise ValueError('invalid existing record')
        old = json.loads(path.read_bytes())['signed']['binding']
        if old['device_key'] == obj['signed']['binding']['device_key'] and old['issued_ms'] >= obj['signed']['binding']['issued_ms']:
            raise ValueError('stale replacement')
    # The directory is operator-owned; do not grant write permission to nginx or clients.
    data = json.dumps(obj,separators=(',',':')).encode()
    if len(data)>LIMIT:
        raise ValueError('record too large')
    fd,tmp = tempfile.mkstemp(prefix='.binding-',dir=folder)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(data); f.flush(); os.fsync(f.fileno()); os.fchmod(f.fileno(),0o644)
        os.replace(tmp,path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root',type=Path,required=True)
    p.add_argument('--record',type=Path,required=True)
    p.add_argument('--genesis',required=True)
    p.add_argument('--identity',required=True)
    p.add_argument('--enrollment-reviewed',action='store_true',required=True,help='Operator has independently checked current certified enrollment; not verified by this script')
    a=p.parse_args()
    try:
        if not a.record.is_file() or a.record.stat().st_size>LIMIT:
            raise ValueError('invalid record file')
        obj=validate(a.record.read_bytes(),a.genesis,int(time.time()*1000))
        publish(a.root,obj,a.identity)
        print('Signed record published. Client must verify finality and device enrollment; no live proof checked by this tool.')
    except (ValueError,TypeError,KeyError,OSError,InvalidSignature):
        p.exit(1,'BLOCKED: invalid signed record or publication path\n')

if __name__=='__main__':main()
