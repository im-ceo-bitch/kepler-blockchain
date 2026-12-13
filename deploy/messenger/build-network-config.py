#!/usr/bin/env python3
"""Create a public Messenger config from an independently verified deployed validator manifest.
Run locally on a trusted machine. Never send private validator configs to third parties.
This checks the application schema and commitment, not deployment, availability or trust.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

CHAIN = 'spider-names-devnet-1'

def hex32(v):
    return isinstance(v, str) and re.fullmatch(r'[0-9a-f]{64}', v) is not None

def text(v):
    b = v.encode('utf-8')
    return struct.pack('>I', len(b)) + b

def build(source, args):
    v = source.get('validators', source)
    if v.get('chain_id') != CHAIN:
        raise ValueError('Wrong network: Messenger currently requires spider-names-devnet-1')
    g = v.get('genesis_hash')
    if not hex32(g):
        raise ValueError('Invalid genesis hash')
    for name, expected in [('chain_id', CHAIN), ('genesis_hash', g)]:
        if name in source and source[name] != expected:
            raise ValueError('Manifest domain mismatch')
    raw = v.get('members')
    if not isinstance(raw, list) or not 1 <= len(raw) <= 128:
        raise ValueError('Invalid members')
    members = []
    for m in raw:
        if not isinstance(m, dict) or not hex32(m.get('public_key')) or type(m.get('power')) is not int or not 0 < m['power'] < 2**64:
            raise ValueError('Invalid public validator record')
        members.append({'public_key': m['public_key'], 'power': m['power']})
    members.sort(key=lambda m:m['public_key'])
    if len({m['public_key'] for m in members}) != len(members) or sum(m['power'] for m in members) >= 2**64:
        raise ValueError('Duplicate keys or excessive total power')
    payload = b'SPIDER/BFT/VALIDATORS/V1\0' + text(CHAIN) + text(g) + struct.pack('>Q', len(members))
    for m in members:
        payload += text(m['public_key']) + struct.pack('>Q',m['power'])
    digest = hashlib.sha256(payload).hexdigest()
    if args.expected_set_hash != digest or ('validator_set_hash' in source and source['validator_set_hash'] != digest):
        raise ValueError('Validator commitment mismatch against reviewed pin')
    return {'version': 1, 'anchor': {'chain_id':CHAIN,'genesis_hash':g,'validator_set_hash':digest},
            'validators': {'chain_id':CHAIN,'genesis_hash':g,'members':members},
            'proof_origins':args.proof, 'directory_origins':args.directory,
            'identity_submit_origin':args.submit, 'relay_addresses':args.relay,
            'listen_addresses':args.listen, 'max_age_ms':args.max_age_ms,
            'max_future_ms':args.max_future_ms, 'minimum_height':0}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--manifest',required=True,type=Path,help='Public manifest, or local node config containing validators; only public fields are exported')
    p.add_argument('--expected-set-hash',required=True,help='Independently reviewed deployed validator-set hash')
    p.add_argument('--proof',action='append',required=True)
    p.add_argument('--directory',action='append',required=True)
    p.add_argument('--submit',required=True)
    p.add_argument('--relay',action='append',required=True)
    p.add_argument('--listen',action='append',required=True)
    p.add_argument('--max-age-ms',required=True,type=int)
    p.add_argument('--max-future-ms',required=True,type=int)
    p.add_argument('--app-repo',required=True,type=Path)
    p.add_argument('--output',required=True,type=Path)
    a=p.parse_args()
    try:
        if a.output.exists() or a.output.is_symlink(): raise ValueError('Output already exists')
        if not a.manifest.is_file() or a.manifest.stat().st_size > 1024*1024: raise ValueError('Invalid manifest file')
        source=json.loads(a.manifest.read_bytes())
        if not isinstance(source,dict): raise ValueError('Manifest must be an object')
        result=build(source,a)
        tool=a.app_repo.resolve()/'modules/spyder-communication/tools/build_apple_candidate.py'
        if not tool.is_file(): raise ValueError('Messenger preflight tool not found')
        encoded=json.dumps(result,indent=2)+'\n'
        with tempfile.TemporaryDirectory() as tmp:
            candidate=Path(tmp)/'network.json'; candidate.write_text(encoded)
            subprocess.run([sys.executable,str(tool),'--network-preflight','--network-config',str(candidate)],check=True)
        with a.output.open('x') as f: f.write(encoded)
        print('Public config created. No live network, authorization, or independent trust test performed.')
    except (ValueError,TypeError,KeyError,AttributeError,OSError,subprocess.CalledProcessError) as exc:
        # Do not echo input content or private node configuration.
        print('BLOCKED: configuration could not be generated or validated ('+type(exc).__name__+').',file=sys.stderr)
        return 1
    return 0

if __name__=='__main__': sys.exit(main())
