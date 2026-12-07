#!/usr/bin/env python3
"""Independent public fixtures for Identity Block 01. Requires Python cryptography.
All mnemonic and keys here are PUBLIC test fixtures. Never use them in production.
Run from any directory; --write regenerates the checked-in fixture.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.exceptions import InvalidSignature

ROOT = Path(__file__).resolve().parents[1]
VECTOR = ROOT / 'test-vectors/identity-v1.json'
PHRASE = ' '.join(['abandon'] * 23 + ['art'])

def derive(purpose):
    return Ed25519PrivateKey.from_private_bytes(HKDF(algorithm=hashes.SHA256(), length=32,
        salt=b'com.spyder.wallet.root.v1', info=purpose).derive(PHRASE.encode('ascii')))

def public(k):
    return k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()

def sized(b):
    return struct.pack('>I', len(b)) + b

def preimage(p):
    op = p['operation']
    tag, field = {'identity_register': (1, 'controller_key'), 'device_enroll': (2, 'device_key'),
                  'device_revoke': (3, 'device_key'), 'key_rotation': (4, 'new_controller_key')}[op['kind']]
    body = bytes([tag]) + bytes.fromhex(op[field])
    if tag == 2:
        body += bytes([{'wallet':1, 'kelvin':2, 'os':3}[op['role']]])
    return (b'SPIDER/IDENTITY/OP/V1\0' + bytes([p['version']]) + sized(p['chain_id'].encode('ascii'))
            + bytes.fromhex(p['genesis_hash']) + bytes.fromhex(p['identity_id'])
            + struct.pack('>QQQ', p['sequence'], p['valid_from'], p['valid_until'])
            + bytes.fromhex(p['author_key']) + body)

def generate():
    root = derive(b'identity-signing.v1')
    # fixed public fixtures, NOT a proposed production controller derivation
    controller, device, replacement = [Ed25519PrivateKey.from_private_bytes(bytes([n])*32) for n in (42,43,44)]
    assert public(root) == '36a9900ad2acddb5903c2974e3656f042cc524e85b7830e4d8fb006ec19303e1'
    assert len({public(k) for k in [root,controller,device,replacement,derive(b'vault-recovery.v1')]}) == 5
    cases = [
        ('register', root, controller, {'kind':'identity_register','controller_key':public(controller)}),
        ('enroll', controller, device, {'kind':'device_enroll','device_key':public(device),'role':'os'}),
        ('revoke', controller, None, {'kind':'device_revoke','device_key':public(device)}),
        ('rotate', root, replacement, {'kind':'key_rotation','new_controller_key':public(replacement)}),
    ]
    out = {'warning':'Public test-only keys, never use in production', 'wallet_profile':'wallet-root-v1',
           'mnemonic':PHRASE, 'identity_id':public(root), 'controller_key':public(controller), 'cases':[]}
    for sequence,(name,author,proof,op) in enumerate(cases):
        p = dict(version=1,chain_id='spider-devnet-1',genesis_hash='ab'*32,identity_id=public(root),
                 sequence=sequence,valid_from=100,valid_until=150,author_key=public(author),operation=op)
        msg = preimage(p)
        signature = author.sign(msg)
        proof_msg = b'SPIDER/IDENTITY/KEY-PROOF/V1\0' + sized(msg)
        key_proof = proof.sign(proof_msg) if proof else None
        author.public_key().verify(signature,msg)
        if proof:
            proof.public_key().verify(key_proof,proof_msg)
        try:
            author.public_key().verify(signature,msg+b'\0')
            raise AssertionError('mutated payload accepted')
        except InvalidSignature:
            pass
        oid = hashlib.sha256(b'SPIDER/IDENTITY/OP-ID/V1\0'+sized(msg)+signature+
                             (b'\1'+key_proof if key_proof else b'\0')).hexdigest()
        out['cases'].append(dict(name=name,signing_bytes=msg.hex(),key_proof_bytes=proof_msg.hex() if proof else None,
            operation_id=oid,envelope=dict(payload=p,signature=signature.hex(),key_proof=key_proof.hex() if proof else None)))
    return out

if __name__ == '__main__':
    parser=argparse.ArgumentParser(); parser.add_argument('--write',action='store_true'); args=parser.parse_args()
    result=generate()
    if args.write:
        VECTOR.write_text(json.dumps(result,indent=2)+'\n')
    else:
        assert json.loads(VECTOR.read_text()) == result
    print('PASS: Wallet v1 ID and 4 independent signed operation fixtures; mutation rejected for each')
