#!/usr/bin/env python3
"""Independent Python fixtures for recovery/auth/commitment; not Rust execution."""
import hashlib
import struct
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.exceptions import InvalidSignature

def field(b):
    return struct.pack('>I', len(b)) + b

def u64(n):
    return struct.pack('>Q', n)

def pub(k):
    return k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

def sha(b):
    return hashlib.sha256(b).hexdigest().encode()

def reject(k, sig, msg):
    try:
        k.public_key().verify(sig, msg)
    except InvalidSignature:
        return
    raise AssertionError('changed message accepted')

root, controller, replacement, device = [Ed25519PrivateKey.from_private_bytes(bytes([n])*32) for n in (1,2,3,4)]
chain = b'spider-identity-devnet-1'
genesis = bytes.fromhex('ab'*32)
# RecoveryReset code 5, stable identity root, fresh-controller proof.
recovery = (b'SPIDER/IDENTITY/OP/V1\0'+b'\x01'+field(chain)+genesis+pub(root)+u64(2)+u64(3)+u64(10)+pub(root)+b'\x05'+pub(replacement))
proof = b'SPIDER/IDENTITY/KEY-PROOF/V1\0'+field(recovery)
sig = root.sign(recovery); poss = replacement.sign(proof)
root.public_key().verify(sig,recovery); replacement.public_key().verify(poss,proof)
reject(root,sig,recovery[:-1]+bytes([recovery[-1]^1])); reject(replacement,poss,recovery)
opid = sha(b'SPIDER/IDENTITY/OP-ID/V1\0'+field(recovery)+sig+b'\x01'+poss)
ops = sha(b'SPIDER/IDENTITY/BLOCK-OPS/V1\0'+u64(1)+field(opid))
empty = sha(b'SPIDER/IDENTITY/BLOCK-OPS/V1\0'+u64(0))
assert ops != empty
# V1 unchanged; V2 commits both roots with independent domain.
header = u64(3)+field(b'ab'*32)+u64(11)+field(b'cd'*32)+field(b'ef'*32)
v1 = sha(b'SPIDER/BLOCK/V1\0'+header)
v2 = sha(b'SPIDER/BLOCK/V2\0'+header+field(ops)+field(b'12'*32))
assert v1 != v2 != sha(b'SPIDER/BLOCK/V2\0'+header+field(empty)+field(b'12'*32))
# Auth proof is independent from operation or payment signature.
challenge = (b'SPIDER/IDENTITY/SESSION/V1\0'+field(chain)+genesis+pub(root)+pub(device)+b'\x03'+field(b'spyder-os')+bytes([7])*32+u64(100)+u64(220)+u64(2))
auth = device.sign(challenge); device.public_key().verify(auth, challenge)
reject(device,auth,challenge.replace(b'spyder-os',b'kelvin-os')); reject(device,auth,recovery)
print('PASS independent RecoveryReset signatures, ordered operations commitment, V1/V2 separation, audience-bound session signature')
print('SCOPE: Python reference only, not Rust execution or validator deployment')
