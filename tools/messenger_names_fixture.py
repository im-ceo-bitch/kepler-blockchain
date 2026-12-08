#!/usr/bin/env python3
"""Independent canonical preimage fixture. Fixed keys are TEST ONLY."""
import hashlib, json, struct, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat

def u(n): return struct.pack('>Q',n)
def st(s):
    b=s.encode();return struct.pack('>I',len(b))+b
def pk(k):return k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
def sk(n):return Ed25519PrivateKey.from_private_bytes(bytes([n])*32)
def sha(b):return hashlib.sha256(b).hexdigest()
chain='spider-names-devnet-1'; genesis='ab'*32
root,controller=sk(1),sk(2); owner=pk(root); ctrl=pk(controller)
def state_root(s):
    b=b'SPIDER/IDENTITY/STATE/NAMES/V1\0'+bytes([1])+st(s['chain_id'])+st(s['genesis_hash'])+u(s['height'])+u(len(s['identities']))
    for id,r in sorted(s['identities'].items()):
        b+=st(id)+st(r['controller_key'])+u(r['next_sequence'])+u(r['registered_at'])+u(len(r['retired_controllers']))
        assert not r['retired_controllers'] and not r['devices'];b+=u(0)
    b+=u(len(s.get('names',{})))
    for label,r in sorted(s.get('names',{}).items()):
        b+=st(label)+st(r['identity_id'])+u(r['claimed_at'])+(bytes([0]) if r['retired_at'] is None else bytes([1])+u(r['retired_at']))
    return sha(b)
payload=dict(version=1,chain_id=chain,genesis_hash=genesis,identity_id=owner,sequence=1,valid_from=2,valid_until=12,author_key=ctrl,operation={'kind':'name_claim','name':'asis'})
pre=b'SPIDER/IDENTITY/OP/V1\0'+bytes([1])+st(chain)+bytes.fromhex(genesis)+bytes.fromhex(owner)+u(1)+u(2)+u(12)+bytes.fromhex(ctrl)+bytes([6])+st('asis')
sig=controller.sign(pre);controller.public_key().verify(sig,pre)
snapshot=dict(version=1,chain_id=chain,genesis_hash=genesis,height=2,identities={owner:dict(controller_key=ctrl,next_sequence=2,registered_at=1,retired_controllers=[],devices={})},names={'asis':dict(identity_id=owner,claimed_at=2,retired_at=None)})
obj=dict(envelope=dict(payload=payload,signature=sig.hex(),key_proof=None),signing_bytes_hex=pre.hex(),snapshot=json.dumps(snapshot,separators=(',',':')),state_root=state_root(snapshot))
path=Path(__file__).resolve().parents[1]/'test-vectors/messenger-names-v1.json'
serialized=json.dumps(obj,indent=2)+'\n'
if '--write' in sys.argv:path.write_text(serialized)
else:assert path.read_text()==serialized,'fixture differs'
# Verify one-byte substitution is rejected and owner change alters commitment.
from cryptography.exceptions import InvalidSignature
try:controller.public_key().verify(sig,pre[:-1]+b'x');raise AssertionError('accepted mutation')
except InvalidSignature:pass
snapshot['names']['asis']['identity_id']=pk(sk(3));assert state_root(snapshot)!=obj['state_root']
print('PASS deterministic name fixture, Ed25519 signature, tamper rejection, owner commitment')
