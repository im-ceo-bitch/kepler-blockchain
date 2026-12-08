#!/usr/bin/env python3
"""Independent deterministic SHA-256/Ed25519 fixture for SpiderBFT v0.5.2.
Fixed private seeds below are PUBLIC TEST KEYS, never use for a real network.
No network or files other than the requested fixture output.
"""
import argparse
import copy
import hashlib
import json
import struct
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.exceptions import InvalidSignature


def u64(n): return struct.pack('>Q', n)
def s(text):
    b = text.encode(); return struct.pack('>I', len(b)) + b

def h(b): return hashlib.sha256(b).hexdigest()
def compact(obj): return json.dumps(obj, separators=(',', ':'), ensure_ascii=False)


def build():
    chain = 'spider-identity-devnet-1'
    assets = {'SPD': {'id': 'SPD', 'decimals': 9, 'initial_supply': 0}}
    fin = h(b'SPIDER/STATE/V1\0' + u64(1) + s('SPD') + bytes([9]) + u64(0) + u64(0) + u64(0))
    genesis = h(b'SPIDER/GENESIS/V1\0' + s(chain) + u64(10) + s(fin))
    keys = {}
    for n in range(71, 75):
        k = Ed25519PrivateKey.from_private_bytes(bytes([n])*32)
        keys[k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()] = k
    members = [{'public_key': key, 'power': 1} for key in sorted(keys)]
    sh = h(b'SPIDER/BFT/VALIDATORS/V1\0' + s(chain) + s(genesis) + u64(4) + b''.join(s(m['public_key']) + u64(1) for m in members))
    domain = {'chain_id': chain, 'genesis_hash': genesis, 'validator_set_hash': sh}
    ops = h(b'SPIDER/IDENTITY/BLOCK-OPS/V1\0' + u64(0))
    tx = h(b'SPIDER/TX_TREE/EMPTY/V1\0')
    proofs=[]; prev=genesis
    for height in (1,2):
        time=10+height
        identity = h(b'SPIDER/IDENTITY/STATE/V1\0' + bytes([1]) + s(chain) + s(genesis) + u64(height) + u64(0))
        bh = h(b'SPIDER/BLOCK/V2\0'+u64(height)+s(prev)+u64(time)+s(tx)+s(fin)+s(ops)+s(identity))
        block={'height':height,'prev_hash':prev,'timestamp_ms':time,'transactions':[], 'transactions_root':tx,'state_root':fin,'hash':bh,'identity':{'operations':[], 'operations_root':ops,'state_root':identity}}
        proposer=members[height-1]['public_key']
        payload=s(chain)+s(genesis)+s(sh)+u64(height)+u64(0)
        msg=b'SPIDER/BFT/PROPOSAL/V1\0'+payload+s(proposer)+s(bh)
        sig=keys[proposer].sign(msg)
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(proposer)).verify(sig,msg)
        proposal={**domain,'height':height,'round':0,'proposer':proposer,'block':block,'signature':sig.hex()}
        quorums={}
        for step, code in [('prevote',1),('precommit',2)]:
            votes=[]
            for member in members[:3]:
                key=member['public_key']; msg=b'SPIDER/BFT/PHASE2/VOTE/V1\0'+payload+bytes([code,1])+s(bh)+s(key)
                sig=keys[key].sign(msg)
                pub=Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)); pub.verify(sig,msg)
                try: pub.verify(sig,msg+b'!')
                except InvalidSignature: pass
                else: raise AssertionError('tampered signature accepted')
                votes.append({**domain,'height':height,'round':0,'step':step,'target':{'block':bh},'signer':key,'signature':sig.hex()})
            assert len({v['signer'] for v in votes})*3 > len(members)*2
            quorums[step+'s']={'votes':votes}
        proofs.append(compact({'proposal':proposal,**quorums,'view_changes':[]})); prev=bh
    state=compact({'version':1,'chain_id':chain,'genesis_hash':genesis,'height':2,'identities':{}})
    balance=compact({'chain_id':chain,'genesis_hash':genesis,'height':2,'block_hash':prev,'assets':assets,'accounts':{},'fee_pool_spd':0})
    return {'anchor':domain,'validators':{'chain_id':chain,'genesis_hash':genesis,'members':members},'evidence':proofs,'identity_snapshot':state,'balance_snapshot':balance,'tip':prev}


if __name__ == '__main__':
    p=argparse.ArgumentParser(); p.add_argument('path',type=Path); p.add_argument('--check',action='store_true'); a=p.parse_args()
    value=build()
    if a.check: assert json.loads(a.path.read_text()) == value
    else: a.path.write_text(json.dumps(value,indent=2)+'\n')
    print('Independent fixture: 2 blocks, 2 proposals, 12 valid vote signatures; 12 modified vote messages rejected.')
