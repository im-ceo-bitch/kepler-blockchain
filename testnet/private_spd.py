#!/usr/bin/env python3
"""Offline SPD issuance candidate. No private keys, faucet, node startup or mint RPC."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from local_testnet import canonical_genesis, dump_private, encode_str, pubkey, u64
from spider_wallet_gateway import pubkey_address

import monetary_policy as mp

PREFIX = 'spider-private-spd-v1-'
MAX = 2**64 - 1
HEX_KEY = re.compile(r'[0-9a-f]{64}')
HEX_SIG = re.compile(r'[0-9a-f]{128}')
STATUS = 'OFFLINE_CANDIDATE_NO_LIVE_ISSUANCE'
# Includes the public repeated-byte seeds used by this repository. Not an
# exhaustive detector of compromised keys; external secure custody is required.
DEMO_KEYS = {pubkey(Ed25519PrivateKey.from_private_bytes(bytes([i]) * 32)).hex()
             for i in range(256)}


def public_key(value: str) -> str:
    if not isinstance(value, str) or not HEX_KEY.fullmatch(value):
        raise ValueError('expected canonical 32-byte Ed25519 public key hex')
    if value in DEMO_KEYS or value in {'00'*32, '01'+'00'*31}:
        raise ValueError('known demo or weak public key forbidden')
    return value


def integer(value, name: str) -> int:
    if type(value) is not int or not 0 < value <= MAX:
        raise ValueError(f'{name}: positive u64 atomic integer required')
    return value


def shape(obj, fields):
    if not isinstance(obj, dict) or set(obj) != set(fields):
        raise ValueError(f'expected exactly these fields: {", ".join(fields)}')


def state_root(genesis: dict) -> str:
    data = b'SPIDER/STATE/V1\0' + u64(1)
    asset = genesis['assets'][0]
    data += encode_str('SPD') + bytes([9]) + u64(asset['initial_supply'])
    data += u64(len(genesis['accounts']))
    for address, acc in sorted(genesis['accounts'].items()):
        data += encode_str(address) + u64(0) + u64(1)
        data += encode_str('SPD') + u64(acc['balances']['SPD'])
    return hashlib.sha256(data + u64(0)).hexdigest()


def build(spec: dict, mainnet: bool = False) -> dict:
    shape(spec, ('timestamp_ms', 'total_supply_atomic', 'owner_public_key',
                 'treasury_public_key', 'allocations', 'validator_public_keys'))
    timestamp = integer(spec['timestamp_ms'], 'timestamp_ms')
    supply = integer(spec['total_supply_atomic'], 'total_supply_atomic')
    owner = public_key(spec['owner_public_key'])
    treasury = public_key(spec['treasury_public_key'])
    if owner == treasury:
        raise ValueError('owner and treasury must use separate keys')
    entries = spec['allocations']
    if not isinstance(entries, list) or not 1 <= len(entries) <= 1024:
        raise ValueError('provide 1..1024 explicit allocations')
    accounts, allocation_keys = {}, set()
    for entry in entries:
        shape(entry, ('public_key', 'amount_atomic'))
        key = public_key(entry['public_key'])
        amount = integer(entry['amount_atomic'], 'amount_atomic')
        address = pubkey_address(bytes.fromhex(key))
        if key in allocation_keys or address in accounts:
            raise ValueError('duplicate allocation')
        allocation_keys.add(key)
        accounts[address] = {'nonce': 0, 'balances': {'SPD': amount}}
    if treasury not in allocation_keys or sum(a['balances']['SPD'] for a in accounts.values()) != supply:
        raise ValueError('treasury must be allocated and allocations must equal declared supply')
    keys = spec['validator_public_keys']
    if not isinstance(keys, list) or len(keys) != 4:
        raise ValueError('four validator public keys required')
    keys = [public_key(k) for k in keys]
    if len(set(keys)) != 4 or set(keys) & (allocation_keys | {owner, treasury}):
        raise ValueError('validator keys must be distinct and separate from custody keys')
    if mainnet:
        mp.validate_spec(spec)
    genesis = {'chain_id': '', 'timestamp_ms': timestamp,
               'assets': [{'id': 'SPD', 'decimals': 9, 'initial_supply': supply}],
               'accounts': accounts}
    root = state_root(genesis)
    domain = b'SPIDER/MAINNET/GENESIS-DOMAIN/V1\0' if mainnet else b'SPIDER/PRIVATE-SPD/GENESIS-DOMAIN/V1\0'
    chain_preimage = domain + u64(timestamp) + encode_str(root)
    genesis['chain_id'] = (mp.MAINNET_PREFIX if mainnet else PREFIX) + hashlib.sha256(chain_preimage).hexdigest()
    digest = canonical_genesis(genesis)
    members = [{'public_key': k, 'power': 1} for k in sorted(keys)]
    validators = {'chain_id': genesis['chain_id'], 'genesis_hash': digest, 'members': members}
    set_preimage = b'SPIDER/BFT/VALIDATORS/V1\0' + encode_str(genesis['chain_id']) + encode_str(digest) + u64(4)
    for member in members:
        set_preimage += encode_str(member['public_key']) + u64(1)
    set_hash = hashlib.sha256(set_preimage).hexdigest()
    message = (b'SPIDER/PRIVATE-SPD/ISSUANCE-CANDIDATE/V1\0' + encode_str(genesis['chain_id'])
               + encode_str(digest) + encode_str(set_hash) + encode_str(owner) + encode_str(treasury))
    if mainnet:
        message = b'SPIDER/MAINNET/M01/ISSUANCE-CANDIDATE/V1\0' + b''.join(encode_str(v) for v in (genesis['chain_id'], digest, set_hash, owner, treasury))
        message += b''.join(encode_str(e['public_key']) for e in entries)
    return {'status': mp.STATUS if mainnet else STATUS, 'spec': spec, 'genesis': genesis, 'genesis_hash': digest,
            'genesis_state_root': root, 'validators': validators, 'validator_set_hash': set_hash,
            'proof_message_hex': message.hex(),
            'required_signers': sorted(allocation_keys | set(keys) | {owner})}


def verify(candidate: dict, proofs: dict) -> None:
    if (not isinstance(candidate, dict) or
            json.dumps(candidate, sort_keys=True) != json.dumps(build(candidate.get('spec'), mainnet=candidate.get('status') == mp.STATUS), sort_keys=True)):
        raise ValueError('candidate does not reproduce exactly from spec')
    if not isinstance(proofs, dict) or set(proofs) != set(candidate['required_signers']):
        raise ValueError('exactly one proof for each required public key is required')
    message = bytes.fromhex(candidate['proof_message_hex'])
    for key, sig in proofs.items():
        if not isinstance(sig, str) or not HEX_SIG.fullmatch(sig):
            raise ValueError('signature must be 64-byte lowercase hex')
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(bytes.fromhex(sig), message)
        except InvalidSignature as exc:
            raise ValueError(f'invalid proof for public key {key}') from exc


def load(path: Path):
    if path.stat().st_size > 2*1024*1024:
        raise ValueError('JSON file too large')
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('duplicate JSON field')
            result[key] = value
        return result
    return json.loads(path.read_text('utf8'), object_pairs_hook=unique)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='cmd', required=True)
    prep = sub.add_parser('prepare')
    prep.add_argument('--spec', type=Path, required=True)
    prep.add_argument('--out', type=Path, required=True)
    prep.add_argument('--mainnet', action='store_true', help='M-01 offline candidate; no live issuance')
    check = sub.add_parser('verify')
    check.add_argument('--candidate', type=Path, required=True)
    check.add_argument('--proofs', type=Path, required=True)
    args = p.parse_args()
    if args.cmd == 'prepare':
        candidate = build(load(args.spec), mainnet=args.mainnet)
        dump_private(args.out, candidate)
        print(json.dumps({'status': candidate['status'], 'chain_id': candidate['genesis']['chain_id'],
                          'genesis_hash': candidate['genesis_hash'],
                          'required_signers': candidate['required_signers']}, indent=2))
    else:
        candidate = load(args.candidate)
        verify(candidate, load(args.proofs))
        print(json.dumps({'candidate_verified': True, 'live_issuance_authorized': False,
                          'genesis_hash': candidate['genesis_hash']}, indent=2))


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, TypeError, KeyError) as exc:
        sys.exit(f'REJECTED: {exc}')
