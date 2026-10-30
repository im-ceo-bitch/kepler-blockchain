#!/usr/bin/env python3
"""Spider Block 1 independent golden-vector and development-safety gate.

Only Python stdlib; deliberately does NOT claim to prove distributed consensus.
Rust tests invoke this gate so GitHub CI runs it without a new workflow.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
BECH32M_CONST = 0x2BC830A3
GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'


def field(data: bytes) -> bytes:
    if len(data) > 0xFFFFFFFF:
        raise ValueError('field too large')
    return struct.pack('>I', len(data)) + data


def u64(value: int) -> bytes:
    if not isinstance(value, int) or isinstance(value, bool) or not (0 <= value <= 0xFFFFFFFFFFFFFFFF):
        raise ValueError('invalid u64')
    return struct.pack('>Q', value)


def message(payload: dict) -> bytes:
    output = bytearray(b'SPIDER/TX/TRANSFER/V1\0')
    for name in ('chain_id', 'sender', 'recipient', 'asset_id'):
        output += field(payload[name].encode('utf8'))
    for name in ('amount', 'nonce', 'gas_limit', 'max_fee_per_gas', 'expiry_height'):
        output += u64(payload[name])
    return bytes(output)


def transaction_id(payload: dict, public_key: str, signature: str) -> str:
    output = bytearray(b'SPIDER/TXID/V1\0')
    output += field(message(payload))
    output += field(public_key.encode('utf8'))
    output += field(signature.encode('utf8'))
    return hashlib.sha256(output).hexdigest()


def bech32_polymod(values: list[int]) -> int:
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for i, g in enumerate(GEN):
            if (top >> i) & 1:
                chk ^= g
    return chk


def hrp_expand(hrp: str) -> list[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def to5(data: bytes) -> list[int]:
    output: list[int] = []
    acc, bits = 0, 0
    for b in data:
        acc = (acc << 8) | b
        bits += 8
        while bits >= 5:
            bits -= 5
            output.append((acc >> bits) & 31)
    if bits:
        output.append((acc << (5 - bits)) & 31)
    return output


def spider_address(pubkey: bytes) -> str:
    if len(pubkey) != 32:
        raise ValueError('invalid pubkey')
    hrp = 'spider'
    data = to5(hashlib.sha256(pubkey).digest()[:20])
    mod = bech32_polymod(hrp_expand(hrp) + data + [0] * 6) ^ BECH32M_CONST
    checksum = [(mod >> (5 * (5 - i))) & 31 for i in range(6)]
    return hrp + '1' + ''.join(CHARSET[d] for d in data + checksum)


def valid_spider_address(value: str) -> bool:
    if not value.startswith('spider1') or value.lower() != value:
        return False
    suffix = value[len('spider1'):]
    if len(suffix) != 38 or any(ch not in CHARSET for ch in suffix):
        return False
    return bech32_polymod(hrp_expand('spider') + [CHARSET.index(ch) for ch in suffix]) == BECH32M_CONST


def require(condition: bool, explanation: str) -> None:
    if not condition:
        raise AssertionError(explanation)


def run(root: Path = ROOT) -> None:
    vector = json.loads((root / 'test-vectors/transfer-v1.json').read_text(encoding='utf8'))
    p = vector['payload']
    digest = message(p).hex()
    require(digest == vector['signing_bytes_hex'], 'golden signing preimage changed')
    require(transaction_id(p, vector['public_key'], vector['signature']) == vector['transaction_id'], 'golden TXID changed')
    require(spider_address(bytes.fromhex(vector['public_key'])) == p['sender'], 'sender address derivation diverged')
    require(valid_spider_address(p['sender']), 'sender address checksum invalid')
    require(valid_spider_address(p['recipient']), 'recipient address checksum invalid')
    tampered = p['recipient'][:-1] + ('q' if p['recipient'][-1] != 'q' else 'p')
    require(not valid_spider_address(tampered), 'tampered address unexpectedly accepted')
    changed = dict(p, amount=p['amount'] + 1)
    require(message(changed).hex() != digest, 'amount mutation not covered by signature')
    require(transaction_id(changed, vector['public_key'], vector['signature']) != vector['transaction_id'], 'amount mutation did not affect TXID')
    require(p['asset_id'] == 'tUSD' and p['amount'] == 100_000_000_000, 'expected 100000 tUSD atomic units fixture')
    require(p['gas_limit'] == 21_000 and p['max_fee_per_gas'] == 1, 'test vector fee rule unexpectedly changed')
    require(p['chain_id'] == 'spider-devnet-1', 'golden vector must remain devnet scoped')

    manifest = tomllib.loads((root / 'Cargo.toml').read_text(encoding='utf8'))
    lock = tomllib.loads((root / 'Cargo.lock').read_text(encoding='utf8'))
    package = manifest['package']
    root_packages = [x for x in lock['package'] if x['name'] == 'spider-chain']
    require(len(root_packages) == 1 and root_packages[0]['version'] == package['version'], 'Cargo manifest/lock version mismatch')
    require(package['edition'] == '2021', 'Rust edition changed without review')
    require(package['publish'] is False, 'devnet package must not be published')
    require((root / 'src/lib.rs').read_text(encoding='utf8').find('#![forbid(unsafe_code)]') >= 0, 'unsafe Rust must remain forbidden')
    require('127.0.0.1' in (root / 'src/rpc.rs').read_text(encoding='utf8'), 'RPC loopback-only guard removed')
    require('127.0.0.1' in (root / 'src/p2p.rs').read_text(encoding='utf8'), 'P2P loopback-only guard removed')
    require('local_only_not_consensus_final' in (root / 'src/rpc.rs').read_text(encoding='utf8'), 'RPC finality disclaimer removed')
    require('real_usdt' in (root / 'src/rpc.rs').read_text(encoding='utf8'), 'RPC real-USDT status was removed')
    from block1_release_gate import verify as verify_release_baseline
    verify_release_baseline(root)
    print('PASS Block 1 baseline: independent Bech32m, TX preimages/TXIDs, negative mutations, Cargo lock & devnet boundaries')
    print('SCOPE: static/cryptographic fixture gate; not Rust compilation, BFT proof, or security audit')


if __name__ == '__main__':
    try:
        run()
    except (AssertionError, KeyError, ValueError, OSError, json.JSONDecodeError) as error:
        print(f'FAIL Block 1 baseline: {error}', file=sys.stderr)
        sys.exit(1)
