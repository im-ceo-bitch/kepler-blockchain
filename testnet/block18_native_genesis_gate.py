#!/usr/bin/env python3
"""Disposable native end-to-end ceremony gate. Never use these keys on any network."""
import json
from pathlib import Path
import sys
import tempfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from local_testnet import pubkey, dump_private
from private_spd import build
from release_policy import expected_policy
from block18_genesis_ceremony import ceremony, digest, STATUS
import monetary_policy as m


def fixture():
    keys = {pubkey(k).hex(): k for k in (Ed25519PrivateKey.generate() for _ in range(17))}
    owner, *rest = keys
    roles, validators, treasury, liquidity = rest[:6], rest[6:10], rest[10:15], rest[15]
    spec = dict(timestamp_ms=1800000000000, total_supply_atomic=m.GENESIS_SUPPLY,
                owner_public_key=owner, treasury_public_key=roles[1],
                allocations=[dict(public_key=k, amount_atomic=n) for k,n in zip(roles,m.AMOUNTS)],
                validator_public_keys=validators)
    candidate = build(spec, mainnet=True)
    proofs = {k:keys[k].sign(bytes.fromhex(candidate['proof_message_hex'])).hex() for k in candidate['required_signers']}
    # Disposable scenario only, not approved production parameters.
    funding = dict(policy=dict(minimum_bond=10**15, unbond_blocks=1, slash_bps=500,
                               treasury_threshold=3, treasury_signers=treasury),
                   community_unlock_atomic=10**16, bond_per_validator_atomic=10**15,
                   terms=dict(unbond_ms=60*86400000, evidence_ms=30*86400000,
                              treasury_recovery_ms=7*86400000, liquidity_key=list(bytes.fromhex(liquidity))))
    return keys, candidate, proofs, funding


def run(binary):
    keys, candidate, proofs, funding = fixture()
    with tempfile.TemporaryDirectory(prefix='block18-disposable-') as d:
        base = Path(d)
        paths = dict(binary=Path(binary).resolve(strict=True))
        for name, value in [('policy',expected_policy()),('candidate',candidate),('proofs',proofs),('funding',funding)]:
            paths[name] = base/name
            dump_private(paths[name],value)
        def pins():
            return {k:digest(p.read_bytes()) for k,p in paths.items()}
        bound = candidate['spec']['timestamp_ms']
        preview = ceremony(paths, pins(), trusted_max_ms=bound)
        assert len(preview['required_signers']) == 16
        assert preview['live_issuance_authorized'] is False
        approvals = [dict(signer=k,signature=keys[k].sign(bytes.fromhex(preview['signing_message_hex'])).hex()) for k in preview['required_signers']]
        dump_private(base/'checkpoint',preview['checkpoint'])
        cp = dict(checkpoint_path=base/'checkpoint',checkpoint_sha256=digest((base/'checkpoint').read_bytes()))
        paths['funding'] = base/'signed-funding'
        dump_private(paths['funding'],dict(funding,approvals=approvals))
        result = ceremony(paths,pins(),trusted_max_ms=bound,**cp)
        assert result['status']==STATUS and result['verified_account_count']==11
        assert result['live_issuance_authorized'] is False
        paths['funding'] = base/'missing-approval'
        dump_private(paths['funding'],dict(funding,approvals=approvals[:-1]))
        try:
            ceremony(paths,pins(),trusted_max_ms=bound,**cp)
        except ValueError:
            pass
        else:
            raise RuntimeError('missing approval was accepted')
    print('PASS DISPOSABLE SIGNED FUNDED GENESIS — NO LIVE ISSUANCE')


if __name__ == '__main__':
    if len(sys.argv)!=2:
        raise SystemExit('usage: block18_native_genesis_gate.py <spider-issuance-check binary>')
    run(sys.argv[1])
