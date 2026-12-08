#!/usr/bin/env python3
"""Spider Block 01 explicit reproducibility guard, not a cryptographic release signature.

This manifest records the source snapshot for Block 01. Any intentional change
in later blocks must create a new reviewed baseline; never silently bypass a
failed integrity gate or edit expected checksums without inspecting the diff.
Uses Python standard library only and runs as part of the Rust baseline test.
"""
from __future__ import annotations

from pathlib import Path, PurePosixPath
import hashlib
import re
import tomllib

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = 'docs/IDENTITY-LEGACY-SHA256.txt'
EXPECTED_VERSION = '0.5.2'
# Explicitly evolving Block 2 modules: verified by Cargo tests after rustfmt,
# never by a stale pre-rustfmt SHA256. Original Block 1 files remain frozen.
BLOCK2_OWNED = frozenset({
    # Active consensus reactor, local harness and regression suite are Block 2
    # code. Cargo tests and Clippy, not frozen Block 1 source hashes, gate them.
    'src/bft_reactor.rs', 'src/bft_runtime.rs', 'tests/bft_reactor.rs',
    'tests/bft_reactor_hardening.rs',
    'src/lib.rs', 'src/p2p.rs', 'src/finality_gate.rs',
    'src/bft_safe_signer.rs', 'tests/bft_safe_signer.rs',
    'tests/p2p_v03.rs', 'tests/finality_gate_block2.rs',
    'tests/bft_native_certified_process.rs',
    'tests/bft_native_multiheight_process.rs',
})
# Explicitly reviewed Identity 01–05 scope. The two consensus files and the
# gate itself necessarily evolve; the original historical manifest is retained.
# Every unchanged legacy file keeps its exact original SHA-256. New tests and
# sources are gated by Cargo, rather than pre-rustfmt hashes.
IDENTITY_OWNED = frozenset({
    'src/block.rs', 'src/ledger.rs', 'tools/block1_release_gate.py',
    'tests/identity_block01.rs', 'tests/identity_block02.rs',
    'tests/identity_block03_05.rs', 'tools/identity_v1_reference.py',
    'tools/identity_state_v1_reference.py', 'tools/identity_305_reference.py',
})
# Messenger Blocks 02–03: reviewed Rust sources are formatted and tested by
# the installer. Freeze their independent fixtures and generators instead.
# Do not recalculate or drop any historical baseline digest.
MESSENGER_RUST_OWNED = frozenset({
    'src/light_node.rs',
    'tests/messenger_light_node.rs', 'tests/messenger_names.rs',
})
MESSENGER_FIXTURES = frozenset({
    'tools/messenger_light_fixture.py', 'tools/messenger_names_fixture.py',
    'test-vectors/messenger-light-v1.json', 'test-vectors/messenger-names-v1.json',
})
VALID_LINE = re.compile(r'([a-f0-9]{64})  ([A-Za-z0-9_./-]+)')


def required_paths(root: Path) -> set[str]:
    result = {'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml',
              'test-vectors/transfer-v1.json',
              'integration/SpiderRPCClient.swift'}
    for dirname, glob in [('src', '*.rs'), ('tests', '*.rs'), ('tools', '*.py')]:
        result.update(p.relative_to(root).as_posix() for p in (root / dirname).glob(glob))
    result.update({'docs/PROTOCOL.md', 'docs/DECISIONS.md',
                   'docs/THREAT_MODEL.md', 'docs/SPIDERBFT.md',
                   'docs/SPIDERBFT_PHASE2_DESIGN_V051.md',
                   'docs/SPIDERBFT_PHASE2_V052.md'})
    result.update(MESSENGER_FIXTURES)
    for name in BLOCK2_OWNED | IDENTITY_OWNED | MESSENGER_RUST_OWNED:
        source = root / name
        if not source.is_file() or source.is_symlink():
            raise AssertionError(f'missing or unsafe reviewed source: {name}')
    return result - BLOCK2_OWNED - IDENTITY_OWNED - MESSENGER_RUST_OWNED


def verify(root: Path = ROOT) -> None:
    actual_paths = required_paths(root)
    assert actual_paths, 'empty source set'
    digest_file = root / MANIFEST
    parsed: dict[str, str] = {}
    for line in digest_file.read_text(encoding='utf-8').splitlines():
        if not line or line.startswith('#'):
            continue
        match = VALID_LINE.fullmatch(line)
        if match is None:
            raise AssertionError('invalid baseline checksum entry')
        sha, path = match.groups()
        normalized = PurePosixPath(path)
        if normalized.is_absolute() or '..' in normalized.parts or str(normalized) != path:
            raise AssertionError(f'unsafe path in baseline: {path}')
        if path in parsed:
            raise AssertionError(f'duplicate baseline entry: {path}')
        parsed[path] = sha
    if actual_paths != set(parsed):
        missing = sorted(actual_paths - parsed.keys())
        stale = sorted(parsed.keys() - actual_paths)
        raise AssertionError(f'baseline file set drift; missing={missing}; stale={stale}')
    for name, expected in sorted(parsed.items()):
        source = root / name
        if not source.is_file() or source.is_symlink():
            raise AssertionError(f'not a regular baseline file: {name}')
        digest = hashlib.sha256(source.read_bytes()).hexdigest()
        if digest != expected:
            raise AssertionError(f'SHA-256 mismatch: {name}: expected {expected} actual {digest}')

    cargo = tomllib.loads((root / 'Cargo.toml').read_text(encoding='utf-8'))
    cargo_lock = tomllib.loads((root / 'Cargo.lock').read_text(encoding='utf-8'))
    packages = [p for p in cargo_lock['package'] if p['name'] == 'spider-chain']
    if cargo['package']['version'] != EXPECTED_VERSION or len(packages) != 1 or packages[0]['version'] != EXPECTED_VERSION:
        raise AssertionError('Cargo version mismatch with reviewed Block 01 release')
    readme = (root / 'README.md').read_text(encoding='utf-8')
    if 'Spider Chain v0.5.2' not in readme:
        raise AssertionError('README version does not match release')
    if 'SPIDER CHAIN v0.5.2' not in (root / 'src/main.rs').read_text(encoding='utf-8'):
        raise AssertionError('CLI version does not match release')
    for evidence in ('NOT production ready', 'no live finality'):
        if evidence not in (root / 'src/lib.rs').read_text(encoding='utf-8'):
            raise AssertionError(f'missing devnet-only boundary: {evidence}')
    print(f'PASS Spider Block 01 integrity: {len(parsed)} files, SHA-256, Cargo and release identity')
    print('SCOPE: reproducible local baseline; does not constitute a digital signature, Rust build or security audit')


if __name__ == '__main__':
    verify()
