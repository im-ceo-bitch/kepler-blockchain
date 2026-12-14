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
HISTORICAL_MANIFEST = 'docs/IDENTITY-LEGACY-SHA256.txt'
MANIFEST = 'docs/MAINNET-REHEARSAL-LEGACY-SHA256.txt'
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
# Mainnet M-01 rehearsal stages 01–10. These exact Rust paths evolve under
# cargo fmt and native tests; all other legacy digests remain unchanged.
# Two existing files were deliberately modified: proposal signing and storage
# refusal for offline SPD candidates. The other nine are new modules.
MAINNET_EVOLVED_LEGACY = frozenset({'src/bft_proposal.rs', 'src/storage.rs'})
MAINNET_NEW_RUST = frozenset({
    'src/monetary_engine.rs', 'src/monetary_journal.rs',
    'src/monetary_policy.rs', 'src/monetary_replay.rs',
    'src/secured_journal.rs', 'src/secured_reactor.rs', 'src/secured_replay.rs',
    'src/security_evidence.rs', 'src/security_rehearsal.rs',
})
REVIEWED_PATHS = (BLOCK2_OWNED | IDENTITY_OWNED | MESSENGER_RUST_OWNED
                  | MAINNET_EVOLVED_LEGACY | MAINNET_NEW_RUST)
# Secure Cloud 01–05: additive, exact SHA-256 pins for the five new
# top-level Python tools. Historical manifests and unknown-file rejection
# remain unchanged. Future edits require explicit review and new pins.
CLOUD_FROZEN = {
    'tools/spider_cloud_baseline.py': '0201a59f306a8343873c2f74a1e543343ca7e5c6a6c5a888ab052d02c76c3b00',
    'tools/spider_cloud_cutover.py': 'ac6799871a9e0d371bc4e39b8880191bd7ecb5c9dbeb58a19e571ce7fc7797d9',
    'tools/spider_cloud_migrate.py': '7f0eb03fb885e021c5d6e6e6480153321cd50ded9bbc7193b6380373d0eee33a',
    'tools/spider_cloud_release.py': 'c9c3b190dfee7432fdcff243343a9f09855a03b2d254a0d3b1d7c1f6fcc6d9dc',
    'tools/spider_cloud_restore.py': 'fe6ce089fcb311c1d1b57fa45ed63e548bca98e2b22d01224e7a9efded4964e0',
}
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
    for name in REVIEWED_PATHS:
        source = root / name
        if not source.is_file() or source.is_symlink():
            raise AssertionError(f'missing or unsafe reviewed source: {name}')
    return result - REVIEWED_PATHS


def read_manifest(digest_file: Path) -> dict[str, str]:
    if not digest_file.is_file() or digest_file.is_symlink():
        raise AssertionError(f'missing or unsafe manifest: {digest_file.name}')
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
    return parsed


# Stage 01–04 explicitly introduces these six direct dependencies. All older
# Cargo.toml bytes and every non-Cargo historical digest remain frozen.
NATIVE_CARGO_LINES = (
    b'subtle = "2.6.1"\n',
    b'rusqlite = { version = "=0.32.1", features = ["bundled"] }\n',
    b'rustls = { version = "0.23", default-features = false, features = ["std", "ring"] }\n',
    b'rustls-pemfile = "2.2"\n',
    b'getrandom = "0.2.17"\n',
    b'ctrlc = { version = "3.4", features = ["termination"] }\n',
)

def verify_native_cargo(root: Path, historical: dict[str, str], *, require_resolved_lock: bool) -> None:
    raw = (root / 'Cargo.toml').read_bytes()
    stripped = raw
    for line in NATIVE_CARGO_LINES:
        if stripped.count(line) != 1:
            raise AssertionError(f'missing or duplicate reviewed dependency line: {line!r}')
        stripped = stripped.replace(line, b'', 1)
    if hashlib.sha256(stripped).hexdigest() != historical['Cargo.toml']:
        raise AssertionError('Cargo manifest differs outside reviewed native dependencies')
    manifest = tomllib.loads(raw.decode('utf-8'))
    old = tomllib.loads(stripped.decode('utf-8'))
    additions = tomllib.loads(b''.join(NATIVE_CARGO_LINES).decode('utf-8'))
    if manifest['dependencies'] != old['dependencies'] | additions:
        raise AssertionError('unexpected dependency configuration')
    lock = tomllib.loads((root / 'Cargo.lock').read_text(encoding='utf-8'))
    packages = lock['package']
    roots = [p for p in packages if p['name'] == 'spider-chain']
    if len(roots) != 1 or roots[0]['version'] != EXPECTED_VERSION or 'source' in roots[0]:
        raise AssertionError('native lock root mismatch')
    if require_resolved_lock and {d.split()[0] for d in roots[0].get('dependencies', [])} != set(manifest['dependencies']):
        raise AssertionError('native Cargo.lock not resolved; run cargo check before the release gate')
    for package in packages:
        if package is roots[0]:
            continue
        if package.get('source') != 'registry+https://github.com/rust-lang/crates.io-index' or not re.fullmatch(r'[a-f0-9]{64}', package.get('checksum', '')):
            raise AssertionError(f'unreviewed lock source: {package["name"]}')
    # Cargo resolves/checks exact registry checksums before running this gate.


def verify(root: Path = ROOT, *, require_resolved_lock: bool = True) -> None:
    actual_paths = required_paths(root)
    if not actual_paths:
        raise AssertionError('empty source set')
    historical = read_manifest(root / HISTORICAL_MANIFEST)
    parsed = read_manifest(root / MANIFEST)
    if not MAINNET_EVOLVED_LEGACY <= historical.keys():
        raise AssertionError('historical baseline missing evolved legacy paths')
    expected_legacy = {name: sha for name, sha in historical.items()
                       if name not in MAINNET_EVOLVED_LEGACY}
    if parsed != expected_legacy:
        raise AssertionError('Mainnet baseline must preserve all remaining historical digests')
    if CLOUD_FROZEN.keys() & (parsed.keys() | REVIEWED_PATHS):
        raise AssertionError("cloud baseline must be additive and disjoint")
    frozen = parsed | CLOUD_FROZEN
    if actual_paths != set(frozen):
        missing = sorted(actual_paths - frozen.keys())
        stale = sorted(frozen.keys() - actual_paths)
        raise AssertionError(f'baseline file set drift; missing={missing}; stale={stale}')
    for name, expected in sorted(frozen.items()):
        source = root / name
        if not source.is_file() or source.is_symlink():
            raise AssertionError(f'not a regular baseline file: {name}')
        if name in {'Cargo.toml', 'Cargo.lock'}:
            continue  # Explicitly checked below, not re-baselined.
        digest = hashlib.sha256(source.read_bytes()).hexdigest()
        if digest != expected:
            raise AssertionError(f'SHA-256 mismatch: {name}: expected {expected} actual {digest}')

    verify_native_cargo(root, historical, require_resolved_lock=require_resolved_lock)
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
    print(f'PASS Spider Block 01 integrity: {len(parsed)-2} frozen legacy files + {len(CLOUD_FROZEN)} frozen cloud tools, reviewed Cargo manifest and release identity')
    if not require_resolved_lock:
        print('PARTIAL: new Cargo lock resolution still required; not a release pass')
    print('SCOPE: reproducible local baseline; does not constitute a digital signature, Rust build or security audit')


if __name__ == '__main__':
    verify()
