#!/usr/bin/env python3
"""Operate four independent local SpiderBFT validator processes.

SECURITY SCOPE: research testnet on ONE host, localhost-only. This utility never
claims public/WAN Byzantine safety, money, a faucet service, or mainnet readiness.
Requires Python 3.11+ and cryptography. The Rust spider-validator is authoritative.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import time
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'gateway'))
from spider_wallet_gateway import encode_field, pubkey_address, transaction_id  # noqa: E402

CHAIN_ID = 'spider-devnet-1'  # current Rust validator and wallet-gateway chain ID
GENESIS_TIMESTAMP_MS = 1_700_000_000_000
MAX_U64 = 2**64 - 1
COUNT = 4


def write_bytes_private(path: Path, value: bytes) -> None:
    """New file only, no symlink traversal, fail rather than overwrite secrets."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'wb') as handle:
            handle.write(value)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def dump_private(path: Path, value: object) -> None:
    write_bytes_private(path, (json.dumps(value, sort_keys=True, indent=2) + '\n').encode())


def u64(number: int) -> bytes:
    if not 0 <= number <= MAX_U64:
        raise ValueError('u64 overflow')
    return struct.pack('>Q', number)


def encode_str(data: str) -> bytes:
    return encode_field(data)


def canonical_genesis(genesis: dict) -> str:
    """Independent SHA-256 genesis fingerprint matching src/ledger.rs + codec.rs."""
    assets = {a['id']: a for a in genesis['assets']}
    accounts = genesis['accounts']
    state = b'SPIDER/STATE/V1\0' + u64(len(assets))
    for key, asset in sorted(assets.items()):
        state += encode_str(key) + bytes([asset['decimals']]) + u64(asset['initial_supply'])
    state += u64(len(accounts))
    for addr, account in sorted(accounts.items()):
        state += encode_str(addr) + u64(account['nonce']) + u64(len(account['balances']))
        for asset, balance in sorted(account['balances'].items()):
            state += encode_str(asset) + u64(balance)
    state += u64(0)  # initial fee pool
    root = hashlib.sha256(state).hexdigest()
    preimage = (b'SPIDER/GENESIS/V1\0' + encode_str(genesis['chain_id'])
                + u64(genesis['timestamp_ms']) + encode_str(root))
    return hashlib.sha256(preimage).hexdigest()


def pubkey(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(encoding=serialization.Encoding.Raw,
                                         format=serialization.PublicFormat.Raw)


def seed(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(encoding=serialization.Encoding.Raw,
                             format=serialization.PrivateFormat.Raw,
                             encryption_algorithm=serialization.NoEncryption())


def assert_instance_dir(directory: Path) -> Path:
    path = directory.expanduser().absolute()
    if path.is_symlink() or any(parent.is_symlink() for parent in path.parents):
        raise ValueError('instance directory cannot use symlinks')
    return path


def initialize(directory: Path, base_port: int) -> dict:
    directory = assert_instance_dir(directory)
    if base_port < 1024 or base_port > 65535 - 45:
        raise ValueError('base port must be within 1024..65490')
    if directory.exists():
        raise ValueError('instance directory already exists; refuse to overwrite keys/genesis')
    directory.mkdir(mode=0o700, parents=True)
    directory.chmod(0o700)
    private = directory / 'private'
    private.mkdir(mode=0o700)
    (directory / 'logs').mkdir(mode=0o700)
    (directory / 'data').mkdir(mode=0o700)
    validators = [Ed25519PrivateKey.generate() for _ in range(COUNT)]
    faucet = Ed25519PrivateKey.generate()
    recipient = Ed25519PrivateKey.generate()
    faucet_address = pubkey_address(pubkey(faucet))
    recipient_address = pubkey_address(pubkey(recipient))
    spd_amount = 1_000_000 * 1_000_000_000
    genesis = {'chain_id': CHAIN_ID, 'timestamp_ms': GENESIS_TIMESTAMP_MS,
               'assets': [
                   {'id': 'SPD', 'decimals': 9, 'initial_supply': spd_amount},
                   {'id': 'tUSD', 'decimals': 6, 'initial_supply': 0},
               ],
               'accounts': {faucet_address: {'nonce': 0, 'balances': {'SPD': spd_amount}},
                            recipient_address: {'nonce': 0, 'balances': {}}}}
    genesis_hash = canonical_genesis(genesis)
    val_set = {'chain_id': CHAIN_ID, 'genesis_hash': genesis_hash,
               'members': sorted(({'public_key': pubkey(k).hex(), 'power': 1}
                                  for k in validators), key=lambda m: m['public_key'])}
    write_bytes_private(private / 'faucet.seed', seed(faucet).hex().encode() + b'\n')
    write_bytes_private(private / 'recipient.seed', seed(recipient).hex().encode() + b'\n')
    write_bytes_private(private / 'gateway.token', os.urandom(32).hex().encode() + b'\n')
    ports = [base_port + i for i in range(COUNT)]
    wallet_ports = [base_port + 20 + i for i in range(COUNT)]
    tx_ports = [base_port + 10 + i for i in range(COUNT)]
    for i, key in enumerate(validators):
        config = {
            'genesis': genesis, 'validators': val_set,
            'key_hex': seed(key).hex(),
            'directory': str(directory / 'data' / f'validator-{i}'),
            'listen': f'127.0.0.1:{ports[i]}',
            'peers': [f'127.0.0.1:{port}' for j, port in enumerate(ports) if i != j],
            'target_height': 10, 'timeout_ms': 1500, 'duration_ms': 30000,
            'wallet_devnet_live': True,
            'tx_listen': f'127.0.0.1:{tx_ports[i]}',
            'wallet_listen': f'127.0.0.1:{wallet_ports[i]}',
        }
        dump_private(private / f'validator-{i}.json', config)
    public = {
        'name': 'Spider independent-process local BFT research testnet',
        'security_scope': 'LOCALHOST ONLY; TEST ASSETS; NOT MAINNET OR PUBLIC TESTNET',
        'chain_id': CHAIN_ID, 'genesis_hash': genesis_hash, 'validators': val_set['members'],
        'faucet_address': faucet_address, 'recipient_address': recipient_address,
        'gossip_ports': ports, 'wallet_ports': wallet_ports, 'tx_ports': tx_ports,
        'gateway_port': base_port + 40,
    }
    dump_private(directory / 'network.json', public)  # mode 0600 to avoid operational leakage
    check_instance(directory)
    return public


def load_private(path: Path):
    st = path.lstat()
    if not path.is_file() or path.is_symlink() or st.st_mode & 0o077:
        raise ValueError(f'unsafe permissions / symlink for {path}; use chmod 600')
    if st.st_size > 4 * 1024 * 1024:
        raise ValueError('configuration too large')
    return json.loads(path.read_text('utf8'))


def check_instance(directory: Path) -> dict:
    directory = assert_instance_dir(directory)
    if not directory.is_dir() or directory.stat().st_mode & 0o077:
        raise ValueError('instance directory must be private (chmod 700)')
    public = load_private(directory / 'network.json')
    if public['chain_id'] != CHAIN_ID:
        raise ValueError('wrong chain ID')
    from spider_wallet_gateway import token_from_file
    token_from_file(str(directory / 'private' / 'gateway.token'))
    keys = set()
    all_ports = {public['gateway_port']}
    configs = []
    genesis = None
    for i in range(COUNT):
        config = load_private(directory / 'private' / f'validator-{i}.json')
        local_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(config['key_hex']))
        public_key = pubkey(local_key).hex()
        if public_key in keys:
            raise ValueError('duplicate validator key')
        keys.add(public_key)
        if public_key not in {v['public_key'] for v in public['validators']}:
            raise ValueError('validator key not in manifest')
        if genesis is None:
            genesis = config['genesis']
        if config['genesis'] != genesis:
            raise ValueError('validators have different genesis')
        if config['validators']['members'] != public['validators']:
            raise ValueError('validators have different validator sets')
        if config['validators']['chain_id'] != CHAIN_ID:
            raise ValueError('validator-set chain ID mismatch')
        if config['validators']['genesis_hash'] != public['genesis_hash']:
            raise ValueError('validator-set genesis hash mismatch')
        if config['directory'] != str(directory / 'data' / f'validator-{i}'):
            raise ValueError('unexpected validator state path')
        if config['listen'] != f'127.0.0.1:{public["gossip_ports"][i]}':
            raise ValueError('unexpected gossip listener')
        if set(config['peers']) != {f'127.0.0.1:{p}' for j, p in enumerate(public['gossip_ports']) if i != j}:
            raise ValueError('incomplete peer mesh')
        if not config['wallet_devnet_live'] or config['tx_listen'] != f'127.0.0.1:{public["tx_ports"][i]}' or config['wallet_listen'] != f'127.0.0.1:{public["wallet_ports"][i]}':
            raise ValueError('invalid local wallet endpoint')
        for port in (public['gossip_ports'][i], public['tx_ports'][i], public['wallet_ports'][i]):
            if type(port) is not int or not 1024 <= port <= 65535 or port in all_ports:
                raise ValueError('invalid or overlapping port configuration')
            all_ports.add(port)
        configs.append(config)
    if len(public['validators']) != COUNT or any(v['power'] != 1 for v in public['validators']):
        raise ValueError('expected four equal-power validators')
    if sorted(v['public_key'] for v in public['validators']) != [v['public_key'] for v in public['validators']]:
        raise ValueError('noncanonical validator set')
    if genesis['chain_id'] != CHAIN_ID or canonical_genesis(genesis) != public['genesis_hash']:
        raise ValueError('genesis fingerprint mismatch')
    for name, address in [('faucet', public['faucet_address']), ('recipient', public['recipient_address'])]:
        key_path = directory / 'private' / f'{name}.seed'
        st = key_path.lstat()
        if key_path.is_symlink() or st.st_mode & 0o077:
            raise ValueError(f'unsafe {name} seed permissions')
        key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(key_path.read_text().strip()))
        if pubkey_address(pubkey(key)) != address:
            raise ValueError(f'{name} key/address mismatch')
    return public


def rpc(port: int, path: str, method: str = 'GET', body: object | None = None, token: str | None = None) -> dict:
    if not path.startswith('/') or urlsplit(path).netloc or '//' in path:
        raise ValueError('unsupported RPC path')
    c = http.client.HTTPConnection('127.0.0.1', port, timeout=3.0)
    try:
        encoded = None if body is None else json.dumps(body, separators=(',', ':')).encode()
        headers = {'Content-Type': 'application/json'} if encoded else {}
        if token is not None:
            headers['Authorization'] = 'Bearer ' + token
        c.request(method, path, body=encoded, headers=headers)
        response = c.getresponse()
        payload = response.read(64 * 1024 + 1)
        if len(payload) > 64 * 1024:
            raise ValueError('oversized RPC payload')
        value = json.loads(payload)
        if not isinstance(value, dict):
            raise ValueError('RPC expected JSON object')
        if response.status not in (200, 202):
            raise ValueError(f'HTTP {response.status}: {value}')
        return value
    finally:
        c.close()


def verify_block(block: dict, *, genesis_hash: str, preceding: dict | None = None) -> None:
    """Independently check on-wire block commitment and the signed-TX Merkle root.

    This is NOT a QC/signature-chain verifier. The Rust certified journal remains
    responsible for verifying BFT evidence; this checks independently that the
    RPC's claimed block fields are internally consistent and TXs are signed.
    """
    height = block['height']
    if type(height) is not int or height < 1:
        raise ValueError('invalid certified block height')
    timestamp = block['timestamp_ms']
    if type(timestamp) is not int or timestamp < 0:
        raise ValueError('invalid certified timestamp')
    transfers = block['transactions']
    if not isinstance(transfers, list) or len(transfers) > 128:
        raise ValueError('unbounded certified transfer list')
    if transfers:
        level = []
        for signed in transfers:
            # Gateway independently verifies transfer signature, canonical
            # signing preimage, sender address and chain ID.
            txid = transaction_id(signed)
            level.append(hashlib.sha256(b'SPIDER/TX_TREE/LEAF/V1\0' + encode_str(txid)).digest())
        while len(level) > 1:
            level = [hashlib.sha256(b'SPIDER/TX_TREE/NODE/V1\0' + level[i]
                                    + (level[i + 1] if i + 1 < len(level) else level[i])).digest()
                     for i in range(0, len(level), 2)]
        expected_tx_root = level[0].hex()
    else:
        expected_tx_root = hashlib.sha256(b'SPIDER/TX_TREE/EMPTY/V1\0').hexdigest()
    if block['transactions_root'] != expected_tx_root:
        raise ValueError('certified transaction Merkle root mismatch')
    if height == 1 and block['prev_hash'] != genesis_hash:
        raise ValueError('certified first-block link disagrees with genesis')
    if preceding is not None:
        if preceding['height'] + 1 != height or block['prev_hash'] != preceding['hash']:
            raise ValueError('certified block parent link mismatch')
    fingerprint = (b'SPIDER/BLOCK/V1\0' + u64(height)
                   + encode_str(block['prev_hash']) + u64(timestamp)
                   + encode_str(block['transactions_root'])
                   + encode_str(block['state_root']))
    if hashlib.sha256(fingerprint).hexdigest() != block['hash']:
        raise ValueError('certified block hash does not match its fields')


def chain_state(directory: Path, *, min_height: int = 1) -> list[dict]:
    public = check_instance(directory)
    statuses = []
    for i, port in enumerate(public['wallet_ports']):
        result = rpc(port, '/v1/status')
        if (result.get('chain_id'), result.get('genesis_hash')) != (CHAIN_ID, public['genesis_hash']):
            raise ValueError(f'node {i} is on a different network')
        if result.get('finality') != 'verified_bft_evidence_research' or result.get('real_spd') is not False:
            raise ValueError('unexpected certified read contract')
        if type(result.get('height')) is not int or result['height'] < min_height:
            raise ValueError(f'node {i} below required height {min_height}: {result.get("height")}')
        statuses.append(result)
    # Heights need not be synchronized at any instant. Compare the highest
    # COMMON certified height, not incomparable tips across different heights.
    common_height = min(s['height'] for s in statuses)
    if common_height:
        checkpoint = [rpc(p, f'/v1/blocks/{common_height}')['block']
                      for p in public['wallet_ports']]
        for i, (block, status) in enumerate(zip(checkpoint, statuses)):
            prior = None
            if common_height > 1:
                prior = rpc(public['wallet_ports'][i], f'/v1/blocks/{common_height - 1}')['block']
                verify_block(prior, genesis_hash=public['genesis_hash'])
            verify_block(block, genesis_hash=public['genesis_hash'], preceding=prior)
            if status['height'] == common_height and status['state_root'] != block['state_root']:
                raise ValueError('certified RPC state root disagrees with its own latest block')
        fingerprints = {(b['hash'], b['state_root'], b['prev_hash']) for b in checkpoint}
        if len(fingerprints) != 1:
            raise ValueError(f'CONSENSUS DIVERGENCE at certified height {common_height}')
    return statuses


def sign_test_transfer(directory: Path, *, amount: int, recipient: str | None = None) -> dict:
    if type(amount) is not int or not 0 < amount <= MAX_U64:
        raise ValueError('amount must be a positive integer in SPD atomic units')
    public = check_instance(directory)
    sender = public['faucet_address']
    target = recipient or public['recipient_address']
    if target == sender:
        raise ValueError('send to independent recipient for meaningful test')
    account = rpc(public['wallet_ports'][0], f'/v1/accounts/{sender}')
    status = rpc(public['wallet_ports'][0], '/v1/status')
    fee = 21_000
    if int(account.get('balances', {}).get('SPD', 0)) < amount + fee:
        raise ValueError('faucet has insufficient test SPD including fee')
    txn = {
        'chain_id': CHAIN_ID, 'sender': sender, 'recipient': target, 'asset_id': 'SPD',
        'amount': amount, 'nonce': account['nonce'], 'gas_limit': 21_000,
        'max_fee_per_gas': 1, 'expiry_height': status['height'] + 1000,
    }
    signing = b'SPIDER/TX/TRANSFER/V1\0'
    for field in ('chain_id', 'sender', 'recipient', 'asset_id'):
        signing += encode_str(txn[field])
    for field in ('amount', 'nonce', 'gas_limit', 'max_fee_per_gas', 'expiry_height'):
        signing += u64(txn[field])
    path = directory / 'private' / 'faucet.seed'
    secret = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(path.read_text().strip()))
    signed = {'payload': txn, 'public_key': pubkey(secret).hex(), 'signature': secret.sign(signing).hex()}
    transaction_id(signed)  # independent Python signature + canonical byte verification
    return signed


def transfer(directory: Path, amount: int, timeout: float, *, via_gateway: bool = False) -> dict:
    public = check_instance(directory)
    signed = sign_test_transfer(directory, amount=amount)
    txid = transaction_id(signed)
    # If the request is accepted but the validator crashes, do NOT label it
    # finalized. Re-submission may be safe only with the same signed nonce.
    token = (directory / 'private' / 'gateway.token').read_text().strip() if via_gateway else None
    port = public['gateway_port'] if via_gateway else public['tx_ports'][0]
    result = rpc(port, '/v1/transactions', 'POST', signed, token=token)
    if result.get('id') != txid or result.get('status') != 'queued_locally_not_finalized':
        raise ValueError('unexpected unsigned/uncertified ingress acknowledgment')
    print(f'SUBMITTED TEST SPD tx={txid}; queued, NOT FINALIZED', flush=True)
    deadline = time.monotonic() + timeout
    final = None
    while time.monotonic() < deadline:
        try:
            statuses = [rpc(port, f'/v1/transactions/{txid}/status')
                        for port in public['wallet_ports']]
            if all(s.get('finalized') is True for s in statuses):
                heights = {s.get('height') for s in statuses}
                hashes = {s.get('block_hash') for s in statuses}
                if len(heights) != 1 or len(hashes) != 1:
                    raise ValueError('different finalized receipt across four validators')
                final = statuses[0]
                chain_state(directory, min_height=final['height'])
                balances = [rpc(port, f'/v1/accounts/{public["recipient_address"]}')
                            for port in public['wallet_ports']]
                if len({b['balances'].get('SPD', 0) for b in balances}) != 1:
                    raise ValueError('recipient SPD balances diverged')
                if balances[0]['balances'].get('SPD', 0) < amount:
                    raise ValueError('finalized transfer did not credit recipient')
                break
        except (ConnectionError, TimeoutError, OSError, ValueError) as exc:
            # Never swallow a consensus contradiction as a transient timeout.
            if isinstance(exc, ValueError) and ('different finalized' in str(exc)
                                               or 'DIVERGENCE' in str(exc)
                                               or 'diverged' in str(exc)):
                raise
        time.sleep(0.5)
    if final is None:
        raise TimeoutError(f'No matching four-validator certified receipt by deadline: {txid}; status UNKNOWN')
    return {'txid': txid, 'height': final['height'], 'block_hash': final['block_hash'],
            'amount_atomic': amount, 'validator_receipts': COUNT,
            'assertion': 'four localhost Rust certified journal RPC responses (research only)'}


def run(directory: Path, binary: Path, *, with_gateway: bool = False) -> None:
    """Foreground supervisor: stop all children on Ctrl-C; preserve WALs."""
    check_instance(directory)
    binary = binary.expanduser().absolute()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise ValueError(f'validator binary unavailable: {binary}; run cargo build --release --bin spider-validator')
    gateway_binary = binary.with_name('spider-wallet-gateway')
    if with_gateway and (not gateway_binary.is_file() or not os.access(gateway_binary, os.X_OK)):
        raise ValueError(f'native wallet gateway unavailable: {gateway_binary}; build --bin spider-wallet-gateway')
    # A second supervisor on the same journals is a double-signing hazard.
    # POSIX advisory lease; never proceed if it is already held or symlinked.
    import fcntl
    lock_path = directory / 'private' / 'supervisor.lock'
    lock_flags = os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0)
    lock_fd = os.open(lock_path, lock_flags, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        os.close(lock_fd)
        raise RuntimeError('another supervisor already owns validator journals') from exc
    def terminate_on_signal(_sig, _frame):
        raise KeyboardInterrupt()
    previous = signal.signal(signal.SIGTERM, terminate_on_signal)
    processes: list[subprocess.Popen] = []
    logs = []
    try:
        for i in range(COUNT):
            log = (directory / 'logs' / f'validator-{i}.log').open('ab')
            logs.append(log)
            process = subprocess.Popen([str(binary), str(directory / 'private' / f'validator-{i}.json')],
                                       stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                       close_fds=True)
            processes.append(process)
        if with_gateway:
            public = check_instance(directory)
            log = (directory / 'logs' / 'wallet-gateway.log').open('ab')
            logs.append(log)
            process = subprocess.Popen([str(gateway_binary),
                                        '--listen-port', str(public['gateway_port']),
                                        '--read-port', str(public['wallet_ports'][0]),
                                        '--submit-port', str(public['tx_ports'][0]),
                                        '--token-file', str(directory / 'private' / 'gateway.token'),
                                        '--db', str(directory / 'private' / 'gateway.sqlite3')],
                                       stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                       close_fds=True)
            processes.append(process)
        print(f'Four LOCAL Spider validators started (gateway={with_gateway}). PID: {[p.pid for p in processes]}', flush=True)
        print('Use a second terminal: python3 testnet/local_testnet.py status --directory INSTANCE', flush=True)
        print('CTRL+C stops all nodes. Genesis and WAL are preserved. NO PUBLIC INTERNET ACCESS.', flush=True)
        while True:
            for i, p in enumerate(processes):
                ret = p.poll()
                if ret is not None:
                    name = f'validator-{i}' if i < COUNT else 'wallet-gateway'
                    raise RuntimeError(f'{name} exited ({ret}); see logs/{name}.log')
            time.sleep(0.25)
    finally:
        for p in processes:
            if p.poll() is None:
                p.terminate()
        for p in processes:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        for log in logs:
            log.close()
        signal.signal(signal.SIGTERM, previous)
        os.close(lock_fd)


def cli() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest='command', required=True)
    for name in ('init', 'check', 'run', 'status', 'transfer'):
        cmd = subs.add_parser(name)
        cmd.add_argument('--directory', type=Path, required=True)
        if name == 'init':
            cmd.add_argument('--base-port', type=int, default=28600)
        if name == 'run':
            cmd.add_argument('--binary', type=Path, default=ROOT / 'target/release/spider-validator')
            cmd.add_argument('--with-gateway', action='store_true', help='start authenticated loopback wallet gateway')
        if name == 'status':
            cmd.add_argument('--min-height', type=int, default=1)
        if name == 'transfer':
            cmd.add_argument('--via-gateway', action='store_true', help='submit through authenticated gateway')
            cmd.add_argument('--amount-atomic', type=int, default=1_000_000_000)
            cmd.add_argument('--timeout', type=float, default=90.0)
    a = parser.parse_args()
    directory = assert_instance_dir(a.directory)
    if a.command == 'init':
        result = initialize(directory, a.base_port)
        print('CREATED LOCAL TESTNET (private keys in chmod 600 files).')
        print(json.dumps({k: v for k, v in result.items() if k in ('chain_id', 'genesis_hash', 'faucet_address', 'recipient_address', 'wallet_ports')}, indent=2))
    elif a.command == 'check':
        result = check_instance(directory)
        print(f'PASS 4 unique validators, private keys/config permissions, genesis {result["genesis_hash"]}, loopback mesh')
    elif a.command == 'run':
        run(directory, a.binary, with_gateway=a.with_gateway)
    elif a.command == 'status':
        states = chain_state(directory, min_height=a.min_height)
        print(json.dumps([{'validator': i, 'height': s['height'], 'latest_hash': s['latest_hash'], 'state_root': s['state_root']} for i, s in enumerate(states)], indent=2))
        print('PASS: same chain/genesis and identical certified block at highest common height')
    else:
        if a.timeout <= 0 or a.timeout > 600:
            parser.error('--timeout must be in 0..600 seconds')
        print(json.dumps(transfer(directory, a.amount_atomic, a.timeout, via_gateway=a.via_gateway), indent=2))


if __name__ == '__main__':
    os.umask(0o077)
    try:
        cli()
    except KeyboardInterrupt:
        print('STOP: validators terminated; WAL preserved', file=sys.stderr)
    except (ValueError, OSError, RuntimeError, TimeoutError, KeyError, TypeError) as exc:
        raise SystemExit(f'FAIL CLOSED: {exc}') from exc
