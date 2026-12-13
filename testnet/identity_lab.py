#!/usr/bin/env python3
"""Fresh localhost identity research network; no real money or user keys.
Does not modify existing Spider Devnet. Requires Python cryptography.
"""
import argparse
import json
import time
import os, secrets, subprocess, signal, fcntl
from pathlib import Path
from urllib.request import Request, urlopen
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from local_testnet import canonical_genesis, pubkey, seed, dump_private, assert_instance_dir, u64, encode_str
import hashlib

CHAIN = 'spider-identity-devnet-1'
NAMES_CHAIN = 'spider-names-devnet-1'

def checked_chain(chain):
    if chain not in (CHAIN, NAMES_CHAIN):
        raise ValueError('unsupported identity lab chain')
    return chain


def init(directory, base, *, chain=CHAIN):
    chain = checked_chain(chain)
    directory = assert_instance_dir(directory)
    if not 1024 <= base <= 65505:
        raise ValueError('invalid base port')
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    private = directory / 'private'
    private.mkdir(mode=0o700)
    (directory/'logs').mkdir(mode=0o700)
    with (private/'gateway.token').open('x') as f:
        os.fchmod(f.fileno(),0o600); f.write(secrets.token_hex(32)+'\n')
    keys = [Ed25519PrivateKey.generate() for _ in range(4)]
    g = {'chain_id': chain, 'timestamp_ms': int(time.time()*1000),
         'assets': [{'id':'SPD','decimals':9,'initial_supply':0}], 'accounts':{}}
    fingerprint = canonical_genesis(g)
    members = sorted([{'public_key':pubkey(k).hex(),'power':1} for k in keys],key=lambda m:m['public_key'])
    validators = {'chain_id':chain,'genesis_hash':fingerprint,'members':members}
    set_bytes = b'SPIDER/BFT/VALIDATORS/V1\0'+encode_str(chain)+encode_str(fingerprint)+u64(len(members))
    for m in members:
        set_bytes += encode_str(m['public_key'])+u64(m['power'])
    set_hash = hashlib.sha256(set_bytes).hexdigest()
    for i,k in enumerate(keys):
        cfg = {'genesis':g,'validators':validators,'key_hex':seed(k).hex(),
               'directory':str(directory/f'data-{i}'),'listen':f'127.0.0.1:{base+i}',
               'peers':[f'127.0.0.1:{base+j}' for j in range(4) if i!=j],
               'target_height':10,'timeout_ms':1500,'duration_ms':30000,'wallet_devnet_live':True,
               'tx_listen':f'127.0.0.1:{base+10+i}','wallet_listen':f'127.0.0.1:{base+20+i}'}
        dump_private(private/f'validator-{i}.json',cfg)
    public = {'chain_id':chain,'genesis_hash':fingerprint,'validator_set_hash':set_hash,
              'validators':validators,'base_port':base,'scope':'localhost research, zero SPD supply'}
    dump_private(directory/'network.json',public)
    print(json.dumps(public,indent=2))


def rpc(port,path,body=None):
    payload = None if body is None else json.dumps(body,separators=(',',':')).encode()
    req = Request(f'http://127.0.0.1:{port}{path}',data=payload,headers={'Content-Type':'application/json'} if payload else {})
    with urlopen(req,timeout=5) as r:
        data=r.read(65537)
        if len(data)>65536: raise ValueError('unexpected RPC size')
        return r.status,json.loads(data)


def register(directory, node, *, chain=CHAIN):
    chain = checked_chain(chain)
    if not 0 <= node < 4: raise ValueError('node must be 0..3')
    directory = assert_instance_dir(directory)
    network=json.loads((directory/'network.json').read_text())
    if network['chain_id']!=chain: raise ValueError('not the identity lab')
    base=network['base_port']
    if not 1024 <= base <= 65505: raise ValueError('invalid port')
    status=rpc(base+20+node,'/v1/status')[1]
    if status['chain_id']!=chain or status['genesis_hash']!=network['genesis_hash']: raise ValueError('wrong network')
    # Local synthetic test keys only. Never import a production wallet here.
    testkeys=directory/'private'/'identity-test.json'
    if not testkeys.exists():
        root,controller=[Ed25519PrivateKey.generate() for _ in range(2)]
        dump_private(testkeys,{'root':seed(root).hex(),'controller':seed(controller).hex()})
    else:
        saved=json.loads(testkeys.read_text()); root=Ed25519PrivateKey.from_private_bytes(bytes.fromhex(saved['root'])); controller=Ed25519PrivateKey.from_private_bytes(bytes.fromhex(saved['controller']))
    identity=pubkey(root).hex(); first=status['height']+1; last=first+128
    payload={'version':1,'chain_id':chain,'genesis_hash':network['genesis_hash'],'identity_id':identity,
             'sequence':0,'valid_from':first,'valid_until':last,'author_key':identity,
             'operation':{'kind':'identity_register','controller_key':pubkey(controller).hex()}}
    message=(b'SPIDER/IDENTITY/OP/V1\0'+b'\x01'+encode_str(chain)+bytes.fromhex(network['genesis_hash'])+pubkey(root)+u64(0)+u64(first)+u64(last)+pubkey(root)+b'\x01'+pubkey(controller))
    proof=b'SPIDER/IDENTITY/KEY-PROOF/V1\0'+len(message).to_bytes(4,'big')+message
    envelope={'payload':payload,'signature':root.sign(message).hex(),'key_proof':controller.sign(proof).hex()}
    code,response=rpc(base+10+node,'/v1/identity/operations',envelope)
    print(json.dumps({'http_status':code,'identity_id':identity,'response':response,'note':'202 is local queue acceptance only. Verify certified evidence and snapshot separately.'},indent=2))


def validate_names_instance(directory, public):
    """Fail before spawning if the names lab manifest or key files were replaced."""
    import re, stat
    base = public['base_port']
    if (public['chain_id'] != NAMES_CHAIN or type(base) is not int or not 1024 <= base <= 65505
            or not re.fullmatch('[0-9a-f]{64}', public['genesis_hash'])):
        raise ValueError('wrong names lab network')
    validators = public['validators']
    members = validators['members']
    if (validators['chain_id'] != NAMES_CHAIN or validators['genesis_hash'] != public['genesis_hash']
            or len(members) != 4 or any(set(m) != {'public_key', 'power'} or type(m['power']) is not int
                or m['power'] != 1 or not re.fullmatch('[0-9a-f]{64}', m['public_key']) for m in members)
            or [m['public_key'] for m in members] != sorted({m['public_key'] for m in members})):
        raise ValueError('invalid names validator set')
    raw = b'SPIDER/BFT/VALIDATORS/V1\0' + encode_str(NAMES_CHAIN) + encode_str(public['genesis_hash']) + u64(4)
    for member in members:
        raw += encode_str(member['public_key']) + u64(member['power'])
    if hashlib.sha256(raw).hexdigest() != public['validator_set_hash']:
        raise ValueError('names validator commitment mismatch')
    private = directory / 'private'
    for folder in (directory, private, directory / 'logs'):
        meta = folder.lstat()
        if not stat.S_ISDIR(meta.st_mode) or meta.st_mode & 0o077:
            raise ValueError('private lab directories must be private regular directories')
    seen = set()
    for i in range(4):
        path = private / f'validator-{i}.json'
        meta = path.lstat()
        if not stat.S_ISREG(meta.st_mode) or meta.st_mode & 0o077:
            raise ValueError('private validator configuration required')
        conf = json.loads(path.read_text())
        key = pubkey(Ed25519PrivateKey.from_private_bytes(bytes.fromhex(conf['key_hex']))).hex()
        if key in seen or key not in {m['public_key'] for m in members}:
            raise ValueError('validator key mismatch')
        seen.add(key)
        if (conf['genesis']['chain_id'] != NAMES_CHAIN or conf['validators'] != validators
                or canonical_genesis(conf['genesis']) != public['genesis_hash']
                or conf['directory'] != str(directory / f'data-{i}')
                or conf['listen'] != f'127.0.0.1:{base+i}'
                or conf['wallet_listen'] != f'127.0.0.1:{base+20+i}'
                or conf['tx_listen'] != f'127.0.0.1:{base+10+i}'
                or conf['peers'] != [f'127.0.0.1:{base+j}' for j in range(4) if i != j]
                or conf['wallet_devnet_live'] is not True or conf['genesis']['accounts'] != {}
                or conf['genesis']['assets'] != [{'id':'SPD','decimals':9,'initial_supply':0}]):
            raise ValueError('invalid names lab scope')
        assert_instance_dir(Path(conf['directory']))
    token = private / 'gateway.token'
    meta = token.lstat()
    if not stat.S_ISREG(meta.st_mode) or meta.st_mode & 0o077 or not re.fullmatch('[0-9a-f]{64}', token.read_text().strip()):
        raise ValueError('invalid private gateway token')


def run(directory,binary,gateway_binary=None, *, chain=CHAIN):
    """Foreground lab supervisor; never opens public sockets or modifies legacy network."""
    chain = checked_chain(chain)
    directory=assert_instance_dir(directory); binary=binary.expanduser().absolute()
    if not binary.is_file() or not os.access(binary,os.X_OK): raise ValueError('build spider-validator first')
    gateway_binary = (gateway_binary.expanduser().absolute() if gateway_binary is not None
                      else binary.with_name('spider-identity-gateway'))
    if not gateway_binary.is_file() or not os.access(gateway_binary,os.X_OK):
        raise ValueError('build spider-identity-gateway first; no automatic Python fallback')
    public=json.loads((directory/'network.json').read_text()); base=public['base_port']
    if public['chain_id']!=chain or not 1024<=base<=65505: raise ValueError('wrong lab network')
    private=directory/'private'; logs=directory/'logs'; logs.mkdir(mode=0o700,exist_ok=True)
    if chain == NAMES_CHAIN:
        validate_names_instance(directory, public)
    for i in range(4):
        conf=json.loads((private/f'validator-{i}.json').read_text())
        if conf['genesis']['chain_id']!=chain or conf['validators']!=public['validators'] or canonical_genesis(conf['genesis'])!=public['genesis_hash'] or conf['listen']!=f'127.0.0.1:{base+i}' or conf['wallet_listen']!=f'127.0.0.1:{base+20+i}' or conf['tx_listen']!=f'127.0.0.1:{base+10+i}' or conf['directory']!=str(directory/f'data-{i}'): raise ValueError('invalid lab config')
    fd=os.open(private/'supervisor.lock',os.O_CREAT|os.O_RDWR|getattr(os,'O_NOFOLLOW',0),0o600)
    children=[]; handles=[]
    def stop(*_): raise KeyboardInterrupt()
    prior=signal.signal(signal.SIGTERM,stop)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        for i in range(4):
            log=(logs/f'validator-{i}.log').open('ab');handles.append(log)
            children.append(subprocess.Popen([str(binary),str(private/f'validator-{i}.json')],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,close_fds=True))
        log=(logs/'identity-gateway.log').open('ab');handles.append(log)
        children.append(subprocess.Popen([str(gateway_binary),'--listen',str(base+30),'--read-port',str(base+20),'--submit-port',str(base+10),'--token-file',str(private/'gateway.token')],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,close_fds=True))
        print(f'Identity lab only: loopback gateway 127.0.0.1:{base+30}; trusted pins: {directory / "network.json"}',flush=True)
        while True:
            if any(p.poll() is not None for p in children): raise RuntimeError('child exited; inspect local logs')
            time.sleep(.25)
    except KeyboardInterrupt: pass
    finally:
        for p in children:
            if p.poll() is None:p.terminate()
        for p in children:
            try:p.wait(timeout=5)
            except subprocess.TimeoutExpired:p.kill();p.wait()
        for f in handles:f.close()
        os.close(fd);signal.signal(signal.SIGTERM,prior)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='action',required=True)
    p=sub.add_parser('init');p.add_argument('directory',type=Path);p.add_argument('--base-port',type=int,default=29300)
    p=sub.add_parser('run');p.add_argument('directory',type=Path);p.add_argument('--binary',type=Path,default=Path('target/release/spider-validator'));p.add_argument('--gateway-binary',type=Path)
    p=sub.add_parser('register');p.add_argument('directory',type=Path);p.add_argument('--node',type=int,default=0)
    args=parser.parse_args()
    if args.action=='init': init(args.directory,args.base_port)
    elif args.action=='run': run(args.directory,args.binary,args.gateway_binary)
    else: register(args.directory,args.node)
