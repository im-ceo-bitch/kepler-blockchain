#!/usr/bin/env python3
"""Cold migration of an EXISTING names lab + one relay/mailbox. No genesis/key generation.
Run prepare on trusted source, verify/import on fresh, fenced VPS. Operator attests fencing.
The trusted checkpoint is independently verified by the operator/client, not by this script.
"""
import argparse
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import struct
import subprocess
import tempfile

CHAIN='spider-names-devnet-1'
ETC=Path('/etc/spider-cloud'); STATE=Path('/var/lib/spider-cloud'); OPT=Path('/opt/spider-cloud')
HEX=re.compile(r'[0-9a-f]{64}\Z')
UNITS=[f'spider-cloud-validator@{i}.service' for i in range(4)]+[f'spider-cloud-{x}.service' for x in ('gateway','relay','mailbox','push')]
MAX_BYTES=30*1024**3
MAX_ENTRIES=500000

def require(ok, msg):
    if not ok: raise ValueError(msg)

def sha(p):
    with p.open('rb') as f:
        h=hashlib.sha256()
        for chunk in iter(lambda:f.read(1024*1024),b''): h.update(chunk)
        return h.hexdigest()

def load(p,limit=4*1024**2):
    require(p.is_file() and not any(x.is_symlink() for x in (p,*p.parents)) and p.stat().st_nlink==1 and p.stat().st_size<=limit,'invalid JSON file')
    def pairs(v):
        d={}
        for k,x in v:
            require(k not in d,'duplicate JSON key'); d[k]=x
        return d
    return json.loads(p.read_bytes(),object_pairs_hook=pairs)

def put(p,data):
    p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('xb') as f:
        f.write((json.dumps(data,sort_keys=True,separators=(',',':'))+'\n').encode()); f.flush(); os.fsync(f.fileno())
    fsync_dir(p.parent)

def absolute(p):
    p=Path(os.path.abspath(p.expanduser())); require(not any(x.is_symlink() for x in (p,*p.parents)),'symlink path forbidden'); return p

def fsync_dir(p):
    fd=os.open(p,os.O_RDONLY|getattr(os,'O_DIRECTORY',0))
    try: os.fsync(fd)
    finally: os.close(fd)

def fail_walk(error): raise error

def tree(p):
    """Exact inventory, no symlink, hardlink, special files, traversal, or world-readable staging output."""
    require(p.is_dir() and not p.is_symlink(),'directory required')
    out={}; total=0
    for root,dirs,files in os.walk(p,followlinks=False,onerror=fail_walk):
        for name in sorted(dirs+files):
            f=Path(root)/name; rel=f.relative_to(p).as_posix(); s=f.lstat()
            require(len(out)<MAX_ENTRIES and re.fullmatch(r'[A-Za-z0-9_.\-/]{1,512}',rel) and all(x not in ('.','..') for x in Path(rel).parts),'invalid inventory path')
            if stat.S_ISDIR(s.st_mode): out[rel]={'type':'dir'}
            else:
                require(stat.S_ISREG(s.st_mode) and s.st_nlink==1,'links/special files forbidden')
                total+=s.st_size; require(total<=MAX_BYTES,'state size limit exceeded')
                out[rel]={'type':'file','size':s.st_size,'sha256':sha(f)}
    return out

def copy_tree(src,dst):
    before=tree(src); dst.mkdir(mode=0o700)
    for rel,v in sorted(before.items()):
        f=dst/rel
        if v['type']=='dir': f.mkdir(mode=0o700)
        else:
            with (src/rel).open('rb') as r, f.open('xb') as w:
                shutil.copyfileobj(r,w,1024*1024); w.flush(); os.fsync(w.fileno())
    require(tree(dst)==before and tree(src)==before,'source changed during cold copy')
    for rel,v in reversed(sorted(before.items())):
        if v['type']=='dir': fsync_dir(dst/rel)
    fsync_dir(dst)

def copy_file(src,dst,limit=MAX_BYTES):
    src=absolute(src); s=src.lstat(); require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<=limit,'regular source required')
    dst.parent.mkdir(parents=True,exist_ok=True)
    with src.open('rb') as r,dst.open('xb') as w:
        shutil.copyfileobj(r,w,1024*1024); w.flush(); os.fsync(w.fileno())
    fsync_dir(dst.parent)
    require(sha(src)==sha(dst),'file changed during copy')

def u64(x):
    require(type(x) is int and 0<=x<2**64,'invalid u64'); return struct.pack('>Q',x)

def text(x):
    b=x.encode(); return struct.pack('>I',len(b))+b

def digest(x): return hashlib.sha256(x).hexdigest()

def genesis_hash(g):
    require(set(g)=={'chain_id','timestamp_ms','assets','accounts'} and g['chain_id']==CHAIN and g['assets']==[{'id':'SPD','decimals':9,'initial_supply':0}] and g['accounts']=={},'unsupported genesis (names devnet only)')
    state=b'SPIDER/STATE/V1\0'+u64(1)+text('SPD')+b'\x09'+u64(0)+u64(0)+u64(0)
    return digest(b'SPIDER/GENESIS/V1\0'+text(CHAIN)+u64(g['timestamp_ms'])+text(digest(state)))

def public_key(seed):
    require(isinstance(seed,str) and HEX.fullmatch(seed),'invalid private validator key')
    # RFC 8410 Ed25519 PKCS#8 DER. Key sent via stdin, never on command line.
    p=subprocess.run(['openssl','pkey','-inform','DER','-pubout','-outform','DER'],input=bytes.fromhex('302e020100300506032b657004220420'+seed),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=True).stdout
    require(len(p)==44 and p[:12]==bytes.fromhex('302a300506032b6570032100'),'invalid public key'); return p[12:].hex()

def checkpoint(c):
    require(type(c)==dict and set(c)=={'chain_id','genesis_hash','validator_set_hash','height','latest_hash','state_root','identity_state_root'} and c['chain_id']==CHAIN and type(c['height']) is int and 0<c['height']<2**64 and all(isinstance(c[k],str) and HEX.fullmatch(c[k]) for k in ('genesis_hash','validator_set_hash','latest_hash','state_root','identity_state_root')),'invalid independently verified checkpoint')
    return c

def network(n,c):
    require(n['chain_id']==CHAIN and n['genesis_hash']==c['genesis_hash'] and n['validator_set_hash']==c['validator_set_hash'],'network pin mismatch')
    v=n['validators']; members=v['members']; base=n['base_port']
    require(type(base) is int and 1024<=base<=65505 and v['chain_id']==CHAIN and v['genesis_hash']==c['genesis_hash'] and len(members)==4,'unsupported network layout')
    keys=[m['public_key'] for m in members]; require(keys==sorted(set(keys)) and all(HEX.fullmatch(k) for k in keys) and all(set(m)=={'public_key','power'} and type(m['power']) is int and m['power']==1 for m in members),'invalid validator set')
    h=digest(b'SPIDER/BFT/VALIDATORS/V1\0'+text(CHAIN)+text(c['genesis_hash'])+u64(4)+b''.join(text(k)+u64(1) for k in keys))
    require(h==c['validator_set_hash'],'validator set commitment mismatch'); return base,v,set(keys)

def inspect_state(payload,c,n):
    base,v,keys=network(n,c); seen=set(); common={}; heights=[]
    for i in range(4):
        cfg=load(payload/f'etc/validator-{i}.json'); d=payload/f'state/validator-{i}'
        require(cfg['directory']==str(STATE/f'validator-{i}') and genesis_hash(cfg['genesis'])==c['genesis_hash'] and cfg['validators']==v and cfg['wallet_devnet_live'] is True,'validator config mismatch')
        require(cfg['listen']==f'127.0.0.1:{base+i}' and cfg['tx_listen']==f'127.0.0.1:{base+10+i}' and cfg['wallet_listen']==f'127.0.0.1:{base+20+i}' and cfg['peers']==[f'127.0.0.1:{base+j}' for j in range(4) if j!=i],'validator port/peer mismatch')
        key=public_key(cfg['key_hex']); require(key in keys and key not in seen,'validator key mismatch'); seen.add(key)
        require(load(d/'signer/identity.json')=={'set_hash':c['validator_set_hash'],'signer':key} and (d/'signer/votes').is_dir() and (d/'signer/locks').is_dir() and (d/'signer/OWNER').is_file(),'missing signer safety state')
        journal=d/'certified'; require(load(journal/'manifest.json')=={'chain_id':CHAIN,'genesis_hash':c['genesis_hash'],'set_hash':c['validator_set_hash']} and (journal/'LOCK').is_file(),'journal pin/lock mismatch')
        names=sorted(x.name for x in journal.iterdir() if x.name not in ('LOCK','manifest.json'))
        require(len(names)>=c['height'],'checkpoint missing from validator')
        previous=c['genesis_hash']
        for h,name in enumerate(names,1):
            require(name==f'{h:020}.json','journal height gap or scratch file')
            record=load(journal/name); prop=record['proposal']; b=prop['block']; bh=b['hash']
            require(prop['height']==h and b['height']==h and HEX.fullmatch(bh) and b['prev_hash']==previous,'journal continuity mismatch')
            require(common.setdefault(h,bh)==bh,'conflicting certified histories')
            if h==c['height']: require(bh==c['latest_hash'] and b['state_root']==c['state_root'] and b['identity']['state_root']==c['identity_state_root'],'checkpoint block/state mismatch')
            previous=bh
        reactor=load(d/'reactor.json',64*1024**2)
        require(reactor['set_hash']==c['validator_set_hash'] and type(reactor['height']) is int and 0<reactor['height']<=len(names)+1,'reactor state mismatch')
        heights.append(len(names))
    require((payload/'etc/gateway.token').read_text().strip() and HEX.fullmatch((payload/'etc/gateway.token').read_text().strip()),'invalid gateway token')
    return heights

def env_write(path,values):
    require(all(re.fullmatch(r'[A-Za-z0-9_./:-]+',str(v)) for v in values.values()),'invalid environment value')
    path.write_text(''.join(f'{k}={v}\n' for k,v in values.items()))

def addr(value,kind,public=False):
    # Deliberately limited IPv4/IPv6/DNS TCP and QUIC v1 multiaddrs, no shell expansions.
    pattern=r'/(?:ip4|ip6|dns4|dns6|dns)/[A-Za-z0-9.:-]+/'+(r'tcp/[0-9]+' if kind=='tcp' else r'udp/[0-9]+/quic-v1')
    require(re.fullmatch(pattern+(r'/p2p/[A-Za-z0-9]+' if public else ''),value),'unsupported multiaddr')
    port=int(value.split('/')[4]); require(1024<=port<=65535,'invalid node port'); return value

def peer_id(path):
    # Existing Spider nodes generate Ed25519 libp2p protobuf keys only.
    raw=path.read_bytes(); require(len(raw)==68 and raw[:4]==bytes.fromhex('08011240'),'unsupported libp2p private key encoding')
    pub=bytes.fromhex(public_key(raw[4:36].hex())); require(raw[36:]==pub,'libp2p key public part mismatch')
    value=int.from_bytes(b'\x00\x24\x08\x01\x12\x20'+pub,'big'); alphabet='123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'; out=''
    while value: value,d=divmod(value,58); out=alphabet[d]+out
    return '1'+out

def node_env(path, keys):
    lines=path.read_text().splitlines(); require(len(lines)==len(keys),'invalid environment file')
    values={}
    for line in lines:
        k,sep,v=line.partition('='); require(sep and k in keys and k not in values and re.fullmatch(r'[A-Za-z0-9_./:-]+',v),'invalid environment file'); values[k]=v
    return values

def verify_nodes(payload,base):
    gateway=node_env(payload/'etc/gateway.env',{'GATEWAY_PORT','READ_PORT','SUBMIT_PORT'})
    require(gateway=={'GATEWAY_PORT':str(base+30),'READ_PORT':str(base+20),'SUBMIT_PORT':str(base+10)},'gateway port mismatch')
    relay=node_env(payload/'etc/relay.env',{'LISTEN_TCP','PUBLIC_TCP','LISTEN_QUIC'}); mailbox=node_env(payload/'etc/mailbox.env',{'LISTEN_ADDRESS'})
    rt=addr(relay['LISTEN_TCP'],'tcp'); rp=addr(relay['PUBLIC_TCP'],'tcp',True); rq=addr(relay['LISTEN_QUIC'],'quic'); ml=addr(mailbox['LISTEN_ADDRESS'],'tcp')
    relay_id=peer_id(payload/'state/relay/key.protobuf'); mailbox_id=peer_id(payload/'state/mailbox/key.protobuf')
    require(rp.split('/')[-1]==relay_id and relay_id!=mailbox_id,'relay peer pin mismatch or duplicate node identity')
    ports=[int(x.split('/')[4]) for x in (rt,rq,ml)]; require(ports[0]==int(rp.split('/')[4]) and ports[0]==ports[1] and ports[0]!=ports[2] and not any(base<=p<=base+30 for p in ports),'node port conflicts; single-host firewall expects common relay TCP/QUIC port')
    require(HEX.fullmatch((payload/'state/mailbox/admission.hex').read_text().strip()),'invalid mailbox admission')
    return {'relay_peer_id':relay_id,'mailbox_peer_id':mailbox_id}

def sqlite_copy(source,dest,required):
    """Copy cold DB and WAL as-is to isolated staging, then consolidate there only."""
    copy_file(source,dest)
    wal=Path(str(source)+'-wal')
    if wal.exists() or wal.is_symlink(): copy_file(wal,Path(str(dest)+'-wal'))
    with sqlite3.connect(dest) as db:
        require(db.execute('PRAGMA integrity_check').fetchall()==[('ok',)],'SQLite integrity failure')
        require(required<=set(r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")),'unexpected SQLite schema')
        require(not db.execute('PRAGMA foreign_key_check').fetchone(),'SQLite FK failure')
        require(db.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()[0]==0,'SQLite checkpoint busy')
    # sqlite connection context manager commits but doesn't close, so explicitly close.
    db.close()
    with dest.open('rb') as f: os.fsync(f.fileno())
    for suffix in ('-wal','-shm'):
        p=Path(str(dest)+suffix)
        if p.exists():
            require(suffix=='-shm' or p.stat().st_size==0,'uncheckpointed WAL'); p.unlink()

def prepare(a):
    require(a.confirm_source_fenced,'stop/fence all source writers first')
    source=absolute(a.names); output=absolute(a.output); require(not output.exists() and output.parent.is_dir() and output!=source and source not in output.parents,'new output outside source required')
    c=checkpoint(load(a.checkpoint)); n=load(source/'network.json'); base,_,_=network(n,c)
    require(set(n)=={'chain_id','genesis_hash','validator_set_hash','validators','base_port','scope'} and set(n['validators'])=={'chain_id','genesis_hash','members'} and n['scope']=='localhost research, zero SPD supply','unexpected public manifest fields')
    require(a.confirm_source_fenced,'source fencing required')
    # The lab supervisor uses flock on this stable inode. Do not remove it.
    lockpath=source/'private/supervisor.lock'
    require(lockpath.is_file() and not lockpath.is_symlink(),'existing supervisor lock required; stop original names lab cleanly')
    with lockpath.open('rb') as supervisor, tempfile.TemporaryDirectory(dir=output.parent,prefix='.spider-migrate-') as tmp:
        fcntl.flock(supervisor,fcntl.LOCK_EX|fcntl.LOCK_NB)
        bundle=Path(tmp)/'bundle'; payload=bundle/'payload'; (payload/'etc').mkdir(parents=True); (payload/'state').mkdir()
        for i in range(4):
            cfg=load(source/f'private/validator-{i}.json'); require(absolute(Path(cfg['directory']))==source/f'data-{i}','source directory differs from supported lab layout')
            copy_tree(source/f'data-{i}',payload/f'state/validator-{i}'); cfg['directory']=str(STATE/f'validator-{i}'); put(payload/f'etc/validator-{i}.json',cfg)
        copy_file(source/'private/gateway.token',payload/'etc/gateway.token',4096)
        env_write(payload/'etc/gateway.env',{'GATEWAY_PORT':base+30,'READ_PORT':base+20,'SUBMIT_PORT':base+10})
        for role,path in [('relay',a.relay_key),('mailbox',a.mailbox_key)]:
            copy_file(path,payload/f'state/{role}/key.protobuf',4096)
        copy_file(a.admission,payload/'state/mailbox/admission.hex',4096)
        require(HEX.fullmatch((payload/'state/mailbox/admission.hex').read_text().strip()),'invalid mailbox admission')
        sqlite_copy(absolute(a.mailbox_db),payload/'state/mailbox/mailbox.sqlite',{'mailboxes','packets'})
        env_write(payload/'etc/relay.env',{'LISTEN_TCP':addr(a.relay_listen,'tcp'),'PUBLIC_TCP':addr(a.relay_public,'tcp',True),'LISTEN_QUIC':addr(a.relay_quic,'quic')})
        env_write(payload/'etc/mailbox.env',{'LISTEN_ADDRESS':addr(a.mailbox_listen,'tcp')})
        # APNs is opt-in and may only refer to the same mailbox.
        if a.push_config:
            cfg=load(absolute(a.push_config),512*1024)
            require(set(cfg)=={'environment','topic','certificate','mailbox_db','state_db','routes'} and cfg['environment'] in ('sandbox','production') and cfg['topic']=='com.spyder.wallet' and absolute(Path(cfg['mailbox_db']))==absolute(a.mailbox_db),'APNs config/mailbox mismatch')
            routes=cfg['routes']; require(isinstance(routes,list) and len(routes)<=1024 and all(set(r)=={'mailbox','token'} and HEX.fullmatch(r['mailbox']) and re.fullmatch(r'[0-9a-f]{32,256}',r['token']) and len(r['token'])%2==0 for r in routes) and len({r['mailbox'] for r in routes})==len(routes),'invalid APNs routes')
            copy_file(Path(cfg['certificate']),payload/'state/push/certificate.pem',1024*1024)
            sqlite_copy(absolute(Path(cfg['state_db'])),payload/'state/push/state.sqlite',{'seen','devices'})
            cfg.update(certificate=str(STATE/'push/certificate.pem'),state_db=str(STATE/'push/state.sqlite'),mailbox_db=str(STATE/'mailbox/mailbox.sqlite'))
            put(payload/'etc/push.json',cfg)
        heights=inspect_state(payload,c,n)
        put(bundle/'manifest.json',{'schema':1,'scope':'single-host-pilot','checkpoint':c,'network':n,'heights':heights,'peers':verify_nodes(payload,base),'files':tree(payload)})
        fsync_dir(payload/'etc'); fsync_dir(payload/'state'); fsync_dir(payload); fsync_dir(bundle); os.rename(bundle,output); fsync_dir(output.parent)
    print('Private cold bundle ready; SHA256 manifest:',sha(output/'manifest.json'))

def verify(bundle,expected):
    bundle=absolute(bundle); f=bundle/'manifest.json'; require(f.is_file() and not f.is_symlink() and f.stat().st_nlink==1 and f.stat().st_size<=256*1024**2 and HEX.fullmatch(expected) and sha(f)==expected,'trusted manifest digest mismatch')
    require(set(x.name for x in bundle.iterdir())=={'manifest.json','payload'},'unexpected bundle content')
    m=load(bundle/'manifest.json',256*1024**2); require(m['schema']==1 and m['scope']=='single-host-pilot','invalid bundle')
    p=bundle/'payload'; require(tree(p)==m['files'],'state inventory/hash mismatch')
    etc_expected={f'validator-{i}.json' for i in range(4)}|{'gateway.token','gateway.env','relay.env','mailbox.env'}
    push=(p/'etc/push.json').is_file()
    if push: etc_expected.add('push.json')
    require(set(x.name for x in (p/'etc').iterdir())==etc_expected and set(x.name for x in (p/'state').iterdir())==({f'validator-{i}' for i in range(4)}|{'relay','mailbox'}|({'push'} if push else set())),'unexpected state roots')
    if push: require(set(x.name for x in (p/'state/push').iterdir())=={'certificate.pem','state.sqlite'},'unexpected APNs state files')
    require(set(x.name for x in (p/'state/relay').iterdir())=={'key.protobuf'} and set(x.name for x in (p/'state/mailbox').iterdir())=={'key.protobuf','admission.hex','mailbox.sqlite'},'unexpected mailbox/relay files')
    require(inspect_state(p,checkpoint(m['checkpoint']),m['network'])==m['heights'] and verify_nodes(p,m['network']['base_port'])==m['peers'],'state verification mismatch'); return m

def stopped():
    for u in UNITS:
        x=subprocess.check_output(['systemctl','show',u,'-p','ActiveState','--value'],text=True).strip(); require(x in ('inactive','failed'),'all Spider Cloud services must be stopped')

def root_host():
    require(os.geteuid()==0 and os.uname().sysname=='Linux' and os.uname().machine=='x86_64','root Linux x86_64 required')
    for p in (ETC,STATE,OPT):
        s=p.lstat(); require(not any(x.is_symlink() for x in p.parents) and stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,'unsafe host root')

def owner(p,user):
    import pwd,grp
    u=pwd.getpwnam(user); g=grp.getgrnam(user)
    for x in [p]+list(p.rglob('*')) if p.is_dir() else [p]:
        os.chown(x,u.pw_uid,g.gr_gid,follow_symlinks=False); x.chmod(0o700 if x.is_dir() else 0o600)

def import_bundle(a):
    root_host(); require(a.confirm_source_fenced,'source fencing required'); stopped()
    require(not (ETC/'migration-approved').exists() and not (ETC/'migration-import.json').exists() and (OPT/'current').is_symlink(),'fresh selected host required')
    # Lock also used by release staging/selection; never overwrite state.
    with (OPT/'.stage.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX); stopped()
        require(not (ETC/'migration-approved').exists() and not (ETC/'migration-import.json').exists(),'migration already started')
        with tempfile.TemporaryDirectory(dir=STATE,prefix='.import-') as tmp:
            snapshot=Path(tmp)/'bundle'; copy_tree(absolute(a.bundle),snapshot); m=verify(snapshot,a.manifest_sha256); p=snapshot/'payload'
            for x in (p/'etc').iterdir(): require(not (ETC/x.name).exists() and not (ETC/x.name).is_symlink(),'config already exists')
            for x in (p/'state').iterdir():
                dest=STATE/x.name; require(dest.is_dir() and not dest.is_symlink() and not any(dest.iterdir()),'destination state not empty')
            # All validation precedes mutation. Partial failure is fail-closed, no marker/start.
            for x in (p/'state').iterdir():
                user='spider-v'+x.name[-1] if x.name.startswith('validator-') else ('spider-mailbox' if x.name=='push' else 'spider-'+x.name)
                owner(x,user); dest=STATE/x.name; dest.rmdir(); os.rename(x,dest)
            for x in (p/'etc').iterdir():
                user='spider-v'+x.name[-6] if x.name.startswith('validator-') else ('spider-gateway' if x.name=='gateway.token' else ('spider-mailbox' if x.name=='push.json' else 'root'))
                owner(x,user)
                # Copy across filesystems, exclusive destination, then ownership.
                dest=ETC/x.name; copy_file(x,dest); owner(dest,user)
            fsync_dir(STATE); fsync_dir(ETC)
            put(ETC/'migration-import.json',{'schema':1,'manifest_sha256':a.manifest_sha256,'checkpoint':m['checkpoint'],'heights':m['heights'],'network':m['network'],'peers':m['peers'],'files':m['files'],'release':(OPT/'current').resolve().name})
    print('Cold state imported; no service started. Keep source fenced.')

def source_checkpoint(a):
    # Candidate only: compare four local native RPCs, independently pinned set/genesis.
    source=absolute(a.names); n=load(source/'network.json'); pins={'genesis_hash':a.expected_genesis,'validator_set_hash':a.expected_validator_set}
    require(all(HEX.fullmatch(v) for v in pins.values()),'reviewed source pins required'); base,_,_=network(n,pins)
    def fetch(port,path):
        conn=http.client.HTTPConnection('127.0.0.1',port,timeout=5)
        try:
            conn.request('GET',path); res=conn.getresponse(); require(res.status==200,'source RPC unavailable'); body=res.read(4*1024**2+1); require(len(body)<=4*1024**2,'source RPC too large'); return json.loads(body)
        finally: conn.close()
    statuses=[fetch(base+20+i,'/v1/status') for i in range(4)]
    require(all(s['chain_id']==CHAIN and s['genesis_hash']==a.expected_genesis and s['finality']=='verified_bft_evidence_research' and s['real_spd'] is False and s['real_usdt'] is False and type(s['height']) is int and s['height']>0 for s in statuses),'source RPC pin mismatch')
    height=min(s['height'] for s in statuses); blocks=[fetch(base+20+i,f'/v1/identity/evidence/{height}')['proposal']['block'] for i in range(4)]
    b=blocks[0]; require(all(x==b for x in blocks) and b['height']==height,'source checkpoint disagreement')
    c=checkpoint({'chain_id':CHAIN,**pins,'height':height,'latest_hash':b['hash'],'state_root':b['state_root'],'identity_state_root':b['identity']['state_root']})
    put(absolute(a.output),c); print('Candidate checkpoint saved. Independently verify its finality via trusted client before fencing/migration.')

def main():
    os.umask(0o077); p=argparse.ArgumentParser(description=__doc__); s=p.add_subparsers(dest='cmd',required=True)
    q=s.add_parser('checkpoint'); q.add_argument('--names',type=Path,required=True); q.add_argument('--output',type=Path,required=True); q.add_argument('--expected-genesis',required=True); q.add_argument('--expected-validator-set',required=True)
    q=s.add_parser('prepare')
    for n in ('names','checkpoint','output','relay-key','mailbox-key','mailbox-db','admission'): q.add_argument('--'+n,type=Path,required=True)
    for n in ('relay-listen','relay-public','relay-quic','mailbox-listen'): q.add_argument('--'+n,required=True)
    q.add_argument('--push-config',type=Path,help='optional existing private APNs config and persisted state')
    q.add_argument('--confirm-source-fenced',action='store_true')
    for cmd in ('verify','import'):
        q=s.add_parser(cmd); q.add_argument('--bundle',type=Path,required=True); q.add_argument('--manifest-sha256',required=True)
        if cmd=='import': q.add_argument('--confirm-source-fenced',action='store_true')
    a=p.parse_args()
    try:
        if a.cmd=='checkpoint': source_checkpoint(a)
        elif a.cmd=='prepare': prepare(a)
        elif a.cmd=='verify': verify(a.bundle,a.manifest_sha256); print('Cold bundle structurally verified; native cryptographic replay still required.')
        else: import_bundle(a)
    except (ValueError,KeyError,TypeError,AttributeError,IndexError,OSError,sqlite3.Error,subprocess.CalledProcessError,http.client.HTTPException) as e:
        # Never echo input data or key material.
        # ValueError from parsers may embed private input. Suppress exception contents.
        p.exit(1,'BLOCKED: migration validation failed ('+type(e).__name__+'). Review private inputs locally.\n')
if __name__=='__main__': main()
