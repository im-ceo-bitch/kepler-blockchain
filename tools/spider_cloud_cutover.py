#!/usr/bin/env python3
"""Fenced, single-host Spider pilot activation and bounded operational acceptance.
No automatic rollback of validator state. No public-production certification.
"""
import argparse
import fcntl
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import time

# Explicit sibling imports also work with python3 -I. Install these helpers in a root-owned directory.
def sibling(name):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).resolve().with_name(name+'.py'))
    module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module); return module
m=sibling('spider_cloud_migrate'); r=sibling('spider_cloud_release')
ETC=m.ETC; STATE=m.STATE; OPT=m.OPT
VALIDATORS=m.UNITS[:4]; CORE=m.UNITS[:-1]; PUSH=m.UNITS[-1]

def require(ok,msg): m.require(ok,msg)

def cmd(*args):
    return subprocess.run(args,check=True,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,timeout=120).stdout.strip()

def system(*args): return cmd('systemctl',*args)

def trusted_file(p,uid=0):
    s=p.lstat(); require(stat.S_ISREG(s.st_mode) and s.st_uid==uid and not s.st_mode&0o022,'unsafe trusted file')
    return p

def imported():
    m.root_host(); path=trusted_file(ETC/'migration-import.json'); record=m.load(path,256*1024**2)
    require(record['schema']==1 and m.HEX.fullmatch(record['manifest_sha256']),'invalid import record'); m.checkpoint(record['checkpoint']); m.network(record['network'],record['checkpoint']); return record

def selected(record):
    cur=OPT/'current'; require(cur.is_symlink() and os.readlink(cur)==f"releases/{record['release']}",'release selection mismatch')
    root=cur.resolve(); require(root.parent==OPT/'releases','unexpected runtime path')
    manifest=r.parse_json(trusted_file(root/'manifest.json').read_bytes()); r.validate_manifest(manifest)
    require(str(manifest['sequence'])==record['release'],'release sequence mismatch')
    require(set(x.relative_to(root).as_posix() for x in root.rglob('*') if not x.is_dir())==set(r.FILES),'unexpected runtime content')
    for folder in (root,root/'bin',root/'ops',root/'systemd'):
        meta=folder.lstat(); require(stat.S_ISDIR(meta.st_mode) and meta.st_uid==0 and not meta.st_mode&0o022,'unsafe release directory')
    for name,entry in manifest['files'].items():
        p=trusted_file(root/name); s=p.stat(); require(s.st_size==entry['size'] and stat.S_IMODE(s.st_mode)==entry['mode'] and m.sha(p)==entry['sha256'],'runtime integrity mismatch')
        if name.startswith('bin/'): r.elf_check(p)
        if name.startswith('systemd/'):
            installed=trusted_file(Path('/etc/systemd/system')/Path(name).name); require(m.sha(installed)==entry['sha256'],'installed unit mismatch')
    for u in m.UNITS:
        # Prevent unreviewed unit overrides or alternate installed fragments.
        fragment=system('show',u,'-p','FragmentPath','--value')
        expected=u if u not in VALIDATORS else 'spider-cloud-validator@.service'
        require(fragment==str(Path('/etc/systemd/system')/expected) and not system('show',u,'-p','DropInPaths','--value'),'unexpected unit or override')

def check_import_files(record):
    import pwd
    actual={}
    for rel,entry in record['files'].items():
        top,*parts=Path(rel).parts; require(top in ('etc','state') and all(x not in ('.','..') for x in parts),'unexpected import path')
        if rel in ('etc','state'): actual[rel]={'type':'dir'}; continue
        p=(ETC if top=='etc' else STATE).joinpath(*parts); s=p.lstat()
        first=parts[0]; user=('spider-v'+first[-1] if first.startswith('validator-') else 'spider-mailbox' if first=='push' else 'spider-'+first) if top=='state' else ('spider-v'+first[-6] if first.startswith('validator-') else 'spider-gateway' if first=='gateway.token' else 'spider-mailbox' if first=='push.json' else 'root')
        require(s.st_uid==pwd.getpwnam(user).pw_uid and s.st_gid==pwd.getpwnam(user).pw_gid,'import owner mismatch')
        if entry['type']=='dir':
            require(stat.S_ISDIR(s.st_mode) and stat.S_IMODE(s.st_mode)==0o700,'import directory mode mismatch'); actual[rel]={'type':'dir'}
        else:
            require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600,'import file mode mismatch'); actual[rel]={'type':'file','size':s.st_size,'sha256':m.sha(p)}
    # Reject any extra data in the migrated state roots (not unrelated operator TLS/directory files).
    for rel,entry in record['files'].items():
        if rel.startswith('state/') and len(Path(rel).parts)==2:
            actual_tree=m.tree(STATE/Path(rel).name)
            require(actual_tree=={k[len(rel)+1:]:v for k,v in record['files'].items() if k.startswith(rel+'/')},'unexpected state contents')
    require(actual==record['files'],'import changed before activation')

def http_json(port,path,token=None):
    # Direct loopback, no proxy, no redirects, no secret in argv or output.
    conn=http.client.HTTPConnection('127.0.0.1',port,timeout=5)
    try:
        conn.request('GET',path,headers={'Authorization':'Bearer '+token} if token else {})
        res=conn.getresponse(); require(res.status==200,'RPC not ready'); body=res.read(24*1024**2+1); require(len(body)<=24*1024**2,'RPC response too large'); return r.parse_json(body)
    finally: conn.close()

def checkpoint_probe(fetch,c):
    status=fetch('/v1/status'); h=status['height']; require(status['chain_id']==c['chain_id'] and status['genesis_hash']==c['genesis_hash'] and type(h) is int and h>=c['height'] and status['finality']=='verified_bft_evidence_research' and status['real_spd'] is False and status['real_usdt'] is False,'RPC wrong chain or height')
    proof=fetch(f"/v1/identity/evidence/{c['height']}"); block=proof['proposal']['block']; require(block['height']==c['height'] and block['hash']==c['latest_hash'] and block['state_root']==c['state_root'] and block['identity']['state_root']==c['identity_state_root'],'RPC checkpoint differs')
    return h

def probe(record, gateway=True):
    c=record['checkpoint']; base=record['network']['base_port']; hs=[]
    for i in range(4): hs.append(checkpoint_probe(lambda path:http_json(base+20+i,path),c))
    if gateway:
        token=trusted_file(ETC/'gateway.token',__import__('pwd').getpwnam('spider-gateway').pw_uid).read_text().strip(); require(m.HEX.fullmatch(token),'invalid gateway token'); hs.append(checkpoint_probe(lambda path:http_json(base+30,path,token),c))
        # Snapshot endpoint must be live, but only return height, no identity records.
        snap=http_json(base+30,'/v1/identity/snapshot',token); require(type(snap['height']) is int and snap['height']>=c['height'] and snap['proof_required'] is True and m.HEX.fullmatch(snap['state_root']),'invalid identity snapshot')
    return hs

def resources():
    fs=os.statvfs(STATE); total=fs.f_blocks*fs.f_frsize; available=fs.f_bavail*fs.f_frsize
    ram=int(next(x.split()[1] for x in Path('/proc/meminfo').read_text().splitlines() if x.startswith('MemAvailable:')))//1024
    disk=round((1-available/total)*100,2); require(disk<85 and ram>=256,'resource pressure threshold crossed'); return {'disk_percent':disk,'available_ram_mib':ram}

def active(units):
    for u in units: require(system('is-active',u)=='active','service not active')

def await_probe(record,gateway,seconds):
    deadline=time.monotonic()+seconds
    while True:
        try: return probe(record,gateway)
        except (ValueError,KeyError,TypeError,OSError,http.client.HTTPException):
            if time.monotonic()>=deadline: raise ValueError('checkpoint probe timed out')
            time.sleep(2)

def halt():
    # Remove start permission first, then stop all active writers. A stopped host is not an authorization to restart old data.
    (ETC/'migration-approved').unlink(missing_ok=True)
    # Stop and disable separately; still attempt stopping if disabling fails.
    try: system('stop',*reversed(m.UNITS))
    finally: system('disable',*m.UNITS)
    m.stopped()

def start(a):
    require(a.confirm_source_fenced and a.confirm_private_ingress,'fence source and close public ingress before first activation')
    rec=imported(); m.stopped(); selected(rec); check_import_files(rec)
    require(not (ETC/'migration-approved').exists() and not (ETC/'migration-attempted.json').exists(),'first cutover already attempted; manual recovery review required')
    if a.with_push: require('etc/push.json' in rec['files'],'APNs config not migrated')
    require(all(system('show',u,'-p','UnitFileState','--value') in ('disabled','static') for u in m.UNITS),'services must not be enabled before first cutover')
    resources(); m.put(ETC/'migration-attempted.json',{'release':rec['release'],'manifest_sha256':rec['manifest_sha256'],'scope':'single-host-pilot'})
    # Marker contains only nonsecret pins and is not writable by any service account.
    m.put(ETC/'migration-approved',{'release':rec['release'],'manifest_sha256':rec['manifest_sha256'],'scope':'single-host-pilot','with_push':a.with_push}); (ETC/'migration-approved').chmod(0o644)
    try:
        system('start',*VALIDATORS); first=await_probe(rec,False,a.timeout)
        system('start',CORE[4]); await_probe(rec,True,a.timeout)
        # Gateway/validators have replayed signed journals; clients still independently verify finality.
        system('start',*CORE[5:]);
        if a.with_push: system('start',PUSH)
        active(CORE+([PUSH] if a.with_push else [])); resources()
        second=await_probe(rec,True,a.timeout); require(min(second[:4])>=min(first),'height regressed')
    except BaseException:
        try: halt()
        except Exception: print('CRITICAL: stop/disable failed; fence VPS using provider console immediately.')
        raise
    print('Pilot started; checkpoint visible, no boot enable or public release yet.')

def approved(rec):
    p=trusted_file(ETC/'migration-approved'); a=m.load(p); require(a['release']==rec['release'] and a['manifest_sha256']==rec['manifest_sha256'] and a['scope']=='single-host-pilot' and type(a['with_push']) is bool,'approval mismatch'); return a

def observe(a):
    rec=imported(); approval=approved(rec); selected(rec); units=CORE+([PUSH] if approval['with_push'] else [])
    require(10<=a.seconds<=86400 and 2<=a.interval<=60 and a.interval<=a.seconds,'invalid sampling window')
    start=time.monotonic(); first=last=None; count=0; min_ram=2**32; max_disk=0; restart={u:system('show',u,'-p','NRestarts','--value') for u in units}; invocations={u:system('show',u,'-p','InvocationID','--value') for u in units}; require(all(invocations.values()),'service invocation identity missing')
    while True:
        require(approved(rec)==approval,'approval changed during observation'); active(units); hs=probe(rec); v=resources(); min_ram=min(min_ram,v['available_ram_mib']); max_disk=max(max_disk,v['disk_percent'])
        require(all(system('show',u,'-p','NRestarts','--value')==restart[u] and system('show',u,'-p','InvocationID','--value')==invocations[u] for u in units),'unexpected service restart')
        if last: require(all(h>=old for h,old in zip(hs,last)),'height regressed')
        if first is None: first=hs
        last=hs; count+=1
        if time.monotonic()-start>=a.seconds: break
        time.sleep(a.interval)
    require(min(last[:4])>min(first[:4]),'no observed finalized-height progression')
    report={'schema':1,'scope':'single-host-pilot','release':rec['release'],'manifest_sha256':rec['manifest_sha256'],'samples':count,'elapsed_seconds':int(time.monotonic()-start),'first_heights':first,'last_heights':last,'minimum_available_ram_mib':min_ram,'maximum_disk_percent':max_disk,'unexpected_restarts':False,'checkpoint_rpc_match':True,'with_push':approval['with_push'],'boot_id':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),'invocations':invocations,'finished_at':int(time.time())}
    m.put(m.absolute(a.output),report); print('Local operational observation passed; not a load test or public release gate.')

# Explicit operator acceptance: external evidence cannot be inferred from loopback status.
REQUIRED=('source_macbook_off','source_autostart_disabled','independent_client_finality_verified','existing_id_and_name_preserved','two_physical_devices_message_delivery','offline_mailbox_delivery','e2ee_and_key_substitution_reviewed','public_https_tls_verified','private_rpc_not_public','peer_identity_verified','encrypted_offsite_backup_restored','logs_secrets_reviewed','measured_load_within_budget','restart_recovery_verified','signal_distribution_approved')

def validate_attestation(data,rec,approval):
    require(set(data)=={'schema','scope','release','manifest_sha256','checks'} and data['schema']==1 and data['scope']=='single-host-pilot' and data['release']==rec['release'] and data['manifest_sha256']==rec['manifest_sha256'],'acceptance identity mismatch')
    required=set(REQUIRED)|({'real_apns_delivery'} if approval['with_push'] else set()); require(set(data['checks'])==required,'missing/extra acceptance checks')
    for check,value in data['checks'].items():
        require(type(value)==dict and set(value)=={'passed','evidence'} and value['passed'] is True and isinstance(value['evidence'],str) and 8<=len(value['evidence'].strip())<=500,'explicit reviewed evidence required for every check')

def enable(a):
    rec=imported(); approval=approved(rec); selected(rec); validate_attestation(m.load(m.absolute(a.attestation),65536),rec,approval)
    report=m.load(m.absolute(a.observation),65536); require(report['schema']==1 and report['scope']=='single-host-pilot' and report['release']==rec['release'] and report['manifest_sha256']==rec['manifest_sha256'] and report['with_push']==approval['with_push'] and report['elapsed_seconds']>=900 and report['samples']>=16 and report['unexpected_restarts'] is False and report['checkpoint_rpc_match'] is True and min(report['last_heights'][:4])>min(report['first_heights'][:4]) and report['minimum_available_ram_mib']>=256 and report['maximum_disk_percent']<85,'15-minute pilot observation required')
    require(a.confirm_source_fenced and a.confirm_single_host_pilot,'explicit pilot scope and source fencing required')
    units=CORE+([PUSH] if approval['with_push'] else []); active(units); probe(rec); resources()
    require(report['boot_id']==Path('/proc/sys/kernel/random/boot_id').read_text().strip() and 0<=time.time()-report['finished_at']<=3600 and report['invocations']=={u:system('show',u,'-p','InvocationID','--value') for u in units},'observation must be recent and match current service invocations')
    # Operator supplied evidence is an attestation, not a cryptographic proof of external tests.
    system('enable',*units); print('Single-host pilot enabled at boot. PUBLIC PRODUCTION REMAINS BLOCKED by independent-node and release gates.')

def template(a):
    rec=imported(); approval=approved(rec); keys=list(REQUIRED)+(['real_apns_delivery'] if approval['with_push'] else [])
    m.put(m.absolute(a.output),{'schema':1,'scope':'single-host-pilot','release':rec['release'],'manifest_sha256':rec['manifest_sha256'],'checks':{k:{'passed':False,'evidence':''} for k in keys}})
    print('Blank operator acceptance checklist created. No checks approved.')

def load_probe(a):
    # Bounded local read-only smoke load; never generates messages, writes, or external traffic.
    rec=imported(); approved(rec); selected(rec); require(1<=a.rps<=8 and 10<=a.seconds<=300,'read smoke bounds exceeded')
    base=rec['network']['base_port']; token=trusted_file(ETC/'gateway.token',__import__('pwd').getpwnam('spider-gateway').pw_uid).read_text().strip(); require(m.HEX.fullmatch(token),'invalid gateway token'); cp=rec['checkpoint']; lat=[]; min_ram=2**32; max_disk=0; start=time.monotonic(); count=a.rps*a.seconds
    for i in range(count):
        active(CORE) if i%a.rps==0 else None
        now=time.monotonic(); status=http_json(base+30,'/v1/status',token); lat.append((time.monotonic()-now)*1000)
        require(status['chain_id']==cp['chain_id'] and status['genesis_hash']==cp['genesis_hash'] and type(status['height']) is int and status['height']>=cp['height'],'wrong gateway state under read load')
        if i%a.rps==0:
            v=resources(); min_ram=min(min_ram,v['available_ram_mib']); max_disk=max(max_disk,v['disk_percent'])
        # No catch-up bursts when a request is slow.
        time.sleep(max(0,1/a.rps-(time.monotonic()-now)))
    lat.sort(); import math
    m.put(m.absolute(a.output),{'schema':1,'scope':'loopback-read-smoke-only','release':rec['release'],'manifest_sha256':rec['manifest_sha256'],'requests':count,'elapsed_seconds':round(time.monotonic()-start,2),'p95_ms':round(lat[math.ceil(len(lat)*.95)-1],2),'minimum_available_ram_mib':min_ram,'maximum_disk_percent':max_disk,'http_errors':0})
    print('Bounded read smoke completed; not a message throughput or user capacity test.')

def main():
    os.umask(0o077); p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='action',required=True)
    q=sub.add_parser('start'); q.add_argument('--confirm-source-fenced',action='store_true'); q.add_argument('--confirm-private-ingress',action='store_true'); q.add_argument('--with-push',action='store_true'); q.add_argument('--timeout',type=int,default=120)
    q=sub.add_parser('observe'); q.add_argument('--seconds',type=int,default=900); q.add_argument('--interval',type=int,default=15); q.add_argument('--output',type=Path,required=True)
    q=sub.add_parser('template'); q.add_argument('--output',type=Path,required=True)
    q=sub.add_parser('load'); q.add_argument('--rps',type=int,default=2); q.add_argument('--seconds',type=int,default=60); q.add_argument('--output',type=Path,required=True)
    q=sub.add_parser('enable'); q.add_argument('--attestation',type=Path,required=True); q.add_argument('--observation',type=Path,required=True); q.add_argument('--confirm-source-fenced',action='store_true'); q.add_argument('--confirm-single-host-pilot',action='store_true')
    q=sub.add_parser('stop'); q.add_argument('--confirm-stop',action='store_true')
    a=p.parse_args()
    try:
        m.root_host()
        # Serialize operator actions with release selection and import, not the live Rust processes.
        if a.action in ('observe','load','template'):
            {'observe':observe,'load':load_probe,'template':template}[a.action](a); return  # do not block emergency stop during long observation
        with (OPT/'.stage.lock').open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            if a.action=='start': require(10<=a.timeout<=600,'timeout out of bounds'); start(a)
            elif a.action=='enable': enable(a)
            else: require(a.confirm_stop,'explicit stop required'); halt(); print('VPS stopped; never restart old snapshot automatically.')
    except (ValueError,KeyError,TypeError,IndexError,OSError,subprocess.SubprocessError,http.client.HTTPException) as e:
        p.exit(1,'BLOCKED: cutover/acceptance failed ('+type(e).__name__+'). Review private local service state; keep original source fenced.\n')
if __name__=='__main__': main()
