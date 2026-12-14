#!/usr/bin/env python3
"""Spider Cloud signed runtime release. Build/sign on trusted machines; stage on VPS."""
import argparse
import hashlib
import fcntl
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile

BINS = {'spider-validator':'chain', 'spider-identity-gateway':'chain',
        'spyder-relay':'messenger', 'spyder-mailbox':'messenger', 'spyder-push':'messenger'}
UNITS = ('spider-cloud-validator@.service','spider-cloud-gateway.service',
         'spider-cloud-relay.service','spider-cloud-mailbox.service','spider-cloud-push.service')
# ZIP Installer forbids @ in repository paths; preserve native systemd runtime filename.
UNIT_SOURCE = {n: ('spider-cloud-validator-template.service' if n=='spider-cloud-validator@.service' else n) for n in UNITS}
FILES = {**{'bin/'+n:0o755 for n in BINS}, **{'systemd/'+n:0o644 for n in UNITS},
         'ops/render-ingress.py':0o644, 'manifest.json':0o644}
MAX_FILE = 256*1024*1024
MAX_ARCHIVE = 256*1024*1024
MAX_EXPANDED = 512*1024*1024
HEX = re.compile(r'[0-9a-f]{64}')
ROOT = Path('/opt/spider-cloud')
TRUST_DIR = Path('/etc/spider-cloud')


def require(test, message):
    if not test:
        raise ValueError(message)


def run(args, **kw):
    return subprocess.run([str(x) for x in args], check=True, **kw)


def regular(p, limit=MAX_FILE):
    p = Path(p)
    m = p.lstat()
    require(stat.S_ISREG(m.st_mode) and m.st_size <= limit, 'regular bounded file required')
    return p


def sha(p):
    with Path(p).open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def fingerprint(pub):
    der = run(['openssl','pkey','-pubin','-in',regular(pub,8192),'-outform','DER'], stdout=subprocess.PIPE).stdout
    # DER SubjectPublicKeyInfo for Ed25519: fixed prefix and 32-byte public key.
    require(len(der)==44 and der[:12]==bytes.fromhex('302a300506032b6570032100'), 'Ed25519 public key required')
    return hashlib.sha256(der).hexdigest()


def elf_check(p):
    with Path(p).open('rb') as f:
        header = f.read(64)
    require(len(header)==64 and header[:6]==b'\x7fELF\x02\x01' and header[18:20]==b'\x3e\x00' and header[16:18] in (b'\x02\x00',b'\x03\x00'), 'x86_64 Linux ELF required')
    sections = run(['readelf','-SW',p], stdout=subprocess.PIPE, text=True).stdout
    require(not re.search(r'\s\.(?:debug\S*|zdebug\S*|symtab|gnu_debuglink|gnu_debugdata)\s', sections), 'unstripped binary')
    # Check an executable LOAD segment and a Linux interpreter for dynamic builds.
    ph = run(['readelf','-lW',p], stdout=subprocess.PIPE,text=True).stdout
    require('LOAD' in ph and re.search(r'LOAD[^\n]*\bE\b',ph), 'no executable segment')
    if 'Requesting program interpreter' in ph:
        require('/lib64/ld-linux-x86-64.so.2]' in ph, 'unexpected runtime interpreter')


def validate_manifest(m):
    require(type(m)==dict and set(m)=={'schema','sequence','scope','target','source','files'},'invalid manifest fields')
    require(type(m['schema']) is int and m['schema']==1 and type(m['sequence']) is int and 1<=m['sequence']<2**63 and m['scope']=='single-host-pilot' and m['target']=='x86_64-unknown-linux-gnu','invalid release metadata')
    require(type(m['source']) is dict and set(m['source'])=={'chain_lock','messenger_lock','chain_revision','messenger_revision'}, 'invalid source metadata')
    for k,v in m['source'].items():
        require(isinstance(v,str) and re.fullmatch(r'[0-9a-f]{40}' if k.endswith('revision') else r'[0-9a-f]{64}',v),'invalid source digest')
    require(type(m['files']) is dict and set(m['files'])==set(FILES)-{'manifest.json'},'invalid file list')
    for n, item in m['files'].items():
        require(type(item)==dict and set(item)=={'sha256','size','mode'} and isinstance(item['sha256'],str) and HEX.fullmatch(item['sha256']) and type(item['size']) is int and 0<item['size']<=MAX_FILE and item['mode']==FILES[n],'invalid file entry')


def parse_json(data):
    def pairs(items):
        d={}
        for k,v in items:
            require(k not in d,'duplicate JSON field'); d[k]=v
        return d
    return json.loads(data, object_pairs_hook=pairs)


def inspect_archive(archive, destination=None):
    """No extractall: only signed allowlisted regular files, exact modes and sizes."""
    regular(archive, MAX_ARCHIVE)
    with tarfile.open(archive,'r:gz') as t:
        members={}
        for member in t:
            require(member.name in FILES and member.name not in members and member.isfile() and member.type in (tarfile.REGTYPE,tarfile.AREGTYPE) and not member.pax_headers and 0<member.size<=MAX_FILE and member.mode==FILES[member.name],'unexpected archive member')
            members[member.name]=member
        require(set(members)==set(FILES) and members['manifest.json'].size<=65536 and sum(i.size for i in members.values())<=MAX_EXPANDED,'incomplete or oversized archive')
        data=t.extractfile(members['manifest.json']).read()
        m=parse_json(data); validate_manifest(m)
        for n, info in members.items():
            h=hashlib.sha256(); count=0
            out=None
            if destination is not None:
                path=destination/n; path.parent.mkdir(parents=True,exist_ok=True)
                out=path.open('xb')
            try:
                with t.extractfile(info) as f:
                    while chunk:=f.read(1024*1024):
                        count+=len(chunk); h.update(chunk)
                        if out: out.write(chunk)
                require(count==info.size,'truncated file')
                if n!='manifest.json':
                    item=m['files'][n]
                    require(count==item['size'] and h.hexdigest()==item['sha256'],'file hash mismatch')
            finally:
                if out: out.close()
            if destination is not None:
                path.chmod(FILES[n]);
                if n.startswith('bin/'): elf_check(path)
        return m


def pack(a):
    require(platform.system()=='Linux' and platform.machine()=='x86_64','trusted Linux x86_64 builder required')
    chain, messenger, baseline = map(lambda p:Path(p).resolve(),(a.chain,a.messenger,a.baseline))
    out=Path(a.output).resolve(); require(not out.exists() and not any(out==r or r in out.parents for r in (chain,messenger,baseline)), 'new output outside sources required')
    require(1<=a.sequence<2**63,'invalid sequence')
    report=parse_json(regular(baseline/'report.json',1024*1024).read_bytes())
    require(report.get('linux_build_verified') is True and report.get('system')=='Linux' and report.get('machine')=='x86_64','successful BLOCK 01 Linux baseline required')
    source={}
    for prefix,root,lock in [('chain',chain,chain/'Cargo.lock'),('messenger',messenger,messenger/'modules/spyder-communication/Cargo.lock')]:
        source[prefix+'_lock']=sha(lock)
        require(source[prefix+'_lock']==report['manifest_sha256'][prefix+'_lock'],'lockfile changed since baseline')
        source[prefix+'_revision']=run(['git','-C',root,'rev-parse','HEAD'],stdout=subprocess.PIPE,text=True).stdout.strip()
        require(source[prefix+'_revision']==report.get('source_revisions',{}).get(prefix),'baseline revision mismatch; use trusted build wrapper')
        require(not run(['git','-C',root,'status','--porcelain','--untracked-files=normal'],stdout=subprocess.PIPE,text=True).stdout.strip(),'source checkout must be clean')
    units=chain/'deploy/spider-cloud/systemd'
    with tempfile.TemporaryDirectory(prefix='spider-build-') as tmp:
        stage=Path(tmp)
        for n,prefix in BINS.items():
            target=stage/'bin'/n; target.parent.mkdir(exist_ok=True)
            shutil.copyfile(regular(baseline/(prefix+'-target')/'release'/n),target)
            run(['strip','--strip-all',target]); elf_check(target)
        for n in UNITS:
            target=stage/'systemd'/n; target.parent.mkdir(exist_ok=True); shutil.copyfile(regular(units/UNIT_SOURCE[n]),target)
        (stage/'ops').mkdir(); shutil.copyfile(regular(chain/'deploy/messenger/render-ingress.py'),stage/'ops/render-ingress.py')
        m={'schema':1,'sequence':a.sequence,'scope':'single-host-pilot','target':'x86_64-unknown-linux-gnu','source':source,'files':{n:{'sha256':sha(stage/n),'size':(stage/n).stat().st_size,'mode':mode} for n,mode in FILES.items() if n!='manifest.json'}}
        validate_manifest(m); (stage/'manifest.json').write_text(json.dumps(m,sort_keys=True,separators=(',',':'))+'\n')
        try:
            with out.open('xb') as raw, tarfile.open(fileobj=raw,mode='w:gz',format=tarfile.USTAR_FORMAT) as tar:
                for n,mode in sorted(FILES.items()):
                    info=tarfile.TarInfo(n); info.size=(stage/n).stat().st_size; info.mode=mode; info.mtime=0
                    with (stage/n).open('rb') as f: tar.addfile(info,f)
            inspect_archive(out)
        except Exception:
            out.unlink(missing_ok=True); raise
    print('Unsigned candidate ready. Review baseline; sign on independent trusted machine.')


def sign(a):
    key=regular(a.key,8192); require(not key.stat().st_mode&0o077,'private key must have mode 0600 or stricter')
    require(not a.signature.exists(),'signature already exists')
    # OpenSSL prompts for encrypted private-key passphrase on the trusted terminal.
    with tempfile.TemporaryDirectory() as tmp:
        public=Path(tmp)/'public.pem'; sig=Path(tmp)/'signature'
        candidate=Path(tmp)/'candidate.tar.gz'; shutil.copyfile(regular(a.archive,MAX_ARCHIVE),candidate)
        tree=Path(tmp)/'tree'; tree.mkdir(); inspect_archive(candidate,tree)
        run(['openssl','pkey','-in',key,'-pubout','-out',public]); print('Release key SHA256:',fingerprint(public))
        run(['openssl','pkeyutl','-sign','-rawin','-inkey',key,'-in',candidate,'-out',sig]); require(sig.stat().st_size==64,'unexpected signature length')
        with a.signature.open('xb') as f: f.write(sig.read_bytes())


def verify(a, destination=None):
    require(HEX.fullmatch(a.fingerprint or '') and fingerprint(a.public_key)==a.fingerprint,'public key fingerprint mismatch')
    regular(a.archive,MAX_ARCHIVE); require(regular(a.signature,64).stat().st_size==64,'invalid signature length')
    run(['openssl','pkeyutl','-verify','-rawin','-pubin','-inkey',a.public_key,'-in',a.archive,'-sigfile',a.signature],stdout=subprocess.DEVNULL)
    return inspect_archive(a.archive,destination)


def stage(a):
    require(os.geteuid()==0 and platform.system()=='Linux' and platform.machine()=='x86_64','root on Linux x86_64 required')
    # Copy untrusted upload to a root-only directory to avoid verify/extract TOCTOU.
    require(ROOT.is_dir() and not ROOT.is_symlink() and ROOT.stat().st_uid==0 and not ROOT.stat().st_mode&0o022,'run host bootstrap first')
    releases=ROOT/'releases'; require(releases.is_dir() and not releases.is_symlink() and releases.stat().st_uid==0 and not releases.stat().st_mode&0o022,'unsafe releases directory')
    trust=TRUST_DIR/'release.pub.pem'; pin=TRUST_DIR/'release.fingerprint'
    for f in (trust,pin):
        regular(f,8192); require(f.stat().st_uid==0 and not f.stat().st_mode&0o022,'unsafe host trust file')
    require(pin.read_text().strip()==a.fingerprint and fingerprint(trust)==a.fingerprint,'host trust pin mismatch')
    a.public_key=trust
    with (ROOT/'.stage.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        _stage_locked(a,releases)

def _stage_locked(a,releases):
    with tempfile.TemporaryDirectory(dir=ROOT,prefix='.stage-') as tmp:
        temp=Path(tmp); secure=argparse.Namespace(**vars(a))
        for name,limit in [('archive',MAX_ARCHIVE),('signature',64),('public_key',8192)]:
            src=regular(getattr(a,name),limit); dst=temp/name; shutil.copyfile(src,dst); setattr(secure,name,dst)
        # Trust pin is root-provisioned, not sourced from uploaded archive.
        m=verify(secure); dest=releases/str(m['sequence']); require(not dest.exists(),'release already staged')
        existing=[int(p.name) for p in releases.iterdir() if p.name.isdecimal()]
        require(not existing or m['sequence']>max(existing),'release sequence downgrade rejected')
        tree=temp/'tree'; tree.mkdir(mode=0o755); verify(secure,tree)
        for folder in ('bin','systemd','ops'): (tree/folder).chmod(0o755)
        tree.chmod(0o755); os.rename(tree,dest)
    print('Verified release staged:',m['sequence'],'; NOT activated; no network or state changed')


def main():
    os.umask(0o077); p=argparse.ArgumentParser(description=__doc__); s=p.add_subparsers(dest='cmd',required=True)
    q=s.add_parser('pack');
    for n in ('chain','messenger','baseline','output'): q.add_argument('--'+n,type=Path,required=True)
    q.add_argument('--sequence',type=int,required=True)
    q=s.add_parser('sign'); q.add_argument('--archive',type=Path,required=True); q.add_argument('--key',type=Path,required=True); q.add_argument('--signature',type=Path,required=True)
    for cmd in ('verify','stage'):
        q=s.add_parser(cmd)
        for n in ('archive','signature'): q.add_argument('--'+n,type=Path,required=True)
        if cmd=='verify': q.add_argument('--public-key',type=Path,required=True)
        q.add_argument('--fingerprint',required=True)
    q=s.add_parser('fingerprint'); q.add_argument('--public-key',type=Path,required=True)
    a=p.parse_args()
    try:
        if a.cmd=='pack': pack(a)
        elif a.cmd=='sign': sign(a)
        elif a.cmd=='verify': print('Verified signed release:',verify(a)['sequence'])
        elif a.cmd=='stage': stage(a)
        else: print(fingerprint(a.public_key))
    except (OSError,ValueError,KeyError,TypeError,tarfile.TarError,subprocess.CalledProcessError) as e:
        p.exit(1,'BLOCKED: '+str(e)+'\n')

if __name__=='__main__': main()
