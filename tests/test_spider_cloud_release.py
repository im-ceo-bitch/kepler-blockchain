"""Real OpenSSL/ELF tests with synthetic executable fixtures, not Spider Rust binaries."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import io

HERE=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('release',HERE/'tools/spider_cloud_release.py')
r=importlib.util.module_from_spec(spec); spec.loader.exec_module(r)

@unittest.skipUnless(all(shutil.which(x) for x in ('cc','strip','readelf','openssl','git')), 'Linux tools required')
class ReleaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(); cls.p=Path(cls.tmp.name)
        p=cls.p; cls.chain=p/'chain'; cls.messenger=p/'messenger'; cls.baseline=p/'baseline'
        for d in (cls.chain,cls.messenger,cls.baseline): d.mkdir()
        (cls.chain/'deploy/spider-cloud').mkdir(parents=True)
        shutil.copytree(HERE/'deploy/spider-cloud/systemd',cls.chain/'deploy/spider-cloud/systemd')
        (cls.chain/'deploy/messenger').mkdir(); (cls.chain/'deploy/messenger/render-ingress.py').write_text('# synthetic ops fixture\n')
        (cls.chain/'Cargo.lock').write_text('chain fixture')
        (cls.messenger/'modules/spyder-communication').mkdir(parents=True); (cls.messenger/'modules/spyder-communication/Cargo.lock').write_text('messenger fixture')
        revisions={}
        for name,repo in [('chain',cls.chain),('messenger',cls.messenger)]:
            subprocess.run(['git','init','-q',repo],check=True)
            subprocess.run(['git','-C',repo,'add','.'],check=True)
            subprocess.run(['git','-C',repo,'-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-qm','fixture'],check=True)
            revisions[name]=subprocess.check_output(['git','-C',repo,'rev-parse','HEAD'],text=True).strip()
        (p/'fixture.c').write_text('int main(void){return 0;}\n'); subprocess.run(['cc','-g',p/'fixture.c','-o',p/'fixture'],check=True)
        for name,kind in r.BINS.items():
            folder=cls.baseline/(kind+'-target')/'release'; folder.mkdir(parents=True,exist_ok=True); shutil.copyfile(p/'fixture',folder/name)
        report={'linux_build_verified':True,'system':'Linux','machine':'x86_64','source_revisions':revisions,'manifest_sha256':{'chain_lock':r.sha(cls.chain/'Cargo.lock'),'messenger_lock':r.sha(cls.messenger/'modules/spyder-communication/Cargo.lock')}}
        (cls.baseline/'report.json').write_text(json.dumps(report))
        cls.archive=p/'runtime.tar.gz'; cls.sig=p/'runtime.sig'; cls.key=p/'key.pem'; cls.pub=p/'pub.pem'
        r.pack(argparse.Namespace(chain=cls.chain,messenger=cls.messenger,baseline=cls.baseline,output=cls.archive,sequence=1))
        subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',cls.key],check=True); cls.key.chmod(0o600)
        subprocess.run(['openssl','pkey','-in',cls.key,'-pubout','-out',cls.pub],check=True)
        cls.pin=r.fingerprint(cls.pub); r.sign(argparse.Namespace(archive=cls.archive,key=cls.key,signature=cls.sig))
    @classmethod
    def tearDownClass(cls): cls.tmp.cleanup()
    def args(self,**kw): return argparse.Namespace(**({'archive':self.archive,'signature':self.sig,'public_key':self.pub,'fingerprint':self.pin}|kw))
    def test_real_signature_and_extract(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest=Path(tmp); m=r.verify(self.args(),dest); self.assertEqual(m['sequence'],1)
            self.assertEqual({str(p.relative_to(dest)) for p in dest.rglob('*') if p.is_file()},set(r.FILES))
            for n in r.BINS: subprocess.run([dest/'bin'/n],check=True)
    @unittest.skipUnless(os.geteuid()==0,'root-only stage test with temporary paths')
    def test_stage_and_duplicate_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'opt'; root.mkdir(); (root/'releases').mkdir(); trust=Path(tmp)/'trust'; trust.mkdir()
            shutil.copyfile(self.pub,trust/'release.pub.pem'); (trust/'release.fingerprint').write_text(self.pin+'\n')
            with patch.object(r,'ROOT',root),patch.object(r,'TRUST_DIR',trust):
                r.stage(self.args())
                self.assertTrue((root/'releases/1/bin/spider-validator').is_file()); self.assertFalse((root/'current').exists())
                with self.assertRaises(ValueError): r.stage(self.args())
                with self.assertRaises(ValueError): r.stage(self.args(fingerprint='0'*64))
    def test_bad_pin(self):
        with self.assertRaises(ValueError): r.verify(self.args(fingerprint='0'*64))
    def test_tampered_archive(self):
        p=self.p/'tampered.gz'; p.write_bytes(self.archive.read_bytes()+b'x')
        with self.assertRaises(subprocess.CalledProcessError): r.verify(self.args(archive=p))
    def test_tampered_signature(self):
        p=self.p/'tampered.sig'; p.write_bytes(b'\0'*64)
        with self.assertRaises(subprocess.CalledProcessError): r.verify(self.args(signature=p))
    def test_traversal(self):
        p=self.p/'bad.tar.gz'
        with tarfile.open(p,'w:gz') as t:
            i=tarfile.TarInfo('../secret'); i.size=1; t.addfile(i,__import__('io').BytesIO(b'x'))
        with self.assertRaises(ValueError): r.inspect_archive(p)
    def test_symlink(self):
        p=self.p/'link.tar.gz'
        with tarfile.open(p,'w:gz') as t:
            i=tarfile.TarInfo('bin/spider-validator'); i.type=tarfile.SYMTYPE; i.linkname='/etc/passwd'; t.addfile(i)
        with self.assertRaises(ValueError): r.inspect_archive(p)
    def test_duplicate(self):
        p=self.p/'dupe.tar.gz'
        with tarfile.open(self.archive,'r:gz') as src,tarfile.open(p,'w:gz') as dst:
            for i in src.getmembers(): dst.addfile(i,src.extractfile(i))
            i=src.getmembers()[0]; dst.addfile(i,src.extractfile(i))
        with self.assertRaises(ValueError): r.inspect_archive(p)
    def test_extra_source(self):
        p=self.p/'extra.tar.gz'
        with tarfile.open(p,'w:gz') as t:
            i=tarfile.TarInfo('src/lib.rs'); i.size=1; t.addfile(i,__import__('io').BytesIO(b'x'))
        with self.assertRaises(ValueError): r.inspect_archive(p)
    def test_unstripped_rejected(self):
        with self.assertRaises(ValueError): r.elf_check(self.p/'fixture')
    def test_dirty_checkout(self):
        p=self.chain/'untracked.txt'; p.write_text('dirty')
        try:
            with self.assertRaises(ValueError): r.pack(argparse.Namespace(chain=self.chain,messenger=self.messenger,baseline=self.baseline,output=self.p/'dirty.tar.gz',sequence=2))
        finally: p.unlink()
    def test_bad_manifest_digest(self):
        p=self.p/'hash.tar.gz'
        with tarfile.open(self.archive,'r:gz') as src,tarfile.open(p,'w:gz') as dst:
            for i in src.getmembers():
                data=src.extractfile(i).read()
                if i.name=='bin/spider-validator': data=bytes([data[0]^1])+data[1:]
                dst.addfile(i,__import__('io').BytesIO(data))
        with self.assertRaises(ValueError): r.inspect_archive(p)
    def test_duplicate_json(self):
        with self.assertRaises(ValueError): r.parse_json(b'{"a":1,"a":2}')
    def test_service_guards(self):
        for name in r.UNITS:
            text=(HERE/'deploy/spider-cloud/systemd'/r.UNIT_SOURCE[name]).read_text()
            for line in ['ConditionPathExists=/etc/spider-cloud/migration-approved','ProtectSystem=strict','NoNewPrivileges=yes','LimitCORE=0']:
                self.assertIn(line,text)
            self.assertNotIn(' init ',text)
        for name in ['validator-template','gateway']:
            self.assertIn('IPAddressDeny=any',(HERE/f'deploy/spider-cloud/systemd/spider-cloud-{name}.service').read_text())

class RestoreTests(unittest.TestCase):
    def test_backup_encryption_and_recovery(self):
        if not shutil.which('gpg'): self.skipTest('gpg missing')
        spec=importlib.util.spec_from_file_location('restore',HERE/'tools/spider_cloud_restore.py'); restore=importlib.util.module_from_spec(spec); spec.loader.exec_module(restore)
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp); ring=p/'offline'; ring.mkdir(mode=0o700); pub=p/'public'; pub.mkdir(mode=0o700)
            args=['gpg','--batch','--homedir',str(ring)]
            subprocess.run(args+['--pinentry-mode','loopback','--passphrase','','--quick-gen-key','Backup Fixture <backup@example.invalid>','default','default','1d'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            public=subprocess.check_output(args+['--export']); subprocess.run(['gpg','--batch','--homedir',pub,'--import'],input=public,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            plain=p/'fixture.tar'; enc=p/'fixture.gpg'
            with tarfile.open(plain,'w') as t:
                for root in restore.ROOTS:
                    i=tarfile.TarInfo(root); i.type=tarfile.DIRTYPE; t.addfile(i)
                    i=tarfile.TarInfo(root+'/fixture'); i.size=3; t.addfile(i,io.BytesIO(b'abc'))
            subprocess.run(['gpg','--batch','--homedir',pub,'--trust-model','always','--recipient','backup@example.invalid','--output',enc,'--encrypt',plain],check=True,stderr=subprocess.DEVNULL)
            old=os.umask(0o077)
            try: restore.restore(enc,ring,p/'restored',1024)
            finally: os.umask(old)
            self.assertEqual((p/'restored/etc/spider-cloud/fixture').read_bytes(),b'abc')
            bad=io.BytesIO()
            with tarfile.open(fileobj=bad,mode='w') as t:
                i=tarfile.TarInfo('etc/spider-cloud/../../escape'); i.size=1; t.addfile(i,io.BytesIO(b'x'))
            bad.seek(0); target=p/'bad'; target.mkdir()
            with self.assertRaises(ValueError): restore.extract(bad,target,1024)
            self.assertFalse((p/'escape').exists())
            for d in (ring,pub): subprocess.run(['gpgconf','--homedir',str(d),'--kill','all'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

if __name__=='__main__': unittest.main()
