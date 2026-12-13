import copy
import contextlib
import io
from types import SimpleNamespace
import shutil
import importlib.util
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import HTTPServer,BaseHTTPRequestHandler
import http.client
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

ROOT=Path(__file__).resolve().parents[2]
HERE=ROOT/'deploy/messenger'
sys.path.insert(0,str(ROOT/'testnet'))
import identity_lab as lab

def load(name):
    spec=importlib.util.spec_from_file_location(name,HERE/(name+'.py'))
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod
R=load('render-ingress'); D=load('publish-directory'); C=load('build-network-config')

def pub(k):return k.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw).hex()

def record(now):
    device=Ed25519PrivateKey.generate()
    b=dict(chain_id=D.CHAIN,genesis_hash='ab'*32,identity_id=pub(Ed25519PrivateKey.generate()),device_key=pub(device),transport_public_key=pub(Ed25519PrivateKey.generate()),signal_identity='05'+'cd'*32,suite=D.SUITE,issued_ms=now-1,expires_ms=now+60000)
    pre=b'SPYDER-COMM-BINDING-V1\0'
    for k in ('chain_id','genesis_hash','identity_id','device_key','transport_public_key','signal_identity','suite'):
        v=b[k].encode();pre+=len(v).to_bytes(2,'big')+v
    pre+=b['issued_ms'].to_bytes(8,'big')+b['expires_ms'].to_bytes(8,'big')
    return dict(version=1,signed=dict(binding=b,signature=device.sign(pre).hex()),addresses=[])

class Tests(unittest.TestCase):
    def test_names_and_legacy(self):
        with tempfile.TemporaryDirectory() as t:
            path=Path(t)/'names'
            with contextlib.redirect_stdout(io.StringIO()):lab.init(path,29400,chain=lab.NAMES_CHAIN)
            public=json.loads((path/'network.json').read_text());lab.validate_names_instance(path,public)
            self.assertEqual(public['chain_id'],D.CHAIN)
            self.assertNotIn('key_hex',json.dumps(public)); self.assertNotIn('gateway.token',json.dumps(public))
            with self.assertRaises(FileExistsError):lab.init(path,29400,chain=lab.NAMES_CHAIN)
            wrong=copy.deepcopy(public);wrong['validator_set_hash']='00'*32
            with self.assertRaises(ValueError):lab.validate_names_instance(path,wrong)
            legacy=Path(t)/'legacy'
            with contextlib.redirect_stdout(io.StringIO()):lab.init(legacy,29300)
            self.assertEqual(json.loads((legacy/'network.json').read_text())['chain_id'],lab.CHAIN)
    def test_key_mismatch_and_permissions(self):
        with tempfile.TemporaryDirectory() as t:
            path=Path(t)/'names'
            with contextlib.redirect_stdout(io.StringIO()):lab.init(path,29400,chain=lab.NAMES_CHAIN)
            public=json.loads((path/'network.json').read_text());key=path/'private/validator-0.json';conf=json.loads(key.read_text());conf['key_hex']='01'*32;key.write_text(json.dumps(conf))
            with self.assertRaises(ValueError):lab.validate_names_instance(path,public)
    def test_network_builder(self):
        with tempfile.TemporaryDirectory() as t:
            path=Path(t)/'names'
            with contextlib.redirect_stdout(io.StringIO()):lab.init(path,29400,chain=lab.NAMES_CHAIN)
            manifest=json.loads((path/'network.json').read_text())
            args=SimpleNamespace(expected_set_hash=manifest['validator_set_hash'],proof=['https://proof-a.example'],directory=['https://directory-a.example'],submit='https://proof-a.example',relay=['test-only'],listen=['test-only'],max_age_ms=300000,max_future_ms=10000)
            result=C.build(manifest,args)
            self.assertEqual(result['anchor']['validator_set_hash'],manifest['validator_set_hash'])
            self.assertEqual(result['validators'],manifest['validators'])
            self.assertNotIn('key_hex',json.dumps(result))
            args.expected_set_hash='00'*32
            with self.assertRaises(ValueError):C.build(manifest,args)

    def test_directory(self):
        now=100000; obj=record(now); raw=json.dumps(obj).encode(); valid=D.validate(raw,'ab'*32,now)
        identity=obj['signed']['binding']['identity_id']
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);D.publish(root,valid,identity)
            self.assertEqual(json.loads((root/'v1/messenger/devices'/identity).read_bytes()),obj)
            with self.assertRaises(ValueError):D.publish(root,valid,identity)
            with self.assertRaises(ValueError):D.publish(root,valid,'00'*32)
        with self.assertRaises(ValueError):D.validate(raw,'ac'*32,now)
        with self.assertRaises(ValueError):D.validate(raw,'ab'*32,now+70000)
        obj['signed']['binding']['signal_identity']='05'+'ef'*32
        with self.assertRaises(InvalidSignature):D.validate(json.dumps(obj).encode(),'ab'*32,now)
    def test_token(self):
        with tempfile.TemporaryDirectory() as t:
            token=Path(t)/'token';token.write_text('a'*64);token.chmod(0o600)
            self.assertEqual(R.read_token(token),'a'*64)
            token.chmod(0o644)
            with self.assertRaises(ValueError):R.read_token(token)
    @unittest.skipUnless(os.path.exists('/usr/sbin/nginx') and shutil.which('openssl'), 'nginx or openssl unavailable')
    def test_https_ingress(self):
        class Mock(BaseHTTPRequestHandler):
            def log_message(self,*a):pass
            def do_GET(self):self.reply()
            def do_POST(self):self.reply()
            def reply(self):
                body=self.rfile.read(int(self.headers.get('Content-Length','0')))
                auth=self.headers.get('Authorization')=='Bearer '+'a'*64
                data=json.dumps(dict(auth=auth,path=self.path,body=body.decode(),cookie=self.headers.get('Cookie'))).encode()
                self.send_response(202 if self.command=='POST' else 200);self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
        up=HTTPServer(('127.0.0.1',0),Mock);thread=threading.Thread(target=up.serve_forever,daemon=True);thread.start()
        try:
            with tempfile.TemporaryDirectory() as t:
                p=Path(t);p.chmod(0o755);cert=p/'cert.pem';key=p/'key.pem'
                subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(key),'-out',str(cert),'-days','1','-subj','/CN=messenger.example'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
                root=p/'public';root.mkdir(mode=0o755);obj=record(100000);ident=obj['signed']['binding']['identity_id'];D.publish(root,obj,ident)
                inc=p/'ingress.conf';inc.write_text(R.render('messenger.example',port,up.server_port,cert,key,root,'a'*64));inc.chmod(0o600)
                cfg=p/'nginx.conf';cfg.write_text(f'pid {p}/nginx.pid; error_log stderr; events {{}} http {{ client_body_temp_path {p}/body; proxy_temp_path {p}/proxy; include {inc}; }}')
                subprocess.run(['/usr/sbin/nginx','-t','-c',str(cfg),'-p',t],check=True,capture_output=True)
                proc=subprocess.Popen(['/usr/sbin/nginx','-c',str(cfg),'-p',t,'-g','daemon off;'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                try:
                    def req(method,path,body=None,host='messenger.example'):
                        c=http.client.HTTPSConnection('127.0.0.1',port,context=ssl._create_unverified_context(),timeout=3)
                        try:
                            c.request(method,path,body,{'Host':host,'Authorization':'Bearer attacker','Cookie':'secret','Content-Type':'application/json'});r=c.getresponse();return r.status,r.read()
                        finally:c.close()
                    for _ in range(40):
                        try:status,data=req('GET','/v1/status');break
                        except OSError:time.sleep(.05)
                    else:self.fail('nginx unavailable')
                    self.assertEqual(status,200);self.assertTrue(json.loads(data)['auth']);self.assertIsNone(json.loads(data)['cookie'])
                    self.assertEqual(req('GET','/v1/identity/evidence/1')[0],200)
                    status,data=req('POST','/v1/identity/operations',b'{}');self.assertEqual(status,202);self.assertEqual(json.loads(data)['body'],'{}')
                    for path in ('/v1/transactions','/v1/identity/evidence/01','/v1/status?x=1','/v1/%73tatus'):
                        self.assertEqual(req('GET',path)[0],404,path)
                    self.assertEqual(req('POST','/v1/status',b'{}')[0],405)
                    self.assertEqual(req('POST','/v1/identity/operations',b'x'*4097)[0],413)
                    self.assertEqual(req('GET','/v1/status',host='other.example')[0],421)
                    status,data=req('GET','/v1/messenger/devices/'+ident);self.assertEqual(status,200);self.assertEqual(json.loads(data),obj)
                    self.assertEqual(req('GET','/v1/messenger/devices/'+'f'*64)[0],404)
                finally:proc.terminate();proc.wait(timeout=5)
        finally:up.shutdown();up.server_close();thread.join()

if __name__=='__main__':unittest.main()
