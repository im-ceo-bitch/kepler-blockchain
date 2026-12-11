import hashlib
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mainnet_peer_tls as wire


def listener():
    sock = socket.socket()
    sock.bind(('127.0.0.1', 0)); sock.listen(2); sock.settimeout(3)
    return sock


class TlsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(); cls.addClassCleanup(cls.temp.cleanup)
        cls.p = Path(cls.temp.name)
        def openssl(*args):
            subprocess.run(['openssl', *args], cwd=cls.p, check=True, capture_output=True, timeout=10)
        openssl('req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-keyout','ca.key','-out','ca.pem','-subj','/CN=Disposable rehearsal CA','-days','1')
        for name in ('server','client','other'):
            openssl('req','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-keyout',name+'.key','-out',name+'.csr','-subj','/CN='+name)
            (cls.p/'ext').write_text('subjectAltName=DNS:server\nextendedKeyUsage=serverAuth,clientAuth\n')
            openssl('x509','-req','-in',name+'.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-out',name+'.pem','-days','1','-extfile','ext')
    def ctx(self, name, server=False):
        return wire.context(server=server,ca=str(self.p/'ca.pem'),certificate=str(self.p/(name+'.pem')),key=str(self.p/(name+'.key')))
    def pin(self, name):
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert((self.p/(name+'.pem')).read_text())).hexdigest()
    def exchange(self, *, client='client', pin=None, hostname='server', request=None, wrong_height=False):
        errors=[]; forwarded=[]
        with listener() as back, listener() as front:
            def backend():
                try:
                    conn,_=back.accept()
                    with conn:
                        end=wire.deadline(2); req=wire.frame_read(conn,end);forwarded.append(req)
                        h=req['data']['height']+(1 if wrong_height else 0)
                        wire.frame_write(conn,{'type':'evidence','data':{'certificate':{'proposal':{'height':h}}}},end)
                except (OSError,ValueError,EOFError) as exc: errors.append(exc)
            def relay():
                try:
                    conn,_=front.accept();wire.serve_once(conn,self.ctx('server',True),[self.pin('client')],back.getsockname(),2)
                except (OSError,ValueError,EOFError) as exc: errors.append(exc)
            a=threading.Thread(target=backend);b=threading.Thread(target=relay);a.start();b.start()
            try:
                if request is None:
                    result=wire.request_evidence(front.getsockname(),hostname,self.ctx(client),pin or self.pin('server'),4,2)
                else:
                    with socket.create_connection(front.getsockname(),timeout=2) as raw:
                        with self.ctx(client).wrap_socket(raw,server_hostname=hostname) as tls:
                            end=wire.deadline(2);wire.frame_write(tls,request,end);result=wire.frame_read(tls,end)
            except (OSError,ValueError,EOFError) as exc: result=exc
            b.join(4);a.join(4)
            self.assertFalse(a.is_alive() or b.is_alive())
            return result,forwarded,errors
    def test_authenticated_evidence(self):
        result,forwarded,errors=self.exchange(); self.assertEqual(result['data']['certificate']['proposal']['height'],4)
        self.assertEqual(len(forwarded),1);self.assertFalse(errors)
    def test_ca_signed_but_unpinned_client(self):
        result,forwarded,errors=self.exchange(client='other');self.assertIsInstance(result,Exception);self.assertFalse(forwarded)
        self.assertTrue(any('unapproved peer' in str(e) for e in errors))
    def test_wrong_server_pin(self):
        result,forwarded,_=self.exchange(pin='0'*64);self.assertIsInstance(result,ValueError);self.assertFalse(forwarded)
    def test_wrong_hostname(self):
        result,forwarded,_=self.exchange(hostname='wrong');self.assertIsInstance(result,ssl.SSLCertVerificationError);self.assertFalse(forwarded)
    def test_remote_timeout_not_forwarded(self):
        result,forwarded,errors=self.exchange(request={'type':'timeout','data':{'round':0}});self.assertIsInstance(result,Exception);self.assertFalse(forwarded)
        self.assertTrue(any('remote signing/control forbidden' in str(e) for e in errors))
    def test_backend_wrong_height_not_forwarded(self):
        result,forwarded,errors=self.exchange(wrong_height=True);self.assertIsInstance(result,Exception);self.assertEqual(len(forwarded),1)
        self.assertTrue(any('wrong evidence height' in str(e) for e in errors))
    def test_frame_size_rejected_before_body_read(self):
        a,b=socket.socketpair()
        with a,b:
            a.sendall(b'M01R'+(wire.CAP+1).to_bytes(4,'big'))
            with self.assertRaises(ValueError): wire.frame_read(b,wire.deadline(1))
    def test_strict_height_and_local_backend(self):
        for value in (True,0,-1,2**64):
            with self.assertRaises(ValueError): wire.evidence_height({'type':'evidence','data':{'height':value}})
        with self.assertRaises(ValueError): wire.address(('192.0.2.1',9000),local=True)
    def test_unsafe_tls_context(self):
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        with self.assertRaises(ValueError): wire.verify_context(ctx,server=True)
