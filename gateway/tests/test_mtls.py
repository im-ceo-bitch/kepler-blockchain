"""True TLS 1.3 transport tests with disposable test-only X.509 identities."""
import hashlib
import importlib.util
from pathlib import Path
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import unittest

SOURCE = Path(__file__).resolve().parents[1] / 'spider_mtls_relay.py'
spec = importlib.util.spec_from_file_location('spider_mtls_relay', SOURCE)
relay_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(relay_module)


def run_openssl(*args):
    subprocess.run(['openssl', *map(str, args)], check=True, capture_output=True)


def create_identity(root, name, ca=False):
    cert = root / f'{name}.pem'
    key = root / f'{name}.key'
    if ca:
        run_openssl('req', '-x509', '-newkey', 'ed25519', '-nodes', '-keyout', key,
                    '-out', cert, '-days', 1, '-subj', '/CN=Spider Test CA')
    else:
        csr = root / f'{name}.csr'
        run_openssl('req', '-new', '-newkey', 'ed25519', '-nodes', '-keyout', key,
                    '-out', csr, '-subj', f'/CN={name}')
        ext = root / f'{name}.ext'
        ext.write_text('subjectAltName=DNS:node-b.test\nextendedKeyUsage=serverAuth,clientAuth\n')
        run_openssl('x509', '-req', '-in', csr, '-CA', root/'ca.pem', '-CAkey', root/'ca.key',
                    '-CAcreateserial', '-out', cert, '-days', 1, '-extfile', ext)
    return cert, key


def cert_pin(cert):
    pem = cert.read_text()
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).digest()


def listener():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(('127.0.0.1', 0))
    sock.listen(8)
    return sock


@unittest.skipUnless(shutil.which('openssl'), 'OpenSSL required for TLS 1.3 integration gate')
class MTLSRelayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name)
        create_identity(cls.root, 'ca', ca=True)
        cls.server_cert, cls.server_key = create_identity(cls.root, 'server')
        cls.client_cert, cls.client_key = create_identity(cls.root, 'client')
        cls.other_cert, cls.other_key = create_identity(cls.root, 'other')

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def launch(self, endpoint_sock, server, forward, cert, key, allowed):
        ctx = relay_module.ssl_context(server=server, ca=str(self.root/'ca.pem'),
                                       cert=str(cert), key=str(key))
        instance = relay_module.Relay(endpoint_sock, ctx, server=server, forward=forward,
                                      server_name='' if server else 'node-b.test',
                                      allow_pins=frozenset(allowed))
        worker = threading.Thread(target=instance.serve, daemon=True)
        worker.start()
        self.addCleanup(instance.stop)
        self.addCleanup(worker.join, 1)
        return endpoint_sock.getsockname()

    def test_real_encrypted_peer_bridge_forwards_single_consensus_frame(self):
        target = listener()
        # The TLS handshake and relay both run on separate threads.  A fixed
        # three-second join is a scheduling race on a busy CI runner: an empty
        # list is not proof that a frame was dropped.  Wait for completion with
        # an explicit bound, and retain any receiver error for diagnosis.
        target.settimeout(12)
        self.addCleanup(target.close)
        received = []
        errors = []
        finished = threading.Event()

        def capture():
            try:
                connection, _ = target.accept()
                with connection:
                    connection.settimeout(12)
                    head = relay_module.read_exact(connection, 4)
                    n = struct.unpack('>I', head)[0]
                    if not 1 <= n <= relay_module.MAX_FRAME:
                        raise ValueError(f'invalid frame size: {n}')
                    received.append(relay_module.read_exact(connection, n))
            except (OSError, ConnectionError, ValueError) as exc:
                errors.append(repr(exc))
            finally:
                finished.set()

        thread = threading.Thread(target=capture, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 1)
        remote = listener()
        remote_host = self.launch(remote, True, target.getsockname(),
                                  self.server_cert, self.server_key, {cert_pin(self.client_cert)})
        local = listener()
        local_host = self.launch(local, False, remote_host,
                                 self.client_cert, self.client_key, {cert_pin(self.server_cert)})
        payload = b'["signed-bft-test-frame"]'
        with socket.create_connection(local_host, timeout=2) as sock:
            sock.sendall(struct.pack('>I', len(payload)) + payload)
        self.assertTrue(finished.wait(12), 'mTLS relay did not deliver a frame within 12 seconds')
        self.assertEqual(received, [payload], f'mTLS frame delivery failed: {errors}')

    def test_truncated_authenticated_frame_never_reaches_plaintext_listener(self):
        target = listener()
        target.settimeout(1.0)
        self.addCleanup(target.close)
        remote = listener()
        remote_host = self.launch(remote, True, target.getsockname(),
                                  self.server_cert, self.server_key, {cert_pin(self.client_cert)})
        ctx = relay_module.ssl_context(server=False, ca=str(self.root/'ca.pem'),
                                       cert=str(self.client_cert), key=str(self.client_key))
        with socket.create_connection(remote_host, timeout=2) as raw:
            with ctx.wrap_socket(raw, server_hostname='node-b.test') as tls:
                tls.sendall(struct.pack('>I', 4096) + b'partial')
        with self.assertRaises(socket.timeout):
            target.accept()

    def test_repeated_fragmented_frames_deliver_exact_bytes(self):
        target = listener()
        target.settimeout(12)
        self.addCleanup(target.close)
        remote_host = self.launch(listener(), True, target.getsockname(),
                                  self.server_cert, self.server_key, {cert_pin(self.client_cert)})
        local_host = self.launch(listener(), False, remote_host,
                                 self.client_cert, self.client_key, {cert_pin(self.server_cert)})
        for size in (1, 65537, 262144, relay_module.MAX_FRAME):
            with self.subTest(size=size):
                payload = (bytes(range(256)) * ((size + 255) // 256))[:size]
                errors, received = [], []
                def capture():
                    try:
                        connection, _ = target.accept()
                        with connection:
                            connection.settimeout(12)
                            received.append(relay_module.receive_frame(connection)[1])
                            self.assertEqual(connection.recv(1), b'')
                    except Exception as exc:
                        errors.append(repr(exc))
                thread = threading.Thread(target=capture, daemon=True)
                thread.start()
                with socket.create_connection(local_host, timeout=12) as sock:
                    header = struct.pack('>I', size)
                    sock.sendall(header[:2])
                    sock.sendall(header[2:])
                    for offset in range(0, size, 4093):
                        sock.sendall(payload[offset:offset+4093])
                thread.join(12)
                self.assertFalse(thread.is_alive(), 'receiver did not finish')
                self.assertFalse(errors, errors)
                self.assertEqual(len(received), 1)
                self.assertEqual(received[0], payload)

    def test_unapproved_client_certificate_denied_after_ca_verification(self):
        target = listener()
        target.settimeout(0.7)
        self.addCleanup(target.close)
        remote = listener()
        remote_host = self.launch(remote, True, target.getsockname(),
                                  self.server_cert, self.server_key, {cert_pin(self.client_cert)})
        ctx = relay_module.ssl_context(server=False, ca=str(self.root/'ca.pem'),
                                       cert=str(self.other_cert), key=str(self.other_key))
        with socket.create_connection(remote_host, timeout=2) as raw:
            with ctx.wrap_socket(raw, server_hostname='node-b.test') as tls:
                tls.sendall(struct.pack('>I', 3) + b'BAD')
        with self.assertRaises(socket.timeout):
            target.accept()

    def test_malformed_frame_and_nonloopback_plaintext_rejected(self):
        with self.assertRaises(ValueError):
            relay_module.endpoint('0.0.0.0:8000', loopback_only=True)
        with self.assertRaises(ValueError):
            relay_module.pin('ab' * 31)
        invalid_listener = listener()
        try:
            with self.assertRaises(ValueError):
                relay_module.Relay(invalid_listener, object(), server=True,
                                   forward=('0.0.0.0', 10000),
                                   allow_pins=frozenset({b'a'*32}))
        finally:
            invalid_listener.close()
        for body in (struct.pack('>I', 0), struct.pack('>I', relay_module.MAX_FRAME + 1)):
            a,b = socket.socketpair()
            with a,b:
                a.sendall(body)
                with self.assertRaises(ValueError):
                    relay_module.forward_one_frame(b, b)

if __name__ == '__main__':
    unittest.main()
