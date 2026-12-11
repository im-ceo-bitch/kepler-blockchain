#!/usr/bin/env python3
"""Spider Chain private-DEVNET mutual-TLS bridge for existing loopback BFT links.

One BFT frame per connection. No unsigned creation, consensus bypass, discovery,
or decrypted network-facing validator listener. Every public TLS peer must both
chain to the configured private CA and match an explicit certificate SHA256 pin.
Do NOT treat this bridge as an independent consensus/security audit.
"""
from __future__ import annotations
import argparse
import hashlib
import hmac
import socket
import ssl
import struct
import threading
from contextlib import closing

MAX_FRAME = 4 * 1024 * 1024
MAX_CLIENTS = 32
CONNECT_TIMEOUT = 3.0
FRAME_TIMEOUT = 5.0


def endpoint(value: str, *, loopback_only: bool = False):
    if value.count(':') != 1:
        raise ValueError('explicit IPv4 hostname:port is required')
    host, port_text = value.rsplit(':', 1)
    if not host or not port_text.isdecimal():
        raise ValueError('invalid address or port')
    port = int(port_text)
    if not (1 <= port <= 65535):
        raise ValueError('port out of range')
    if loopback_only and host != '127.0.0.1':
        raise ValueError('the plaintext BFT endpoint must use 127.0.0.1')
    return host, port


def pin(value: str) -> bytes:
    if len(value) != 64:
        raise ValueError('a certificate pin must be 64 hex digits')
    try:
        result = bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError('invalid certificate pin') from exc
    if len(result) != 32:
        raise ValueError('invalid certificate pin length')
    return result


def ssl_context(*, server: bool, ca: str, cert: str, key: str) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.load_verify_locations(cafile=ca)
    context.load_cert_chain(certfile=cert, keyfile=key)
    context.verify_mode = ssl.CERT_REQUIRED
    if server:
        # One frame per fresh connection; resumption tickets are unused.
        # Avoid unread post-handshake tickets on the sending endpoint.
        context.num_tickets = 0
    else:
        context.check_hostname = True
    context.options |= ssl.OP_NO_COMPRESSION
    return context


def verify_peer(connection: ssl.SSLSocket, allow_pins: frozenset[bytes]) -> None:
    certificate = connection.getpeercert(binary_form=True)
    if certificate is None or not any(
        hmac.compare_digest(hashlib.sha256(certificate).digest(), allowed) for allowed in allow_pins
    ):
        raise ssl.SSLError('peer certificate is not on the static validator allowlist')


def read_exact(stream, size: int) -> bytes:
    result = bytearray()
    while len(result) < size:
        chunk = stream.recv(size - len(result))
        if not chunk:
            raise ConnectionError('truncated consensus frame')
        result.extend(chunk)
    return bytes(result)


def receive_frame(source) -> tuple[bytes, bytes]:
    header = read_exact(source, 4)
    length = struct.unpack('>I', header)[0]
    if not 1 <= length <= MAX_FRAME:
        raise ValueError('consensus frame outside bounded protocol limits')
    # Stage a bounded complete frame before exposing it to the next hop.
    return header, read_exact(source, length)


def send_frame(target, frame: tuple[bytes, bytes]) -> int:
    header, body = frame
    target.sendall(header)
    target.sendall(body)
    return len(body)


def forward_one_frame(source, target) -> int:
    return send_frame(target, receive_frame(source))


def finish_tls(tunnel: ssl.SSLSocket) -> None:
    # Exchange close_notify instead of dropping a socket with pending TLS
    # control records. The existing socket timeout bounds this handshake.
    # This is transport shutdown, not a consensus acknowledgement.
    with closing(tunnel.unwrap()):
        pass


class Relay:
    def __init__(self, listener, tls_context: ssl.SSLContext, *, server: bool,
                 forward: tuple[str, int], server_name: str = '',
                 allow_pins: frozenset[bytes] = frozenset(), max_clients: int = MAX_CLIENTS):
        if max_clients < 1 or max_clients > MAX_CLIENTS:
            raise ValueError('invalid session cap')
        if not allow_pins or any(len(p) != 32 for p in allow_pins):
            raise ValueError('static CA-verified certificate pins are mandatory')
        if server and forward[0] != '127.0.0.1':
            raise ValueError('remote plaintext validator must be loopback-only')
        if not server and not server_name:
            raise ValueError('outgoing TLS requires hostname verification')
        if not server and not listener.getsockname()[0] == '127.0.0.1':
            raise ValueError('outgoing local BFT proxy must bind only loopback')
        self.listener = listener
        self.context = tls_context
        self.server = server
        self.forward = forward
        self.server_name = server_name
        self.allow_pins = allow_pins
        self.slots = threading.BoundedSemaphore(max_clients)
        self.closed = threading.Event()

    def handle(self, client):
        try:
            client.settimeout(FRAME_TIMEOUT)
            if self.server:
                with self.context.wrap_socket(client, server_side=True) as tunnel:
                    tunnel.settimeout(FRAME_TIMEOUT)
                    verify_peer(tunnel, self.allow_pins)
                    frame = receive_frame(tunnel)
                    with closing(socket.create_connection(self.forward, CONNECT_TIMEOUT)) as target:
                        target.settimeout(FRAME_TIMEOUT)
                        send_frame(target, frame)
                        target.shutdown(socket.SHUT_WR)
                    finish_tls(tunnel)
            else:
                frame = receive_frame(client)
                with closing(socket.create_connection(self.forward, CONNECT_TIMEOUT)) as remote:
                    remote.settimeout(FRAME_TIMEOUT)
                    with self.context.wrap_socket(remote, server_hostname=self.server_name) as tunnel:
                        tunnel.settimeout(FRAME_TIMEOUT)
                        verify_peer(tunnel, self.allow_pins)
                        send_frame(tunnel, frame)
                        finish_tls(tunnel)
        except (OSError, ValueError, TimeoutError):
            # Connection is rejected closed. Do not log signed frame contents.
            pass
        finally:
            client.close()
            self.slots.release()

    def serve(self):
        self.listener.settimeout(0.25)
        while not self.closed.is_set():
            try:
                client, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                if self.closed.is_set():
                    break
                raise
            if not self.slots.acquire(blocking=False):
                client.close()
                continue
            threading.Thread(target=self.handle, args=(client,), daemon=True).start()

    def stop(self):
        self.closed.set()
        self.listener.close()


def main():
    parser = argparse.ArgumentParser(description='Spider static-mTLS BFT link, research DEVNET only')
    parser.add_argument('mode', choices=['server', 'client'])
    parser.add_argument('--listen', required=True, help='server: public interface, client: 127.0.0.1:port')
    parser.add_argument('--forward', required=True, help='server: local validator, client: remote relay')
    parser.add_argument('--ca', required=True)
    parser.add_argument('--cert', required=True)
    parser.add_argument('--key', required=True)
    parser.add_argument('--peer-sha256', required=True, action='append', help='allowlisted DER peer certificate hash, repeatable')
    parser.add_argument('--server-name', help='required for client; matches remote certificate DNS SAN')
    args = parser.parse_args()
    server = args.mode == 'server'
    bind = endpoint(args.listen, loopback_only=not server)
    forward = endpoint(args.forward, loopback_only=server)
    if not server and not args.server_name:
        parser.error('--server-name is required for client mode')
    context = ssl_context(server=server, ca=args.ca, cert=args.cert, key=args.key)
    pins = frozenset(pin(value) for value in args.peer_sha256)
    with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(bind)
        listener.listen(MAX_CLIENTS)
        relay = Relay(listener, context, server=server, forward=forward,
                      server_name=args.server_name or '', allow_pins=pins)
        try:
            relay.serve()
        except KeyboardInterrupt:
            relay.stop()

if __name__ == '__main__':
    main()
