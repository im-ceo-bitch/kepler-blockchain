"""M-01 rehearsal: mutually authenticated, pinned, read-only evidence relay.
No signing endpoints, no production listener, no trust in returned ledger data.
"""
import hashlib
import hmac
import ipaddress
import json
import socket
import ssl
import struct
import time

CAP = 2 * 1024 * 1024
MAGIC = b'M01R'


def context(*, server, ca, certificate, key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=ca)
    ctx.load_cert_chain(certificate, key)
    ctx.set_alpn_protocols(['spider-m01-evidence/1'])
    return ctx


def deadline(seconds):
    if not 0 < seconds <= 30:
        raise ValueError('invalid deadline')
    return time.monotonic() + seconds


def remaining(end):
    t = end - time.monotonic()
    if t <= 0:
        raise TimeoutError('M-01 TLS deadline')
    return t


def check_pin(stream, pins):
    cert = stream.getpeercert(binary_form=True)
    if not cert or stream.selected_alpn_protocol() != 'spider-m01-evidence/1':
        raise ValueError('peer certificate or ALPN missing')
    pins = tuple(pins)
    if not 1 <= len(pins) <= 16 or any(type(p) is not str or len(p) != 64 or any(c not in '0123456789abcdef' for c in p) for p in pins):
        raise ValueError('invalid peer pin allowlist')
    digest = hashlib.sha256(cert).hexdigest()
    if not any(hmac.compare_digest(digest, pin) for pin in pins):
        raise ValueError('unapproved peer certificate')


def read_exact(stream, n, end):
    out = bytearray()
    while len(out) < n:
        stream.settimeout(remaining(end))
        chunk = stream.recv(n - len(out))
        if not chunk:
            raise EOFError('truncated M-01 frame')
        out.extend(chunk)
    return bytes(out)


def unique_object(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError('duplicate JSON key')
        result[k] = v
    return result


def frame_read(stream, end):
    header = read_exact(stream, 8, end)
    n = struct.unpack('!I', header[4:])[0]
    if header[:4] != MAGIC or not 0 < n <= CAP:
        raise ValueError('invalid M-01 frame')
    return json.loads(read_exact(stream, n, end).decode('utf-8'), object_pairs_hook=unique_object,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError('invalid JSON constant')))


def frame_write(stream, obj, end):
    body = json.dumps(obj, separators=(',', ':'), allow_nan=False).encode('utf-8')
    if not 0 < len(body) <= CAP:
        raise ValueError('invalid M-01 frame length')
    data = memoryview(MAGIC + struct.pack('!I', len(body)) + body)
    while data:
        stream.settimeout(remaining(end))
        n = stream.send(data)
        if n <= 0:
            raise EOFError('incomplete M-01 write')
        data = data[n:]


def evidence_height(req):
    if type(req) is not dict or set(req) != {'type', 'data'} or req['type'] != 'evidence':
        raise ValueError('remote signing/control forbidden')
    data = req['data']
    if type(data) is not dict or set(data) != {'height'} or type(data['height']) is not int or not 0 < data['height'] < 2**64:
        raise ValueError('invalid evidence height')
    return data['height']


def check_reply(reply, height):
    if (type(reply) is not dict or set(reply) != {'type', 'data'} or reply['type'] != 'evidence'
            or type(reply['data']) is not dict):
        raise ValueError('invalid evidence reply')
    try:
        h = reply['data']['certificate']['proposal']['height']
    except (KeyError, TypeError) as exc:
        raise ValueError('missing evidence height') from exc
    if type(h) is not int or h != height:
        raise ValueError('wrong evidence height')
    return reply  # NOT a verified certificate. Native replay must verify it.


def address(addr, *, local=False):
    host, port = addr
    ip = ipaddress.ip_address(host)  # no DNS lookup under deadline
    if type(port) is not int or not 0 < port <= 65535 or (local and not ip.is_loopback):
        raise ValueError('invalid endpoint')
    return str(ip), port


def verify_context(ctx, *, server):
    if (ctx.verify_mode != ssl.CERT_REQUIRED or ctx.minimum_version < ssl.TLSVersion.TLSv1_3
            or (not server and not ctx.check_hostname)):
        raise ValueError('strict mutual TLS required')


def serve_once(raw, ctx, client_pins, backend, seconds=10):
    """Handle one accepted socket; caller must cap concurrency and isolate backend.
    Only Evidence is forwarded to existing loopback Rust M01R endpoint.
    """
    with raw:
        verify_context(ctx, server=True)
        target = address(backend, local=True)
        end = deadline(seconds)
        raw.settimeout(remaining(end))
        with ctx.wrap_socket(raw, server_side=True) as tls:
            check_pin(tls, client_pins)
            req = frame_read(tls, end)
            height = evidence_height(req)
            with socket.create_connection(target, timeout=remaining(end)) as local:
                frame_write(local, req, end)
                reply = check_reply(frame_read(local, end), height)
            frame_write(tls, reply, end)


def request_evidence(peer, hostname, ctx, server_pin, height, seconds=10):
    req = {'type': 'evidence', 'data': {'height': height}}
    evidence_height(req)
    verify_context(ctx, server=False)
    if not hostname:
        raise ValueError('TLS hostname required')
    end = deadline(seconds)
    with socket.create_connection(address(peer), timeout=remaining(end)) as raw:
        raw.settimeout(remaining(end))
        with ctx.wrap_socket(raw, server_hostname=hostname) as tls:
            check_pin(tls, [server_pin])
            frame_write(tls, req, end)
            return check_reply(frame_read(tls, end), height)
