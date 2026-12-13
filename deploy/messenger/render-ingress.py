#!/usr/bin/env python3
"""Render a private nginx HTTP-context include for the Messenger identity pilot.
TLS is terminated by nginx; only approved identity RPC routes reach Rust.
The output contains an operator token: never commit or print it.
"""
import argparse
import hashlib
import os
from pathlib import Path
import re
import stat


def path_arg(path):
    path = Path(path)
    if not path.is_absolute() or not re.fullmatch(r'/[A-Za-z0-9_./-]+', str(path)) or '..' in path.parts:
        raise ValueError('absolute simple path required')
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError('symlink path forbidden')
    return str(path)


def read_token(path):
    path_arg(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        meta = os.fstat(f.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_mode & 0o077 or meta.st_size > 128:
            raise ValueError('private token file required')
        token = f.read(129).decode('ascii').strip()
    if not re.fullmatch('[0-9a-f]{64}', token):
        raise ValueError('invalid token')
    return token


def render(host, port, gateway, cert, key, directory, token):
    if not isinstance(host, str) or len(host) > 253 or not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?', host):
        raise ValueError('DNS hostname required')
    if type(port) is not int or type(gateway) is not int or not 1 <= port <= 65535 or not 1024 <= gateway <= 65535 or port == gateway:
        raise ValueError('invalid ports')
    cert, key, directory = map(path_arg, (cert, key, directory))
    if not Path(cert).is_file() or not Path(key).is_file() or not Path(directory).is_dir():
        raise ValueError('existing certificate/key/directory required')
    if not re.fullmatch('[0-9a-f]{64}', token):
        raise ValueError('invalid token')
    zone = 'spider_' + hashlib.sha256(host.encode()).hexdigest()[:12]
    def proxy(method, route, rate, burst):
        return f'''    location ~ "^{route}$" {{
        if ($request_uri !~ "^{route}$") {{ return 404; }}
        if ($request_method != {method}) {{ return 405; }}
        limit_req zone={zone}_{rate} burst={burst} nodelay;
        proxy_pass_request_headers off;
        proxy_set_header Host localhost;
        proxy_set_header Authorization "Bearer {token}";
        proxy_set_header Content-Type application/json;
        proxy_set_header Content-Length $content_length;
        proxy_set_header Connection close;
        proxy_http_version 1.0;
        proxy_request_buffering on;
        proxy_connect_timeout 2s;
        proxy_read_timeout 10s;
        proxy_send_timeout 5s;
        proxy_pass http://127.0.0.1:{gateway};
    }}'''
    return f'''# PRIVATE: generated include for nginx http context. Contains a server-only token.
limit_req_zone $binary_remote_addr zone={zone}_read:10m rate=12r/s;
limit_req_zone $binary_remote_addr zone={zone}_write:10m rate=6r/m;
limit_conn_zone $binary_remote_addr zone={zone}_conn:10m;
server {{
    listen {port} ssl;
    server_name {host};
    if ($host != "{host}") {{ return 421; }}
    ssl_certificate {cert};
    ssl_certificate_key {key};
    ssl_protocols TLSv1.2 TLSv1.3;
    access_log off;
    error_log /dev/null crit;
    server_tokens off;
    client_max_body_size 4k;
    client_body_timeout 5s;
    client_header_timeout 5s;
    send_timeout 15s;
    keepalive_timeout 10s;
    limit_req_status 429;
    limit_conn_status 429;
    limit_conn {zone}_conn 8;
    add_header Cache-Control "no-store" always;
    add_header X-Content-Type-Options nosniff always;
{proxy('GET', '/v1/(?:status|identity/(?:snapshot|evidence/[1-9][0-9]{0,18}|records/[0-9a-f]{64}))', 'read', 24)}
{proxy('POST', '/v1/identity/operations', 'write', 5)}
    location ~ "^/v1/messenger/devices/[0-9a-f]{{64}}$" {{
        if ($request_uri !~ "^/v1/messenger/devices/[0-9a-f]{{64}}$") {{ return 404; }}
        if ($request_method != GET) {{ return 405; }}
        limit_req zone={zone}_read burst=24 nodelay;
        root {directory};
        disable_symlinks on;
        default_type application/json;
        try_files $uri =404;
    }}
    location / {{ return 404; }}
}}
'''


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--host', required=True)
    p.add_argument('--port', type=int, default=443)
    p.add_argument('--gateway-port', type=int, required=True)
    p.add_argument('--certificate', type=Path, required=True)
    p.add_argument('--key', type=Path, required=True)
    p.add_argument('--directory-root', type=Path, required=True)
    p.add_argument('--token-file', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    try:
        # Do not write into a git checkout. Output belongs in a protected operator directory.
        path_arg(a.output)
        if any((q / '.git').exists() for q in a.output.parents):
            raise ValueError('output inside repository forbidden')
        result = render(a.host, a.port, a.gateway_port, a.certificate, a.key, a.directory_root, read_token(a.token_file))
        fd = os.open(a.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as f:
            f.write(result)
        print('Private nginx include created; run nginx -t before enabling. Do not share the file or nginx -T output.')
    except (OSError, ValueError, UnicodeError):
        p.exit(1, 'BLOCKED: invalid configuration or inaccessible private file\n')


if __name__ == '__main__':
    main()
