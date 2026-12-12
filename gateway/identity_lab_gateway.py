#!/usr/bin/env python3
"""Loopback-only authenticated gateway for the experimental identity network.
Legacy independent reference for parity tests; the lab supervisor now starts
the native Rust binary. Do not run both on the same port.
TLS must be terminated by a trusted, separately configured reverse proxy.
No wallet/payment routes or private keys. Admission limits are not consensus rules.
"""
import argparse, hmac, http.client, json, re, time
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path

MAX_BODY=4096
MAX_RESPONSE=24*1024*1024
READ=re.compile(r'/v1/(?:status|identity/(?:snapshot|evidence/[1-9][0-9]{0,18}|records/[0-9a-f]{64}))\Z')
SUBMIT='/v1/identity/operations'

class Gateway(HTTPServer):
    def __init__(self, listen, read_port, submit_port, token):
        super().__init__(('127.0.0.1',listen), Handler)
        self.read_port=read_port; self.submit_port=submit_port; self.token=token
        self.windows={False:[],True:[]}
    def admit(self,post):
        now=time.monotonic(); window=self.windows[post]
        window[:]=[t for t in window if now-t<1]
        if len(window)>=(2 if post else 24): return False
        window.append(now); return True

class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(5); super().setup()
    def log_message(self,*args): pass  # No public IDs or request bodies in logs.
    def output(self,status,body):
        self.send_response(status); self.send_header('Content-Type','application/json'); self.send_header('Cache-Control','no-store'); self.send_header('Content-Length',str(len(body))); self.end_headers(); self.wfile.write(body)
    def error_json(self,status,message): self.output(status,json.dumps({'error':message}).encode())
    def do_GET(self): self.forward(False)
    def do_POST(self): self.forward(True)
    def forward(self,post):
        auth=self.headers.get('Authorization','')
        if not hmac.compare_digest(auth.encode('utf-8'),('Bearer '+self.server.token).encode()): return self.error_json(401,'unauthorized')
        if (post and self.path!=SUBMIT) or (not post and not READ.fullmatch(self.path)): return self.error_json(404,'identity-only route')
        if not self.server.admit(post): return self.error_json(429,'lab rate limit; retry later')
        body=None
        if post:
            if self.headers.get('Transfer-Encoding') or len(self.headers.get_all('Content-Length',[]))!=1 or self.headers.get_content_type()!='application/json': return self.error_json(400,'invalid request framing')
            try: size=int(self.headers['Content-Length'])
            except (ValueError,TypeError): return self.error_json(400,'invalid length')
            if not 1<=size<=MAX_BODY: return self.error_json(413,'operation too large')
            body=self.rfile.read(size)
            if len(body)!=size: return self.error_json(400,'truncated operation')
        conn=http.client.HTTPConnection('127.0.0.1',self.server.submit_port if post else self.server.read_port,timeout=5)
        try:
            conn.request('POST' if post else 'GET',self.path,body=body,headers={'Content-Type':'application/json'} if post else {})
            response=conn.getresponse(); data=response.read(MAX_RESPONSE+1)
            if len(data)>MAX_RESPONSE: return self.error_json(502,'upstream response too large')
            json.loads(data); self.output(response.status,data)
        except (OSError,ValueError,http.client.HTTPException): self.error_json(502,'identity validator unavailable')
        finally: conn.close()

def main():
    p=argparse.ArgumentParser(); p.add_argument('--listen',type=int,default=29330); p.add_argument('--read-port',type=int,default=29320); p.add_argument('--submit-port',type=int,default=29310); p.add_argument('--token-file',type=Path,required=True); a=p.parse_args()
    token=a.token_file.read_text().strip()
    if not re.fullmatch('[0-9a-f]{64}',token): p.error('expected 64 lowercase hex gateway token')
    if not all(1024<=x<=65535 for x in (a.listen,a.read_port,a.submit_port)) or len({a.listen,a.read_port,a.submit_port})!=3: p.error('invalid ports')
    with Gateway(a.listen,a.read_port,a.submit_port,token) as server: server.serve_forever()
if __name__=='__main__': main()
