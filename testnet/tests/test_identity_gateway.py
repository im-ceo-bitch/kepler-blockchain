import importlib.util, pathlib, threading, unittest, http.client, json
from http.server import HTTPServer, BaseHTTPRequestHandler
P=pathlib.Path(__file__).resolve().parents[2]/'gateway'/'identity_lab_gateway.py'
S=importlib.util.spec_from_file_location('identity_gateway',P); G=importlib.util.module_from_spec(S); S.loader.exec_module(G)
class Upstream(BaseHTTPRequestHandler):
 def log_message(self,*a): pass
 def send(self,code,value):
  data=json.dumps(value).encode();self.send_response(code);self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
 def do_GET(self): self.send(200,{'path':self.path})
 def do_POST(self): self.rfile.read(int(self.headers['Content-Length']));self.send(202,{'fee_spd':0,'status':'queued_locally_not_finalized'})
class GatewayTests(unittest.TestCase):
 def setUp(self):
  self.up=HTTPServer(('127.0.0.1',0),Upstream); self.g=G.Gateway(0,self.up.server_port,self.up.server_port,'a'*64)
  self.threads=[threading.Thread(target=s.serve_forever,daemon=True) for s in (self.up,self.g)]
  for t in self.threads:t.start()
 def tearDown(self):
  for s in (self.g,self.up):s.shutdown();s.server_close()
  for t in self.threads:t.join()
 def req(self,method,path,body=None,auth=True):
  c=http.client.HTTPConnection('127.0.0.1',self.g.server_port,timeout=3);headers={'Content-Type':'application/json'}
  if auth:headers['Authorization']='Bearer '+'a'*64
  try:c.request(method,path,body=body,headers=headers);r=c.getresponse();return r.status,json.loads(r.read())
  finally:c.close()
 def test_isolation(self):
  self.assertEqual(self.req('GET','/v1/status',auth=False)[0],401)
  self.assertEqual(self.req('GET','/v1/accounts/abc')[0],404)
  self.assertEqual(self.req('POST','/v1/transactions',b'{}')[0],404)
  self.assertEqual(self.req('GET','/v1/identity/evidence/1')[0],200)
  self.assertEqual(self.req('POST','/v1/identity/operations',b'{}'),(202,{'fee_spd':0,'status':'queued_locally_not_finalized'}))
 def test_bounds(self):
  self.assertEqual(self.req('POST','/v1/identity/operations',b'x'*4097)[0],413)
  self.assertEqual(self.req('POST','/v1/identity/operations',b'{}')[0],202)
  self.assertEqual(self.req('POST','/v1/identity/operations',b'{}')[0],429)
if __name__=='__main__':unittest.main()
