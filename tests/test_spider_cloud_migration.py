"""Synthetic cold state fixtures: no actual Spider consensus or production data."""
import argparse
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from http.server import BaseHTTPRequestHandler,HTTPServer
import threading

HERE=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('cutover',HERE/'tools/spider_cloud_cutover.py'); c=importlib.util.module_from_spec(spec); spec.loader.exec_module(c); m=c.m

def write(p,obj): p.parent.mkdir(parents=True,exist_ok=True); p.write_text(json.dumps(obj))
def fixture(root):
    names=root/'names'; priv=names/'private'; priv.mkdir(parents=True); (priv/'supervisor.lock').touch(); (priv/'gateway.token').write_text('a'*64+'\n')
    genesis={'chain_id':m.CHAIN,'timestamp_ms':1800000000000,'assets':[{'id':'SPD','decimals':9,'initial_supply':0}],'accounts':{}}
    gh=m.genesis_hash(genesis); seeds=[f'{i+1:064x}' for i in range(4)]; keys=[m.public_key(s) for s in seeds]; members=[{'public_key':k,'power':1} for k in sorted(keys)]
    v={'chain_id':m.CHAIN,'genesis_hash':gh,'members':members}; sh=m.digest(b'SPIDER/BFT/VALIDATORS/V1\0'+m.text(m.CHAIN)+m.text(gh)+m.u64(4)+b''.join(m.text(k)+m.u64(1) for k in sorted(keys)))
    base=29400; net={'chain_id':m.CHAIN,'genesis_hash':gh,'validator_set_hash':sh,'validators':v,'base_port':base,'scope':'localhost research, zero SPD supply'}; write(names/'network.json',net)
    cp={'chain_id':m.CHAIN,'genesis_hash':gh,'validator_set_hash':sh,'height':1,'latest_hash':'b'*64,'state_root':'c'*64,'identity_state_root':'d'*64}; write(root/'checkpoint.json',cp)
    for i in range(4):
        d=names/f'data-{i}'; signer=d/'signer'; (signer/'votes').mkdir(parents=True); (signer/'locks').mkdir(); (signer/'OWNER').touch(); (signer/'votes/fixture.vote').write_text('reserved slot'); write(signer/'identity.json',{'set_hash':sh,'signer':keys[i]})
        j=d/'certified'; j.mkdir(); (j/'LOCK').touch(); write(j/'manifest.json',{'chain_id':m.CHAIN,'genesis_hash':gh,'set_hash':sh}); write(j/'00000000000000000001.json',{'proposal':{'height':1,'block':{'height':1,'hash':cp['latest_hash'],'prev_hash':gh,'state_root':cp['state_root'],'identity':{'state_root':cp['identity_state_root']}}}}); write(d/'reactor.json',{'height':2,'set_hash':sh})
        write(priv/f'validator-{i}.json',{'directory':str(d),'genesis':genesis,'validators':v,'key_hex':seeds[i],'wallet_devnet_live':True,'listen':f'127.0.0.1:{base+i}','tx_listen':f'127.0.0.1:{base+10+i}','wallet_listen':f'127.0.0.1:{base+20+i}','peers':[f'127.0.0.1:{base+j}' for j in range(4) if j!=i],'target_height':10})
    for role,seed in [('relay','1a'*32),('mailbox','2b'*32)]:
        (root/(role+'.key')).write_bytes(bytes.fromhex('08011240'+seed+m.public_key(seed)))
    (root/'admission').write_text('a'*64)
    with sqlite3.connect(root/'mailbox.sqlite') as db:
        db.executescript('CREATE TABLE mailboxes(id BLOB PRIMARY KEY,writer BLOB,lease INTEGER); CREATE TABLE packets(mailbox BLOB REFERENCES mailboxes(id), id BLOB, body BLOB); INSERT INTO mailboxes VALUES(X\'01\',X\'02\',1); INSERT INTO packets VALUES(X\'01\',X\'03\',X\'04\');'); db.commit()
    db.close()
    return argparse.Namespace(names=names,checkpoint=root/'checkpoint.json',output=root/'bundle',relay_key=root/'relay.key',mailbox_key=root/'mailbox.key',mailbox_db=root/'mailbox.sqlite',admission=root/'admission',relay_listen='/ip4/0.0.0.0/tcp/31001',relay_public='/dns4/node.example.com/tcp/31001/p2p/'+m.peer_id(root/'relay.key'),relay_quic='/ip4/0.0.0.0/udp/31001/quic-v1',mailbox_listen='/ip4/0.0.0.0/tcp/31002',push_config=None,confirm_source_fenced=True),cp

class MigrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.root=Path(self.tmp.name); self.old=os.umask(0o077); self.a,self.cp=fixture(self.root)
    def tearDown(self): os.umask(self.old); self.tmp.cleanup()
    def prepare(self): m.prepare(self.a); return m.sha(self.a.output/'manifest.json')
    def test_cold_snapshot_preserves_keys_votes_and_mailbox(self):
        before=m.tree(self.a.names); digest=self.prepare(); self.assertEqual(before,m.tree(self.a.names)); report=m.verify(self.a.output,digest); self.assertEqual(report['heights'],[1]*4)
        p=self.a.output/'payload'; self.assertEqual((p/'state/validator-0/signer/votes/fixture.vote').read_text(),'reserved slot'); self.assertEqual((p/'state/relay/key.protobuf').read_bytes(),self.a.relay_key.read_bytes())
        with sqlite3.connect(p/'state/mailbox/mailbox.sqlite') as db: self.assertEqual(db.execute('SELECT body FROM packets').fetchone(),(b'\x04',))
        db.close()
    def test_requires_fencing(self):
        self.a.confirm_source_fenced=False
        with self.assertRaises(ValueError): m.prepare(self.a)
        self.assertFalse(self.a.output.exists())
    def test_running_supervisor_lock(self):
        with (self.a.names/'private/supervisor.lock').open('rb') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError): m.prepare(self.a)
    def test_changed_bundle(self):
        pin=self.prepare(); (self.a.output/'payload/state/validator-0/signer/votes/fixture.vote').write_text('tampered')
        with self.assertRaises(ValueError): m.verify(self.a.output,pin)
    def test_wrong_independent_pin(self):
        self.prepare()
        with self.assertRaises(ValueError): m.verify(self.a.output,'0'*64)
    def test_missing_vote_directory(self):
        f=self.a.names/'data-0/signer/votes'; (f/'fixture.vote').unlink(); f.rmdir()
        with self.assertRaises(ValueError): m.prepare(self.a)
    def test_wrong_genesis(self):
        p=self.a.names/'private/validator-1.json'; cfg=m.load(p); cfg['genesis']['timestamp_ms']+=1; write(p,cfg)
        with self.assertRaises(ValueError): m.prepare(self.a)
    def test_conflicting_tip(self):
        p=self.a.names/'data-2/certified/00000000000000000001.json'; x=m.load(p); x['proposal']['block']['hash']='e'*64; write(p,x)
        with self.assertRaises(ValueError): m.prepare(self.a)
    def test_wrong_peer_pin(self):
        self.a.relay_public=self.a.relay_public.rsplit('/',1)[0]+'/'+m.peer_id(self.a.mailbox_key)
        with self.assertRaises(ValueError): m.prepare(self.a)
    def test_symlink_state(self):
        (self.a.names/'data-0/evil').symlink_to(self.a.relay_key)
        with self.assertRaises(ValueError): m.prepare(self.a)
    def test_optional_push_cold_state(self):
        (self.root/'certificate.pem').write_bytes(b'test certificate fixture')
        with sqlite3.connect(self.root/'push.sqlite') as db: db.executescript('CREATE TABLE seen(id); CREATE TABLE devices(id);')
        db.close(); self.a.push_config=self.root/'push.json'; write(self.a.push_config,{'environment':'sandbox','topic':'com.spyder.wallet','certificate':str(self.root/'certificate.pem'),'mailbox_db':str(self.a.mailbox_db),'state_db':str(self.root/'push.sqlite'),'routes':[]}); pin=self.prepare(); m.verify(self.a.output,pin); self.assertTrue((self.a.output/'payload/state/push/state.sqlite').exists())
    def test_import_fresh_only_no_start(self):
        etc=self.root/'etc'; state=self.root/'state'; opt=self.root/'opt'; etc.mkdir(); state.mkdir(); opt.mkdir(); (opt/'releases/1').mkdir(parents=True); (opt/'current').symlink_to('releases/1')
        for x in [f'validator-{i}' for i in range(4)]+['relay','mailbox','push']: (state/x).mkdir()
        with patch.object(m,'ETC',etc),patch.object(m,'STATE',state),patch.object(m,'OPT',opt),patch.object(m,'root_host'),patch.object(m,'stopped'),patch.object(m,'owner'):
            pin=self.prepare(); args=argparse.Namespace(bundle=self.a.output,manifest_sha256=pin,confirm_source_fenced=True); m.import_bundle(args)
            self.assertTrue((etc/'migration-import.json').exists()); self.assertFalse((etc/'migration-approved').exists()); self.assertTrue((state/'validator-0/signer/OWNER').exists())
            with self.assertRaises(ValueError): m.import_bundle(args)

class CutoverTests(unittest.TestCase):
    def setUp(self): self.tmp=tempfile.TemporaryDirectory(); self.root=Path(self.tmp.name); self.a,self.cp=fixture(self.root); self.rec={'release':'1','manifest_sha256':'f'*64,'checkpoint':self.cp,'files':{}}
    def tearDown(self): self.tmp.cleanup()
    def test_real_loopback_http_and_checkpoint(self):
        cp=self.cp; status={'chain_id':cp['chain_id'],'genesis_hash':cp['genesis_hash'],'height':2,'finality':'verified_bft_evidence_research','real_spd':False,'real_usdt':False}
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.headers.get('Authorization')!='Bearer test-token': self.send_response(403); self.end_headers(); return
                body=status if self.path=='/v1/status' else {'proposal':{'block':{'height':1,'hash':cp['latest_hash'],'state_root':cp['state_root'],'identity':{'state_root':cp['identity_state_root']}}}}
                data=json.dumps(body).encode(); self.send_response(200); self.end_headers(); self.wfile.write(data)
            def log_message(self,*args): pass
        server=HTTPServer(('127.0.0.1',0),Handler); t=threading.Thread(target=server.serve_forever,daemon=True); t.start()
        try:
            fetch=lambda path:c.http_json(server.server_port,path,'test-token'); self.assertEqual(c.checkpoint_probe(fetch,cp),2)
            with self.assertRaises(ValueError): c.checkpoint_probe(fetch,dict(cp,latest_hash='0'*64))
        finally: server.shutdown(); server.server_close(); t.join()
    def test_external_evidence_missing_blocks(self):
        data={'schema':1,'scope':'single-host-pilot','release':'1','manifest_sha256':'f'*64,'checks':{}}
        with self.assertRaises(ValueError): c.validate_attestation(data,self.rec,{'with_push':False})
        data['checks']={k:{'passed':True,'evidence':'synthetic test fixture only'} for k in c.REQUIRED}; c.validate_attestation(data,self.rec,{'with_push':False})
        with self.assertRaises(ValueError): c.validate_attestation(data,self.rec,{'with_push':True})
    def test_failed_start_removes_approval(self):
        a=argparse.Namespace(confirm_source_fenced=True,confirm_private_ingress=True,with_push=False,timeout=10)
        with patch.object(c,'ETC',self.root),patch.object(c,'imported',return_value=self.rec),patch.object(m,'stopped'),patch.object(c,'selected'),patch.object(c,'check_import_files'),patch.object(c,'resources'),patch.object(c,'system',return_value='disabled'),patch.object(c,'await_probe',side_effect=ValueError('mock failure')):
            with self.assertRaises(ValueError): c.start(a)
            self.assertFalse((self.root/'migration-approved').exists()); self.assertTrue((self.root/'migration-attempted.json').exists())
    def test_no_source_fencing_blocks_start(self):
        with self.assertRaises(ValueError): c.start(argparse.Namespace(confirm_source_fenced=False,confirm_private_ingress=True))

if __name__=='__main__': unittest.main()
