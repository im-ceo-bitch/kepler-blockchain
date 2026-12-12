#!/usr/bin/env python3
"""Disposable cross-language checks; never launch or issue live coins."""
from pathlib import Path
import subprocess, sys, tempfile, json, copy
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from local_testnet import dump_private, pubkey, encode_str as text, u64
from private_spd import build, verify
import monetary_policy as m
from monetary_replay_oracle import describe, evidence, two_records, checkpoint
from security_evidence import equivocation_id
from mainnet_preflight import preflight, digest
from genesis_release_review import review

def main():
    if len(sys.argv) != 2:
        raise SystemExit('usage: private_spd_gate.py <spider-issuance-check binary>')
    binary = str(Path(sys.argv[1]).resolve(strict=True))
    for mainnet in (False, True):
        amounts = m.AMOUNTS if mainnet else (1_000_000_000, 1)
        keys = {pubkey(k).hex(): k for k in [Ed25519PrivateKey.generate() for _ in range(5+len(amounts))]}
        owner, *rest = keys
        funds, validators = rest[:len(amounts)], rest[len(amounts):]
        spec = dict(timestamp_ms=1800000000000, total_supply_atomic=sum(amounts), owner_public_key=owner, treasury_public_key=funds[1 if mainnet else 0], allocations=[dict(public_key=k, amount_atomic=a) for k,a in zip(funds,amounts)], validator_public_keys=validators)
        c = build(spec, mainnet=mainnet)
        proofs = {k:keys[k].sign(bytes.fromhex(c['proof_message_hex'])).hex() for k in c['required_signers']}
        verify(c,proofs)
        with tempfile.TemporaryDirectory(prefix='spd-disposable-gate-') as d:
            path = Path(d)
            dump_private(path/'candidate.json',c); dump_private(path/'proofs.json',proofs)
            dump_private(path/'spec.json',spec)
            prep=[binary,'prepare','--spec',str(path/'spec.json'),'--out',str(path/'native.json')]
            if mainnet: prep.append('--mainnet')
            subprocess.run(prep,check=True,timeout=30)
            assert json.loads((path/'native.json').read_text()) == c, 'native candidate differs from independent oracle'
            assert subprocess.run(prep,capture_output=True,timeout=30).returncode != 0, 'native prepare overwrote a candidate'
            subprocess.run([binary,str(path/'native.json'),str(path/'proofs.json')],check=True,timeout=30)

            subprocess.run([binary,str(path/'candidate.json'),str(path/'proofs.json')],check=True,timeout=30)
            bad = dict(proofs); bad[owner]='00'*64; dump_private(path/'bad.json',bad)
            if subprocess.run([binary,str(path/'candidate.json'),str(path/'bad.json')],capture_output=True,timeout=30).returncode == 0:
                raise RuntimeError('Rust checker accepted forged proof')
            if mainnet:
                swapped = dict(spec, allocations=list(spec['allocations']))
                swapped['allocations'][3],swapped['allocations'][4]=swapped['allocations'][4],swapped['allocations'][3]
                other=build(swapped, mainnet=True); dump_private(path/'swap.json',other)
                if subprocess.run([binary,str(path/'swap.json'),str(path/'proofs.json')],capture_output=True,timeout=30).returncode == 0:
                    raise RuntimeError('Rust checker accepted role-swapped proof')
                prefix=[binary,str(path/'candidate.json'),str(path/'proofs.json')]
                result=subprocess.run(prefix+['--describe-rehearsal'],capture_output=True,text=True,check=True,timeout=30)
                native=json.loads(result.stdout.splitlines()[-1]); expected=describe(c)
                assert native['validators']['chain_id']==expected['chain_id']
                assert native['validators']['genesis_hash']==expected['genesis_hash']
                assert native['state_root']==expected['state_root']
                valid=evidence(c,keys)
                def run(records, expect_ok, max_ms=1800000060000, pin=None):
                    pin = checkpoint(c, records) if pin is None else pin
                    with tempfile.TemporaryDirectory(dir=path) as case:
                        case = Path(case)
                        dump_private(case/'evidence.json',records)
                        dump_private(case/'checkpoint.json',pin)
                        proc=subprocess.run(prefix+[str(case/'evidence.json'),str(max_ms),str(case/'checkpoint.json')],capture_output=True,text=True,timeout=30)
                    if (proc.returncode==0)!=expect_ok:
                        raise RuntimeError('unexpected native replay result: '+proc.stdout+proc.stderr)
                    if expect_ok:
                        output=json.loads(proc.stdout.splitlines()[-1])
                        assert output['checkpoint']==pin
                        assert output['height']==pin['height'] and output['live_issuance_authorized'] is False
                run([valid],True)
                vote_a=valid['prevotes']['votes'][0]
                vote_b=copy.deepcopy(vote_a); vote_b['target']='nil'
                wire=b''.join(text(vote_b[f]) for f in ('chain_id','genesis_hash','validator_set_hash'))+u64(vote_b['height'])+u64(vote_b['round'])
                vote_b['signature']=keys[vote_b['signer']].sign(b'SPIDER/BFT/PHASE2/VOTE/V1\0'+wire+bytes([1,0])+text(vote_b['signer'])).hex()
                domain=dict(chain_id=expected['chain_id'],genesis_hash=expected['genesis_hash'],validator_set_hash=expected['set_hash'],signers=[m['public_key'] for m in expected['members']])
                expected_id=equivocation_id(vote_a,vote_b,domain)
                def evidence_check(pair,ok):
                    dump_private(path/'votes.json',pair)
                    proc=subprocess.run(prefix+['--verify-equivocation',str(path/'votes.json')],capture_output=True,text=True,timeout=30)
                    assert (proc.returncode==0)==ok,proc.stdout+proc.stderr
                    if ok:
                        result=json.loads(proc.stdout.splitlines()[-1])
                        assert result['offence_id']==expected_id and result['penalty_applied'] is False
                evidence_check([vote_a,vote_b],True)
                evidence_check([vote_b,vote_a],True)
                evidence_check([vote_a,vote_a],False)
                evidence_check([vote_a,dict(vote_b,signature='00'*64)],False)

                records=two_records(c,keys); pin=checkpoint(c,records)
                run(records,True,pin=pin)
                # Exercise actual durable native journal from disposable evidence.
                dump_private(path/'records.json',records)
                dump_private(path/'pin.json',pin)
                report = preflight(Path(binary), path/'candidate.json', path/'proofs.json',
                                   path/'records.json', path/'pin.json',
                                   binary_sha256=digest(Path(binary).read_bytes()),
                                   checkpoint_sha256=digest((path/'pin.json').read_bytes()),
                                   trusted_max_ms=1800000060000)
                assert report['checkpoint'] == pin and report['live_issuance_authorized'] is False
                journal=path/'journal'
                bound='1800000060000'
                imp=prefix+['--import-journal',str(journal),str(path/'records.json'),bound,str(path/'pin.json')]
                reopen=prefix+['--verify-journal',str(journal),bound,str(path/'pin.json')]
                subprocess.run(imp,check=True,timeout=30)
                output=subprocess.run(reopen,capture_output=True,text=True,check=True,timeout=30)
                assert json.loads(output.stdout.splitlines()[-1])['checkpoint']==pin
                assert subprocess.run(imp,capture_output=True,timeout=30).returncode != 0
                (journal/'PENDING').write_bytes(b'partial')
                assert subprocess.run(reopen,capture_output=True,timeout=30).returncode != 0
                (journal/'PENDING').unlink()
                (journal/'00000000000000000002.json').unlink()
                assert subprocess.run(reopen,capture_output=True,timeout=30).returncode != 0

                run([],True)
                # Height-zero signed review with the actual native checker.
                policy_path = Path(__file__).resolve().parents[1]/'docs/MONETARY_POLICY_1.0.json'
                genesis_pin = path/'genesis-pin.json'
                dump_private(genesis_pin,checkpoint(c,[]))
                reviewed = review(Path(binary),policy_path,path/'candidate.json',path/'proofs.json',genesis_pin,
                                  binary_sha256=digest(Path(binary).read_bytes()),
                                  policy_sha256=digest(policy_path.read_bytes()),
                                  candidate_sha256=digest((path/'candidate.json').read_bytes()),
                                  checkpoint_sha256=digest(genesis_pin.read_bytes()),
                                  trusted_max_ms=1800000060000)
                assert reviewed['genesis_atomic']==str(m.GENESIS_SUPPLY)
                assert reviewed['rehearsal_unlocked_atomic']=='0' and reviewed['live_issuance_authorized'] is False
                run(records[:1],False,pin=pin)  # truncated history
                run(records[::-1],False,pin=pin)
                for field in ('chain_id','genesis_hash','tip','state_root'):
                    wrong=dict(pin); wrong[field]='00'*32
                    run(records,False,pin=wrong)
                wrong=dict(pin,height=3); run(records,False,pin=wrong)
                for arg in ({'invalid_root':True},{'legacy_tx':True},{'short':True},{'locked':True},{'timestamp_offset':60001},{'parent':'00'*32}):
                    run([evidence(c,keys,**arg)],False)
                run([valid],False,1800000000999)
                run([valid,valid],False)
                forged=copy.deepcopy(valid); forged['precommits']['votes'][0]['signature']='00'*64
                run([forged],False)
    print('PASS both independent offline candidate domains; no live issuance')

if __name__=='__main__': main()
