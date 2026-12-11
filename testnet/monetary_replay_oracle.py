"""Independent signed, disposable M-01 rehearsal vectors; no production keys."""
import hashlib
from local_testnet import encode_str as text, u64
from spider_wallet_gateway import pubkey_address
from monetary_engine import snapshot, locked_amount, settle_fees
import monetary_policy as p


def digest(data):
    return hashlib.sha256(data).hexdigest()


def addr(key):
    return pubkey_address(bytes.fromhex(key))


def root(chain, start, timestamp, height, roles, validators, accounts):
    s = snapshot(timestamp - start)
    body = b'SPIDER/M01/RESEARCH-STATE/V1\0' + text(chain)
    body += b''.join(u64(n) for n in (start, timestamp, height, s['issued'], s['reward_pool']))
    body += b''.join(text(a) for a in roles + validators) + u64(len(accounts))
    for a, (balance, nonce) in sorted(accounts.items()):
        body += text(a) + u64(balance) + u64(nonce)
    return digest(body)


def describe(c):
    start = c['spec']['timestamp_ms']
    roles = [addr(e['public_key']) for e in c['spec']['allocations']]
    validators = sorted(addr(k) for k in c['spec']['validator_public_keys'])
    accounts = {a: (n, 0) for a, n in zip(roles, p.AMOUNTS)}
    legacy_root = root(c['genesis']['chain_id'], start, start, 0, roles, validators, accounts)
    message = bytes.fromhex(c['proof_message_hex'])
    chain = p.MAINNET_PREFIX + digest(b'SPIDER/M01/REHEARSAL-DOMAIN/V1\0' + text(legacy_root) + text(c['validator_set_hash']) + len(message).to_bytes(4, 'big') + message)
    state = root(chain, start, start, 0, roles, validators, accounts)
    genesis = digest(b'SPIDER/M01/REHEARSAL-GENESIS/V1\0' + text(chain) + text(state))
    members = c['validators']['members']
    set_hash = digest(b'SPIDER/BFT/VALIDATORS/V1\0' + text(chain) + text(genesis) + u64(4) + b''.join(text(m['public_key']) + u64(1) for m in members))
    return dict(chain_id=chain, genesis_hash=genesis, state_root=state, set_hash=set_hash, members=members)


def signed_transfer(chain, sender, recipient, key, amount=100, nonce=0):
    payload = dict(chain_id=chain, sender=addr(sender), recipient=recipient, asset_id='SPD', amount=amount, nonce=nonce, gas_limit=21000, max_fee_per_gas=1, expiry_height=10)
    pre = b'SPIDER/TX/TRANSFER/V1\0' + b''.join(text(payload[f]) for f in ('chain_id','sender','recipient','asset_id')) + b''.join(u64(payload[f]) for f in ('amount','nonce','gas_limit','max_fee_per_gas','expiry_height'))
    signature = key.sign(pre).hex()
    txid = digest(b'SPIDER/TXID/V1\0' + len(pre).to_bytes(4,'big') + pre + text(sender) + text(signature))
    return dict(payload=payload, public_key=sender, signature=signature), txid


def evidence(c, keys, *, timestamp_offset=1000, invalid_root=False, legacy_tx=False, parent=None, short=False, locked=False):
    d = describe(c)
    start = c['spec']['timestamp_ms']; now = start + timestamp_offset
    roles = [addr(e['public_key']) for e in c['spec']['allocations']]
    validators = sorted(addr(k) for k in c['spec']['validator_public_keys'])
    accounts = {a: (n, 0) for a, n in zip(roles, p.AMOUNTS)}
    role = 3 if locked else 0
    sender = c['spec']['allocations'][role]['public_key']; recipient = addr(c['spec']['owner_public_key'])
    tx, txid = signed_transfer(c['genesis']['chain_id'] if legacy_tx else d['chain_id'], sender, recipient, keys[sender])
    accounts[roles[role]] = (p.AMOUNTS[role]-21100, 1)
    accounts[recipient] = (100, 0)
    v,t = settle_fees([21000]); accounts[roles[1]] = (p.AMOUNTS[1]+t, 0)
    accounts.update({a:(n,0) for a,n in zip(validators,v)})
    sr = '00'*32 if invalid_root else root(d['chain_id'],start,now,1,roles,validators,accounts)
    tr = digest(b'SPIDER/TX_TREE/LEAF/V1\0'+text(txid)); prev = parent or d['genesis_hash']
    bh = digest(b'SPIDER/BLOCK/V1\0'+u64(1)+text(prev)+u64(now)+text(tr)+text(sr))
    block = dict(height=1,prev_hash=prev,timestamp_ms=now,transactions=[tx],transactions_root=tr,state_root=sr,hash=bh)
    return certify(d, block, keys, short=short)


def certify(d, block, keys, *, short=False):
    height = block['height']; bh = block['hash']
    common = dict(chain_id=d['chain_id'],genesis_hash=d['genesis_hash'],validator_set_hash=d['set_hash'],height=height,round=0)
    wire = b''.join(text(common[f]) for f in ('chain_id','genesis_hash','validator_set_hash'))+u64(height)+u64(0)
    signers = [m['public_key'] for m in d['members']]; leader=signers[(height-1)%len(signers)]
    proposal = dict(common,proposer=leader,block=block,signature=keys[leader].sign(b'SPIDER/BFT/PROPOSAL/V1\0'+wire+text(leader)+text(bh)).hex())
    def qc(step, code):
        return dict(votes=[dict(common,step=step,target={'block':bh},signer=k,signature=keys[k].sign(b'SPIDER/BFT/PHASE2/VOTE/V1\0'+wire+bytes([code,1])+text(bh)+text(k)).hex()) for k in signers[:2 if short else 3]])
    return dict(proposal=proposal,prevotes=qc('prevote',1),precommits=qc('precommit',2),view_changes=[])


def two_records(c, keys):
    """Valid transfer at height 1, then empty block at height 2."""
    first = evidence(c, keys)
    d = describe(c); start = c['spec']['timestamp_ms']; now = start+2000
    roles = [addr(e['public_key']) for e in c['spec']['allocations']]
    validators = sorted(addr(k) for k in c['spec']['validator_public_keys'])
    accounts = {a: (n, 0) for a, n in zip(roles, p.AMOUNTS)}
    accounts[roles[0]] = (p.AMOUNTS[0]-21100,1)
    recipient = addr(c['spec']['owner_public_key'])
    # Fixture factory uses an owner distinct from all allocation/validator keys.
    accounts[recipient] = (100,0)
    v,t = settle_fees([21000]); accounts[roles[1]] = (p.AMOUNTS[1]+t,0)
    accounts.update({a:(n,0) for a,n in zip(validators,v)})
    sr = root(d['chain_id'],start,now,2,roles,validators,accounts)
    tr = digest(b'SPIDER/TX_TREE/EMPTY/V1\0'); prev = first['proposal']['block']['hash']
    bh = digest(b'SPIDER/BLOCK/V1\0'+u64(2)+text(prev)+u64(now)+text(tr)+text(sr))
    block = dict(height=2,prev_hash=prev,timestamp_ms=now,transactions=[],transactions_root=tr,state_root=sr,hash=bh)
    return [first, certify(d,block,keys)]


def checkpoint(c, records):
    d = describe(c)
    b = records[-1]['proposal']['block'] if records else None
    return dict(chain_id=d['chain_id'],genesis_hash=d['genesis_hash'],height=b['height'] if b else 0,tip=b['hash'] if b else d['genesis_hash'],state_root=b['state_root'] if b else d['state_root'])
