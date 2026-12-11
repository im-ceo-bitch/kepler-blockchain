"""Independent offline vote evidence oracle. No slashing or state mutation."""
import hashlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from local_testnet import encode_str as text, u64


def fixed(value, n):
    if type(value) is not str or len(value) != 2*n:
        raise ValueError('noncanonical hex length')
    b=bytes.fromhex(value)
    if len(b)!=n or b.hex()!=value:
        raise ValueError('noncanonical hex')
    return b


def checked_vote(v, domain):
    fields=('chain_id','genesis_hash','validator_set_hash')
    if any(v[f]!=domain[f] for f in fields) or v['signer'] not in domain['signers']:
        raise ValueError('wrong domain or signer')
    fixed(v['genesis_hash'],32); fixed(v['validator_set_hash'],32)
    h,r=v['height'],v['round']
    if type(h) is not int or not 0<h<2**64 or type(r) is not int or not 0<=r<=1_000_000:
        raise ValueError('invalid slot')
    code={'prevote':1,'precommit':2}[v['step']]
    target=v['target']
    if target=='nil': ballot=b'\x00'
    elif type(target) is dict and set(target)=={'block'}:
        fixed(target['block'],32); ballot=b'\x01'+text(target['block'])
    else: raise ValueError('invalid ballot')
    common=b''.join(text(v[f]) for f in fields)+u64(h)+u64(r)
    pub=Ed25519PublicKey.from_public_bytes(fixed(v['signer'],32))
    pub.verify(fixed(v['signature'],64),b'SPIDER/BFT/PHASE2/VOTE/V1\0'+common+bytes([code])+ballot+text(v['signer']))
    return tuple(v[f] for f in fields)+ (v['signer'],h,r,code)


def equivocation_id(a,b,domain):
    # Domain is trusted historical input, not obtained from the votes.
    slot=checked_vote(a,domain)
    if checked_vote(b,domain)!=slot or a['target']==b['target']:
        raise ValueError('not same-slot equivocation')
    return hashlib.sha256(b'SPIDER/SECURITY/EQUIVOCATION-SLOT/V1\0'+b''.join(text(x) for x in slot[:4])+u64(slot[4])+u64(slot[5])+bytes([slot[6]])).hexdigest()
