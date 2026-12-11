"""Independent integer/signature oracle for draft security rules; no live settlement."""
from copy import deepcopy
from hashlib import sha256
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from local_testnet import encode_str as text, u64
from security_evidence import equivocation_id, fixed
from monetary_policy import MAX_SUPPLY


def number(n, minimum=0, maximum=2**64-1):
    if type(n) is not int or not minimum <= n <= maximum:
        raise ValueError('integer outside bounds')
    return n


def digest(b):
    return sha256(b).hexdigest()


def policy_hash(domain, initial_root, minimum, delay, bps, threshold, signers):
    number(minimum, 1, MAX_SUPPLY); number(delay, 1); number(bps, 1, 10000)
    number(threshold, 2, len(signers)); number(len(signers), 2, 16)
    if len(set(signers)) != len(signers) or set(signers) & set(domain['signers']):
        raise ValueError('duplicate or validator signer')
    for signer in signers: fixed(signer, 32)
    return digest(b'SPIDER/M01/SECURITY-DRAFT/POLICY/V1\0' + b''.join(text(domain[f]) for f in ('chain_id','genesis_hash','validator_set_hash')) + text(initial_root) + b''.join(u64(n) for n in (minimum,delay,bps,threshold,len(signers))) + b''.join(text(s) for s in sorted(signers)))


def stake_message(policy, signer, height, nonce, action, amount=None):
    code = {'bond':1, 'unbond':2, 'release':3}[action]
    number(height,1); number(nonce)
    return b'SPIDER/M01/SECURITY-DRAFT/STAKE/V1\0' + text(policy) + text(signer) + u64(height) + u64(nonce) + bytes([code]) + (u64(number(amount,1)) if code==1 else b'')


def treasury_message(policy, txid):
    fixed(txid,32)
    return b'SPIDER/M01/SECURITY-DRAFT/TREASURY/V1\0' + text(policy) + text(txid)


def verify(signer, signature, message):
    Ed25519PublicKey.from_public_bytes(fixed(signer,32)).verify(fixed(signature,64),message)


def treasury_quorum(policy, txid, approvals, allowed, threshold):
    if not 2 <= threshold <= len(allowed) or not threshold <= len(approvals) <= len(allowed):
        raise ValueError('missing quorum')
    seen=set()
    for signer,sig in approvals:
        if signer not in allowed or signer in seen: raise ValueError('invalid approval signer')
        verify(signer,sig,treasury_message(policy,txid));seen.add(signer)


class StakeOracle:
    """Existing spendable funds only; no mint or vesting. Treasury owner signature and
    transfer nonce are checked separately by the existing native monetary engine."""
    def __init__(self, domain, policy, minimum, delay, bps, balances, security):
        self.domain=deepcopy(domain); self.policy=policy
        self.minimum=number(minimum,1,MAX_SUPPLY);self.delay=number(delay,1);self.bps=number(bps,1,10000)
        self.balances=deepcopy(balances);self.security=security;self.bonds={};self.nonces={};self.offences=set();self.height=0
        if security in domain['signers'] or security not in balances: raise ValueError('bad security destination')
        for v in balances.values(): number(v,0,MAX_SUPPLY)
        if sum(balances.values()) > MAX_SUPPLY: raise ValueError('cap exceeded')

    def locked(self, signer): return self.bonds.get(signer,(0,0,None))[0]
    def eligible(self, signer): return signer in self.bonds and self.bonds[signer][2] is None and self.locked(signer)>=self.minimum

    def apply(self,height,transfers=(),evidence=(),commands=()):
        if height!=self.height+1: raise ValueError('invalid height')
        n=deepcopy(self);total=sum(n.balances.values());n.height=height
        for sender,recipient,amount in transfers:
            number(amount,1,MAX_SUPPLY)
            if n.balances.get(sender,0)-n.locked(sender)<amount: raise ValueError('stake locked')
            n.balances[sender]-=amount;n.balances[recipient]=n.balances.get(recipient,0)+amount
        for a,b in evidence:
            offence=equivocation_id(a,b,n.domain);s=a['signer']
            if s not in n.bonds: raise ValueError('no bond')
            amount,since,at=n.bonds[s]
            if offence in n.offences or not since<a['height']<height or not amount or (at is not None and (a['height']>=at or height>at)): raise ValueError('outside window or duplicate')
            penalty=(amount*n.bps+9999)//10000
            n.bonds[s]=(amount-penalty,since,at);n.balances[s]-=penalty;n.balances[n.security]+=penalty;n.offences.add(offence)
        seen=set()
        for c in commands:
            s,h,nonce,action,amount,sig=c
            if s not in n.domain['signers'] or s in seen or h!=height or nonce!=n.nonces.get(s,0): raise ValueError('invalid stake command')
            seen.add(s);verify(s,sig,stake_message(n.policy,s,h,nonce,action,amount))
            if action=='bond':
                if s in n.bonds or amount<n.minimum or n.balances.get(s,0)<amount: raise ValueError('invalid bond')
                n.bonds[s]=(amount,height,None)
            elif action=='unbond':
                if s not in n.bonds: raise ValueError('missing bond')
                amount,since,at=n.bonds[s]
                if at is not None: raise ValueError('already unbonding')
                n.bonds[s]=(amount,since,number(height+n.delay,1))
            else:
                if s not in n.bonds: raise ValueError('missing bond')
                _,_,at=n.bonds[s]
                if at is None or height<at: raise ValueError('still locked')
                del n.bonds[s]
            n.nonces[s]=number(nonce+1)
        if sum(n.balances.values())!=total or any(n.balances.get(s,0)<n.locked(s) for s in n.bonds): raise ValueError('invariant')
        self.__dict__=n.__dict__
