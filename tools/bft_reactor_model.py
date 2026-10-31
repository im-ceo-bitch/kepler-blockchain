#!/usr/bin/env python3
"""Exhaustive finite abstraction: 3 honest + 1 equivocating validator,
2 block values, NIL, 4 rounds. Enumerates every honest ballot assignment,
every subset receiving a prevote QC, and delayed/hidden finality. Honest
signers lock before precommit and only unlock on a strictly newer prior QC.
This round-indexed abstraction is NOT a proof of the concrete asynchronous
Rust program, disk implementation, arbitrary weights or unbounded rounds.
"""
from itertools import product

def explore(rounds=4):
    # lock=(round,value), qcs=(latest A round, latest B round), finalized mask
    states={(((-1,-1),)*3,(-1,-1),0)}
    transitions=0
    for r in range(rounds):
        following=set()
        for locks,qcs,final in states:
            choices=[]
            for lr,lv in locks:
                choices.append([-1]+[v for v in (0,1) if lv<0 or lv==v or lr<qcs[v]<r])
            for votes in product(*choices):
                # Byzantine node can vote for BOTH values. Still needs two honest votes.
                possible=[v for v in (0,1) if votes.count(v)>=2]
                assert len(possible)<=1
                following.add((locks,qcs,final))  # all certificates withheld
                for v in possible:
                    updated=list(qcs);updated[v]=r
                    voters=[i for i,x in enumerate(votes) if x==v]
                    for bits in range(1<<len(voters)):
                        received=[voters[j] for j in range(len(voters)) if bits>>j&1]
                        new=list(locks)
                        for i in received:new[i]=(r,v)
                        finalized=final | ((1<<v) if len(received)>=2 else 0)
                        assert finalized!=3, (r,locks,qcs,votes,received)
                        following.add((tuple(new),tuple(updated),finalized))
                        transitions+=1
        states=following
        print(f'round={r} reachable={len(states)} transitions={transitions}')
    assert any(f for _,_,f in states)
    print('PASS bounded two-value safety, including hidden QCs and one equivocating signer')
    print('SCOPE finite round-indexed abstraction, not unbounded asynchronous verification')
if __name__=='__main__':explore()
