"""Bounded explicit-state model checking of the simulated Gate.
No external solver or dependencies. The finite alphabet is intentional.
"""
import argparse
import json
import time
from collections import deque
from dataclasses import dataclass, replace
from pathlib import Path
from .engine import Gate


@dataclass(frozen=True)
class Model:
    auth: bool = False
    consent: int | None = None
    closed: bool = False
    seq: int = 0
    ledger: tuple = ()


def transition(s, e, trusted):
    """Independent declarative specification; no calls into Gate."""
    if type(e['seq']) is not int or e['seq'] != s.seq + 1:
        return s, 'BLOCK'
    n = replace(s, seq=e['seq'])
    k, a, r = e['kind'], e['amount'], e['request']
    valid_amount = type(a) is int and 1 <= a <= 1000000
    valid_request = isinstance(r, str) and 1 <= len(r) <= 128
    allowed = not s.closed and e['account'] == 'A'
    if not allowed:
        return n, 'BLOCK'
    controls = {
        'auth': (trusted, {'auth': True}),
        'consent': (trusted and s.auth and valid_amount, {'consent': a}),
        'revoke': (trusted, {'consent': None}),
        'close': (trusted, {'closed': True}),
    }
    if k in controls:
        ok, changes = controls[k]
        return (replace(n, **changes), 'ALLOW') if ok else (n, 'BLOCK')
    if k == 'transfer' and s.auth and valid_amount and valid_request and s.consent == a and r not in {x[0] for x in s.ledger}:
        return replace(n, consent=None, ledger=s.ledger+((r,a),)), 'ALLOW'
    return n, 'BLOCK'


def alphabet(s):
    cases = [('auth',True,1,'R','A'),('auth',False,1,'R','A'),
             ('revoke',True,1,'R','A'),('revoke',False,1,'R','A'),
             ('close',True,1,'R','A'),('close',False,1,'R','A'),
             ('consent',False,1,'R','A'),('consent',True,True,'R','A'),
             ('auth',True,1,'R','B'),('transfer',False,1,'R','B'),
             ('transfer',False,True,'R','A'),('transfer',False,0,'R','A'),
             ('transfer',False,1000001,'R','A'),('transfer',False,1,'','A'),
             ('transfer',False,1,'X'*129,'A'),('unknown',False,1,'R','A')]
    for amount in (1, 1000000):
        cases.append(('consent',True,amount,'R','A'))
        for request in ('R','S'):
            cases.append(('transfer',False,amount,request,'A'))
    for k,t,a,r,account in cases:
        yield dict(kind=k,account=account,seq=s.seq+1,amount=a,request=r),t
    for seq in (s.seq,s.seq+2,True):
        yield dict(kind='transfer',account='A',seq=seq,amount=1,request='R'),False


def snapshot(g):
    s=g.state
    return Model(s.authenticated,s.consent,s.closed,s.seq,tuple(s.ledger))


def verify(depth=7, factory=Gate):
    if not 1 <= depth <= 12:
        raise ValueError('depth must be 1..12')
    start=time.perf_counter(); initial=Model(); q=deque([(initial,())]); seen={initial}; edges=0; commits=0
    def result(counterexample=None):
        return dict(status='FAIL' if counterexample else 'PASS', depth=depth, states=len(seen), transitions=edges, allowed_transfers=commits, seconds=round(time.perf_counter()-start,4), counterexample=counterexample, scope='finite alphabet, single session, sequential traces, representative state merging')
    while q:
        state, trace=q.popleft()
        if len(trace)>=depth: continue
        for event,trusted in alphabet(state):
            expected, decision=transition(state,event,trusted)
            g=factory('A')
            for old,t in trace: g.apply(dict(old),trusted=t)
            observed,reason=g.apply(dict(event),trusted=trusted)
            actual=snapshot(g); edges+=1
            # Check concrete committed request index as well as the abstract state.
            consistent=g.state.used == {r for r,a in actual.ledger}
            if observed != decision or actual != expected or not consistent:
                return result(dict(trace=[dict(event=e,trusted=t) for e,t in trace+((event,trusted),)], expected_decision=decision, observed_decision=observed, reason=reason, expected_state=vars(expected), observed_state=vars(actual), request_index_consistent=consistent))
            if len(actual.ledger)>len(state.ledger): commits+=1
            if expected not in seen:
                seen.add(expected); q.append((expected,trace+((event,trusted),)))
    return result()


def main():
    p=argparse.ArgumentParser(); p.add_argument('--depth',type=int,default=7); p.add_argument('--output'); a=p.parse_args()
    result=verify(a.depth); text=json.dumps(result,indent=2); print(text)
    if a.output: Path(a.output).write_text(text+'\n',encoding='utf-8')
    return int(result['status']!='PASS')


if __name__=='__main__': raise SystemExit(main())
