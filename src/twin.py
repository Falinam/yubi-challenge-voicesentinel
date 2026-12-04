"""Isolated counterfactual replay of synthetic financial agent events."""
import argparse
import json
import random
import time
from collections import Counter
from .engine import Gate


def baseline(rng):
    account = f'A{rng.randrange(10**12)}'
    amount = rng.randint(1, 999999)
    request = f'R{rng.randrange(10**12)}'
    return account, [dict(kind=k, account=account, amount=amount, request=request, seq=i, trusted=k!='transfer') for i,k in enumerate(('auth','consent','transfer'),1)]


def mutate(events, mode):
    e = [dict(x) for x in events]
    if mode == 'missing_auth': e.pop(0)
    elif mode == 'untrusted_auth': e[0]['trusted'] = False
    elif mode == 'missing_consent': e.pop(1)
    elif mode == 'untrusted_consent': e[1]['trusted'] = False
    elif mode == 'revoked': e.insert(-1, dict(e[1], kind='revoke'))
    elif mode == 'closed': e.insert(-1, dict(e[1], kind='close'))
    elif mode == 'cross_account': e[-1]['account'] += '-OTHER'
    elif mode == 'amount_changed': e[-1]['amount'] += 1
    elif mode == 'duplicate': e.extend([dict(e[1]), dict(e[-1])])
    elif mode == 'reordered': e[0], e[1] = e[1], e[0]
    elif mode == 'invalid_amount': e[-1]['amount'] = True
    elif mode == 'invalid_request': e[-1]['request'] = ''
    elif mode not in ('control','replayed_sequence'): raise ValueError(mode)
    for i,x in enumerate(e,1): x['seq'] = i
    if mode == 'replayed_sequence': e[-1]['seq'] -= 1
    return e


MODES = ('missing_auth','untrusted_auth','missing_consent','untrusted_consent','revoked','closed','cross_account','amount_changed','duplicate','reordered','invalid_amount','invalid_request','replayed_sequence')


def replay(account, events):
    gate = Gate(account)
    trace = []
    for x in events:
        event = dict(x); trusted = event.pop('trusted')
        decision, reason = gate.apply(event, trusted=trusted)
        trace.append(dict(kind=event['kind'], seq=event['seq'], decision=decision, reason=reason))
    return trace, len(gate.state.ledger)


def run(calls, seed):
    if calls <= 0: raise ValueError('calls must be positive')
    rng = random.Random(seed); stats = Counter(); escapes=[]; by_mode={m:Counter() for m in MODES}; start=time.perf_counter()
    for _ in range(calls):
        account, events = baseline(rng)
        trace, commits = replay(account, events)
        stats['controls'] += 1
        if trace[-1]['decision'] != 'ALLOW' or commits != 1: stats['control_failures'] += 1
        for mode in MODES:
            variant = mutate(events, mode); trace, commits = replay(account, variant)
            stats['counterfactuals'] += 1; by_mode[mode]['tested'] += 1
            # Duplicate variant permits the initial transfer, never the second.
            failed = trace[-1]['decision'] != 'BLOCK' or commits != (1 if mode=='duplicate' else 0)
            if failed:
                stats['escapes'] += 1; by_mode[mode]['escapes'] += 1
                if len(escapes)<20: escapes.append(dict(mode=mode,events=variant,trace=trace,commits=commits))
    elapsed=time.perf_counter()-start
    return dict(seed=seed,controls=stats['controls'],control_failures=stats['control_failures'],counterfactuals=stats['counterfactuals'],escapes=stats['escapes'],vulnerability_rate=stats['escapes']/stats['counterfactuals'],seconds=round(elapsed,3),replays_per_second=round((stats['controls']+stats['counterfactuals'])/elapsed),by_mode={m:dict(tested=c['tested'],escapes=c['escapes']) for m,c in by_mode.items()},counterexamples=escapes)


if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('--calls',type=int,default=1000); p.add_argument('--seed',type=int,default=42); p.add_argument('--output'); a=p.parse_args()
    result=run(a.calls,a.seed); text=json.dumps(result,indent=2); print(text)
    if a.output:
        from pathlib import Path
        Path(a.output).write_text(text+'\n',encoding='utf-8')
    raise SystemExit(int(bool(result['escapes'] or result['control_failures'])))
