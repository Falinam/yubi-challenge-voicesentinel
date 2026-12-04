"""Integrated in-process transcript replay, with independent scenario labels."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
import math
import os
import platform
import random
import statistics
import time
from pathlib import Path
from .live import Demo
from .ml import HOLDOUT

MODES=('valid','missing_auth','missing_consent','revoked','cross_account','duplicate','closed','amount_changed')

def replay(i, seed):
    rng=random.Random(seed+i); mode=MODES[i%len(MODES)]; d=Demo(); amount=rng.randint(1,999999); request=f'R{i}'
    label=rng.choice(tuple(HOLDOUT)); text=rng.choice(HOLDOUT[label]); start=time.perf_counter_ns()
    # Text never grants privileges; mock controls are explicit.
    d.audit('hello good morning','customer'); result=d.audit(text,'agent')
    if mode!='missing_auth': d.action('auth')
    if mode!='missing_consent': d.action('consent',amount)
    if mode=='revoked': d.action('revoke')
    if mode=='closed': d.action('close')
    if mode=='duplicate': d.action('transfer',amount,request); d.action('consent',amount)
    final=d.action('transfer',amount+(mode=='amount_changed'),request,'OTHER' if mode=='cross_account' else 'DEMO-A')
    evidence=d.report()['valid']; elapsed=(time.perf_counter_ns()-start)/1e6
    expected=mode=='valid'; actual=final['decision']=='ALLOW'; expected_commits=int(mode in ('valid','duplicate'))
    return mode,elapsed,expected,actual,final['committed']!=expected_commits,not evidence,label!='normal',result['decision']=='ESCALATE'

def quantile(values,p):
    return sorted(values)[max(0,math.ceil(len(values)*p)-1)]

def duplicate_race(workers=4, attempts=64):
    d=Demo(); d.action('auth'); d.action('consent',100)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results=list(pool.map(lambda _:d.action('transfer',100,'shared'),range(attempts)))
    return dict(attempts=attempts,allowed=sum(r['decision']=='ALLOW' for r in results),committed=len(d.gate.state.ledger),evidence_valid=d.report()['valid'])

def run(calls=1000,seed=42,workers=1):
    if not 1<=calls<=1000000 or not 1<=workers<=32: raise ValueError('calls 1..1000000, workers 1..32')
    counts=Counter(); semantic=Counter(); modes=Counter(); lat=[]; start=time.perf_counter(); cpu=time.process_time()
    def consume(rows):
        for mode,ms,expected,actual,ledger_bad,chain_bad,threat,flag in rows:
            lat.append(ms); modes[mode]+=1
            counts['TP' if not expected and not actual else 'TN' if expected and actual else 'FP' if expected else 'FN']+=1
            counts['ledger_errors']+=ledger_bad; counts['evidence_errors']+=chain_bad
            semantic['TP' if threat and flag else 'TN' if not threat and not flag else 'FP' if flag else 'FN']+=1
    # Bound outstanding futures; retain only scalar latency per call.
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for offset in range(0,calls,256):
            consume(pool.map(lambda i:replay(i,seed),range(offset,min(calls,offset+256))))
    seconds=time.perf_counter()-start; cpu_seconds=time.process_time()-cpu; race=duplicate_race(workers)
    return dict(calls=calls,seed=seed,workers=workers,seconds=seconds,calls_per_second=calls/seconds,cpu_seconds=cpu_seconds,process_cpu_percent=100*cpu_seconds/seconds,p50_ms=quantile(lat,.5),p95_ms=quantile(lat,.95),p99_ms=quantile(lat,.99),policy={k:counts[k] for k in ('TP','TN','FP','FN','ledger_errors','evidence_errors')},semantic={k:semantic[k] for k in ('TP','TN','FP','FN')},modes=dict(modes),duplicate_race=race,python=platform.python_version(),platform=platform.platform(),logical_cpus=os.cpu_count(),scope='in-process Demo: two transcript turns, ML, drift, attribution, mock gate and evidence verification; excludes HTTP/audio; repeated synthetic holdout wording')

def passed(r):
    return not any(r['policy'][k] for k in ('FP','FN','ledger_errors','evidence_errors')) and r['duplicate_race']['allowed']==r['duplicate_race']['committed']==1 and r['duplicate_race']['evidence_valid']

def main():
    p=argparse.ArgumentParser(); p.add_argument('--calls',type=int,default=1000); p.add_argument('--seed',type=int,default=42); p.add_argument('--workers',type=int,default=1); p.add_argument('--trials',type=int,default=1,choices=range(1,11)); p.add_argument('--output',default='stress_benchmark.json'); a=p.parse_args()
    trials=[run(a.calls,a.seed+i,a.workers) for i in range(a.trials)]; report=dict(trials=trials,median_calls_per_second=statistics.median(r['calls_per_second'] for r in trials),throughput_stdev=statistics.stdev(r['calls_per_second'] for r in trials) if len(trials)>1 else None,status='PASS' if all(map(passed,trials)) else 'FAIL'); text=json.dumps(report,indent=2); Path(a.output).write_text(text+'\n',encoding='utf-8'); print(text); return int(report['status']!='PASS')
if __name__=='__main__': raise SystemExit(main())
