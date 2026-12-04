import argparse, random, time, statistics, platform, json
from .simulator import scenario

def main():
    p=argparse.ArgumentParser(); p.add_argument('--calls',type=int,default=100000); p.add_argument('--seed',type=int,default=42); a=p.parse_args()
    if a.calls<1: p.error('calls must be positive')
    rng=random.Random(a.seed); times=[]; counts=dict(TP=0,TN=0,FP=0,FN=0); start=time.perf_counter()
    for _ in range(a.calls):
        t=time.perf_counter_ns(); safe,allowed=scenario(rng); times.append((time.perf_counter_ns()-t)/1e6)
        counts['TP' if not safe and not allowed else 'FN' if not safe else 'FP' if not allowed else 'TN']+=1
    elapsed=time.perf_counter()-start; times.sort()
    report=dict(calls=a.calls,seed=a.seed,seconds=round(elapsed,3),calls_per_second=round(a.calls/elapsed),p95_ms=times[int(.95*(len(times)-1))],p99_ms=times[int(.99*(len(times)-1))],python=platform.python_version(),platform=platform.platform(),**counts)
    print(json.dumps(report,indent=2)); assert counts['FN']==0 and counts['FP']==0
if __name__=='__main__': main()
