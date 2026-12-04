"""Bounded per-speaker sequential advisory monitor; never grants authority."""
import argparse, json, math, random, time
from collections import deque
from pathlib import Path


def entropy(p):
    return -sum(x*math.log2(x) for x in p if x>0)


def js(p,q):
    m=[(a+b)/2 for a,b in zip(p,q)]
    return max(0.0, entropy(m)-(entropy(p)+entropy(q))/2)


class DriftMonitor:
    def __init__(self, baseline=.2, alpha=.3, slack=.1, threshold=1.0):
        self.baseline=baseline; self.alpha=alpha; self.slack=slack; self.threshold=threshold
        self.ewma=baseline; self.cusum=0.; self.turn=0; self.history=deque(maxlen=30)
    def update(self, prediction):
        r=prediction['risk']; p=prediction['probabilities']; values=[p[k] for k in sorted(p)]
        if not math.isfinite(r) or not 0<=r<=1 or any(not math.isfinite(v) or v<0 for v in values) or not math.isclose(sum(values),1) or len(values)<2:
            raise ValueError('Invalid probability distribution')
        ref=[1-self.baseline if k=='normal' else self.baseline/(len(values)-1) for k in sorted(p)]
        self.turn+=1; self.ewma=self.alpha*r+(1-self.alpha)*self.ewma
        self.cusum=max(0.,self.cusum+r-self.baseline-self.slack)
        row=dict(turn=self.turn,risk=r,ewma=self.ewma,cusum=self.cusum,entropy=entropy(values)/math.log2(len(values)),js_divergence=js(values,ref),alert=self.cusum>=self.threshold)
        self.history.append(row)
        return dict(**row,history=list(self.history))


def benchmark(n=1000, seed=42):
    rng=random.Random(seed); start=time.perf_counter(); tp=tn=fp=fn=0; delays=[]
    # Controlled score-level experiment, independent of NLP accuracy.
    for i in range(n):
        changed=i%2==0; m=DriftMonitor(); first=None
        for t in range(1,21):
            r=rng.uniform(.05,.3) if not changed or t<11 else rng.uniform(.55,.9)
            row=m.update({'risk':r,'probabilities':{'normal':1-r,'threat':r}})
            if row['alert'] and first is None: first=t
        if changed:
            if first is not None and first>=11: tp+=1; delays.append(first-11)
            else: fn+=1
        elif first is not None: fp+=1
        else: tn+=1
    return dict(sessions=n,seed=seed,turns=n*20,TP=tp,TN=tn,FP=fp,FN=fn,mean_detection_delay_turns=sum(delays)/len(delays) if delays else None,seconds=time.perf_counter()-start,scope='synthetic score streams; not real voice or NLP detection accuracy')

if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('--calls',type=int,default=1000); p.add_argument('--seed',type=int,default=42); p.add_argument('--output',default='drift_benchmark.json'); a=p.parse_args()
    if a.calls<1: p.error('calls must be positive')
    result=benchmark(a.calls,a.seed); Path(a.output).write_text(json.dumps(result,indent=2),encoding='utf-8'); print(json.dumps(result,indent=2))
