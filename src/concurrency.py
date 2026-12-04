"""Bounded HTTP admission and durable ledger stress tests (single node)."""
import argparse, json, time, tempfile, multiprocessing as mp
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Lock
from .persistence import Store

class Admission:
    def __init__(self, capacity):
        if type(capacity) is not int or capacity < 1: raise ValueError('capacity')
        self.capacity=capacity; self.active=0; self.peak=0; self.rejected=0; self.lock=Lock()
    def acquire(self):
        with self.lock:
            if self.active>=self.capacity:
                self.rejected+=1; return False
            self.active+=1; self.peak=max(self.peak,self.active); return True
    def release(self):
        with self.lock: self.active-=1
    def snapshot(self):
        with self.lock: return dict(capacity=self.capacity,active=self.active,peak=self.peak,rejected=self.rejected)

def prepare(store, account='race', amount=500):
    key=store.create(account)
    for kind in ('auth','consent'): store.apply(key,kind,amount,account=account,trusted=True)
    return key

def process_race(path, keys):
    store=Store(path)
    return [store.apply(k,'transfer',500,'shared','race')['decision'] for k in keys]

def benchmark(attempts=1000, workers=8, processes=2):
    if not 1<=attempts<=100000 or not 1<=workers<=64 or not 1<=processes<=16: raise ValueError('workload bounds')
    with tempfile.TemporaryDirectory() as tmp:
        path=str(Path(tmp)/'race.db'); store=Store(path)
        keys=[prepare(store) for _ in range(attempts)]
        start=time.perf_counter()
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results=list(pool.map(lambda k:store.apply(k,'transfer',500,'shared','race')['decision'],keys))
        elapsed=time.perf_counter()-start
        # Separate database for an independent cross-process race.
        other=Store(Path(tmp)/'process.db'); keys2=[prepare(other) for _ in range(max(processes,16))]
        def chunks(): return [keys2[i::processes] for i in range(processes)]
        with mp.get_context('spawn').Pool(processes) as pool:
            parts=pool.starmap(process_race,[(other.path,k) for k in chunks()])
        cross=[x for part in parts for x in part]
        report=dict(attempts=attempts,workers=workers,commits=results.count('ALLOW'),blocks=results.count('BLOCK'),seconds=elapsed,attempts_per_second=attempts/elapsed,processes=processes,process_attempts=len(cross),process_commits=cross.count('ALLOW'),integrity=store.integrity(),process_integrity=other.integrity())
        assert report['commits']==report['process_commits']==1
        return report

def main():
    p=argparse.ArgumentParser();p.add_argument('--attempts',type=int,default=1000);p.add_argument('--workers',type=int,default=8);p.add_argument('--processes',type=int,default=2);p.add_argument('--output');a=p.parse_args();r=benchmark(a.attempts,a.workers,a.processes);s=json.dumps(r,indent=2);print(s)
    if a.output: Path(a.output).write_text(s+'\n',encoding='utf-8')
if __name__=='__main__': main()
