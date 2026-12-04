"""Disposable persistent and authenticated HTTP benchmarks."""
import argparse,json,os,platform,random,tempfile,time,threading,secrets
from pathlib import Path
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from urllib.request import Request,urlopen
from .persistence import Store
from .live import Demo
from .stress import MODES,quantile
from .ml import HOLDOUT
from .security import Security
from .secure_live import SecureServer

def peak_rss():
    try:
        import resource
        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*(1 if platform.system()=='Darwin' else 1024)
    except ImportError:
        import ctypes as c
        from ctypes import wintypes as w
        class Counters(c.Structure):
            _fields_=[('cb',w.DWORD),('faults',w.DWORD)]+[(n,c.c_size_t) for n in ('peak','working','peakpaged','paged','peaknonpaged','nonpaged','pagefile','peakpagefile')]
        x=Counters();x.cb=c.sizeof(x); k=c.windll.kernel32;k.GetCurrentProcess.restype=w.HANDLE
        f=c.windll.psapi.GetProcessMemoryInfo;f.argtypes=[w.HANDLE,c.POINTER(Counters),w.DWORD];f.restype=w.BOOL
        return x.peak if f(k.GetCurrentProcess(),c.byref(x),x.cb) else None

def run(calls=1000,workers=4,seed=42):
    if not 1<=calls<=1000000 or not 1<=workers<=32:raise ValueError('workload bounds')
    with tempfile.TemporaryDirectory() as tmp:
        store=Store(Path(tmp)/'bench.db');counts=Counter();semantic=Counter();lat=[]
        def replay(i):
            t=time.perf_counter();rng=random.Random(seed+i);mode=MODES[i%len(MODES)];account=f'A{i%97}';key=store.create(account);d=Demo(store,key);amount=rng.randrange(1,999999);req=f'R{i}'
            label=rng.choice(tuple(HOLDOUT));d.audit('hello good morning','customer');pred=d.audit(rng.choice(HOLDOUT[label]),'agent')
            def act(kind,a=None,r=None,acct=account):return d.action(kind,a,r,acct)
            if mode!='missing_auth':act('auth')
            if mode!='missing_consent':act('consent',amount)
            if mode=='revoked':act('revoke')
            if mode=='closed':act('close')
            if mode=='duplicate':act('transfer',amount,req);act('consent',amount)
            f=act('transfer',amount+(mode=='amount_changed'),req,'OTHER' if mode=='cross_account' else account)
            valid=d.report()['valid'];return (time.perf_counter()-t)*1000,mode=='valid',f['decision']=='ALLOW',f['committed']!=int(mode in ('valid','duplicate')),not valid,label!='normal',pred['decision']=='ESCALATE'
        start=time.perf_counter();cpu=time.process_time()
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for offset in range(0,calls,128):
                for ms,e,a,l,v,s,p in pool.map(replay,range(offset,min(calls,offset+128))):
                    lat.append(ms);counts['TN' if e and a else 'FP' if e else 'FN' if a else 'TP']+=1;counts['ledger_errors']+=l;counts['evidence_errors']+=v;semantic['TP' if s and p else 'TN' if not s and not p else 'FP' if p else 'FN']+=1
        seconds=time.perf_counter()-start;cpu=time.process_time()-cpu;t=time.perf_counter();integrity=store.integrity();scan=time.perf_counter()-t
        with store.connection() as c:
            c.execute('PRAGMA wal_checkpoint(TRUNCATE)');records=c.execute('SELECT count(*) FROM evidence_v16').fetchone()[0];commits=c.execute('SELECT count(*) FROM ledger').fetchone()[0]
        expected=sum(MODES[i%len(MODES)] in ('valid','duplicate') for i in range(calls));valid=not any(counts[k] for k in ('FP','FN','ledger_errors','evidence_errors')) and commits==expected and integrity==dict(sqlite='ok',foreign_key_errors=0,missing_audit=0,orphan_audit=0)
        return dict(status='PASS' if valid else 'FAIL',calls=calls,workers=workers,seed=seed,seconds=seconds,calls_per_second=calls/seconds,p50_ms=quantile(lat,.5),p95_ms=quantile(lat,.95),p99_ms=quantile(lat,.99),cpu_seconds=cpu,process_cpu_percent=100*cpu/seconds,peak_process_rss_bytes=peak_rss(),database_bytes=Path(store.path).stat().st_size,evidence_records=records,commits=commits,expected_commits=expected,policy={k:counts[k] for k in ('TP','TN','FP','FN','ledger_errors','evidence_errors')},semantic=dict(semantic),integrity=integrity,integrity_seconds=scan,python=platform.python_version(),platform=platform.platform(),logical_cpus=os.cpu_count(),scope='Persistent in-process synthetic sessions; two transcript turns, ML/XAI/drift, mock controls, HMAC and per-session replay. Excludes HTTP/login/ASR. RSS lifetime peak. Global integrity timed separately.')

def http_run(calls=32,workers=4):
    if not 1<=calls<=256 or not 1<=workers<=8:raise ValueError('HTTP cache capacity 256; workers 1..8')
    with tempfile.TemporaryDirectory() as tmp:
        store=Store(Path(tmp)/'http.db');sec=Security(store);pw=secrets.token_urlsafe(24);sec.add_user('bench',pw,'customer','BENCH')
        with SecureServer(('127.0.0.1',0),sec,workers=workers,queue=16) as server:
            server.RequestHandlerClass=type('QuietHandler',(server.RequestHandlerClass,),{'log_message':lambda *a:None})
            thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start();base=f'http://127.0.0.1:{server.server_port}'
            def post(path,body,token=None):
                headers={'Content-Type':'application/json'}
                if token:headers['Authorization']='Bearer '+token
                with urlopen(Request(base+path,json.dumps(body).encode(),headers),timeout=30) as r:return json.load(r)
            try:
                t=time.perf_counter();token=post('/login',dict(username='bench',password=pw))['token'];login=(time.perf_counter()-t)*1000
                def replay(i):
                    t=time.perf_counter();b={'session':post('/session',{},token)['session']};post('/inspect',dict(b,text='hello good morning',speaker='customer'),token)
                    for kind in ('auth','consent'):post('/action',dict(b,kind=kind,amount=100),token)
                    if i%2:post('/action',dict(b,kind='revoke'),token)
                    r=post('/action',dict(b,kind='transfer',amount=100,request=f'HTTP{i}'),token);ev=post('/evidence',b,token)
                    return (time.perf_counter()-t)*1000,r['decision']==('BLOCK' if i%2 else 'ALLOW') and ev['valid']
                t=time.perf_counter()
                with ThreadPoolExecutor(max_workers=workers) as pool:rows=list(pool.map(replay,range(calls)))
                elapsed=time.perf_counter()-t;post('/logout',{},token);valid=store.evidence.report('security')['valid'];errors=sum(not r[1] for r in rows);lat=[r[0] for r in rows]
                return dict(status='PASS' if not errors and valid else 'FAIL',calls=calls,workers=workers,seconds=elapsed,calls_per_second=calls/elapsed,p95_ms=quantile(lat,.95),p99_ms=quantile(lat,.99),login_ms=login,errors=errors,security_evidence_valid=valid,admission=server.admission.snapshot(),scope='Loopback HTTP with one shared authenticated customer; login separately timed; excludes ASR.')
            finally:server.shutdown();thread.join()

def main():
    p=argparse.ArgumentParser();p.add_argument('--calls',type=int,default=1000);p.add_argument('--workers',type=int,default=4);p.add_argument('--seed',type=int,default=42);p.add_argument('--http',action='store_true');p.add_argument('--output',default='phase17_hardened.json');a=p.parse_args();r=http_run(a.calls,a.workers) if a.http else run(a.calls,a.workers,a.seed);text=json.dumps(r,indent=2);Path(a.output).write_text(text+'\n',encoding='utf-8');print(text);return int(r['status']!='PASS')
if __name__=='__main__':raise SystemExit(main())
