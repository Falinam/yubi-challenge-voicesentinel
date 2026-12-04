import tempfile, unittest, subprocess, sys
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from src.persistence import Store
from src.live import Demo

class TestPersistence(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'db.sqlite3'; self.store=Store(self.path)
    def ready(self,account='DEMO-A'):
        k=self.store.create(account)
        for kind in ('auth','consent'): self.store.apply(k,kind,100,account=account,trusted=True)
        return k
    def transfer(self,k,request='r',**kw): return self.store.apply(k,'transfer',100,request,**kw)
    def test_restart(self):
        k=self.ready(); self.assertEqual(self.transfer(k)['decision'],'ALLOW'); self.store=Store(self.path)
        self.assertEqual(self.store.state(k)['committed'],1); self.assertIsNone(self.store.state(k)['consent']); self.assertEqual(len(self.store.audit(k)),3)
    def test_cross_session_duplicate(self):
        a,b=self.ready(),self.ready(); self.transfer(a); self.assertEqual(self.transfer(b)['reason'],'duplicate request')
    def test_race(self):
        keys=[self.ready() for _ in range(16)]
        with ThreadPoolExecutor(max_workers=8) as pool: results=list(pool.map(self.transfer,keys))
        self.assertEqual(sum(r['decision']=='ALLOW' for r in results),1)
    def test_fault_rollback(self):
        for stage in ('after_ledger','after_audit'):
            k=self.ready()
            def fault(s):
                if s==stage: raise RuntimeError('injected')
            with self.assertRaises(RuntimeError): self.transfer(k,fault=fault)
            self.assertEqual(self.store.state(k)['committed'],0); self.assertEqual(self.store.state(k)['consent'],100); self.assertEqual(len(self.store.audit(k)),2)
    def test_process_crash(self):
        k=self.ready(); code="import os,sys; from src.persistence import Store; Store(sys.argv[1]).apply(sys.argv[2],'transfer',100,'r',fault=lambda _:os._exit(17))"
        r=subprocess.run([sys.executable,'-c',code,str(self.path),k]); self.assertEqual(r.returncode,17)
        self.store=Store(self.path); self.assertEqual(self.store.state(k)['committed'],0); self.assertEqual(self.store.state(k)['consent'],100); self.assertEqual(self.transfer(k)['decision'],'ALLOW')
    def test_controls(self):
        k=self.store.create(); self.assertEqual(self.store.apply(k,'auth')['decision'],'BLOCK'); self.assertEqual(self.transfer(k)['decision'],'BLOCK'); k=self.ready(); self.assertEqual(self.store.apply(k,'transfer',True,'r')['decision'],'BLOCK'); self.store.apply(k,'revoke',trusted=True); self.assertEqual(self.transfer(k)['decision'],'BLOCK')
    def test_demo_integration(self):
        k=self.ready(); d=Demo(self.store,k); d.audit('hello','customer'); self.assertEqual(d.action('transfer',100,'r')['decision'],'ALLOW'); self.assertEqual(len(d.report()['persistent_actions']),3)
    def test_integrity(self):
        self.transfer(self.ready()); self.assertEqual(self.store.integrity(),dict(sqlite='ok',foreign_key_errors=0,missing_audit=0,orphan_audit=0))
