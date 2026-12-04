import tempfile,unittest
from pathlib import Path
from src.persistence import Store
from src.live import Demo
from src.security import Security
class TestDurableAudit(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.path=Path(self.tmp.name)/'db';self.s=Store(self.path);self.k=self.s.create()
    def ready(self):
        self.s.apply(self.k,'auth',trusted=True);self.s.apply(self.k,'consent',10,trusted=True);self.s.apply(self.k,'transfer',10,'r')
    def test_restart(self):
        self.ready();Demo(self.s,self.k).audit('hello','agent');r=Store(self.path).evidence.report(self.k);self.assertTrue(r['valid']);self.assertEqual(r['records'],4)
    def test_payload_tamper(self):
        self.ready()
        with self.s.write() as c:c.execute("UPDATE evidence_v16 SET payload='{}' WHERE idx=1")
        self.assertFalse(self.s.evidence.report(self.k)['valid'])
    def test_tail_deletion(self):
        self.ready()
        with self.s.write() as c:c.execute('DELETE FROM evidence_v16 WHERE idx=3')
        self.assertFalse(self.s.evidence.report(self.k)['valid'])
    def test_ledger_tamper(self):
        self.ready()
        with self.s.write() as c:c.execute('UPDATE ledger SET amount=11')
        self.assertFalse(self.s.evidence.report(self.k)['valid'])
    def test_rollback(self):
        self.s.apply(self.k,'auth',trusted=True);self.s.apply(self.k,'consent',10,trusted=True)
        def fault(stage):
            if stage=='after_audit':raise RuntimeError('fault')
        with self.assertRaises(RuntimeError):self.s.apply(self.k,'transfer',10,'r',fault=fault)
        r=self.s.evidence.report(self.k);self.assertTrue(r['valid']);self.assertEqual(r['records'],2)
    def test_external_checkpoint(self):
        self.ready();cp=self.s.evidence.report(self.k)['checkpoint'];Demo(self.s,self.k).audit('hello','customer');self.assertTrue(self.s.evidence.report(self.k,cp)['valid'])
        cp['digest']='0'*64;self.assertFalse(self.s.evidence.report(self.k,cp)['valid'])
    def test_missing_key(self):
        self.ready();Path(str(self.path)+'.audit-key').unlink()
        with self.assertRaises(ValueError):Store(self.path)
    def test_security(self):
        sec=Security(self.s);sec.event(None,'login_failed');self.assertTrue(self.s.evidence.report('security')['valid'])
        with self.s.write() as c:c.execute("UPDATE security_events SET event='login_success'")
        self.assertFalse(self.s.evidence.report('security')['valid'])
