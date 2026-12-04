import tempfile, unittest, socket, time
from pathlib import Path
from threading import Thread, Barrier
from concurrent.futures import ThreadPoolExecutor
from src.persistence import Store
from src.security import Security
from src.secure_live import SecureServer
from src.concurrency import Admission, prepare, benchmark

class TestConcurrency(unittest.TestCase):
    def test_admission(self):
        a=Admission(2); self.assertTrue(a.acquire()); self.assertTrue(a.acquire()); self.assertFalse(a.acquire()); a.release(); self.assertTrue(a.acquire()); self.assertEqual(a.snapshot()['peak'],2)
    def test_http_overload(self):
        with tempfile.TemporaryDirectory() as tmp:
            srv=SecureServer(('127.0.0.1',0),Security(Store(Path(tmp)/'a.db')),workers=1,queue=0)
            t=Thread(target=srv.serve_forever);t.start()
            try:
                with socket.create_connection(srv.server_address,timeout=2) as a:
                    a.sendall(b'GET / HTTP/1.1\r\n')
                    deadline=time.monotonic()+2
                    while srv.admission.snapshot()['active']!=1 and time.monotonic()<deadline:time.sleep(.01)
                    with socket.create_connection(srv.server_address,timeout=2) as b:
                        self.assertIn(b'503',b.recv(1024))
                    self.assertEqual(srv.admission.snapshot()['rejected'],1)
            finally:srv.shutdown();t.join();srv.server_close()
    def test_revocation_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            s=Store(Path(tmp)/'a.db')
            with ThreadPoolExecutor(max_workers=2) as p:
                for i in range(20):
                    k=prepare(s); b=Barrier(2)
                    def action(kind):
                        b.wait();return s.apply(k,kind,500,str(i),'race',trusted=True)
                    f=p.submit(action,'revoke');g=p.submit(action,'transfer');r=f.result();q=g.result()
                    self.assertEqual(q['decision'],'ALLOW' if q['seq']<r['seq'] else 'BLOCK')
            self.assertEqual(s.integrity()['missing_audit'],0)
    def test_process_race(self):
        r=benchmark(16,4,2); self.assertEqual(r['commits'],1);self.assertEqual(r['process_commits'],1);self.assertEqual(r['process_integrity']['orphan_audit'],0)
