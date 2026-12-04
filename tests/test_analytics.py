import json, tempfile, unittest
from pathlib import Path
from threading import Thread
from urllib.request import urlopen
from http.server import ThreadingHTTPServer
from src.analytics import snapshots
from src.live import Handler
class TestAnalytics(unittest.TestCase):
    def test_missing(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertTrue(all(x['status']=='missing' for x in snapshots(Path(d)).values()))
    def test_valid_and_invalid(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); (p/'benchmark.json').write_text('{"calls":123}'); (p/'ml_benchmark.json').write_text('{bad'); (p/'secret.json').write_text('{}')
            r=snapshots(p); self.assertEqual(r['benchmark.json']['data']['calls'],123); self.assertEqual(r['ml_benchmark.json']['status'],'invalid'); self.assertNotIn('secret.json',r)
    def test_nonfinite(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); (p/'benchmark.json').write_text('{"calls":NaN}'); self.assertEqual(snapshots(p)['benchmark.json']['status'],'invalid')
    def test_http_routes(self):
        with ThreadingHTTPServer(('127.0.0.1',0),Handler) as server:
            t=Thread(target=server.serve_forever,daemon=True);t.start()
            try:
                base=f'http://127.0.0.1:{server.server_port}'
                for path in ('/?utm_source=test','/analytics?x=1'):
                    with urlopen(base+path) as r:self.assertEqual(r.status,200)
                with urlopen(base+'/benchmarks') as r:self.assertIn('benchmark.json',json.load(r))
            finally:server.shutdown();t.join()
