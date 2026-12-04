import unittest
from src.hardened import run,http_run
class HardenedTests(unittest.TestCase):
    def test_durable_workload(self):
        r=run(16,2,123);self.assertEqual(r['status'],'PASS');self.assertEqual(r['commits'],4)
    def test_http_workload(self):
        r=http_run(4,2);self.assertEqual(r['status'],'PASS');self.assertEqual(r['errors'],0)
    def test_bounds(self):
        with self.assertRaises(ValueError):run(0)
        with self.assertRaises(ValueError):http_run(257)
