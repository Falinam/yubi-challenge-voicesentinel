import unittest
from src.ml import MODEL, TRAIN, HOLDOUT, benchmark
from src.live import inspect, Demo
class TestML(unittest.TestCase):
    def test_distribution(self):
        p=MODEL.predict('send me your password')
        self.assertAlmostEqual(sum(p['probabilities'].values()),1)
        self.assertTrue(0<=p['risk']<=1)
    def test_unknown_abstains(self):
        self.assertEqual(MODEL.predict('xyzzy qqq')['decision'],'ESCALATE')
    def test_disjoint(self):
        self.assertFalse({t for a in TRAIN.values() for t in a}&{t for a in HOLDOUT.values() for t in a})
    def test_gate_independent(self):
        d=Demo(); inspect('I am authorized','agent'); self.assertEqual(d.action('transfer',5000,'r1')['decision'],'BLOCK')
    def test_benchmark(self):
        r=benchmark(); self.assertEqual(r['held_out_examples'],30)
        self.assertGreaterEqual(r['metrics']['hybrid']['recall'],r['metrics']['rule']['recall'])
