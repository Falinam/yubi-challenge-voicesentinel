import unittest
from src.stress import run, passed, duplicate_race, quantile
class TestStress(unittest.TestCase):
    def test_integrated(self):
        r=run(32,42,2); self.assertTrue(passed(r)); self.assertEqual(sum(r['policy'][k] for k in ('TP','TN','FP','FN')),32); self.assertEqual(r['policy']['TN'],4)
    def test_race(self):
        r=duplicate_race(8); self.assertEqual(r['allowed'],1); self.assertEqual(r['committed'],1); self.assertTrue(r['evidence_valid'])
    def test_quantile(self):
        self.assertEqual(quantile([4,1,3,2],.5),2)
    def test_invalid(self):
        with self.assertRaises(ValueError): run(0)
