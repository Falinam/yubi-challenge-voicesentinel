import random
import unittest
from src.twin import baseline, mutate, replay, run, MODES

class TestTwin(unittest.TestCase):
    def test_all_mutations(self):
        account, events = baseline(random.Random(12))
        for mode in MODES:
            with self.subTest(mode=mode):
                trace, commits = replay(account, mutate(events,mode))
                self.assertEqual(trace[-1]['decision'],'BLOCK')
                self.assertEqual(commits,int(mode=='duplicate'))
        self.assertEqual(replay(account,events)[1],1)
    def test_original_unchanged(self):
        account, events = baseline(random.Random(1))
        before = [dict(x) for x in events]
        for mode in MODES: mutate(events,mode)
        self.assertEqual(events,before)
    def test_seeded_workload(self):
        result=run(100,789)
        self.assertEqual(result['counterfactuals'],1300)
        self.assertEqual(result['escapes'],0)
        self.assertEqual(result['control_failures'],0)
