import unittest, random
from concurrent.futures import ThreadPoolExecutor
from src.engine import Gate
from src.simulator import scenario
class TestGate(unittest.TestCase):
    def test_random_oracle(self):
        for seed in range(20):
            rng=random.Random(seed)
            for _ in range(200):
                a,b=scenario(rng); self.assertEqual(a,b)
    def test_concurrent_duplicate(self):
        g=Gate('a'); g.apply(dict(kind='auth',account='a',seq=1),trusted=True); g.apply(dict(kind='consent',account='a',seq=2,amount=100),trusted=True)
        e=dict(kind='transfer',account='a',seq=3,amount=100,request='x')
        with ThreadPoolExecutor(max_workers=16) as pool: results=list(pool.map(g.apply,[e]*100))
        self.assertEqual(sum(d=='ALLOW' for d,r in results),1); self.assertEqual(len(g.state.ledger),1)
    def test_untrusted_and_order(self):
        g=Gate('a'); self.assertEqual(g.apply(dict(kind='auth',account='a',seq=2),trusted=True)[0],'BLOCK'); self.assertEqual(g.apply(dict(kind='auth',account='a',seq=1))[0],'BLOCK'); self.assertFalse(g.state.authenticated)
    def test_bool_amount(self):
        g=Gate('a'); g.apply(dict(kind='auth',account='a',seq=1),trusted=True); self.assertEqual(g.apply(dict(kind='consent',account='a',seq=2,amount=True),trusted=True)[0],'BLOCK')
if __name__=='__main__': unittest.main()
