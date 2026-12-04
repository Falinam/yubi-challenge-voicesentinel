import unittest
from src.engine import Gate
from src.verify import verify, transition, Model


class BrokenGate(Gate):
    def apply(self,event,*,trusted=False):
        if event['kind']=='transfer' and self.state.authenticated:
            self.state.consent=event['amount']
        return super().apply(event,trusted=trusted)


class TestVerifier(unittest.TestCase):
    def test_bounded_model(self):
        r=verify(7)
        self.assertEqual(r['status'],'PASS',r['counterexample'])
        self.assertGreater(r['allowed_transfers'],0)
        self.assertGreater(r['transitions'],100)

    def test_mutation_detected(self):
        r=verify(4,BrokenGate)
        self.assertEqual(r['status'],'FAIL')
        self.assertIsNotNone(r['counterexample'])

    def test_depth_validation(self):
        with self.assertRaises(ValueError): verify(0)
