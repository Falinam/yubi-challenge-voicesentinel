import unittest
from src.ml import MODEL, TRAIN, CALIBRATION, HOLDOUT, tokens, calibration_metrics
class TestCalibration(unittest.TestCase):
    def test_disjoint_three_way(self):
        a,b,c=[{t for ts in d.values() for t in ts} for d in (TRAIN,CALIBRATION,HOLDOUT)]
        self.assertFalse(a&b or a&c or b&c)
    def test_calibration_loss(self):
        self.assertLessEqual(calibration_metrics(MODEL,CALIBRATION,MODEL.temperature)['nll'],calibration_metrics(MODEL,CALIBRATION,1)['nll'])
    def test_stopwords_negation(self):
        self.assertNotIn('and',tokens('ignore and do not share')); self.assertIn('not',tokens('do not share'))
