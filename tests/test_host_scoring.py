import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import joblib
import numpy as np
import pandas as pd

from beacon import Beacon


class FixedModel:
    classes_ = [1, 0]

    def predict_proba(self, inputs):
        self.inputs = inputs
        self.calls += 1
        return np.tile([0.25, 0.75], (len(inputs), 1))

    def __init__(self):
        self.calls = 0


class ScoringTests(unittest.TestCase):
    def test_batch_order_cleanup_and_threshold_equality(self):
        model = FixedModel()
        detector = Beacon(model, ("protocol", "total_fwd_packets"), 0.25)
        frame = pd.DataFrame({"Total Fwd Packet": [-1, np.inf, 2], " Protocol ": [6, 256, 1.5]})
        result = detector.score_batch(frame)
        self.assertEqual(model.calls, 1)
        expected = pd.DataFrame({"protocol": [6, np.nan, np.nan], "total_fwd_packets": [np.nan, np.nan, 2]})
        pd.testing.assert_frame_equal(model.inputs, expected.astype("float32"))
        self.assertEqual(result.flagged.tolist(), [True] * 3)
        single = detector.score(frame.iloc[0].to_dict())
        self.assertEqual(single.score, detector.threshold)
        self.assertIs(single.flagged, True)

    def test_missing_and_ambiguous_features(self):
        detector = Beacon(FixedModel(), ("protocol", "total_fwd_packets", "flow_duration"), 0.5)
        with self.assertRaisesRegex(ValueError, r"Missing features: \['flow_duration', 'protocol'\].*duplicated features: \['total_fwd_packets'\]"):
            detector.score({"Total Fwd Packet": 1, "Total Fwd Packets": 2})

    def test_policy_precedence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "model.joblib"
            policy_path = path.with_name("decision_policy.json")
            bundle = {"model": FixedModel(), "features": ["protocol"]}
            joblib.dump(bundle, path)
            self.assertEqual(Beacon.load(path).threshold, 0.5)
            bundle["split_sources"] = []
            joblib.dump(bundle, path)
            with self.assertRaisesRegex(ValueError, "requires its saved"):
                Beacon.load(path)
            policy = {"threshold": 0.2, "decision_rule": "score >= threshold",
                      "model_sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
            policy_path.write_text(json.dumps(policy))
            self.assertEqual(Beacon.load(path).threshold, 0.2)
            for change in ({"model_sha256": "wrong"}, {"decision_rule": "score > threshold"}):
                policy_path.write_text(json.dumps(policy | change))
                with self.assertRaisesRegex(ValueError, "does not match"):
                    Beacon.load(path)
            joblib.dump(bundle | {"threshold": 0.3}, path)
            self.assertEqual(Beacon.load(path).threshold, 0.3)
