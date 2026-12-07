import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import joblib
import numpy as np
import pandas as pd

from beacon import Beacon
from beacon._verification import package_release_model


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

class ModelVerificationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.package = Path(directory.name)
        artifacts = self.package / "_model"
        artifacts.mkdir()
        self.path = artifacts / "candidate.joblib"
        self.policy = artifacts / "decision_policy.json"
        self.bundle = {"model": FixedModel(), "features": ["protocol"]}

    def write_model(self, **changes):
        joblib.dump(self.bundle | changes, self.path)
        return hashlib.sha256(self.path.read_bytes()).hexdigest()

    def write_policy(self, model_digest, **changes):
        policy = {"decision_rule": "score >= threshold", "threshold": 0.2, "model_sha256": model_digest}
        self.policy.write_bytes(json.dumps(policy | changes).encode())
        return hashlib.sha256(self.policy.read_bytes()).hexdigest()

    def test_default_authenticates_policy_and_model_before_joblib(self):
        digest = self.write_model(threshold=0.2)
        pinned = self.write_policy(digest)
        with patch("beacon.scoring.__file__", str(self.package / "scoring.py")), patch(
            "beacon.scoring.RELEASE_POLICY_SHA256", pinned
        ):
            self.assertEqual(Beacon.load().threshold, 0.2)
            with patch("beacon.scoring.joblib.load") as deserialize:
                self.write_policy(digest, threshold=0.8)
                with self.assertRaisesRegex(ValueError, "policy does not match"):
                    Beacon.load()
                self.write_policy(digest)
                replacement = self.write_model(threshold=0.7)
                with self.assertRaisesRegex(ValueError, "Model does not match"):
                    Beacon.load()
                self.write_policy(replacement, threshold=0.7)
                with self.assertRaisesRegex(ValueError, "policy does not match"):
                    Beacon.load()
                self.policy.unlink()
                with self.assertRaisesRegex(ValueError, "Missing decision_policy"):
                    Beacon.load()
                deserialize.assert_not_called()

    def test_packaging_only_publishes_the_approved_pair(self):
        digest = self.write_model()
        pinned = self.write_policy(digest)
        destination = self.package / "wheel"
        with patch("beacon._verification.RELEASE_POLICY_SHA256", pinned):
            package_release_model(self.path.parent, destination)
            for path in (self.policy, self.path):
                self.assertEqual((destination / path.name).read_bytes(), path.read_bytes())
            self.write_model(threshold=1)
            with self.assertRaisesRegex(ValueError, "Model does not match"):
                package_release_model(self.path.parent, destination)
            self.assertEqual(hashlib.sha256((destination / self.path.name).read_bytes()).hexdigest(), digest)
            self.write_policy(digest, threshold=0.9)
            with self.assertRaisesRegex(ValueError, "policy does not match"):
                package_release_model(self.path.parent, destination)
            self.assertEqual(hashlib.sha256((destination / self.policy.name).read_bytes()).hexdigest(), pinned)

    def test_standalone_model_requires_pin_and_loads_verified_snapshot(self):
        digest = self.write_model(threshold=0.3)
        with patch("beacon.scoring.joblib.load") as deserialize:
            with self.assertRaisesRegex(ValueError, "require model_sha256"):
                Beacon.load(self.path)
            with self.assertRaisesRegex(ValueError, "Model does not match"):
                Beacon.load(self.path, model_sha256="0" * 64)
            deserialize.assert_not_called()

        original_load = joblib.load

        def replace_source_and_load(snapshot):
            self.write_model(threshold=0.9)
            return original_load(snapshot)

        with patch("beacon.scoring.joblib.load", side_effect=replace_source_and_load):
            self.assertEqual(Beacon.load(self.path, model_sha256=digest).threshold, 0.3)

    def test_legacy_and_policy_backed_overrides(self):
        digest = self.write_model()
        self.assertEqual(Beacon.load(self.path, model_sha256=digest).threshold, 0.5)
        digest = self.write_model(split_sources=[])
        with self.assertRaisesRegex(ValueError, "requires its saved"):
            Beacon.load(self.path, model_sha256=digest)
        pinned = self.write_policy(digest)
        self.assertEqual(Beacon.load(self.path, policy_sha256=pinned).threshold, 0.2)
        pinned = self.write_policy(digest, decision_rule="score > threshold")
        with self.assertRaisesRegex(ValueError, "Unsupported decision rule"):
            Beacon.load(self.path, policy_sha256=pinned)

    def test_thresholds_must_be_finite_probabilities(self):
        for value in [-0.1, 1.1, float("inf"), float("nan"), True]:
            with self.subTest(value=value):
                digest = self.write_model(threshold=value)
                with self.assertRaisesRegex(ValueError, "finite probability"):
                    Beacon.load(self.path, model_sha256=digest)
                pinned = self.write_policy(digest, threshold=value)
                with patch("beacon.scoring.joblib.load") as deserialize:
                    with self.assertRaisesRegex(ValueError, "finite probability"):
                        Beacon.load(self.path, policy_sha256=pinned)
                    deserialize.assert_not_called()
        digest = self.write_model(threshold=0.3)
        pinned = self.write_policy(digest, threshold=0.2)
        with self.assertRaisesRegex(ValueError, "disagrees"):
            Beacon.load(self.path, policy_sha256=pinned)
