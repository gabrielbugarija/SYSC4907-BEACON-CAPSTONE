"""Replay three recorded CIC-IDS2017 predictions with the fitted model."""

from pathlib import Path

import numpy as np
import pandas as pd

from .model_inputs import load_recorded_model, model_features


def test_known_flow_predictions():
    """Keep saved example scores and threshold decisions reproducible."""
    bundle, _ = load_recorded_model()
    model = bundle["model"]
    threshold = bundle["threshold"]
    cases = pd.read_csv(Path(__file__).parent / "fixtures" / "known_flows.csv")
    inputs = model_features(cases.drop(columns=["source_file", "source_row", "score", "flagged"]),
                            bundle["features"])

    # Keep one reference flow on each side of the cutoff and one exactly at it.
    assert sorted(np.sign(cases["score"] - threshold)) == [-1, 0, 1]
    np.testing.assert_array_equal(model.classes_, [0, 1])
    for _ in range(2):
        attack_scores = model.predict_proba(inputs)[:, 1]
        np.testing.assert_allclose(attack_scores, cases["score"], rtol=0, atol=1e-12)
        np.testing.assert_array_equal(attack_scores >= threshold, cases["flagged"])
