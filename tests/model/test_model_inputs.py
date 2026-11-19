import pandas as pd
import pytest

from .cicids2017 import validation_batches
from .model_inputs import load_recorded_model, model_features


def test_recorded_model_and_validation_inputs():
    """Ensure the saved bundle can read every recorded validation row."""
    bundle, run = load_recorded_model()
    total = sum(len(features) for features, _ in validation_batches(bundle, run))
    assert total == run["validation_rows"]


def test_reader_can_supply_features_in_a_different_order():
    """Align reader output to the feature order expected by the model."""
    frame = pd.DataFrame({"protocol": [6], "destination_port": [443]})
    inputs = model_features(frame, ["destination_port", "protocol"])
    assert inputs.columns.tolist() == ["destination_port", "protocol"]
    assert inputs.iloc[0].tolist() == [443, 6]


def test_label_cannot_replace_a_missing_feature():
    """Reject label columns when a required model feature is absent."""
    frame = pd.DataFrame({"destination_port": [443], "label": [1]})
    with pytest.raises(ValueError, match="missing=.*protocol.*extra=.*label"):
        model_features(frame, ["destination_port", "protocol"])
