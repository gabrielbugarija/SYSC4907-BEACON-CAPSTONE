"""Checks shared by datasets evaluated against the saved Sentinel model."""

import json

import joblib

from src.clean_cicids2017 import ROOT, digest


RUN = ROOT / "results/cicids2017_development/run.json"
MODEL = ROOT / "models/cicids2017_development/balanced_random_forest.joblib"


def verify_file(path, expected_hash):
    """Confirm that a file exists and matches its recorded SHA-256 digest."""
    if not path.is_file():
        raise FileNotFoundError(f"Expected {path} with SHA-256 {expected_hash}")
    if digest(path) != expected_hash:
        raise ValueError(f"SHA-256 mismatch for {path}")


def load_recorded_model():
    """Load the completed model bundle after checking its recorded metadata."""
    run = json.loads(RUN.read_text(encoding="utf-8"))
    if run["status"] != "complete":
        raise ValueError("The recorded model run is incomplete")
    verify_file(MODEL, run["model_sha256"])
    bundle = joblib.load(MODEL)
    features = bundle["features"]
    if (
        len(features) != 78
        or len(set(features)) != 78
        or features != list(bundle["model"].feature_names_in_)
    ):
        raise ValueError("Bundle must match the fitted model's 78 ordered features")
    if bundle["threshold"] != run["threshold"] or bundle["decision_rule"] != "score >= threshold":
        raise ValueError("Unexpected decision policy in saved model")
    return bundle, run


def model_features(frame, features):
    """Validate feature columns and return them in the model's expected order."""
    missing = sorted(set(features) - set(frame.columns))
    extra = sorted(set(frame.columns) - set(features))
    if missing or extra or not frame.columns.is_unique:
        duplicates = frame.columns[frame.columns.duplicated()].tolist()
        raise ValueError(
            f"Invalid feature columns: missing={missing}, extra={extra}, "
            f"duplicates={duplicates}"
        )
    return frame.loc[:, features].astype("float32")
