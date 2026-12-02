"""Load a trusted model bundle and score batches of raw flow records."""

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import pandas as pd

from .features import model_inputs


def _threshold(bundle: dict, path: Path) -> float:
    if "threshold" in bundle:
        return float(bundle["threshold"])
    policy_path = path.with_name("decision_policy.json")
    if policy_path.is_file():
        policy = json.loads(policy_path.read_text(encoding="utf-8"))
        with path.open("rb") as stream:
            model_hash = hashlib.file_digest(stream, "sha256").hexdigest()
        if policy["model_sha256"] != model_hash or policy["decision_rule"] != "score >= threshold":
            raise ValueError("Decision policy does not match this model or its alert rule")
        return float(policy["threshold"])
    if "split_sources" in bundle:
        raise ValueError("An augmentation candidate requires its saved decision_policy.json")
    return 0.5


@dataclass(frozen=True)
class ScoreResult:
    score: float
    flagged: bool


@dataclass(frozen=True)
class Beacon:
    model: Any
    features: tuple[str, ...]
    threshold: float

    @classmethod
    def load(cls, model_path: str | Path) -> "Beacon":
        path = Path(model_path)
        if not path.is_file():
            raise FileNotFoundError(f"Model bundle not found: {path}")
        bundle = joblib.load(path)
        return cls(bundle["model"], tuple(bundle["features"]), _threshold(bundle, path))

    def score_batch(self, frame: pd.DataFrame) -> pd.DataFrame:
        inputs = model_inputs(frame, self.features)
        class_index = list(self.model.classes_).index(1)
        scores = self.model.predict_proba(inputs)[:, class_index]
        return pd.DataFrame(
            {"attack_score": scores, "threshold": self.threshold, "flagged": scores >= self.threshold},
            index=frame.index,
        )

    def score(self, flow: dict) -> ScoreResult:
        """Score a single flow using the loaded model and decision policy."""
        if not isinstance(flow, dict):
            raise ValueError("Expected a flow object")
        row = self.score_batch(pd.DataFrame([flow])).iloc[0]
        return ScoreResult(float(row["attack_score"]), bool(row["flagged"]))
