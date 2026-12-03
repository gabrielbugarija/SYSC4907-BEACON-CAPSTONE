"""Load a trusted model bundle and score batches of raw flow records."""

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import pandas as pd

from .features import model_inputs


def _threshold(bundle: dict[str, Any], path: Path) -> float:
    """Resolve the alert threshold from a bundle or its adjacent decision policy.

    Precedence:
        1. ``bundle["threshold"]`` embedded directly in the joblib artifact.
        2. Adjacent ``decision_policy.json`` verified by model SHA-256 and
           ``decision_rule == "score >= threshold"``.
        3. Fallback ``0.5`` for legacy bundles without ``split_sources``.

    Raises:
        ValueError: If an adjacent policy fails verification or an augmentation
            candidate lacks both an embedded threshold and ``decision_policy.json``.
    """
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
    """Single-flow prediction returned by :meth:`Beacon.score`."""

    score: float
    flagged: bool


@dataclass(frozen=True)
class Beacon:
    """Loaded BEACON classifier bundle and feature/threshold policy."""

    model: Any
    features: tuple[str, ...]
    threshold: float

    @classmethod
    def load(cls, model_path: str | Path) -> "Beacon":
        """Load a trusted joblib model bundle and resolve its alert threshold.

        Args:
            model_path: Path to the serialized ``.joblib`` model bundle.

        Returns:
            Initialized :class:`Beacon` scorer instance.

        Raises:
            FileNotFoundError: If ``model_path`` does not exist.
            ValueError: If the threshold or decision policy validation fails.
        """
        path = Path(model_path)
        if not path.is_file():
            raise FileNotFoundError(f"Model bundle not found: {path}")
        bundle = joblib.load(path)
        return cls(bundle["model"], tuple(bundle["features"]), _threshold(bundle, path))

    def score_batch(self, frame: pd.DataFrame) -> pd.DataFrame:
        """Score a DataFrame of raw flow records in row order.

        Args:
            frame: DataFrame keyed by model feature names or CICFlowMeter headers.

        Returns:
            DataFrame with ``attack_score``, ``threshold``, and ``flagged`` columns,
            preserving ``frame.index``.
        """
        inputs = model_inputs(frame, self.features)
        class_index = list(self.model.classes_).index(1)
        scores = self.model.predict_proba(inputs)[:, class_index]
        return pd.DataFrame(
            {"attack_score": scores, "threshold": self.threshold, "flagged": scores >= self.threshold},
            index=frame.index,
        )

    def score(self, flow: dict[str, Any]) -> ScoreResult:
        """Score a single flow using the loaded model and decision policy.

        Args:
            flow: Mapping of feature names or CICFlowMeter headers to flow values.

        Returns:
            :class:`ScoreResult` containing the positive-class probability and alert flag.

        Raises:
            ValueError: If ``flow`` is not a dict or fails feature validation.
        """
        if not isinstance(flow, dict):
            raise ValueError("Expected a flow object")
        row = self.score_batch(pd.DataFrame([flow])).iloc[0]
        return ScoreResult(float(row["attack_score"]), bool(row["flagged"]))
