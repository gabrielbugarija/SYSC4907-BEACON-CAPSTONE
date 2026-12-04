"""Load a trusted model bundle and score batches of raw flow records."""

from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryFile
from typing import Any

import joblib
import pandas as pd

from ._verification import RELEASE_POLICY_SHA256, checked_threshold, copy_verified_model, verified_policy
from .features import model_inputs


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
    def load(
        cls, model_path: str | Path | None = None, *,
        model_sha256: str | None = None, policy_sha256: str | None = None,
    ) -> "Beacon":
        """Load a trusted joblib model bundle and resolve its alert threshold.

        Args:
            model_path: Optional model override. Without a digest, the release policy applies.
            model_sha256: Independently trusted digest for a standalone override with an
                embedded threshold (or a legacy bundle using 0.5).
            policy_sha256: Independently trusted digest of an override's decision_policy.json,
                which supplies both the model digest and the alert threshold.

        Returns:
            Initialized :class:`Beacon` scorer instance.

        Raises:
            FileNotFoundError: If ``model_path`` does not exist.
            ValueError: If the threshold or decision policy validation fails.
        """
        if model_sha256 is not None and policy_sha256 is not None:
            raise ValueError("Supply a model digest or a policy digest, not both")
        if model_path is None:
            if model_sha256 is not None or policy_sha256 is not None:
                raise ValueError("Custom digests require an explicit model path")
            package = Path(__file__).resolve().parent
            path = package / "_model/candidate.joblib"
            if not path.is_file() and (package.parent / "dev_setup.py").is_file():
                path = package.parent / "results/selective_2018_trial02/candidate.joblib"
            if not path.is_file():
                raise FileNotFoundError("Install the BEACON release wheel to use the default model.")
        else:
            path = Path(model_path)
        if not path.is_file():
            raise FileNotFoundError(f"Model bundle not found: {path}")
        threshold = None
        policy_path = path.with_name("decision_policy.json")
        if model_sha256 is None:
            if not policy_path.is_file():
                raise ValueError("Missing decision_policy.json; standalone models require model_sha256")
            trusted_policy = RELEASE_POLICY_SHA256 if policy_sha256 is None else policy_sha256
            _, model_sha256, threshold = verified_policy(policy_path, trusted_policy)

        with TemporaryFile() as snapshot:
            copy_verified_model(path, snapshot, model_sha256)
            bundle = joblib.load(snapshot)

        if "threshold" in bundle:
            embedded = checked_threshold(bundle["threshold"])
            if threshold is not None and threshold != embedded:
                raise ValueError("Embedded threshold disagrees with the verified policy")
            threshold = embedded
        if threshold is None:
            if "split_sources" in bundle or policy_path.exists():
                raise ValueError("This model requires its saved decision policy and trusted policy digest")
            threshold = 0.5
        return cls(bundle["model"], tuple(bundle["features"]), threshold)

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
