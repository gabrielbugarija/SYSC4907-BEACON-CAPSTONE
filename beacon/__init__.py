"""Host integration for BEACON flow scoring."""

from threading import Lock
from typing import Any

from .scoring import Beacon, ScoreResult

__all__ = ["Beacon", "ScoreResult", "score"]

_default: Beacon | None = None
_load_lock = Lock()


def score(flow: dict[str, Any]) -> ScoreResult:
    """Score a completed flow, loading the release model once per process."""
    global _default
    with _load_lock:
        if _default is None:
            _default = Beacon.load()
        detector = _default
    return detector.score(flow)
