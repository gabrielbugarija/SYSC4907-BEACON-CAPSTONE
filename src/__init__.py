"""BEACON network intrusion detection pipeline."""

from pathlib import Path

# Support existing src.<module> imports and python -m commands after the package split.
_package = Path(__file__).resolve().parent
__path__.extend(str(_package / name) for name in (
    "preparation", "training", "evaluation", "inference", "legacy",
))
