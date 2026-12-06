"""Train on the frozen CSE-CIC-IDS2018 development assignments; no external test claim.

Run: python -B -m src.training.train_cicids2018_development
Mirrors src.training.train_cicids2017_development with the same model and threshold rule.
"""

from pathlib import Path

from src.preparation.clean_cicids2017 import ROOT
from src.training.development import DevelopmentConfig, run_development_training

# Paths for input datasets, frozen split metadata, and output artifacts
DATA = ROOT / "datasets/cicids2018_cleaned"
SPLITS = ROOT / "datasets/cicids2018_development"
OUTPUT = ROOT / "results/cicids2018_development"
MODELS = ROOT / "models/cicids2018_development"

CONFIG = DevelopmentConfig(
    data_dir=DATA,
    splits_dir=SPLITS,
    default_output_dir=OUTPUT,
    default_models_dir=MODELS,
    script_path=Path(__file__),
    file_format="parquet",
    evaluation_description=(
        "Previously observed CSE-CIC-IDS2018 development data; "
        "selected-threshold results are selection estimates, not an independent test"
    ),
    external_evaluation="not performed",
    bundle_evaluation_status="development only; external evaluation not performed",
)


def main() -> None:
    """Train class-weighted Random Forest on frozen development partitions and record metrics."""
    run_development_training(CONFIG, description=__doc__ or "")


if __name__ == "__main__":
    main()
