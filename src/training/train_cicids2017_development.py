"""Train on the frozen development assignments; no external test claim."""

from pathlib import Path

from src.preparation.clean_cicids2017 import ROOT
from src.training.development import DevelopmentConfig, run_development_training

# Paths for input datasets, frozen split metadata, and output artifacts
DATA = ROOT / "datasets/cicids2017_cleaned"
SPLITS = ROOT / "datasets/cicids2017_development"
OUTPUT = ROOT / "results/cicids2017_development"
MODELS = ROOT / "models/cicids2017_development"

CONFIG = DevelopmentConfig(
    data_dir=DATA,
    splits_dir=SPLITS,
    default_output_dir=OUTPUT,
    default_models_dir=MODELS,
    script_path=Path(__file__),
    file_format="csv",
    evaluation_description=(
        "Previously observed CIC-IDS2017 development data; "
        "selected-threshold results are selection estimates, not an independent test"
    ),
    external_evaluation="pending",
    bundle_evaluation_status="development only; external evaluation pending",
    missing_validation_classes=[
        "dos_goldeneye",
        "dos_hulk",
        "dos_slowhttptest",
        "dos_slowloris",
        "heartbleed",
        "infiltration",
    ],
)


def main() -> None:
    """Train Balanced Random Forest on frozen development partitions and record metrics."""
    run_development_training(CONFIG, description=__doc__ or "")


if __name__ == "__main__":
    main()
