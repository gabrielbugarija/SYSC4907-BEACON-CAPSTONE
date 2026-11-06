"""Run CIC-IDS2017 development preparation, training, and evaluation."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parent.parent


def complete(path: Path) -> bool:
    """Only reuse stages with an explicit completion record."""
    return path.is_file() and json.loads(path.read_text(encoding="utf-8")).get("status") == "complete"


def run(module: str, *args: str) -> None:
    """Run each stage with this interpreter from the repository root."""
    print(f"Running {module}", flush=True)
    subprocess.run([sys.executable, "-B", "-m", module, *args], cwd=ROOT, check=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--retrain", action="store_true", help="Train into new timestamped model and result directories.")
    args = parser.parse_args()
    cleaned = ROOT / "datasets/cicids2017_cleaned"
    splits = ROOT / "datasets/cicids2017_development"
    output = ROOT / "results/cicids2017_development"
    models = ROOT / "models/cicids2017_development"

    if args.retrain:
        name = "cicids2017_development_" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        output = ROOT / "results" / name
        models = ROOT / "models" / name

    model = models / "balanced_random_forest.joblib"
    if complete(output / "run.json"):
        if not model.is_file() or not (output / "metrics.csv").is_file():
            raise FileNotFoundError("Completed run is missing its model or metrics. Use --retrain to create a new run.")
        print("Using completed development run. Use --retrain to train again.")
    else:
        if output.exists() or models.exists():
            raise FileExistsError("Existing run is incomplete; use --retrain to save a new run without overwriting it.")
        if not complete(cleaned / "manifest.json"):
            run("src.clean_cicids2017")
        else:
            print("Using completed cleaned dataset.", flush=True)
        if not complete(splits / "manifest.json"):
            run("src.prepare_cicids2017_development")
        else:
            print("Using completed development splits.", flush=True)
        run("src.train_cicids2017_development", "--output", str(output), "--models", str(models))

    print(f"\nModel: {model}\nResults: {output}")
    print("Development estimates only; independent external evaluation is pending.")
    print((output / "metrics.csv").read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
