"""Train on the frozen development assignments; no external test claim."""

import argparse
import gc
import json
from pathlib import Path
import time
from typing import Any, Dict, List

import joblib
import numpy as np
import pandas as pd

from src.preparation.clean_cicids2017 import ROOT, digest
from src.training.train_cicids2017 import (
    build_model,
    record_evaluation,
    score_batches,
    threshold_at_fpr,
    write_json,
)

# Paths for input datasets, frozen split metadata, and output artifacts
DATA = ROOT / "datasets/cicids2017_cleaned"
SPLITS = ROOT / "datasets/cicids2017_development"
OUTPUT = ROOT / "results/cicids2017_development"
MODELS = ROOT / "models/cicids2017_development"


def main() -> None:
    """Train Balanced Random Forest on frozen development partitions and record metrics."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUTPUT, help="Fresh results directory.")
    parser.add_argument("--models", type=Path, default=MODELS, help="Fresh model directory.")
    args = parser.parse_args()
    output = args.output.resolve()
    models = args.models.resolve()
    start = time.perf_counter()

    # 1. Validate manifest and assignment hashes
    split = json.loads((SPLITS / "manifest.json").read_text())
    cleaned = json.loads((DATA / "manifest.json").read_text())

    if (
        split["status"] != "complete"
        or digest(DATA / "manifest.json") != split["source_manifest_sha256"]
    ):
        raise ValueError("Invalid source manifest")

    if digest(SPLITS / "assignments.csv.gz") != split["assignments_sha256"]:
        raise ValueError("Assignment hash mismatch")

    # Guard against accidental overwrite of existing experiments
    if output.exists() or models.exists():
        raise FileExistsError("Experiment outputs already exist")

    output.mkdir(parents=True)
    models.mkdir(parents=True)

    features = split["features"]

    # 2. Load precomputed partition assignments
    assignments = pd.read_csv(
        SPLITS / "assignments.csv.gz",
        usecols=["source_file", "source_row", "partition"],
    )
    if assignments.duplicated(["source_file", "source_row"]).any():
        raise ValueError("Duplicate source record assignments")

    parts = ["train", "development_validation"]

    # Pre-allocate numpy arrays for memory efficiency
    arrays = {
        p: np.empty((split["partition_counts"][p], len(features)), dtype=np.float32)
        for p in parts
    }
    labels = {
        p: np.empty(split["partition_counts"][p], dtype=np.uint8)
        for p in parts
    }
    metadata = {p: [] for p in parts}
    offsets = {p: 0 for p in parts}

    # Record formal development experiment protocol
    write_json(
        output / "protocol.json",
        dict(
            split_manifest_sha256=digest(SPLITS / "manifest.json"),
            source_manifest_sha256=split["source_manifest_sha256"],
            script_sha256=digest(Path(__file__)),
            model="RandomForestClassifier",
            n_estimators=200,
            class_weight="balanced",
            random_state=42,
            n_jobs=4,
            features=features,
            threshold_fpr_target=0.01,
            evaluation=(
                "Previously observed CIC-IDS2017 development data; "
                "selected-threshold results are selection estimates, not an independent test"
            ),
            external_evaluation="pending",
            missing_validation_classes=[
                "dos_goldeneye",
                "dos_hulk",
                "dos_slowhttptest",
                "dos_slowloris",
                "heartbleed",
                "infiltration",
            ],
        ),
    )

    # 3. Stream through cleaned files and populate memory partitions
    for entry in cleaned["files"]:
        print("Loading", entry["source_file"], flush=True)
        path = DATA / entry["output_file"]
        if digest(path) != entry["output_sha256"]:
            raise ValueError("Cleaned file hash mismatch")

        membership = (
            assignments.loc[assignments.source_file.eq(entry["source_file"])]
            .set_index("source_row")
            .partition
        )
        rows = 0

        for chunk in pd.read_csv(
            path,
            chunksize=100000,
            usecols=features + ["source_row", "label", "attack_type"],
        ):
            selection = chunk.source_row.map(membership)
            if selection.isna().any():
                raise ValueError("Missing assignment")
            if not chunk.label.eq(chunk.attack_type.ne("benign").astype(int)).all():
                raise ValueError("Invalid label mapping")

            rows += len(chunk)

            for part in parts:
                block = chunk.loc[selection.eq(part)]
                position = offsets[part]
                stop = position + len(block)
                values = block[features].to_numpy(dtype=np.float32)

                if np.isinf(values).any() or (values < 0).any():
                    raise ValueError("Unclean numeric features")

                arrays[part][position:stop] = values
                labels[part][position:stop] = block.label.to_numpy(dtype=np.uint8)
                metadata[part].append(
                    pd.DataFrame(
                        dict(
                            source_file=entry["source_file"],
                            source_row=block.source_row.to_numpy(),
                            attack_type=block.attack_type.to_numpy(),
                        )
                    )
                )
                offsets[part] = stop

        if rows != entry["output_rows"] or len(membership) != rows:
            raise ValueError("Source row count mismatch")

    del assignments

    for part in parts:
        if offsets[part] != len(labels[part]) or set(np.unique(labels[part])) != {0, 1}:
            raise ValueError("Incomplete partition")
        metadata[part] = pd.concat(metadata[part], ignore_index=True)

    # 4. Construct and fit model pipeline
    model = build_model(features)
    model.set_params(classifier__n_jobs=4, classifier__verbose=2)

    print(f"Fitting 200 balanced trees on {len(labels['train']):,} rows", flush=True)
    model.fit(pd.DataFrame(arrays["train"], columns=features), labels["train"])

    del arrays["train"]
    gc.collect()

    # 5. Score development validation partition and tune threshold
    scores = score_batches(model, arrays["development_validation"], features)
    threshold = threshold_at_fpr(labels["development_validation"], scores)

    summaries: List[Dict[str, Any]] = []
    attack_metrics: List[Dict[str, Any]] = []
    capture_metrics: List[Dict[str, Any]] = []

    # 6. Record and export evaluations
    record_evaluation(
        output,
        "development_validation",
        metadata["development_validation"],
        labels["development_validation"],
        scores,
        threshold,
        summaries,
        attack_metrics,
        capture_metrics,
    )

    joblib.dump(
        dict(
            model=model,
            threshold=threshold,
            features=features,
            decision_rule="score >= threshold",
            split_manifest_sha256=digest(SPLITS / "manifest.json"),
            evaluation_status="development only; external evaluation pending",
        ),
        models / "balanced_random_forest.joblib",
        compress=3,
    )

    pd.DataFrame(summaries).to_csv(output / "metrics.csv", index=False)
    pd.DataFrame(attack_metrics).to_csv(output / "attack_type_metrics.csv", index=False)
    pd.DataFrame(capture_metrics).to_csv(output / "capture_metrics.csv", index=False)

    write_json(
        output / "run.json",
        dict(
            status="complete",
            train_rows=len(labels["train"]),
            validation_rows=len(scores),
            threshold=threshold,
            elapsed_seconds=time.perf_counter() - start,
            model_sha256=digest(models / "balanced_random_forest.joblib"),
            external_evaluation="pending",
        ),
    )

    print(pd.DataFrame(summaries).to_string(index=False), flush=True)
    print(
        pd.DataFrame(attack_metrics)[["policy", "attack_type", "rows", "tp", "recall"]].to_string(
            index=False
        ),
        flush=True,
    )


if __name__ == "__main__":
    main()
