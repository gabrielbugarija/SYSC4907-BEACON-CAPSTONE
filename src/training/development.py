"""Shared training workflow for frozen development splits."""

import argparse
from dataclasses import dataclass
import gc
import json
from pathlib import Path
import time
from typing import Any, Dict, Iterable, List, Literal, Optional

import joblib
import numpy as np
import pandas as pd

from src.preparation.clean_cicids2017 import digest
from src.training.train_cicids2017 import (
    build_model,
    record_evaluation,
    score_batches,
    threshold_at_fpr,
    write_json,
)


@dataclass(frozen=True)
class DevelopmentConfig:
    """Dataset-specific paths and metadata for a frozen development training run."""

    data_dir: Path
    splits_dir: Path
    default_output_dir: Path
    default_models_dir: Path
    script_path: Path
    file_format: Literal["csv", "parquet"]
    evaluation_description: str
    external_evaluation: str
    bundle_evaluation_status: str
    missing_validation_classes: Optional[List[str]] = None


def _iter_cleaned_frames(
    path: Path,
    columns: List[str],
    file_format: Literal["csv", "parquet"],
) -> Iterable[pd.DataFrame]:
    """Yield DataFrames from a cleaned capture file in chunks or as a single table."""
    if file_format == "csv":
        yield from pd.read_csv(path, chunksize=100000, usecols=columns)
    elif file_format == "parquet":
        yield pd.read_parquet(path, columns=columns)
    else:
        raise ValueError(f"Unsupported cleaned file format: {file_format}")


def run_development_training(
    config: DevelopmentConfig,
    description: str,
    argv: Optional[List[str]] = None,
) -> None:
    """Train a class-weighted Random Forest on frozen development partitions.

    Validates split and cleaned-data SHA-256 manifests, loads pre-assigned
    ``train`` and ``development_validation`` partitions, fits a 200-tree
    Random Forest, tunes the alert threshold on ``development_validation`` at
    <= 1% FPR, and exports metrics plus the serialized joblib bundle.

    Args:
        config: Dataset-specific paths, file format, and protocol metadata.
        description: CLI description passed to ``argparse.ArgumentParser``.
        argv: Optional argument list for testing; defaults to ``sys.argv[1:]``.
    """
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument(
        "--output",
        type=Path,
        default=config.default_output_dir,
        help="Fresh results directory.",
    )
    parser.add_argument(
        "--models",
        type=Path,
        default=config.default_models_dir,
        help="Fresh model directory.",
    )
    args = parser.parse_args(argv)
    output = args.output.resolve()
    models = args.models.resolve()
    start = time.perf_counter()

    # 1. Validate manifest and assignment hashes
    split = json.loads((config.splits_dir / "manifest.json").read_text(encoding="utf-8"))
    cleaned = json.loads((config.data_dir / "manifest.json").read_text(encoding="utf-8"))

    if (
        cleaned["status"] != "complete" or split["status"] != "complete"
        or digest(config.data_dir / "manifest.json") != split["source_manifest_sha256"]
    ):
        raise ValueError("Invalid source manifest")

    if digest(config.splits_dir / "assignments.csv.gz") != split["assignments_sha256"]:
        raise ValueError("Assignment hash mismatch")

    # Guard against accidental overwrite of existing experiments
    if output.exists() or models.exists():
        raise FileExistsError("Experiment outputs already exist")

    output.mkdir(parents=True)
    models.mkdir(parents=True)

    features = split["features"]

    # 2. Load precomputed partition assignments
    assignments = pd.read_csv(
        config.splits_dir / "assignments.csv.gz",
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
    validation_blocks = []
    offsets = {p: 0 for p in parts}

    missing_classes = (
        config.missing_validation_classes
        if config.missing_validation_classes is not None
        else split["missing_validation_classes"]
    )

    # Record formal development experiment protocol
    write_json(
        output / "protocol.json",
        dict(
            split_manifest_sha256=digest(config.splits_dir / "manifest.json"),
            source_manifest_sha256=split["source_manifest_sha256"],
            script_sha256=digest(config.script_path),
            development_runner_sha256=digest(Path(__file__)),
            model="RandomForestClassifier",
            n_estimators=200,
            class_weight="balanced",
            random_state=42,
            n_jobs=4,
            features=features,
            threshold_fpr_target=0.01,
            evaluation=config.evaluation_description,
            external_evaluation=config.external_evaluation,
            missing_validation_classes=missing_classes,
        ),
    )

    # 3. Read cleaned files and populate memory partitions
    required_columns = features + ["source_row", "label", "attack_type"]
    for entry in cleaned["files"]:
        print("Loading", entry["source_file"], flush=True)
        path = config.data_dir / entry["output_file"]
        if digest(path) != entry["output_sha256"]:
            raise ValueError("Cleaned file hash mismatch")

        membership = (
            assignments.loc[assignments.source_file.eq(entry["source_file"])]
            .set_index("source_row")
            .partition
        )
        rows = 0

        for frame in _iter_cleaned_frames(path, required_columns, config.file_format):
            selection = frame.source_row.map(membership)
            if selection.isna().any():
                raise ValueError("Missing assignment")
            if not frame.label.eq(frame.attack_type.ne("benign").astype(int)).all():
                raise ValueError("Invalid label mapping")

            rows += len(frame)

            for part in parts:
                block = frame.loc[selection.eq(part)]
                position = offsets[part]
                stop = position + len(block)
                values = block[features].to_numpy(dtype=np.float32)

                if np.isinf(values).any() or (values < 0).any():
                    raise ValueError("Unclean numeric features")

                arrays[part][position:stop] = values
                labels[part][position:stop] = block.label.to_numpy(dtype=np.uint8)
                if part == "development_validation":
                    validation_blocks.append(
                        pd.DataFrame(
                            dict(
                                source_file=entry["source_file"],
                                source_row=block.source_row.to_numpy(),
                                attack_type=block.attack_type.to_numpy(),
                            )
                        )
                    )
                offsets[part] = stop
            del frame

        if rows != entry["output_rows"] or len(membership) != rows:
            raise ValueError("Source row count mismatch")

    del assignments

    for part in parts:
        if offsets[part] != len(labels[part]) or set(np.unique(labels[part])) != {0, 1}:
            raise ValueError("Incomplete partition")
    validation_metadata = pd.concat(validation_blocks, ignore_index=True)

    # 4. Construct and fit model pipeline
    model = build_model(features)
    model.set_params(classifier__n_jobs=4, classifier__verbose=2)

    print(f"Fitting 200 balanced trees on {len(labels['train']):,} rows", flush=True)
    model.fit(pd.DataFrame(arrays["train"], columns=features, copy=False), labels["train"])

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
        validation_metadata,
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
            split_manifest_sha256=digest(config.splits_dir / "manifest.json"),
            evaluation_status=config.bundle_evaluation_status,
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
            external_evaluation=config.external_evaluation,
        ),
    )

    print(pd.DataFrame(summaries).to_string(index=False), flush=True)
    print(
        pd.DataFrame(attack_metrics)[["policy", "attack_type", "rows", "tp", "recall"]].to_string(
            index=False
        ),
        flush=True,
    )
