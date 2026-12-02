"""Fit a class-weighted forest with a fixed CSE-CIC-IDS2018 capture-day evaluation protocol.

python -B -m src.training.train_cicids2018
Inputs must be produced by src.preparation.clean_cicids2018. Existing models are untouched.
Mirrors src.training.train_cicids2017: train on the earliest captures, select the alert
threshold on the middle captures, and evaluate the last captures once.
"""

import argparse
from collections import Counter
import gc
import json
from pathlib import Path
import platform
import time
from typing import Any, Dict, List, Tuple

import joblib
import numpy as np
import pandas as pd
import sklearn

from src.preparation.clean_cicids2017 import ROOT, digest
from src.preparation.clean_cicids2018 import FILES, METADATA
from src.training.train_cicids2017 import (
    BATCH,
    FPR_LIMIT,
    build_model,
    fingerprints,
    record_evaluation,
    record_partition,
    score_batches,
    threshold_at_fpr,
    write_json,
)

# Capture dates assigned to each protocol evaluation partition (chronological)
DAYS = {
    # Brute force, DoS and DDoS captures
    "train": ["2018-02-14", "2018-02-15", "2018-02-16", "2018-02-20", "2018-02-21"],
    # Web attack captures
    "validation": ["2018-02-22", "2018-02-23"],
    # Infiltration and botnet captures
    "test": ["2018-02-28", "2018-03-01", "2018-03-02"],
}


def load_partition(
    root: Path,
    manifest: Dict[str, Any],
    split: str,
) -> Tuple[np.ndarray, np.ndarray, np.ndarray, pd.DataFrame]:
    """Load and concatenate all capture files allocated to a partition split.

    Reads parquet files into pre-allocated numpy arrays, checks label integrity,
    verifies nonnegative finite predictors, and computes feature fingerprints.

    Returns:
        Tuple of float32 values, uint8 labels, S32 feature fingerprints, and
        metadata (source_file, source_row, attack_type).
    """
    entries = [e for e in manifest["files"] if e["capture_day"] in DAYS[split]]
    features = manifest["candidate_feature_columns"]
    size = sum(e["output_rows"] for e in entries)

    values = np.empty((size, len(features)), dtype=np.float32)
    labels = np.empty(size, dtype=np.uint8)
    hashes = np.empty(size, dtype="S32")
    metadata = []
    offset = 0

    for entry in entries:
        path = root / entry["output_file"]
        if digest(path) != entry["output_sha256"]:
            raise ValueError(f"Cleaned file hash mismatch: {path}")

        print(f"Loading {split}: {entry['source_file']}", flush=True)
        frame = pd.read_parquet(path, columns=features + ["label", "attack_type", "source_row"])

        if (
            not frame.label.isin([0, 1]).all()
            or not frame.label.eq(frame.attack_type.ne("benign").astype(int)).all()
        ):
            raise ValueError("Invalid binary labels")
        if len(frame) != entry["output_rows"] or dict(Counter(frame.attack_type)) != entry["labels"]:
            raise ValueError("Manifest row counts or labels do not match")

        stop = offset + len(frame)
        block = frame[features].to_numpy(dtype=np.float32)
        if np.isinf(block).any() or (block < 0).any():
            raise ValueError("Expected cleaned nonnegative numeric features or missing values")

        values[offset:stop] = block
        labels[offset:stop] = frame.label.to_numpy(dtype=np.uint8)
        for start in range(0, len(block), BATCH):
            end = min(start + BATCH, len(block))
            hashes[offset + start:offset + end] = fingerprints(block[start:end])

        metadata.append(
            pd.DataFrame({
                "source_file": entry["source_file"],
                "source_row": frame.source_row.to_numpy(dtype=np.uint32),
                "attack_type": frame.attack_type.to_numpy(),
            })
        )
        offset = stop
        del frame, block

    if offset != size:
        raise ValueError("Incomplete partition")

    return values, labels, hashes, pd.concat(metadata, ignore_index=True)


def main() -> None:
    """Execute the capture-day training, threshold-tuning, and test evaluation workflow."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=ROOT / "datasets/cicids2018_cleaned",
                        help="Path to cleaned dataset directory.")
    parser.add_argument("--output", type=Path, default=ROOT / "results/cicids2018",
                        help="Path to results directory.")
    parser.add_argument("--model-output", type=Path, default=ROOT / "models/cicids2018",
                        help="Path to directory for serializing trained models.")
    args = parser.parse_args()

    root = args.data.resolve()
    output = args.output.resolve()
    model_output = args.model_output.resolve()

    manifest_path = root / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    if manifest["status"] != "complete" or {e["source_file"] for e in manifest["files"]} != set(FILES):
        raise ValueError("Expected a complete CSE-CIC-IDS2018 cleanup manifest")
    if len(manifest["files"]) != len(FILES):
        raise ValueError("Duplicate manifest entries")
    if sorted(d for days in DAYS.values() for d in days) != sorted(FILES.values()):
        raise ValueError("Every capture day must belong to exactly one partition")

    features = manifest["candidate_feature_columns"]
    model = build_model(features)

    # Prevent accidental overwriting of completed experimental runs
    if output.exists() or model_output.exists():
        raise FileExistsError("Choose fresh output directories; existing experiments will not be overwritten")

    output.mkdir(parents=True)
    model_output.mkdir(parents=True)
    start = time.perf_counter()

    protocol = dict(
        model='RandomForestClassifier(class_weight="balanced")',
        capture_days=DAYS,
        features=features,
        excluded_metadata=METADATA,
        numeric_input_dtype="float32",
        categorical_features=["protocol"],
        n_estimators=200,
        seed=42,
        n_jobs=2,
        threshold_selection=(
            "Maximum validation recall with empirical FPR <= 1%; "
            "ties prefer fewer false alarms then higher threshold"
        ),
        default_decision="score > 0.5 (matches classifier.predict for classes [0,1])",
        selected_decision="score >= validation-selected threshold",
        overlap_policy=(
            "Keep training rows; purge validation feature hashes seen in training; "
            "purge test hashes seen in training or ANY validation row"
        ),
        fingerprint="SHA-256 of canonical float32 candidate feature bytes, excluding labels and identifiers",
        within_partition_duplicates="Exact duplicate rows were removed upstream by the redistributor",
        imputation="Numeric training median; protocol missing sentinel -1, training-fitted one-hot encoder",
        manifest_sha256=digest(manifest_path),
        script_sha256=digest(Path(__file__)),
        versions=dict(
            python=platform.python_version(),
            sklearn=sklearn.__version__,
            pandas=pd.__version__,
            numpy=np.__version__,
        ),
        limitations=[
            "Original-release labeling/extraction problems remain after structural cleanup.",
            "Each held-out partition contains only attack categories absent from training; this measures binary transfer.",
            "Validation contains under 1,000 web-attack flows, so the selected threshold rests on few positives.",
            "Infiltration flows frequently share exact features with benign flows; their recall is bounded by label noise.",
            "The same laboratory hosts may appear on different days; this is not a host-independent or external evaluation.",
            "Exact-input overlap is purged; near duplicates and correlated traffic may remain.",
            "Purging changes holdout composition; report retained and excluded counts per class.",
            "Validation scores select the threshold and are not an independent estimate for that selected policy.",
            "A 1% validation FPR target is not a guarantee on the test captures or live traffic.",
            "Completed-flow features are unavailable at connection start.",
        ],
    )
    write_json(output / "protocol.json", protocol)

    counts: List[Dict[str, Any]] = []
    summaries: List[Dict[str, Any]] = []
    per_attack: List[Dict[str, Any]] = []
    per_capture: List[Dict[str, Any]] = []

    # Phase 1: Train partition
    values, labels, hashes, meta = load_partition(root, manifest, "train")
    if set(np.unique(labels)) != {0, 1}:
        raise ValueError("Training requires both classes")

    _, ledger_first = record_partition(output, "train", meta, hashes, None, True, counts)
    seen = np.unique(hashes)
    train_categories = sorted(meta.attack_type.unique())
    train_info = dict(
        rows=len(labels),
        benign=int((labels == 0).sum()),
        attacks=int(labels.sum()),
        unique_feature_fingerprints=len(seen),
        attack_types=train_categories,
    )

    del hashes, meta
    gc.collect()

    print(f"Fitting 200 class-weighted trees on {len(labels):,} training flows", flush=True)
    model.fit(pd.DataFrame(values, columns=features, copy=False), labels)
    if list(model.classes_) != [0, 1]:
        raise ValueError("Unexpected model class order")

    del values, labels
    gc.collect()

    # Phase 2: Validation partition - threshold tuning
    print("Training complete; selecting threshold on validation captures only", flush=True)
    values, labels, hashes, meta = load_partition(root, manifest, "validation")
    keep, ledger_first = record_partition(output, "validation", meta, hashes, seen, ledger_first, counts)

    seen = np.union1d(seen, np.unique(hashes))
    values, labels, meta = values[keep], labels[keep], meta.loc[keep].reset_index(drop=True)
    del hashes, keep

    scores = score_batches(model, values, features)
    threshold = threshold_at_fpr(labels, scores)
    record_evaluation(output, "validation", meta, labels, scores, threshold, summaries, per_attack, per_capture)

    bundle = dict(
        model=model,
        threshold=threshold,
        features=features,
        decision_rule="score >= threshold",
        input_contract="Cleaned CSE-CIC-IDS2018 completed-flow features (CIC-IDS2017 names); no raw-event adapter",
        manifest_sha256=protocol["manifest_sha256"],
        protocol=protocol,
    )
    model_path = model_output / "balanced_random_forest.joblib"
    joblib.dump(bundle, model_path, compress=3)

    # Exercise the saved artifact before final evaluation, using validation inputs only
    reloaded = joblib.load(model_path)
    roundtrip = reloaded["model"].predict_proba(pd.DataFrame(values[:32], columns=features))[:, 1]
    if not np.allclose(roundtrip, scores[:32], rtol=0, atol=1e-12):
        raise ValueError("Saved model did not reproduce validation scores")

    del reloaded, values, labels, meta, scores
    gc.collect()

    # Phase 3: Test partition - single evaluation run
    print(f"Frozen threshold: {threshold:.8g}; evaluating test captures once", flush=True)
    values, labels, hashes, meta = load_partition(root, manifest, "test")
    keep, _ = record_partition(output, "test", meta, hashes, seen, ledger_first, counts)
    values, labels, meta = values[keep], labels[keep], meta.loc[keep].reset_index(drop=True)

    scores = score_batches(model, values, features)
    record_evaluation(output, "test", meta, labels, scores, threshold, summaries, per_attack, per_capture)

    # Phase 4: Summaries and feature importances
    pd.DataFrame(counts).to_csv(output / "split_counts.csv", index=False)
    pd.DataFrame(summaries).to_csv(output / "metrics.csv", index=False)
    pd.DataFrame(per_attack).to_csv(output / "attack_type_metrics.csv", index=False)
    pd.DataFrame(per_capture).to_csv(output / "capture_metrics.csv", index=False)

    pd.DataFrame({
        "feature": model.named_steps["preprocessor"].get_feature_names_out(),
        "training_impurity_importance": model.named_steps["classifier"].feature_importances_,
    }).to_csv(output / "training_feature_importance.csv", index=False)

    write_json(
        output / "run.json",
        dict(
            status="complete",
            train=train_info,
            threshold=threshold,
            threshold_fpr_target=FPR_LIMIT,
            model_sha256=digest(model_path),
            validation_unseen_attack_types=sorted(
                {r["attack_type"] for r in counts if r["partition"] == "validation"} - set(train_categories)
            ),
            test_unseen_attack_types=sorted(set(meta.attack_type) - set(train_categories)),
            elapsed_seconds=time.perf_counter() - start,
            saved_model_roundtrip_verified=True,
            protocol_sha256=digest(output / "protocol.json"),
        ),
    )

    print(pd.DataFrame(summaries).to_string(index=False), flush=True)
    print(f"Saved model: {model_path}\nResults: {output}", flush=True)


if __name__ == "__main__":
    main()
