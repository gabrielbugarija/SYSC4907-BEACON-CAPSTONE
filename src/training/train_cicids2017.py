"""Fit a class-weighted forest with a fixed capture-day evaluation protocol.

python -B -m src.training.train_cicids2017
Inputs must be produced by src.preparation.clean_cicids2017. Existing models are untouched.
"""

import argparse
from collections import Counter
import gc
import hashlib
import json
from pathlib import Path
import platform
import time
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import average_precision_score, confusion_matrix, roc_curve
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder

from src.preparation.clean_cicids2017 import FILES, METADATA, ROOT, digest

# Days assigned to each protocol evaluation partition
DAYS = {
    "train": ["monday", "tuesday", "wednesday"],
    "validation": ["thursday"],
    "test": ["friday"],
}

# Maximum tolerable False Positive Rate on validation for threshold tuning
FPR_LIMIT = 0.01

# Processing batch size for chunked streaming and scoring
BATCH = 100000


def write_json(path: Path, value: Any) -> None:
    """Serialize an object to JSON with 2-space indentation and NaN disallowance.

    Args:
        path (Path): Destination file path.
        value (Any): Serializable object.
    """
    path.write_text(json.dumps(value, indent=2, allow_nan=False), encoding="utf-8")


def fingerprints(values: np.ndarray) -> np.ndarray:
    """Compute SHA-256 of canonical float32 model inputs, excluding labels and identifiers.

    Canonicalizes negative zero (-0.0 -> 0.0) and NaNs before hashing row bytes
    to ensure deterministic fingerprinting across machines.

    Args:
        values (np.ndarray): 2D float array of feature values.

    Returns:
        np.ndarray: 1D array of 32-byte SHA-256 binary digests (dtype='S32').
    """
    canonical = np.array(values, dtype="<f4", order="C", copy=True)
    canonical[np.isnan(canonical)] = np.nan
    canonical[canonical == 0] = 0.0  # canonicalize negative zero
    return np.array([hashlib.sha256(row.tobytes()).digest() for row in canonical], dtype="S32")


def threshold_at_fpr(
    labels: np.ndarray,
    scores: np.ndarray,
    limit: float = FPR_LIMIT,
) -> float:
    """Select decision threshold that maximizes recall subject to empirical FPR <= limit.

    Ties in recall are broken by lower FPR, followed by higher decision threshold.

    Args:
        labels (np.ndarray): Ground-truth binary labels (0 or 1).
        scores (np.ndarray): Continuous predicted anomaly scores / probabilities.
        limit (float): Upper bound on acceptable false positive rate. Defaults to 0.01.

    Returns:
        float: Chosen decision threshold.

    Raises:
        ValueError: If labels do not contain both classes or scores contain NaNs/infinities.
    """
    if set(np.unique(labels)) != {0, 1} or not np.isfinite(scores).all():
        raise ValueError("Threshold selection requires both classes and finite scores")

    fpr, recall, thresholds = roc_curve(labels, scores, drop_intermediate=False)
    thresholds[0] = np.nextafter(scores.max(), np.inf)

    # Filter candidate thresholds satisfying the FPR budget
    eligible = np.flatnonzero(fpr <= limit)
    best = max(eligible, key=lambda i: (recall[i], -fpr[i], thresholds[i]))
    return float(thresholds[best])


def metrics(
    labels: np.ndarray,
    predictions: np.ndarray,
    scores: np.ndarray,
) -> Dict[str, Any]:
    """Compute comprehensive classification performance metrics.

    Calculates:
        - Confusion matrix counts (TN, FP, FN, TP)
        - Recall (True Positive Rate)
        - Precision (Positive Predictive Value)
        - F1-Score
        - False Positive Rate (FPR)
        - PR-AUC (Average Precision)

    Args:
        labels (np.ndarray): Binary target labels.
        predictions (np.ndarray): Binary model predictions (0 or 1).
        scores (np.ndarray): Predicted probability scores.

    Returns:
        Dict[str, Any]: Dictionary of metric names and numeric values.
    """
    tn, fp, fn, tp = confusion_matrix(labels, predictions, labels=[0, 1]).ravel()
    return dict(
        tn=int(tn),
        fp=int(fp),
        fn=int(fn),
        tp=int(tp),
        recall=float(tp / (tp + fn)) if tp + fn else None,
        precision=float(tp / (tp + fp)) if tp + fp else 0.0,
        f1=float(2 * tp / (2 * tp + fp + fn)) if 2 * tp + fp + fn else 0.0,
        false_positive_rate=float(fp / (fp + tn)) if fp + tn else None,
        average_precision=(
            float(average_precision_score(labels, scores))
            if len(np.unique(labels)) == 2
            else None
        ),
    )


def build_model(features: List[str]) -> Pipeline:
    """Construct the scikit-learn preprocessing and random forest training pipeline.

    Applies:
        - Median imputation for continuous numerical features.
        - Constant imputation (-1 sentinel) and One-Hot Encoding for categorical 'protocol'.
        - Balanced Random Forest Classifier (200 trees).

    Args:
        features (List[str]): List of candidate feature column names.

    Returns:
        Pipeline: Untrained scikit-learn pipeline object.

    Raises:
        ValueError: If metadata columns are present in predictors or 'protocol' is missing.
    """
    numeric = [c for c in features if c != "protocol"]
    if set(features) & set(METADATA) or "protocol" not in features:
        raise ValueError("Invalid predictor contract")

    preprocessing = ColumnTransformer([
        (
            "numeric",
            SimpleImputer(strategy="median", keep_empty_features=True),
            numeric,
        ),
        (
            "protocol",
            Pipeline([
                (
                    "imputer",
                    SimpleImputer(strategy="constant", fill_value=-1, keep_empty_features=True),
                ),
                (
                    "encoder",
                    OneHotEncoder(
                        handle_unknown="ignore",
                        sparse_output=False,
                        dtype=np.float32,
                    ),
                ),
            ]),
            ["protocol"],
        ),
    ])

    return Pipeline([
        ("preprocessor", preprocessing),
        (
            "classifier",
            RandomForestClassifier(
                n_estimators=200,
                class_weight="balanced",
                random_state=42,
                n_jobs=2,
                verbose=1,
            ),
        ),
    ])


def load_partition(
    root: Path,
    manifest: Dict[str, Any],
    split: str,
) -> Tuple[np.ndarray, np.ndarray, np.ndarray, pd.DataFrame]:
    """Load and concatenate all capture files allocated to a partition split.

    Streams chunked CSVs into pre-allocated numpy arrays, checks label integrity,
    verifies nonnegative finite predictors, and computes feature fingerprints.

    Args:
        root (Path): Root directory containing cleaned gzipped CSV files.
        manifest (Dict[str, Any]): Loaded manifest dictionary from clean_cicids2017.
        split (str): Name of partition split ('train', 'validation', or 'test').

    Returns:
        Tuple[np.ndarray, np.ndarray, np.ndarray, pd.DataFrame]:
            - values: 2D float32 array of feature values.
            - labels: 1D uint8 array of binary labels.
            - hashes: 1D S32 array of row feature fingerprints.
            - metadata: DataFrame containing source_file, source_row, and attack_type.

    Raises:
        ValueError: If hashes mismatch, labels are invalid, or row counts differ from manifest.
    """
    entries = [
        e for e in manifest["files"]
        if e["source_file"].split("-")[0].lower() in DAYS[split]
    ]
    features = manifest["candidate_feature_columns"]
    size = sum(e["output_rows"] for e in entries)

    # Pre-allocate numpy arrays to avoid memory fragmentation
    values = np.empty((size, len(features)), dtype=np.float32)
    labels = np.empty(size, dtype=np.uint8)
    hashes = np.empty(size, dtype="S32")
    metadata = []
    offset = 0

    for entry in entries:
        path = root / entry["output_file"]
        if digest(path) != entry["output_sha256"]:
            raise ValueError(f"Cleaned file hash mismatch: {path}")

        count = 0
        label_counts = Counter()
        print(f"Loading {split}: {entry['source_file']}", flush=True)

        for chunk in pd.read_csv(
            path,
            usecols=features + ["label", "attack_type", "source_row"],
            chunksize=BATCH,
        ):
            if (
                not chunk.label.isin([0, 1]).all()
                or not chunk.label.eq(chunk.attack_type.ne("benign").astype(int)).all()
            ):
                raise ValueError("Invalid binary labels")

            block = chunk[features].to_numpy(dtype=np.float32)
            if np.isinf(block).any() or (block < 0).any():
                raise ValueError("Expected cleaned nonnegative numeric features or missing values")

            stop = offset + len(chunk)
            if stop > size:
                raise ValueError("More rows than declared by manifest")

            values[offset:stop] = block
            labels[offset:stop] = chunk.label.to_numpy(dtype=np.uint8)
            hashes[offset:stop] = fingerprints(block)

            metadata.append(
                pd.DataFrame({
                    "source_file": entry["source_file"],
                    "source_row": chunk.source_row.to_numpy(dtype=np.uint32),
                    "attack_type": chunk.attack_type.to_numpy(),
                })
            )

            label_counts.update(chunk.attack_type)
            count += len(chunk)
            offset = stop

        if count != entry["output_rows"] or dict(label_counts) != entry["labels"]:
            raise ValueError("Manifest row counts or labels do not match")

    if offset != size:
        raise ValueError("Incomplete partition")

    return values, labels, hashes, pd.concat(metadata, ignore_index=True)


def record_partition(
    output: Path,
    name: str,
    meta: pd.DataFrame,
    hashes: np.ndarray,
    earlier: Optional[np.ndarray],
    ledger_first: bool,
    counts: List[Dict[str, Any]],
) -> Tuple[np.ndarray, bool]:
    """Record partition assignments and purge records overlapping earlier partitions.

    Appends record details to split_assignments.csv.gz and tracks retained vs purged counts.

    Args:
        output (Path): Target results directory.
        name (str): Partition split name ('train', 'validation', or 'test').
        meta (pd.DataFrame): Partition metadata DataFrame.
        hashes (np.ndarray): Feature fingerprint hashes for the partition.
        earlier (Optional[np.ndarray]): Set of unique feature fingerprints from earlier splits.
        ledger_first (bool): Whether this is the first write to the split ledger CSV.
        counts (List[Dict[str, Any]]): Mutable list collecting per-attack row counts.

    Returns:
        Tuple[np.ndarray, bool]: Boolean mask of retained rows, and updated ledger_first flag.

    Raises:
        ValueError: If zero rows remain after purging.
    """
    keep = ~np.isin(hashes, earlier) if earlier is not None else np.ones(len(hashes), dtype=bool)
    if not keep.any():
        raise ValueError(f"No evaluable rows in {name}")

    # Stream assignments to gzipped CSV in batches
    for start in range(0, len(meta), BATCH):
        batch = meta.iloc[start:start + BATCH].copy()
        batch["partition"] = name
        batch["retained"] = keep[start:start + BATCH]
        batch["reason"] = np.where(
            batch.retained,
            "retained",
            "feature_fingerprint_in_earlier_partition",
        )
        batch.to_csv(
            output / "split_assignments.csv.gz",
            mode="w" if ledger_first else "a",
            index=False,
            header=ledger_first,
            compression={"method": "gzip", "compresslevel": 1, "mtime": 0},
        )
        ledger_first = False

    # Collect per-source-file and per-attack-type statistics
    for source_file in meta.source_file.unique():
        for attack in sorted(meta.loc[meta.source_file.eq(source_file), "attack_type"].unique()):
            mask = meta.source_file.eq(source_file).to_numpy() & meta.attack_type.eq(attack).to_numpy()
            counts.append(
                dict(
                    partition=name,
                    source_file=source_file,
                    attack_type=attack,
                    input_rows=int(mask.sum()),
                    retained_rows=int((mask & keep).sum()),
                    purged_rows=int((mask & ~keep).sum()),
                )
            )

    return keep, ledger_first


def score_batches(
    model: Pipeline,
    values: np.ndarray,
    features: List[str],
) -> np.ndarray:
    """Generate predicted probabilities across batches to avoid memory overflow.

    Args:
        model (Pipeline): Trained scikit-learn model pipeline.
        values (np.ndarray): 2D float32 feature array.
        features (List[str]): List of column names corresponding to values.

    Returns:
        np.ndarray: 1D array of predicted positive-class probabilities.

    Raises:
        ValueError: If any predicted probability is NaN or infinite.
    """
    probabilities = np.empty(len(values), dtype=np.float64)
    for start in range(0, len(values), BATCH):
        batch = pd.DataFrame(values[start:start + BATCH], columns=features)
        probabilities[start:start + len(batch)] = model.predict_proba(batch)[:, 1]

    if not np.isfinite(probabilities).all():
        raise ValueError("Nonfinite model scores")

    return probabilities


def record_evaluation(
    output: Path,
    split: str,
    meta: pd.DataFrame,
    labels: np.ndarray,
    scores: np.ndarray,
    threshold: float,
    summaries: List[Dict[str, Any]],
    per_attack: List[Dict[str, Any]],
    per_capture: List[Dict[str, Any]],
) -> None:
    """Evaluate predictions under default (0.5) and tuned thresholds, and save metrics.

    Args:
        output (Path): Results output directory.
        split (str): Name of partition evaluated ('validation' or 'test').
        meta (pd.DataFrame): Metadata for evaluated rows.
        labels (np.ndarray): Binary ground truth labels.
        scores (np.ndarray): Predicted continuous anomaly probabilities.
        threshold (float): Selected classification threshold from validation.
        summaries (List[Dict[str, Any]]): Collector for overall split summaries.
        per_attack (List[Dict[str, Any]]): Collector for per-attack metrics.
        per_capture (List[Dict[str, Any]]): Collector for per-capture file metrics.
    """
    predictions = {
        "default": scores > 0.5,
        "validation_selected": scores >= threshold,
    }

    recorded = meta.copy()
    recorded["label"] = labels
    recorded["score"] = scores

    for policy, pred in predictions.items():
        recorded[policy + "_prediction"] = pred.astype(np.uint8)

        # Overall partition summary
        summaries.append(
            dict(
                split=split,
                policy=policy,
                threshold=0.5 if policy == "default" else threshold,
                **metrics(labels, pred, scores),
            )
        )

        # Performance breakdown per individual attack type
        for attack in sorted(meta.attack_type.unique()):
            mask = meta.attack_type.eq(attack).to_numpy()
            per_attack.append(
                dict(
                    split=split,
                    policy=policy,
                    attack_type=attack,
                    rows=int(mask.sum()),
                    **metrics(labels[mask], pred[mask], scores[mask]),
                )
            )

        # Performance breakdown per capture file
        for capture in meta.source_file.unique():
            mask = meta.source_file.eq(capture).to_numpy()
            per_capture.append(
                dict(
                    split=split,
                    policy=policy,
                    source_file=capture,
                    **metrics(labels[mask], pred[mask], scores[mask]),
                )
            )

    # Persist fine-grained predictions to disk
    recorded.to_csv(
        output / f"{split}_predictions.csv.gz",
        index=False,
        compression={"method": "gzip", "compresslevel": 1, "mtime": 0},
    )


def main() -> None:
    """Execute the capture-day training, threshold-tuning, and test evaluation workflow."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--data",
        type=Path,
        default=ROOT / "datasets/cicids2017_cleaned",
        help="Path to cleaned dataset directory.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "results/cicids2017",
        help="Path to results directory.",
    )
    parser.add_argument(
        "--model-output",
        type=Path,
        default=ROOT / "models/cicids2017",
        help="Path to directory for serializing trained models.",
    )
    args = parser.parse_args()

    root = args.data.resolve()
    output = args.output.resolve()
    model_output = args.model_output.resolve()

    manifest_path = root / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    if manifest["status"] != "complete" or {e["source_file"] for e in manifest["files"]} != set(FILES):
        raise ValueError("Expected a complete original CIC-IDS2017 cleanup manifest")
    if len(manifest["files"]) != len(FILES):
        raise ValueError("Duplicate manifest entries")

    features = manifest["candidate_feature_columns"]
    model = build_model(features)

    # Prevent accidental overwriting of completed experimental runs
    if output.exists() or model_output.exists():
        raise FileExistsError(
            "Choose fresh output directories; existing experiments will not be overwritten"
        )

    output.mkdir(parents=True)
    model_output.mkdir(parents=True)
    start = time.perf_counter()

    # Define comprehensive formal experiment protocol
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
        within_partition_duplicates="Retained: metrics are flow-weighted, not unique-pattern-weighted",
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
            "Held-out days include attack categories absent from training; this measures binary transfer.",
            "The same laboratory hosts may appear on different days; this is not a host-independent or external evaluation.",
            "Exact-input overlap is purged; near duplicates and correlated traffic may remain.",
            "Purging changes holdout composition; report retained and excluded counts per class.",
            "Validation scores select the threshold and are not an independent estimate for that selected policy.",
            "A 1% validation FPR target is not a guarantee on Friday or live traffic.",
            "Completed-flow features are unavailable at connection start.",
            "Previous Kaggle metrics cannot establish a before/after improvement on this different dataset.",
        ],
    )
    write_json(output / "protocol.json", protocol)

    counts: List[Dict[str, Any]] = []
    summaries: List[Dict[str, Any]] = []
    per_attack: List[Dict[str, Any]] = []
    per_capture: List[Dict[str, Any]] = []

    # ---------------------------------------------------------
    # Phase 1: Train Partition (Monday, Tuesday, Wednesday)
    # ---------------------------------------------------------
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
    model.fit(pd.DataFrame(values, columns=features), labels)
    if list(model.classes_) != [0, 1]:
        raise ValueError("Unexpected model class order")

    del values, labels
    gc.collect()

    # ---------------------------------------------------------
    # Phase 2: Validation Partition (Thursday) - Threshold Tuning
    # ---------------------------------------------------------
    print("Training complete; selecting threshold on Thursday only", flush=True)
    values, labels, hashes, meta = load_partition(root, manifest, "validation")
    keep, ledger_first = record_partition(output, "validation", meta, hashes, seen, ledger_first, counts)

    all_validation_hashes = np.unique(hashes)
    seen = np.union1d(seen, all_validation_hashes)
    values, labels, meta = values[keep], labels[keep], meta.loc[keep].reset_index(drop=True)

    del hashes, all_validation_hashes, keep

    scores = score_batches(model, values, features)
    threshold = threshold_at_fpr(labels, scores)
    record_evaluation(output, "validation", meta, labels, scores, threshold, summaries, per_attack, per_capture)

    # Bundle and serialize trained model artifact
    bundle = dict(
        model=model,
        threshold=threshold,
        features=features,
        decision_rule="score >= threshold",
        input_contract="Cleaned CIC-IDS2017 completed-flow features; no raw-event adapter",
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

    # ---------------------------------------------------------
    # Phase 3: Test Partition (Friday) - Single Evaluation Run
    # ---------------------------------------------------------
    print(f"Frozen threshold: {threshold:.8g}; evaluating Friday once", flush=True)
    values, labels, hashes, meta = load_partition(root, manifest, "test")
    keep, _ = record_partition(output, "test", meta, hashes, seen, ledger_first, counts)
    values, labels, meta = values[keep], labels[keep], meta.loc[keep].reset_index(drop=True)

    scores = score_batches(model, values, features)
    record_evaluation(output, "test", meta, labels, scores, threshold, summaries, per_attack, per_capture)

    # ---------------------------------------------------------
    # Phase 4: Summaries and Feature Importances
    # ---------------------------------------------------------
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
                {r["attack_type"] for r in counts if r["partition"] == "validation"}
                - set(train_categories)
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
