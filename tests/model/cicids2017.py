"""Read the frozen CIC-IDS2017 development-validation flows."""

import json

import pandas as pd

from src.clean_cicids2017 import ROOT
from .model_inputs import model_features, verify_file


CLEANED = ROOT / "datasets/cicids2017_cleaned"
SPLITS = ROOT / "datasets/cicids2017_development"
PARTITION = "development_validation"


def validation_batches(bundle, run):
    """Yield validated feature batches and metadata for the frozen validation split."""
    split_path = SPLITS / "manifest.json"
    verify_file(split_path, bundle["split_manifest_sha256"])
    split = json.loads(split_path.read_text(encoding="utf-8"))
    clean_path = CLEANED / "manifest.json"
    verify_file(clean_path, split["source_manifest_sha256"])
    cleaned = json.loads(clean_path.read_text(encoding="utf-8"))

    if split["status"] != "complete" or cleaned["status"] != "complete":
        raise ValueError("Dataset preparation is incomplete")
    features = bundle["features"]
    if features != split["features"]:
        raise ValueError("Split features differ from the model bundle")
    if split["partition_counts"][PARTITION] != run["validation_rows"]:
        raise ValueError("Validation count differs between the split and recorded run")
    ledger = SPLITS / "assignments.csv.gz"
    verify_file(ledger, split["assignments_sha256"])
    selected = []
    for chunk in pd.read_csv(
        ledger,
        usecols=["source_file", "source_row", "partition"],
        chunksize=100_000,
    ):
        selected.append(chunk.loc[chunk.partition.eq(PARTITION), ["source_file", "source_row"]])
    records = pd.concat(selected, ignore_index=True)
    expected = split["partition_counts"][PARTITION]
    if len(records) != expected or records.duplicated().any():
        raise ValueError("Invalid development-validation membership")

    metadata = ["source_row", "label", "attack_type"]
    total = 0
    for entry in cleaned["files"]:
        source = entry["source_file"]
        path = CLEANED / entry["output_file"]
        verify_file(path, entry["output_sha256"])
        pending = set(records.loc[records.source_file.eq(source), "source_row"])
        for chunk in pd.read_csv(
            path,
            chunksize=50_000,
            usecols=features + metadata,
        ):
            batch = chunk.loc[chunk.source_row.isin(pending)]
            if batch.empty:
                continue
            if batch.source_row.duplicated().any():
                raise ValueError(f"Duplicate validation row in {source}")
            pending.difference_update(batch.source_row)
            total += len(batch)
            inputs = model_features(batch.drop(columns=metadata), features)
            yield inputs, batch[metadata].assign(source_file=source)
        if pending:
            raise ValueError(f"Missing {len(pending)} validation rows in {source}")
    if total != expected:
        raise ValueError(f"Expected {expected} validation rows, found {total}")
