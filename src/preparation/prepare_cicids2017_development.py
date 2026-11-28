"""Prepare a development-only split including Friday attacks; no model fitting.

All CIC-IDS2017 captures have already informed development. Validation here is
an internal development estimate, not a fresh final or external evaluation.
"""

import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd

from src.preparation.clean_cicids2017 import ROOT, digest
from src.training.train_cicids2017 import fingerprints, write_json

# Paths to cleaned source data and development split targets
DATA = ROOT / "datasets/cicids2017_cleaned"
OUTPUT = ROOT / "datasets/cicids2017_development"


def main() -> None:
    """Generate time-blocked, leakage-purged development split assignments."""
    # 1. Verify existence and completion of cleaned source data manifest
    manifest_path = DATA / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest["status"] != "complete":
        raise ValueError("Cleanup must be complete")

    # Guard against accidental overwrite of existing experiments
    if OUTPUT.exists() and any(p.name != "README.md" for p in OUTPUT.iterdir()):
        raise FileExistsError(f"Refusing to overwrite {OUTPUT}")
    OUTPUT.mkdir(parents=True, exist_ok=True)

    features = manifest["candidate_feature_columns"]

    # 2. Record formal development protocol metadata
    protocol = dict(
        status="preparing",
        purpose="development only",
        source_manifest_sha256=digest(manifest_path),
        script_sha256=digest(Path(__file__)),
        assignment=(
            "SHA256 of seed 42, capture filename and one-minute timestamp block; "
            "first 8 digest bytes modulo 5 == 0 selects validation"
        ),
        design_revision=(
            "Five-minute blocks left no retained validation DDoS rows; "
            "changed to one-minute blocks before any fitting or scoring."
        ),
        overlap=(
            "Purge validation rows with feature fingerprints or "
            "capture-scoped flow IDs present in training"
        ),
        metadata_predictors=False,
        external_evaluation="pending separate captures; CIC-IDS2018 not present",
        limitations=[
            "All CIC-IDS2017 data was previously examined; this is not an unseen final holdout.",
            "Hosts and attack campaigns can occur in both development partitions.",
            "Blocks use source timestamps as recorded, with day-first parsing and no inferred timezone or AM/PM repair.",
            "Long flows may span blocks; identical flow IDs are purged, but broader temporal dependence may remain.",
            "Purging changes the validation distribution; all excluded counts are reported.",
            "Original labeling/extraction issues remain.",
        ],
    )
    write_json(OUTPUT / "protocol.json", protocol)

    # 3. Stream through cleaned files and generate deterministic block assignments
    pieces = []
    feature_hashes = []
    flow_hashes = []

    for entry in manifest["files"]:
        path = DATA / entry["output_file"]
        if digest(path) != entry["output_sha256"]:
            raise ValueError(f"Input hash mismatch: {path}")

        print("Preparing", entry["source_file"], flush=True)
        count = 0

        # Read only required columns in chunks
        for chunk in pd.read_csv(
            path,
            chunksize=100000,
            usecols=features + ["source_row", "attack_type", "timestamp", "flow_id"],
        ):
            # Parse mixed-format timestamps with day-first ordering
            timestamps = pd.to_datetime(
                chunk.timestamp,
                dayfirst=True,
                format="mixed",
                errors="raise",
            )
            if timestamps.isna().any() or chunk.flow_id.isna().any():
                raise ValueError("Missing grouping metadata")

            # Floor timestamps to 1-minute blocks
            blocks = timestamps.dt.floor("min").astype(str)
            unique = blocks.unique()

            # Deterministic pseudo-random partition assignment using SHA-256 hash
            assignments = {
                b: int.from_bytes(
                    hashlib.sha256(
                        ("42\0" + entry["source_file"] + "\0" + b).encode()
                    ).digest()[:8],
                    "big",
                ) % 5 == 0
                for b in unique
            }

            pieces.append(
                pd.DataFrame(
                    dict(
                        source_file=entry["source_file"],
                        source_row=chunk.source_row.to_numpy(),
                        attack_type=chunk.attack_type.to_numpy(),
                        block=blocks.to_numpy(),
                        candidate_validation=blocks.map(assignments).to_numpy(),
                    )
                )
            )

            # Compute float32 canonical feature fingerprints
            feature_hashes.append(
                fingerprints(chunk[features].to_numpy(dtype=np.float32))
            )

            # Compute capture-scoped flow ID hashes
            flow_hashes.append(
                np.array(
                    [
                        hashlib.sha256((entry["source_file"] + "\0" + str(f)).encode()).digest()
                        for f in chunk.flow_id
                    ],
                    dtype="S32",
                )
            )
            count += len(chunk)

        if count != entry["output_rows"]:
            raise ValueError("Manifest row count mismatch")

    # 4. Concatenate ledger and detect data leakage across partitions
    ledger = pd.concat(pieces, ignore_index=True)
    fh = np.concatenate(feature_hashes)
    ih = np.concatenate(flow_hashes)

    validation = ledger.candidate_validation.to_numpy(dtype=bool)
    overlap_features = np.zeros(len(ledger), dtype=bool)
    overlap_ids = np.zeros(len(ledger), dtype=bool)

    # Flag validation records that share identical feature fingerprints or flow IDs with training records
    overlap_features[validation] = np.isin(fh[validation], np.unique(fh[~validation]))
    overlap_ids[validation] = np.isin(ih[validation], np.unique(ih[~validation]))
    purged = overlap_features | overlap_ids

    # 5. Assign final partitions: 'train', 'development_validation', or 'purged'
    ledger["partition"] = np.where(
        ~validation,
        "train",
        np.where(purged, "purged", "development_validation"),
    )
    ledger["feature_overlap"] = overlap_features
    ledger["flow_id_overlap"] = overlap_ids

    counts = (
        ledger.groupby(["source_file", "attack_type", "partition"])
        .size()
        .rename("rows")
        .reset_index()
    )
    coverage = (
        ledger.groupby(["attack_type", "partition"])
        .size()
        .unstack(fill_value=0)
    )

    # Assert adequate representation for key attack types
    for attack in ["bot", "port_scan", "ddos", "benign"]:
        for partition in ["train", "development_validation"]:
            if coverage.loc[attack, partition] == 0:
                raise ValueError(
                    f"Insufficient development coverage for {attack} in {partition}"
                )

    # Strict check: ensure zero overlap between training and retained validation
    retained_validation = validation & ~purged
    if (
        np.intersect1d(fh[~validation], fh[retained_validation]).size
        or np.intersect1d(ih[~validation], ih[retained_validation]).size
    ):
        raise ValueError("Retained validation overlaps training")

    # 6. Save partition assignment files and summaries
    ledger.to_csv(
        OUTPUT / "assignments.csv.gz",
        index=False,
        compression={"method": "gzip", "compresslevel": 1, "mtime": 0},
    )
    counts.to_csv(OUTPUT / "capture_counts.csv", index=False)
    coverage.to_csv(OUTPUT / "class_counts.csv")

    write_json(
        OUTPUT / "manifest.json",
        dict(
            status="complete",
            source_manifest_sha256=protocol["source_manifest_sha256"],
            protocol_sha256=digest(OUTPUT / "protocol.json"),
            assignments_sha256=digest(OUTPUT / "assignments.csv.gz"),
            features=features,
            partition_counts=ledger.partition.value_counts().to_dict(),
            cross_partition_feature_overlap=0,
            cross_partition_capture_flow_id_overlap=0,
            external_evaluation="not available",
            models_trained=0,
        ),
    )

    print(coverage.to_string(), flush=True)
    print("Saved development split:", OUTPUT, flush=True)


if __name__ == "__main__":
    main()
