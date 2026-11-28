"""Prepare a CSE-CIC-IDS2018 development split covering every capture; no model fitting.

Run: python -B -m src.preparation.prepare_cicids2018_development
Mirrors src.preparation.prepare_cicids2017_development. This export has no timestamps or
flow IDs, so contiguous blocks of source rows stand in for one-minute blocks
and only feature-fingerprint overlap can be purged.
"""

import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd

from src.preparation.clean_cicids2017 import ROOT, digest
from src.training.train_cicids2017 import fingerprints, write_json

# Paths to cleaned source data and development split targets
DATA = ROOT / "datasets/cicids2018_cleaned"
OUTPUT = ROOT / "datasets/cicids2018_development"

# Contiguous source rows per assignment block (about one minute of traffic at
# typical CIC capture rates) and the fraction of blocks sent to validation
BLOCK_ROWS = 1000
VALIDATION_MODULUS = 5

# Classes with at least this many cleaned rows must appear in both partitions
REQUIRED_ROWS = 1000


def main() -> None:
    """Generate row-blocked, leakage-purged development split assignments."""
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
            f"SHA256 of seed 42, capture filename and block of {BLOCK_ROWS} contiguous source rows; "
            f"first 8 digest bytes modulo {VALIDATION_MODULUS} == 0 selects validation"
        ),
        block_rationale=(
            "No timestamps exist in this export. Source row order appears chronological "
            "(labels occur in contiguous runs), so row blocks approximate time blocks."
        ),
        overlap="Purge validation rows with feature fingerprints present in training",
        metadata_predictors=False,
        external_evaluation="CIC-IDS2017 is a separate dataset with 77 shared feature names",
        limitations=[
            "All CSE-CIC-IDS2018 data was examined during cleanup; this is not an unseen final holdout.",
            "Hosts and attack campaigns can occur in both development partitions.",
            "Row order is assumed, not verified, to be chronological; neighbouring blocks may share sessions.",
            "No flow IDs exist, so only identical feature vectors can be purged; correlated flows may remain.",
            "Purging changes the validation distribution; all excluded counts are reported.",
            "Original labeling/extraction issues remain, notably conflicting infiltration labels.",
        ],
    )
    write_json(OUTPUT / "protocol.json", protocol)

    # 3. Read cleaned files and generate deterministic block assignments
    pieces = []
    feature_hashes = []

    for entry in manifest["files"]:
        path = DATA / entry["output_file"]
        if digest(path) != entry["output_sha256"]:
            raise ValueError(f"Input hash mismatch: {path}")

        print("Preparing", entry["source_file"], flush=True)
        frame = pd.read_parquet(path, columns=features + ["source_row", "attack_type"])
        if len(frame) != entry["output_rows"]:
            raise ValueError("Manifest row count mismatch")

        blocks = (frame.source_row.to_numpy() - 1) // BLOCK_ROWS
        unique = np.unique(blocks)

        # Deterministic pseudo-random partition assignment using SHA-256 hash
        assignments = {
            int(b): int.from_bytes(
                hashlib.sha256(("42\0" + entry["source_file"] + "\0" + str(b)).encode()).digest()[:8],
                "big",
            ) % VALIDATION_MODULUS == 0
            for b in unique
        }

        pieces.append(
            pd.DataFrame(
                dict(
                    source_file=entry["source_file"],
                    source_row=frame.source_row.to_numpy(),
                    attack_type=frame.attack_type.to_numpy(),
                    block=blocks,
                    candidate_validation=pd.Series(blocks).map(assignments).to_numpy(dtype=bool),
                )
            )
        )

        # Compute float32 canonical feature fingerprints
        for start in range(0, len(frame), 100000):
            feature_hashes.append(
                fingerprints(frame[features].iloc[start:start + 100000].to_numpy(dtype=np.float32))
            )
        del frame

    # 4. Concatenate ledger and detect data leakage across partitions
    ledger = pd.concat(pieces, ignore_index=True)
    fh = np.concatenate(feature_hashes)

    validation = ledger.candidate_validation.to_numpy(dtype=bool)
    overlap_features = np.zeros(len(ledger), dtype=bool)

    # Flag validation records that share identical feature fingerprints with training records
    overlap_features[validation] = np.isin(fh[validation], np.unique(fh[~validation]))
    purged = overlap_features

    # 5. Assign final partitions: 'train', 'development_validation', or 'purged'
    ledger["partition"] = np.where(
        ~validation,
        "train",
        np.where(purged, "purged", "development_validation"),
    )
    ledger["feature_overlap"] = overlap_features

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
        .reindex(columns=["train", "development_validation", "purged"], fill_value=0)
    )

    # Assert adequate representation for every class large enough to split
    required = [a for a, n in manifest["labels"].items() if n >= REQUIRED_ROWS]
    for attack in required:
        for partition in ["train", "development_validation"]:
            if coverage.loc[attack, partition] == 0:
                raise ValueError(f"Insufficient development coverage for {attack} in {partition}")
    missing_validation = sorted(coverage.index[coverage.development_validation.eq(0)])

    # Strict check: ensure zero overlap between training and retained validation
    retained_validation = validation & ~purged
    if np.intersect1d(fh[~validation], fh[retained_validation]).size:
        raise ValueError("Retained validation overlaps training")

    # 6. Save partition assignment files and summaries
    ledger.to_csv(
        OUTPUT / "assignments.csv.gz",
        index=False,
        compression={"method": "gzip", "compresslevel": 1, "mtime": 0},
    )
    counts.to_csv(OUTPUT / "capture_counts.csv", index=False)
    coverage.to_csv(OUTPUT / "class_counts.csv")

    protocol["status"] = "complete"
    write_json(OUTPUT / "protocol.json", protocol)

    write_json(
        OUTPUT / "manifest.json",
        dict(
            status="complete",
            source_manifest_sha256=protocol["source_manifest_sha256"],
            protocol_sha256=digest(OUTPUT / "protocol.json"),
            assignments_sha256=digest(OUTPUT / "assignments.csv.gz"),
            features=features,
            partition_counts=ledger.partition.value_counts().to_dict(),
            missing_validation_classes=missing_validation,
            cross_partition_feature_overlap=0,
            external_evaluation="not performed",
            models_trained=0,
        ),
    )

    print(coverage.to_string(), flush=True)
    print("Saved development split:", OUTPUT, flush=True)


if __name__ == "__main__":
    main()
