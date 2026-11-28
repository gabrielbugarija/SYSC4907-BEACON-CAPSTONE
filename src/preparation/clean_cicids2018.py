"""Clean the CSE-CIC-IDS2018 parquet export without altering it.

Run: python -B -m src.preparation.clean_cicids2018
This is structural cleanup, not a correction of the publisher's ground truth.

The input is the pre-processed parquet redistribution (ten capture-day files,
77 flow features plus Label). Its redistributor already removed flow IDs, IP
addresses, ports, timestamps, infinite/missing values and exact duplicate rows,
so those steps of the CIC-IDS2017 cleanup have nothing left to act on here.
Feature columns are renamed to the CIC-IDS2017 cleaned names so the shared
features line up across the two datasets.
"""

import argparse
from collections import Counter
from datetime import date
import json
from pathlib import Path
import time
from typing import Any, Dict

import numpy as np
import pandas as pd
import pyarrow
import pyarrow.parquet as pq

from src.preparation.clean_cicids2017 import ROOT, column_name, digest

# Expected original parquet files, in capture order, with their capture dates
FILES = {
    "Bruteforce-Wednesday-14-02-2018_TrafficForML_CICFlowMeter.parquet": "2018-02-14",
    "DoS1-Thursday-15-02-2018_TrafficForML_CICFlowMeter.parquet": "2018-02-15",
    "DoS2-Friday-16-02-2018_TrafficForML_CICFlowMeter.parquet": "2018-02-16",
    "DDoS1-Tuesday-20-02-2018_TrafficForML_CICFlowMeter.parquet": "2018-02-20",
    "DDoS2-Wednesday-21-02-2018_TrafficForML_CICFlowMeter.parquet": "2018-02-21",
    "Web1-Thursday-22-02-2018_TrafficForML_CICFlowMeter.parquet": "2018-02-22",
    "Web2-Friday-23-02-2018_TrafficForML_CICFlowMeter.parquet": "2018-02-23",
    "Infil1-Wednesday-28-02-2018_TrafficForML_CICFlowMeter.parquet": "2018-02-28",
    "Infil2-Thursday-01-03-2018_TrafficForML_CICFlowMeter.parquet": "2018-03-01",
    "Botnet-Friday-02-03-2018_TrafficForML_CICFlowMeter.parquet": "2018-03-02",
}

# Canonical mapping from dataset label strings to standardized snake_case attack names.
# Names shared with CIC-IDS2017 (benign, bot, dos_hulk, ...) use the same spelling.
LABELS = {
    "Benign": "benign",
    "Bot": "bot",
    "FTP-BruteForce": "ftp_brute_force",
    "SSH-Bruteforce": "ssh_brute_force",
    "DoS attacks-GoldenEye": "dos_goldeneye",
    "DoS attacks-Slowloris": "dos_slowloris",
    "DoS attacks-SlowHTTPTest": "dos_slowhttptest",
    "DoS attacks-Hulk": "dos_hulk",
    "DDoS attacks-LOIC-HTTP": "ddos_loic_http",
    "DDOS attack-HOIC": "ddos_hoic",
    "DDOS attack-LOIC-UDP": "ddos_loic_udp",
    "Brute Force -Web": "web_brute_force",
    "Brute Force -XSS": "web_xss",
    "SQL Injection": "web_sql_injection",
    "Infilteration": "infiltration",
}

# Source columns whose CIC-IDS2017 cleaned name differs from plain snake_case
RENAMES = {
    "Fwd Packets Length Total": "total_length_of_fwd_packets",
    "Bwd Packets Length Total": "total_length_of_bwd_packets",
    "Packet Length Min": "min_packet_length",
    "Packet Length Max": "max_packet_length",
    "Avg Packet Size": "average_packet_size",
    "Init Fwd Win Bytes": "init_win_bytes_forward",
    "Init Bwd Win Bytes": "init_win_bytes_backward",
    "Fwd Act Data Packets": "act_data_pkt_fwd",
    "Fwd Seg Size Min": "min_seg_size_forward",
}

# Window bytes columns where -1 acts as an unavailable sentinel
WINDOW_COLUMNS = {"Init Fwd Win Bytes", "Init Bwd Win Bytes"}

# Metadata columns preserved for tracking, debugging, and partitioning
METADATA = [
    "original_label",
    "attack_type",
    "label",
    "source_file",
    "source_row",
    "capture_day",
]

# GitHub rejects files over 100 MiB; keep a margin so outputs stay pushable
MAX_OUTPUT_BYTES = 95 * 1024 * 1024


def feature_name(name: str) -> str:
    """Return the CIC-IDS2017-compatible cleaned name for a source column."""
    return RENAMES.get(name, column_name(name))


def clean_frame(frame: pd.DataFrame, filename: str, counts: Dict[str, Any]) -> pd.DataFrame:
    """Clean one CSE-CIC-IDS2018 capture file.

    Performs:
        1. Validation of ground truth labels against the known dictionary.
        2. Numeric sanitization: converts infinite, negative, sentinel (-1),
           and out-of-range protocol values to NaN (missing).
        3. Column renaming to CIC-IDS2017 cleaned feature names.
        4. Attachment of metadata (source_file, source_row, capture_day, binary label).

    Args:
        frame (pd.DataFrame): Complete capture loaded from parquet.
        filename (str): Name of the source capture parquet file.
        counts (Dict[str, Any]): Mutable dictionary tracking row and error counters.

    Returns:
        pd.DataFrame: Sanitized capture.

    Raises:
        ValueError: If columns are missing or unrecognized labels are encountered.
    """
    counts["input_rows"] += len(frame)

    if "Label" not in frame.columns or "Protocol" not in frame.columns or WINDOW_COLUMNS - set(frame.columns):
        raise ValueError(f"Missing required columns in {filename}")

    # 1. Validate labels against defined mappings
    labels = frame["Label"].astype("string").str.strip()
    unknown = labels.isna() | ~labels.isin(LABELS)
    if unknown.any():
        raise ValueError(f"Unrecognized or missing labels: {labels[unknown].unique()!r}")

    # Identical feature vectors with different labels cannot both be learned correctly
    features = frame.drop(columns="Label")
    conflicting = features.duplicated(keep=False) & ~frame.duplicated(keep=False)
    counts["exact_duplicate_rows"] += int(frame.duplicated().sum())
    counts["conflicting_label_rows"] += int(conflicting.sum())

    # 2. Sanitize numeric fields (handle infinities, sentinels, ranges)
    cleaned = {}
    for column in features.columns:
        values = pd.to_numeric(features[column], errors="raise").astype("float64")
        key = feature_name(column)
        counts["original_missing"][key] += int(values.isna().sum())

        infinity = np.isinf(values)
        sentinel = values.eq(-1) if column in WINDOW_COLUMNS else pd.Series(False, index=values.index)
        negative = values.lt(0) & ~sentinel
        invalid_range = pd.Series(False, index=values.index)

        # IP Protocol numbers must be integers in [0, 255]
        if column == "Protocol":
            invalid_range = values.gt(255) | (
                values.notna() & np.isfinite(values) & values.mod(1).ne(0)
            )

        counts["infinite_to_missing"][key] += int(infinity.sum())
        counts["window_sentinel_to_missing"][key] += int(sentinel.sum())
        counts["negative_to_missing"][key] += int((negative & ~infinity).sum())
        counts["out_of_range_to_missing"][key] += int((invalid_range & ~infinity & ~negative).sum())

        # 3. Mask invalid values to NaN under the CIC-IDS2017-compatible name
        cleaned[key] = values.mask(infinity | sentinel | negative | invalid_range)
        counts["cleaned_missing"][key] += int(cleaned[key].isna().sum())

    if len(cleaned) != len(features.columns):
        raise ValueError("Column normalization caused a collision")

    out = pd.DataFrame(cleaned)

    # 4. Add standard classification and tracking metadata
    out["original_label"] = frame["Label"].astype(str).to_numpy()
    out["attack_type"] = labels.map(LABELS).to_numpy()
    out["label"] = out["attack_type"].ne("benign").astype("int8")
    out["source_file"] = filename

    # One-based row position in the source parquet file
    out["source_row"] = np.arange(1, len(out) + 1, dtype=np.int64)
    out["capture_day"] = FILES[filename]

    counts["labels"].update(out["attack_type"])
    counts["output_rows"] += len(out)
    return out


def main() -> None:
    """Execute the end-to-end dataset cleaning and manifest generation workflow."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--source",
        type=Path,
        default=ROOT / "datasets/CSE-CIC-IDS2018",
        help="Path to directory containing the original CSE-CIC-IDS2018 parquet files.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "datasets/cicids2018_cleaned",
        help="Target output directory for cleaned parquet files and manifest.",
    )
    args = parser.parse_args()

    source = args.source.resolve()
    output = args.output.resolve()

    # Validate that all expected capture files exist in source
    if set(p.name for p in source.glob("*.parquet")) != set(FILES):
        raise ValueError("Expected exactly the ten original CSE-CIC-IDS2018 parquet files")

    if output.exists():
        raise FileExistsError(f"Output already exists; choose a fresh --output directory: {output}")

    output.mkdir(parents=True)
    start = time.perf_counter()

    reports = []
    schema = None
    input_columns = None

    counter_names = [
        "original_missing",
        "infinite_to_missing",
        "window_sentinel_to_missing",
        "negative_to_missing",
        "out_of_range_to_missing",
        "cleaned_missing",
        "labels",
    ]

    for filename in FILES:
        path = source / filename
        before = digest(path)
        counts = {name: Counter() for name in counter_names}
        counts.update(input_rows=0, output_rows=0, exact_duplicate_rows=0, conflicting_label_rows=0)

        destination = output / filename
        partial = destination.with_name(destination.name + ".partial")

        print(f"Cleaning {filename}", flush=True)
        frame = pq.read_table(path).to_pandas()

        # Column names must match across files; numeric dtypes vary per file and are normalized
        if input_columns is None:
            input_columns = list(frame.columns)
        elif list(frame.columns) != input_columns:
            raise ValueError(f"Input schema changed: {filename}")

        cleaned = clean_frame(frame, filename, counts)
        del frame

        if schema is None:
            schema = list(cleaned.columns)
        elif list(cleaned.columns) != schema:
            raise ValueError("Output schema changed")

        cleaned.to_parquet(partial, engine="pyarrow", compression="zstd", compression_level=9, index=False)
        del cleaned

        # Assert source integrity was preserved during read
        if before != digest(path):
            raise ValueError(f"Source changed during cleanup: {filename}")
        if partial.stat().st_size > MAX_OUTPUT_BYTES:
            raise ValueError(f"Output exceeds the GitHub-safe size limit: {filename}")

        partial.replace(destination)

        reports.append(
            dict(
                source_file=filename,
                source_sha256=before,
                source_bytes=path.stat().st_size,
                capture_day=FILES[filename],
                output_file=destination.name,
                output_sha256=digest(destination),
                output_bytes=destination.stat().st_size,
                **{
                    k: {a: b for a, b in v.items() if b} if isinstance(v, Counter) else v
                    for k, v in counts.items()
                },
            )
        )
        print(
            f"  {counts['output_rows']:,} kept; "
            f"{counts['conflicting_label_rows']:,} rows share features with a differently labeled row",
            flush=True,
        )

    # Aggregate label counts across all captures
    total_labels = Counter()
    for report in reports:
        total_labels.update(report["labels"])

    candidates = [c for c in schema if c not in METADATA]

    # Record compatibility with the CIC-IDS2017 feature contract when it is available
    compatibility = None
    reference = ROOT / "datasets/cicids2017_cleaned/manifest.json"
    if reference.is_file():
        other = json.loads(reference.read_text(encoding="utf-8"))["candidate_feature_columns"]
        compatibility = dict(
            cicids2017_manifest_sha256=digest(reference),
            shared_feature_columns=[c for c in other if c in candidates],
            only_in_cicids2017=[c for c in other if c not in candidates],
            only_in_cicids2018=[c for c in candidates if c not in other],
        )

    manifest = dict(
        status="complete",
        source_directory=str(source),
        release=(
            "User-supplied CSE-CIC-IDS2018 pre-processed parquet redistribution "
            "(identifiers, timestamps, non-finite values and exact duplicates already removed upstream); "
            "not the original CSV release"
        ),
        format=dict(source="parquet", output="parquet (zstd)"),
        files=reports,
        total_input_rows=sum(r["input_rows"] for r in reports),
        total_output_rows=sum(r["output_rows"] for r in reports),
        conflicting_label_rows=sum(r["conflicting_label_rows"] for r in reports),
        labels=dict(total_labels),
        columns=schema,
        metadata_columns=METADATA,
        candidate_feature_columns=candidates,
        categorical_feature_columns=["protocol"],
        label_mapping=LABELS,
        column_mapping={c: feature_name(c) for c in input_columns if c != "Label"},
        cicids2017_compatibility=compatibility,
        script_sha256=digest(Path(__file__)),
        pandas=pd.__version__,
        numpy=np.__version__,
        pyarrow=pyarrow.__version__,
        elapsed_seconds=time.perf_counter() - start,
        policies=[
            "Original source files are unchanged.",
            "Unknown/missing labels cause failure.",
            "Infinite, negative, and invalid protocol values become missing; window -1 means unavailable.",
            "No imputation, scaling, fitting, resampling, or class balancing performed.",
            "Exact duplicate rows were removed upstream; rows sharing features but not labels are counted, not removed.",
            "No timestamps, IPs, ports or flow IDs exist in this export; destination_port is therefore not a feature.",
            "Feature names follow CIC-IDS2017 cleaning; CICFlowMeter versions differ, so equal names are not proof of identical definitions.",
            "Capture metadata and labels are excluded from candidate predictors.",
            "Features describe completed flows; they are not all available at connection start.",
            "Original attack-label and flow-extraction errors are not corrected by this cleanup.",
        ],
    )

    manifest_output = output / "manifest.json"
    manifest_output.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=True, allow_nan=False),
        encoding="utf-8",
    )
    print(
        f"Complete: {manifest['total_output_rows']:,} labeled flows. Manifest: {manifest_output}",
        flush=True,
    )


if __name__ == "__main__":
    main()
