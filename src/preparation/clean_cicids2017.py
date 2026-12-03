"""Clean the original CIC-IDS2017 TrafficLabelling export without altering it.

Run: python -B -m src.preparation.clean_cicids2017
This is structural cleanup, not a correction of the publisher's ground truth.
"""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import time
from typing import Any, Dict, Optional

import numpy as np
import pandas as pd

from beacon.features import column_name

# Root project path and expected original raw files
ROOT = Path(__file__).resolve().parents[2]

FILES = (
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
)

# Canonical mapping from dataset label strings to standardized snake_case attack names
LABELS = {
    "BENIGN": "benign",
    "DDoS": "ddos",
    "PortScan": "port_scan",
    "Bot": "bot",
    "Infiltration": "infiltration",
    "FTP-Patator": "ftp_brute_force",
    "SSH-Patator": "ssh_brute_force",
    "DoS slowloris": "dos_slowloris",
    "DoS Slowhttptest": "dos_slowhttptest",
    "DoS Hulk": "dos_hulk",
    "DoS GoldenEye": "dos_goldeneye",
    "Heartbleed": "heartbleed",
    "Web Attack \u2013 Brute Force": "web_brute_force",
    "Web Attack \u2013 XSS": "web_xss",
    "Web Attack \u2013 Sql Injection": "web_sql_injection",
}

# String/identifier columns to exclude from numeric transformations
TEXT_COLUMNS = {"Flow ID", "Source IP", "Destination IP", "Timestamp", "Label"}

# Window bytes columns where -1 acts as an unavailable sentinel
WINDOW_COLUMNS = {"Init_Win_bytes_forward", "Init_Win_bytes_backward"}

# Metadata columns preserved for tracking, debugging, and partitioning
METADATA = [
    "flow_id",
    "source_ip",
    "source_port",
    "destination_ip",
    "timestamp",
    "original_label",
    "attack_type",
    "label",
    "source_file",
    "source_row",
    "capture_day",
]


def digest(path: Path) -> str:
    """Compute the SHA-256 hex digest of a file in 1 MB chunks.

    Args:
        path (Path): Path to the target file.

    Returns:
        str: 64-character SHA-256 hexadecimal hash.
    """
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def sanitize_numeric_series(
    series: pd.Series,
    key: str,
    counts: Dict[str, Any],
    *,
    allow_window_sentinel: bool = False,
    max_integer: Optional[int] = None,
) -> pd.Series:
    """Convert a flow column to float64 and mask invalid values to NaN.

    Replaces infinities, negative measurements, optional ``-1`` window-size
    sentinels, and out-of-range integer identifiers (ports or IP protocols)
    with ``NaN`` while updating per-column audit counters.

    Args:
        series: Raw input column series.
        key: Standardized snake_case column key for audit counters.
        counts: Mutable counter dictionary tracking missing and masked values.
        allow_window_sentinel: If True, treat ``-1`` as an unavailable sentinel
            rather than a negative measurement error.
        max_integer: If set, require finite values to be integers in
            ``[0, max_integer]`` (e.g., 65535 for ports, 255 for protocol).

    Returns:
        Sanitized float64 series with invalid entries masked to ``NaN``.
    """
    values = pd.to_numeric(series, errors="raise").astype("float64")
    counts["original_missing"][key] += int(values.isna().sum())

    infinity = np.isinf(values)
    sentinel = values.eq(-1) if allow_window_sentinel else pd.Series(False, index=values.index)
    negative = values.lt(0) & ~sentinel
    invalid_range = (
        values.gt(max_integer) | (values.notna() & np.isfinite(values) & values.mod(1).ne(0))
        if max_integer is not None
        else pd.Series(False, index=values.index)
    )

    counts["infinite_to_missing"][key] += int(infinity.sum())
    counts["window_sentinel_to_missing"][key] += int(sentinel.sum())
    counts["negative_to_missing"][key] += int((negative & ~infinity).sum())
    counts["out_of_range_to_missing"][key] += int(
        (invalid_range & ~infinity & ~negative).sum()
    )

    masked = values.mask(infinity | sentinel | negative | invalid_range)
    counts["cleaned_missing"][key] += int(masked.isna().sum())
    return masked


def clean_chunk(
    frame: pd.DataFrame,
    filename: str,
    counts: Dict[str, Any],
) -> Optional[pd.DataFrame]:
    """Clean a streaming chunk of CIC-IDS2017 network flow records.

    Performs:
        1. Column header whitespace stripping and uniqueness checks.
        2. Detection and removal of fully empty rows.
        3. Column presence checks for flow identifiers and metrics.
        4. Validation of ground truth attack labels against known dictionary.
        5. Verification and dropping of redundant duplicate header column.
        6. Numeric sanitization: converts infinite, negative, sentinel (-1),
           and out-of-range port/protocol values to NaN (missing).
        7. Column name normalization to snake_case.
        8. Attachment of metadata (source_file, source_row, capture_day, binary label).

    Args:
        frame (pd.DataFrame): Raw chunk loaded from CSV.
        filename (str): Name of the source capture CSV file.
        counts (Dict[str, Any]): Mutable dictionary tracking row and error counters.

    Returns:
        Optional[pd.DataFrame]: Sanitized DataFrame chunk, or None if the chunk is empty.

    Raises:
        ValueError: If columns are missing, headers collide, values conflict,
            or unrecognized labels are encountered.
    """
    # 1. Strip column headers and assert uniqueness
    frame.columns = frame.columns.str.strip()
    if not frame.columns.is_unique:
        raise ValueError("Unexpected duplicate column names after trimming")

    counts["input_rows"] += len(frame)

    # 2. Drop all-empty records (pandas preserves comma-only blank rows)
    empty = frame.isna().all(axis=1)
    counts["empty_rows_removed"] += int(empty.sum())
    frame = frame.loc[~empty].copy()
    if frame.empty:
        return None

    # 3. Assert all required schema columns are present
    missing = (
        TEXT_COLUMNS
        | WINDOW_COLUMNS
        | {
            "Source Port",
            "Destination Port",
            "Protocol",
            "Flow Duration",
            "Fwd Header Length",
            "Fwd Header Length.1",
        }
    )
    if missing - set(frame.columns):
        raise ValueError(f"Missing required columns: {sorted(missing - set(frame.columns))}")

    # 4. Validate labels against defined mappings
    originals = frame["Label"].copy()
    labels = originals.astype("string").str.strip()
    unknown = labels.isna() | ~labels.isin(LABELS)
    if unknown.any():
        raise ValueError(f"Unrecognized or missing labels: {originals[unknown].unique()!r}")

    # 5. Check and drop duplicate 'Fwd Header Length.1' column
    first = pd.to_numeric(frame["Fwd Header Length"], errors="raise")
    second = pd.to_numeric(frame["Fwd Header Length.1"], errors="raise")
    if not (first.eq(second) | (first.isna() & second.isna())).all():
        raise ValueError("Repeated Fwd Header Length column contains different values")
    frame = frame.drop(columns="Fwd Header Length.1")

    # 6. Sanitize numeric fields (handle infinities, sentinels, ranges)
    for column in frame.columns:
        if column in TEXT_COLUMNS:
            continue

        max_integer: Optional[int] = None
        if column in {"Source Port", "Destination Port"}:
            max_integer = 65535
        elif column == "Protocol":
            max_integer = 255

        frame[column] = sanitize_numeric_series(
            frame[column],
            column_name(column),
            counts,
            allow_window_sentinel=column in WINDOW_COLUMNS,
            max_integer=max_integer,
        )

    # 7. Normalize column names to snake_case
    renamed = {c: column_name(c) for c in frame.columns}
    renamed["Label"] = "original_label"
    if len(set(renamed.values())) != len(renamed):
        raise ValueError("Column normalization caused a collision")
    frame = frame.rename(columns=renamed)

    # 8. Add standard classification and tracking metadata
    frame["attack_type"] = labels.map(LABELS)
    frame["label"] = frame["attack_type"].ne("benign").astype("int8")
    frame["source_file"] = filename

    # One-based data record position, excluding the CSV header, before filtering
    frame["source_row"] = frame.index + 1
    frame["capture_day"] = filename.split("-")[0].lower()

    counts["labels"].update(frame["attack_type"])
    counts["output_rows"] += len(frame)

    return frame


def main() -> None:
    """Execute the end-to-end dataset cleaning and manifest generation workflow."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--source",
        type=Path,
        default=ROOT / "datasets/TrafficLabelling",
        help="Path to directory containing original raw TrafficLabelling CSV files.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "datasets/cicids2017_cleaned",
        help="Target output directory for cleaned gzipped CSV files and manifest.",
    )
    args = parser.parse_args()

    source = args.source.resolve()
    output = args.output.resolve()

    # Validate that all expected capture files exist in source
    if set(p.name for p in source.glob("*.csv")) != set(FILES):
        raise ValueError("Expected exactly the eight original TrafficLabelling CSV files")

    if output.exists():
        raise FileExistsError(
            f"Output already exists; choose a fresh --output directory: {output}"
        )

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
        counts.update(input_rows=0, output_rows=0, empty_rows_removed=0)

        destination = output / (filename + ".gz")
        partial = destination.with_name(destination.name + ".partial")
        first_write = True

        print(f"Cleaning {filename}", flush=True)

        # The original TrafficLabelling web labels use a Windows-1252 en dash
        for chunk in pd.read_csv(
            path,
            encoding="cp1252",
            chunksize=100000,
            low_memory=False,
        ):
            names = list(chunk.columns.str.strip())
            if input_columns is None:
                input_columns = names
            elif names != input_columns:
                raise ValueError(f"Input schema changed: {filename}")

            cleaned = clean_chunk(chunk, filename, counts)
            if cleaned is None:
                continue

            if schema is None:
                schema = list(cleaned.columns)
            elif list(cleaned.columns) != schema:
                raise ValueError("Output schema changed")

            # Stream chunk to gzip-compressed output
            cleaned.to_csv(
                partial,
                index=False,
                mode="w" if first_write else "a",
                header=first_write,
                encoding="utf-8",
                compression={"method": "gzip", "compresslevel": 1, "mtime": 0},
            )
            first_write = False

        if first_write:
            raise ValueError(f"No labeled data in {filename}")

        # Assert source integrity was preserved during read
        if before != digest(path):
            raise ValueError(f"Source changed during cleanup: {filename}")

        partial.replace(destination)

        reports.append(
            dict(
                source_file=filename,
                source_sha256=before,
                source_bytes=path.stat().st_size,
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
            f"  {counts['output_rows']:,} kept; {counts['empty_rows_removed']:,} empty removed",
            flush=True,
        )

    # Aggregate label counts across all captures
    total_labels = Counter()
    for report in reports:
        total_labels.update(report["labels"])

    manifest = dict(
        status="complete",
        source_directory=str(source),
        release="User-supplied original CIC-IDS2017 TrafficLabelling export; not corrected research release",
        encoding=dict(source="cp1252", output="utf-8"),
        files=reports,
        total_input_rows=sum(r["input_rows"] for r in reports),
        total_output_rows=sum(r["output_rows"] for r in reports),
        empty_rows_removed=sum(r["empty_rows_removed"] for r in reports),
        labels=dict(total_labels),
        columns=schema,
        metadata_columns=METADATA,
        candidate_feature_columns=[c for c in schema if c not in METADATA],
        categorical_feature_columns=["protocol"],
        label_mapping=LABELS,
        dropped_columns=["Fwd Header Length.1"],
        script_sha256=digest(Path(__file__)),
        pandas=pd.__version__,
        numpy=np.__version__,
        elapsed_seconds=time.perf_counter() - start,
        policies=[
            "Original source files are unchanged; MachineLearningCVE is not combined with these rows.",
            "All-empty records removed; unknown/missing labels on nonempty records cause failure.",
            "Duplicate header-length column dropped only after equality checks.",
            "Infinite, negative, and invalid port/protocol values become missing; window -1 means unavailable.",
            "No imputation, scaling, fitting, resampling, or class balancing performed.",
            "No event deduplication performed: repeated traffic may be real. Check duplicates before splitting.",
            "Timestamp is preserved verbatim without timezone or precision assumptions.",
            "Identifiers, source ports, capture metadata and labels are excluded from candidate predictors.",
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
