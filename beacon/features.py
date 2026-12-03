"""CICFlowMeter feature names and model input validation."""

import re
from typing import Sequence

import numpy as np
import pandas as pd

# Column names used by CSE-CIC-IDS2018 / newer CICFlowMeter exports whose
# wording differs from the snake_case CIC-IDS2017 training schema.
RENAMES: dict[str, str] = {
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

# Column names used by the Java CICFlowMeter V4 exporter that differ from
# the standardized training parquet feature names.
V4_ALIASES: dict[str, str] = {
    "total_fwd_packet": "total_fwd_packets",
    "total_bwd_packets": "total_backward_packets",
    "total_length_of_fwd_packet": "total_length_of_fwd_packets",
    "total_length_of_bwd_packet": "total_length_of_bwd_packets",
    "cwr_flag_count": "cwe_flag_count",
    "fwd_segment_size_avg": "avg_fwd_segment_size",
    "bwd_segment_size_avg": "avg_bwd_segment_size",
    "fwd_bytes_bulk_avg": "fwd_avg_bytes_bulk",
    "fwd_packet_bulk_avg": "fwd_avg_packets_bulk",
    "fwd_bulk_rate_avg": "fwd_avg_bulk_rate",
    "bwd_bytes_bulk_avg": "bwd_avg_bytes_bulk",
    "bwd_packet_bulk_avg": "bwd_avg_packets_bulk",
    "bwd_bulk_rate_avg": "bwd_avg_bulk_rate",
    "fwd_init_win_bytes": "init_win_bytes_forward",
    "bwd_init_win_bytes": "init_win_bytes_backward",
    "fwd_act_data_pkts": "act_data_pkt_fwd",
}


def column_name(name: str) -> str:
    """Normalize a raw column header into snake_case (converting '/s' to '_per_s')."""
    return re.sub(r"[^a-z0-9]+", "_", name.lower().replace("/s", "_per_s")).strip("_")


def feature_name(name: str) -> str:
    """Map a raw CICFlowMeter header to its canonical training feature name."""
    return RENAMES.get(name, column_name(name))


def model_inputs(frame: pd.DataFrame, features: Sequence[str]) -> pd.DataFrame:
    """Extract, align, and sanitize model input features from a raw flow DataFrame.

    Applies name normalization via `feature_name` and `V4_ALIASES`, validates that
    all required features exist without ambiguity, casts values to numeric, and
    enforces finite, non-negative bounds.

    Args:
        frame: Raw pandas DataFrame loaded from a CICFlowMeter CSV export.
        features: Sequence of feature column names required by the model.

    Returns:
        Cleaned pandas DataFrame containing only the expected features in float32.

    Raises:
        ValueError: If required features are missing or ambiguous column duplicates exist.
    """
    normalized = [feature_name(name.strip()) for name in frame.columns]
    named = frame.set_axis([V4_ALIASES.get(name, name) for name in normalized], axis=1)

    repeated = named.columns[named.columns.duplicated()].intersection(features)
    missing = set(features).difference(named.columns)
    if missing or len(repeated) > 0:
        raise ValueError(
            f"Missing features: {sorted(missing)}; ambiguous duplicated features: {list(repeated)}"
        )

    values = named.loc[:, list(features)].apply(pd.to_numeric, errors="raise").astype("float64")
    values = values.where(np.isfinite(values) & (values >= 0))

    if "protocol" in values.columns:
        protocol = values["protocol"]
        values["protocol"] = protocol.where((protocol <= 255) & (protocol % 1 == 0))

    return values.astype("float32")
