"""Feature Engineering and Data Encoding Module.

Transforms raw network traffic attributes (timestamps, IP addresses, ports,
user agents, URLs, protocols) into numerical and categorical features suitable
for machine learning algorithms.
"""

import ipaddress
import pandas as pd

# Regex pattern targeting suspicious URL paths, common web shell paths, configuration files,
# directory traversal attempts, and injection payloads (XSS / SQLi tokens).
SUSPICIOUS_PATHS = r"\.env|config\.php|phpmyadmin|wp-admin|\.\./|<script|'|union|select"

# Regex pattern identifying common automated vulnerability scanners, CLI clients, and attack tools.
TOOL_AGENTS = r"curl|python|sqlmap|zgrab|nmap|nikto"


def encode_features(data_frame: pd.DataFrame) -> pd.DataFrame:
    """Engineer machine learning features from raw network log fields.

    Extracts:
        - Temporal features: Hour of day and day of week from timestamp.
        - Network address features: RFC 1918 private IP boolean and first octet.
        - Port features: Flag for IANA well-known ports (ports < 1024).
        - User agent features: Tool detection flag and categorical label encoding.
        - URL features: Presence flag, string length, and suspicious keyword detection.
        - Traffic indicators: Cast boolean internal traffic flag to integer.
        - Protocol encoding: One-hot encoded dummy indicators.

    Args:
        data_frame (pd.DataFrame): Preprocessed DataFrame containing network events.

    Returns:
        pd.DataFrame: DataFrame with engineered numerical features; raw identifier
            columns ('timestamp', 'src_ip', 'dst_ip', 'url') are removed.
    """
    data_frame = data_frame.copy()

    # ---------------------------------------------------------
    # 1. Temporal Features (from timestamp)
    # ---------------------------------------------------------
    ts = pd.to_datetime(data_frame["timestamp"])
    data_frame["hour"] = ts.dt.hour
    data_frame["day_of_week"] = ts.dt.dayofweek

    # ---------------------------------------------------------
    # 2. IP Address Features (deriving subnet/type rather than literal IP)
    # ---------------------------------------------------------
    for col in ["src_ip", "dst_ip"]:
        # Identify whether IP belongs to private/internal subnet (e.g. 10.x, 192.168.x)
        data_frame[f"{col}_is_private"] = data_frame[col].apply(
            lambda ip: int(ipaddress.ip_address(ip).is_private)
        )
        # Extract the first octet as a high-level network block indicator
        data_frame[f"{col}_first_octet"] = data_frame[col].str.split(".").str[0].astype(int)

    # ---------------------------------------------------------
    # 3. Port Features
    # ---------------------------------------------------------
    # Flag privileged / well-known destination ports (< 1024) commonly hosting standard services
    data_frame["dst_port_well_known"] = (data_frame["dst_port"] < 1024).astype(int)

    # ---------------------------------------------------------
    # 4. User-Agent Features
    # ---------------------------------------------------------
    # Detect known security scanners or scripted HTTP clients
    data_frame["ua_is_tool"] = data_frame["user_agent"].str.contains(
        TOOL_AGENTS, case=False
    ).astype(int)
    # Encode user agent strings into categorical integer codes
    data_frame["user_agent"] = data_frame["user_agent"].astype("category").cat.codes

    # ---------------------------------------------------------
    # 5. URL Features
    # ---------------------------------------------------------
    # Check if a URL path was present (versus the 'Unknown' placeholder)
    data_frame["has_url"] = (data_frame["url"] != "Unknown").astype(int)
    data_frame["url_length"] = data_frame["url"].where(data_frame["url"] != "Unknown", "").str.len()
    data_frame["url_suspicious"] = data_frame["url"].str.contains(
        SUSPICIOUS_PATHS, case=False, regex=True
    ).astype(int)

    # ---------------------------------------------------------
    # 6. Boolean Indicators
    # ---------------------------------------------------------
    data_frame["is_internal_traffic"] = data_frame["is_internal_traffic"].astype(int)

    # ---------------------------------------------------------
    # 7. Protocol Encoding
    # ---------------------------------------------------------
    # One-hot encode the transport protocol column
    data_frame = pd.get_dummies(data_frame, columns=["protocol"], dtype=int)

    # ---------------------------------------------------------
    # 8. Drop Raw High-Cardinality / Identifier Columns
    # ---------------------------------------------------------
    return data_frame.drop(columns=["timestamp", "src_ip", "dst_ip", "url"])
