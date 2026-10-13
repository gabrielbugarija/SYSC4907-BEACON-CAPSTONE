import ipaddress
import pandas as pd

SUSPICIOUS_PATHS = r"\.env|config\.php|phpmyadmin|wp-admin|\.\./|<script|'|union|select"
TOOL_AGENTS = r"curl|python|sqlmap|zgrab|nmap|nikto"

def encode_features(data_frame):
    data_frame = data_frame.copy()

    # TIMESTAMP -> TIME FEATURES
    ts = pd.to_datetime(data_frame["timestamp"])
    data_frame["hour"] = ts.dt.hour
    data_frame["day_of_week"] = ts.dt.dayofweek

    # IPs -> Derived facts from the ip, not the ip itself
    for col in ["src_ip", "dst_ip"]:
        data_frame[f"{col}_is_private"] = data_frame[col].apply(lambda ip: int(ipaddress.ip_address(ip).is_private))
        data_frame[f"{col}_first_octet"] = data_frame[col].str.split(".").str[0].astype(int)

    # PORTS
    data_frame["dst_port_well_known"] = (data_frame["dst_port"] < 1024).astype(int)

    # USER AGENT
    data_frame["ua_is_tool"] = data_frame["user_agent"].str.contains(TOOL_AGENTS, case=False).astype(int)
    data_frame["user_agent"] = data_frame["user_agent"].astype("category").cat.codes

    # URLs
    data_frame["has_url"] = (data_frame["url"] != "Unknown").astype(int)
    data_frame["url_length"] = data_frame["url"].where(data_frame["url"] != "Unknown", "").str.len()
    data_frame["url_suspicious"] = data_frame["url"].str.contains(SUSPICIOUS_PATHS, case=False, regex=True).astype(int)

    # BOOLEANS
    data_frame["is_internal_traffic"] = data_frame["is_internal_traffic"].astype(int)

    # PROTOCOL
    data_frame = pd.get_dummies(data_frame, columns=["protocol"], dtype=int)

    return data_frame.drop(columns=["timestamp", "src_ip", "dst_ip", "url"])


