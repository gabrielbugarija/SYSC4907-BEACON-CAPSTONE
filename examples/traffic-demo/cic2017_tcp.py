"""IPv4/TCP flow statistics compatible with the original CIC-IDS2017 CSV schema."""
from itertools import pairwise
from statistics import fmean, stdev
from typing import NamedTuple


class Segment(NamedTuple):
    time_us: int
    forward: bool
    payload: int
    header: int
    flags: int
    window: int


def summary(values):
    return {
        "min": min(values, default=0), "max": max(values, default=0),
        "mean": fmean(values) if values else 0,
        "std": stdev(values) if len(values) > 1 else 0,
    }


def statistics_for_segments(segments):
    """Consume capture-ordered segments with the first packet defining forward."""
    first = segments[0]
    forward = [p for p in segments if p.forward]
    backward = [p for p in segments if not p.forward]
    times = [p.time_us for p in segments]
    duration = times[-1] - times[0]
    seconds = duration / 1_000_000
    sizes = [p.payload for p in segments]
    # The original exporter enters the first payload twice in the combined stats.
    combined = [first.payload, *sizes]
    lengths = summary(combined)
    features = {
        "protocol": 6, "flow_duration": duration,
        "total_fwd_packets": len(forward), "total_backward_packets": len(backward),
        "flow_bytes_per_s": sum(sizes) / seconds if seconds else None,
        "flow_packets_per_s": len(segments) / seconds if seconds else None,
        "min_packet_length": lengths["min"], "max_packet_length": lengths["max"],
        "packet_length_mean": lengths["mean"], "packet_length_std": lengths["std"],
        "packet_length_variance": lengths["std"] ** 2,
        "average_packet_size": sum(combined) / len(segments),
        "down_up_ratio": len(backward) // len(forward),
        "init_win_bytes_forward": first.window,
        "init_win_bytes_backward": backward[-1].window if backward else None,
        "act_data_pkt_fwd": sum(p.payload > 0 for p in forward[1:]),
        "min_seg_size_forward": min(p.header for p in forward),
    }
    for direction, packets in (("fwd", forward), ("bwd", backward)):
        payloads = [p.payload for p in packets]
        stats = summary(payloads)
        for key, value in stats.items():
            features[f"{direction}_packet_length_{key}"] = value
        features[f"avg_{direction}_segment_size"] = stats["mean"]
        features[f"total_length_of_{direction}_packets"] = sum(payloads)
        features[f"{direction}_header_length"] = sum(p.header for p in packets)
        features[f"{direction}_packets_per_s"] = len(packets) / seconds if seconds else 0
        features[f"subflow_{direction}_packets"] = len(packets)
        features[f"subflow_{direction}_bytes"] = sum(payloads)
        # The original ISCX release has six constant bulk columns.
        for name in ("avg_bytes_bulk", "avg_packets_bulk", "avg_bulk_rate"):
            features[f"{direction}_{name}"] = 0
        for name, bit in (("psh", 8), ("urg", 32)):
            features[f"{direction}_{name}_flags"] = int(direction == "fwd" and bool(first.flags & bit))

    # The released flag columns encode the first segment with two swapped pairs.
    for name, mask in (("fin", 32), ("syn", 8), ("rst", 4), ("psh", 2),
                       ("ack", 16), ("urg", 1), ("cwe", 128), ("ece", 64)):
        features[f"{name}_flag_count"] = int(bool(first.flags & mask))

    for direction, packets in (("flow", segments), ("fwd", forward), ("bwd", backward)):
        gaps = [b.time_us - a.time_us for a, b in pairwise(packets)]
        for key, value in summary(gaps).items():
            features[f"{direction}_iat_{key}"] = value
        if direction != "flow":
            # The original CSV serializes totals >= 10 s to three significant digits.
            total = sum(gaps)
            features[f"{direction}_iat_total"] = float(f"{total:.3g}") if total >= 10_000_000 else total

    active, idle = [], []
    active_start = first.time_us
    for previous, current in pairwise(segments):
        # The legacy FIN termination path adds the packet without updating activity.
        gap = current.time_us - previous.time_us
        if gap > 5_000_000 and not current.flags & 1:
            if previous.time_us > active_start:
                active.append(previous.time_us - active_start)
            idle.append(gap)
            active_start = current.time_us
    for name, values in (("active", active), ("idle", idle)):
        for key, value in summary(values).items():
            features[f"{name}_{key}"] = value
    # Preserve the precision of the original CSV before BEACON's float32 cast.
    # A value close to a float32 midpoint can round differently without this step.
    for name, value in features.items():
        if isinstance(value, float):
            features[name] = round(value, 9) if abs(value) < 1 else float(f"{value:.10g}")
    return features
