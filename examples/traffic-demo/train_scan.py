"""Fit the scoped scan model on development captures with exact Zeek start matches."""
import argparse
from collections import Counter
from decimal import Decimal
import hashlib
import json
from math import log2
from pathlib import Path
import socket

from sklearn.linear_model import LogisticRegression

from independent_ddos import records
from independent_iot23 import SOURCES, packet_tuple
from scan_context import HostFanout


def opening_syn(frame):
    endpoints = packet_tuple(frame)
    if endpoints is None:
        return None
    ip = 14
    while frame[ip-2:ip] in (b"\x81\x00", b"\x88\xa8"):
        ip += 4
    if int.from_bytes(frame[ip+6:ip+8], "big") & 0x3fff:
        return None
    tcp = ip + (frame[ip] & 15) * 4
    if len(frame) < tcp + 20 or frame[tcp + 13] & 0x12 != 0x02:
        return None
    return endpoints


def training_counts(directory):
    for name, digest in zip(("traffic.pcap", "labels.log"), SOURCES[directory.name]):
        with (directory / name).open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError(f"Digest mismatch for {stream.name}")
    labels = {}
    with (directory / "labels.log").open(encoding="utf-8") as stream:
        for line in stream:
            if line.startswith("#"):
                continue
            f = line.split()
            if f[6] != "tcp" or ":" in f[2] or ":" in f[4]:
                continue
            label = f[-1] == "PartOfAHorizontalPortScan"
            if not label and f[-2].lower() != "benign":
                continue
            key = (int(Decimal(f[0]) * 1_000_000), (socket.inet_aton(f[2]), int(f[3]),
                                                    socket.inet_aton(f[4]), int(f[5])))
            observation = (int(label), int("h" in f[15]))
            labels[key] = observation if labels.get(key, observation) == observation else None
    history = HostFanout()
    counts = Counter()
    with (directory / "traffic.pcap").open("rb") as stream:
        header = stream.read(24)
        if header[:4] != bytes.fromhex("d4c3b2a1") or header[20:] != bytes.fromhex("01000000"):
            raise ValueError("Expected a microsecond Ethernet PCAP")
        for time_us, _, frame in records(stream):
            endpoints = opening_syn(frame)
            if endpoints:
                source, _, dest, port = endpoints
                features = history.features(time_us, source, dest, port)
                observation = labels.pop((time_us, endpoints), None)
                if features is not None and features[0] >= 2 and observation is not None:
                    label, saw_syn_ack = observation
                    counts[label, (*features, saw_syn_ack)] += 1
    return counts


def fit(root):
    counts = Counter()
    provenance = {}
    for name in SOURCES:
        cohort = training_counts(root / name)
        counts.update(cohort)
        provenance[name] = {label: sum(n for (target, _), n in cohort.items() if target == value)
                            for label, value in (("benign", 0), ("horizontalScan", 1))}
    totals = [sum(n for (target, _), n in counts.items() if target == y) for y in (0, 1)]
    if min(totals) == 0:
        raise ValueError("Both labeled classes are required")
    # Fit on the histogram with exactly the weights of a class-balanced row-level fit.
    keys = sorted(counts)
    weights = [counts[y, hosts] * sum(totals) / (2 * totals[y]) for y, hosts in keys]
    model = LogisticRegression(C=1, solver="lbfgs", tol=1e-9)
    model.fit([[log2(total), log2(service), reply] for _, (total, service, reply) in keys],
              [y for y, _ in keys], sample_weight=weights)
    return dict(features=["log2(distinct IPv4 destinations per source)",
                          "log2(distinct IPv4 destinations per source and destination port)",
                          "observed responder SYN+ACK"],
                windowSeconds=60, maxHosts=16, minimumDistinctHosts=2,
                intercept=float(model.intercept_[0]), coefficients=model.coef_[0].tolist(),
                development=provenance)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    result = json.dumps(fit(args.root), indent=2) + "\n"
    args.output.write_text(result, encoding="utf-8")
    print(result)
