"""Prepare contiguous independent sensor inputs, then join Node decisions to Zeek."""
import argparse
import csv
from collections import defaultdict
from decimal import Decimal
import hashlib
import json
from pathlib import Path

from independent_ddos import records
from independent_iot23 import packet_tuple


# Set before scoring either capture. Keep the full packet history up to that point.
PHASES = {
    "development": ["CTU-IoT-Malware-Capture-1-1", "CTU-Honeypot-Capture-7-3"],
    "holdout": ["CTU-IoT-Malware-Capture-9-1", "CTU-IoT-Malware-Capture-20-1"],
    "benign": ["CTU-Honeypot-Capture-5-1"],
}
CAPTURES = {
    "CTU-IoT-Malware-Capture-1-1": (
        "8ebcd17af4e2d20b1cf7ad564760756f457a80b791a0757a2b1a624b2724969c",
        "803577ecc31cd67293feffa04cd0f4e26866f5fd1ed4b79eba48229b22ed9546"),
    "CTU-Honeypot-Capture-7-3": (
        "a31800a81b634bf834027ccd11c7d0e0f55d06abce3176c5238b703620d12860",
        "6b86a6ef0e4c1f96a793e13ccddfedea846e77571cb6c949aa4e56023d3a5b03"),
    "CTU-IoT-Malware-Capture-9-1": (
        "1dd06ca23b135e54475911594beccc7bda303cf9891fc43ff75235d18bb34271",
        "9824ffbf9b08bbb13cf972e10c77e9e61cfeff19a6713a6b7edeb6878a832cb7"),
    "CTU-IoT-Malware-Capture-20-1": (
        "4d0a00c33a4bf11228158baddd47c38f702731ea8d75ef1201061fc8bbd878b9",
        "ef48ad72f65efd13d517223e61e4d877ba53a082ddb8159324b18d3f310d0711"),
    "CTU-Honeypot-Capture-5-1": (
        "98c5eec97fb9f7bca39a8d01af731f028499c7b77a95920273a46dddcfab55ae",
        "f36db06e7d6ba7364e932a5b003f75835e004b320d70019e8a2f0ba8685d9262"),
}


def prepare(directory):
    for filename, expected in zip(("traffic.pcap", "labels.log"), CAPTURES[directory.name]):
        with (directory / filename).open("rb") as source:
            if hashlib.file_digest(source, "sha256").hexdigest() != expected:
                raise ValueError(f"Digest mismatch for {source.name}")
    count = 0
    limit = 25_000 if directory.name == "CTU-Honeypot-Capture-5-1" else 2000
    with (directory / "traffic.pcap").open("rb") as source, (directory / "window.pcap").open("wb") as out:
        header = source.read(24)
        if header[:4] != bytes.fromhex("d4c3b2a1") or header[20:] != bytes.fromhex("01000000"):
            raise ValueError("Expected a microsecond Ethernet capture")
        out.write(header)
        for _, record, frame in records(source):
            out.write(record)
            out.write(frame)
            if packet_tuple(frame):
                count += 1
                if count == limit:
                    break
    print(directory.name, count, "IPv4/TCP packets")


def key(row):
    return tuple(sorted(((row["source"], row["sourcePort"]), (row["destination"], row["destinationPort"]))))


def evaluate(directory, filename):
    events = [json.loads(line) for line in (directory / filename).read_text(encoding="utf-8-sig").splitlines()]
    with (directory / "window.pcap").open("rb") as source:
        source.read(24)
        packets = sum(packet_tuple(frame) is not None for _, _, frame in records(source))
    if packets != sum(event["packets"] for event in events):
        raise ValueError(f"TCP packet accounting mismatch in {directory.name}")
    for event in events:
        score = event["scanScore"]
        if event["alerted"] != (None if score is None else score >= 0.5):
            raise ValueError("Use the horizontal-scan scope to produce this ledger")
    wanted = {key(event) for event in events}
    labels = defaultdict(set)
    starts = defaultdict(set)
    with (directory / "labels.log").open(encoding="utf-8") as source:
        for line in source:
            if line.startswith("#") or not line.endswith("\n"):
                continue
            fields = line.split()
            if fields[6] != "tcp":
                continue
            endpoints = tuple(sorted(((fields[2], int(fields[3])), (fields[4], int(fields[5])))))
            if endpoints in wanted:
                if directory.name == "CTU-Honeypot-Capture-7-3":
                    family = "benign device (capture label)"
                else:
                    family = "benign" if fields[-2].lower() == "benign" else fields[-1]
                labels[endpoints].add(family)
                stamp = int(Decimal(fields[0]) * 1_000_000)
                starts[endpoints, stamp, fields[2], int(fields[3])].add((family, fields[1]))
    rows = []
    for event in events:
        exact = starts[key(event), event["startUs"], event["source"], event["sourcePort"]]
        if exact:
            label = {family for family, _ in exact}
        elif directory.name == "CTU-IoT-Malware-Capture-9-1":
            label = set()  # This capture uses a label-file prefix; require an exact start.
        else:
            label = labels[key(event)]
        family = next(iter(label)) if len(label) == 1 else "ambiguous" if label else "unlabeled"
        match = "exact start" if exact else "tuple consensus" if len(label) == 1 else family
        if event["alerted"] is None:
            outcome = "undetermined"
        elif family == "PartOfAHorizontalPortScan":
            outcome = "detected scan" if event["alerted"] else "missed scan"
        elif family.startswith("benign"):
            outcome = "false scan alert" if event["alerted"] else "benign clear"
        else:
            outcome = family if family in ("ambiguous", "unlabeled") else "other family"
        rows.append({"capture": directory.name, "family": family, "outcome": outcome, "match": match,
                     "zeekUid": next(iter(exact))[1] if len(exact) == 1 else "", **event})
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["prepare", "evaluate"])
    parser.add_argument("root", type=Path)
    parser.add_argument("--phase", required=True, choices=PHASES)
    parser.add_argument("--events", default="decisions.jsonl")
    args = parser.parse_args()
    directories = [args.root / name for name in PHASES[args.phase]]
    if args.command == "prepare":
        for directory in directories:
            prepare(directory)
    else:
        rows = [row for directory in directories for row in evaluate(directory, args.events)]
        with (args.root / f"scan-{args.phase}-{Path(args.events).stem}.csv").open("w", newline="", encoding="utf-8") as out:
            writer = csv.DictWriter(out, fieldnames=list(dict.fromkeys(k for row in rows for k in row)))
            writer.writeheader()
            writer.writerows(rows)
        for cohort in sorted({(r["capture"], r["family"]) for r in rows}):
            group = [r for r in rows if (r["capture"], r["family"]) == cohort]
            print(*cohort, len(group), "records,", sum("score" in r for r in group), "scored,",
                  sum(r.get("flagged", False) for r in group), "model flags,",
                  sum(r["scanContextFlagged"] for r in group), "scan flags,",
                  sum(r["alerted"] is True for r in group), "alerts,",
                  sum(r["alerted"] is None for r in group), "undetermined")
