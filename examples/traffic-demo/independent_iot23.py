"""Prepare a deterministic, labeled IPv4/TCP evaluation slice of IoT-23 v2."""
import argparse
import hashlib
import ipaddress
import json
import socket
import struct
from collections import Counter, defaultdict
from decimal import Decimal
from pathlib import Path


SAMPLES_PER_CLASS = 64
# SHA-256 of the source PCAP and Zeek conn log, respectively.
SOURCES = {
    "CTU-IoT-Malware-Capture-3-1": (
        "c674dc0c8d584fa66e6f00c60df973c5fbacad551c850a76d75ec9952641d00b",
        "9851009bbca03e15089fa1a356dd4b5eee4a98161a51703626058a0b507f50d0"),
    "CTU-IoT-Malware-Capture-8-1": (
        "80dcc2602519479ddcde889fa902fee19a76696630811452f8df38888af894f2",
        "4877ca8f0f01902fbd18d28b7d06cb3d0be082355b7f2c8862c9deef1782eb8a"),
    "CTU-Honeypot-Capture-4-1": (
        "f770897e6cc3fa45857aee25ef7d3ab39dba39127b5bb813e0e0d48d3b905347",
        "aebe40ea0e03b120265a5c7bc140dd9b0d3fe2fce65559e84776b7dd5360e71e"),
}


def select_labels(path):
    groups = defaultdict(list)
    population = Counter()
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            if line.startswith("#"):
                continue
            fields = line.split()
            verdict, detail = fields[-2:]
            family = {"PartOfAHorizontalPortScan": "scan", "C&C": "bot C&C"}.get(detail)
            if verdict.lower() == "benign":
                family = "benign"
            population[f"{fields[6]}/{family or detail}"] += 1
            if not family or fields[6] != "tcp":
                continue
            ts, uid, src, sport, dst, dport = fields[:6]
            if ipaddress.ip_address(src).version != 4 or ipaddress.ip_address(dst).version != 4:
                continue
            groups[family].append((uid, ts, src, sport, dst, dport, fields[16], fields[18]))
    selected = []
    for family, entries in groups.items():
        entries.sort(key=lambda row: hashlib.sha256(row[0].encode()).digest())
        for uid, ts, src, sport, dst, dport, nf, nb in entries[:SAMPLES_PER_CLASS]:
            selected.append(dict(uid=uid, family=family, source=src, sourcePort=int(sport),
                                 destination=dst, destinationPort=int(dport),
                                 startUs=int(Decimal(ts)*1_000_000), packets=int(nf)+int(nb)))
    return selected, population


def packet_tuple(frame):
    """Return IPv4/TCP endpoints for the Ethernet captures in this benchmark."""
    offset = 14
    while frame[offset-2:offset] in (b"\x81\x00", b"\x88\xa8"):
        offset += 4
    if frame[offset-2:offset] != b"\x08\x00" or frame[offset+9:offset+10] != b"\x06":
        return None
    tcp = offset + (frame[offset] & 15) * 4
    if len(frame) < tcp + 4 or int.from_bytes(frame[offset+6:offset+8], "big") & 0x1fff:
        return None
    sport, dport = struct.unpack_from("!HH", frame, tcp)
    return frame[offset+12:offset+16], sport, frame[offset+16:offset+20], dport


def prepare_capture(directory):
    capture, labels = directory / "traffic.pcap", directory / "labels.log"
    for path, expected in zip((capture, labels), SOURCES[directory.name]):
        with path.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
                raise ValueError(f"Source digest mismatch: {path}")
    selected, population = select_labels(labels)
    keys = set()
    for row in selected:
        src, dst = socket.inet_aton(row["source"]), socket.inet_aton(row["destination"])
        keys.add((src, row["sourcePort"], dst, row["destinationPort"]))
        keys.add((dst, row["destinationPort"], src, row["sourcePort"]))
    # Retain every original packet for the sampled tuples (including their reuse);
    # labels never control flow boundaries, direction, timing, or termination.
    with capture.open("rb") as source, (directory / "sample.pcap").open("wb") as output:
        header = source.read(24)
        if header[:4] != bytes.fromhex("d4c3b2a1") or header[20:] != b"\x01\0\0\0":
            raise ValueError("Expected classic little-endian Ethernet PCAP")
        output.write(header)
        while record := source.read(16):
            size = struct.unpack("<IIII", record)[2]
            frame = source.read(size)
            if len(frame) != size:
                raise ValueError("Truncated capture")
            if packet_tuple(frame) in keys:
                output.write(record)
                output.write(frame)
    (directory / "sample.json").write_text(json.dumps(selected, indent=2))
    print(directory.name, dict(population), "selected", len(selected))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="Directory containing the three named source directories")
    args = parser.parse_args()
    for name in SOURCES:
        prepare_capture(args.root / name)
