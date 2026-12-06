"""Prepare a deterministic tuple sample from Zenodo's CIC-DDoS2019 SYN capture."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import socket
import struct

from independent_iot23 import packet_tuple


def records(stream):
    while header := stream.read(16):
        sec, usec, captured, _ = struct.unpack("<IIII", header)
        frame = stream.read(captured)
        if len(frame) != captured:
            raise ValueError("Truncated PCAP record")
        yield sec * 1_000_000 + usec, header, frame


def canonical(endpoints):
    src, sport, dst, dport = endpoints
    return tuple(sorted(((src, sport), (dst, dport))))


def prepare(root):
    path = root / "CIC-DDoS-2019-SynFlood.pcap"
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "md5").hexdigest() != "e2c4c0b5fe60644756c945b4d8241833":
            raise ValueError("Capture differs from Zenodo record 17121740")
        stream.seek(0)
        header = stream.read(24)
        if header[:4] != bytes.fromhex("d4c3b2a1") or header[20:] != bytes.fromhex("01000000"):
            raise ValueError("Expected a microsecond Ethernet PCAP")
        first = {}
        counts = Counter()
        for time_us, _, frame in records(stream):
            endpoints = packet_tuple(frame)
            if endpoints:
                key = canonical(endpoints)
                first.setdefault(key, (time_us, endpoints))
                counts[key] += 1

        def rank(key):
            return hashlib.sha256(b"".join(ip + struct.pack("!H", port) for ip, port in key)).digest()
        keys = sorted(first, key=rank)[:64]
        selected = set(keys)
        samples = []
        for key in keys:
            stamp, (src, sport, dst, dport) = first[key]
            samples.append(dict(uid=rank(key).hex(), family="SYN flood capture",
                                source=socket.inet_ntoa(src), sourcePort=sport,
                                destination=socket.inet_ntoa(dst), destinationPort=dport,
                                startUs=stamp, packets=counts[key]))
        stream.seek(24)
        with (root / "sample.pcap").open("wb") as output:
            output.write(header)
            for _, record, frame in records(stream):
                endpoints = packet_tuple(frame)
                if endpoints and canonical(endpoints) in selected:
                    output.write(record)
                    output.write(frame)
    (root / "sample.json").write_text(json.dumps(samples, indent=2))
    print(f"Selected {len(selected)} of {len(first)} distinct bidirectional TCP tuples")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    prepare(parser.parse_args().root)
