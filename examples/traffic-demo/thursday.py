"""Join CIC's Thursday labels to unique packet spans before BEACON feature export."""
import csv
import gzip
import hashlib
import json
import socket
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from scapy.all import Ether, IP, TCP, RawPcapNgReader
from scapy.utils import EDecimal
from cicflowmeter.features.context import PacketDirection
from cicflowmeter.flow import Flow
from export import model_features


SOURCE = "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv"
LABELS = Path(__file__).resolve().parents[2] / "datasets/cicids2017_cleaned" / (SOURCE + ".gz")
CLIENT, SERVER = "172.16.0.1", "192.168.10.50"
ATLANTIC_SUMMER = timezone(timedelta(hours=-3))


def read_packets(path, ports):
    groups = defaultdict(list)
    pairs = {socket.inet_aton(CLIENT) + socket.inet_aton(SERVER),
             socket.inet_aton(SERVER) + socket.inet_aton(CLIENT)}
    with RawPcapNgReader(str(path)) as capture:
        for raw, meta in capture:
            if meta.linktype != 1:
                raise ValueError("Expected an Ethernet capture")
            offset = 14
            while raw[offset-2:offset] in (b"\x81\x00", b"\x88\xa8"):
                offset += 4
            if (raw[offset-2:offset] != b"\x08\x00" or raw[offset+9:offset+10] != b"\x06"
                    or raw[offset+12:offset+20] not in pairs):
                continue
            packet = Ether(raw)
            if TCP not in packet:
                continue
            forward = packet[IP].src == CLIENT
            port, service = ((packet[TCP].sport, packet[TCP].dport) if forward
                             else (packet[TCP].dport, packet[TCP].sport))
            if port not in ports or service != 80:
                continue
            tick = (meta.tshigh << 32) + meta.tslow
            packet.time = EDecimal(tick) / meta.tsresol
            groups[port].append((int(packet.time * 1_000_000), forward, packet))
    return groups


def candidates(row, packets):
    nf, nb, duration = (int(float(row[k])) for k in
                        ("total_fwd_packets", "total_backward_packets", "flow_duration"))
    length = nf + nb
    minute = datetime.strptime(row["timestamp"], "%d/%m/%Y %H:%M").replace(tzinfo=ATLANTIC_SUMMER)
    start = int(minute.timestamp()) * 1_000_000
    for i, (stamp, forward, _) in enumerate(packets):
        if not forward or not start <= stamp < start + 60_000_000 or i + length > len(packets):
            continue
        span = packets[i:i+length]
        if span[-1][0] - stamp == duration and sum(p[1] for p in span) == nf:
            yield i, i + length


def export(path, output):
    with path.open("rb") as capture:
        digest = hashlib.file_digest(capture, "sha256").hexdigest()
    if digest != "38f8b1bb276849bf1721f7c4de22bebfa7f59a74e52286d4c0a37edbb118fe01":
        raise ValueError(f"Unexpected Thursday capture SHA-256: {digest}")
    with gzip.open(LABELS, "rt") as f:
        rows = [r for r in csv.DictReader(f) if r["attack_type"].startswith("web_")]
    assert all((r["source_ip"], r["destination_ip"], float(r["destination_port"]), float(r["protocol"]))
               == (CLIENT, SERVER, 80, 6) for r in rows)
    groups = read_packets(path, {int(float(r["source_port"])) for r in rows})
    matches = []
    used = defaultdict(int)
    for row in rows:
        port = int(float(row["source_port"]))
        spans = list(candidates(row, groups[port]))
        matches.append((row, port, spans))
        for lo, hi in spans:
            for i in range(lo, hi):
                used[port, i] += 1
    excluded = []
    for row, port, spans in matches:
        info = dict(family=row["attack_type"], row=int(row["source_row"]), clientPort=port)
        if len(spans) != 1:
            excluded.append(dict(**info, reason="ambiguous" if spans else "unmatched"))
            continue
        lo, hi = spans[0]
        if any(used[port, i] != 1 for i in range(lo, hi)):
            excluded.append(dict(**info, reason="overlapping candidates"))
            continue
        span = groups[port][lo:hi]
        flow = Flow(span[0][2], PacketDirection.FORWARD)
        for _, forward, pkt in span[1:]:
            flow.add_packet(pkt, PacketDirection.FORWARD if forward else PacketDirection.REVERSE)
        client_bytes = sum(pkt[IP].len - 4 * (pkt[IP].ihl + pkt[TCP].dataofs)
                           for _, forward, pkt in span if forward)
        print(json.dumps(dict(**info, start_us=span[0][0], packets=len(span), clientPayloadBytes=client_bytes,
                              flow=model_features(flow)), allow_nan=False))
    (output / "excluded.json").write_text(json.dumps(excluded, indent=2))
    print(f"Matched {len(rows)-len(excluded)} of {len(rows)} labels", file=sys.stderr)


if __name__ == "__main__":
    export(Path(sys.argv[1]), Path(sys.argv[2]))
