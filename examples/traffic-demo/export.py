"""Convert this demo's short, single-request TCP conversations into BEACON inputs."""
import json
import sys
from pathlib import Path

from scapy.all import IP, TCP, PcapReader
from cicflowmeter.features.context import PacketDirection
from cicflowmeter.flow import Flow

from cic2017_tcp import Segment, statistics_for_segments


def model_features(flow):
    segments = []
    for packet, direction in flow.packets:
        ip, tcp = packet[IP], packet[TCP]
        header = 4 * tcp.dataofs
        segments.append(Segment(int(packet.time * 1_000_000), direction == PacketDirection.FORWARD,
                                ip.len - 4 * ip.ihl - header, header, int(tcp.flags), tcp.window))
    return statistics_for_segments(segments)


def export(run, scenarios=False):
    requests = [json.loads(line) for line in (run / "requests.jsonl").read_text().splitlines()]
    by_pair = {(req["clientPort"], req.get("serverPort", 43127)): req for req in requests}
    if len(by_pair) != len(requests) or len(requests) != (48 if scenarios else 6):
        raise ValueError("Unexpected number of distinct logged connections")
    flows = {}
    finished = set()
    resets = set()
    missing_syn = set()
    counts = {}
    with PcapReader(str(run / "http.pcap")) as packets:
        for packet in packets:
            tcp = packet[TCP]
            if packet[IP].src != "127.0.0.1" or packet[IP].dst != "127.0.0.1":
                raise ValueError("Unexpected traffic outside loopback")
            forward = (tcp.sport, tcp.dport) in by_pair
            pair = (tcp.sport, tcp.dport) if forward else (tcp.dport, tcp.sport)
            if pair not in by_pair:
                raise ValueError("Unmatched TCP connection")
            counts[pair] = counts.get(pair, 0) + 1
            direction = PacketDirection.FORWARD if forward else PacketDirection.REVERSE
            if pair in flows:
                flows[pair].add_packet(packet, direction)
            else:
                if not forward or str(tcp.flags) != "S":
                    missing_syn.add(pair)
                    continue
                flows[pair] = Flow(packet, direction)
            if tcp.flags.F:
                finished.add((pair, forward))
            if tcp.flags.R:
                resets.add(pair)
    excluded = []
    for pair, request in by_pair.items():
        if pair not in flows or pair in missing_syn:
            reason = "missing opening SYN"
        elif pair not in resets and not all((pair, direction) in finished for direction in (True, False)):
            reason = "incomplete TCP close"
        else:
            reason = None
        if reason:
            if not scenarios:
                raise ValueError(f"{pair}: {reason}")
            excluded.append({**request, "packets": counts.get(pair, 0), "reason": reason})
            continue
        flow = flows[pair]
        features = model_features(flow)
        termination = "reset" if pair in resets else "fin"
        print(json.dumps({**request, "packets": len(flow.packets), "termination": termination,
                          "flow": features}, allow_nan=False))
    if scenarios:
        (run / "excluded.json").write_text(json.dumps(excluded, indent=2))


if __name__ == "__main__":
    export(Path(sys.argv[1]), "--scenarios" in sys.argv[2:])


