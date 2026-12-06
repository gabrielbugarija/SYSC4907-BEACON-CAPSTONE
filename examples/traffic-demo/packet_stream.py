"""Read a passive PCAP stream on stdin and write completed IPv4/TCP flows as JSONL."""
from collections import OrderedDict
from dataclasses import dataclass, field
import json
from queue import Empty, Queue
import sys
from threading import Thread
from time import monotonic

from scapy.all import IP, TCP, PcapReader

from cic2017_tcp import Segment, statistics_for_segments
from scan_context import HostFanout, scan_score


@dataclass
class Conversation:
    source: tuple
    destination: tuple
    opening_seq: int | None
    segments: list = field(default_factory=list)
    fins: dict = field(default_factory=dict)
    scan_peers: tuple | None = None
    saw_syn_ack: bool = False

    def finish(self, termination, reason=None):
        source, sport = self.source
        destination, dport = self.destination
        scan = scan_score(self.scan_peers, self.saw_syn_ack)
        fields = dict(source=source, sourcePort=sport, destination=destination,
                      destinationPort=dport, startUs=self.segments[0].time_us,
                      endUs=self.segments[-1].time_us, packets=len(self.segments),
                      termination=termination, scanScore=scan,
                      scanContextFlagged=scan is not None and scan >= 0.5)
        if self.opening_seq is None:
            reason = "missing opening SYN"
        if reason:
            return dict(**fields, reason=reason)
        return dict(**fields, flow=statistics_for_segments(self.segments))


class FlowTable:
    def __init__(self, idle_us=120_000_000, segment_budget=65536):
        self.active = OrderedDict()
        self.idle_us = idle_us
        self.budget = segment_budget
        self.segments = 0
        self.scan_history = HostFanout()

    def remove(self, key, termination, reason=None):
        flow = self.active.pop(key)
        self.segments -= len(flow.segments)
        return flow.finish(termination, reason)

    def expire(self, now):
        while self.active:
            key, oldest = next(iter(self.active.items()))
            if now - oldest.segments[-1].time_us < self.idle_us:
                break
            yield self.remove(key, "idle")

    def consume(self, packet):
        now = int(packet.time * 1_000_000)
        yield from self.expire(now)
        ip = packet.getlayer(IP)
        if ip is None or ip.proto != 6 or not isinstance(ip.payload, TCP) or ip.frag or ip.flags.MF:
            return
        tcp = ip.payload
        source, dest = (ip.src, tcp.sport), (ip.dst, tcp.dport)
        key = tuple(sorted((source, dest)))
        opening = tcp.flags.S and not tcp.flags.A
        flow = self.active.get(key)
        if flow and opening and (source != flow.source or tcp.seq != flow.opening_seq):
            yield self.remove(key, "tuple reused", "previous connection incomplete")
        while self.segments >= self.budget:
            yield self.remove(next(iter(self.active)), "capacity", "segment budget reached")
        if key not in self.active:
            self.active[key] = Conversation(source, dest, tcp.seq if opening else None)
        flow = self.active[key]
        if opening:
            features = self.scan_history.features(now, ip.src, ip.dst, tcp.dport)
            if not flow.segments:
                flow.scan_peers = features
        forward = source == flow.source
        if not forward and tcp.flags.S and tcp.flags.A:
            flow.saw_syn_ack = True
        header = 4 * tcp.dataofs
        payload = ip.len - 4 * ip.ihl - header
        flow.segments.append(Segment(now, forward, payload, header, int(tcp.flags), tcp.window))
        self.segments += 1
        self.active.move_to_end(key)
        if tcp.flags.R:
            yield self.remove(key, "reset")
            return
        if tcp.flags.F:
            flow.fins.setdefault(forward, (tcp.seq + payload + 1) % (2**32))
        elif len(flow.fins) == 2 and tcp.flags.A and tcp.ack == flow.fins[not forward]:
            yield self.remove(key, "closed")

    def finish(self):
        while self.active:
            yield self.remove(next(iter(self.active)), "EOF", "connection incomplete at end of capture")


def read_packets(stream, queue):
    try:
        with PcapReader(stream) as reader:
            for packet in reader:
                queue.put(packet)
    except Exception as exc:
        queue.put(exc)
    finally:
        queue.put(None)


def capture_events(stream):
    # The bounded queue permits idle expiry even when the interface goes quiet.
    queue = Queue(maxsize=64)
    Thread(target=read_packets, args=(stream, queue), daemon=True).start()
    table = FlowTable()
    clock, last_us = monotonic(), 0
    while True:
        try:
            packet = queue.get(timeout=1)
        except Empty:
            yield from table.expire(last_us + int((monotonic() - clock) * 1_000_000))
            continue
        if isinstance(packet, Exception):
            raise packet
        if packet is None:
            break
        last_us, clock = int(packet.time * 1_000_000), monotonic()
        yield from table.consume(packet)
    yield from table.finish()


if __name__ == "__main__":
    for event in capture_events(sys.stdin.buffer):
        print(json.dumps(event, allow_nan=False), flush=True)
