"""Regression checks for passive IPv4/TCP flow lifecycle and capture coverage."""
import unittest
from decimal import Decimal

from scapy.all import IP, TCP, UDP

from packet_stream import FlowTable


def packet(flags, stamp, *, reverse=False, seq=100, ack=0, port=12000):
    a, b = (("192.0.2.1", port), ("192.0.2.2", 80))
    if reverse:
        a, b = b, a
    value = IP(bytes(IP(src=a[0], dst=b[0]) /
                     TCP(sport=a[1], dport=b[1], seq=seq, ack=ack, flags=flags)))
    value.time = Decimal(stamp) / 1_000_000
    return value


class PacketStreamTests(unittest.TestCase):
    def test_refused_syn_is_scored_on_reset(self):
        table = FlowTable()
        self.assertEqual(list(table.consume(packet("S", 0))), [])
        result, = table.consume(packet("RA", 11, reverse=True, ack=101))
        self.assertEqual((result["packets"], result["termination"]), (2, "reset"))
        self.assertEqual(result["flow"]["flow_duration"], 11)
        self.assertEqual(result["flow"]["total_backward_packets"], 1)
        self.assertEqual(list(table.finish()), [])

    def test_counts_final_ack_for_bidirectional_fin(self):
        table = FlowTable()
        for p in [packet("S", 0), packet("FA", 5, seq=101),
                  packet("FA", 7, reverse=True, seq=345, ack=102)]:
            self.assertEqual(list(table.consume(p)), [])
        result, = table.consume(packet("A", 9, seq=102, ack=346))
        self.assertEqual(result["termination"], "closed")
        self.assertEqual(result["flow"]["total_fwd_packets"], 3)

    def test_incomplete_and_midstream_are_accounted_for(self):
        table = FlowTable()
        list(table.consume(packet("S", 0)))
        result, = table.finish()
        self.assertIn("reason", result)
        self.assertNotIn("flow", result)
        result, = table.consume(packet("R", 100))
        self.assertEqual(result["reason"], "missing opening SYN")

    def test_reused_tuple_and_retransmission(self):
        table = FlowTable()
        list(table.consume(packet("S", 0)))
        self.assertEqual(list(table.consume(packet("S", 5))), [])
        old, = table.consume(packet("S", 20, seq=345))
        self.assertEqual((old["termination"], old["packets"]), ("tuple reused", 2))
        end, = table.finish()
        self.assertEqual(end["startUs"], 20)

    def test_expiry_while_other_traffic_arrives(self):
        table = FlowTable(idle_us=100)
        list(table.consume(packet("S", 1)))
        other = IP()/UDP()
        other.time = Decimal(101) / 1_000_000
        expired, = table.consume(other)
        self.assertEqual((expired["termination"], expired["packets"]), ("idle", 1))

    def test_capacity_evictions_are_reported(self):
        table = FlowTable(segment_budget=2)
        list(table.consume(packet("S", 1)))
        list(table.consume(packet("S", 2, port=12001)))
        evicted, = table.consume(packet("S", 3, port=12002))
        self.assertEqual((evicted["termination"], evicted["sourcePort"]), ("capacity", 12000))
        self.assertNotIn("flow", evicted)
        self.assertEqual(len(list(table.finish())), 2)
        self.assertEqual(table.segments, 0)


if __name__ == "__main__":
    unittest.main()
