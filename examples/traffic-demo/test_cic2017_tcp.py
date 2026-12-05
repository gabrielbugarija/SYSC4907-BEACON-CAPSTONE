import unittest

from cic2017_tcp import Segment, statistics_for_segments


class ExportTests(unittest.TestCase):
    def test_thursday_row_91520(self):
        segments = [Segment(0, True, 0, 32, 0x11, 260),
                    Segment(78, False, 0, 32, 0x10, 236)]
        row = statistics_for_segments(segments)
        self.assertEqual(row["total_length_of_fwd_packets"], 0)
        self.assertEqual(row["fwd_header_length"], 32)
        self.assertEqual(row["flow_iat_mean"], 78)
        self.assertEqual(row["ack_flag_count"], 1)
        self.assertEqual(row["urg_flag_count"], 1)
        self.assertEqual(row["fin_flag_count"], 0)

    def test_nonempty_first_segment_and_last_reverse_window(self):
        segments = [Segment(0, True, 12, 20, 0x18, 20),
                    Segment(20, False, 0, 32, 0x10, 90),
                    Segment(50, False, 0, 32, 0x10, 60)]
        row = statistics_for_segments(segments)
        self.assertEqual(row["total_length_of_fwd_packets"], 12)
        self.assertEqual(row["packet_length_mean"], 6)
        self.assertEqual(row["average_packet_size"], 8)
        self.assertEqual(row["init_win_bytes_backward"], 60)
        self.assertEqual(row["bwd_iat_total"], 30)


if __name__ == "__main__":
    unittest.main()
