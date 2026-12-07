import unittest

from scan_context import HostFanout, scan_score


class ContextTests(unittest.TestCase):
    def test_counts_all_services_and_current_service_at_the_same_instant(self):
        sensor = HostFanout()
        self.assertEqual(sensor.features(0, "one", "first", 80), (1, 1))
        self.assertEqual(sensor.features(1, "one", "second", 443), (2, 1))
        self.assertEqual(sensor.features(2, "one", "second", 80), (2, 2))
        self.assertIsNone(sensor.features(1, "one", "late", 443))

    def test_packaged_model_handles_unknown_single_peer_and_responder(self):
        self.assertIsNone(scan_score(None, False))
        self.assertEqual(scan_score((1, 1), False), 0.0)
        self.assertEqual(scan_score((16, 1), False), 0.0)
        self.assertGreater(scan_score((16, 4), False), 0.5)
        self.assertLess(scan_score((16, 4), True), 0.5)

    def test_requires_distinct_peers_on_same_service_from_one_host(self):
        detector = HostFanout(window_us=10, max_hosts=2)
        self.assertEqual(detector.observe(0, "one", "peer", 42), 1)
        self.assertEqual(detector.observe(1, "one", "peer", 42), 1)
        self.assertEqual(detector.observe(2, "two", "other", 42), 1)
        self.assertEqual(detector.observe(3, "one", "other", 60), 1)
        self.assertEqual(detector.observe(4, "one", "other", 42), 2)
        self.assertEqual(detector.observe(15, "one", "third", 42), 1)

    def test_bounds_and_late_input(self):
        detector = HostFanout(max_hosts=2, max_groups=2)
        for time in range(10):
            detector.observe(time, "one", time, 42)
        self.assertEqual(len(detector.groups["one", 42]), 2)
        self.assertIsNone(detector.observe(1, "one", "late", 42))
        for time in range(10, 20):
            detector.observe(time, time, "peer", 42)
        self.assertEqual(len(detector.groups), 2)


if __name__ == "__main__":
    unittest.main()
