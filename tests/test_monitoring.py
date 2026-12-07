import unittest

from auto_monitoring.runtime import (
    IfaceCounters,
    ResourceIncidentTracker,
    counter_delta,
    cpu_usage_percent,
    parse_listening_ports,
    parse_net_dev,
    parse_proc_net_sockets,
)


class MonitoringTests(unittest.TestCase):
    def test_network_parser_keeps_correct_columns(self) -> None:
        sample = (
            "Inter-| Receive | Transmit\n"
            " face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n"
            " eth0: 500 4 3 2 0 0 0 0 900 7 5 4 0 0 0 0\n"
        )
        counters = parse_net_dev(sample)["eth0"]
        self.assertEqual(counters, IfaceCounters(500, 4, 3, 2, 900, 7, 5, 4))

    def test_counter_reset_counts_from_zero(self) -> None:
        self.assertEqual(counter_delta(5000, 100), 100)
        self.assertEqual(counter_delta(100, 150), 50)

    def test_cpu_first_sample_and_negative_idle_are_skipped(self) -> None:
        self.assertIsNone(cpu_usage_percent(None, (100, 50)))
        self.assertEqual(cpu_usage_percent((100, 50), (200, 100)), 50.0)
        self.assertIsNone(cpu_usage_percent((100, 50), (200, 49)))

    def test_listening_port_fallback_matches_ss_normalization(self) -> None:
        ss = "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"
        proc = (
            "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
            "0: 00000000:0016 00000000:0000 0A 0 0 0 0 0 0 0 123 1 0 0 0 0 0\n"
        )
        self.assertEqual(parse_listening_ports(ss), {"tcp *:22"})
        self.assertEqual(parse_proc_net_sockets(proc, "tcp", False), {"tcp *:22"})

    def test_incident_tracker_debounces_and_resolves(self) -> None:
        tracker = ResourceIncidentTracker(persistence_samples=2, recovery_minutes=1)
        events = [
            tracker.observe("cpu", bad, now=timestamp)
            for timestamp, bad in ((0, True), (1, True), (2, False), (3, False), (64, False))
        ]
        self.assertEqual(events, [None, "triggered", None, None, "resolved"])


if __name__ == "__main__":
    unittest.main()
