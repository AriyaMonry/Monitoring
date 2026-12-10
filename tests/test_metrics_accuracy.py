import subprocess
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from auto_monitoring import runtime


class SshAccuracyTests(unittest.TestCase):
    def test_whitespace_and_spoofed_usernames_keep_the_real_source(self):
        for username in (
            "alice bob",
            "alice\tbob",
            "alice from 8.8.8.8 port 22 ssh2",
        ):
            with self.subTest(username=username):
                message = f"Failed password for invalid user {username} from 203.0.113.9 port 4242 ssh2"
                self.assertTrue(runtime.is_ssh_failed_attempt_line(message))
                self.assertEqual(runtime.ssh_source_ip(message), "203.0.113.9")

    def test_other_ssh_messages_are_not_counted_as_extra_attempts(self):
        for message in (
            "Invalid user alice from 203.0.113.9 port 4242",
            "maximum authentication attempts exceeded for invalid user alice from 203.0.113.9 port 4242",
            "Invalid user Failed password for bob from 203.0.113.9 port 4242",
            "Failed password for alice without a source",
        ):
            with self.subTest(message=message):
                self.assertFalse(runtime.is_ssh_failed_attempt_line(message))

    def test_source_cap_keeps_exact_totals_and_counts_omitted_attempts(self):
        window = runtime.new_ssh_window(0)
        with patch.object(runtime, "SSH_MAX_TRACKED_SOURCES", 2):
            for source in ("192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.3", "192.0.2.1"):
                runtime.record_ssh_failure(window, source)
        self.assertEqual(window["total"], 5)
        self.assertEqual(window["sources"], {"192.0.2.1": 2, "192.0.2.2": 1})
        self.assertEqual(window["untracked_attempts"], 2)


class PortParserAccuracyTests(unittest.TestCase):
    def test_wildcard_families_do_not_collapse(self):
        ipv4 = "tcp LISTEN 0 128 0.0.0.0:443 0.0.0.0:*\n"
        ipv6 = "tcp LISTEN 0 128 [::]:443 [::]:*\n"
        self.assertEqual(runtime.parse_listening_ports(ipv4 + ipv6), {"tcp *:443", "tcp6 *:443"})
        self.assertNotEqual(runtime.parse_listening_ports(ipv4 + ipv6), runtime.parse_listening_ports(ipv4))

    def test_ss_and_proc_ipv6_wildcards_agree(self):
        header = "sl local_address rem_address st\n"
        proc = header + "0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A\n"
        expected = {"tcp6 *:443"}
        self.assertEqual(runtime.parse_proc_net_sockets(proc, "tcp", True), expected)
        self.assertEqual(runtime.parse_listening_ports("tcp LISTEN 0 128 *:443 *:*\n", is_ipv6=True), expected)

    def test_udp_family_and_ephemeral_filter_are_preserved(self):
        text = "udp UNCONN 0 0 [::]:53 [::]:*\nudp UNCONN 0 0 [::]:51820 [::]:*\n"
        self.assertEqual(runtime.parse_listening_ports(text), {"udp6 *:53"})
        self.assertEqual(runtime.parse_listening_ports(text, 65536), {"udp6 *:53", "udp6 *:51820"})

    def test_existing_ignore_patterns_still_match_both_families(self):
        ports = {"tcp *:443", "tcp6 *:443", "udp6 *:53"}
        self.assertEqual(runtime.filter_ignored_ports(ports, ["tcp *:443"]), {"udp6 *:53"})
        self.assertEqual(runtime.filter_ignored_ports(ports, ["tcp6 *:443"]), {"tcp *:443", "udp6 *:53"})

    def test_ss_collector_queries_both_families(self):
        with patch.object(runtime, "ephemeral_port_start", return_value=32768), patch.object(
            runtime.shutil, "which", return_value="/usr/bin/ss"
        ), patch.object(runtime, "run_command", side_effect=[
            subprocess.CompletedProcess([], 0, "tcp LISTEN 0 128 *:443 *:*\n", ""),
            subprocess.CompletedProcess([], 0, "tcp LISTEN 0 128 *:443 *:*\n", ""),
        ]) as command:
            self.assertEqual(runtime.get_listening_ports(), {"tcp *:443", "tcp6 *:443"})
        self.assertEqual([call.args[0][-1] for call in command.call_args_list], ["-4", "-6"])

    def test_partial_ss_result_is_discarded_before_proc_fallback(self):
        with patch.object(runtime, "ephemeral_port_start", return_value=32768), patch.object(
            runtime.shutil, "which", return_value="/usr/bin/ss"
        ), patch.object(runtime, "run_command", side_effect=[
            subprocess.CompletedProcess([], 0, "tcp LISTEN 0 128 *:443 *:*\n", ""),
            subprocess.CompletedProcess([], 1, "", "failed"),
        ]), patch.object(runtime, "_get_listening_ports_from_proc", return_value={"udp *:53"}):
            with self.assertLogs(runtime.LOGGER, level="WARNING"):
                self.assertEqual(runtime.get_listening_ports(), {"udp *:53"})

    def test_unreadable_proc_table_does_not_report_partial_listener_set(self):
        with patch.object(runtime.Path, "exists", return_value=True), patch.object(
            runtime.Path, "read_text", side_effect=["sl local_address rem_address st\n", PermissionError("denied")]
        ):
            with self.assertLogs(runtime.LOGGER, level="WARNING"):
                self.assertIsNone(runtime._get_listening_ports_from_proc(32768))


class AccuracyCycleTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.cfg = runtime.default_config()
        self.cfg["features"] = dict.fromkeys(self.cfg["features"], False)
        self.state = {}
        self.read_state = runtime.load_state
        self.write_state = runtime.save_state
        for name, kwargs in (
            ("load_state", {"return_value": self.state}),
            ("save_state", {}),
            ("flush_outbox", {"return_value": 0}),
            ("AlertSender", {}),
            ("boot_id", {"return_value": "test-boot"}),
            ("detect_container", {"return_value": False}),
            ("get_cpu_count", {"return_value": 2}),
        ):
            self.stack.enter_context(patch.object(runtime, name, **kwargs))

    def test_legacy_port_migration_is_quiet_then_detects_family_loss(self):
        self.cfg["features"]["listening_ports"] = True
        # Use the real state reader so migration covers serialized legacy keys.
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            path.write_text('{"schema_version":2,"ports":["tcp *:443"]}', encoding="utf8")
            self.state.update(self.read_state(path))
        with patch.object(runtime, "get_listening_ports", side_effect=[
            {"tcp *:443", "tcp6 *:443"}, {"tcp *:443"},
        ]):
            self.assertTrue(runtime._run_cycle(self.cfg))
            self.assertEqual(self.state.get("outbox", []), [])
            self.assertEqual(self.state["ports"], {"tcp *:443", "tcp6 *:443"})
            self.assertEqual(self.state["port_key_version"], runtime.PORT_KEY_VERSION)
            self.assertTrue(runtime._run_cycle(self.cfg))
        alerts = self.state["outbox"]
        self.assertEqual(len(alerts), 1)
        self.assertIn("Removed:\ntcp6 *:443", alerts[0]["body"])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            self.write_state(self.state, path)
            reloaded = self.read_state(path)
        self.assertEqual(reloaded["ports"], {"tcp *:443"})
        self.assertEqual(reloaded["port_key_version"], runtime.PORT_KEY_VERSION)

    def test_new_ipv6_exposure_alerts_with_current_baseline(self):
        self.cfg["features"]["listening_ports"] = True
        self.state.update(ports={"tcp *:443"}, port_key_version=runtime.PORT_KEY_VERSION)
        with patch.object(runtime, "get_listening_ports", return_value={"tcp *:443", "tcp6 *:443"}):
            self.assertTrue(runtime._run_cycle(self.cfg))
        self.assertIn("Added:\ntcp6 *:443", self.state["outbox"][0]["body"])

    def test_legacy_migration_still_detects_a_genuinely_new_port(self):
        self.cfg["features"]["listening_ports"] = True
        self.state["ports"] = {"tcp *:22"}
        with patch.object(runtime, "get_listening_ports", return_value={"tcp *:22", "tcp6 *:443"}):
            self.assertTrue(runtime._run_cycle(self.cfg))
        self.assertIn("Added:\ntcp *:443", self.state["outbox"][0]["body"])

    def test_legacy_ignore_patterns_suppress_both_family_changes(self):
        self.cfg["features"]["listening_ports"] = True
        self.cfg["monitoring"]["port_ignore_patterns"] = "tcp *:443"
        self.state.update(ports={"tcp *:443"}, port_key_version=runtime.PORT_KEY_VERSION)
        with patch.object(runtime, "get_listening_ports", return_value={"tcp6 *:443"}):
            self.assertTrue(runtime._run_cycle(self.cfg))
        self.assertEqual(self.state.get("outbox", []), [])
        self.assertEqual(self.state["ports"], set())

    def test_malformed_saved_ports_fail_the_probe_without_false_changes(self):
        self.cfg["features"]["listening_ports"] = True
        self.state["ports"] = "tcp *:443"
        with patch.object(runtime, "get_listening_ports", return_value={"tcp *:443"}):
            with self.assertLogs(runtime.LOGGER, level="ERROR"):
                self.assertFalse(runtime._run_cycle(self.cfg))
        self.assertEqual(self.state["ports"], "tcp *:443")
        self.assertEqual(self.state["probe_failures"]["ports"], 1)
        self.assertEqual(self.state.get("outbox", []), [])

    def test_capped_legacy_ssh_window_marks_rankings_partial(self):
        self.cfg["features"]["ssh_failures"] = True
        self.state["ssh_window"] = {"started": 0, "total": 12000, "sources": {"192.0.2.1": 1}}
        with patch.object(runtime, "read_journal", return_value=([], "cursor", False)), patch.object(
            runtime.time, "time", return_value=50000
        ):
            self.assertTrue(runtime._run_cycle(self.cfg))
        body = self.state["outbox"][0]["body"]
        self.assertIn("Total failures: 12000", body)
        self.assertIn("Top tracked sources (partial)", body)
        self.assertIn("11999 attempts", body)
        self.assertIn("largest source may be absent", body)
        self.assertEqual(self.state["ssh_window"]["untracked_attempts"], 0)


if __name__ == "__main__":
    unittest.main()
