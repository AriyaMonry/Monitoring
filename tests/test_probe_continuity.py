import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import Mock, patch

from auto_monitoring import runtime


class VmstatSampleTests(unittest.TestCase):
    def test_unreadable_or_missing_counters_are_not_zero_samples(self):
        with patch.object(Path, "read_text", side_effect=OSError("unreadable")):
            with self.assertRaises(OSError):
                runtime.get_vmstat()
        for text in ("", "pswpin 20\n", "pswpin invalid\npswpout 30\n", "pswpin -1\npswpout 0\n"):
            with self.subTest(text=text), patch.object(Path, "read_text", return_value=text):
                with self.assertRaises(ValueError):
                    runtime.get_vmstat()

    def test_valid_zero_swap_counters_remain_valid(self):
        with patch.object(Path, "read_text", return_value="pswpin 0\npswpout 0\npgfault 21\n"):
            self.assertEqual(runtime.get_vmstat()["pswpout"], 0)

    def test_invalid_rate_inputs_do_not_generate_measurements(self):
        for previous, current, elapsed in (
            ([1, 1], [2, 2], float("nan")),
            ([1, 1], [float("inf"), 2], 1),
            ([1, 1], [2, 2], 0),
            (3, [2, 2], 1),
            ([1, 1], [-1, 2], 1),
        ):
            with self.subTest(previous=previous, current=current, elapsed=elapsed):
                self.assertIsNone(runtime.swap_activity_rate(previous, current, elapsed))


class ConfigurationReloadTests(unittest.TestCase):
    def test_required_config_does_not_fall_back_to_defaults_when_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "missing.ini"
            self.assertEqual(runtime.load_config(path), runtime.default_config())
            with self.assertRaises(FileNotFoundError):
                runtime.load_config(path, required=True)

    def test_daemon_keeps_last_config_for_symlink_unicode_or_deletion_race(self):
        for error in (
            runtime.AgentError("refusing symlink"),
            UnicodeDecodeError("utf8", b"\xff", 0, 1, "invalid"),
            FileNotFoundError("removed during reload"),
        ):
            with self.subTest(error=type(error).__name__), ExitStack() as stack:
                shutdown = runtime.Shutdown()
                shutdown.install_handlers = Mock()
                cfg = runtime.default_config()
                cfg["thresholds"]["cpu"] = 93
                stack.enter_context(patch.object(runtime, "Shutdown", return_value=shutdown))
                config_path = Mock(exists=Mock(return_value=True))
                stack.enter_context(patch.object(runtime, "CONFIG_PATH", config_path))
                load = stack.enter_context(patch.object(runtime, "load_config", side_effect=error))
                stack.enter_context(patch.object(runtime, "configure_logging_from_config"))
                stack.enter_context(patch.object(runtime, "sd_notify"))

                def one_cycle(actual):
                    self.assertIs(actual, cfg)
                    shutdown.stop.set()
                    return True

                stack.enter_context(patch.object(runtime, "run_agent_once", side_effect=one_cycle))
                with self.assertLogs(runtime.LOGGER, level="ERROR"):
                    self.assertEqual(runtime.run_forever(cfg), 0)
                load.assert_called_once_with(config_path, required=True)


class ProbeContinuityTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.cfg = runtime.default_config()
        self.cfg["features"] = dict.fromkeys(self.cfg["features"], False)
        self.cfg["monitoring"].update(persistence_samples=2, recovery_minutes=1)
        self.state = {}
        self.stack.enter_context(patch.object(runtime, "load_state", return_value=self.state))
        self.stack.enter_context(patch.object(runtime, "save_state"))
        self.stack.enter_context(patch.object(runtime, "flush_outbox", return_value=0))
        self.stack.enter_context(patch.object(runtime, "AlertSender"))
        self.stack.enter_context(patch.object(runtime, "detect_container", return_value=False))
        self.stack.enter_context(patch.object(runtime, "get_cpu_count", return_value=1))
        self.boot = self.stack.enter_context(patch.object(runtime, "boot_id", return_value="test-boot"))
        self.mem = self.stack.enter_context(patch.object(runtime, "get_meminfo", return_value={"SwapTotal": 100, "SwapFree": 100}))
        self.vm = self.stack.enter_context(patch.object(runtime, "get_vmstat", return_value={"pswpin": 0, "pswpout": 0}))
        self.load = self.stack.enter_context(patch.object(runtime, "get_load_average", return_value=0))
        self.stack.enter_context(patch.object(runtime.LOGGER, "exception"))

    def cycle(self, now):
        with patch.object(runtime.time, "time", return_value=now):
            return runtime._run_cycle(self.cfg)

    def titles(self):
        return [alert["title"] for alert in self.state.get("outbox", [])]

    def test_load_swap_activity_and_reboot_failures_emit_one_blind_alert(self):
        for name, feature, failing in (
            ("load", "load", self.load),
            ("swap_activity", "swap", self.vm),
            ("reboot", "reboot", self.boot),
        ):
            with self.subTest(probe=name):
                self.state.clear()
                self.cfg["features"] = dict.fromkeys(self.cfg["features"], False)
                self.cfg["features"][feature] = True
                failing.side_effect = OSError("probe unavailable")
                try:
                    for now in (100, 110, 120):
                        self.assertFalse(self.cycle(now))
                    self.assertEqual(self.state["probe_failures"][name], 3)
                    self.assertEqual(self.titles().count(f"👁️ Probe '{name}' is blind"), 1)
                finally:
                    failing.side_effect = None

    def test_disabled_probe_preserves_blindness_until_observed_recovery(self):
        self.state.update(probe_failures={"journal": 3}, blind_alerted={"journal": True})
        with patch.object(runtime, "read_journal", return_value=([], None, False)) as journal:
            self.assertTrue(self.cycle(100))
            journal.assert_not_called()
            self.assertNotIn("👁️ Probe 'journal' recovered", self.titles())
            self.assertEqual(self.state["probe_failures"]["journal"], 0)
            self.assertTrue(self.state["blind_alerted"]["journal"])
            self.cfg["features"]["oom"] = True
            self.assertTrue(self.cycle(110))
            self.assertEqual(self.titles().count("👁️ Probe 'journal' recovered"), 1)

    def test_disabled_probe_breaks_consecutive_failure_count(self):
        self.state["probe_failures"] = {"load": 1}
        self.assertTrue(self.cycle(100))
        self.cfg["features"]["load"] = True
        self.load.side_effect = OSError("no data")
        self.assertFalse(self.cycle(110))
        self.assertEqual(self.state["probe_failures"]["load"], 1)
        self.assertNotIn("👁️ Probe 'load' is blind", self.titles())

    def test_failed_swap_sample_preserves_alert_baseline_and_sample_time(self):
        self.cfg["features"]["swap"] = True
        self.cfg["thresholds"]["swap_rate_pages_per_s"] = 10
        self.state.update(last_swap_activity=[100, 100], last_swap_activity_time=100, swap_activity_alerted=True)
        self.vm.side_effect = OSError("unreadable")
        self.assertFalse(self.cycle(110))
        self.assertEqual(self.state["last_swap_activity"], [100, 100])
        self.assertEqual(self.state["last_swap_activity_time"], 100)
        self.assertTrue(self.state["swap_activity_alerted"])
        self.assertNotIn("🔁 Swap Thrashing ended", self.titles())
        self.vm.side_effect = None
        self.vm.return_value = {"pswpin": 210, "pswpout": 100}
        self.assertTrue(self.cycle(120))
        self.assertIn("🔁 Swap Thrashing ended", self.titles())
        self.assertEqual(self.state["last_swap_activity_time"], 120)

    def test_missing_swap_keys_are_failed_probe_data(self):
        self.cfg["features"]["swap"] = True
        self.vm.return_value = {}
        for now in (100, 110):
            self.assertFalse(self.cycle(now))
        self.assertIn("👁️ Probe 'swap_activity' is blind", self.titles())
        self.assertNotIn("last_swap_activity", self.state)

    def test_reenable_counter_probes_uses_fresh_baselines(self):
        self.state.update(last_cpu_ticks=[100, 100], last_swap_activity=[0, 0], last_swap_activity_time=10)
        self.assertTrue(self.cycle(100))
        self.assertNotIn("last_cpu_ticks", self.state)
        self.assertNotIn("last_swap_activity", self.state)
        self.assertNotIn("last_swap_activity_time", self.state)
        self.cfg["features"].update(cpu=True, swap=True)
        self.vm.return_value = {"pswpin": 99999, "pswpout": 99999}
        with patch.object(runtime, "get_cpu_ticks", return_value=(10000, 100)):
            self.assertTrue(self.cycle(110))
        self.assertNotIn("🔁 Swap Thrashing", self.titles())
        self.assertNotIn("CPU alert", self.titles())
        self.assertEqual(self.state["last_swap_activity_time"], 110)

    def test_reboot_discards_counter_sample_timestamp(self):
        self.cfg["features"].update(swap=True, reboot=True)
        self.state.update(boot_id="old-boot", last_swap_activity=[0, 0], last_swap_activity_time=10)
        self.vm.return_value = {"pswpin": 99999, "pswpout": 99999}
        self.assertTrue(self.cycle(110))
        self.assertNotIn("🔁 Swap Thrashing", self.titles())
        self.assertEqual(self.state["last_swap_activity"], [99999, 99999])
        self.assertEqual(self.state["last_swap_activity_time"], 110)

    def test_invalid_memory_calculation_does_not_skip_later_probes(self):
        self.cfg["features"].update(ram=True, listening_ports=True)
        self.mem.return_value = {"MemTotal": "invalid", "MemAvailable": 0}
        with patch.object(runtime, "get_listening_ports", return_value=set()) as ports:
            self.assertFalse(self.cycle(110))
        ports.assert_called_once()
        self.assertEqual(self.state["probe_failures"]["memory"], 1)

    def test_invalid_persisted_ssh_summary_does_not_skip_later_probes(self):
        self.cfg["features"].update(ssh_failures=True, listening_ports=True)
        self.state["ssh_window"] = {"started": "invalid", "total": 1}
        with patch.object(runtime, "read_journal", return_value=([], None, False)), patch.object(
            runtime, "get_listening_ports", return_value=set()
        ) as ports:
            self.assertFalse(self.cycle(110))
        ports.assert_called_once()
        self.assertEqual(self.state["probe_failures"]["journal"], 1)

    def test_missing_sample_breaks_bad_sample_persistence(self):
        self.cfg["features"]["load"] = True
        self.load.return_value = 2
        self.assertTrue(self.cycle(100))
        self.load.side_effect = OSError("no sample")
        self.assertFalse(self.cycle(110))
        self.load.side_effect = None
        self.assertTrue(self.cycle(120))
        self.assertNotIn("LOAD alert", self.titles())
        self.assertTrue(self.cycle(130))
        self.assertEqual(self.titles().count("LOAD alert"), 1)

    def test_failed_or_disabled_sample_restarts_healthy_recovery_window(self):
        for missing in ("failure", "disabled"):
            with self.subTest(missing=missing):
                self.state.clear()
                self.cfg["features"]["load"] = True
                self.load.return_value = 2
                self.assertTrue(self.cycle(100))
                self.assertTrue(self.cycle(110))
                self.load.return_value = 0
                self.assertTrue(self.cycle(120))
                if missing == "failure":
                    self.load.side_effect = OSError("no sample")
                    self.assertFalse(self.cycle(150))
                    self.load.side_effect = None
                else:
                    self.cfg["features"]["load"] = False
                    self.assertTrue(self.cycle(150))
                    self.cfg["features"]["load"] = True
                self.assertTrue(self.cycle(190))
                self.assertNotIn("LOAD resolved", self.titles())
                self.assertTrue(self.cycle(250))
                self.assertEqual(self.titles().count("LOAD resolved"), 1)


if __name__ == "__main__":
    unittest.main()
