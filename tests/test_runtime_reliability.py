import unittest
from contextlib import ExitStack
from unittest.mock import Mock, patch

from auto_monitoring import runtime


class CycleReliabilityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.cfg = runtime.default_config()
        self.cfg["features"] = dict.fromkeys(self.cfg["features"], False)
        self.state = {}
        self.stack.enter_context(patch.object(runtime, "load_state", return_value=self.state))
        self.save = self.stack.enter_context(patch.object(runtime, "save_state"))
        self.flush = self.stack.enter_context(patch.object(runtime, "flush_outbox", return_value=0))
        self.stack.enter_context(patch.object(runtime, "AlertSender"))
        self.stack.enter_context(patch.object(runtime, "boot_id", return_value="test-boot"))
        self.stack.enter_context(patch.object(runtime, "detect_container", return_value=False))
        self.stack.enter_context(patch.object(runtime, "get_cpu_count", return_value=2))
        self.stack.enter_context(patch.object(runtime, "uptime_seconds", return_value=1000))
        self.journal = self.stack.enter_context(
            patch.object(runtime, "read_journal", return_value=([], None, False))
        )
        self.systemd = self.stack.enter_context(
            patch.object(runtime, "systemd_failed_units", return_value=set())
        )
        self.ntp = self.stack.enter_context(
            patch.object(runtime, "timedatectl_ntp_state", return_value=True)
        )
        self.ports = self.stack.enter_context(
            patch.object(runtime, "get_listening_ports", return_value=set())
        )

    def test_probe_exceptions_do_not_abort_other_probes_or_blindness_tracking(self) -> None:
        probes = (
            ("journal", self.journal),
            ("systemd", self.systemd),
            ("time_sync", self.ntp),
            ("ports", self.ports),
        )
        for name, failing_probe in probes:
            with self.subTest(probe=name):
                self.state.clear()
                for _, probe in probes:
                    probe.reset_mock()
                    probe.side_effect = None
                self.cfg["features"].update(
                    ssh_failures=True, systemd_services=True, time_sync=True, listening_ports=True
                )
                failing_probe.side_effect = OSError("probe unavailable")
                with self.assertLogs(runtime.LOGGER, level="ERROR"):
                    self.assertFalse(runtime._run_cycle(self.cfg))
                for _, probe in probes:
                    probe.assert_called_once()
                self.assertEqual(self.state["probe_failures"][name], 1)
                self.save.assert_called_with(self.state)

    def test_repeated_journal_failure_queues_blind_alert(self) -> None:
        self.cfg["features"]["ssh_failures"] = True
        self.cfg["monitoring"]["persistence_samples"] = 2
        self.journal.side_effect = OSError("journal unavailable")
        with self.assertLogs(runtime.LOGGER, level="ERROR"):
            self.assertFalse(runtime._run_cycle(self.cfg))
            self.assertFalse(runtime._run_cycle(self.cfg))
        self.assertEqual(self.state["probe_failures"]["journal"], 2)
        self.assertTrue(self.state["blind_alerted"]["journal"])
        self.assertTrue(any("journal' is blind" in alert["title"] for alert in self.state["outbox"]))

    def test_save_failure_marks_cycle_unsuccessful(self) -> None:
        self.save.side_effect = OSError("disk full")
        with self.assertLogs(runtime.LOGGER, level="ERROR"):
            self.assertFalse(runtime._run_cycle(self.cfg))

    def test_checkpoint_failure_marks_cycle_unsuccessful_and_final_save_is_attempted(self) -> None:
        self.flush.side_effect = OSError("checkpoint failed")
        with self.assertLogs(runtime.LOGGER, level="ERROR"):
            self.assertFalse(runtime._run_cycle(self.cfg))
        self.save.assert_called_once_with(self.state)

    def test_unexpected_outbox_error_still_attempts_final_save(self) -> None:
        self.flush.side_effect = RuntimeError("unexpected delivery failure")
        with self.assertRaisesRegex(RuntimeError, "unexpected delivery failure"):
            runtime._run_cycle(self.cfg)
        self.save.assert_called_once_with(self.state)

    def test_healthy_cycle_remains_successful(self) -> None:
        self.assertTrue(runtime._run_cycle(self.cfg))
        self.save.assert_called_once_with(self.state)


class DaemonReliabilityTests(unittest.TestCase):
    def run_daemon(self, outcomes):
        shutdown = runtime.Shutdown()
        shutdown.install_handlers = Mock()
        shutdown.wake.wait = Mock(side_effect=lambda _timeout: shutdown.wake.set())
        pending = iter(outcomes)
        count = 0

        def cycle(_cfg):
            nonlocal count
            outcome = next(pending)
            count += 1
            if count == len(outcomes):
                shutdown.stop.set()
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        with ExitStack() as stack:
            stack.enter_context(patch.object(runtime, "Shutdown", return_value=shutdown))
            stack.enter_context(patch.object(runtime, "CONFIG_PATH", Mock(exists=Mock(return_value=False))))
            stack.enter_context(patch.object(runtime, "configure_logging_from_config"))
            stack.enter_context(patch.object(runtime, "run_agent_once", side_effect=cycle))
            notify = stack.enter_context(patch.object(runtime, "sd_notify", return_value=True))
            with self.assertLogs(runtime.LOGGER, level="INFO") as logs:
                result = runtime.run_forever(runtime.default_config())
        return result, [call.args[0] for call in notify.call_args_list], logs.output

    def test_repeated_failed_cycles_exit_for_systemd_restart(self) -> None:
        result, messages, logs = self.run_daemon([False, False, False])
        self.assertEqual(result, 1)
        self.assertTrue(any("Monitoring degraded" in message for message in messages))
        self.assertTrue(any("exiting for restart" in message for message in messages))
        self.assertFalse(any("Monitoring healthy" in message for message in messages))
        self.assertTrue(any("consecutive" in line for line in logs))

    def test_repeated_cycle_exceptions_exit_for_systemd_restart(self) -> None:
        result, messages, _ = self.run_daemon([RuntimeError("broken probe")] * 3)
        self.assertEqual(result, 1)
        self.assertTrue(any("exiting for restart" in message for message in messages))

    def test_success_resets_consecutive_failure_count(self) -> None:
        result, messages, _ = self.run_daemon([False, True, False, True])
        self.assertEqual(result, 0)
        degraded = [message for message in messages if "Monitoring degraded" in message]
        self.assertEqual(len(degraded), 2)
        self.assertTrue(all("1/3" in message for message in degraded))
        self.assertTrue(any("Monitoring healthy" in message for message in messages))
        self.assertFalse(any("exiting for restart" in message for message in messages))

    def test_healthy_shutdown_returns_success(self) -> None:
        result, messages, _ = self.run_daemon([True])
        self.assertEqual(result, 0)
        self.assertTrue(any("Monitoring healthy" in message for message in messages))


if __name__ == "__main__":
    unittest.main()
