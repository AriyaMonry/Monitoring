"""Exercise log selection against stderr-style journald records."""

import io
import json
import subprocess
import unittest
from unittest import mock

from auto_monitoring import cli, logs


def record(message, **fields):
    entry = {
        "MESSAGE": message, "_STREAM_ID": "stderr-stream", "_PID": "42",
        "_BOOT_ID": "boot", "SYSLOG_IDENTIFIER": "auto-monitoring", "_TRANSPORT": "stdout",
        # stderr's journal priority does not identify the Python log level.
        "PRIORITY": "6",
    }
    entry.update(fields)
    return json.dumps(entry) + "\n"


def header(level, message):
    return f"2026-12-12T08:00:00+0000 {level} [auto-monitoring] pid=42 {message}"


class FakeProcess:
    def __init__(self, data="", returncode=0):
        self.stdout = io.StringIO(data)
        self.returncode = returncode
        self.done = False
        self.terminated = False
        self.killed = False

    def wait(self, timeout=None):
        self.done = True
        return self.returncode

    def poll(self):
        return self.returncode if self.done else None

    def terminate(self):
        self.terminated = True

    def kill(self):
        self.killed = True


class JournalFilterTests(unittest.TestCase):
    def test_warning_and_error_are_exact_and_ignore_journal_priority(self):
        data = [record(header(level, level.lower())) for level in logs.LOG_LEVELS]
        messages = list(logs.filter_journal_messages(data, ("WARNING", "ERROR")))
        self.assertEqual(messages, [header("WARNING", "warning"), header("ERROR", "error")])

    def test_traceback_continuations_keep_their_streams_and_levels(self):
        records = [
            record("orphan traceback line"),
            record(header("ERROR", "failed cycle")),
            record("Traceback (most recent call last):"),
            record(header("INFO", "another worker"), _STREAM_ID="other"),
            record("  File 'monitor.py', line 1"),
            record("RuntimeError: failure"),
            record("worker continuation", _STREAM_ID="other"),
            record("Started Auto-Monitoring.", SYSLOG_IDENTIFIER="systemd", _PID="1"),
            record(header("WARNING", "slow cycle")),
            record("warning context"),
            record(header("INFO", "healthy")),
            record("info context"),
        ]
        self.assertEqual(list(logs.filter_journal_messages(records, ("ERROR", "WARNING"))), [
            header("ERROR", "failed cycle"), "Traceback (most recent call last):",
            "  File 'monitor.py', line 1", "RuntimeError: failure",
            header("WARNING", "slow cycle"), "warning context",
        ])

    def test_multiline_and_binary_messages_survive_malformed_records(self):
        multiline = header("ERROR", "failed") + "\nTraceback\nValueError: boom"
        records = ["not json", "[]", "null", "-- Boot --", record(None), record(["bad"]),
                   record(list(multiline.encode("utf-8")))]
        self.assertEqual(list(logs.filter_journal_messages(records, ("ERROR",))), [multiline])

    def test_fallback_pid_and_boot_prevent_cross_process_continuations(self):
        entries = [
            record(header("ERROR", "failed"), _STREAM_ID=None),
            record("matching continuation", _STREAM_ID=None),
            record("different process", _STREAM_ID=None, _PID="43"),
            record("different boot", _STREAM_ID=None, _BOOT_ID="new-boot"),
        ]
        self.assertEqual(list(logs.filter_journal_messages(entries, ("ERROR",))), [
            header("ERROR", "failed"), "matching continuation",
        ])

    def test_stdout_alert_blocks_do_not_inherit_traceback_severity(self):
        for stream_id in ("shared-stream", None):
            with self.subTest(stream_id=stream_id):
                messages = [
                    header("ERROR", "failed cycle"),
                    "Traceback (most recent call last):",
                    "RuntimeError: failure",
                    "[INFO] CPU resolved",
                    "Host: production",
                    "Time: 2026-12-12T08:00:00Z",
                    "CPU healthy",
                    header("ERROR", "failed again"),
                    "Traceback (most recent call last):",
                    "ValueError: bad sample",
                ]
                records = [record(message, _STREAM_ID=stream_id) for message in messages]
                self.assertEqual(list(logs.filter_journal_messages(records, ("ERROR",))), [
                    header("ERROR", "failed cycle"),
                    "Traceback (most recent call last):", "RuntimeError: failure",
                    header("ERROR", "failed again"),
                    "Traceback (most recent call last):", "ValueError: bad sample",
                ])

    def test_parse_levels_normalizes_deduplicates_and_rejects_bad_values(self):
        self.assertEqual(logs.parse_levels("error, Warning,ERROR"), ("WARNING", "ERROR"))
        for value in ("", "ERROR,", "WARN", "ERROR;INFO", "1"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                logs.parse_levels(value)


class LogViewerTests(unittest.TestCase):
    def setUp(self):
        self.output = io.StringIO()
        self.errors = io.StringIO()
        self.addCleanup(mock.patch.stopall)
        mock.patch("sys.stderr", self.errors).start()
        self.which = mock.patch.object(logs.shutil, "which", return_value="/bin/journalctl").start()

    def test_filtered_view_uses_json_and_preserves_long_messages(self):
        message = header("ERROR", "x" * 5000)
        process = FakeProcess(record(message) + record(header("INFO", "normal")))
        with mock.patch.object(logs.subprocess, "Popen", return_value=process) as popen:
            self.assertEqual(logs.view_logs(("ERROR",), 200, stream=self.output), 0)
        self.assertEqual(self.output.getvalue(), message + "\n")
        self.assertEqual(popen.call_args.args[0], [
            "/bin/journalctl", "-u", "auto-monitoring", "--no-pager", "--all", "-o", "json", "-n", "200",
        ])
        self.assertTrue(process.stdout.closed)
        self.assertFalse(process.terminated)

    def test_tty_selects_levels_and_non_tty_uses_defaults(self):
        with mock.patch.object(logs.sys.stdin, "isatty", return_value=True), \
             mock.patch.object(logs.TerminalUI, "multiselect", return_value=["WARNING", "ERROR"], create=True) as select, \
             mock.patch.object(logs.subprocess, "Popen", return_value=FakeProcess()) as popen:
            self.assertEqual(logs.view_logs(stream=self.output), 0)
        self.assertEqual(select.call_args.args[2], ("WARNING", "ERROR"))
        with mock.patch.object(logs.sys.stdin, "isatty", return_value=False), \
             mock.patch.object(logs.TerminalUI, "multiselect", side_effect=AssertionError("prompted"), create=True), \
             mock.patch.object(logs.subprocess, "Popen", return_value=FakeProcess(record(header("ERROR", "failed")))):
            self.assertEqual(logs.view_logs(stream=self.output), 0)
        self.assertIn("failed", self.output.getvalue())

    def test_selection_cancellation_never_starts_journalctl(self):
        for exception, expected in ((EOFError(), 2), (KeyboardInterrupt(), 130)):
            with self.subTest(exception=type(exception).__name__), \
                 mock.patch.object(logs.sys.stdin, "isatty", return_value=True), \
                 mock.patch.object(logs.TerminalUI, "multiselect", side_effect=exception, create=True), \
                 mock.patch.object(logs.subprocess, "Popen") as popen:
                self.assertEqual(logs.view_logs(stream=self.output), expected)
            popen.assert_not_called()

    def test_missing_tool_and_journal_failure_are_reported(self):
        self.which.return_value = None
        self.assertEqual(logs.view_logs(("ERROR",), stream=self.output), 1)
        self.assertIn("journalctl is required", self.errors.getvalue())
        self.which.return_value = "/bin/journalctl"
        with mock.patch.object(logs.subprocess, "Popen", return_value=FakeProcess(returncode=1)):
            self.assertEqual(logs.view_logs(("ERROR",), stream=self.output), 1)
        self.assertIn("check journal access permissions", self.errors.getvalue())

    def test_read_failure_stops_child_and_reports_failure(self):
        process = FakeProcess()
        process.stdout = mock.Mock()
        process.stdout.__iter__ = mock.Mock(side_effect=OSError("broken journal stream"))
        with mock.patch.object(logs.subprocess, "Popen", return_value=process):
            self.assertEqual(logs.view_logs(("ERROR",), stream=self.output), 1)
        self.assertTrue(process.terminated)
        process.stdout.close.assert_called_once()
        self.assertIn("broken journal stream", self.errors.getvalue())

    def test_follow_interrupt_terminates_child_and_returns_130(self):
        process = FakeProcess()
        process.stdout = mock.Mock()
        process.stdout.__iter__ = mock.Mock(side_effect=KeyboardInterrupt)
        with mock.patch.object(logs.subprocess, "Popen", return_value=process) as popen:
            self.assertEqual(logs.view_logs(("ERROR",), follow=True, stream=self.output), 130)
        self.assertEqual(popen.call_args.args[0][-1], "-f")
        self.assertTrue(process.terminated)
        process.stdout.close.assert_called_once()

    def test_unresponsive_child_is_killed(self):
        process = FakeProcess()
        process.wait = mock.Mock(side_effect=[subprocess.TimeoutExpired("journalctl", 2), 0])
        logs._stop_process(process)
        self.assertTrue(process.terminated)
        self.assertTrue(process.killed)


class LogCommandTests(unittest.TestCase):
    def test_logs_does_not_load_config_and_passes_filters(self):
        with mock.patch.object(cli.runtime, "load_config", side_effect=AssertionError("loaded config")), \
             mock.patch.object(cli.logs, "view_logs", return_value=0) as view:
            self.assertEqual(cli.monitor_main(["logs", "--levels", "WARNING,ERROR", "--lines", "200", "--follow"]), 0)
        view.assert_called_once_with(("WARNING", "ERROR"), 200, True)

    def test_legacy_launcher_accepts_logs(self):
        with mock.patch.object(cli.logs, "view_logs", return_value=0) as view:
            self.assertEqual(cli.legacy_main(["logs"]), 0)
        view.assert_called_once_with(None, 100, False)

    def test_invalid_arguments_are_rejected_before_running(self):
        for arguments in (["logs", "--levels", "WARN"], ["logs", "--lines", "0"],
                          ["logs", "--lines", "10001"], ["run", "--follow"]):
            with self.subTest(arguments=arguments), mock.patch.object(cli.logs, "view_logs") as view, \
                 mock.patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit) as result:
                cli.monitor_main(arguments)
            self.assertEqual(result.exception.code, 2)
            view.assert_not_called()


if __name__ == "__main__":
    unittest.main()
