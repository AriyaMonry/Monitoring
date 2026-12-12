"""Verify presentation on terminals, redirected streams, and bootstrap handoff."""

import io
import os
import select
import subprocess
import sys
import termios
import time
import unittest
from pathlib import Path
from unittest import mock

from auto_monitoring.terminal import TerminalUI


class TTYBuffer(io.StringIO):
    def isatty(self):
        return True


class TerminalTests(unittest.TestCase):
    def render(self, stream, environment):
        with mock.patch.dict(os.environ, environment, clear=True):
            ui = TerminalUI(stream)
            ui.banner("2.0.0")
            ui.stage(2, "Configure monitoring")
            ui.section("Alert delivery")
            ui.warning("Remote notifications are disabled.")
            ui.success("Service is active.")
        return stream.getvalue()

    def test_tty_uses_color_without_cursor_controls(self):
        output = self.render(TTYBuffer(), {"TERM": "xterm-256color"})
        self.assertIn("\033[36m", output)
        self.assertIn("\033[32m", output)
        self.assertIn("[2/6] Configure monitoring", output)
        self.assertNotIn("\r", output)
        self.assertNotIn("\033[2K", output)
        self.assertNotIn("\033[?", output)

    def test_real_terminal_receives_color(self):
        master, slave = os.openpty()
        try:
            with os.fdopen(slave, "w", encoding="utf8") as terminal:
                with mock.patch.dict(os.environ, {"TERM": "xterm"}, clear=True):
                    ui = TerminalUI(terminal)
                    self.assertTrue(ui.color)
                    ui.success("Ready")
                output = os.read(master, 4096).decode("utf8")
            self.assertIn("\033[32m", output)
            self.assertIn("[+] Ready", output)
        finally:
            os.close(master)

    def test_no_color_disables_ansi_even_when_empty(self):
        for value in ("", "1"):
            with self.subTest(value=value):
                output = self.render(TTYBuffer(), {"TERM": "xterm", "NO_COLOR": value})
                self.assertNotIn("\033", output)
                self.assertIn("[+] Service is active.", output)

    def test_dumb_terminal_uses_plain_output(self):
        output = self.render(TTYBuffer(), {"TERM": "dumb"})
        self.assertNotIn("\033", output)
        self.assertIn("[2/6] Configure monitoring", output)

    def test_redirected_output_remains_readable_and_plain(self):
        output = self.render(io.StringIO(), {"TERM": "xterm-256color"})
        self.assertNotIn("\033", output)
        self.assertIn("AUTO-MONITORING", output)
        self.assertIn("Alert delivery", output)
        self.assertIn("[!] Remote notifications are disabled.", output)
        self.assertIn("[+] Service is active.", output)

    def test_bootstrap_handoff_avoids_duplicate_banner_and_stage_numbers(self):
        output = self.render(io.StringIO(), {"AUTO_MONITORING_BOOTSTRAP": "1"})
        self.assertNotIn("AUTO-MONITORING", output)
        self.assertNotIn("[2/6]", output)
        self.assertIn("> Configure monitoring", output)

    def test_runtime_script_retains_standalone_help(self):
        root = Path(__file__).resolve().parent.parent
        result = subprocess.run(
            [sys.executable, str(root / "auto_monitoring" / "runtime.py"), "--help"],
            cwd=root, capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Low-noise Linux host monitoring agent", result.stdout)
        self.assertIn("--non-interactive", result.stdout)
        self.assertNotIn("ImportError", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_runtime_module_retains_version_entrypoint(self):
        root = Path(__file__).resolve().parent.parent
        result = subprocess.run(
            [sys.executable, "-m", "auto_monitoring.runtime", "--version"],
            cwd=root, capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("state schema v", result.stdout)
        self.assertNotIn("ImportError", result.stderr)
        self.assertNotIn("Traceback", result.stderr)


class SelectorTests(unittest.TestCase):
    choices = (("telegram", "Telegram"), ("webhook", "Webhook"), ("stdout", "Local output"))

    def setUp(self):
        self.output = io.StringIO()
        self.ui = TerminalUI(self.output)

    def test_plain_selection_accepts_number_name_and_default(self):
        for answer, expected in (("2", "webhook"), ("TeLeGrAm", "telegram"), ("", "stdout"), ("Local output", "stdout")):
            with self.subTest(answer=answer):
                chosen = self.ui.select("Alert backend", self.choices, "stdout", input_fn=lambda prompt: answer)
                self.assertEqual(chosen, expected)
        output = self.output.getvalue()
        self.assertIn("1. ( ) Telegram", output)
        self.assertIn("3. (o) Local output", output)
        self.assertNotIn("\033", output)

    def test_plain_selection_retries_bad_input_and_preserves_boolean_aliases(self):
        answer = mock.Mock(side_effect=["maybe", "9" * 5000, "0"])
        chosen = self.ui.select(
            "Enable check?", (("yes", "Yes"), ("no", "No")), "yes",
            input_fn=answer, aliases={"1": "yes", "0": "no", "on": "yes", "off": "no"},
        )
        self.assertEqual(chosen, "no")
        self.assertEqual(answer.call_count, 3)
        self.assertIn("Choose an option number or name", self.output.getvalue())

    def test_multiselect_accepts_mixed_numbers_and_names_in_choice_order(self):
        chosen = self.ui.multiselect(
            "Log levels", (("INFO", "Info"), ("WARNING", "Warning"), ("ERROR", "Error")), ["ERROR"],
            input_fn=lambda prompt: "3, warning,2",
        )
        self.assertEqual(chosen, ["WARNING", "ERROR"])
        output = self.output.getvalue()
        self.assertIn("1. [ ] Info", output)
        self.assertIn("3. [x] Error", output)
        self.assertNotIn("\033", output)

    def test_multiselect_retries_unknown_and_empty_selections(self):
        answer = mock.Mock(side_effect=["", "1,missing", "1,", "2"])
        chosen = self.ui.multiselect("Checks", self.choices, [], input_fn=answer)
        self.assertEqual(chosen, ["webhook"])
        self.assertEqual(answer.call_count, 4)

    def test_multiselect_enter_preserves_defaults_without_changing_input(self):
        defaults = ["webhook", "telegram"]
        chosen = self.ui.multiselect("Checks", self.choices, defaults, input_fn=lambda prompt: "")
        self.assertEqual(chosen, ["telegram", "webhook"])
        self.assertEqual(defaults, ["webhook", "telegram"])

    def test_fallback_propagates_cancellation(self):
        for error in (EOFError, KeyboardInterrupt):
            with self.subTest(error=error):
                with self.assertRaises(error):
                    self.ui.select("Backend", self.choices, "stdout", input_fn=mock.Mock(side_effect=error))

    def with_terminal(self, operation, keys):
        master, slave = os.openpty()
        try:
            with os.fdopen(os.dup(slave), "r", encoding="utf8") as stdin, \
                 os.fdopen(slave, "w", encoding="utf8") as stdout:
                before = termios.tcgetattr(stdin.fileno())
                def read_key(fd):
                    current = termios.tcgetattr(fd)
                    self.assertFalse(current[3] & termios.ECHO)
                    self.assertFalse(current[3] & termios.ICANON)
                    key = next(keys)
                    if isinstance(key, BaseException):
                        raise key
                    return key
                with mock.patch.dict(os.environ, {"TERM": "xterm", "NO_COLOR": "1"}, clear=True), \
                     mock.patch("sys.stdin", stdin), \
                     mock.patch.object(TerminalUI, "_read_key", side_effect=read_key):
                    try:
                        result = operation(TerminalUI(stdout))
                    finally:
                        self.assertEqual(termios.tcgetattr(stdin.fileno()), before)
                        # PTY writes can be split across reads, especially when
                        # the cancellation path restores the cursor immediately
                        # before the test drains the master side. Collect all
                        # bytes until the descriptor has been idle briefly.
                        os.set_blocking(master, False)
                        output_bytes = bytearray()
                        deadline = time.monotonic() + 1.0
                        while time.monotonic() < deadline:
                            ready, _, _ = select.select([master], [], [], 0.05)
                            if not ready:
                                if output_bytes:
                                    break
                                continue
                            try:
                                chunk = os.read(master, 8192)
                            except BlockingIOError:
                                continue
                            if not chunk:
                                break
                            output_bytes.extend(chunk)
                        output = output_bytes.decode("utf8")
                        self.assertIn("\033[?25l", output)
                        self.assertIn("\033[?25h", output)
                    return result
        finally:
            os.close(master)

    def test_native_radio_uses_arrows_and_restores_terminal(self):
        chosen = self.with_terminal(
            lambda ui: ui.select("Backend", self.choices, "telegram"), iter(["\x1b[B", "\n"]),
        )
        self.assertEqual(chosen, "webhook")

    def test_native_checkboxes_toggle_several_items(self):
        chosen = self.with_terminal(
            lambda ui: ui.multiselect("Checks", self.choices, ["telegram"]),
            iter(["\x1b[B", " ", "j", " ", "\n"]),
        )
        self.assertEqual(chosen, ["telegram", "webhook", "stdout"])

    def test_native_checkboxes_require_an_item(self):
        chosen = self.with_terminal(
            lambda ui: ui.multiselect("Checks", self.choices, ["telegram"]),
            iter([" ", "\n", "j", " ", "\n"]),
        )
        self.assertEqual(chosen, ["webhook"])

    def test_native_cancellation_restores_terminal_and_cursor(self):
        for error in (EOFError(), KeyboardInterrupt(), OSError("read failed")):
            with self.subTest(error=type(error)), self.assertRaises(type(error)):
                self.with_terminal(lambda ui: ui.select("Backend", self.choices, "telegram"), iter([error]))

    def test_native_setup_failure_falls_back_to_plain_input(self):
        master, slave = os.openpty()
        try:
            with os.fdopen(os.dup(slave), "r", encoding="utf8") as stdin, \
                 os.fdopen(slave, "w", encoding="utf8") as stdout, \
                 mock.patch("sys.stdin", stdin), \
                 mock.patch.dict(os.environ, {"TERM": "xterm"}, clear=True), \
                 mock.patch("auto_monitoring.terminal.tty.setcbreak", side_effect=termios.error("not available")):
                before = termios.tcgetattr(stdin.fileno())
                chosen = TerminalUI(stdout).select("Backend", self.choices, "stdout", input_fn=lambda prompt: "1")
                self.assertEqual(chosen, "telegram")
                self.assertEqual(termios.tcgetattr(stdin.fileno()), before)
        finally:
            os.close(master)

    def test_arrow_parser_does_not_consume_the_following_enter(self):
        read_fd, write_fd = os.pipe()
        try:
            os.write(write_fd, b"\x1b[B\n")
            self.assertEqual(TerminalUI._read_key(read_fd), "\x1b[B")
            self.assertEqual(TerminalUI._read_key(read_fd), "\n")
        finally:
            os.close(read_fd)
            os.close(write_fd)

    def test_eof_and_interrupt_bytes_cancel_keyboard_input(self):
        read_fd, write_fd = os.pipe()
        try:
            os.write(write_fd, b"\x04\x03")
            with self.assertRaises(EOFError):
                TerminalUI._read_key(read_fd)
            with self.assertRaises(KeyboardInterrupt):
                TerminalUI._read_key(read_fd)
        finally:
            os.close(read_fd)
            os.close(write_fd)


if __name__ == "__main__":
    unittest.main()
