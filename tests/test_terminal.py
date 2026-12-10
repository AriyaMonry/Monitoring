"""Verify presentation on terminals, redirected streams, and bootstrap handoff."""

import io
import os
import subprocess
import sys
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


if __name__ == "__main__":
    unittest.main()
