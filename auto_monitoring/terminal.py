"""Small, dependency-free terminal presentation helpers for installation."""

from __future__ import annotations

import os
import sys
from typing import TextIO


class TerminalUI:
    """Print readable progress without cursor controls or background threads."""

    COLORS = {"cyan": "36", "green": "32", "yellow": "33", "red": "31", "bold": "1"}

    def __init__(self, stream: TextIO | None = None) -> None:
        self.stream = sys.stdout if stream is None else stream
        self.color = (
            self.stream.isatty()
            and os.environ.get("TERM", "") != "dumb"
            and "NO_COLOR" not in os.environ
        )
        self.nested = os.environ.get("AUTO_MONITORING_BOOTSTRAP") == "1"

    def style(self, text: str, color: str) -> str:
        if self.color:
            return f"\033[{self.COLORS[color]}m{text}\033[0m"
        return text

    def write(self, text: str = "") -> None:
        print(text, file=self.stream, flush=True)

    def banner(self, version: str) -> None:
        if self.nested:
            return
        self.write()
        self.write(self.style("  AUTO-MONITORING", "bold"))
        self.write(self.style("  ----------------------------------------", "cyan"))
        self.write(f"  Linux host monitoring  /  v{version}")
        self.write("  Configure. Verify. Stay informed.")

    def stage(self, number: int, label: str) -> None:
        prefix = "  >" if self.nested else f"[{number}/6]"
        self.write()
        self.write(self.style(f"{prefix} {label}", "cyan"))

    def section(self, label: str) -> None:
        self.write()
        self.write(self.style(f"  -- {label} --", "cyan"))

    def note(self, message: str) -> None:
        self.write(f"  {message}")

    def success(self, message: str) -> None:
        self.write(self.style(f"  [+] {message}", "green"))

    def warning(self, message: str) -> None:
        self.write(self.style(f"  [!] {message}", "yellow"))

    def error(self, message: str) -> None:
        self.write(self.style(f"  [!] {message}", "red"))

    def prompt(self, text: str) -> str:
        return self.style(f"  {text}", "cyan")

    def detail(self, label: str, value: object) -> None:
        self.write(f"  {label:<14} {value}")
