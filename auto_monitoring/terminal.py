"""Small, dependency-free terminal presentation helpers for installation."""

from __future__ import annotations

import os
import select
import sys
import termios
import tty
from typing import Callable, Mapping, Sequence, TextIO


class TerminalUI:
    """Readable progress plus keyboard selectors, with plain-text fallbacks."""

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

    def select(
        self,
        label: str,
        choices: Sequence[tuple[str, str]],
        default: str,
        *,
        input_fn: Callable[[str], str] | None = None,
        aliases: Mapping[str, str] | None = None,
    ) -> str:
        """Choose one value using arrows/Enter, or a numbered plain prompt.

        ``input_fn`` receives the unstyled prompt in fallback mode. Aliases
        take precedence over option numbers, preserving existing yes/no inputs.
        """
        choices = self._checked_choices(choices)
        default = self._choice_value(default, choices)
        native_fd = self._selector_fd()
        if native_fd is not None:
            selected = self._keyboard_select(label, choices, [default], native_fd, multiple=False)
            if selected is not None:
                return selected[0]

        self.note(label)
        self._print_choices(choices, [default], multiple=False)
        while True:
            raw = self._choice_input(f"{label} [{default}]: ", input_fn)
            if not raw:
                return default
            value = self._parse_choice(raw, choices, aliases)
            if value is not None:
                return value
            self.warning("Choose an option number or name.")

    def multiselect(
        self,
        label: str,
        choices: Sequence[tuple[str, str]],
        defaults: Sequence[str],
        *,
        input_fn: Callable[[str], str] | None = None,
    ) -> list[str]:
        """Choose at least one value with Space/Enter or comma-separated input."""
        choices = self._checked_choices(choices)
        selected = {self._choice_value(value, choices) for value in defaults}
        defaults = [value for value, _ in choices if value in selected]
        native_fd = self._selector_fd()
        if native_fd is not None:
            selected = self._keyboard_select(label, choices, defaults, native_fd, multiple=True)
            if selected is not None:
                return selected

        self.note(label)
        self._print_choices(choices, defaults, multiple=True)
        while True:
            raw = self._choice_input(
                f"{label} (comma-separated numbers or names; Enter keeps selection) "
                f"[{','.join(defaults)}]: ", input_fn,
            )
            if not raw and defaults:
                return list(defaults)
            values = [self._parse_choice(part.strip(), choices) for part in raw.split(",")]
            if values and all(value is not None for value in values):
                return [value for value, _ in choices if value in values]
            self.warning("Choose at least one option; separate numbers or names with commas.")

    @staticmethod
    def _checked_choices(choices: Sequence[tuple[str, str]]) -> tuple[tuple[str, str], ...]:
        choices = tuple(choices)
        if not choices or len({value.casefold() for value, _ in choices}) != len(choices):
            raise ValueError("selectors require nonempty, unique option values")
        return choices

    @staticmethod
    def _choice_value(value: str, choices: Sequence[tuple[str, str]]) -> str:
        for candidate, _ in choices:
            if candidate.casefold() == value.casefold():
                return candidate
        raise ValueError(f"unknown selector default: {value!r}")

    @staticmethod
    def _parse_choice(
        raw: str,
        choices: Sequence[tuple[str, str]],
        aliases: Mapping[str, str] | None = None,
    ) -> str | None:
        normalized = raw.casefold()
        if aliases:
            for alias, value in aliases.items():
                if normalized == alias.casefold():
                    return TerminalUI._choice_value(value, choices)
        for value, label in choices:
            if normalized in {value.casefold(), label.casefold()}:
                return value
        if raw.isascii() and raw.isdecimal() and len(raw) <= len(str(len(choices))) and 1 <= int(raw) <= len(choices):
            return choices[int(raw) - 1][0]
        return None

    def _choice_input(self, prompt: str, input_fn: Callable[[str], str] | None) -> str:
        return (input_fn(prompt) if input_fn else input(self.prompt(prompt))).strip()

    def _selector_fd(self) -> int | None:
        if os.environ.get("TERM", "") == "dumb" or not sys.stdin.isatty() or not self.stream.isatty():
            return None
        try:
            input_fd = sys.stdin.fileno()
            # A stream claiming to be a TTY must also have a real descriptor.
            os.get_terminal_size(self.stream.fileno())
            termios.tcgetattr(input_fd)
            return input_fd
        except (OSError, termios.error, ValueError, AttributeError):
            return None

    def _print_choices(
        self,
        choices: Sequence[tuple[str, str]],
        selected: Sequence[str],
        *,
        multiple: bool,
        focus: int | None = None,
        redraw: bool = False,
    ) -> None:
        if redraw:
            self.stream.write(f"\033[{len(choices)}A")
        for index, (value, label) in enumerate(choices):
            marker = ("[x]" if value in selected else "[ ]") if multiple else ("(o)" if value in selected else "( )")
            pointer = ">" if index == focus else " "
            line = f"  {pointer} {index + 1}. {marker} {label}"
            if focus is not None:
                # Keep each option on one physical row for reliable redraws.
                columns = os.get_terminal_size(self.stream.fileno()).columns
                if columns > 4 and len(line) >= columns:
                    line = line[:columns - 4] + "..."
                self.stream.write("\r\033[2K" + line + "\n")
            else:
                self.stream.write(line + "\n")
        self.stream.flush()

    @staticmethod
    def _read_key(input_fd: int) -> str:
        raw = os.read(input_fd, 1)
        if not raw or raw == b"\x04":
            raise EOFError("end of terminal input")
        if raw == b"\x03":
            raise KeyboardInterrupt
        if raw != b"\x1b":
            return raw.decode("ascii", errors="ignore")
        sequence = bytearray(raw)
        # Bound escape-sequence reads so a lone Escape cannot hang the menu.
        while len(sequence) < 16 and select.select([input_fd], [], [], 0.1)[0]:
            char = os.read(input_fd, 1)
            if not char:
                raise EOFError("end of terminal input")
            sequence.extend(char)
            if len(sequence) > 2 and (char.isalpha() or char == b"~"):
                break
        return bytes(sequence).decode("ascii", errors="ignore")

    def _keyboard_select(
        self,
        label: str,
        choices: Sequence[tuple[str, str]],
        defaults: Sequence[str],
        input_fd: int,
        *,
        multiple: bool,
    ) -> list[str] | None:
        selected = set(defaults)
        focus = next((index for index, (value, _) in enumerate(choices) if value in selected), 0)
        try:
            attributes = termios.tcgetattr(input_fd)
        except (OSError, termios.error):
            return None
        try:
            tty.setcbreak(input_fd, termios.TCSANOW)
        except (OSError, termios.error):
            termios.tcsetattr(input_fd, termios.TCSADRAIN, attributes)
            return None
        try:
            self.note(label)
            self.note("Up/Down: move  Space: toggle  Enter: accept" if multiple else "Up/Down: choose  Enter: accept")
            self.stream.write("\033[?25l")
            self._print_choices(choices, selected, multiple=multiple, focus=focus)
            while True:
                key = self._read_key(input_fd)
                if key in ("\x1b[A", "\x1bOA", "k"):
                    focus = (focus - 1) % len(choices)
                elif key in ("\x1b[B", "\x1bOB", "j"):
                    focus = (focus + 1) % len(choices)
                elif key == " " and multiple:
                    value = choices[focus][0]
                    selected.symmetric_difference_update({value})
                elif key in ("\r", "\n"):
                    if selected or not multiple:
                        return [value for value, _ in choices if value in selected] if multiple else [choices[focus][0]]
                    # Keep the menu open until at least one item is selected.
                    self.stream.write("\a")
                elif key == "\x1b":
                    raise KeyboardInterrupt
                if not multiple:
                    selected = {choices[focus][0]}
                self._print_choices(choices, selected, multiple=multiple, focus=focus, redraw=True)
        finally:
            try:
                termios.tcsetattr(input_fd, termios.TCSADRAIN, attributes)
            finally:
                self.stream.write("\033[?25h")
                self.stream.flush()
