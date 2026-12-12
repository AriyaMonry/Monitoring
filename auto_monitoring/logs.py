"""Review application log levels without changing the logger's write threshold."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from collections import OrderedDict
from typing import Any, Iterable, Sequence, TextIO

from .runtime import NAME
from .terminal import TerminalUI


LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")
DEFAULT_LEVELS = ("WARNING", "ERROR")
_LOG_HEADER = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\S+\s+(DEBUG|INFO|WARNING|ERROR|CRITICAL)\s+"
    + re.escape(f"[{NAME}]") + r"\s+pid=\d+\s"
)
_ALERT_HEADER = re.compile(r"^\[(?:DEBUG|INFO|WARNING|ERROR|CRITICAL)\]\s")


def parse_levels(value: str) -> tuple[str, ...]:
    """Parse exact, comma-separated severities, rejecting typos and empty items."""
    requested = [part.strip().upper() for part in value.split(",")]
    if not requested or any(level not in LOG_LEVELS for level in requested):
        raise ValueError(f"log levels must be comma-separated names from: {', '.join(LOG_LEVELS)}")
    return tuple(level for level in LOG_LEVELS if level in requested)


def _message(entry: dict[str, Any]) -> str:
    value = entry.get("MESSAGE")
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        try:
            return bytes(value).decode("utf-8", "replace")
        except (TypeError, ValueError):
            pass
    return ""


def _stream_key(entry: dict[str, Any]) -> tuple[str, ...] | None:
    """Keep split traceback lines with their source, never another process."""
    boot = str(entry.get("_BOOT_ID", ""))
    stream = entry.get("_STREAM_ID")
    if isinstance(stream, str) and stream:
        return (boot, "stream", stream)
    # Older systemd releases do not include _STREAM_ID.
    pid = entry.get("_PID")
    identifier = entry.get("SYSLOG_IDENTIFIER")
    if isinstance(pid, str) and pid and identifier == NAME:
        return (boot, "pid", pid, identifier)
    return None


def filter_journal_messages(records: Iterable[str], levels: Sequence[str]) -> Iterable[str]:
    """Yield matching Python records and their journald-split continuation lines.

    The service writes formatted stderr. Journald's PRIORITY therefore cannot
    distinguish Python WARNING from ERROR; the application's header can.
    """
    selected = set(levels)
    streams: OrderedDict[tuple[str, ...], str] = OrderedDict()
    for line in records:
        try:
            entry = json.loads(line)
        except (ValueError, TypeError):
            continue
        if not isinstance(entry, dict):
            continue
        # `-u` also includes systemd lifecycle records. They are not Python logs.
        if entry.get("SYSLOG_IDENTIFIER") == "systemd" or entry.get("_PID") == "1":
            continue
        message = _message(entry)
        if not message:
            continue
        key = _stream_key(entry)
        header = _LOG_HEADER.match(message)
        if header:
            severity = header.group(1)
            if key is not None:
                streams[key] = severity
                streams.move_to_end(key)
                # Bound memory even when following many service restarts.
                if len(streams) > 64:
                    streams.popitem(last=False)
        elif _ALERT_HEADER.match(message):
            # stdout alert blocks are separate from logger records. Older
            # journals key both descriptors by PID, and some units share a
            # stream: an alert must end the preceding traceback's context.
            if key is not None:
                streams.pop(key, None)
            continue
        elif key is not None and entry.get("_TRANSPORT", "stdout") == "stdout":
            severity = streams.get(key)
        else:
            severity = None
        if severity in selected:
            yield message


def _stop_process(process: subprocess.Popen[str]) -> None:
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=2)


def view_logs(
    levels: Sequence[str] | None = None,
    lines: int = 100,
    follow: bool = False,
    *,
    stream: TextIO | None = None,
) -> int:
    """Select severities and stream the last ``lines`` journal entries, filtered."""
    output = sys.stdout if stream is None else stream
    ui = TerminalUI(sys.stderr)
    if not 1 <= lines <= 10000:
        raise ValueError("log history size must be between 1 and 10000")
    if levels is None:
        try:
            levels = (
                TerminalUI(sys.stderr).multiselect(
                    "Log levels", [(level, level) for level in LOG_LEVELS], DEFAULT_LEVELS
                )
                if sys.stdin.isatty() else DEFAULT_LEVELS
            )
        except EOFError:
            ui.error("Log selection cancelled: end of input.")
            return 2
        except KeyboardInterrupt:
            return 130
    levels = parse_levels(",".join(levels))
    journalctl = shutil.which("journalctl")
    if not journalctl:
        ui.error("journalctl is required to review service logs.")
        return 1
    command = [journalctl, "-u", NAME, "--no-pager", "--all", "-o", "json", "-n", str(lines)]
    if follow:
        command.append("-f")
    process = None
    try:
        # Inherit stderr so journal access and permission diagnostics remain
        # visible, including during follow mode; no undrained stderr pipe.
        process = subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=sys.stderr,
            text=True, encoding="utf-8", errors="replace", bufsize=1,
        )
        assert process.stdout is not None
        for message in filter_journal_messages(process.stdout, levels):
            print(message, file=output, flush=True)
        returncode = process.wait()
        if returncode:
            ui.error(f"journalctl exited with status {returncode}; check journal access permissions.")
        return 0 if returncode == 0 else 1
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        return 0
    except OSError as exc:
        ui.error(f"Could not read service logs: {exc}")
        return 1
    finally:
        if process is not None:
            _stop_process(process)
            if process.stdout is not None:
                process.stdout.close()
