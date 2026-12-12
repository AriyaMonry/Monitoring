"""Command-line entrypoints split by operational responsibility."""

from __future__ import annotations

import argparse
import configparser
import os
import sys

from . import runtime
from . import logs
from .terminal import TerminalUI


def _parser(description: str, commands: tuple[str, ...]) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("command", choices=commands)
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {runtime.AGENT_VERSION} (state schema v{runtime.STATE_SCHEMA_VERSION})",
    )
    return parser


def monitor_main(argv: list[str] | None = None) -> int:
    """Run monitoring commands and review selected application log severities."""
    runtime.ensure_standard_path()
    parser = _parser("Low-noise Linux host monitoring agent", ("run", "check", "test-alert", "logs"))
    parser.add_argument(
        "--levels", type=logs.parse_levels,
        help="logs: exact comma-separated levels, e.g. WARNING,ERROR; otherwise select interactively.",
    )
    parser.add_argument(
        "--lines", type=int,
        help="logs: inspect the last 1..10000 journal entries (default: 100).",
    )
    parser.add_argument("--follow", action="store_true", help="logs: keep watching new entries.")
    args = parser.parse_args(argv)

    if args.command == "logs":
        if args.lines is not None and not 1 <= args.lines <= 10000:
            parser.error("--lines must be between 1 and 10000")
        return logs.view_logs(args.levels, args.lines if args.lines is not None else 100, args.follow)
    if args.levels is not None or args.lines is not None or args.follow:
        parser.error("--levels, --lines and --follow require the logs command")

    try:
        cfg = runtime.load_config(runtime.CONFIG_PATH, required=True)
    except (OSError, ValueError, configparser.Error) as exc:
        raise runtime.AgentError(f"invalid configuration: {exc}") from exc
    runtime.configure_logging_from_config(cfg)

    if args.command == "test-alert":
        sender = runtime.AlertSender(cfg)
        return 0 if sender.deliver(runtime.make_alert("Auto-Monitoring test alert", "Manual test alert.", "info")) else 1

    if not runtime.CONFIG_PATH.exists():
        raise runtime.AgentError(f"missing configuration: {runtime.CONFIG_PATH}")

    if args.command == "check":
        if os.geteuid() == 0 and not runtime._drop_to_service_user():
            raise runtime.AgentError(
                f"check was run as root but could not drop privileges to '{runtime.NAME}'; "
                "refusing to touch the service-owned state directory. "
                f"Run as: sudo -u {runtime.NAME} ..."
            )
        ok = runtime.run_agent_once(cfg)
        print(
            "Health check passed: configuration valid and one monitoring cycle completed."
            if ok
            else "Health check failed."
        )
        return 0 if ok else 1

    return runtime.run_forever(cfg)


def installer_main(argv: list[str] | None = None) -> int:
    """Run installation-only commands: ``install`` and ``uninstall``."""
    runtime.ensure_standard_path()
    parser = _parser("Auto-Monitoring installation manager", ("install", "uninstall"))
    parser.add_argument(
        "-y",
        "--yes",
        "--non-interactive",
        dest="non_interactive",
        action="store_true",
        help="Run install without interactive prompts, using existing or default settings.",
    )
    parser.add_argument(
        "--auto-install-deps",
        action="store_true",
        help="install: explicitly install missing packages via the detected distro manager; Arch remains manual-only.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="install: continue even when the test alert fails or the backend is stdout.",
    )
    args = parser.parse_args(argv)

    try:
        if args.command == "install":
            return runtime.install(
                non_interactive=args.non_interactive,
                auto_install_deps=args.auto_install_deps,
                force=args.force,
            )
        return runtime.uninstall()
    except KeyboardInterrupt:
        TerminalUI(sys.stderr).warning("Installation cancelled.")
        return 130
    except (runtime.AgentError, ValueError, OSError, configparser.Error) as exc:
        runtime.LOGGER.error("installation command failed: %s", exc)
        TerminalUI(sys.stderr).error(str(exc))
        return 2


def legacy_main(argv: list[str] | None = None) -> int:
    """Compatibility dispatcher for the former single-file CLI."""
    args = list(sys.argv[1:] if argv is None else argv)
    command = args[0] if args else ""
    if command in {"install", "uninstall"}:
        return installer_main(args)
    if command == "selftest":
        return runtime.run_selftest()
    return monitor_main(args)
