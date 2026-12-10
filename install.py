#!/usr/bin/env python3
"""Initial installation and removal executable."""

from auto_monitoring.cli import installer_main
from auto_monitoring.runtime import AgentError, LOGGER
from auto_monitoring.terminal import TerminalUI
import sys


if __name__ == "__main__":
    try:
        raise SystemExit(installer_main())
    except AgentError as exc:
        LOGGER.error("installation command failed: %s", exc)
        TerminalUI(sys.stderr).error(str(exc))
        raise SystemExit(2)
    except KeyboardInterrupt:
        TerminalUI(sys.stderr).warning("Installation cancelled.")
        raise SystemExit(130)
