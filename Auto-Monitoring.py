#!/usr/bin/env python3
"""Backward-compatible launcher for the split monitoring/installer tools.

New deployments should use ``monitor.py`` for monitoring and ``install.py`` for
initial installation. This launcher only preserves the old command path.
"""

from auto_monitoring.cli import legacy_main
from auto_monitoring.runtime import AgentError, LOGGER
import sys


if __name__ == "__main__":
    try:
        raise SystemExit(legacy_main())
    except AgentError as exc:
        LOGGER.error("compatibility command failed: %s", exc)
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(2)
    except KeyboardInterrupt:
        raise SystemExit(0)
