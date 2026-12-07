#!/usr/bin/env python3
"""Monitoring executable only.

Installation and configuration authoring live in ``install.py`` and the
``auto_monitoring.config`` module respectively.
"""

from auto_monitoring.cli import monitor_main
from auto_monitoring.runtime import AgentError, LOGGER
import sys


if __name__ == "__main__":
    try:
        raise SystemExit(monitor_main())
    except AgentError as exc:
        LOGGER.error("monitoring command failed: %s", exc)
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(2)
    except KeyboardInterrupt:
        raise SystemExit(0)
