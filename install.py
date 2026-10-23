#!/usr/bin/env python3
"""Initial installation and removal executable."""

from auto_monitoring.cli import installer_main
from auto_monitoring.runtime import AgentError, LOGGER
import sys


if __name__ == "__main__":
    try:
        raise SystemExit(installer_main())
    except AgentError as exc:
        LOGGER.error("installation command failed: %s", exc)
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(2)
    except KeyboardInterrupt:
        raise SystemExit(0)
