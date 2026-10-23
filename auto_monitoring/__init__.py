"""Auto-Monitoring package.

The public modules intentionally separate the runtime monitor, configuration
handling, and installation lifecycle:

* :mod:`auto_monitoring.monitoring` exposes the monitoring engine.
* :mod:`auto_monitoring.config` exposes configuration persistence/validation.
* :mod:`auto_monitoring.installer` exposes install and uninstall operations.
"""

from .runtime import AGENT_VERSION, STATE_SCHEMA_VERSION

__all__ = ["AGENT_VERSION", "STATE_SCHEMA_VERSION"]
