"""Monitoring engine API.

Importing this module does not start a daemon. Call :func:`run_agent_once` for
one isolated cycle or :func:`run_forever` for the long-running service.
"""

from .runtime import (
    AlertSender,
    ResourceIncidentTracker,
    build_traffic_snapshot,
    flush_outbox,
    make_alert,
    run_agent_once,
    run_forever,
)

__all__ = [
    "AlertSender",
    "ResourceIncidentTracker",
    "build_traffic_snapshot",
    "flush_outbox",
    "make_alert",
    "run_agent_once",
    "run_forever",
]
