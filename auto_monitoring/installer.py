"""Initial installation lifecycle for Auto-Monitoring.

The installer is kept out of the monitoring entrypoint. It is imported only by
``install.py`` or by callers that explicitly need installation operations.
"""

from .runtime import (
    INSTALL_ROOT,
    SERVICE_NAME,
    ensure_dependencies,
    install,
    install_service_user,
    uninstall,
    unit_file_text,
)

__all__ = [
    "INSTALL_ROOT",
    "SERVICE_NAME",
    "ensure_dependencies",
    "install",
    "install_service_user",
    "uninstall",
    "unit_file_text",
]
