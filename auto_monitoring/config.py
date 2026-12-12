"""Configuration API for Auto-Monitoring.

This module is the configuration boundary used by the executable and tests.
It deliberately contains no CLI or installation side effects.
"""

from .runtime import (
    ALERT_DEFAULTS,
    CONFIG_PATH,
    FEATURE_DEFAULTS,
    LOGGING_DEFAULTS,
    MONITORING_DEFAULTS,
    MONITORING_RANGES,
    THRESHOLD_DEFAULTS,
    configparser_from_dict,
    default_config,
    dict_from_parser,
    load_config,
    merge_config,
    normalize_telegram_chat_id,
    validate_config,
    write_config,
)

__all__ = [
    "ALERT_DEFAULTS",
    "CONFIG_PATH",
    "FEATURE_DEFAULTS",
    "LOGGING_DEFAULTS",
    "MONITORING_DEFAULTS",
    "MONITORING_RANGES",
    "THRESHOLD_DEFAULTS",
    "configparser_from_dict",
    "default_config",
    "dict_from_parser",
    "load_config",
    "merge_config",
    "normalize_telegram_chat_id",
    "validate_config",
    "write_config",
]
