import tempfile
import unittest
from pathlib import Path

from auto_monitoring.config import (
    default_config, load_config, normalize_telegram_chat_id, validate_config, write_config,
)


class ConfigTests(unittest.TestCase):
    def test_default_config_round_trip_is_independent(self) -> None:
        first = default_config()
        second = default_config()
        first["features"]["cpu"] = False
        self.assertTrue(second["features"]["cpu"])

    def test_config_round_trip_and_validation(self) -> None:
        cfg = default_config()
        cfg["monitoring"]["udp_ephemeral_port_min"] = 50000
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.ini"
            write_config(cfg, path)
            loaded = load_config(path)
        self.assertEqual(loaded["monitoring"]["udp_ephemeral_port_min"], 50000)
        self.assertEqual(loaded["logging"]["level"], "INFO")
        validate_config(loaded)

    def test_invalid_webhook_is_rejected(self) -> None:
        cfg = default_config()
        cfg["alerts"].update({"backend": "webhook", "webhook_url": "file:///etc/passwd"})
        with self.assertRaises(ValueError):
            validate_config(cfg)

    def test_telegram_ids_are_normalized_for_selected_destination(self) -> None:
        cases = (
            ("4465655899", "group", "-1004465655899"),
            (" -1004465655899 ", "group", "-1004465655899"),
            ("-123", "group", "-123"),
            ("7654321", "private", "7654321"),
        )
        for supplied, destination, expected in cases:
            with self.subTest(supplied=supplied, destination=destination):
                self.assertEqual(normalize_telegram_chat_id(supplied, destination), expected)

    def test_invalid_telegram_ids_and_destination_are_rejected(self) -> None:
        cases = (
            ("", "private"), ("0", "private"), ("-0", "group"),
            ("-123", "private"), ("@group", "group"), ("1.5", "group"),
            ("+123", "private"), ("123 456", "group"), ("123", "channel"),
        )
        for supplied, destination in cases:
            with self.subTest(supplied=supplied, destination=destination):
                with self.assertRaises(ValueError):
                    normalize_telegram_chat_id(supplied, destination)


if __name__ == "__main__":
    unittest.main()
