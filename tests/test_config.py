import tempfile
import unittest
from pathlib import Path

from auto_monitoring.config import default_config, load_config, validate_config, write_config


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


if __name__ == "__main__":
    unittest.main()
