import unittest
from unittest.mock import patch

from auto_monitoring import cli


class BoundaryTests(unittest.TestCase):
    def test_monitor_cli_does_not_accept_install_commands(self) -> None:
        with self.assertRaises(SystemExit) as result:
            cli.monitor_main(["install"])
        self.assertEqual(result.exception.code, 2)

    def test_installer_cli_does_not_accept_monitor_commands(self) -> None:
        with self.assertRaises(SystemExit) as result:
            cli.installer_main(["run"])
        self.assertEqual(result.exception.code, 2)

    def test_monitor_test_alert_requires_saved_configuration(self) -> None:
        with patch.object(cli.runtime, "load_config", side_effect=FileNotFoundError("missing")) as load, \
                patch.object(cli.runtime, "AlertSender") as sender:
            with self.assertRaises(cli.runtime.AgentError):
                cli.monitor_main(["test-alert"])
        load.assert_called_once_with(cli.runtime.CONFIG_PATH, required=True)
        sender.assert_not_called()


if __name__ == "__main__":
    unittest.main()
