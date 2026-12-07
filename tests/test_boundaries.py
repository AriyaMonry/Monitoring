import unittest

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


if __name__ == "__main__":
    unittest.main()
