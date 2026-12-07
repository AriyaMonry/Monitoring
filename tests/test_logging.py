import io
import unittest

from auto_monitoring.runtime import LOGGER, _log_uncaught_exception, configure_logging


class LoggingTests(unittest.TestCase):
    def tearDown(self) -> None:
        configure_logging("INFO")

    def test_logs_are_readable_and_include_process_context(self) -> None:
        stream = io.StringIO()
        configure_logging("DEBUG", stream)
        LOGGER.info("visible event")
        output = stream.getvalue()
        self.assertIn("INFO [auto-monitoring] pid=", output)
        self.assertIn("visible event", output)

    def test_uncaught_exception_is_logged_with_traceback(self) -> None:
        stream = io.StringIO()
        configure_logging("ERROR", stream)
        try:
            raise RuntimeError("boom")
        except RuntimeError as exc:
            _log_uncaught_exception(type(exc), exc, exc.__traceback__)
        output = stream.getvalue()
        self.assertIn("uncaught exception; process is terminating", output)
        self.assertIn("RuntimeError: boom", output)

    def test_unknown_log_level_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            configure_logging("VERBOSE")


if __name__ == "__main__":
    unittest.main()
