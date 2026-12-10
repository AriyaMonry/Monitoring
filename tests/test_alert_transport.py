import json
import unittest
import urllib.error
import urllib.parse
from unittest.mock import MagicMock, Mock, patch

from auto_monitoring import runtime


class AlertTransportTests(unittest.TestCase):
    def sender(self, backend="webhook", **settings):
        cfg = runtime.default_config()
        cfg["alerts"].update(backend=backend, webhook_url="https://alerts.example.test/receive", **settings)
        sender = runtime.AlertSender(cfg)
        sender.opener = Mock()
        response = MagicMock()
        response.__enter__.return_value.status = 204
        sender.opener.open.return_value = response
        return sender

    def test_webhook_request_keeps_structured_payload_and_tls_bearer(self):
        sender = self.sender(webhook_bearer_token="private-token")
        alert = runtime.make_alert("CPU alert", "high", "critical")
        self.assertTrue(sender.deliver(alert))
        request = sender.opener.open.call_args.args[0]
        self.assertEqual(request.full_url, "https://alerts.example.test/receive")
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.get_header("Authorization"), "Bearer private-token")
        self.assertEqual(json.loads(request.data)["message"], "high")
        self.assertEqual(sender.opener.open.call_args.kwargs["timeout"], 12)

    def test_bearer_is_never_sent_over_plain_http_even_without_config_validation(self):
        sender = self.sender(webhook_bearer_token="private-token")
        sender.alerts["webhook_url"] = "http://alerts.example.test/receive"
        with self.assertLogs(runtime.LOGGER, level="ERROR"):
            self.assertFalse(sender.deliver(runtime.make_alert("test", "test")))
        sender.opener.open.assert_not_called()

    def test_redirect_handler_refuses_cross_host_resend(self):
        handler = runtime._NoRedirectHandler()
        with self.assertRaises(urllib.error.HTTPError):
            handler.redirect_request(Mock(), None, 302, "Found", {}, "https://other.example.test/")

    def test_network_failure_stays_retryable_and_credentials_are_redacted(self):
        sender = self.sender(webhook_bearer_token="private-token")
        sender.opener.open.side_effect = ValueError("bad header: private-token at https://alerts.example.test/receive")
        with self.assertLogs(runtime.LOGGER, level="ERROR") as logs:
            self.assertFalse(sender.deliver(runtime.make_alert("test", "test")))
        text = "\n".join(logs.output)
        self.assertNotIn("private-token", text)
        self.assertNotIn("https://alerts.example.test/receive", text)
        self.assertIn("<redacted>", text)

    def test_telegram_request_encodes_message_without_parse_mode(self):
        sender = self.sender("telegram", telegram_bot_token="12345:secret", telegram_chat_id="-1001")
        alert = runtime.make_alert("test", "<code>&text")
        self.assertTrue(sender.deliver(alert))
        request = sender.opener.open.call_args.args[0]
        form = urllib.parse.parse_qs(request.data.decode())
        self.assertEqual(form["chat_id"], ["-1001"])
        self.assertIn("<code>&text", form["text"][0])
        self.assertNotIn("parse_mode", form)

    def test_telegram_token_is_redacted_on_connection_error(self):
        sender = self.sender("telegram", telegram_bot_token="12345:secret", telegram_chat_id="-1001")
        sender.opener.open.side_effect = OSError("https://api.telegram.org/bot12345:secret/sendMessage failed")
        with self.assertLogs(runtime.LOGGER, level="ERROR") as logs:
            self.assertFalse(sender.deliver(runtime.make_alert("test", "test")))
        self.assertNotIn("12345:secret", "\n".join(logs.output))

    def test_control_characters_in_webhook_credentials_are_rejected(self):
        for url, token in (("https://alerts.example.test/receive", "secret\nvalue"),
                           ("https://alerts.example.test/\nreceive", "secret")):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    runtime._validate_webhook_url(url, token)


if __name__ == "__main__":
    unittest.main()
