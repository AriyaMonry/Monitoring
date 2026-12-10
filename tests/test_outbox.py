from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from auto_monitoring import runtime


class OutboxTests(unittest.TestCase):
    NOW = 1_000_000.0

    def setUp(self) -> None:
        # All delivery is mocked; even alert formatting uses deterministic data.
        self.alert_factory = patch.object(
            runtime,
            "make_alert",
            side_effect=lambda title, body, severity="warning": {
                "title": title,
                "body": body,
                "severity": severity,
                "host": "test-host",
                "time": "test-time",
            },
        )
        self.alert_factory.start()
        self.addCleanup(self.alert_factory.stop)

    def enqueue(self, state: dict, count: int, now: float | None = None) -> None:
        with patch.object(runtime.time, "time", return_value=self.NOW if now is None else now):
            for index in range(count):
                runtime.enqueue_alert(state, f"alert-{index}", "body")

    def test_overflow_retains_newest_and_one_coalesced_notice(self) -> None:
        state = {}
        self.enqueue(state, runtime.OUTBOX_MAX_ITEMS + 7)
        self.assertEqual(len(state["outbox"]), runtime.OUTBOX_MAX_ITEMS)
        self.assertEqual(state["outbox"][0]["title"], "alert-7")
        loss = state["outbox_loss"]
        self.assertEqual(loss["overflow"], 7)
        self.assertEqual(loss["pending_overflow"], 7)
        self.assertEqual(loss["expired"], 0)
        self.assertIn("overflow=7", loss["notice"]["body"])
        self.assertFalse(any(a["title"] == loss["notice"]["title"] for a in state["outbox"]))

    def test_expiry_and_overflow_survive_outage_and_restart_until_summary_delivered(self) -> None:
        state = {}
        self.enqueue(state, runtime.OUTBOX_MAX_ITEMS + 3)
        expired_at = self.NOW + runtime.OUTBOX_MAX_AGE_SECONDS + 1
        failed = Mock(return_value=False)
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "state.json"
            save = lambda: runtime.save_state(state, state_path)
            self.assertEqual(runtime.flush_outbox(state, failed, expired_at, save), 0)
            failed.assert_called_once()
            self.assertEqual(state["outbox"], [])
            loss = state["outbox_loss"]
            self.assertEqual(loss["overflow"], 3)
            self.assertEqual(loss["expired"], runtime.OUTBOX_MAX_ITEMS)
            self.assertEqual(loss["notice"]["attempts"], 1)
            self.assertGreater(loss["notice"]["next_try"], expired_at)

            restored = runtime.load_state(state_path)
            self.assertEqual(restored["outbox_loss"], loss)
            recovered_at = expired_at + runtime.OUTBOX_MAX_AGE_SECONDS + 1
            delivered = Mock(return_value=True)
            self.assertEqual(
                runtime.flush_outbox(
                    restored, delivered, recovered_at,
                    lambda: runtime.save_state(restored, state_path),
                ),
                1,
            )
            summary = delivered.call_args.args[0]
            self.assertIn("overflow=3", summary["body"])
            self.assertIn(f"expired={runtime.OUTBOX_MAX_ITEMS}", summary["body"])
            restored = runtime.load_state(state_path)
            self.assertNotIn("notice", restored["outbox_loss"])
            self.assertEqual(restored["outbox_loss"]["pending_overflow"], 0)
            self.assertEqual(restored["outbox_loss"]["pending_expired"], 0)
            self.assertEqual(restored["outbox_loss"]["overflow"], 3)
            self.assertEqual(restored["outbox_loss"]["expired"], runtime.OUTBOX_MAX_ITEMS)
            delivered.reset_mock()
            self.assertEqual(runtime.flush_outbox(restored, delivered, recovered_at + 1), 0)
            delivered.assert_not_called()

    def test_new_losses_coalesce_without_resetting_notice_backoff(self) -> None:
        state = {}
        self.enqueue(state, runtime.OUTBOX_MAX_ITEMS + 1)
        runtime.flush_outbox(state, Mock(return_value=False), self.NOW)
        retry_at = state["outbox_loss"]["notice"]["next_try"]
        self.enqueue(state, 2, self.NOW + 1)
        loss = state["outbox_loss"]
        self.assertEqual(loss["overflow"], 3)
        self.assertEqual(loss["notice"]["attempts"], 1)
        self.assertEqual(loss["notice"]["next_try"], retry_at)
        self.assertIn("overflow=3", loss["notice"]["body"])
        self.assertEqual(len(state["outbox"]), runtime.OUTBOX_MAX_ITEMS)
        delivered = Mock(return_value=True)
        self.assertEqual(runtime.flush_outbox(state, delivered, retry_at, max_sends=runtime.OUTBOX_MAX_ITEMS + 1), runtime.OUTBOX_MAX_ITEMS + 1)
        self.assertEqual(delivered.call_args_list[0].args[0]["title"], "Alert delivery loss summary")
        self.assertEqual(state["outbox"], [])
        self.assertNotIn("notice", loss)

    def test_restored_oversized_backlog_is_bounded_before_sending(self) -> None:
        state = {}
        self.enqueue(state, 1)
        state["outbox"] *= runtime.OUTBOX_MAX_ITEMS + 9
        delivery = Mock(return_value=False)
        runtime.flush_outbox(state, delivery, self.NOW)
        self.assertEqual(len(state["outbox"]), runtime.OUTBOX_MAX_ITEMS)
        self.assertEqual(state["outbox_loss"]["overflow"], 9)
        self.assertEqual(state["outbox_loss"]["pending_overflow"], 9)
        delivery.assert_called_once()

    def test_pending_notice_is_delivered_without_an_ordinary_outbox(self) -> None:
        state = {
            "outbox": None,
            "outbox_loss": {"overflow": 4, "pending_overflow": 4},
        }
        delivery = Mock(return_value=True)
        self.assertEqual(runtime.flush_outbox(state, delivery, self.NOW), 1)
        self.assertIn("overflow=4", delivery.call_args.args[0]["body"])
        self.assertEqual(state["outbox"], [])
        self.assertNotIn("notice", state["outbox_loss"])

    def test_summary_retry_is_delayed_when_no_other_alerts_remain(self) -> None:
        state = {}
        self.enqueue(state, 1)
        expired_at = self.NOW + runtime.OUTBOX_MAX_AGE_SECONDS + 1
        runtime.flush_outbox(state, Mock(return_value=False), expired_at)
        delivery = Mock(return_value=True)
        self.assertEqual(runtime.flush_outbox(state, delivery, expired_at + 1), 0)
        delivery.assert_not_called()
        retry_at = state["outbox_loss"]["notice"]["next_try"]
        self.assertEqual(runtime.flush_outbox(state, delivery, retry_at), 1)

    def test_new_summary_counts_only_losses_since_previous_summary(self) -> None:
        state = {}
        self.enqueue(state, runtime.OUTBOX_MAX_ITEMS + 2)
        runtime.flush_outbox(state, Mock(return_value=True), self.NOW, max_sends=runtime.OUTBOX_MAX_ITEMS + 1)
        self.enqueue(state, runtime.OUTBOX_MAX_ITEMS + 1)
        loss = state["outbox_loss"]
        self.assertEqual(loss["overflow"], 3)
        self.assertEqual(loss["pending_overflow"], 1)
        self.assertIn("last delivered loss summary: overflow=1", loss["notice"]["body"])
        self.assertIn("Cumulative losses: overflow=3", loss["notice"]["body"])

    def test_existing_failed_delivery_backoff_and_recovery(self) -> None:
        state = {}
        self.enqueue(state, 1)
        failed = Mock(return_value=False)
        self.assertEqual(runtime.flush_outbox(state, failed, self.NOW), 0)
        failed.assert_called_once()
        self.assertEqual(len(state["outbox"]), 1)
        self.assertEqual(state["outbox"][0]["attempts"], 1)
        succeeded = Mock(return_value=True)
        self.assertEqual(runtime.flush_outbox(state, succeeded, self.NOW + 5), 0)
        succeeded.assert_not_called()
        self.assertEqual(runtime.flush_outbox(state, succeeded, self.NOW + 40), 1)
        self.assertEqual(state["outbox"], [])

    def test_retry_preserves_order_until_oldest_alert_is_due(self) -> None:
        state = {}
        self.enqueue(state, 2)
        failed = Mock(return_value=False)
        runtime.flush_outbox(state, failed, self.NOW)
        failed.assert_called_once()
        delivery = Mock(return_value=True)
        self.assertEqual(runtime.flush_outbox(state, delivery, self.NOW + 5), 0)
        delivery.assert_not_called()
        self.assertEqual([a["title"] for a in state["outbox"]], ["alert-0", "alert-1"])
        self.assertEqual(runtime.flush_outbox(state, delivery, self.NOW + 40), 2)
        self.assertEqual([call.args[0]["title"] for call in delivery.call_args_list], ["alert-0", "alert-1"])

    def test_notice_backoff_caps_without_expiry_or_recursive_loss(self) -> None:
        state = {}
        self.enqueue(state, runtime.OUTBOX_MAX_ITEMS + 1)
        now = self.NOW + runtime.OUTBOX_MAX_AGE_SECONDS + 1
        failed = Mock(return_value=False)
        for attempt in range(1, 15):
            runtime.flush_outbox(state, failed, now)
            notice = state["outbox_loss"]["notice"]
            self.assertEqual(notice["attempts"], attempt)
            expected_delay = min(
                runtime.OUTBOX_BACKOFF_BASE_SECONDS * 2 ** min(attempt - 1, 10),
                runtime.OUTBOX_BACKOFF_MAX_SECONDS,
            )
            self.assertEqual(notice["next_try"], now + expected_delay)
            self.assertEqual(state["outbox"], [])
            self.assertEqual(state["outbox_loss"]["overflow"], 1)
            self.assertEqual(state["outbox_loss"]["expired"], runtime.OUTBOX_MAX_ITEMS)
            now = notice["next_try"]
        self.assertEqual(failed.call_count, 14)

    def test_delayed_incident_alert_is_delivered_before_its_recovery(self) -> None:
        state = {}
        with patch.object(runtime.time, "time", return_value=self.NOW):
            runtime.enqueue_alert(state, "CPU alert", "hot")
        for offset in (0, 120, 240, 360):
            runtime.flush_outbox(state, lambda _: False, self.NOW + offset)
        with patch.object(runtime.time, "time", return_value=self.NOW + 480):
            runtime.enqueue_alert(state, "CPU resolved", "healthy")
        sent = []
        send = lambda alert: sent.append(alert["title"]) or True
        runtime.flush_outbox(state, send, self.NOW + 480)
        self.assertEqual(sent, [])
        runtime.flush_outbox(state, send, self.NOW + 600)
        self.assertEqual(sent, ["CPU alert", "CPU resolved"])

    def test_cycle_send_limit_preserves_remaining_backlog(self) -> None:
        state = {}
        self.enqueue(state, runtime.OUTBOX_MAX_ITEMS)
        send = Mock(return_value=True)
        sent = runtime.flush_outbox(state, send, self.NOW)
        self.assertEqual(sent, runtime.OUTBOX_MAX_SENDS_PER_CYCLE)
        self.assertEqual(len(state["outbox"]), runtime.OUTBOX_MAX_ITEMS - sent)
        self.assertEqual(state["outbox"][0]["title"], f"alert-{sent}")

    def test_monotonic_budget_defers_slow_delivery_without_losing_alerts(self) -> None:
        state = {}
        self.enqueue(state, 10)
        clock = [0.0]

        def slow_success(alert):
            clock[0] += 11.0
            return True

        with patch.object(runtime.time, "monotonic", side_effect=lambda: clock[0]):
            sent = runtime.flush_outbox(state, slow_success, self.NOW, budget_seconds=20)
        self.assertEqual(sent, 2)
        self.assertEqual(len(state["outbox"]), 8)
        self.assertEqual(state["outbox"][0]["title"], "alert-2")

    def test_idle_flush_does_not_add_checkpoints(self) -> None:
        save = Mock()
        self.assertEqual(runtime.flush_outbox({}, Mock(return_value=True), self.NOW, save), 0)
        save.assert_not_called()

    def test_checkpoint_after_each_success_keeps_existing_call_pattern(self) -> None:
        state = {}
        self.enqueue(state, 2)
        saves = []
        self.assertEqual(
            runtime.flush_outbox(
                state, Mock(return_value=True), self.NOW,
                lambda: saves.append(len(state["outbox"])),
            ),
            2,
        )
        self.assertEqual(saves, [1, 0])

    def test_failed_checkpoint_propagates_and_stops_before_unsent_alerts(self) -> None:
        for error_type in (OSError, runtime.AgentError):
            with self.subTest(error=error_type):
                state = {}
                self.enqueue(state, 2)
                delivery = Mock(return_value=True)
                save = Mock(side_effect=error_type("checkpoint failed"))
                with self.assertRaisesRegex(error_type, "checkpoint failed"):
                    runtime.flush_outbox(state, delivery, self.NOW, save)
                delivery.assert_called_once()
                save.assert_called_once()
                self.assertEqual([a["title"] for a in state["outbox"]], ["alert-1"])

    def test_failed_summary_checkpoint_stops_and_preserves_unsent_backlog(self) -> None:
        state = {}
        self.enqueue(state, runtime.OUTBOX_MAX_ITEMS + 2)
        persisted = copy.deepcopy(state)
        delivery = Mock(return_value=True)
        with self.assertRaises(OSError):
            runtime.flush_outbox(
                state, delivery, self.NOW,
                Mock(side_effect=OSError("checkpoint failed")),
            )
        delivery.assert_called_once()
        self.assertEqual(len(state["outbox"]), runtime.OUTBOX_MAX_ITEMS)
        self.assertEqual(state["outbox_loss"]["overflow"], 2)
        self.assertNotIn("notice", state["outbox_loss"])
        # An unsuccessful checkpoint leaves the old persisted notice recoverable.
        self.assertIn("notice", persisted["outbox_loss"])
        self.assertEqual(persisted["outbox_loss"]["pending_overflow"], 2)

    def test_failed_retry_checkpoint_preserves_losses_and_retry_metadata(self) -> None:
        state = {}
        self.enqueue(state, 1)
        expired_at = self.NOW + runtime.OUTBOX_MAX_AGE_SECONDS + 1
        with self.assertRaises(OSError):
            runtime.flush_outbox(
                state, Mock(return_value=False), expired_at,
                Mock(side_effect=OSError("checkpoint failed")),
            )
        self.assertEqual(state["outbox"], [])
        self.assertEqual(state["outbox_loss"]["pending_expired"], 1)
        self.assertEqual(state["outbox_loss"]["notice"]["attempts"], 1)

    def test_expiry_boundary_is_unchanged(self) -> None:
        state = {}
        self.enqueue(state, 1)
        boundary = self.NOW + runtime.OUTBOX_MAX_AGE_SECONDS
        runtime.flush_outbox(state, Mock(return_value=False), boundary)
        self.assertEqual(state["outbox_loss"]["expired"], 0)
        runtime.flush_outbox(state, Mock(return_value=False), boundary + 0.1)
        self.assertEqual(state["outbox_loss"]["expired"], 1)
        self.assertEqual(state["outbox"], [])

    def test_malformed_items_remain_compatible(self) -> None:
        state = {"outbox": [{"created": "invalid"}, None, {"attempts": -1}]}
        delivery = Mock(return_value=True)
        self.assertEqual(runtime.flush_outbox(state, delivery, self.NOW), 0)
        delivery.assert_not_called()
        self.assertEqual(state["outbox"], [])
        self.assertEqual(state["outbox_loss"]["overflow"], 0)
        self.assertEqual(state["outbox_loss"]["expired"], 0)


if __name__ == "__main__":
    unittest.main()
