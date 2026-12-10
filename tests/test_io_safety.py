import errno
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from auto_monitoring import runtime


class StateReadTests(unittest.TestCase):
    def test_read_refuses_replacement_symlink_at_open(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            victim = root / "victim.json"
            victim.write_text('{"schema_version":2,"sentinel":true}')
            state = root / "state.json"
            state.write_text('{"schema_version":2}')
            real_open = os.open

            def swap_then_open(path, flags, *args, **kwargs):
                if path == state.name:
                    state.unlink()
                    state.symlink_to(victim)
                return real_open(path, flags, *args, **kwargs)

            with patch.object(runtime.os, "open", side_effect=swap_then_open):
                with self.assertRaises(runtime.AgentError):
                    runtime.load_state(state)
            self.assertEqual(victim.read_text(), '{"schema_version":2,"sentinel":true}')

    def test_fifo_is_refused_without_waiting_for_writer(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            os.mkfifo(path)
            with self.assertRaises(runtime.AgentError):
                runtime.load_state(path)

    def test_parent_replaced_by_symlink_cannot_redirect_open_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            parent = root / "parent"
            parent.mkdir()
            state = parent / "state.json"
            state.write_text('{"schema_version":2,"original":true}')
            alternate = root / "alternate"
            alternate.mkdir()
            (alternate / "state.json").write_text('{"schema_version":2,"original":false}')
            real_open = os.open

            def swap_parent_at_leaf(path, flags, *args, **kwargs):
                if path == state.name:
                    parent.rename(root / "previous")
                    parent.symlink_to(alternate)
                return real_open(path, flags, *args, **kwargs)

            with patch.object(runtime.os, "open", side_effect=swap_parent_at_leaf):
                self.assertTrue(runtime.load_state(state)["original"])

    def test_transient_read_error_keeps_existing_state(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            original = '{"schema_version":2,"outbox":[]}'
            path.write_text(original)
            with patch.object(runtime.os, "open", side_effect=OSError(errno.EIO, "read unavailable")):
                with self.assertRaises(runtime.TransientStateError):
                    runtime.load_state(path)
            self.assertEqual(path.read_text(), original)
            self.assertFalse(path.with_name(path.name + ".corrupt").exists())

    def test_invalid_encoding_is_backed_up_and_reset(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            path.write_bytes(b"\xff\xfe")
            with self.assertLogs(runtime.LOGGER, level="WARNING"):
                self.assertEqual(runtime.load_state(path), {"schema_version": runtime.STATE_SCHEMA_VERSION})
            self.assertEqual(path.with_name(path.name + ".corrupt").read_bytes(), b"\xff\xfe")

    def test_config_cannot_follow_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            victim = root / "source.ini"
            victim.write_text("[features]\ncpu=false\n")
            path = root / "config.ini"
            path.symlink_to(victim)
            with self.assertRaises(runtime.AgentError):
                runtime.load_config(path)


class MountBudgetTests(unittest.TestCase):
    def setUp(self):
        self.deferred = patch.object(runtime, "_MOUNT_PROBE_DEFERRED", [])
        self.deferred.start()
        self.addCleanup(self.deferred.stop)

    def test_slow_mounts_share_total_budget_and_remain_failed(self):
        clock = [0.0]
        mounts = "/dev/a / ext4 rw 0 0\n/dev/b /srv ext4 rw 0 0\n/dev/c /data ext4 rw 0 0\n"
        called = []

        def slow_probe(mount, timeout):
            called.append((mount, timeout))
            clock[0] += timeout
            return None

        with patch.object(runtime.Path, "read_text", return_value=mounts), \
                patch.object(runtime.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(runtime, "_probe_mount_fs", side_effect=slow_probe), \
                patch.object(runtime, "MOUNT_PROBE_BUDGET_SECONDS", 15.0), \
                self.assertLogs(runtime.LOGGER, level="WARNING"):
            report = runtime.get_mounts()
        self.assertEqual(called, [("/", 10.0), ("/srv", 5.0)])
        self.assertEqual(len(report), 3)
        self.assertTrue(all(item["error"] for item in report))

    def test_deferred_mount_is_prioritized_next_cycle(self):
        clock = [0.0]
        called = []
        mounts = "/dev/a / ext4 rw 0 0\n/dev/b /srv ext4 rw 0 0\n/dev/c /data ext4 rw 0 0\n"

        def slow_probe(mount, timeout):
            called.append(mount)
            clock[0] += timeout
            return None

        with patch.object(runtime.Path, "read_text", return_value=mounts), \
                patch.object(runtime.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(runtime, "_probe_mount_fs", side_effect=slow_probe), \
                patch.object(runtime, "MOUNT_PROBE_BUDGET_SECONDS", 10.0), \
                self.assertLogs(runtime.LOGGER, level="WARNING"):
            for _ in range(3):
                runtime.get_mounts()
        self.assertEqual(called, ["/", "/srv", "/data"])


if __name__ == "__main__":
    unittest.main()
