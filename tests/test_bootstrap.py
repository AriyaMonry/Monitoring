"""Exercise the shell bootstrap with a local archive and simulated system tools."""

import errno
import json
import os
import pty
import shutil
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import threading
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent


class BootstrapTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.downloads = self.root / "downloads"
        self.downloads.mkdir()
        source = self.root / "source"
        source.mkdir()
        for name in ("install.py", "monitor.py"):
            shutil.copy2(PROJECT_ROOT / name, source / name)
        shutil.copytree(
            PROJECT_ROOT / "auto_monitoring", source / "auto_monitoring",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        self.archive = self.root / "source.tar.gz"
        with tarfile.open(self.archive, "w:gz") as archive:
            archive.add(source, arcname="Monitoring-main")

        # Only the root/platform guards are simulated. The bootstrap itself,
        # archive extraction, CLI parser and installer transaction run normally.
        bootstrap = (PROJECT_ROOT / "install.sh").read_text()
        self.assertEqual(bootstrap.count('if [[ "${EUID}" -ne 0 ]]; then'), 1)
        bootstrap = bootstrap.replace('if [[ "${EUID}" -ne 0 ]]; then', 'if false; then')
        bootstrap = bootstrap.replace('! -d /run/systemd/system', '! -d "$TEST_SYSTEMD_DIR"')
        self.script = self.root / "install.sh"
        self.script.write_text(bootstrap)
        self.tools = self.root / "tools.sh"
        self.tools.write_text(textwrap.dedent("""\
            uname() { printf 'Linux\\n'; }
            curl() {
                printf '%s\\n' "$@" > "$TEST_CURL_ARGS"
                [[ "${TEST_FAIL_DOWNLOAD:-0}" == 0 ]] || return 22
                while [[ "$#" -gt 0 ]]; do
                    if [[ "$1" == --output ]]; then
                        /bin/cp "$TEST_ARCHIVE" "$2"
                        return
                    fi
                    shift
                done
                return 2
            }
            python3() { "$TEST_PYTHON" "$TEST_RUNNER" "$@"; }
            systemctl() { [[ "$1" == is-active && "${TEST_SERVICE_ACTIVE:-1}" == 1 ]]; }
        """))
        self.runner = self.root / "runner.py"
        self.runner.write_text(textwrap.dedent("""\
            import contextlib
            import json
            import os
            import subprocess
            import sys
            from pathlib import Path
            from unittest import mock

            if sys.argv[1] == '-c':
                exec(sys.argv[2])
                raise SystemExit(0)
            source = Path(sys.argv[1]).parent
            sys.path.insert(0, str(source))
            from auto_monitoring import cli, runtime
            root = Path(os.environ['TEST_DESTINATION'])
            root.mkdir()
            units = root / 'units'
            units.mkdir()
            installed = root / 'opt'
            paths = {
                'INSTALL_ROOT': installed, 'ETC_ROOT': root / 'etc',
                'CONFIG_PATH': root / 'etc' / 'config.ini',
                'STATE_DIR': root / 'state', 'STATE_PATH': root / 'state' / 'state.json',
                'LOCK_PATH': root / 'state' / 'state.lock',
            }
            commands = []
            active = False
            def command(args, **kwargs):
                global active
                assert args[0] == 'systemctl', args
                commands.append(args)
                if args[1] == 'is-enabled':
                    return subprocess.CompletedProcess(
                        args, 1, '',
                        'Failed to get unit file state for auto-monitoring.service: No such file or directory',
                    )
                if args == ['systemctl', 'show', runtime.SERVICE_NAME, '--property=LoadState']:
                    return subprocess.CompletedProcess(args, 0, 'LoadState=not-found', '')
                if args[1] == 'is-active':
                    return subprocess.CompletedProcess(args, 0 if active else 3, 'active' if active else 'unknown', '')
                if args[1] == 'restart':
                    for path in (installed, installed / 'auto_monitoring'):
                        assert path.stat().st_mode & 0o777 == 0o755, str(path)
                    assert (installed / 'monitor.py').stat().st_mode & 0o777 == 0o755
                    assert (installed / 'auto_monitoring' / 'runtime.py').stat().st_mode & 0o777 == 0o644
                    active = True
                return subprocess.CompletedProcess(args, 0, '', '')
            def redirect_path(value, *args):
                return units if value == '/etc/systemd/system' else Path(value, *args)
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.multiple(runtime, **paths))
                stack.enter_context(mock.patch.object(runtime, 'Path', side_effect=redirect_path))
                stack.enter_context(mock.patch.object(runtime.os, 'geteuid', return_value=0))
                stack.enter_context(mock.patch.object(runtime.os, 'chown'))
                stack.enter_context(mock.patch.object(runtime.os, 'fchown'))
                stack.enter_context(mock.patch.object(runtime, '_lookup_service_uid_gid', return_value=(123, 456)))
                stack.enter_context(mock.patch.object(runtime, '_systemd_running', return_value=True))
                stack.enter_context(mock.patch.object(runtime, 'install_service_user'))
                dependency_result = (False, 'Simulated dependency check failure') if os.environ.get('TEST_FAIL_INSTALL') else (True, 'tools available')
                dependencies = stack.enter_context(mock.patch.object(runtime, 'ensure_dependencies', return_value=dependency_result))
                stack.enter_context(mock.patch.object(runtime, 'run_command', side_effect=command))
                result = cli.installer_main(sys.argv[2:])
            Path(os.environ['TEST_RESULT']).write_text(json.dumps({
                'status': result, 'active': active, 'commands': commands,
                'dependency_opt_in': dependencies.call_args.kwargs['auto_install'],
                'path': os.environ['PATH'],
                'bootstrap': os.environ.get('AUTO_MONITORING_BOOTSTRAP'),
            }))
            raise SystemExit(result)
        """))
        self.result = self.root / "result.json"
        self.curl_args = self.root / "curl-args"
        self.env = dict(os.environ, BASH_ENV=str(self.tools), TMPDIR=str(self.downloads))
        self.env.update({
            "TEST_SYSTEMD_DIR": str(self.root), "TEST_ARCHIVE": str(self.archive),
            "TEST_PYTHON": sys.executable, "TEST_RUNNER": str(self.runner),
            "TEST_DESTINATION": str(self.root / "installed"), "TEST_RESULT": str(self.result),
            "TEST_CURL_ARGS": str(self.curl_args), "PATH": "/untrusted/inherited/path",
        })

    def bootstrap(self, *args, **environment):
        return subprocess.run(
            ["/bin/bash", str(self.script), *args], env=dict(self.env, **environment),
            capture_output=True, text=True, timeout=30, start_new_session=True,
        )

    def bootstrap_terminal(self, **environment):
        """Render to a real PTY without granting a controlling input terminal."""
        master, slave = pty.openpty()
        chunks = []

        def read_output():
            while True:
                try:
                    chunk = os.read(master, 65536)
                except OSError as exc:
                    if exc.errno == errno.EIO:
                        break
                    raise
                if not chunk:
                    break
                chunks.append(chunk)

        env = dict(self.env, **environment)
        if "NO_COLOR" not in environment:
            env.pop("NO_COLOR", None)
        try:
            with subprocess.Popen(
                ["/bin/bash", str(self.script), "--non-interactive", "--force"],
                env=env, stdout=slave, stderr=slave, start_new_session=True,
            ) as process:
                os.close(slave)
                slave = None
                reader = threading.Thread(target=read_output, daemon=True)
                reader.start()
                process.wait(timeout=30)
                reader.join(timeout=5)
                self.assertFalse(reader.is_alive(), "PTY output reader did not finish")
                return process.returncode, b"".join(chunks).decode()
        finally:
            if slave is not None:
                os.close(slave)
            os.close(master)

    def test_local_archive_reaches_real_installer_with_private_umask(self):
        process = self.bootstrap("--non-interactive", "--force", "--auto-install-deps")
        self.assertEqual(process.returncode, 0, process.stdout + process.stderr)
        result = json.loads(self.result.read_text())
        self.assertEqual(result["status"], 0)
        self.assertTrue(result["active"])
        self.assertTrue(result["dependency_opt_in"])
        self.assertEqual(result["bootstrap"], "1")
        self.assertIn(
            ["systemctl", "show", "auto-monitoring.service", "--property=LoadState"],
            result["commands"],
        )
        self.assertNotIn(["systemctl", "stop", "auto-monitoring.service"], result["commands"])
        self.assertEqual(result["path"], "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
        self.assertIn("--proto-redir\n=https", self.curl_args.read_text())
        self.assertEqual(list(self.downloads.iterdir()), [])
        self.assertIn("[1/5] Check installation requirements", process.stdout)
        self.assertIn("[5/5] Verify service status", process.stdout)
        self.assertIn("[+] Auto-Monitoring is running.", process.stdout)
        self.assertNotIn("\x1b[", process.stdout + process.stderr)

    def test_download_failure_cleans_temporary_files_without_installing(self):
        process = self.bootstrap("--non-interactive", "--force", TEST_FAIL_DOWNLOAD="1")
        self.assertNotEqual(process.returncode, 0)
        self.assertIn("Unable to download the source archive", process.stderr)
        self.assertNotIn("Auto-Monitoring is running.", process.stdout)
        self.assertFalse(self.result.exists())
        self.assertEqual(list(self.downloads.iterdir()), [])

    def test_interactive_mode_requires_a_controlling_terminal_before_download(self):
        process = self.bootstrap()
        self.assertNotEqual(process.returncode, 0)
        self.assertIn("No interactive terminal is available", process.stderr)
        self.assertFalse(self.curl_args.exists())
        self.assertEqual(list(self.downloads.iterdir()), [])

    def test_help_needs_no_terminal_or_download(self):
        process = self.bootstrap("--help")
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertIn("Usage: sudo bash install.sh [options]", process.stdout)
        self.assertIn("--non-interactive", process.stdout)
        self.assertFalse(self.curl_args.exists())
        self.assertFalse(self.result.exists())

    def test_install_failure_preserves_exit_status_and_cleans_source(self):
        process = self.bootstrap("--non-interactive", "--force", TEST_FAIL_INSTALL="1")
        self.assertEqual(process.returncode, 2, process.stdout + process.stderr)
        self.assertIn("Simulated dependency check failure", process.stderr)
        self.assertIn("Installation stopped during Configure and install the service", process.stderr)
        self.assertNotIn("[5/5]", process.stdout)
        self.assertNotIn("Auto-Monitoring is running.", process.stdout)
        self.assertEqual(list(self.downloads.iterdir()), [])

    def test_inactive_service_reports_diagnostic_command(self):
        process = self.bootstrap("--non-interactive", "--force", TEST_SERVICE_ACTIVE="0")
        self.assertEqual(process.returncode, 1, process.stdout + process.stderr)
        self.assertIn("journalctl -u auto-monitoring -n 50 --no-pager", process.stderr)
        self.assertNotIn("Auto-Monitoring is running.", process.stdout)
        self.assertEqual(list(self.downloads.iterdir()), [])

    def test_terminal_uses_color(self):
        status, output = self.bootstrap_terminal(TERM="xterm-256color")
        self.assertEqual(status, 0, output)
        self.assertIn("\x1b[1;36m", output)
        self.assertIn("\x1b[1;32m", output)

    def test_no_color_and_dumb_terminal_disable_ansi(self):
        for environment in ({"TERM": "xterm", "NO_COLOR": ""}, {"TERM": "dumb"}):
            with self.subTest(environment=environment):
                # Each simulated install uses a fresh destination.
                destination = self.root / ("no-color" if "NO_COLOR" in environment else "dumb")
                status, output = self.bootstrap_terminal(TEST_DESTINATION=str(destination), **environment)
                self.assertEqual(status, 0, output)
                self.assertNotIn("\x1b[", output)


if __name__ == "__main__":
    unittest.main()
