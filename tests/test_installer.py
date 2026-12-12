import contextlib
import errno
import io
import os
import subprocess
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest import mock

from auto_monitoring import cli, runtime


class DistributionDetectionTests(unittest.TestCase):
    def test_target_matrix_prefers_id_over_other_available_managers(self) -> None:
        targets = (
            ("debian", "", "debian", "apt-get"),
            ("ubuntu", "debian", "debian", "apt-get"),
            ("fedora", "rhel", "fedora", "dnf"),
            ("rocky", "rhel fedora", "rhel", "dnf"),
            ("almalinux", "rhel centos fedora", "rhel", "dnf"),
            ("rhel", "fedora", "rhel", "dnf"),
            ("centos", "rhel fedora", "rhel", "dnf"),
            ("opensuse-leap", "suse opensuse", "opensuse", "zypper"),
            ("opensuse-tumbleweed", "opensuse suse", "opensuse", "zypper"),
            ("arch", "debian", "arch", "pacman"),
        )
        for distro_id, id_like, family, manager in targets:
            with self.subTest(distro=distro_id), mock.patch.object(
                runtime, "read_os_release", return_value={"ID": distro_id, "ID_LIKE": id_like}
            ), mock.patch.object(runtime.shutil, "which", side_effect=lambda name: "/usr/bin/" + name):
                info = runtime.detect_distribution()
                self.assertEqual(info.family, family)
                self.assertEqual(runtime._detect_package_manager(info), manager)

    def test_id_like_classifies_unknown_derivative_in_list_order(self) -> None:
        with mock.patch.object(
            runtime, "read_os_release",
            return_value={"ID": "custom", "ID_LIKE": "rhel fedora", "VERSION_ID": "9"},
        ):
            info = runtime.detect_distribution()
        self.assertEqual(info.family, "rhel")
        self.assertEqual(info.version_id, "9")

    def test_release_parser_keeps_shell_syntax_literal_and_ignores_bad_quotes(self) -> None:
        with mock.patch.object(
            Path, "read_text",
            return_value='ID=ubuntu\nID_LIKE="debian"\nBROKEN="unterminated\nNAME="$(touch /tmp/should-not-run)"\n',
        ), mock.patch.object(runtime, "run_command") as run_command:
            values = runtime.read_os_release((Path("/fake/os-release"),))
        self.assertEqual(values["ID"], "ubuntu")
        self.assertEqual(values["ID_LIKE"], "debian")
        self.assertEqual(values["NAME"], "$(touch /tmp/should-not-run)")
        self.assertNotIn("BROKEN", values)
        run_command.assert_not_called()

    def test_release_path_precedence_and_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            primary = Path(directory) / "etc-release"
            fallback = Path(directory) / "usr-release"
            fallback.write_text("ID=fedora\n", encoding="utf8")
            self.assertEqual(runtime.read_os_release((primary, fallback))["ID"], "fedora")
            primary.write_text("ID=ubuntu\n", encoding="utf8")
            self.assertEqual(runtime.read_os_release((primary, fallback))["ID"], "ubuntu")

    def test_missing_or_malformed_release_does_not_guess_from_path(self) -> None:
        for release in ({}, {"NAME": "Unrecognized Linux"}, {"ID": "custom"}):
            with self.subTest(release=release), mock.patch.object(
                runtime, "read_os_release", return_value=release
            ), mock.patch.object(runtime.shutil, "which", return_value="/usr/bin/apt-get"):
                self.assertIsNone(runtime._detect_package_manager())


class PackagePolicyTests(unittest.TestCase):
    def test_missing_apt_does_not_select_unrelated_dnf(self) -> None:
        info = runtime.DistributionInfo("ubuntu", (), "debian", "24.04", "Ubuntu")
        with mock.patch.object(runtime.shutil, "which", side_effect=lambda name: name == "dnf"):
            self.assertIsNone(runtime._detect_package_manager(info))

    def test_rhel_uses_yum_when_dnf_is_missing(self) -> None:
        info = runtime.DistributionInfo("centos", (), "rhel", "9", "CentOS Stream 9")
        with mock.patch.object(runtime.shutil, "which", side_effect=lambda name: name == "yum"):
            self.assertEqual(runtime._detect_package_manager(info), "yum")

    def test_arch_never_installs_even_with_other_managers_available(self) -> None:
        info = runtime.DistributionInfo("arch", (), "arch", "", "Arch Linux")
        for missing_manager in (False, True):
            with self.subTest(missing_manager=missing_manager), mock.patch.object(
                runtime, "detect_distribution", return_value=info
            ), mock.patch.object(
                runtime.shutil, "which", return_value=None if missing_manager else "/usr/bin/tool"
            ), mock.patch.object(runtime, "run_command") as run_command, mock.patch.object(
                runtime.os, "geteuid", return_value=0
            ):
                ok, message = runtime.install_missing_packages(("useradd", "systemctl"))
            self.assertFalse(ok)
            self.assertIn("sudo pacman -Syu --needed shadow systemd", message)
            self.assertNotIn("--auto-install-deps", message)
            run_command.assert_not_called()

    def test_each_automatic_manager_uses_correct_packages(self) -> None:
        targets = (
            ("debian", "debian", "apt-get", ["apt-get", "install", "-y", "--no-install-recommends", "iproute2", "passwd"]),
            ("fedora", "fedora", "dnf", ["dnf", "install", "-y", "iproute", "shadow-utils"]),
            ("rocky", "rhel", "dnf", ["dnf", "install", "-y", "iproute", "shadow-utils"]),
            ("rhel", "rhel", "yum", ["yum", "install", "-y", "iproute", "shadow-utils"]),
            ("opensuse-leap", "opensuse", "zypper", ["zypper", "--non-interactive", "install", "-y", "iproute2", "shadow"]),
        )
        for distro_id, family, manager, expected in targets:
            info = runtime.DistributionInfo(distro_id, (), family, "", distro_id)
            with self.subTest(manager=manager), mock.patch.object(
                runtime, "detect_distribution", return_value=info
            ), mock.patch.object(runtime.shutil, "which", side_effect=lambda name: name == manager), mock.patch.object(
                runtime.os, "geteuid", return_value=0
            ), mock.patch.object(
                runtime, "run_command", return_value=subprocess.CompletedProcess([], 0, "", "")
            ) as run_command:
                ok, _ = runtime.install_missing_packages(("ss", "useradd", "usermod"))
            self.assertTrue(ok)
            self.assertEqual(run_command.call_args.args[0], expected)
            self.assertEqual(run_command.call_count, 2 if manager == "apt-get" else 1)

    def test_apt_update_failure_prevents_install(self) -> None:
        info = runtime.DistributionInfo("debian", (), "debian", "", "Debian")
        with mock.patch.object(runtime, "detect_distribution", return_value=info), mock.patch.object(
            runtime.shutil, "which", return_value="/usr/bin/apt-get"
        ), mock.patch.object(runtime.os, "geteuid", return_value=0), mock.patch.object(
            runtime, "run_command", return_value=subprocess.CompletedProcess([], 1, "", "update failed")
        ) as run_command:
            ok, message = runtime.install_missing_packages(("useradd",))
        self.assertFalse(ok)
        self.assertIn("update failed", message)
        run_command.assert_called_once()


class DependencyFlowTests(unittest.TestCase):
    def test_disabled_features_do_not_require_optional_tools(self) -> None:
        cfg = runtime.default_config()
        cfg["features"] = dict.fromkeys(cfg["features"], False)
        with mock.patch.object(runtime, "ensure_standard_path"), mock.patch.object(
            runtime.shutil, "which", return_value="/usr/bin/tool"
        ), mock.patch.object(runtime, "install_missing_packages") as install_packages:
            ok, _ = runtime.ensure_dependencies(cfg, for_install=True)
        self.assertTrue(ok)
        self.assertEqual(runtime.required_tools_for_config(cfg, for_install=True), ["id", "systemctl", "useradd", "usermod"])
        install_packages.assert_not_called()

    def test_missing_arch_tools_get_manual_guidance_without_consent(self) -> None:
        info = runtime.DistributionInfo("arch", (), "arch", "", "Arch Linux")
        with mock.patch.object(runtime, "ensure_standard_path"), mock.patch.object(
            runtime, "required_tools_for_config", return_value=["useradd"]
        ), mock.patch.object(runtime.shutil, "which", return_value=None), mock.patch.object(
            runtime, "detect_distribution", return_value=info
        ), mock.patch.object(runtime, "install_missing_packages") as install_packages:
            ok, message = runtime.ensure_dependencies(auto_install=False)
        self.assertFalse(ok)
        self.assertIn("--needed shadow", message)
        self.assertNotIn("--auto-install-deps", message)
        install_packages.assert_not_called()

    def test_webhook_ca_is_checked_and_rechecked_after_install(self) -> None:
        cfg = runtime.default_config()
        cfg["alerts"].update(backend="webhook", webhook_url="https://example.com/hook")
        for remains_missing in (False, True):
            with self.subTest(remains_missing=remains_missing), mock.patch.object(
                runtime, "ensure_standard_path"
            ), mock.patch.object(runtime.shutil, "which", return_value="/usr/bin/tool"), mock.patch.object(
                runtime, "_has_ca_certificates", side_effect=[False, not remains_missing]
            ), mock.patch.object(runtime, "install_missing_packages", return_value=(True, "installed")) as installer:
                ok, message = runtime.ensure_dependencies(cfg, auto_install=True)
            installer.assert_called_once_with(["ca-certificates"])
            self.assertEqual(ok, not remains_missing)
            if remains_missing:
                self.assertIn("ca-certificates", message)

    def test_http_webhook_does_not_require_ca_certificates(self) -> None:
        cfg = runtime.default_config()
        cfg["alerts"].update(backend="webhook", webhook_url="http://collector.internal/hook")
        runtime.validate_config(cfg)
        for auto_install in (False, True):
            with self.subTest(auto_install=auto_install), mock.patch.object(
                runtime, "ensure_standard_path"
            ), mock.patch.object(runtime.shutil, "which", return_value="/usr/bin/tool"), mock.patch.object(
                runtime, "_has_ca_certificates", return_value=False
            ) as ca_check, mock.patch.object(runtime, "install_missing_packages") as installer:
                ok, _ = runtime.ensure_dependencies(cfg, auto_install=auto_install, for_install=True)
            self.assertTrue(ok)
            ca_check.assert_not_called()
            installer.assert_not_called()

    def test_telegram_still_requires_ca_certificates(self) -> None:
        cfg = runtime.default_config()
        cfg["alerts"]["backend"] = "telegram"
        with mock.patch.object(runtime, "ensure_standard_path"), mock.patch.object(
            runtime.shutil, "which", return_value="/usr/bin/tool"
        ), mock.patch.object(runtime, "_has_ca_certificates", return_value=False), mock.patch.object(
            runtime, "install_missing_packages", return_value=(False, "installation refused")
        ) as installer:
            ok, _ = runtime.ensure_dependencies(cfg, auto_install=True)
        self.assertFalse(ok)
        installer.assert_called_once_with(["ca-certificates"])

    def test_install_loads_selected_config_before_checking_dependencies(self) -> None:
        cfg = runtime.default_config()
        cfg["features"]["time_sync"] = False
        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
            config_path = Path(directory) / "config.ini"
            config_path.touch()
            stack.enter_context(mock.patch.object(runtime, "CONFIG_PATH", config_path))
            stack.enter_context(mock.patch.object(runtime.os, "geteuid", return_value=0))
            stack.enter_context(mock.patch.object(runtime, "_check_python_version"))
            stack.enter_context(mock.patch.object(runtime, "_systemd_running", return_value=True))
            stack.enter_context(mock.patch.object(runtime, "load_config", return_value=cfg))
            stack.enter_context(mock.patch.object(runtime, "configure_logging_from_config"))
            dependencies = stack.enter_context(mock.patch.object(runtime, "ensure_dependencies", return_value=(False, "stop before mutations")))
            mutation = stack.enter_context(mock.patch.object(runtime, "install_service_user"))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            with self.assertRaisesRegex(runtime.AgentError, "stop before mutations"):
                runtime.install(non_interactive=True, force=True)
            dependencies.assert_called_once_with(cfg, auto_install=False, for_install=True)
            mutation.assert_not_called()


class InstallerTests(unittest.TestCase):
    """All paths are temporary and every external command is intercepted."""

    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.source = self.root / "source"
        self.source.mkdir()
        (self.source / "auto_monitoring").mkdir()
        (self.source / "auto_monitoring" / "runtime.py").write_text("new package")
        (self.source / "monitor.py").write_text("new entrypoint")
        self.install_root = self.root / "installed"
        self.etc = self.root / "etc"
        self.state = self.root / "state"
        self.units = self.root / "units"
        self.units.mkdir()
        self.config = self.etc / "config.ini"
        self.unit = self.units / runtime.SERVICE_NAME
        self.commands = []
        self.enabled = "not-found"
        self.active = "unknown"
        self.failure = None
        self.failed = False
        self.start_hook = None
        paths = {
            "INSTALL_ROOT": self.install_root,
            "ETC_ROOT": self.etc,
            "CONFIG_PATH": self.config,
            "STATE_DIR": self.state,
            "STATE_PATH": self.state / "state.json",
            "LOCK_PATH": self.state / "state.lock",
            "PROJECT_ROOT": self.source,
            "MONITOR_ENTRYPOINT": self.source / "monitor.py",
        }
        self.stack.enter_context(mock.patch.multiple(runtime, **paths))
        self.stack.enter_context(mock.patch.object(runtime, "Path", side_effect=self.redirect_path))
        self.stack.enter_context(mock.patch.object(runtime.os, "geteuid", return_value=0))
        self.stack.enter_context(mock.patch.object(runtime.os, "chown"))
        self.state_chown = self.stack.enter_context(mock.patch.object(runtime.os, "fchown"))
        self.stack.enter_context(mock.patch.object(runtime, "_lookup_service_uid_gid", return_value=(123, 456)))
        self.stack.enter_context(mock.patch.object(runtime, "_systemd_running", return_value=True))
        self.stack.enter_context(mock.patch.object(runtime, "_set_service_ownership"))
        self.stack.enter_context(mock.patch.object(runtime, "_enforce_config_ownership"))
        self.user = self.stack.enter_context(mock.patch.object(runtime, "install_service_user"))
        self.stack.enter_context(mock.patch.object(runtime, "run_command", side_effect=self.command))
        self.sender = self.stack.enter_context(mock.patch.object(runtime, "AlertSender"))
        self.sender.return_value.deliver.return_value = True
        self.output = self.stack.enter_context(mock.patch("sys.stdout", new_callable=io.StringIO))
        self.errors = self.stack.enter_context(mock.patch("sys.stderr", new_callable=io.StringIO))

    def redirect_path(self, value, *args):
        if value == "/etc/systemd/system":
            return self.units
        return Path(value, *args)

    def command(self, args, **kwargs):
        self.assertEqual(args[0], "systemctl", "unexpected real-system command")
        self.commands.append(args[1:])
        action = args[1]
        if self.failure == action and not self.failed:
            self.failed = True
            return subprocess.CompletedProcess(args, 1, "", "injected failure")
        output = ""
        error = ""
        code = 0
        if action == "is-enabled":
            if self.enabled == "not-found":
                code = 1
                error = f"Failed to get unit file state for {runtime.SERVICE_NAME}: No such file or directory\n"
            else:
                output = self.enabled
                code = 0 if self.enabled.startswith("enabled") else 1
        elif action == "show":
            self.assertEqual(args[2:], [runtime.SERVICE_NAME, "--property=LoadState"])
            output = "LoadState=not-found\n" if self.enabled == "not-found" else "LoadState=loaded\n"
        elif action == "is-active":
            output = self.active
            code = 0 if self.active == "active" else 3
        elif action == "stop":
            self.active = "inactive"
        elif action == "disable":
            self.enabled = "disabled"
        elif action == "enable":
            self.enabled = "enabled-runtime" if "--runtime" in args else "enabled"
        elif action in {"restart", "start"}:
            self.active = "active"
            if self.start_hook:
                self.start_hook()
        return subprocess.CompletedProcess(args, code, output, error)

    def existing_install(self, enabled="enabled", active="active"):
        self.enabled, self.active = enabled, active
        self.install_root.mkdir()
        package = self.install_root / "auto_monitoring"
        package.mkdir()
        (package / "runtime.py").write_text("old package")
        (self.install_root / "monitor.py").write_text("old entrypoint")
        (self.install_root / "unrelated").write_text("keep")
        self.etc.mkdir()
        runtime.write_config(runtime.default_config(), self.config)
        self.config.chmod(0o600)
        self.unit.write_text("old unit")
        self.state.mkdir()
        (self.state / "state.json").write_text('{"old": true}')
        (self.state / "state.lock").write_text("old lock")
        (self.state / "unrelated").write_text("keep state")
        self.old_config = self.config.read_bytes()

    def assert_restored(self, enabled="enabled", active="active"):
        self.assertEqual((self.install_root / "auto_monitoring" / "runtime.py").read_text(), "old package")
        self.assertEqual((self.install_root / "monitor.py").read_text(), "old entrypoint")
        self.assertEqual(self.config.read_bytes(), self.old_config)
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.unit.read_text(), "old unit")
        self.assertEqual((self.state / "state.json").read_text(), '{"old": true}')
        self.assertEqual((self.state / "unrelated").read_text(), "keep state")
        self.assertEqual((self.install_root / "unrelated").read_text(), "keep")
        self.assertEqual((self.enabled, self.active), (enabled, active))
        self.assertEqual(list(self.root.glob(".auto-monitoring-install-*")), [])

    def dependency_gate(self):
        return self.stack.enter_context(mock.patch.object(runtime, "ensure_dependencies", return_value=(True, "ok")))

    def test_noninteractive_stdout_never_prompts_or_mutates(self):
        deps = self.dependency_gate()
        with mock.patch("builtins.input", side_effect=AssertionError("prompted")), \
             mock.patch.object(runtime, "_ask_continue", side_effect=AssertionError("confirmation prompted")):
            with self.assertRaises(runtime.AgentError):
                runtime.install(non_interactive=True, auto_install_deps=True)
        deps.assert_not_called()
        self.user.assert_not_called()
        self.assertFalse(self.config.exists())

    def test_eof_aborts_fresh_interactive_install_before_dependencies(self):
        deps = self.dependency_gate()
        with mock.patch("builtins.input", side_effect=EOFError):
            with self.assertRaisesRegex(runtime.AgentError, "end of input"):
                runtime.install(auto_install_deps=True)
        deps.assert_not_called()
        self.user.assert_not_called()

    def test_stdout_requires_explicit_tty_confirmation(self):
        deps = self.dependency_gate()
        with mock.patch.object(runtime, "prompt_for_install_config", return_value=runtime.default_config()), \
             mock.patch("sys.stdin.isatty", return_value=True), \
             mock.patch("builtins.input", return_value="yes"), \
             mock.patch.object(runtime, "_install_files") as transaction:
            self.assertEqual(runtime.install(), 0)
        deps.assert_called_once()
        transaction.assert_called_once()

    def test_eof_at_stdout_confirmation_aborts(self):
        deps = self.dependency_gate()
        with mock.patch.object(runtime, "prompt_for_install_config", return_value=runtime.default_config()), \
             mock.patch("sys.stdin.isatty", return_value=True), \
             mock.patch("builtins.input", side_effect=EOFError):
            with self.assertRaises(runtime.AgentError):
                runtime.install()
        deps.assert_not_called()

    def test_non_tty_stdout_cannot_be_implicitly_accepted(self):
        deps = self.dependency_gate()
        with mock.patch.object(runtime, "prompt_for_install_config", return_value=runtime.default_config()), \
             mock.patch("sys.stdin.isatty", return_value=False):
            with self.assertRaises(runtime.AgentError):
                runtime.install()
        deps.assert_not_called()

    def test_force_noninteractive_installs_without_input(self):
        self.dependency_gate()
        with mock.patch("builtins.input", side_effect=AssertionError("prompted")):
            self.assertEqual(runtime.install(non_interactive=True, force=True), 0)
        self.assertEqual((self.install_root / "auto_monitoring" / "runtime.py").read_text(), "new package")
        self.assertEqual(self.active, "active")
        self.assertIn(["show", runtime.SERVICE_NAME, "--property=LoadState"], self.commands)
        self.assertNotIn(["stop", runtime.SERVICE_NAME], self.commands)

    def test_explicit_missing_unit_responses_still_install_without_load_state_query(self):
        command = self.command
        for output in ("not-found\n", ""):
            with self.subTest(output=output):
                def commands(args, **kwargs):
                    if args[1] == "is-enabled":
                        self.commands.append(args[1:])
                        return subprocess.CompletedProcess(args, 4, output, "")
                    return command(args, **kwargs)

                with mock.patch.object(runtime, "run_command", side_effect=commands):
                    runtime._install_files(runtime.default_config(), True)
                self.assertEqual(self.active, "active")
                self.assertFalse(any(cmd[0] == "show" for cmd in self.commands))

    def test_unconfirmed_enable_state_aborts_before_mutations(self):
        self.existing_install()
        command = self.command
        results = (
            (0, "LoadState=loaded\n", ""),
            (0, "LoadState=masked\n", ""),
            (0, "", ""),
            (1, "", "Failed to connect to bus: Permission denied"),
            (127, "", "command timed out"),
            (1, "LoadState=not-found\n", "query failed"),
        )
        for code, output, error in results:
            with self.subTest(code=code, output=output, error=error):
                self.commands.clear()

                def commands(args, **kwargs):
                    if args[1] == "is-enabled":
                        self.commands.append(args[1:])
                        return subprocess.CompletedProcess(args, 1, "", "cannot read unit file state")
                    if args[1] == "show":
                        self.commands.append(args[1:])
                        return subprocess.CompletedProcess(args, code, output, error)
                    return command(args, **kwargs)

                with mock.patch.object(runtime, "run_command", side_effect=commands), \
                     mock.patch.object(runtime.tempfile, "mkdtemp") as staging:
                    with self.assertRaisesRegex(runtime.AgentError, "cannot safely determine service enable state"):
                        runtime._install_files(runtime.default_config(), True)
                self.assertIn(["show", runtime.SERVICE_NAME, "--property=LoadState"], self.commands)
                self.assertFalse(any(cmd[0] in {"stop", "disable", "enable", "restart", "start"} for cmd in self.commands))
                staging.assert_not_called()
                self.user.assert_not_called()
                self.assert_restored()

    def test_enable_query_execution_failures_abort_before_mutations(self):
        for code in (1, 127):
            with self.subTest(code=code), mock.patch.object(
                runtime, "run_command", return_value=subprocess.CompletedProcess([], code, "", "Failed to connect to bus")
            ) as command:
                with self.assertRaisesRegex(runtime.AgentError, "cannot safely determine service enable state"):
                    runtime._install_files(runtime.default_config(), True)
                if code == 127:
                    command.assert_called_once()
        self.user.assert_not_called()
        self.assertFalse(self.install_root.exists())

    def test_unattended_output_has_ordered_stages_and_no_questionnaire(self):
        def prerequisites(*args, **kwargs):
            output = self.output.getvalue()
            self.assertIn("[3/6] Checking dependencies", output)
            self.assertNotIn("[4/6]", output)
            self.user.assert_not_called()
            return True, "ready"

        with mock.patch.dict(os.environ, {"AUTO_MONITORING_BOOTSTRAP": ""}), \
             mock.patch.object(runtime, "ensure_dependencies", side_effect=prerequisites), \
             mock.patch.object(runtime, "prompt_for_install_config", side_effect=AssertionError("questionnaire shown")), \
             mock.patch("builtins.input", side_effect=AssertionError("prompted")):
            self.assertEqual(runtime.install(non_interactive=True, force=True), 0)

        output = self.output.getvalue()
        offsets = [output.index(f"[{number}/6]") for number in range(1, 7)]
        self.assertEqual(offsets, sorted(offsets))
        self.assertNotIn("Monitoring checks", output)
        self.assertIn("Remote test skipped", output)
        self.assertIn("Installation complete", output)
        self.assertIn(f"systemctl status {runtime.NAME}", output)
        self.assertIn(f"journalctl -u {runtime.NAME} -f", output)
        self.assertNotIn("\033", output)

    def test_completion_summary_omits_secrets_and_webhook_endpoint(self):
        cfg = runtime.default_config()
        cfg["alerts"].update(
            backend="webhook", webhook_url="https://example.invalid/private-endpoint?key=private-key",
            webhook_bearer_token="private-bearer-token", telegram_bot_token="unused-telegram-token",
        )
        runtime.write_config(cfg, self.config)
        self.dependency_gate()
        self.assertEqual(runtime.install(non_interactive=True), 0)

        output = self.output.getvalue() + self.errors.getvalue()
        self.assertIn("Installation complete", output)
        self.assertIn("webhook", output)
        self.assertIn(str(self.config), output)
        self.assertIn(runtime.SERVICE_NAME, output)
        for private in ("private-endpoint", "private-key", "private-bearer-token", "unused-telegram-token"):
            self.assertNotIn(private, output)

    def test_failed_install_does_not_report_completion_or_active_service(self):
        self.dependency_gate()
        self.failure = "restart"
        with self.assertRaises(runtime.AgentError):
            runtime.install(non_interactive=True, force=True)

        self.assertNotIn("Installation complete", self.output.getvalue())
        self.assertNotIn(f"{runtime.SERVICE_NAME} is active.", self.output.getvalue())
        self.assertIn("Restoring the previous installation", self.errors.getvalue())

    def test_selected_configuration_reaches_dependency_check(self):
        cfg = runtime.default_config()
        cfg["alerts"].update(backend="telegram", telegram_bot_token="token", telegram_chat_id="123")
        deps = self.dependency_gate()
        with mock.patch.object(runtime, "prompt_for_install_config", return_value=cfg), \
             mock.patch.object(runtime, "_install_files"):
            runtime.install(auto_install_deps=True)
        deps.assert_called_once_with(cfg, auto_install=True, for_install=True)

    def test_invalid_configuration_never_installs_dependencies(self):
        cfg = runtime.default_config()
        cfg["alerts"]["backend"] = "telegram"
        deps = self.dependency_gate()
        with mock.patch.object(runtime, "prompt_for_install_config", return_value=cfg):
            with self.assertRaises(ValueError):
                runtime.install(auto_install_deps=True)
        deps.assert_not_called()

    def test_root_and_systemd_checks_remain_before_mutations(self):
        deps = self.dependency_gate()
        with mock.patch.object(runtime.os, "geteuid", return_value=1000):
            with self.assertRaisesRegex(runtime.AgentError, "root"):
                runtime.install(non_interactive=True, force=True)
        with mock.patch.object(runtime, "_systemd_running", return_value=False):
            with self.assertRaisesRegex(runtime.AgentError, "systemd"):
                runtime.install(non_interactive=True, force=True)
        deps.assert_not_called()
        self.user.assert_not_called()

    def test_staging_failure_does_not_remove_old_package(self):
        self.existing_install()
        with mock.patch.object(runtime.shutil, "copytree", side_effect=OSError("copy failed")):
            with self.assertRaises(OSError):
                runtime._install_files(runtime.default_config(), True)
        self.assert_restored()
        self.user.assert_not_called()
        self.assertFalse(any(cmd[0] == "stop" for cmd in self.commands))

    def test_config_write_failure_restores_previous_installation(self):
        self.existing_install()
        def broken_write(cfg, path):
            path.write_text("partial")
            raise OSError("write failed")
        with mock.patch.object(runtime, "write_config", side_effect=broken_write):
            with self.assertRaises(OSError):
                runtime._install_files(runtime.default_config(), True)
        self.assert_restored()

    def test_service_failures_restore_files_and_running_enabled_state(self):
        self.existing_install()
        for action in ("daemon-reload", "enable", "restart"):
            with self.subTest(action=action):
                self.failure, self.failed = action, False
                with self.assertRaises(runtime.AgentError):
                    runtime._install_files(runtime.default_config(), True)
                self.assert_restored()

    def test_disabled_inactive_service_is_not_started_during_rollback(self):
        self.existing_install(enabled="disabled", active="inactive")
        self.failure = "restart"
        with self.assertRaises(runtime.AgentError):
            runtime._install_files(runtime.default_config(), True)
        self.assert_restored(enabled="disabled", active="inactive")
        self.assertNotIn(["start", runtime.SERVICE_NAME], self.commands)

    def test_runtime_enable_state_is_restored(self):
        self.existing_install(enabled="enabled-runtime")
        self.failure = "restart"
        with self.assertRaises(runtime.AgentError):
            runtime._install_files(runtime.default_config(), True)
        self.assert_restored(enabled="enabled-runtime")

    def test_failed_alert_rolls_back_before_starting_new_service(self):
        self.existing_install()
        cfg = runtime.default_config()
        cfg["alerts"].update(backend="webhook", webhook_url="https://example.invalid")
        self.sender.return_value.deliver.return_value = False
        with self.assertRaisesRegex(runtime.AgentError, "test alert"):
            runtime._install_files(cfg, False)
        self.assert_restored()
        self.assertNotIn(["restart", runtime.SERVICE_NAME], self.commands)

    def test_force_allows_failed_alert(self):
        cfg = runtime.default_config()
        cfg["alerts"].update(backend="webhook", webhook_url="https://example.invalid")
        self.sender.return_value.deliver.return_value = False
        runtime._install_files(cfg, True)
        self.assertEqual(self.active, "active")

    def test_failed_first_install_removes_owned_files_preserving_unrelated(self):
        self.install_root.mkdir()
        (self.install_root / "unrelated").write_text("keep")
        self.state.mkdir()
        (self.state / "unrelated").write_text("keep")
        self.failure = "restart"
        with self.assertRaises(runtime.AgentError):
            runtime._install_files(runtime.default_config(), True)
        self.assertFalse((self.install_root / "auto_monitoring").exists())
        self.assertFalse((self.install_root / "monitor.py").exists())
        self.assertFalse(self.unit.exists())
        self.assertFalse(self.config.exists())
        self.assertFalse(self.etc.exists())
        self.assertEqual((self.install_root / "unrelated").read_text(), "keep")
        self.assertEqual((self.state / "unrelated").read_text(), "keep")
        self.assertIn(["show", runtime.SERVICE_NAME, "--property=LoadState"], self.commands)
        self.assertNotIn(["start", runtime.SERVICE_NAME], self.commands)
        self.assertNotIn(["enable", "--runtime", runtime.SERVICE_NAME], self.commands)
        self.assertEqual(sum(cmd[0] == "enable" for cmd in self.commands), 1)

    def test_failed_health_check_restores_state_written_by_new_daemon(self):
        self.existing_install()
        def unhealthy_start():
            (self.state / "state.json").write_text("new incompatible state")
            self.active = "failed"
            self.start_hook = None
        self.start_hook = unhealthy_start
        with self.assertRaisesRegex(runtime.AgentError, "not active"):
            runtime._install_files(runtime.default_config(), True)
        self.assert_restored()

    def test_in_place_source_is_staged_before_swap(self):
        self.existing_install()
        with mock.patch.object(runtime, "PROJECT_ROOT", self.install_root), \
             mock.patch.object(runtime, "MONITOR_ENTRYPOINT", self.install_root / "monitor.py"):
            runtime._install_files(runtime.default_config(), True)
        self.assertEqual((self.install_root / "auto_monitoring" / "runtime.py").read_text(), "old package")
        self.assertEqual((self.install_root / "monitor.py").read_text(), "old entrypoint")

    def test_recovery_files_survive_when_stop_during_rollback_fails(self):
        self.existing_install()
        original_command = self.command
        def commands(args, **kwargs):
            if args[1] == "stop" and self.failed:
                return subprocess.CompletedProcess(args, 1, "", "stop failed")
            return original_command(args, **kwargs)
        self.failure = "restart"
        with mock.patch.object(runtime, "run_command", side_effect=commands):
            with self.assertRaisesRegex(runtime.AgentError, "recovery files retained"):
                runtime._install_files(runtime.default_config(), True)
        recovery = list(self.root.glob(".auto-monitoring-install-*"))
        self.assertEqual(len(recovery), 1)
        self.assertEqual((recovery[0] / "old-package" / "runtime.py").read_text(), "old package")

    def test_journal_group_usermod_failure_is_explicit(self):
        with mock.patch.object(runtime, "run_command", side_effect=[
            subprocess.CompletedProcess([], 0, "100", ""),
            subprocess.CompletedProcess([], 1, "", "permission denied"),
        ]), mock.patch.object(runtime, "_group_exists", return_value=True), \
             mock.patch.object(runtime.shutil, "which", return_value="/usr/sbin/usermod"):
            with self.assertRaisesRegex(runtime.AgentError, "journal.*permission denied"):
                self.original_install_service_user()

    def test_secret_input_eof_aborts_before_dependencies(self):
        deps = self.dependency_gate()
        cfg = runtime.default_config()
        cfg["alerts"].update(backend="telegram", telegram_bot_token="old", telegram_chat_id="123")
        with mock.patch.object(runtime, "default_config", return_value=cfg), \
             mock.patch("builtins.input", return_value=""), \
             mock.patch.object(runtime.getpass, "getpass", side_effect=EOFError):
            with self.assertRaisesRegex(runtime.AgentError, "end of input"):
                runtime.install(auto_install_deps=True)
        deps.assert_not_called()

    def test_existing_remote_configuration_is_loaded_without_prompting(self):
        self.etc.mkdir()
        cfg = runtime.default_config()
        cfg["alerts"].update(backend="webhook", webhook_url="https://example.invalid")
        runtime.write_config(cfg, self.config)
        deps = self.dependency_gate()
        with mock.patch("builtins.input", side_effect=AssertionError("prompted")), \
             mock.patch.object(runtime.getpass, "getpass", side_effect=AssertionError("prompted")), \
             mock.patch.object(runtime, "_install_files"):
            self.assertEqual(runtime.install(non_interactive=True), 0)
        self.assertEqual(deps.call_args.args[0], cfg)

    def test_interactive_install_then_rerun_reuses_saved_values(self):
        deps = self.dependency_gate()
        def configure(prompt):
            prompt = prompt.lstrip()
            if prompt.startswith("Alert backend"):
                return "webhook"
            if prompt.startswith("Webhook URL"):
                return "https://example.invalid/alerts"
            if prompt.startswith("Minimum network errors"):
                return "25"
            return ""
        with mock.patch("builtins.input", side_effect=configure), \
             mock.patch.object(runtime.getpass, "getpass", return_value="saved-secret"):
            self.assertEqual(runtime.install(), 0)
        saved = runtime.load_config(self.config)
        self.assertEqual(saved["monitoring"]["network_error_min"], 25)
        self.assertEqual(saved["alerts"]["webhook_bearer_token"], "saved-secret")
        with mock.patch("builtins.input", return_value="") as prompts, \
             mock.patch.object(runtime.getpass, "getpass", side_effect=AssertionError("secret prompted")):
            self.assertEqual(runtime.install(), 0)
        prompts.assert_called_once()
        self.assertEqual(runtime.load_config(self.config), saved)
        self.assertEqual(deps.call_count, 2)
        self.assertEqual(deps.call_args.args[0], saved)

    def test_interactive_rerun_retries_choice_and_edits_saved_values(self):
        cfg = runtime.default_config()
        cfg["alerts"].update(backend="telegram", telegram_bot_token="saved-secret", telegram_chat_id="123")
        runtime.write_config(cfg, self.config)
        self.dependency_gate()
        choices = iter(["maybe", "yes"])
        thresholds = iter(["invalid", "93"])
        def configure(prompt):
            prompt = prompt.lstrip()
            if prompt.startswith("Change saved configuration?"):
                return next(choices)
            if prompt.startswith("CPU threshold"):
                return next(thresholds)
            return ""
        with mock.patch("builtins.input", side_effect=configure), \
             mock.patch.object(runtime.getpass, "getpass", return_value=""):
            self.assertEqual(runtime.install(), 0)
        cfg["thresholds"]["cpu"] = 93
        self.assertEqual(runtime.load_config(self.config), cfg)
        self.assertIsNone(next(choices, None))
        self.assertIsNone(next(thresholds, None))

    def test_eof_during_edit_keeps_saved_configuration(self):
        cfg = runtime.default_config()
        cfg["alerts"].update(backend="webhook", webhook_url="https://example.invalid")
        runtime.write_config(cfg, self.config)
        saved = self.config.read_bytes()
        deps = self.dependency_gate()
        with mock.patch("builtins.input", side_effect=["yes", EOFError]):
            with self.assertRaisesRegex(runtime.AgentError, "end of input"):
                runtime.install()
        self.assertEqual(self.config.read_bytes(), saved)
        deps.assert_not_called()
        self.user.assert_not_called()

    def test_invalid_existing_config_aborts_before_dependency_mutation(self):
        self.etc.mkdir()
        self.config.write_text("not an ini file")
        deps = self.dependency_gate()
        with self.assertRaises(runtime.configparser.Error):
            runtime.install(non_interactive=True, auto_install_deps=True)
        deps.assert_not_called()

    def test_user_setup_failure_preserves_old_installation(self):
        self.existing_install()
        self.user.side_effect = runtime.AgentError("group update failed")
        with self.assertRaisesRegex(runtime.AgentError, "group update failed"):
            runtime._install_files(runtime.default_config(), True)
        self.assert_restored()

    def test_unit_write_failure_after_package_swap_restores_old_code(self):
        self.existing_install()
        real_replace = Path.replace
        failed = False
        def failed_replace(path, target):
            nonlocal failed
            if target == self.unit and not failed:
                failed = True
                raise OSError("unit replacement failed")
            return real_replace(path, target)
        with mock.patch.object(Path, "replace", new=failed_replace):
            with self.assertRaisesRegex(OSError, "unit replacement failed"):
                runtime._install_files(runtime.default_config(), True)
        self.assert_restored()

    def test_initial_failed_health_check_cleans_service_created_state(self):
        def unhealthy_start():
            (self.state / "state.json").write_text("new state")
            (self.state / "state.lock").write_text("")
            (self.state / "unrelated").write_text("keep")
            self.active = "failed"
        self.start_hook = unhealthy_start
        with self.assertRaisesRegex(runtime.AgentError, "not active"):
            runtime._install_files(runtime.default_config(), True)
        self.assertFalse(self.install_root.exists())
        self.assertFalse(self.config.exists())
        self.assertFalse((self.state / "state.json").exists())
        self.assertFalse((self.state / "state.lock").exists())
        self.assertEqual((self.state / "unrelated").read_text(), "keep")

    def test_journal_group_requires_usermod(self):
        with mock.patch.object(runtime, "run_command", return_value=subprocess.CompletedProcess([], 0, "100", "")), \
             mock.patch.object(runtime, "_group_exists", return_value=True), \
             mock.patch.object(runtime.shutil, "which", return_value=None):
            with self.assertRaisesRegex(runtime.AgentError, "usermod is required"):
                self.original_install_service_user()

    def test_unit_replacement_uses_destination_filesystem(self):
        real_replace = Path.replace
        unit_replacements = []
        def cross_filesystem_replace(path, target):
            target = Path(target)
            # Model /etc/systemd/system as a separate mount from /opt.
            if (path.parent == self.units) != (target.parent == self.units):
                raise OSError(errno.EXDEV, "Invalid cross-device link")
            if target == self.unit:
                unit_replacements.append(path)
                self.assertEqual(path.parent, self.unit.parent)
            return real_replace(path, target)
        with mock.patch.object(Path, "replace", new=cross_filesystem_replace):
            runtime._install_files(runtime.default_config(), True)
        self.assertEqual(len(unit_replacements), 1)
        self.assertEqual(self.unit.read_text(), runtime.unit_file_text())
        self.assertEqual(self.unit.stat().st_mode & 0o777, 0o644)
        self.assertEqual(list(self.units.iterdir()), [self.unit])

    def test_destination_unit_temporary_file_is_removed_on_failure(self):
        self.existing_install()
        self.user.side_effect = runtime.AgentError("user setup failed")
        with self.assertRaisesRegex(runtime.AgentError, "user setup failed"):
            runtime._install_files(runtime.default_config(), True)
        self.assertEqual(list(self.units.iterdir()), [self.unit])
        self.assert_restored()

    def test_state_files_repaired_before_start_without_rewriting_bytes_or_schema(self):
        self.existing_install()
        paths = (self.state / "state.json", self.state / "state.lock")
        paths[0].write_bytes(b'{ "version": 1, "unknown": [true] }\n')
        paths[1].write_bytes(b"existing lock bytes\x00\n")
        original_bytes = {path: path.read_bytes() for path in paths}
        original_inodes = {path.stat().st_ino for path in paths}
        for path in paths:
            path.chmod(0o600)
        repaired = set()
        def record_chown(fd, uid, gid):
            self.assertEqual((uid, gid), (123, 456))
            repaired.add(os.fstat(fd).st_ino)
        self.state_chown.side_effect = record_chown
        def verify_before_start():
            self.assertEqual(repaired, original_inodes)
            for path in paths:
                self.assertEqual(path.read_bytes(), original_bytes[path])
                self.assertEqual(path.stat().st_mode & 0o777, 0o640)
                self.assertIn(path.stat().st_ino, original_inodes)
        self.start_hook = verify_before_start
        runtime._install_files(runtime.default_config(), True)
        verify_before_start()
        self.assertEqual(self.state_chown.call_count, 2)

    def test_state_repair_refuses_symlinks_without_touching_target(self):
        self.state.mkdir()
        target = self.root / "unrelated-target"
        target.write_bytes(b"private bytes")
        target.chmod(0o600)
        for name in ("state.json", "state.lock"):
            with self.subTest(name=name):
                link = self.state / name
                link.symlink_to(target)
                with self.assertRaisesRegex(runtime.AgentError, "safely open state file"):
                    runtime._repair_installed_state_files()
                self.assertEqual(target.read_bytes(), b"private bytes")
                self.assertEqual(target.stat().st_mode & 0o777, 0o600)
                self.state_chown.assert_not_called()
                link.unlink()

    def test_state_repair_failure_rolls_back_without_starting_new_service(self):
        self.existing_install()
        paths = (self.state / "state.json", self.state / "state.lock")
        for path in paths:
            path.chmod(0o600)
        self.state_chown.side_effect = [None, OSError("ownership repair failed")]
        with self.assertRaisesRegex(OSError, "ownership repair failed"):
            runtime._install_files(runtime.default_config(), True)
        self.assert_restored()
        for path in paths:
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(["restart", runtime.SERVICE_NAME], self.commands)

    def test_missing_state_files_are_not_created_or_migrated_by_repair(self):
        self.state.mkdir()
        runtime._repair_installed_state_files()
        self.assertEqual(list(self.state.iterdir()), [])
        self.state_chown.assert_not_called()

    def test_private_bootstrap_umask_still_installs_readable_root_owned_code(self):
        package = self.source / "auto_monitoring"
        package.chmod(0o700)
        (package / "runtime.py").chmod(0o600)
        ownership = {}
        def record_ownership(path, uid, gid, **kwargs):
            if isinstance(path, int):
                ownership[os.fstat(path).st_ino] = (uid, gid)
        old_umask = os.umask(0o077)
        try:
            with mock.patch.object(runtime.os, "chown", side_effect=record_ownership):
                runtime._install_files(runtime.default_config(), True)
        finally:
            os.umask(old_umask)
        expected = {
            self.install_root: 0o755,
            self.install_root / "monitor.py": 0o755,
            self.install_root / "auto_monitoring": 0o755,
            self.install_root / "auto_monitoring" / "runtime.py": 0o644,
        }
        for path, mode in expected.items():
            with self.subTest(path=path.name):
                metadata = path.stat()
                self.assertEqual(metadata.st_mode & 0o777, mode)
                self.assertEqual(ownership[metadata.st_ino], (0, 0))

    def test_upgrade_repairs_writable_install_root_and_source_package_modes(self):
        self.existing_install()
        self.install_root.chmod(0o777)
        source_package = self.source / "auto_monitoring"
        source_package.chmod(0o777)
        (source_package / "runtime.py").chmod(0o666)
        runtime._install_files(runtime.default_config(), True)
        self.assertEqual(self.install_root.stat().st_mode & 0o777, 0o755)
        self.assertEqual((self.install_root / "auto_monitoring").stat().st_mode & 0o777, 0o755)
        self.assertEqual((self.install_root / "auto_monitoring" / "runtime.py").stat().st_mode & 0o777, 0o644)

    def test_failed_upgrade_restores_previous_install_root_permissions(self):
        self.existing_install()
        self.install_root.chmod(0o700)
        self.failure = "restart"
        with self.assertRaises(runtime.AgentError):
            runtime._install_files(runtime.default_config(), True)
        self.assert_restored()
        self.assertEqual(self.install_root.stat().st_mode & 0o777, 0o700)

    def test_rollback_replaces_state_symlink_without_overwriting_its_target(self):
        self.existing_install()
        victim = self.root / "unrelated-target"
        victim.write_bytes(b"private configuration")
        victim.chmod(0o600)
        state_file = self.state / "state.json"
        def unhealthy_start():
            state_file.unlink()
            state_file.symlink_to(victim)
            self.active = "failed"
            self.start_hook = None
        self.start_hook = unhealthy_start
        with self.assertRaisesRegex(runtime.AgentError, "not active"):
            runtime._install_files(runtime.default_config(), True)
        self.assert_restored()
        self.assertFalse(state_file.is_symlink())
        self.assertEqual(victim.read_bytes(), b"private configuration")
        self.assertEqual(victim.stat().st_mode & 0o777, 0o600)

    def test_state_snapshot_refuses_symlink_created_after_preflight(self):
        self.existing_install()
        victim = self.root / "unrelated-target"
        victim.write_bytes(b"private configuration")
        state_file = self.state / "state.json"
        command = self.command
        def replace_after_stop(args, **kwargs):
            result = command(args, **kwargs)
            if args[1] == "stop" and not state_file.is_symlink():
                state_file.unlink()
                state_file.symlink_to(victim)
            return result
        with mock.patch.object(runtime, "run_command", side_effect=replace_after_stop):
            with self.assertRaises(OSError):
                runtime._install_files(runtime.default_config(), True)
        self.assertEqual(victim.read_bytes(), b"private configuration")
        self.assertEqual(self.active, "active")
        self.assertEqual((self.install_root / "auto_monitoring" / "runtime.py").read_text(), "old package")

    def test_systemd_incidents_advance_without_python39_string_methods(self):
        class LegacyString(str):
            def removeprefix(self, prefix):
                raise AssertionError("str.removeprefix is unavailable in Python 3.8")
        tracker = runtime.ResourceIncidentTracker(persistence_samples=2, recovery_minutes=1)
        tracker.observe(LegacyString("unit:example.service"), True, now=0)
        alerts = mock.Mock()
        runtime.update_systemd_incidents({"example.service"}, set(), tracker, 1, alerts)
        alerts.assert_called_once_with("⚙️ Service Failed", "example.service has failed.", "critical")

    original_install_service_user = staticmethod(runtime.install_service_user)


class ConfigPromptTests(unittest.TestCase):
    def setUp(self):
        self.output = io.StringIO()
        self.stdout = mock.patch("sys.stdout", self.output)
        self.stdout.start()
        self.addCleanup(self.stdout.stop)

    def prompt(self, existing=None, responses=None, secrets=()):
        answers = {label: iter(values) for label, values in (responses or {}).items()}
        self.prompts = []
        def answer(prompt):
            self.prompts.append(prompt)
            prompt = prompt.lstrip()
            for label, values in answers.items():
                if prompt.startswith(label):
                    return next(values)
            return ""
        with mock.patch("builtins.input", side_effect=answer), \
             mock.patch.object(runtime.getpass, "getpass", side_effect=secrets) as secret_input:
            cfg = runtime.prompt_for_install_config(existing)
        self.prompts.extend(call.args[0] for call in secret_input.call_args_list)
        for label, values in answers.items():
            self.assertIsNone(next(values, None), f"unused answer for {label}")
        return cfg

    def test_all_configuration_options_can_be_set_and_round_trip(self):
        responses = {f"Enable {runtime.INSTALL_FEATURE_LABELS[key]}?": ["yes"] for key in runtime.FEATURE_DEFAULTS}
        responses.update({
            "CPU threshold": ["81"],
            "RAM threshold": ["82"],
            "Swap threshold": ["83"],
            "Disk threshold": ["84"],
            "Inode threshold": ["85"],
            "Load average": ["160"],
            "Swap activity": ["750"],
            "Traffic daily": ["400"],
            "Check interval": ["60"],
            "Persistence samples": ["4"],
            "Recovery minutes": ["15"],
            "Aggregation window": ["6"],
            "UDP ephemeral": ["65536"],
            "Minimum network errors": ["30"],
            "Count traffic on physical": ["no"],
            "Ignore interfaces": ["lo,veth*"],
            "Ignore listening ports": ["tcp *:5432,udp *:51820"],
            "Log level": ["debug"],
            "Alert backend": ["webhook"],
            "Webhook URL": ["https://example.invalid/alerts"],
        })
        cfg = self.prompt(responses=responses, secrets=["test-secret"])
        expected = runtime.default_config()
        expected["features"] = dict.fromkeys(runtime.FEATURE_DEFAULTS, True)
        expected["thresholds"].update(
            cpu=81, ram=82, swap=83, disk=84, inode=85, load_percent=160,
            swap_rate_pages_per_s=750, traffic_gb_daily=400,
        )
        expected["monitoring"].update(
            check_interval_seconds=60, persistence_samples=4, recovery_minutes=15,
            aggregation_window_hours=6, udp_ephemeral_port_min=65536, network_error_min=30,
            traffic_physical_only=False, ignore_interfaces="lo,veth*",
            port_ignore_patterns="tcp *:5432,udp *:51820",
        )
        expected["logging"]["level"] = "DEBUG"
        expected["alerts"].update(
            backend="webhook", webhook_url="https://example.invalid/alerts", webhook_bearer_token="test-secret",
        )
        self.assertEqual(cfg, expected)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.ini"
            runtime.write_config(cfg, path)
            self.assertEqual(runtime.load_config(path), expected)

    def test_enter_preserves_all_saved_values_and_hides_secrets(self):
        for backend in ("telegram", "webhook"):
            with self.subTest(backend=backend):
                cfg = runtime.default_config()
                cfg["features"]["load"] = True
                cfg["thresholds"]["swap_rate_pages_per_s"] = 1234
                cfg["monitoring"].update(traffic_physical_only=False, port_ignore_patterns="tcp *:22")
                cfg["logging"]["level"] = "WARNING"
                cfg["alerts"].update(
                    backend=backend, telegram_bot_token="telegram-secret", telegram_chat_id="-123",
                    webhook_url="https://example.invalid", webhook_bearer_token="bearer-secret",
                )
                self.assertEqual(self.prompt(cfg, secrets=[""]), cfg)
                visible = self.output.getvalue() + "".join(self.prompts)
                self.assertNotIn("telegram-secret", visible)
                self.assertNotIn("bearer-secret", visible)
                self.assertIn("[configured]", visible)

    def test_invalid_values_retry_without_losing_other_answers(self):
        cfg = self.prompt(responses={
            "Enable CPU usage?": ["maybe", "off"],
            "Swap activity": ["0", "not-a-number", "1200"],
            "Minimum network errors": ["-1", "1000000001", "0"],
            "Count traffic on physical": ["invalid", "yes"],
            "Log level": ["verbose", "error"],
            "Alert backend": ["email", "stdout"],
        })
        self.assertFalse(cfg["features"]["cpu"])
        self.assertEqual(cfg["thresholds"]["swap_rate_pages_per_s"], 1200)
        self.assertEqual(cfg["monitoring"]["network_error_min"], 0)
        self.assertTrue(cfg["monitoring"]["traffic_physical_only"])
        self.assertEqual(cfg["logging"]["level"], "ERROR")

    def test_telegram_requires_token_and_chat_id_before_continuing(self):
        cfg = self.prompt(responses={
            "Alert backend": ["telegram"],
            "Telegram destination": ["group"],
            "Telegram chat ID": ["", "-123456"],
        }, secrets=["", "test-token"])
        self.assertEqual(cfg["alerts"]["telegram_bot_token"], "test-token")
        self.assertEqual(cfg["alerts"]["telegram_chat_id"], "-123456")
        self.assertIn("Telegram bot token is required", self.output.getvalue())
        self.assertIn("Telegram chat ID is required", self.output.getvalue())

    def test_telegram_bare_group_id_gets_supergroup_prefix_and_guidance(self):
        cfg = self.prompt(responses={
            "Alert backend": ["telegram"],
            "Telegram destination": ["group"],
            "Telegram chat ID": ["4465655899"],
        }, secrets=["group-token"])
        self.assertEqual(cfg["alerts"]["telegram_chat_id"], "-1004465655899")
        output = self.output.getvalue()
        self.assertIn("Add your bot to the target group", output)
        self.assertIn("allow it to send messages", output)
        self.assertIn("-1004465655899", output)

    def test_telegram_private_chat_requires_positive_id_and_start_guidance(self):
        cfg = self.prompt(responses={
            "Alert backend": ["telegram"],
            "Telegram destination": ["private"],
            "Telegram chat ID": ["-123", "7654321"],
        }, secrets=["private-token"])
        self.assertEqual(cfg["alerts"]["telegram_chat_id"], "7654321")
        output = self.output.getvalue()
        self.assertIn("send /start", output)
        self.assertIn("Private chat IDs must be positive", output)

    def test_telegram_full_group_id_is_not_double_prefixed(self):
        cfg = self.prompt(responses={
            "Alert backend": ["telegram"],
            "Telegram destination": ["group"],
            "Telegram chat ID": ["-1004465655899"],
        }, secrets=["group-token"])
        self.assertEqual(cfg["alerts"]["telegram_chat_id"], "-1004465655899")

    def test_switching_saved_group_to_private_does_not_reuse_negative_id(self):
        existing = runtime.default_config()
        existing["alerts"].update(
            backend="telegram", telegram_bot_token="saved-token", telegram_chat_id="-1004465655899"
        )
        cfg = self.prompt(existing, responses={
            "Alert backend": ["telegram"],
            "Telegram destination": ["private"],
            "Telegram chat ID": ["", "123456"],
        }, secrets=[""])
        self.assertEqual(cfg["alerts"]["telegram_chat_id"], "123456")
        self.assertEqual(existing["alerts"]["telegram_chat_id"], "-1004465655899")
        self.assertIn("Telegram chat ID is required", self.output.getvalue())

    def test_switching_saved_private_to_group_requires_new_id_and_round_trips(self):
        existing = runtime.default_config()
        existing["alerts"].update(
            backend="telegram", telegram_bot_token="saved-token", telegram_chat_id="123456"
        )
        cfg = self.prompt(existing, responses={
            "Telegram destination": ["group"],
            "Telegram chat ID": ["", "4465655899"],
        }, secrets=[""])
        self.assertEqual(cfg["alerts"]["telegram_chat_id"], "-1004465655899")
        self.assertEqual(existing["alerts"]["telegram_chat_id"], "123456")
        self.assertIn("Telegram chat ID is required", self.output.getvalue())
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.ini"
            runtime.write_config(cfg, path)
            self.assertEqual(runtime.load_config(path), cfg)

    def test_invalid_telegram_group_ids_retry_before_saving(self):
        cfg = self.prompt(responses={
            "Alert backend": ["telegram"],
            "Telegram destination": ["group"],
            "Telegram chat ID": ["0", "-0", "@some-group", "12.5", "4465655899"],
        }, secrets=["group-token"])
        self.assertEqual(cfg["alerts"]["telegram_chat_id"], "-1004465655899")
        self.assertEqual(self.output.getvalue().count("must be a non-zero numeric ID"), 4)

    def test_webhook_retries_empty_and_invalid_urls(self):
        cfg = self.prompt(responses={
            "Alert backend": ["webhook"],
            "Webhook URL": ["", "not-a-url", "https://[invalid", "ftp://example.invalid", "https://example.invalid"],
        }, secrets=["test-token"])
        self.assertEqual(cfg["alerts"]["webhook_url"], "https://example.invalid")
        self.assertEqual(cfg["alerts"]["webhook_bearer_token"], "test-token")

    def test_optional_saved_values_can_be_cleared_without_mutating_original(self):
        existing = runtime.default_config()
        existing["monitoring"]["port_ignore_patterns"] = "tcp *:22"
        existing["alerts"].update(
            backend="webhook", webhook_url="https://example.invalid", webhook_bearer_token="saved-secret",
        )
        cfg = self.prompt(existing, responses={
            "Ignore interfaces": ["-"],
            "Ignore listening ports": ["-"],
        }, secrets=["-"])
        self.assertEqual(cfg["monitoring"]["ignore_interfaces"], "")
        self.assertEqual(cfg["monitoring"]["port_ignore_patterns"], "")
        self.assertEqual(cfg["alerts"]["webhook_bearer_token"], "")
        self.assertEqual(existing["alerts"]["webhook_bearer_token"], "saved-secret")
        self.assertEqual(existing["monitoring"]["port_ignore_patterns"], "tcp *:22")
        self.assertEqual(existing["monitoring"]["ignore_interfaces"], runtime.MONITORING_DEFAULTS["ignore_interfaces"])

    def test_webhook_url_can_be_corrected_to_https_without_restarting_setup(self):
        cfg = self.prompt(responses={
            "CPU threshold": ["92"],
            "Alert backend": ["webhook"],
            "Webhook URL": ["http://example.invalid", "https://example.invalid"],
        }, secrets=["test-secret", ""])
        self.assertEqual(cfg["alerts"]["webhook_url"], "https://example.invalid")
        self.assertEqual(cfg["alerts"]["webhook_bearer_token"], "test-secret")
        self.assertEqual(cfg["thresholds"]["cpu"], 92)
        self.assertNotIn("test-secret", self.output.getvalue() + "".join(self.prompts))

    def test_http_webhook_requires_clearing_saved_bearer(self):
        existing = runtime.default_config()
        existing["alerts"].update(
            backend="webhook", webhook_url="https://example.invalid", webhook_bearer_token="saved-secret",
        )
        cfg = self.prompt(existing, responses={
            "Webhook URL": ["http://example.invalid", "", ""],
        }, secrets=["", "new-secret", "-"])
        self.assertEqual(cfg["alerts"]["webhook_url"], "http://example.invalid")
        self.assertEqual(cfg["alerts"]["webhook_bearer_token"], "")
        self.assertIn("requires an https://", self.output.getvalue())
        self.assertNotIn("saved-secret", self.output.getvalue())
        self.assertNotIn("new-secret", self.output.getvalue())


class DependencyTests(unittest.TestCase):
    def test_selected_features_and_https_backend_require_actual_tools_and_ca(self):
        cfg = runtime.default_config()
        cfg["features"] = {name: False for name in cfg["features"]}
        cfg["features"].update(ssh_failures=True, time_sync=True)
        cfg["alerts"].update(backend="telegram", telegram_bot_token="token", telegram_chat_id="123")
        with mock.patch.object(runtime, "ensure_standard_path"), \
             mock.patch.object(runtime.shutil, "which", side_effect=lambda tool: None if tool in {"journalctl", "timedatectl"} else "/bin/" + tool), \
             mock.patch.object(runtime, "_has_ca_certificates", return_value=False), \
             mock.patch.object(runtime, "install_missing_packages", return_value=(False, "mocked")) as packages:
            ok, _ = runtime.ensure_dependencies(cfg, auto_install=True, for_install=True)
        self.assertFalse(ok)
        self.assertEqual(set(packages.call_args.args[0]), {"journalctl", "timedatectl", "ca-certificates"})

    def test_listening_ports_requires_ss_when_proc_fallback_is_unreadable(self):
        cfg = runtime.default_config()
        cfg["features"] = {name: name == "listening_ports" for name in cfg["features"]}
        with mock.patch.object(runtime, "_get_listening_ports_from_proc", return_value=None):
            self.assertEqual(runtime.required_tools_for_config(cfg), ["ss"])
        with mock.patch.object(runtime, "_get_listening_ports_from_proc", return_value=set()):
            self.assertEqual(runtime.required_tools_for_config(cfg), [])

    def test_installed_dependencies_are_checked_again(self):
        cfg = runtime.default_config()
        cfg["features"] = {name: False for name in cfg["features"]}
        cfg["alerts"].update(backend="webhook", webhook_url="https://example.invalid")
        with mock.patch.object(runtime, "ensure_standard_path"), \
             mock.patch.object(runtime.shutil, "which", return_value="/bin/tool"), \
             mock.patch.object(runtime, "_has_ca_certificates", return_value=False), \
             mock.patch.object(runtime, "install_missing_packages", return_value=(True, "reported success")):
            ok, detail = runtime.ensure_dependencies(cfg, auto_install=True, for_install=True)
        self.assertFalse(ok)
        self.assertIn("ca-certificates", detail)

    def test_disabled_features_and_stdout_do_not_require_journal_or_ca(self):
        cfg = runtime.default_config()
        cfg["features"] = {name: False for name in cfg["features"]}
        with mock.patch.object(runtime, "ensure_standard_path"), \
             mock.patch.object(runtime.shutil, "which", return_value="/bin/tool"), \
             mock.patch.object(runtime, "_has_ca_certificates") as ca:
            self.assertTrue(runtime.ensure_dependencies(cfg, for_install=True)[0])
        ca.assert_not_called()


class InstallerCliTests(unittest.TestCase):
    def test_keyboard_interrupt_reports_cancellation_with_exit_130(self):
        output = io.StringIO()
        with mock.patch.object(runtime, "ensure_standard_path"), \
             mock.patch.object(runtime, "install", side_effect=KeyboardInterrupt), \
             contextlib.redirect_stderr(output):
            status = cli.installer_main(["install"])
        self.assertEqual(status, 130)
        self.assertIn("Installation cancelled", output.getvalue())
        self.assertNotIn("Traceback", output.getvalue())

    def test_filesystem_failure_reports_error_without_traceback(self):
        output = io.StringIO()
        with mock.patch.object(runtime, "ensure_standard_path"), \
             mock.patch.object(runtime, "install", side_effect=OSError("cannot write configuration")), \
             mock.patch.object(runtime.LOGGER, "error"), \
             contextlib.redirect_stderr(output):
            status = cli.installer_main(["install"])
        self.assertEqual(status, 2)
        self.assertIn("cannot write configuration", output.getvalue())
        self.assertNotIn("Traceback", output.getvalue())


if __name__ == "__main__":
    unittest.main()
