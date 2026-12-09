import contextlib
import io
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from auto_monitoring import runtime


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


if __name__ == "__main__":
    unittest.main()
