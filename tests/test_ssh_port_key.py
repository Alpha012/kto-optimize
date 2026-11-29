import contextlib
import importlib.util
import io
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from test_kto_profiles import KTO, ROOT, bash_executable, function_body


SPEC = importlib.util.spec_from_file_location("kto_ssh_port_key", ROOT / "scripts/kto-ssh-port-key.py")
spk = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = spk
SPEC.loader.exec_module(spk)


def proc(stdout="", rc=0, stderr=""):
    return subprocess.CompletedProcess([], rc, stdout, stderr)


BASE_KEY = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC8Drz6C97zQtb5mA5u6uVWccuWgRAWmfp5pwbQV9kf+L8V+7FrMQ9mmwMbwFKXuopKj95cy Generated-by-Nova"
USER_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl user@laptop"


class FakeRunner:
    def __init__(self, sshd_config: Path, managed: Path, extra: Path | None = None):
        self.sshd_config = sshd_config
        self.managed = managed
        self.extra = extra
        self.calls = []
        self.passwd_shell = "/usr/sbin/nologin"
        self.shadow = ["root", "!$y$locked", "20100", "0", "99999", "7", "", "", ""]
        self.socket_enabled = True
        self.socket_active = True
        self.ssh_active = True
        self.active_ports = {22, 443}
        self.fail_syntax = False
        self.fail_listen = False
        self.ufw_active = True

    def _active_lines(self, path: Path | None) -> list[str]:
        if not path or not path.exists():
            return []
        return [
            ln.strip()
            for ln in path.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]

    def _effective_text(self, path: Path) -> str:
        managed_lines = self._active_lines(self.managed)
        main_lines = self._active_lines(path)
        extra_lines = self._active_lines(self.extra)

        ports = []
        for ln in managed_lines + main_lines + extra_lines:
            parts = ln.split()
            if len(parts) >= 2 and parts[0].lower() == "port":
                ports.append(parts[1])
        if not ports:
            ports = ["22"]

        has_key_only = "PermitRootLogin prohibit-password" in managed_lines and "PasswordAuthentication no" in managed_lines
        lines = [f"port {p}" for p in ports]
        lines.extend([
            f"permitrootlogin {'prohibit-password' if has_key_only else 'yes'}",
            f"passwordauthentication {'no' if has_key_only else 'yes'}",
            "pubkeyauthentication yes",
            "kbdinteractiveauthentication no",
        ])
        if any(ln.lower().startswith("denyusers") and "root" in ln.lower().split()[1:] for ln in main_lines + extra_lines):
            lines.append("denyusers root")
        return "\n".join(lines) + "\n"

    def run(self, args, *, data=None, secret=False, check=True, timeout=60):
        self.calls.append((list(args), data, secret))
        cmd = args[0]
        if args[:2] == ["getent", "passwd"]:
            return proc(f"root:x:0:0:root:/root:{self.passwd_shell}\n")
        if args[:2] == ["getent", "shadow"]:
            return proc(":".join(self.shadow) + "\n")
        if cmd == "usermod":
            if "-s" in args:
                self.passwd_shell = args[args.index("-s") + 1]
            if "-U" in args:
                self.shadow[1] = self.shadow[1].lstrip("!")
            return proc()
        if cmd == "chage":
            return proc()
        if cmd == "ssh-keygen":
            return proc("2048 SHA256:testkey Generated-by-Nova (RSA)\n")
        if cmd == "sshd":
            cfg = Path(args[args.index("-f") + 1])
            if "-t" in args:
                if self.fail_syntax:
                    if check:
                        raise spk.SshPortKeyError("sshd -t failed")
                    return proc(rc=1, stderr="bad syntax")
                return proc()
            if "-T" in args:
                return proc(self._effective_text(cfg))
        if cmd == "systemctl":
            action = args[1]
            unit = args[-1]
            if action == "is-enabled":
                return proc(rc=0 if (unit == "ssh.socket" and self.socket_enabled) else 1)
            if action == "is-active":
                if unit == "ssh.socket":
                    return proc(rc=0 if self.socket_active else 3)
                if unit == "ssh.service":
                    return proc(rc=0 if self.ssh_active else 3)
                return proc(rc=3)
            if action == "cat":
                return proc(rc=0 if unit == "ssh.service" else 1)
            if action == "disable" and unit == "ssh.socket":
                self.socket_enabled = False
                self.socket_active = False
                return proc()
            if action == "restart" and unit == "ssh.service":
                self.ssh_active = True
                if not self.fail_listen:
                    m = re.search(r"^Port\s+(\d+)$", self.managed.read_text(encoding="utf-8"), re.MULTILINE) if self.managed.exists() else None
                    if m:
                        self.active_ports = {443, int(m.group(1))}
                return proc()
            return proc()
        if cmd == "ss":
            return proc("\n".join(f"LISTEN 0 128 0.0.0.0:{p} 0.0.0.0:*" for p in sorted(self.active_ports)) + "\n")
        if cmd == "ufw":
            if args[1] == "status":
                return proc("Status: active\n22/tcp ALLOW Anywhere\n443/tcp ALLOW Anywhere\n" if self.ufw_active else "Status: inactive\n")
            return proc()
        if cmd == "ip":
            return proc("1.1.1.1 via 185.100.10.1 dev ens3 src 185.100.10.20 uid 0\n")
        return proc()


class PureSshPortKeyTests(unittest.TestCase):
    def test_validate_port_accepts_valid_and_rejects_bad(self):
        self.assertEqual(spk.validate_port("22"), 22)
        self.assertEqual(spk.validate_port("24422"), 24422)
        for bad in ("", "abc", "0", "80", "443", "1023", "65536", "-5"):
            with self.assertRaises(spk.SshPortKeyError):
                spk.validate_port(bad)

    def test_merge_authorized_keys_puts_builtin_first_and_unwraps_cloud_init(self):
        wrapped = (
            'command="echo \'Please login as the user \\"ubuntu\\" rather than the user \\"root\\".\';exit 142" '
            + USER_KEY
        )
        merged, count, unwrapped = spk.merge_authorized_keys(BASE_KEY, [wrapped, BASE_KEY])
        self.assertEqual(count, 2)
        self.assertEqual(unwrapped, 1)
        lines = merged.strip().splitlines()
        self.assertEqual(lines[0], BASE_KEY)
        self.assertEqual(lines[1], USER_KEY)
        self.assertNotIn("Please login as the user", merged)

    def test_prepare_main_sshd_config_strips_password_mode_and_avoids_double_include(self):
        src = (
            "Include /etc/ssh/kto-return-root.conf\n"
            "Include /etc/ssh/sshd_config.d/*.conf\n"
            "Port 22\n"
            "# BEGIN KTO ROOT PASSWORD\n"
            "Match User root\n"
            "    PasswordAuthentication yes\n"
            "Match all\n"
            "# END KTO ROOT PASSWORD\n"
        )
        managed = Path("/etc/ssh/sshd_config.d/00-kto-managed.conf")
        # When sshd_config.d/*.conf is first and no earlier *.conf exists, avoid double-include
        rendered = spk.prepare_main_sshd_config(src, managed, has_earlier_dropin=False)
        self.assertNotIn("kto-return-root.conf", rendered)
        self.assertNotIn("BEGIN KTO ROOT PASSWORD", rendered)
        self.assertTrue(rendered.startswith("Include /etc/ssh/sshd_config.d/*.conf\n"))
        self.assertNotIn(f"Include {managed.as_posix()}", rendered)

        # When another directive comes first, prepend explicit Include on line 1
        src_no_glob = "Port 22\nPermitRootLogin yes\n"
        rendered2 = spk.prepare_main_sshd_config(src_no_glob, managed, has_earlier_dropin=False)
        self.assertTrue(rendered2.startswith(f"Include {managed.as_posix()}\n"))

    def test_neutralize_conflicting_directives_comments_ports_and_unblocks_root(self):
        src = "Port 22\nDenyUsers root guest\nAllowUsers ubuntu\nAuthenticationMethods publickey,password\n"
        fixed, changed = spk.neutralize_conflicting_directives(src)
        self.assertTrue(changed)
        self.assertIn("# Disabled by kto ssh-port-key: Port 22\n", fixed)
        self.assertIn("DenyUsers guest\n", fixed)
        self.assertIn("AllowUsers ubuntu root\n", fixed)
        self.assertIn("# Disabled by kto ssh-port-key: AuthenticationMethods publickey,password\n", fixed)


class TransactionSshPortKeyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.ssh_dir = self.base / "etc_ssh"
        self.ssh_d = self.ssh_dir / "sshd_config.d"
        self.ssh_d.mkdir(parents=True)
        self.sshd_config = self.ssh_dir / "sshd_config"
        self.sshd_config.write_text(
            "Include /etc/ssh/kto-return-root.conf\n"
            "Include /etc/ssh/sshd_config.d/*.conf\n"
            "Port 22\n"
            "PermitRootLogin yes\n",
            encoding="utf-8",
        )
        self.managed = self.ssh_d / "00-kto-managed.conf"
        self.return_dropin = self.ssh_dir / "kto-return-root.conf"
        self.return_dropin.write_text("PermitRootLogin yes\nPasswordAuthentication yes\n", encoding="utf-8")
        self.legacy_dropin = self.ssh_d / "00-kto-return-root.conf"
        self.extra = self.ssh_d / "50-cloud-init.conf"
        self.extra.write_text("PasswordAuthentication yes\nPort 22\nDenyUsers root\n", encoding="utf-8")
        self.port_file = self.base / "kto-ssh-port"
        self.pw_marker = self.base / "kto-ssh-password.enabled"
        self.pw_marker.write_text('{"mode":"root-password-and-key"}\n', encoding="utf-8")
        self.backups = self.base / "backups"
        self.root_ssh = self.base / "root_ssh"
        self.root_ssh.mkdir()
        self.root_keys = self.root_ssh / "authorized_keys"
        self.root_keys.write_text(
            'command="echo \'Please login as the user \\"ubuntu\\" rather than the user \\"root\\".\';exit 142" '
            + USER_KEY + "\n",
            encoding="utf-8",
        )
        self.runner = FakeRunner(self.sshd_config, self.managed, self.extra)
        self.output = io.StringIO()
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(contextlib.redirect_stdout(self.output))
        patches = [
            mock.patch.object(spk, "SSHD_CONFIG", self.sshd_config),
            mock.patch.object(spk, "SSHD_CONFIG_D", self.ssh_d),
            mock.patch.object(spk, "MANAGED_CONFIG", self.managed),
            mock.patch.object(spk, "RETURN_ROOT_DROPIN", self.return_dropin),
            mock.patch.object(spk, "LEGACY_RETURN_ROOT_DROPIN", self.legacy_dropin),
            mock.patch.object(spk, "PORT_FILE", self.port_file),
            mock.patch.object(spk, "PASSWORD_MARKER", self.pw_marker),
            mock.patch.object(spk, "BACKUPS_DIR", self.backups),
            mock.patch.object(spk, "ROOT_SSH_DIR", self.root_ssh),
            mock.patch.object(spk, "ROOT_AUTH_KEYS", self.root_keys),
            mock.patch.object(spk, "operation_lock", side_effect=contextlib.nullcontext),
            mock.patch.object(spk, "ensure_ssh_runtime_and_hostkeys", return_value=["создан /run/sshd"]),
            mock.patch.object(spk.shutil, "which", side_effect=lambda name: name),
            mock.patch.object(spk.time, "sleep", return_value=None),
        ]
        for p in patches:
            self.stack.enter_context(p)

    def test_switches_port_installs_builtin_key_and_disables_password_mode(self):
        info = spk.configure_ssh_port_key(
            self.runner,
            base_key=BASE_KEY,
            connection="85.192.48.122 50000 185.100.10.20 22",
            requested_port=24422,
        )
        self.assertEqual(info["old_port"], 22)
        self.assertEqual(info["new_port"], 24422)
        self.assertEqual(info["ssh_cmd"], "ssh -p 24422 root@185.100.10.20")
        self.assertEqual(info["key_count"], 2)

        # Managed config, port file, and removed password-mode artifacts
        managed_text = self.managed.read_text(encoding="utf-8")
        self.assertIn("Port 24422\n", managed_text)
        self.assertIn("PermitRootLogin prohibit-password\n", managed_text)
        self.assertIn("PasswordAuthentication no\n", managed_text)
        self.assertEqual(self.port_file.read_text(encoding="utf-8").strip(), "24422")
        self.assertFalse(self.return_dropin.exists())
        self.assertFalse(self.pw_marker.exists())
        self.assertFalse(self.runner.socket_active)

        # Competing Port 22 and DenyUsers root neutralized
        self.assertIn("# Disabled by kto ssh-port-key: Port 22", self.sshd_config.read_text(encoding="utf-8"))
        self.assertIn("# Disabled by kto ssh-port-key: Port 22", self.extra.read_text(encoding="utf-8"))
        self.assertIn("# Disabled by kto ssh-port-key: DenyUsers root", self.extra.read_text(encoding="utf-8"))

        # Built-in key installed first + cloud-init key unwrapped
        keys_text = self.root_keys.read_text(encoding="utf-8")
        self.assertTrue(keys_text.startswith(BASE_KEY + "\n"))
        self.assertIn(USER_KEY, keys_text)
        self.assertNotIn("Please login as the user", keys_text)

        # UFW opened 24422 before restart and closed 22 after
        cmds = [c[0] for c in self.runner.calls]
        self.assertIn(["ufw", "prepend", "allow", "proto", "tcp", "to", "any", "port", "24422", "comment", "kto-ssh-open"], cmds)
        self.assertIn(["ufw", "--force", "delete", "allow", "22/tcp"], cmds)

    def test_failed_listener_rolls_back_everything(self):
        orig_main = self.sshd_config.read_bytes()
        orig_extra = self.extra.read_bytes()
        orig_return = self.return_dropin.read_bytes()
        orig_keys = self.root_keys.read_bytes()
        orig_marker = self.pw_marker.read_bytes()
        self.runner.fail_listen = True

        with self.assertRaisesRegex(spk.SshPortKeyError, "24422"):
            spk.configure_ssh_port_key(self.runner, base_key=BASE_KEY, requested_port=24422)

        self.assertEqual(self.sshd_config.read_bytes(), orig_main)
        self.assertEqual(self.extra.read_bytes(), orig_extra)
        self.assertEqual(self.return_dropin.read_bytes(), orig_return)
        self.assertEqual(self.root_keys.read_bytes(), orig_keys)
        self.assertEqual(self.pw_marker.read_bytes(), orig_marker)
        self.assertFalse(self.managed.exists())
        self.assertFalse(self.port_file.exists())


class KtoIntegrationSshPortKeyTests(unittest.TestCase):
    def test_menu_cli_wrapper_and_build_sync(self):
        self.assertIn('SCRIPT_BUILD="v358"', KTO)
        self.assertEqual(spk.SSH_PORT_KEY_BUILD, "v358")
        main_body = function_body(KTO, "main")
        self.assertLess(
            main_body.index("ssh-port-key|ssh-key-port|ssh-port|ssh-key|ssh-harden)"),
            main_body.index("startup_storage_preflight"),
        )
        settings_body = function_body(KTO, "settings_menu")
        self.assertIn('"SSH: сменить порт + вход по ключу"', settings_body)
        self.assertIn('"ssh-port-key"', settings_body)
        wrapper = function_body(KTO, "configure_ssh_port_and_key")
        self.assertIn("scripts/kto-ssh-port-key.py", wrapper)
        self.assertIn("--base-key", wrapper)
        self.assertIn("install_ssh_firewall_guard", wrapper)

    def test_menu_digit_selection_triggers_ssh_port_key(self):
        bash = bash_executable()
        if not bash:
            self.skipTest("bash unavailable")
        snippet = r'''
set -Eeuo pipefail
source <(sed '/^main /d' kto.sh)
header() { :; }
need_root() { :; }
SUDO=()
BOLD= DIM= PURPLE= GREEN= YELLOW= RED= NC=
MACHINE_MODE="node"
NODE_PROFILE="reality"
configure_ssh_port_and_key() { echo "CALLED:ssh-port-key"; }
menu
'''
        # 8 (Система и SSH) -> 5 (SSH: сменить порт + вход по ключу, pause with x) -> q (back) -> 0 (exit)
        res = subprocess.run(
            [bash, "-c", snippet],
            cwd=ROOT,
            input=b"85xq0",
            capture_output=True,
            timeout=20,
            env=dict(os.environ, KTO_MENU_INTERACTIVE="1"),
            check=False,
        )
        out = res.stdout.decode("utf-8", errors="replace")
        err = res.stderr.decode("utf-8", errors="replace")
        self.assertEqual(res.returncode, 0, out + err)
        self.assertIn("CALLED:ssh-port-key", out)


if __name__ == "__main__":
    unittest.main()
