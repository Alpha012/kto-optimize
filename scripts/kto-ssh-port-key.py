#!/usr/bin/env python3
"""Enforce key-only SSH login (all users) with the built-in kto fleet key and optional SSH port change."""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import os
from pathlib import Path
try:
    import pwd
except ImportError:  # pragma: no cover - Windows unit test runner
    pwd = None
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time


SSH_PORT_KEY_BUILD = "v368"

SSHD_CONFIG = Path("/etc/ssh/sshd_config")
SSHD_CONFIG_D = Path("/etc/ssh/sshd_config.d")
MANAGED_CONFIG = SSHD_CONFIG_D / "00-kto-managed.conf"
RETURN_ROOT_DROPIN = SSHD_CONFIG.parent / "kto-return-root.conf"
LEGACY_RETURN_ROOT_DROPIN = SSHD_CONFIG_D / "00-kto-return-root.conf"
PORT_FILE = Path("/etc/kto-ssh-port")
PASSWORD_MARKER = Path("/etc/kto-ssh-password.enabled")
BACKUPS_DIR = Path("/var/backups/kto-ssh-port-key")
LOCK_PATH = Path("/run/lock/kto-ssh-port-key.lock")
ROOT_SSH_DIR = Path("/root/.ssh")
ROOT_AUTH_KEYS = ROOT_SSH_DIR / "authorized_keys"

PW_BLOCK_BEGIN = "# BEGIN KTO ROOT PASSWORD"
PW_BLOCK_END = "# END KTO ROOT PASSWORD"

KEY_TYPE_RE = re.compile(
    r"^(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp(?:256|384|521)|"
    r"sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)$"
)
BLOCKED_SHELLS = ("/nologin", "/false", "/sync", "/halt", "/shutdown", "/poweroff")
INVALID_HOME_DIRS = ("", "/", "/nonexistent", "/dev/null")
DEFAULT_PORT_MIN = 20000
DEFAULT_PORT_MAX = 29999


class SshPortKeyError(RuntimeError):
    pass


class Runner:
    def run(self, args, *, data=None, secret=False, check=True, timeout=60):
        try:
            result = subprocess.run(
                args,
                input=data,
                capture_output=True,
                text=True,
                errors="replace",
                env=dict(os.environ, LC_ALL="C", DEBIAN_FRONTEND="noninteractive"),
                timeout=timeout,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise SshPortKeyError(
                f"Не удалось выполнить {args[0]}" + ("" if secret else f": {exc}")
            ) from None
        if check and result.returncode != 0:
            detail = "" if secret else f": {(result.stderr or result.stdout).strip()}"
            raise SshPortKeyError(f"Ошибка {args[0]}{detail}")
        return result


def atomic_write(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".kto-sshpk-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.chmod(tmp_name, mode)
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            with contextlib.suppress(OSError):
                os.unlink(tmp_name)


def safe_chown(path: Path, uid: int, gid: int) -> None:
    if hasattr(os, "chown"):
        with contextlib.suppress(OSError):
            os.chown(path, uid, gid)


def safe_chown_root(path: Path) -> None:
    safe_chown(path, 0, 0)


def validate_port(raw: str | int, *, allow_22: bool = True) -> int:
    text = str(raw).strip()
    if not text.isdigit():
        raise SshPortKeyError(f"Некорректный порт: {raw!r} (нужно число от 1024 до 65535)")
    port = int(text)
    if port == 22 and allow_22:
        return 22
    if not (1024 <= port <= 65535):
        raise SshPortKeyError(f"Порт вне допустимого диапазона: {port} (выбери 1024–65535)")
    return port


def listening_tcp_ports(runner: Runner) -> set[int]:
    ports: set[int] = set()
    if not shutil.which("ss"):
        return ports
    out = runner.run(["ss", "-H", "-ltn"], check=False).stdout
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        addr = parts[3]
        if ":" in addr:
            maybe_port = addr.rsplit(":", 1)[1]
            if maybe_port.isdigit():
                ports.add(int(maybe_port))
    return ports


def _is_orphan_sshd_listener_pid(pid: int) -> bool:
    """Confirm pid is an sshd listener (not a user pts session or another daemon)."""
    if pid <= 1 or pid == os.getpid():
        return False
    cmdline_path = Path(f"/proc/{pid}/cmdline")
    if not cmdline_path.is_file():
        return True  # Non-Linux / mocked unit test runner
    with contextlib.suppress(OSError):
        raw = cmdline_path.read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
        if not raw:
            return False
        low = raw.lower()
        if "@pts/" in low or "@notty" in low:
            return False
        return "sshd" in low
    return False


def find_listening_sshd_pids(runner: Runner, ports: set[int]) -> list[int]:
    """Find PIDs of sshd processes currently holding LISTEN TCP sockets on any of the given ports."""
    if not ports or not shutil.which("ss"):
        return []
    out = runner.run(["ss", "-H", "-ltnp"], check=False).stdout
    pids: set[int] = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        addr = parts[3]
        if ":" not in addr:
            continue
        maybe_port = addr.rsplit(":", 1)[1]
        if not maybe_port.isdigit() or int(maybe_port) not in ports:
            continue
        for match in re.finditer(r'"sshd",pid=(\d+)', line):
            pid = int(match.group(1))
            if _is_orphan_sshd_listener_pid(pid):
                pids.add(pid)
    return sorted(pids)


def _send_signal(pid: int, sig: int) -> bool:
    try:
        os.kill(pid, sig)
        return True
    except OSError:
        return False


def reap_orphan_sshd_listeners(runner: Runner, ports: set[int]) -> list[int]:
    """Terminate leftover sshd listener processes still holding SSH port(s) after systemctl stop.

    Only LISTEN-socket sshd daemon PIDs are targeted; active SSH sessions live in separate child
    processes without LISTEN sockets and remain uninterrupted.
    """
    initial = find_listening_sshd_pids(runner, ports)
    if not initial:
        return []
    reaped: list[int] = []
    for pid in initial:
        if _send_signal(pid, signal.SIGTERM):
            reaped.append(pid)
    for _ in range(14):
        if not find_listening_sshd_pids(runner, ports):
            return reaped
        time.sleep(0.15)
    remaining = find_listening_sshd_pids(runner, ports)
    if remaining and hasattr(signal, "SIGKILL"):
        for pid in remaining:
            if _send_signal(pid, signal.SIGKILL) and pid not in reaped:
                reaped.append(pid)
        for _ in range(8):
            if not find_listening_sshd_pids(runner, ports):
                break
            time.sleep(0.15)
    return reaped


def collect_ssh_journal_tail(runner: Runner, service: str, lines: int = 12) -> str:
    if not shutil.which("journalctl"):
        return ""
    res = runner.run(["journalctl", "-u", service, "-n", str(lines), "--no-pager"], check=False, timeout=15)
    return (res.stdout or "").strip()


def choose_random_free_port(
    runner: Runner,
    *,
    exclude: set[int] | None = None,
    port_min: int = DEFAULT_PORT_MIN,
    port_max: int = DEFAULT_PORT_MAX,
) -> int:
    busy = listening_tcp_ports(runner)
    if exclude:
        busy |= set(exclude)
    if port_min < 1024 or port_max > 65535 or port_min >= port_max:
        port_min, port_max = DEFAULT_PORT_MIN, DEFAULT_PORT_MAX
    span = port_max - port_min + 1
    for _ in range(256):
        candidate = port_min + secrets.randbelow(span)
        if candidate not in busy:
            return candidate
    raise SshPortKeyError(f"Не удалось подобрать свободный случайный порт в диапазоне {port_min}–{port_max}")


def extract_clean_ssh_key(line: str) -> tuple[tuple[str, str], str] | None:
    raw = line.strip()
    if not raw or raw.startswith("#"):
        return None
    parts = raw.split()
    key_idx = None
    for idx, token in enumerate(parts):
        if KEY_TYPE_RE.match(token):
            key_idx = idx
            break
    if key_idx is None or key_idx + 1 >= len(parts):
        return None
    key_type = parts[key_idx]
    key_blob = parts[key_idx + 1]
    if len(key_blob) < 32:
        return None
    prefix = " ".join(parts[:key_idx])
    is_cloud_wrapper = bool(
        prefix
        and (
            "please login as the user" in prefix.lower()
            or "rather than the user" in prefix.lower()
            or ("command=" in prefix.lower() and "exit " in prefix.lower())
        )
    )
    cleaned = " ".join(parts[key_idx:]) if is_cloud_wrapper else raw
    return (key_type, key_blob), cleaned


def merge_authorized_keys(base_key: str, extra_sources: list[str]) -> tuple[str, int, int]:
    """Always place the built-in kto base key first, merge & deduplicate others, unwrap cloud-init lockouts."""
    base_parsed = extract_clean_ssh_key(base_key)
    if not base_parsed:
        raise SshPortKeyError("Вшитый публичный SSH-ключ отсутствует или повреждён")

    seen: set[tuple[str, str]] = {base_parsed[0]}
    kept: list[str] = [base_parsed[1]]
    unwrapped = 0

    for text in extra_sources:
        for line in text.splitlines():
            parsed = extract_clean_ssh_key(line)
            if not parsed:
                continue
            identity, cleaned = parsed
            if cleaned != line.strip():
                unwrapped += 1
            if identity not in seen:
                seen.add(identity)
                kept.append(cleaned)

    return "\n".join(kept) + "\n", len(kept), unwrapped


def render_managed_config(
    port: int,
    *,
    include_kbd_interactive: bool,
    include_challenge_response: bool = False,
) -> str:
    lines = [
        "# Managed by kto. Key-only SSH for all users; password authentication is disabled.",
        f"Port {port}",
        "PermitRootLogin prohibit-password",
        "PubkeyAuthentication yes",
        "PasswordAuthentication no",
        "PermitEmptyPasswords no",
    ]
    if include_kbd_interactive:
        lines.append("KbdInteractiveAuthentication no")
    elif include_challenge_response:
        lines.append("ChallengeResponseAuthentication no")
    return "\n".join(lines) + "\n"


def strip_kto_password_block(text: str) -> str:
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    inside = False
    for line in lines:
        stripped = line.strip()
        if stripped == PW_BLOCK_BEGIN:
            inside = True
            continue
        if stripped == PW_BLOCK_END:
            inside = False
            continue
        if not inside:
            out.append(line)
    return "".join(out)


def prepare_main_sshd_config(text: str, managed_path: Path, *, has_earlier_dropin: bool = True) -> str:
    """Ensure managed_path is evaluated first without double-including when sshd_config.d/*.conf is already first."""
    cleaned = strip_kto_password_block(text)
    managed_inc = f"Include {managed_path.as_posix()}"
    drop_includes = {
        managed_inc.lower(),
        f"include {RETURN_ROOT_DROPIN.as_posix()}".lower(),
        f"include {LEGACY_RETURN_ROOT_DROPIN.as_posix()}".lower(),
    }
    lines = cleaned.splitlines(keepends=True)
    filtered = [line for line in lines if line.strip().lower() not in drop_includes]
    body = "".join(filtered).lstrip("\r\n")
    if body and not body.endswith("\n"):
        body += "\n"

    first_active = ""
    for line in body.splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            first_active = s.lower()
            break
    glob_inc = f"include {managed_path.parent.as_posix()}/*.conf".lower()
    if first_active == glob_inc and not has_earlier_dropin:
        return body
    return managed_inc + "\n" + body


def neutralize_conflicting_directives(
    text: str,
    *,
    comment_ports: bool = True,
    fix_acl: bool = True,
    clear_auth_methods: bool = True,
    disable_password_overrides: bool = True,
) -> tuple[str, bool]:
    """Comment out competing Port/password directives and unblock root in ACLs / AuthenticationMethods."""
    changed = False
    out_lines: list[str] = []
    for line in text.splitlines(keepends=True):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            out_lines.append(line)
            continue
        eol = "\r\n" if line.endswith("\r\n") else ("\n" if line.endswith("\n") else "")
        leading = line[: len(line) - len(line.lstrip(" \t"))]
        tokens = stripped.split()
        key = tokens[0].lower()
        values = tokens[1:]
        first_val = values[0].lower() if values else ""

        if comment_ports and key == "port":
            changed = True
            out_lines.append(f"{leading}# Disabled by kto ssh-port-key: {stripped}{eol}")
            continue
        if disable_password_overrides and key in (
            "passwordauthentication",
            "kbdinteractiveauthentication",
            "challengeresponseauthentication",
            "permitemptypasswords",
        ):
            if first_val != "no":
                changed = True
                out_lines.append(f"{leading}# Disabled by kto ssh-port-key: {stripped}{eol}")
                continue
        if disable_password_overrides and key == "permitrootlogin" and first_val == "yes":
            changed = True
            out_lines.append(f"{leading}# Disabled by kto ssh-port-key: {stripped}{eol}")
            continue
        if disable_password_overrides and key == "pubkeyauthentication" and first_val == "no":
            changed = True
            out_lines.append(f"{leading}# Disabled by kto ssh-port-key: {stripped}{eol}")
            continue
        if fix_acl and key in ("denyusers", "denygroups"):
            remaining = [v for v in values if v != "root" and not v.startswith("root@")]
            if len(remaining) != len(values):
                changed = True
                if remaining:
                    out_lines.append(f"{leading}{tokens[0]} {' '.join(remaining)}{eol}")
                else:
                    out_lines.append(f"{leading}# Disabled by kto ssh-port-key: {stripped}{eol}")
                continue
        if fix_acl and key in ("allowusers", "allowgroups"):
            has_root = any(v == "root" or v.startswith("root@") for v in values)
            if values and not has_root:
                changed = True
                out_lines.append(f"{leading}{tokens[0]} {' '.join(values)} root{eol}")
                continue
        if clear_auth_methods and key == "authenticationmethods":
            if [v.lower() for v in values] != ["any"]:
                changed = True
                out_lines.append(f"{leading}# Disabled by kto ssh-port-key: {stripped}{eol}")
                continue
        out_lines.append(line)
    return "".join(out_lines), changed


def parse_sshd_effective(output: str) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    for line in output.splitlines():
        key, sep, value = line.partition(" ")
        if sep:
            result.setdefault(key.strip().lower(), []).append(value.strip())
    return result


def get_effective_user_config(
    runner: Runner,
    sshd_bin: str,
    config_path: Path,
    username: str,
) -> dict[str, list[str]]:
    proc = runner.run(
        [sshd_bin, "-T", "-f", str(config_path), "-C", f"user={username},host=localhost,addr=127.0.0.1"]
    )
    return parse_sshd_effective(proc.stdout)


def get_effective_root_config(runner: Runner, sshd_bin: str, config_path: Path) -> dict[str, list[str]]:
    return get_effective_user_config(runner, sshd_bin, config_path, "root")


def root_is_blocked_by_acl(effective: dict[str, list[str]]) -> list[str]:
    issues: list[str] = []
    deny_users = " ".join(effective.get("denyusers", [])).split()
    if any(u == "root" or u.startswith("root@") for u in deny_users):
        issues.append("denyusers")
    allow_users = " ".join(effective.get("allowusers", [])).split()
    if allow_users and not any(u == "root" or u.startswith("root@") for u in allow_users):
        issues.append("allowusers")
    deny_groups = " ".join(effective.get("denygroups", [])).split()
    if "root" in deny_groups:
        issues.append("denygroups")
    allow_groups = " ".join(effective.get("allowgroups", [])).split()
    if allow_groups and "root" not in allow_groups:
        issues.append("allowgroups")
    return issues


def verify_effective_key_only(effective: dict[str, list[str]], expected_port: int) -> list[str]:
    problems: list[str] = []
    ports = sorted(set(effective.get("port", [])))
    if ports != [str(expected_port)]:
        problems.append(f"port={','.join(ports) or 'unset'} (ожидалось только {expected_port})")
    prl = effective.get("permitrootlogin", [])
    if not any(v in ("prohibit-password", "without-password") for v in prl):
        problems.append(f"permitrootlogin={' '.join(prl) or 'unset'} (ожидалось prohibit-password)")
    if "yes" not in effective.get("pubkeyauthentication", []):
        problems.append("pubkeyauthentication != yes")
    if "no" not in effective.get("passwordauthentication", []):
        problems.append("passwordauthentication != no")
    if "kbdinteractiveauthentication" in effective and "no" not in effective["kbdinteractiveauthentication"]:
        problems.append("kbdinteractiveauthentication != no")
    if "challengeresponseauthentication" in effective and "no" not in effective["challengeresponseauthentication"]:
        problems.append("challengeresponseauthentication != no")
    if "permitemptypasswords" in effective and "no" not in effective["permitemptypasswords"]:
        problems.append("permitemptypasswords != no")
    for acl in root_is_blocked_by_acl(effective):
        problems.append(f"root заблокирован директивой {acl}")
    return problems


def verify_effective_user_key_only(effective: dict[str, list[str]], username: str) -> list[str]:
    problems: list[str] = []
    if "yes" not in effective.get("pubkeyauthentication", []):
        problems.append(f"{username}: pubkeyauthentication != yes")
    if "no" not in effective.get("passwordauthentication", []):
        problems.append(f"{username}: passwordauthentication != no")
    if "kbdinteractiveauthentication" in effective and "no" not in effective["kbdinteractiveauthentication"]:
        problems.append(f"{username}: kbdinteractiveauthentication != no")
    if "challengeresponseauthentication" in effective and "no" not in effective["challengeresponseauthentication"]:
        problems.append(f"{username}: challengeresponseauthentication != no")
    if "permitemptypasswords" in effective and "no" not in effective["permitemptypasswords"]:
        problems.append(f"{username}: permitemptypasswords != no")
    return problems


def ensure_openssh_installed(runner: Runner) -> str:
    sshd = shutil.which("sshd") or ("/usr/sbin/sshd" if Path("/usr/sbin/sshd").is_file() else None)
    if sshd:
        return sshd
    if not shutil.which("apt-get"):
        raise SshPortKeyError("OpenSSH server (sshd) не установлен и apt-get не найден")
    print("[!] OpenSSH server не найден — устанавливаю openssh-server...", flush=True)
    runner.run(["apt-get", "update", "-qq"], timeout=120)
    runner.run(["apt-get", "install", "-y", "-qq", "openssh-server"], timeout=180)
    sshd = shutil.which("sshd") or ("/usr/sbin/sshd" if Path("/usr/sbin/sshd").is_file() else None)
    if not sshd:
        raise SshPortKeyError("Не удалось найти sshd после установки openssh-server")
    return sshd


def detect_ssh_service(runner: Runner) -> str:
    for svc in ("ssh.service", "sshd.service"):
        if runner.run(["systemctl", "is-active", "--quiet", svc], check=False).returncode == 0:
            return svc
    for svc in ("ssh.service", "sshd.service"):
        if runner.run(["systemctl", "cat", svc], check=False).returncode == 0:
            return svc
    return "ssh.service"


def ensure_ssh_runtime_and_hostkeys(runner: Runner, service: str) -> list[str]:
    actions: list[str] = []
    run_sshd = Path("/run/sshd")
    if not run_sshd.is_dir():
        run_sshd.mkdir(mode=0o755, parents=True, exist_ok=True)
        safe_chown_root(run_sshd)
        actions.append("создан /run/sshd")

    svc_base = service[:-8] if service.endswith(".service") else service
    drop_in = Path(f"/etc/systemd/system/{svc_base}.service.d/99-kto-runtime.conf")
    desired = b"[Service]\nRuntimeDirectoryPreserve=yes\n"
    if not drop_in.is_file() or drop_in.read_bytes() != desired:
        with contextlib.suppress(OSError):
            atomic_write(drop_in, desired, 0o644)
            safe_chown_root(drop_in)
            runner.run(["systemctl", "daemon-reload"], check=False)

    ssh_dir = SSHD_CONFIG.parent
    if not any(ssh_dir.glob("ssh_host_*_key")) and shutil.which("ssh-keygen"):
        runner.run(["ssh-keygen", "-A"])
        actions.append("сгенерированы host-ключи SSH")
    return actions


def ensure_root_login_ready(runner: Runner) -> list[str]:
    """Ensure root shell is interactive and account is not expired/locked for SSH key login."""
    actions: list[str] = []
    passwd_line = runner.run(["getent", "passwd", "root"]).stdout.strip().split(":")
    if len(passwd_line) != 7 or passwd_line[0] != "root" or passwd_line[2] != "0":
        raise SshPortKeyError("Локальная учётная запись root (UID 0) не найдена")

    shell = passwd_line[6]
    if any(shell.endswith(bad) for bad in BLOCKED_SHELLS) or not shell:
        target_shell = "/bin/bash" if Path("/bin/bash").is_file() else "/bin/sh"
        runner.run(["usermod", "-s", target_shell, "root"])
        actions.append(f"shell root изменён на {target_shell}")

    shadow = runner.run(["getent", "shadow", "root"], secret=True).stdout.strip().split(":")
    if len(shadow) >= 2 and shadow[1].startswith("!") and shadow[1] != "!":
        # Unlock only if locked with an existing hash; keep "*" or "!" safe for pubkey-only with PAM?
        # On Debian/Ubuntu with UsePAM yes, "!" without hash allows key auth, while locked "!$hash" also
        # triggers PAM account check issues on some configs; unlock cleanly via usermod -U if possible.
        if shutil.which("usermod"):
            runner.run(["usermod", "-U", "root"], check=False)
            actions.append("снята блокировка учётной записи root")
    if shutil.which("chage"):
        runner.run(["chage", "-E", "-1", "-M", "99999", "-I", "-1", "-m", "0", "root"], check=False)
    return actions


def collect_existing_key_sources(caller_user: str) -> list[str]:
    sources: list[str] = []
    for path in (ROOT_AUTH_KEYS, ROOT_SSH_DIR / "authorized_keys2"):
        if path.is_file():
            with contextlib.suppress(OSError):
                sources.append(path.read_text(encoding="utf-8", errors="replace"))

    candidate_users: list[tuple[str, Path]] = []
    if caller_user and caller_user != "root":
        home = Path("/home") / caller_user
        if pwd is not None:
            with contextlib.suppress(KeyError):
                home = Path(pwd.getpwnam(caller_user).pw_dir)
        candidate_users.append((caller_user, home))
    if pwd is not None:
        for entry in pwd.getpwall():
            if 1000 <= entry.pw_uid < 65534 and entry.pw_name != caller_user:
                candidate_users.append((entry.pw_name, Path(entry.pw_dir)))

    for _user, home in candidate_users:
        for rel in (".ssh/authorized_keys", ".ssh/authorized_keys2"):
            kpath = home / rel
            if kpath.is_file():
                with contextlib.suppress(OSError):
                    sources.append(kpath.read_text(encoding="utf-8", errors="replace"))
    return sources


def discover_interactive_users() -> list[tuple[str, int, int, Path]]:
    """Return real interactive non-root users (1000 <= uid < 65534, login shell, existing home dir)."""
    if pwd is None:
        return []
    users: list[tuple[str, int, int, Path]] = []
    seen_names: set[str] = set()
    for entry in sorted(pwd.getpwall(), key=lambda e: (e.pw_uid, e.pw_name)):
        if not (1000 <= entry.pw_uid < 65534):
            continue
        if entry.pw_name in seen_names:
            continue
        shell = (entry.pw_shell or "").strip()
        if not shell or any(shell.endswith(bad) for bad in BLOCKED_SHELLS):
            continue
        home_str = (entry.pw_dir or "").strip()
        if home_str in INVALID_HOME_DIRS:
            continue
        home = Path(home_str)
        if not home.is_dir():
            continue
        seen_names.add(entry.pw_name)
        users.append((entry.pw_name, entry.pw_uid, entry.pw_gid, home))
    return users


def install_root_keys(runner: Runner, base_key: str, caller_user: str) -> tuple[int, int]:
    merged, count, unwrapped = merge_authorized_keys(base_key, collect_existing_key_sources(caller_user))
    ROOT_SSH_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(ROOT_SSH_DIR, 0o700)
    safe_chown_root(ROOT_SSH_DIR)
    atomic_write(ROOT_AUTH_KEYS, merged.encode("utf-8"), 0o600)
    safe_chown_root(ROOT_AUTH_KEYS)

    if shutil.which("ssh-keygen"):
        runner.run(["ssh-keygen", "-lf", str(ROOT_AUTH_KEYS)])
    return count, unwrapped


def install_user_keys(
    runner: Runner,
    base_key: str,
    username: str,
    uid: int,
    gid: int,
    home: Path,
    backup_dir: Path,
) -> tuple[int, int, dict]:
    """Add base_key to a real interactive user's ~/.ssh/authorized_keys while keeping their own keys."""
    ssh_dir = home / ".ssh"
    auth_keys = ssh_dir / "authorized_keys"
    sources: list[str] = []
    for kpath in (auth_keys, ssh_dir / "authorized_keys2"):
        if kpath.is_file():
            with contextlib.suppress(OSError):
                sources.append(kpath.read_text(encoding="utf-8", errors="replace"))

    ssh_dir_existed = ssh_dir.exists()
    orig_bytes = auth_keys.read_bytes() if auth_keys.exists() else None
    orig_mode = stat.S_IMODE(auth_keys.stat().st_mode) if auth_keys.exists() else 0o600
    if orig_bytes is not None:
        safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", username)
        atomic_write(backup_dir / f"user-{safe_name}-authorized_keys", orig_bytes)

    rollback_rec = {
        "username": username,
        "uid": uid,
        "gid": gid,
        "ssh_dir": ssh_dir,
        "auth_keys": auth_keys,
        "ssh_dir_existed": ssh_dir_existed,
        "orig_bytes": orig_bytes,
        "orig_mode": orig_mode,
    }

    merged, count, unwrapped = merge_authorized_keys(base_key, sources)
    ssh_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(ssh_dir, 0o700)
    safe_chown(ssh_dir, uid, gid)
    atomic_write(auth_keys, merged.encode("utf-8"), 0o600)
    safe_chown(auth_keys, uid, gid)

    if shutil.which("ssh-keygen"):
        runner.run(["ssh-keygen", "-lf", str(auth_keys)])
    return count, unwrapped, rollback_rec


def detect_current_port(runner: Runner, sshd_bin: str) -> int:
    if PORT_FILE.is_file():
        with contextlib.suppress(OSError):
            first = PORT_FILE.read_text(encoding="utf-8", errors="replace").strip().splitlines()
            if first and first[0].strip().isdigit():
                val = int(first[0].strip())
                if 1 <= val <= 65535:
                    return val
    if SSHD_CONFIG.is_file():
        probe = runner.run([sshd_bin, "-T", "-f", str(SSHD_CONFIG)], check=False)
        if probe.returncode == 0:
            eff = parse_sshd_effective(probe.stdout)
            ports = eff.get("port", [])
            if ports and ports[0].isdigit():
                return int(ports[0])
    return 22


def detect_server_ip(runner: Runner, connection: str) -> str:
    if connection:
        parts = connection.split()
        if len(parts) >= 3 and parts[2] not in ("127.0.0.1", "::1"):
            return parts[2]
    if shutil.which("ip"):
        out = runner.run(["ip", "-4", "route", "get", "1.1.1.1"], check=False).stdout
        match = re.search(r"\bsrc\s+(\d+\.\d+\.\d+\.\d+)\b", out)
        if match:
            return match.group(1)
    if shutil.which("hostname"):
        for ip in runner.run(["hostname", "-I"], check=False).stdout.split():
            if "." in ip and not ip.startswith("127."):
                return ip
    return "<IP>"


def ufw_open_port(runner: Runner, port: int) -> bool:
    if not shutil.which("ufw"):
        return False
    status = runner.run(["ufw", "status"], check=False).stdout
    if "Status: active" not in status:
        return False
    if re.search(rf"^{port}/tcp\b.*\bALLOW\b.*\bAnywhere\b", status, re.MULTILINE):
        return False
    res = runner.run(["ufw", "prepend", "allow", "proto", "tcp", "to", "any", "port", str(port), "comment", "kto-ssh-open"], check=False)
    if res.returncode != 0:
        res = runner.run(["ufw", "insert", "1", "allow", "proto", "tcp", "to", "any", "port", str(port), "comment", "kto-ssh-open"], check=False)
    if res.returncode != 0:
        runner.run(["ufw", "allow", f"{port}/tcp"], check=False)
    return True


def ufw_close_port(runner: Runner, port: int) -> None:
    if not shutil.which("ufw"):
        return
    status = runner.run(["ufw", "status"], check=False).stdout
    if "Status: active" not in status:
        return
    runner.run(["ufw", "--force", "delete", "allow", f"{port}/tcp"], check=False)
    runner.run(["ufw", "--force", "delete", "allow", "proto", "tcp", "to", "any", "port", str(port)], check=False)
    if port == 22:
        runner.run(["ufw", "--force", "delete", "allow", "ssh"], check=False)
        runner.run(["ufw", "--force", "delete", "allow", "OpenSSH"], check=False)


def choose_port_interactive(
    runner: Runner,
    current_port: int,
    *,
    requested_port: int | None,
    use_random: bool,
    keep_port: bool,
    exclude_ports: set[int],
) -> int:
    if requested_port is not None:
        port = validate_port(requested_port)
        busy = listening_tcp_ports(runner)
        if port != current_port and port in busy:
            raise SshPortKeyError(f"Порт {port}/tcp уже занят другим сервисом")
        return port
    if keep_port:
        return current_port
    if use_random or not (sys.stdin.isatty() and sys.stdout.isatty()):
        return choose_random_free_port(runner, exclude=exclude_ports | {current_port})

    suggested = choose_random_free_port(runner, exclude=exclude_ports | {current_port})
    print(f"Текущий SSH-порт: {current_port}/tcp")
    print("Выбери новый SSH-порт:")
    print(f"  1) Случайный свободный порт ({suggested}) [Enter]")
    print("  2) Ввести свой порт вручную (1024–65535)")
    print(f"  3) Оставить текущий порт ({current_port})")
    choice = input("Выбор [1]: ").strip()
    if choice == "3":
        return current_port
    if choice == "2":
        busy = listening_tcp_ports(runner)
        while True:
            raw = input("Новый SSH-порт (1024–65535): ").strip()
            try:
                port = validate_port(raw)
            except SshPortKeyError as exc:
                print(f"[!] {exc}")
                continue
            if port != current_port and port in busy:
                print(f"[!] Порт {port}/tcp уже занят другим сервисом, выбери другой.")
                continue
            return port
    return suggested


@contextlib.contextmanager
def operation_lock():
    import fcntl

    LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    with LOCK_PATH.open("a") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SshPortKeyError("Уже выполняется другая настройка SSH") from None
        yield


def configure_ssh_port_key(
    runner: Runner,
    *,
    base_key: str,
    connection: str = "",
    caller_user: str = "",
    requested_port: int | None = None,
    use_random: bool = False,
    keep_port: bool = False,
    all_users: bool = True,
    exclude_ports: set[int] | None = None,
) -> dict:
    if not base_key.strip():
        raise SshPortKeyError("Не передан вшитый публичный SSH-ключ (--base-key)")

    with operation_lock():
        print("==========================================", flush=True)
        if keep_port and requested_port is None and not use_random:
            print("    SSH: ТОЛЬКО ПО КЛЮЧУ (БЕЗ ПАРОЛЕЙ)    ", flush=True)
        else:
            print("     SSH: СМЕНА ПОРТА + ВХОД ПО КЛЮЧУ     ", flush=True)
        print("==========================================", flush=True)

        sshd_bin = ensure_openssh_installed(runner)
        service = detect_ssh_service(runner)
        old_port = detect_current_port(runner, sshd_bin)
        new_port = choose_port_interactive(
            runner,
            old_port,
            requested_port=requested_port,
            use_random=use_random,
            keep_port=keep_port,
            exclude_ports=exclude_ports or set(),
        )

        port_note = f"порт: {new_port} (без изменений)" if old_port == new_port else f"порт: {old_port} -> {new_port}"
        print(f"[1/6] Готовлю бэкап, /run/sshd и host-ключи ({port_note})...", flush=True)
        runtime_notes = ensure_ssh_runtime_and_hostkeys(runner, service)

        BACKUPS_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(BACKUPS_DIR, 0o700)
        backup_dir = Path(
            tempfile.mkdtemp(
                prefix=dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ-"),
                dir=BACKUPS_DIR,
            )
        )
        os.chmod(backup_dir, 0o700)

        orig_main = SSHD_CONFIG.read_bytes() if SSHD_CONFIG.exists() else None
        orig_main_mode = stat.S_IMODE(SSHD_CONFIG.stat().st_mode) if SSHD_CONFIG.exists() else 0o644
        orig_managed = MANAGED_CONFIG.read_bytes() if MANAGED_CONFIG.exists() else None
        orig_return_dropin = RETURN_ROOT_DROPIN.read_bytes() if RETURN_ROOT_DROPIN.exists() else None
        orig_legacy_dropin = LEGACY_RETURN_ROOT_DROPIN.read_bytes() if LEGACY_RETURN_ROOT_DROPIN.exists() else None
        orig_keys = ROOT_AUTH_KEYS.read_bytes() if ROOT_AUTH_KEYS.exists() else None
        orig_port_file = PORT_FILE.read_bytes() if PORT_FILE.exists() else None
        orig_pw_marker = PASSWORD_MARKER.read_bytes() if PASSWORD_MARKER.exists() else None

        socket_was_enabled = runner.run(["systemctl", "is-enabled", "--quiet", "ssh.socket"], check=False).returncode == 0
        socket_was_active = runner.run(["systemctl", "is-active", "--quiet", "ssh.socket"], check=False).returncode == 0
        socket_was_failed = runner.run(["systemctl", "is-failed", "--quiet", "ssh.socket"], check=False).returncode == 0
        reaped_pids: list[int] = []

        if orig_main is not None:
            atomic_write(backup_dir / "sshd_config", orig_main)
        if orig_managed is not None:
            atomic_write(backup_dir / "00-kto-managed.conf", orig_managed)
        if orig_return_dropin is not None:
            atomic_write(backup_dir / "kto-return-root.conf", orig_return_dropin)
        if orig_keys is not None:
            atomic_write(backup_dir / "authorized_keys", orig_keys)
        if orig_port_file is not None:
            atomic_write(backup_dir / "kto-ssh-port", orig_port_file)
        if orig_pw_marker is not None:
            atomic_write(backup_dir / "kto-ssh-password.enabled", orig_pw_marker)

        modified_extra: dict[Path, tuple[bytes, int]] = {}
        user_rollbacks: list[dict] = []
        installed_users: list[str] = []
        interactive_users = discover_interactive_users() if all_users else []
        ufw_added = False

        try:
            target_desc = "root + реальным юзерам" if all_users else "root"
            print(f"[2/6] Устанавливаю единый SSH-ключ kto ({target_desc})...", flush=True)
            account_notes = ensure_root_login_ready(runner)
            key_count, unwrapped = install_root_keys(runner, base_key, caller_user)
            installed_users.append("root")

            user_key_counts: dict[str, int] = {"root": key_count}
            for uname, uid, gid, home in interactive_users:
                u_count, u_unwrapped, rollback_rec = install_user_keys(
                    runner, base_key, uname, uid, gid, home, backup_dir
                )
                user_rollbacks.append(rollback_rec)
                installed_users.append(uname)
                user_key_counts[uname] = u_count
                unwrapped += u_unwrapped

            print(f"[3/6] Пишу конфиг SSH: порт {new_port}/tcp, вход только по ключу для всех...", flush=True)
            SSHD_CONFIG_D.mkdir(mode=0o755, parents=True, exist_ok=True)

            include_kbd = False
            include_challenge = False
            if SSHD_CONFIG.exists():
                probe = runner.run([sshd_bin, "-T", "-f", str(SSHD_CONFIG)], check=False)
                if probe.returncode == 0:
                    lower_out = probe.stdout.lower()
                    if "kbdinteractiveauthentication " in lower_out:
                        include_kbd = True
                    elif "challengeresponseauthentication " in lower_out:
                        include_challenge = True

            # Remove password-mode drop-ins so they cannot override key-only rules
            if RETURN_ROOT_DROPIN.exists():
                RETURN_ROOT_DROPIN.unlink(missing_ok=True)
            if LEGACY_RETURN_ROOT_DROPIN.exists():
                LEGACY_RETURN_ROOT_DROPIN.unlink(missing_ok=True)

            managed_text = render_managed_config(
                new_port,
                include_kbd_interactive=include_kbd,
                include_challenge_response=include_challenge,
            )
            atomic_write(MANAGED_CONFIG, managed_text.encode("utf-8"), 0o644)
            safe_chown_root(MANAGED_CONFIG)

            main_src = orig_main.decode("utf-8", errors="replace") if orig_main is not None else ""
            has_earlier = any(
                p.name < MANAGED_CONFIG.name
                for p in SSHD_CONFIG_D.glob("*.conf")
                if p.is_file() and p != MANAGED_CONFIG
            )
            new_main = prepare_main_sshd_config(main_src, MANAGED_CONFIG, has_earlier_dropin=has_earlier)
            new_main, _ = neutralize_conflicting_directives(new_main)
            atomic_write(SSHD_CONFIG, new_main.encode("utf-8"), orig_main_mode)
            safe_chown_root(SSHD_CONFIG)

            # Neutralize competing Port / password / ACL / AuthenticationMethods in other sshd_config.d/*.conf files
            for conf_file in sorted(SSHD_CONFIG_D.glob("*.conf")):
                if conf_file == MANAGED_CONFIG or not conf_file.is_file():
                    continue
                raw = conf_file.read_bytes()
                fixed, changed = neutralize_conflicting_directives(raw.decode("utf-8", errors="replace"))
                if changed:
                    fmode = stat.S_IMODE(conf_file.stat().st_mode)
                    modified_extra[conf_file] = (raw, fmode)
                    atomic_write(backup_dir / f"dropin-{conf_file.name}", raw)
                    atomic_write(conf_file, fixed.encode("utf-8"), fmode)
                    safe_chown_root(conf_file)

            print("[4/6] Проверяю конфиг через sshd -t и sshd -T (root и обычные юзеры)...", flush=True)
            runner.run([sshd_bin, "-t", "-f", str(SSHD_CONFIG)])
            effective = get_effective_root_config(runner, sshd_bin, SSHD_CONFIG)
            problems = verify_effective_key_only(effective, new_port)

            check_users = [uname for uname, *_ in interactive_users] or ["kto-nonroot-check"]
            for check_user in check_users:
                user_eff = get_effective_user_config(runner, sshd_bin, SSHD_CONFIG, check_user)
                problems.extend(verify_effective_user_key_only(user_eff, check_user))

            if problems:
                raise SshPortKeyError(
                    "Эффективный конфиг sshd не соответствует key-only: " + "; ".join(problems)
                )

            print(f"[5/6] Открываю порт {new_port}/tcp в UFW и перезапускаю {service}...", flush=True)
            ufw_added = ufw_open_port(runner, new_port)

            # Disable ssh.socket (Ubuntu 24.04) and stop service cleanly before checking for orphan sshd listeners.
            if socket_was_enabled or socket_was_active or socket_was_failed:
                runner.run(["systemctl", "disable", "--now", "ssh.socket"], check=False)
                runner.run(["systemctl", "reset-failed", "ssh.socket"], check=False)
            runner.run(["systemctl", "stop", service], check=False)
            reaped_pids = reap_orphan_sshd_listeners(runner, {old_port, new_port})
            if reaped_pids:
                pids_str = ", ".join(str(p) for p in reaped_pids)
                print(f"  [!] Остановлен зависший sshd listener (PID {pids_str}), мешавший bind на порт", flush=True)
            runner.run(["systemctl", "reset-failed", service], check=False)
            runner.run(["systemctl", "enable", service], check=False)
            restart_res = runner.run(["systemctl", "restart", service], check=False)
            if restart_res.returncode != 0:
                detail = (restart_res.stderr or restart_res.stdout).strip()
                journal = collect_ssh_journal_tail(runner, service)
                msg = f"Ошибка systemctl restart {service}: {detail}"
                if journal:
                    msg += f"\n--- journalctl -u {service} ---\n{journal}"
                raise SshPortKeyError(msg)

            listening = False
            for _ in range(20):
                active = runner.run(["systemctl", "is-active", "--quiet", service], check=False).returncode == 0
                if active and (not shutil.which("ss") or new_port in listening_tcp_ports(runner)):
                    listening = True
                    break
                time.sleep(0.25)
            if not listening:
                raise SshPortKeyError(f"SSH не начал слушать порт {new_port}/tcp после перезапуска")

            atomic_write(PORT_FILE, f"{new_port}\n".encode("utf-8"), 0o600)
            safe_chown_root(PORT_FILE)
            PASSWORD_MARKER.unlink(missing_ok=True)
        except BaseException:
            with contextlib.suppress(OSError):
                print(f"[STOP] Ошибка настройки SSH — выполняю откат (backup: {backup_dir})", flush=True)
            for path, (old_bytes, old_mode) in modified_extra.items():
                with contextlib.suppress(OSError):
                    atomic_write(path, old_bytes, old_mode)
            if orig_main is not None:
                with contextlib.suppress(OSError):
                    atomic_write(SSHD_CONFIG, orig_main, orig_main_mode)
            if orig_managed is None:
                with contextlib.suppress(OSError):
                    MANAGED_CONFIG.unlink(missing_ok=True)
            else:
                with contextlib.suppress(OSError):
                    atomic_write(MANAGED_CONFIG, orig_managed, 0o644)
            if orig_return_dropin is not None:
                with contextlib.suppress(OSError):
                    atomic_write(RETURN_ROOT_DROPIN, orig_return_dropin, 0o644)
            if orig_legacy_dropin is not None:
                with contextlib.suppress(OSError):
                    atomic_write(LEGACY_RETURN_ROOT_DROPIN, orig_legacy_dropin, 0o644)
            if orig_keys is None:
                with contextlib.suppress(OSError):
                    ROOT_AUTH_KEYS.unlink(missing_ok=True)
            else:
                with contextlib.suppress(OSError):
                    atomic_write(ROOT_AUTH_KEYS, orig_keys, 0o600)
            for rec in reversed(user_rollbacks):
                if rec["orig_bytes"] is None:
                    with contextlib.suppress(OSError):
                        rec["auth_keys"].unlink(missing_ok=True)
                    if not rec["ssh_dir_existed"]:
                        with contextlib.suppress(OSError):
                            rec["ssh_dir"].rmdir()
                else:
                    with contextlib.suppress(OSError):
                        atomic_write(rec["auth_keys"], rec["orig_bytes"], rec["orig_mode"])
                        safe_chown(rec["auth_keys"], rec["uid"], rec["gid"])
            if orig_port_file is None:
                with contextlib.suppress(OSError):
                    PORT_FILE.unlink(missing_ok=True)
            else:
                with contextlib.suppress(OSError):
                    atomic_write(PORT_FILE, orig_port_file, 0o600)
            if orig_pw_marker is not None:
                with contextlib.suppress(OSError):
                    atomic_write(PASSWORD_MARKER, orig_pw_marker, 0o600)
            with contextlib.suppress(SshPortKeyError, OSError):
                reap_orphan_sshd_listeners(runner, {old_port, new_port})
                if socket_was_enabled:
                    runner.run(["systemctl", "enable", "ssh.socket"], check=False)
                if socket_was_active:
                    sock_res = runner.run(["systemctl", "start", "ssh.socket"], check=False)
                    if sock_res.returncode != 0:
                        runner.run(["systemctl", "disable", "--now", "ssh.socket"], check=False)
                runner.run(["systemctl", "reset-failed", service], check=False)
                runner.run(["systemctl", "restart", service], check=False)
                if ufw_added and new_port != old_port:
                    ufw_close_port(runner, new_port)
            raise

        # Close old SSH port and 22 in UFW only after the new listener is verified active.
        if old_port != new_port:
            ufw_close_port(runner, old_port)
        if new_port != 22:
            ufw_close_port(runner, 22)

        server_ip = detect_server_ip(runner, connection)
        ssh_cmd = f"ssh root@{server_ip}" if new_port == 22 else f"ssh -p {new_port} root@{server_ip}"
        users_label = ", ".join(installed_users)
        port_line = f"{new_port}/tcp (без изменений)" if old_port == new_port else f"{new_port}/tcp (было: {old_port}/tcp)"

        print("[6/6] Готово!", flush=True)
        print("", flush=True)
        print("==========================================", flush=True)
        if old_port == new_port:
            print("    SSH: ТОЛЬКО ПО КЛЮЧУ — ГОТОВО         ", flush=True)
        else:
            print("    SSH: ПОРТ И ВХОД ПО КЛЮЧУ ГОТОВЫ      ", flush=True)
        print("==========================================", flush=True)
        print(f"SSH-порт:    {port_line}", flush=True)
        print(f"IP сервера:  {server_ip}", flush=True)
        print("Режим входа: только SSH-ключ для всех (пароли отключены)", flush=True)
        print(f"Юзеры (ключ): {users_label}", flush=True)
        print(f"Ключи root:  {key_count} шт. (единый ключ kto добавлен, старые сохранены)", flush=True)
        print(f"Команда SSH: {ssh_cmd}", flush=True)
        print(f"Backup:      {backup_dir}", flush=True)
        print("==========================================", flush=True)

        summary = runtime_notes + account_notes + [
            f"порт {new_port}/tcp слушается ({service})",
            "вход по паролю отключён для всех пользователей (PasswordAuthentication no, PermitRootLogin prohibit-password)",
            f"единый ключ добавлен для: {users_label}",
        ]
        if reaped_pids:
            summary.append(f"остановлен зависший sshd listener (PID {', '.join(str(p) for p in reaped_pids)})")
        if unwrapped:
            summary.append(f"убрано cloud-init заглушек из ключей: {unwrapped}")
        for item in summary:
            print(f"  [OK] {item}", flush=True)

        print("", flush=True)
        print("[!] Проверь вход ПО КЛЮЧУ из нового окна, прежде чем закрывать эту сессию!", flush=True)

        return {
            "old_port": old_port,
            "new_port": new_port,
            "ip": server_ip,
            "ssh_cmd": ssh_cmd,
            "key_count": key_count,
            "users": installed_users,
            "user_key_counts": user_key_counts,
            "backup": str(backup_dir),
            "summary": summary,
        }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("positional_port", nargs="?", default=None, help="Новый SSH-порт (опционально)")
    parser.add_argument("--port", type=int, default=None, help="Указать новый SSH-порт (1024–65535)")
    parser.add_argument("--random", action="store_true", help="Выбрать случайный свободный порт (20000–29999)")
    parser.add_argument("--keep-port", action="store_true", help="Оставить текущий SSH-порт, только поставить ключ")
    parser.add_argument(
        "--all-users",
        dest="all_users",
        action="store_true",
        default=True,
        help="Добавить ключ для root и всех реальных интерактивных юзеров (по умолчанию)",
    )
    parser.add_argument(
        "--root-only",
        dest="all_users",
        action="store_false",
        help="Добавить ключ только для root (пароли всё равно отключаются всем)",
    )
    parser.add_argument("--base-key", required=True, help="Вшитый публичный SSH-ключ kto")
    parser.add_argument("--connection", default=os.environ.get("SSH_CONNECTION", ""))
    parser.add_argument("--caller-user", default=os.environ.get("SUDO_USER", ""))
    parser.add_argument("--exclude-port", type=int, action="append", default=[], help="Порты, которые нельзя выбирать")
    args = parser.parse_args(argv)

    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print("[STOP] Запусти от root или через sudo", flush=True)
        return 1
    os.umask(0o077)

    requested = args.port
    if requested is None and args.positional_port is not None:
        if args.positional_port.lower() in ("random", "auto"):
            args.random = True
        elif args.positional_port.lower() in ("keep", "same"):
            args.keep_port = True
        else:
            try:
                requested = validate_port(args.positional_port)
            except SshPortKeyError as exc:
                print(f"[STOP] {exc}", flush=True)
                return 1

    def interrupted(sig_num, _frame):
        raise SshPortKeyError(f"Операция прервана сигналом {sig_num}")

    for sig_name in ("SIGTERM", "SIGHUP"):
        if hasattr(signal, sig_name):
            signal.signal(getattr(signal, sig_name), interrupted)

    try:
        configure_ssh_port_key(
            Runner(),
            base_key=args.base_key,
            connection=args.connection,
            caller_user=args.caller_user,
            requested_port=requested,
            use_random=args.random,
            keep_port=args.keep_port,
            all_users=args.all_users,
            exclude_ports=set(args.exclude_port),
        )
    except (SshPortKeyError, OSError, ValueError) as exc:
        with contextlib.suppress(OSError):
            print(f"[STOP] {exc}", flush=True)
        return 1
    except (KeyboardInterrupt, EOFError):
        with contextlib.suppress(OSError):
            print("[STOP] Прервано пользователем", flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
