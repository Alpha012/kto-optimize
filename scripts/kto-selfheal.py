#!/usr/bin/env python3
"""kto-selfheal: lightweight, production-safe fleet self-healing watchdog.

Runs periodically via systemd timer (every 2 minutes) with zero third-party
dependencies (Python 3 stdlib only). Detects and safely repairs common VPN node
and HAProxy bridge issues with strict anti-flap circuit breaking and optional
Telegram alerting.

Safety invariants:
- NEVER touches SSH config/port/keys or restarts ssh/sshd.
- NEVER reboots or powers off the host.
- NEVER deletes user configs, /opt/*, Docker containers, images, or volumes.
- Enforces single-instance flock and per-action rate limits (default: max 2
  restarts per 15 minutes per action, then stops and alerts CRITICAL).
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
try:
    import fcntl
except ImportError:  # pragma: no cover - Windows test host
    fcntl = None  # type: ignore[assignment]
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

SELFHEAL_BUILD = "v371"

DEFAULT_CONF_PATH = "/etc/kto-selfheal.conf"
DEFAULT_KTO_CFG_PATH = "/etc/kto-cfg.conf"
DEFAULT_WATCHDOG_CONF_PATH = "/etc/kto-node-watchdog.conf"
DEFAULT_STATE_PATH = "/var/lib/kto-selfheal/state.json"
DEFAULT_LOG_PATH = "/var/log/kto-selfheal.log"
DEFAULT_LOCK_PATH = "/run/lock/kto-selfheal.lock"
DEFAULT_HAPROXY_CFG_PATH = "/etc/haproxy/haproxy.cfg"
DEFAULT_LO_NOTRACK_NFT = "/etc/nftables.d/kto-lo-notrack.nft"
DEFAULT_NIC_TUNE_SCRIPT = "/usr/local/sbin/kto-nic-tune.sh"
DEFAULT_REMNA_PRIORITY_SCRIPT = "/usr/local/sbin/kto-remna-priority.sh"
DEFAULT_HAPROXY_FASTPATH_SCRIPT = "/usr/local/sbin/kto-haproxy-fastpath.sh"
DEFAULT_HAPROXY_GUARD_SCRIPT = "/usr/local/sbin/kto-haproxy-guard"

DEFAULT_ACTION_WINDOW_SEC = 900
DEFAULT_MAX_ACTIONS_PER_WINDOW = 2
DEFAULT_ALERT_COOLDOWN_SEC = 1800
DEFAULT_WARN_COOLDOWN_SEC = 21600
DEFAULT_CRIT_COOLDOWN_SEC = 3600
DEFAULT_CONTAINER_GRACE_SEC = 60
DEFAULT_STREAK_THRESHOLD = 2
DEFAULT_CLOCK_DRIFT_SEC = 10.0
DEFAULT_DISK_WARN_PCT = 85.0
DEFAULT_DISK_CRIT_PCT = 90.0
DEFAULT_CONNTRACK_WARN_PCT = 85.0
DEFAULT_ZOMBIE_ANTISCANNER_SEC = 900
DEFAULT_LOG_TRUNCATE_MB = 64
DEFAULT_LOG_KEEP_KB = 64
DEFAULT_NODE_PORT = 1488
DEFAULT_REMNA_CONTAINER = "remnanode"
DEFAULT_CADDY_CONTAINER = "caddy-selfsteal"

KTO_RECOVERABLE_ONESHOT_UNITS = frozenset(
    {
        "kto-nic-tune.service",
        "kto-antiscanner-nft.service",
        "kto-haproxy-fastpath.service",
        "kto-haproxy-firewall.service",
        "kto-haproxy-bandwidth.service",
        "kto-remna-priority.service",
        "kto-ssh-firewall-guard.service",
        "antiscanner-update.service",
    }
)

BENIGN_ONLINE_WAIT_UNITS = frozenset(
    {
        "systemd-networkd-wait-online.service",
        "NetworkManager-wait-online.service",
    }
)

KTO_WATCHED_TIMERS = (
    "kto-stats-push.timer",
    "kto-remna-priority.timer",
    "kto-haproxy-guard.timer",
    "kto-ssh-firewall-guard.timer",
)

SAFE_ROOT_QDISCS = frozenset({"fq", "htb", "cake", "noqueue", "clsact"})
RESET_QDISCS = frozenset({"fq_codel", "pfifo_fast", "pfifo", "bfifo", "sfq"})
VPN_CORE_PROCS = ("rw-core", "xray", "sing-box", "hysteria")

IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


@dataclasses.dataclass
class CmdResult:
    rc: int
    stdout: str
    stderr: str


@dataclasses.dataclass
class Event:
    check: str
    severity: str  # "fixed" | "critical" | "warn" | "info"
    summary: str
    alert_key: Optional[str] = None
    notify: bool = True


def parse_kv_file(path: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    p = Path(path)
    if not p.is_file():
        return out
    try:
        for raw_line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
                val = val[1:-1]
            out[key] = val
    except OSError:
        pass
    return out


def parse_bool(value: Any, default: bool = False) -> bool:
    if value is None or value == "":
        return default
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def parse_int(value: Any, default: int) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def parse_float(value: Any, default: float) -> float:
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return default


def is_valid_ipv4(text: str) -> bool:
    if not IPV4_RE.match(text):
        return False
    parts = text.split(".")
    return all(0 <= int(part) <= 255 for part in parts)


def parse_iso8601_utc(ts_str: str) -> Optional[float]:
    if not ts_str or ts_str.startswith("0001-01-01"):
        return None
    s = ts_str.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    # Python 3.10 fromisoformat rejects 9-digit fractional seconds; trim to 6.
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})\.(\d+)([+-]\d{2}:\d{2})$", s)
    if m:
        frac = m.group(2)[:6].ljust(6, "0")
        s = f"{m.group(1)}.{frac}{m.group(3)}"
    try:
        dt = datetime.datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def parse_chronyc_tracking(output: str) -> Tuple[Optional[float], bool]:
    """Return (offset_seconds_signed, not_synchronized)."""
    offset: Optional[float] = None
    not_sync = False
    for line in output.splitlines():
        low = line.lower()
        if "system time" in low and ":" in line:
            rhs = line.split(":", 1)[1].strip()
            m = re.search(r"([0-9]+(?:\.[0-9]+)?)\s+seconds\s+(slow|fast)", rhs, re.IGNORECASE)
            if m:
                val = float(m.group(1))
                offset = -val if m.group(2).lower() == "slow" else val
        elif "leap status" in low and "not synchronised" in low:
            not_sync = True
    return offset, not_sync


def parse_haproxy_binds_and_backends(cfg_text: str) -> Tuple[Set[int], Set[str]]:
    """Extract listening TCP ports and unique non-loopback backend IPv4s."""
    bind_ports: Set[int] = set()
    backend_ips: Set[str] = set()
    for raw_line in cfg_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        m_bind = re.match(r"^bind\s+(\S+)", line)
        if m_bind:
            spec = m_bind.group(1)
            # Support *:443, 0.0.0.0:443, 80.93.187.236:443, [::]:443, :443, port ranges
            port_part = spec.rsplit(":", 1)[-1] if ":" in spec else ""
            if "-" in port_part:
                p_start, p_end = port_part.split("-", 1)
                if p_start.isdigit() and p_end.isdigit():
                    for p in range(int(p_start), min(int(p_end), int(p_start) + 64) + 1):
                        if 1 <= p <= 65535:
                            bind_ports.add(p)
            elif port_part.isdigit():
                p = int(port_part)
                if 1 <= p <= 65535:
                    bind_ports.add(p)
            continue
        m_srv = re.match(r"^server\s+\S+\s+([0-9]{1,3}(?:\.[0-9]{1,3}){3}):(\d+)\b", line)
        if m_srv:
            if re.search(r"\bdisabled\b", line):
                continue
            ip = m_srv.group(1)
            if is_valid_ipv4(ip) and not ip.startswith("127.") and ip != "0.0.0.0":
                backend_ips.add(ip)
    return bind_ports, backend_ips


def parse_kto_raw_out_ips(iptables_output: str) -> Tuple[bool, Set[str]]:
    """Return (chain_exists, destination_ipv4s_covered_by_notrack)."""
    chain_exists = False
    ips: Set[str] = set()
    for line in iptables_output.splitlines():
        s = line.strip()
        if s == "-N KTO_RAW_OUT":
            chain_exists = True
        if s.startswith("-A KTO_RAW_OUT ") and "--notrack" in s:
            m = re.search(r"-d\s+([0-9]{1,3}(?:\.[0-9]{1,3}){3})(?:/32)?\b", s)
            if m and is_valid_ipv4(m.group(1)):
                ips.add(m.group(1))
    return chain_exists, ips


def parse_ss_listening_ports(ss_output: str) -> Tuple[Set[int], Set[int], Dict[str, Set[int]]]:
    """Parse `ss -H -tulnp` or `ss -H -tln` output -> (tcp_ports, udp_ports, proc_to_ports)."""
    tcp_ports: Set[int] = set()
    udp_ports: Set[int] = set()
    proc_ports: Dict[str, Set[int]] = {}
    for line in ss_output.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        first = parts[0].lower()
        if first in ("tcp", "tcp4", "tcp6", "udp", "udp4", "udp6"):
            # `ss -H -tuln[p]` format: Netid State Recv-Q Send-Q Local Peer [Process]
            proto = first
            state = parts[1].upper()
            local_addr = parts[4]
        elif first == "listen":
            # `ss -H -tln[p]` format (single-protocol omits Netid): State Recv-Q Send-Q Local Peer [Process]
            proto = "tcp"
            state = "LISTEN"
            local_addr = parts[3]
        else:
            continue
        if proto.startswith("tcp") and state != "LISTEN":
            continue
        port_str = local_addr.rsplit(":", 1)[-1]
        if not port_str.isdigit():
            continue
        port = int(port_str)
        if proto.startswith("tcp"):
            tcp_ports.add(port)
        elif proto.startswith("udp"):
            udp_ports.add(port)
        for proc in re.findall(r'"([^"]+)"', line):
            proc_ports.setdefault(proc, set()).add(port)
    return tcp_ports, udp_ports, proc_ports


def parse_tc_root_qdisc(tc_output: str) -> Tuple[Optional[str], List[str]]:
    """Return (root_qdisc_kind, leaf_qdisc_kinds)."""
    root_kind: Optional[str] = None
    leaf_kinds: List[str] = []
    for line in tc_output.splitlines():
        parts = line.strip().split()
        if len(parts) < 3 or parts[0] != "qdisc":
            continue
        kind = parts[1].lower()
        if "root" in parts:
            root_kind = kind
        elif "parent" in parts:
            leaf_kinds.append(kind)
    return root_kind, leaf_kinds


def parse_default_iface(ip_route_output: str) -> Optional[str]:
    for line in ip_route_output.splitlines():
        m = re.search(r"\bdev\s+([^\s]+)", line)
        if m:
            return m.group(1)
    return None


def parse_failed_units(systemctl_output: str) -> List[str]:
    units: List[str] = []
    for line in systemctl_output.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("●") or s.startswith("*"):
            s = s[1:].strip()
        unit = s.split()[0]
        if "." in unit and not unit.startswith("UNIT"):
            units.append(unit)
    return units


def compute_safe_conntrack_ceiling(ram_mb: int) -> int:
    if ram_mb <= 0:
        return 262144
    # ~128 entries/MB RAM (capped at 2M) matches kto.sh safe tiering.
    raw = ram_mb * 128
    # Round down to power-of-two-friendly 65536 step.
    stepped = max(262144, (raw // 65536) * 65536)
    return min(2097152, stepped)


def truncate_file_keep_tail(path: Path, max_bytes: int, keep_bytes: int) -> int:
    """Truncate a large log file in place keeping the last `keep_bytes`. Returns bytes freed."""
    try:
        st = path.stat()
    except OSError:
        return 0
    if st.st_size <= max_bytes:
        return 0
    try:
        with path.open("r+b") as fh:
            read_sz = min(keep_bytes, st.st_size)
            fh.seek(st.st_size - read_sz)
            tail = fh.read(read_sz)
            fh.seek(0)
            fh.write(tail)
            fh.truncate(len(tail))
        return max(0, st.st_size - len(tail))
    except OSError:
        return 0


class SystemAdapter:
    """Thin OS adapter so all checks are deterministically unit-testable."""

    def __init__(self, dry_run: bool = False, proc_dir: str = "/proc") -> None:
        self.dry_run = dry_run
        self.proc_dir = Path(proc_dir)

    def now(self) -> float:
        return time.time()

    def which(self, name: str) -> Optional[str]:
        return shutil.which(name)

    def path_exists(self, path: str) -> bool:
        return Path(path).exists()

    def path_is_executable(self, path: str) -> bool:
        p = Path(path)
        return p.is_file() and os.access(p, os.X_OK)

    def read_text(self, path: str) -> str:
        try:
            return Path(path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""

    def disk_usage_pct(self, mount: str = "/") -> Tuple[float, int, int]:
        st = shutil.disk_usage(mount)
        pct = (st.used * 100.0 / st.total) if st.total > 0 else 0.0
        return round(pct, 1), st.used, st.total

    def ram_total_mb(self) -> int:
        txt = self.read_text(str(self.proc_dir / "meminfo"))
        m = re.search(r"^MemTotal:\s+(\d+)\s+kB", txt, re.MULTILINE)
        return (int(m.group(1)) // 1024) if m else 0

    def uptime_sec(self) -> float:
        txt = self.read_text(str(self.proc_dir / "uptime"))
        try:
            return float(txt.split()[0])
        except (IndexError, ValueError):
            return 0.0

    def run(self, argv: Sequence[str], timeout: int = 20, mutating: bool = False) -> CmdResult:
        if mutating and self.dry_run:
            return CmdResult(0, f"[dry-run] {' '.join(argv)}", "")
        try:
            proc = subprocess.run(
                list(argv),
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            return CmdResult(proc.returncode, proc.stdout or "", proc.stderr or "")
        except FileNotFoundError:
            return CmdResult(127, "", f"not found: {argv[0]}")
        except subprocess.TimeoutExpired:
            return CmdResult(124, "", f"timeout ({timeout}s): {' '.join(argv)}")
        except OSError as exc:
            return CmdResult(1, "", str(exc))

    def scan_processes(self) -> List[Dict[str, Any]]:
        """Return list of {pid, comm, cmdline, nice, age_sec} from /proc."""
        procs: List[Dict[str, Any]] = []
        uptime = self.uptime_sec()
        clk_tck = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
        try:
            entries = list(self.proc_dir.iterdir())
        except OSError:
            return procs
        for entry in entries:
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            try:
                stat_raw = (entry / "stat").read_text(encoding="utf-8", errors="replace")
                rparen = stat_raw.rfind(")")
                lparen = stat_raw.find("(")
                if lparen < 0 or rparen < 0:
                    continue
                comm = stat_raw[lparen + 1 : rparen]
                fields = stat_raw[rparen + 2 :].split()
                # After comm: fields[0]=state(3), ..., fields[16]=nice(19), fields[19]=starttime(22)
                nice_val = int(fields[16]) if len(fields) > 16 else 0
                start_ticks = int(fields[19]) if len(fields) > 19 else 0
                age_sec = max(0.0, uptime - (start_ticks / float(clk_tck))) if uptime > 0 else 0.0
                cmdline_raw = (entry / "cmdline").read_bytes()
                cmdline = cmdline_raw.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
                procs.append(
                    {
                        "pid": pid,
                        "comm": comm,
                        "cmdline": cmdline,
                        "nice": nice_val,
                        "age_sec": age_sec,
                    }
                )
            except (OSError, ValueError, IndexError):
                continue
        return procs

    def kill_pid(self, pid: int, sig: int) -> bool:
        if self.dry_run:
            return True
        try:
            os.kill(pid, sig)
            return True
        except OSError:
            return False

    def pid_exists(self, pid: int) -> bool:
        return (self.proc_dir / str(pid)).exists()

    def sleep(self, sec: float) -> None:
        if not self.dry_run:
            time.sleep(sec)

    def truncate_log(self, path: str, max_bytes: int, keep_bytes: int) -> int:
        if self.dry_run:
            p = Path(path)
            try:
                sz = p.stat().st_size
                return max(0, sz - keep_bytes) if sz > max_bytes else 0
            except OSError:
                return 0
        return truncate_file_keep_tail(Path(path), max_bytes, keep_bytes)

    def send_telegram(self, token: str, chat_id: str, text: str, timeout: int = 8) -> Tuple[bool, str]:
        if self.dry_run:
            return True, "dry-run"
        url = f"https://api.telegram.org/bot{token}/sendMessage"

        def _post(body_text: str) -> None:
            payload = json.dumps(
                {
                    "chat_id": chat_id,
                    "text": body_text,
                    "parse_mode": "HTML",
                    "disable_web_page_preview": True,
                },
                ensure_ascii=False,
            ).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                resp.read(256)

        try:
            _post(text)
            return True, "ok"
        except (urllib.error.URLError, OSError, ValueError) as exc:
            if "<tg-emoji" in text:
                try:
                    _post(strip_tg_emoji_tags(text))
                    return True, "ok-plain-fallback"
                except (urllib.error.URLError, OSError, ValueError) as exc2:
                    return False, str(exc2)
            return False, str(exc)


# Verified Telegram Premium custom emoji IDs (synced with kto_emoji THEME_MIX + FlagsEmoji)
TG_CUSTOM_EMOJI: Dict[str, Tuple[str, str]] = {
    "shield": ("5285367689097811619", "🛡"),
    "wrench": ("5285412361052660353", "🔧"),
    "siren": ("5395695537687123235", "🚨"),
    "warn": ("5447644880824181073", "⚠️"),
    "ok": ("5427009714745517609", "✅"),
    "red_dot": ("5411225014148014586", "🔴"),
    "green_dot": ("5416081784641168838", "🟢"),
    "bolt": ("5456140674028019486", "⚡"),
    "clock": ("5382194935057372936", "⏱"),
    "server": ("6019096215201784210", "🖥"),
    "globe": ("5447410659077661506", "🌐"),
    "disk": ("5877485980901971030", "💾"),
    "radar": ("5321141214735508486", "📡"),
    "lock": ("5296369303661067030", "🔒"),
    "gear": ("5341715473882955310", "⚙️"),
    "refresh": ("5264727218734524899", "🔄"),
    "fire": ("5222148368955877900", "🔥"),
    "info": ("5334544901428229844", "ℹ️"),
    "rocket": ("5445284980978621387", "🚀"),
    "sparkles": ("5325547803936572038", "✨"),
}

TG_FLAG_EMOJI: Dict[str, str] = {
    "🇫🇮": "5404854954877794218",
    "🇩🇪": "5409324508299405361",
    "🇳🇱": "5411462040508179549",
    "🇨🇿": "5449806048237988326",
    "🇮🇱": "5334541821936676295",
    "🇺🇦": "5445118241758257251",
    "🇱🇹": "5408945739428537525",
    "🇱🇻": "5271622977706802760",
    "🇨🇭": "5471897070791047022",
    "🇰🇿": "5228885231318088701",
    "🇯🇵": "5460965305280899224",
    "🇺🇸": "5474446335744680905",
    "🇷🇺": "5398017006165305287",
    "🇬🇧": "5458416160586342331",
    "🇸🇪": "5370994137090767066",
    "🇵🇱": "5411521663244184810",
    "🇹🇷": "5229155784192965272",
    "🇫🇷": "5467600364033286654",
    "🇸🇬": "5411082949514765841",
    "🇰🇷": "5460922127974672624",
    "🌉": "5321141214735508486",  # eRadarr glowing green radar for bridges
}

CHECK_META: Dict[str, Tuple[str, str]] = {
    "clock": ("clock", "Время · chrony"),
    "containers": ("server", "Контейнеры VPN"),
    "network": ("globe", "Сеть и nftables"),
    "security": ("lock", "Защита"),
    "antiscanner": ("shield", "AntiScanner"),
    "haproxy": ("radar", "HAProxy и Fastpath"),
    "disk": ("disk", "Диск /"),
    "conntrack": ("bolt", "Conntrack"),
    "systemd": ("gear", "Systemd"),
    "priority": ("bolt", "Приоритет CPU"),
}

_STRIP_TG_EMOJI_RE = re.compile(r"<tg-emoji\b[^>]*>(.*?)</tg-emoji>", flags=re.DOTALL)


def strip_tg_emoji_tags(text: str) -> str:
    return _STRIP_TG_EMOJI_RE.sub(r"\1", str(text or ""))


def tg_em(name: str, premium: bool = True) -> str:
    eid, fallback = TG_CUSTOM_EMOJI.get(name, ("", "•"))
    if premium and eid:
        return f'<tg-emoji emoji-id="{eid}">{fallback}</tg-emoji>'
    return fallback


def enhance_node_name_html(name: str, premium: bool = True) -> str:
    escaped = html_escape(name)
    if not premium:
        return escaped
    for raw_em, eid in TG_FLAG_EMOJI.items():
        if raw_em in escaped:
            escaped = escaped.replace(raw_em, f'<tg-emoji emoji-id="{eid}">{raw_em}</tg-emoji>')
    return escaped


def format_event_summary_html(summary: str) -> str:
    escaped = html_escape(summary)
    return escaped.replace(" -&gt; ", " → ")


def html_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class SelfHealEngine:
    def __init__(
        self,
        cfg: Dict[str, str],
        sys_adapter: SystemAdapter,
        state_path: str = DEFAULT_STATE_PATH,
        log_path: str = DEFAULT_LOG_PATH,
    ) -> None:
        self.cfg = cfg
        self.sys = sys_adapter
        self.state_path = Path(state_path)
        self.log_path = Path(log_path)
        self.events: List[Event] = []
        self.state: Dict[str, Any] = self._load_state()

        self.node_name = cfg.get("NODE_NAME") or socket.gethostname()
        self.node_ip = cfg.get("NODE_IP") or ""
        self.machine_mode = (cfg.get("MACHINE_MODE") or "node").strip().lower()
        self.node_profile = (cfg.get("NODE_PROFILE") or "").strip().lower()
        self.remna_container = (cfg.get("REMNA_CONTAINER") or DEFAULT_REMNA_CONTAINER).strip()
        self.caddy_container = (cfg.get("CADDY_CONTAINER") or DEFAULT_CADDY_CONTAINER).strip()
        self.node_port = parse_int(cfg.get("NODE_PORT"), DEFAULT_NODE_PORT)
        self.action_window_sec = max(60, parse_int(cfg.get("ACTION_WINDOW_SEC"), DEFAULT_ACTION_WINDOW_SEC))
        self.max_actions = max(1, parse_int(cfg.get("MAX_ACTIONS_PER_WINDOW"), DEFAULT_MAX_ACTIONS_PER_WINDOW))
        self.alert_cooldown_sec = max(60, parse_int(cfg.get("ALERT_COOLDOWN_SEC"), DEFAULT_ALERT_COOLDOWN_SEC))
        self.warn_cooldown_sec = max(60, parse_int(cfg.get("WARN_COOLDOWN_SEC"), DEFAULT_WARN_COOLDOWN_SEC))
        self.crit_cooldown_sec = max(60, parse_int(cfg.get("CRIT_COOLDOWN_SEC"), DEFAULT_CRIT_COOLDOWN_SEC))
        self.container_grace_sec = max(10, parse_int(cfg.get("CONTAINER_GRACE_SEC"), DEFAULT_CONTAINER_GRACE_SEC))
        self.streak_threshold = max(1, parse_int(cfg.get("STREAK_THRESHOLD"), DEFAULT_STREAK_THRESHOLD))
        self.clock_drift_sec = max(2.0, parse_float(cfg.get("CLOCK_DRIFT_SEC"), DEFAULT_CLOCK_DRIFT_SEC))
        self.disk_warn_pct = parse_float(cfg.get("DISK_WARN_PCT"), DEFAULT_DISK_WARN_PCT)
        self.disk_crit_pct = parse_float(cfg.get("DISK_CRIT_PCT"), DEFAULT_DISK_CRIT_PCT)
        self.conntrack_warn_pct = parse_float(cfg.get("CONNTRACK_WARN_PCT"), DEFAULT_CONNTRACK_WARN_PCT)
        self.zombie_antiscanner_sec = max(
            120, parse_int(cfg.get("ZOMBIE_ANTISCANNER_SEC"), DEFAULT_ZOMBIE_ANTISCANNER_SEC)
        )
        self.haproxy_cfg = cfg.get("HAPROXY_CONFIG_FILE") or DEFAULT_HAPROXY_CFG_PATH
        self.lo_notrack_nft = cfg.get("LO_NOTRACK_NFT_FILE") or DEFAULT_LO_NOTRACK_NFT
        self.nic_tune_script = cfg.get("NIC_TUNE_SCRIPT") or DEFAULT_NIC_TUNE_SCRIPT
        self.remna_priority_script = cfg.get("REMNA_PRIORITY_SCRIPT") or DEFAULT_REMNA_PRIORITY_SCRIPT
        self.haproxy_fastpath_script = cfg.get("HAPROXY_FASTPATH_SCRIPT") or DEFAULT_HAPROXY_FASTPATH_SCRIPT
        self.haproxy_guard_script = cfg.get("HAPROXY_GUARD_SCRIPT") or DEFAULT_HAPROXY_GUARD_SCRIPT
        self.tg_bot_token = (cfg.get("TG_BOT_TOKEN") or "").strip()
        self.tg_chat_id = (cfg.get("TG_CHAT_ID") or "").strip()
        self.tg_premium_emoji = parse_bool(cfg.get("TG_PREMIUM_EMOJI"), default=True)
        self.tg_tz_offset_hours = parse_int(cfg.get("TG_TZ_OFFSET_HOURS"), 3)
        self.ignore_failed_units = {
            u.strip() for u in (cfg.get("IGNORE_FAILED_UNITS") or "").split(",") if u.strip()
        }

    def _load_state(self) -> Dict[str, Any]:
        default_state: Dict[str, Any] = {
            "build": SELFHEAL_BUILD,
            "last_run_ts": 0,
            "last_ok": True,
            "fail_streaks": {},
            "action_history": {},
            "alert_sent_at": {},
            "recent_events": [],
        }
        if not self.state_path.is_file():
            return default_state
        try:
            raw = json.loads(self.state_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for k, v in default_state.items():
                    raw.setdefault(k, v)
                return raw
        except (OSError, ValueError):
            pass
        return default_state

    def _save_state(self) -> None:
        if self.sys.dry_run:
            return
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.state_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            tmp.replace(self.state_path)
        except OSError:
            pass

    def _log(self, level: str, msg: str) -> None:
        ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        line = f"{ts} [{level}] {msg}\n"
        if self.sys.dry_run:
            sys.stdout.write(line)
            return
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(line)
        except OSError:
            pass

    def _add_event(
        self,
        check: str,
        severity: str,
        summary: str,
        *,
        alert_key: Optional[str] = None,
        notify: bool = True,
    ) -> None:
        ev = Event(
            check=check,
            severity=severity,
            summary=summary,
            alert_key=alert_key or f"{check}:{severity}",
            notify=notify,
        )
        self.events.append(ev)
        self._log(severity.upper(), f"{check}: {summary}")

    def _bump_streak(self, key: str) -> int:
        streaks = self.state.setdefault("fail_streaks", {})
        streaks[key] = int(streaks.get(key, 0)) + 1
        return streaks[key]

    def _reset_streak(self, key: str) -> None:
        streaks = self.state.setdefault("fail_streaks", {})
        if key in streaks:
            del streaks[key]

    def _can_act(self, action_key: str) -> Tuple[bool, int]:
        now = self.sys.now()
        hist = self.state.setdefault("action_history", {})
        cutoff = now - self.action_window_sec
        recent = [float(t) for t in hist.get(action_key, []) if float(t) >= cutoff]
        hist[action_key] = recent
        return len(recent) < self.max_actions, len(recent)

    def _record_action(self, action_key: str) -> None:
        now = self.sys.now()
        hist = self.state.setdefault("action_history", {})
        cutoff = now - self.action_window_sec
        recent = [float(t) for t in hist.get(action_key, []) if float(t) >= cutoff]
        recent.append(now)
        hist[action_key] = recent

    def _guard_action(self, action_key: str, check: str, label: str) -> bool:
        allowed, count = self._can_act(action_key)
        if not allowed:
            mins = self.action_window_sec // 60
            self._add_event(
                check,
                "critical",
                f"Лимит автофиксов для {label} ({count}/{self.max_actions} за {mins} мин) — рестарт остановлен, нужно вмешательство",
                alert_key=f"ratelimit:{action_key}",
                notify=True,
            )
            return False
        self._record_action(action_key)
        return True

    def _systemd_is_enabled(self, unit: str) -> bool:
        if not self.sys.which("systemctl"):
            return False
        res = self.sys.run(["systemctl", "is-enabled", unit], timeout=5)
        return res.stdout.strip() in ("enabled", "static", "enabled-runtime")

    def _systemd_is_active(self, unit: str) -> bool:
        if not self.sys.which("systemctl"):
            return False
        res = self.sys.run(["systemctl", "is-active", unit], timeout=5)
        return res.stdout.strip() == "active"

    def _systemd_load_state(self, unit: str) -> str:
        if not self.sys.which("systemctl"):
            return ""
        res = self.sys.run(["systemctl", "show", unit, "-p", "LoadState", "--value"], timeout=5)
        return res.stdout.strip()

    # ------------------------------------------------------------------
    # 1. Clock drift (chrony)
    # ------------------------------------------------------------------
    def check_clock_drift(self) -> None:
        if not self.sys.which("chronyc"):
            return
        if self._systemd_is_enabled("chrony.service") and not self._systemd_is_active("chrony.service"):
            if self._guard_action("start:chrony", "clock", "chrony.service"):
                r = self.sys.run(["systemctl", "start", "chrony.service"], timeout=15, mutating=True)
                if r.rc == 0:
                    self._add_event("clock", "fixed", "chrony.service был остановлен — запущен")
                else:
                    self._add_event("clock", "critical", f"Не удалось запустить chrony.service: {r.stderr.strip()[:160]}")
            return

        tr = self.sys.run(["chronyc", "tracking"], timeout=8)
        if tr.rc != 0:
            return
        offset, not_sync = parse_chronyc_tracking(tr.stdout)
        if offset is None:
            return
        if abs(offset) < self.clock_drift_sec and not (not_sync and abs(offset) >= 2.0):
            self._reset_streak("clock_drift")
            return

        if not self._guard_action("fix:chrony_makestep", "clock", "chrony makestep"):
            return
        self.sys.run(["chronyc", "burst", "4/4"], timeout=10, mutating=True)
        step = self.sys.run(["chronyc", "makestep"], timeout=10, mutating=True)
        tr_after = self.sys.run(["chronyc", "tracking"], timeout=8)
        after_offset, _ = parse_chronyc_tracking(tr_after.stdout)
        if step.rc == 0:
            after_str = f"{after_offset:+.3f}s" if after_offset is not None else "ok"
            self._add_event(
                "clock",
                "fixed",
                f"Синхронизированы часы (chrony makestep): дрейф {offset:+.1f}s -> {after_str}",
            )
        else:
            self._add_event(
                "clock",
                "critical",
                f"Большой дрейф часов ({offset:+.1f}s), chronyc makestep не удался: {step.stderr.strip()[:160]}",
            )

    # ------------------------------------------------------------------
    # 2. Containers & listening ports (node mode)
    # ------------------------------------------------------------------
    def _inspect_container(self, name: str) -> Optional[Dict[str, Any]]:
        if not self.sys.which("docker"):
            return None
        res = self.sys.run(["docker", "inspect", name], timeout=10)
        if res.rc != 0 or not res.stdout.strip():
            return None
        try:
            data = json.loads(res.stdout)
            if isinstance(data, list) and data:
                return data[0]
        except ValueError:
            return None
        return None

    def _container_age_sec(self, info: Dict[str, Any]) -> float:
        started = (info.get("State") or {}).get("StartedAt", "")
        ts = parse_iso8601_utc(started)
        if ts is None:
            return 999999.0
        return max(0.0, self.sys.now() - ts)

    def _renice_matching_procs(self, procs: List[Dict[str, Any]], names: Sequence[str], target_nice: int = -5) -> int:
        if not self.sys.which("renice"):
            return 0
        changed = 0
        for p in procs:
            if p["comm"] not in names:
                continue
            if "/tmp/" in (p.get("cmdline") or ""):
                continue
            if int(p.get("nice", 0)) > target_nice:
                r = self.sys.run(["renice", "-n", str(target_nice), "-p", str(p["pid"])], timeout=5, mutating=True)
                if r.rc == 0:
                    changed += 1
        return changed

    def check_containers_and_ports(self, procs: List[Dict[str, Any]]) -> None:
        if self.machine_mode != "node":
            return
        if not self.sys.which("docker"):
            return

        ss_res = self.sys.run(["ss", "-H", "-tulnp"], timeout=8) if self.sys.which("ss") else CmdResult(1, "", "")
        tcp_ports, udp_ports, proc_ports = parse_ss_listening_ports(ss_res.stdout) if ss_res.rc == 0 else (set(), set(), {})

        # --- Remnawave node container ---
        remna_info = self._inspect_container(self.remna_container)
        if remna_info is not None:
            state = remna_info.get("State") or {}
            running = bool(state.get("Running"))
            restarting = bool(state.get("Restarting"))
            age = self._container_age_sec(remna_info)

            if not running or restarting:
                reason = "контейнер остановлен" if not running else "контейнер в цикле перезапуска"
                if self._guard_action(f"restart:{self.remna_container}", "containers", self.remna_container):
                    r = self.sys.run(["docker", "restart", "--time", "5", self.remna_container], timeout=30, mutating=True)
                    if r.rc == 0:
                        self._reset_streak("remnanode")
                        self._apply_remna_priority_after_restart()
                        self._add_event("containers", "fixed", f"Перезапущен {self.remna_container} ({reason})")
                    else:
                        self._add_event(
                            "containers",
                            "critical",
                            f"Не удалось перезапустить {self.remna_container} ({reason}): {r.stderr.strip()[:160]}",
                        )
            elif age < self.container_grace_sec:
                # Freshly started (e.g. by user or kto-node-watchdog): give it grace time.
                self._reset_streak("remnanode")
            else:
                core_alive = any(
                    p["comm"] in VPN_CORE_PROCS and "/tmp/" not in (p.get("cmdline") or "") for p in procs
                )
                problems: List[str] = []
                if not core_alive:
                    problems.append("нет процесса rw-core")
                if ss_res.rc == 0:
                    if self.node_port not in tcp_ports:
                        problems.append(f"не слушает TCP :{self.node_port}")
                    has_vpn_port = (
                        443 in tcp_ports
                        or 443 in udp_ports
                        or any(proc_ports.get(name) for name in VPN_CORE_PROCS)
                    )
                    if not has_vpn_port:
                        problems.append("нет слушающего VPN-порта (:443 / rw-core)")

                if problems:
                    streak = self._bump_streak("remnanode")
                    if streak >= self.streak_threshold:
                        reason = ", ".join(problems)
                        if self._guard_action(f"restart:{self.remna_container}", "containers", self.remna_container):
                            r = self.sys.run(
                                ["docker", "restart", "--time", "5", self.remna_container],
                                timeout=30,
                                mutating=True,
                            )
                            self._reset_streak("remnanode")
                            if r.rc == 0:
                                self._apply_remna_priority_after_restart()
                                self._add_event(
                                    "containers",
                                    "fixed",
                                    f"Перезапущен зависший {self.remna_container} ({reason})",
                                )
                            else:
                                self._add_event(
                                    "containers",
                                    "critical",
                                    f"Не удалось перезапустить {self.remna_container} ({reason}): {r.stderr.strip()[:160]}",
                                )
                else:
                    self._reset_streak("remnanode")

        # --- Caddy SelfSteal container (optional — absent on Hysteria2-only nodes) ---
        caddy_info = self._inspect_container(self.caddy_container)
        if caddy_info is not None:
            state = caddy_info.get("State") or {}
            running = bool(state.get("Running"))
            restarting = bool(state.get("Restarting"))
            age = self._container_age_sec(caddy_info)

            if not running or restarting:
                reason = "контейнер остановлен" if not running else "контейнер в цикле перезапуска"
                if self._guard_action(f"restart:{self.caddy_container}", "containers", self.caddy_container):
                    r = self.sys.run(["docker", "restart", "--time", "5", self.caddy_container], timeout=25, mutating=True)
                    if r.rc == 0:
                        self._reset_streak("caddy")
                        self._add_event("containers", "fixed", f"Перезапущен {self.caddy_container} ({reason})")
                    else:
                        self._add_event(
                            "containers",
                            "critical",
                            f"Не удалось перезапустить {self.caddy_container} ({reason}): {r.stderr.strip()[:160]}",
                        )
            elif age < self.container_grace_sec:
                self._reset_streak("caddy")
            else:
                caddy_listening = (
                    ss_res.rc != 0
                    or bool(proc_ports.get("caddy"))
                    or (9443 in tcp_ports)
                    or (80 in tcp_ports)
                )
                if not caddy_listening:
                    streak = self._bump_streak("caddy")
                    if streak >= self.streak_threshold:
                        if self._guard_action(f"restart:{self.caddy_container}", "containers", self.caddy_container):
                            r = self.sys.run(
                                ["docker", "restart", "--time", "5", self.caddy_container],
                                timeout=25,
                                mutating=True,
                            )
                            self._reset_streak("caddy")
                            if r.rc == 0:
                                self._add_event(
                                    "containers",
                                    "fixed",
                                    f"Перезапущен {self.caddy_container} (перестал слушать порты)",
                                )
                            else:
                                self._add_event(
                                    "containers",
                                    "critical",
                                    f"Не удалось перезапустить {self.caddy_container}: {r.stderr.strip()[:160]}",
                                )
                else:
                    self._reset_streak("caddy")

    def _apply_remna_priority_after_restart(self) -> None:
        if self.sys.path_is_executable(self.remna_priority_script):
            self.sys.run([self.remna_priority_script], timeout=10, mutating=True)

    # ------------------------------------------------------------------
    # 3. Network, nftables, torrent-guard, qdisc, process priority
    # ------------------------------------------------------------------
    def check_network_and_security(self, procs: List[Dict[str, Any]]) -> None:
        # 3a. Loopback NOTRACK nft table
        if self.sys.which("nft") and self.sys.path_exists(self.lo_notrack_nft):
            chk = self.sys.run(["nft", "list", "table", "inet", "kto_lo_notrack"], timeout=5)
            if chk.rc != 0:
                if self._guard_action("fix:lo_notrack", "network", "nft kto_lo_notrack"):
                    self.sys.run(["nft", "add", "table", "inet", "kto_lo_notrack"], timeout=5, mutating=True)
                    r = self.sys.run(["nft", "-f", self.lo_notrack_nft], timeout=10, mutating=True)
                    if r.rc != 0 and self.sys.path_is_executable(self.nic_tune_script):
                        r = self.sys.run([self.nic_tune_script], timeout=20, mutating=True)
                    if r.rc == 0:
                        self._add_event("network", "fixed", "Восстановлена таблица nftables inet kto_lo_notrack")
                    else:
                        self._add_event(
                            "network",
                            "critical",
                            f"Не удалось восстановить nft inet kto_lo_notrack: {r.stderr.strip()[:160]}",
                        )

        # 3b. Antiscanner nft table
        if self.sys.which("nft") and self._systemd_is_enabled("kto-antiscanner-nft.service"):
            chk = self.sys.run(["nft", "list", "table", "inet", "kto_antiscanner"], timeout=5)
            if chk.rc != 0:
                if self._guard_action("fix:antiscanner_nft", "network", "kto-antiscanner-nft"):
                    r = self.sys.run(["systemctl", "start", "kto-antiscanner-nft.service"], timeout=25, mutating=True)
                    if r.rc == 0:
                        self._add_event("network", "fixed", "Восстановлена таблица nftables inet kto_antiscanner")
                    else:
                        self._add_event(
                            "network",
                            "critical",
                            f"Не удалось запустить kto-antiscanner-nft.service: {r.stderr.strip()[:160]}",
                        )

        # 3c. Torrent guard
        if self._systemd_is_enabled("kto-torrent-guard.service") and not self._systemd_is_active(
            "kto-torrent-guard.service"
        ):
            if self._guard_action("restart:kto-torrent-guard", "security", "kto-torrent-guard.service"):
                r = self.sys.run(["systemctl", "restart", "kto-torrent-guard.service"], timeout=20, mutating=True)
                if r.rc == 0:
                    self._add_event("security", "fixed", "Перезапущен kto-torrent-guard.service")
                else:
                    self._add_event(
                        "security",
                        "critical",
                        f"Не удалось перезапустить kto-torrent-guard.service: {r.stderr.strip()[:160]}",
                    )

        # 3d. Default NIC root qdisc (strictly preserves htb shaper, fq, mq+fq)
        if self.sys.which("ip") and self.sys.which("tc"):
            rt = self.sys.run(["ip", "-4", "route", "show", "default"], timeout=5)
            iface = parse_default_iface(rt.stdout)
            if iface:
                tc = self.sys.run(["tc", "qdisc", "show", "dev", iface], timeout=5)
                root_q, leaf_qs = parse_tc_root_qdisc(tc.stdout)
                needs_fix = False
                if root_q in RESET_QDISCS:
                    needs_fix = True
                elif root_q == "mq" and leaf_qs and all(q in RESET_QDISCS for q in leaf_qs):
                    needs_fix = True
                # Never overwrite htb / fq / cake / noqueue
                if root_q in SAFE_ROOT_QDISCS:
                    needs_fix = False

                if needs_fix:
                    if self._guard_action(f"fix:qdisc:{iface}", "network", f"qdisc {iface}"):
                        if self.sys.path_is_executable(self.nic_tune_script):
                            r = self.sys.run([self.nic_tune_script], timeout=25, mutating=True)
                        else:
                            r = self.sys.run(
                                ["tc", "qdisc", "replace", "dev", iface, "root", "fq"],
                                timeout=10,
                                mutating=True,
                            )
                        if r.rc == 0:
                            self._add_event(
                                "network",
                                "fixed",
                                f"Восстановлен qdisc fq на {iface} (был сброшен в {root_q})",
                            )
                        else:
                            self._add_event(
                                "network",
                                "critical",
                                f"Не удалось восстановить qdisc на {iface}: {r.stderr.strip()[:160]}",
                            )

        # 3e. CPU priority nice -5 for rw-core & haproxy (quiet local info log, no TG noise)
        reniced = self._renice_matching_procs(procs, ("rw-core", "haproxy"), target_nice=-5)
        if reniced > 0:
            self._add_event(
                "priority",
                "info",
                f"Восстановлен приоритет nice -5 для {reniced} процесс(ов) rw-core/haproxy",
                notify=False,
            )

    # ------------------------------------------------------------------
    # 4. Disk pressure guard (safe cleanup only)
    # ------------------------------------------------------------------
    def check_disk_pressure(self) -> None:
        pct_before, _, _ = self.sys.disk_usage_pct("/")
        if pct_before < self.disk_warn_pct:
            return

        actions_done: List[str] = []
        if self._can_act("fix:disk_cleanup")[0]:
            self._record_action("fix:disk_cleanup")
            if self.sys.which("journalctl"):
                r = self.sys.run(["journalctl", "--vacuum-size=128M"], timeout=20, mutating=True)
                if r.rc == 0:
                    actions_done.append("journald->128M")
            if self.sys.which("apt-get"):
                r = self.sys.run(["apt-get", "clean"], timeout=20, mutating=True)
                if r.rc == 0:
                    actions_done.append("apt-clean")

            max_bytes = DEFAULT_LOG_TRUNCATE_MB * 1024 * 1024
            keep_bytes = DEFAULT_LOG_KEEP_KB * 1024
            freed_logs = 0
            for log_file in (
                "/var/log/kto-tune.log",
                "/var/log/antiscanner_update.log",
                str(self.log_path),
            ):
                freed_logs += self.sys.truncate_log(log_file, max_bytes, keep_bytes)
            if freed_logs > 0:
                actions_done.append(f"logs-{freed_logs // (1024 * 1024)}MB")

            if self.sys.which("docker"):
                r = self.sys.run(["docker", "builder", "prune", "-af"], timeout=30, mutating=True)
                if r.rc == 0:
                    actions_done.append("docker-builder-prune")

        pct_after, _, _ = self.sys.disk_usage_pct("/")
        detail = ", ".join(actions_done) if actions_done else "очистка на cooldown"
        if pct_after >= self.disk_crit_pct:
            self._add_event(
                "disk",
                "critical",
                f"Диск / заполнен критически: {pct_before:.1f}% -> {pct_after:.1f}% ({detail}) — нужна ручная проверка",
                alert_key="disk:crit",
            )
        elif actions_done:
            self._add_event(
                "disk",
                "fixed",
                f"Безопасная очистка диска /: {pct_before:.1f}% -> {pct_after:.1f}% ({detail})",
                alert_key="disk:cleaned",
            )

    # ------------------------------------------------------------------
    # 5. Zombie update-antiscanner.sh guard
    # ------------------------------------------------------------------
    def check_zombie_antiscanner(self, procs: List[Dict[str, Any]]) -> None:
        zombies = [
            p
            for p in procs
            if "update-antiscanner.sh" in (p.get("cmdline") or "")
            and float(p.get("age_sec", 0.0)) >= float(self.zombie_antiscanner_sec)
        ]
        if not zombies:
            return
        if not self._guard_action("fix:zombie_antiscanner", "antiscanner", "zombie update-antiscanner.sh"):
            return

        killed_pids: List[str] = []
        for p in zombies:
            pid = int(p["pid"])
            self.sys.kill_pid(pid, signal.SIGTERM)
            killed_pids.append(f"{pid}({int(p['age_sec'] // 60)}m)")
        self.sys.sleep(2.0)
        sigkill = getattr(signal, "SIGKILL", 9)
        for p in zombies:
            pid = int(p["pid"])
            if self.sys.pid_exists(pid):
                self.sys.kill_pid(pid, sigkill)

        if self._systemd_load_state("antiscanner-update.service") not in ("", "not-found", "masked"):
            self.sys.run(["systemctl", "restart", "antiscanner-update.service"], timeout=25, mutating=True)

        self._add_event(
            "antiscanner",
            "fixed",
            f"Снят зависший update-antiscanner.sh (PID: {', '.join(killed_pids)}) и перезапущено обновление",
        )

    # ------------------------------------------------------------------
    # 6. HAProxy & Fastpath guard (whitelist bridges + CH-New)
    # ------------------------------------------------------------------
    def check_haproxy_bridge(self) -> None:
        if not self._systemd_is_enabled("haproxy.service"):
            return
        cfg_text = self.sys.read_text(self.haproxy_cfg)
        bind_ports, backend_ips = parse_haproxy_binds_and_backends(cfg_text)

        active = self._systemd_is_active("haproxy.service")
        missing_ports: List[int] = []
        if active and bind_ports and self.sys.which("ss"):
            ss_res = self.sys.run(["ss", "-H", "-tln"], timeout=8)
            if ss_res.rc == 0:
                tcp_ports, _, _ = parse_ss_listening_ports(ss_res.stdout)
                missing_ports = sorted(p for p in bind_ports if p not in tcp_ports)

        need_restart = False
        reason = ""
        if not active:
            need_restart = True
            reason = "haproxy.service неактивен"
        elif missing_ports:
            streak = self._bump_streak("haproxy_ports")
            if streak >= self.streak_threshold:
                need_restart = True
                reason = f"не слушает порты {','.join(str(p) for p in missing_ports[:6])}"
        else:
            self._reset_streak("haproxy_ports")

        if need_restart:
            if self._guard_action("restart:haproxy", "haproxy", "haproxy.service"):
                val = self.sys.run(["haproxy", "-c", "-f", self.haproxy_cfg], timeout=10)
                if val.rc == 0:
                    r = self.sys.run(["systemctl", "restart", "haproxy.service"], timeout=20, mutating=True)
                    self._reset_streak("haproxy_ports")
                    if r.rc == 0:
                        self._add_event("haproxy", "fixed", f"Перезапущен haproxy.service ({reason})")
                    else:
                        self._add_event(
                            "haproxy",
                            "critical",
                            f"Не удалось перезапустить haproxy.service ({reason}): {r.stderr.strip()[:160]}",
                        )
                elif self.sys.path_is_executable(self.haproxy_guard_script):
                    r = self.sys.run([self.haproxy_guard_script, "repair"], timeout=30, mutating=True)
                    if r.rc == 0:
                        self._add_event(
                            "haproxy",
                            "fixed",
                            f"Конфиг HAProxy был повреждён ({reason}) — восстановлен через kto-haproxy-guard",
                        )
                    else:
                        self._add_event(
                            "haproxy",
                            "critical",
                            f"Конфиг HAProxy невалиден и kto-haproxy-guard не смог починить: {val.stderr.strip()[:160]}",
                        )
                else:
                    self._add_event(
                        "haproxy",
                        "critical",
                        f"Конфиг HAProxy невалиден ({reason}): {val.stderr.strip()[:160]}",
                    )

        # Fastpath drift check (KTO_RAW_OUT must cover all current backend IPv4s)
        if (
            backend_ips
            and self._systemd_is_enabled("kto-haproxy-fastpath.service")
            and self.sys.path_is_executable(self.haproxy_fastpath_script)
            and self.sys.which("iptables")
        ):
            raw_res = self.sys.run(["iptables", "-t", "raw", "-S", "KTO_RAW_OUT"], timeout=8)
            chain_ok, covered_ips = parse_kto_raw_out_ips(raw_res.stdout) if raw_res.rc == 0 else (False, set())
            missing_ips = sorted(backend_ips - covered_ips)
            if (not chain_ok) or missing_ips:
                if self._guard_action("fix:haproxy_fastpath", "haproxy", "kto-haproxy-fastpath"):
                    r = self.sys.run([self.haproxy_fastpath_script, "apply"], timeout=20, mutating=True)
                    if r.rc == 0:
                        why = "цепочка KTO_RAW_OUT отсутствовала" if not chain_ok else f"отсутствовали бэкенды {', '.join(missing_ips[:5])}"
                        self._add_event("haproxy", "fixed", f"Пересобран HAProxy fastpath (NOTRACK): {why}")
                    else:
                        self._add_event(
                            "haproxy",
                            "critical",
                            f"Не удалось пересобрать HAProxy fastpath: {r.stderr.strip()[:160]}",
                        )

    # ------------------------------------------------------------------
    # 7. Conntrack saturation & failed systemd units
    # ------------------------------------------------------------------
    def check_conntrack_and_failed_units(self) -> None:
        # 7a. Conntrack
        proc_base = self.sys.proc_dir.as_posix().rstrip("/")
        ct_count_s = self.sys.read_text(f"{proc_base}/sys/net/netfilter/nf_conntrack_count").strip()
        ct_max_s = self.sys.read_text(f"{proc_base}/sys/net/netfilter/nf_conntrack_max").strip()
        if ct_count_s.isdigit() and ct_max_s.isdigit() and int(ct_max_s) > 0:
            ct_count = int(ct_count_s)
            ct_max = int(ct_max_s)
            ct_pct = (ct_count * 100.0) / ct_max
            if ct_pct >= self.conntrack_warn_pct:
                ceiling = compute_safe_conntrack_ceiling(self.sys.ram_total_mb())
                if ct_max < ceiling and self.sys.which("sysctl") and self._can_act("fix:conntrack_bump")[0]:
                    self._record_action("fix:conntrack_bump")
                    new_max = min(ceiling, max(ct_max + 65536, int(ct_max * 1.5)))
                    r = self.sys.run(
                        ["sysctl", "-w", f"net.netfilter.nf_conntrack_max={new_max}"],
                        timeout=8,
                        mutating=True,
                    )
                    if r.rc == 0:
                        self._add_event(
                            "conntrack",
                            "fixed",
                            f"Conntrack {ct_count}/{ct_max} ({ct_pct:.0f}%) — лимит поднят на лету до {new_max}",
                            alert_key="conntrack:bump",
                        )
                    else:
                        self._add_event(
                            "conntrack",
                            "critical",
                            f"Conntrack почти заполнен: {ct_count}/{ct_max} ({ct_pct:.0f}%), sysctl не удался",
                            alert_key="conntrack:crit",
                        )
                else:
                    self._add_event(
                        "conntrack",
                        "critical",
                        f"Conntrack почти заполнен: {ct_count}/{ct_max} ({ct_pct:.0f}%), потолок {ceiling}",
                        alert_key="conntrack:crit",
                    )

        # 7b. Failed systemd units & stuck elapsed timers
        if not self.sys.which("systemctl"):
            return

        for tmr in KTO_WATCHED_TIMERS:
            if not self._systemd_is_enabled(tmr):
                continue
            st = self.sys.run(["systemctl", "show", tmr, "-p", "SubState", "--value"], timeout=5)
            if st.rc == 0 and st.stdout.strip() == "elapsed":
                if self._guard_action(f"restart:{tmr}", "systemd", tmr):
                    r = self.sys.run(["systemctl", "restart", tmr], timeout=15, mutating=True)
                    if r.rc == 0:
                        self._add_event("systemd", "fixed", f"Реанимирован залипший таймер {tmr} (был active/elapsed)")
                    else:
                        self._add_event("systemd", "warn", f"Таймер {tmr} залип в elapsed и не перезапустился")

        res = self.sys.run(["systemctl", "--failed", "--no-legend", "--plain"], timeout=8)
        if res.rc != 0:
            return
        failed_units = [u for u in parse_failed_units(res.stdout) if u not in self.ignore_failed_units]
        if not failed_units:
            return

        unresolved: List[str] = []
        for unit in failed_units:
            if unit == "fwupd-refresh.service" and self._systemd_load_state("fwupd.service") == "masked":
                for u in ("fwupd-refresh.timer", "fwupd-refresh.service"):
                    self.sys.run(["systemctl", "stop", u], timeout=8, mutating=True)
                    self.sys.run(["systemctl", "disable", u], timeout=8, mutating=True)
                    self.sys.run(["systemctl", "mask", u], timeout=8, mutating=True)
                self.sys.run(["systemctl", "reset-failed", "fwupd-refresh.service"], timeout=8, mutating=True)
                self._add_event(
                    "systemd",
                    "info",
                    "Замаскирован fwupd-refresh.{timer,service} (fwupd уже masked) и сброшен failed",
                    notify=False,
                )
                continue

            if unit in BENIGN_ONLINE_WAIT_UNITS:
                has_default_route = True
                if self.sys.which("ip"):
                    rt = self.sys.run(["ip", "-4", "route", "show", "default"], timeout=5)
                    has_default_route = rt.rc == 0 and bool(parse_default_iface(rt.stdout))
                if has_default_route:
                    self.sys.run(["systemctl", "reset-failed", unit], timeout=8, mutating=True)
                    self._add_event(
                        "systemd",
                        "info",
                        f"Сброшен безобидный таймаут {unit} (сеть и default route активны)",
                        notify=False,
                    )
                    continue

            if unit in KTO_RECOVERABLE_ONESHOT_UNITS:
                if self._guard_action(f"retry:{unit}", "systemd", unit):
                    r = self.sys.run(["systemctl", "start", unit], timeout=25, mutating=True)
                    if r.rc == 0:
                        self._add_event("systemd", "fixed", f"Восстановлен упавший юнит {unit}")
                    else:
                        unresolved.append(unit)
                else:
                    unresolved.append(unit)
                continue

            unresolved.append(unit)

        if unresolved:
            units_str = ", ".join(sorted(unresolved))
            self._add_event(
                "systemd",
                "warn",
                f"Обнаружены упавшие systemd-юниты: {units_str}",
                alert_key=f"failed_units:{units_str}",
            )
        else:
            sent = self.state.get("alert_sent_at")
            if isinstance(sent, dict):
                for k in [key for key in sent if key.startswith("failed_units:")]:
                    del sent[k]

    # ------------------------------------------------------------------
    # Notifications & orchestration
    # ------------------------------------------------------------------
    def _cooldown_for_severity(self, severity: str) -> int:
        if severity == "warn":
            return self.warn_cooldown_sec
        if severity == "critical":
            return self.crit_cooldown_sec
        return self.alert_cooldown_sec

    def _should_notify(self, key: str, severity: str = "fixed") -> bool:
        now = self.sys.now()
        sent = self.state.setdefault("alert_sent_at", {})
        last_ts = float(sent.get(key, 0.0))
        cooldown = self._cooldown_for_severity(severity)
        if (now - last_ts) < cooldown:
            return False
        sent[key] = now
        return True

    def _format_cooldown_label(self, sec: int) -> str:
        if sec >= 3600 and sec % 3600 == 0:
            return f"{sec // 3600} ч"
        return f"{max(1, sec // 60)} мин"

    def _format_local_time(self) -> str:
        tz = datetime.timezone(datetime.timedelta(hours=self.tg_tz_offset_hours))
        dt = datetime.datetime.fromtimestamp(self.sys.now(), tz=tz)
        tz_label = "МСК" if self.tg_tz_offset_hours == 3 else f"UTC{self.tg_tz_offset_hours:+d}"
        return f"{dt.strftime('%H:%M:%S')} {tz_label}"

    def _format_role_label(self) -> str:
        if self.machine_mode == "whitelist":
            return "Мост HAProxy"
        if self.machine_mode == "panel":
            return "Панель"
        if self.node_profile:
            return f"Нода VPN ({self.node_profile})"
        return "Нода VPN"

    def _build_telegram_alert(self, events: Sequence[Event]) -> str:
        prem = self.tg_premium_emoji
        has_crit = any(ev.severity == "critical" for ev in events)
        has_warn = any(ev.severity == "warn" for ev in events)
        if has_crit:
            header = f"{tg_em('siren', prem)} <b>SelfHeal · Критический алерт</b>  #selfheal_crit"
            footer = f"<i>{tg_em('fire', prem)} Требуется ручная проверка · anti-flap защищает от цикла рестартов</i>"
        elif has_warn:
            header = f"{tg_em('warn', prem)} <b>SelfHeal · Предупреждение</b>  #selfheal_warn"
            footer = f"<i>{tg_em('bolt', prem)} Проверь ноду при возможности · повтор через {self._format_cooldown_label(self.warn_cooldown_sec)}</i>"
        else:
            header = f"{tg_em('wrench', prem)} <b>SelfHeal · Автофикс</b>  #selfheal_fix"
            footer = f"<i>{tg_em('shield', prem)} Автоматика отработала штатно · вмешательство не требуется</i>"

        node_html = enhance_node_name_html(self.node_name, prem)
        ip_part = f" · <code>{html_escape(self.node_ip)}</code>" if self.node_ip else ""
        role_html = html_escape(self._format_role_label())
        time_html = html_escape(self._format_local_time())

        sev_icon = {
            "fixed": tg_em("ok", prem),
            "critical": tg_em("red_dot", prem),
            "warn": tg_em("warn", prem),
            "info": tg_em("info", prem),
        }

        block_lines: List[str] = []
        for idx, ev in enumerate(events):
            cat_em_key, cat_title = CHECK_META.get(ev.check, ("gear", ev.check))
            s_ic = sev_icon.get(ev.severity, "•")
            c_ic = tg_em(cat_em_key, prem)
            if idx > 0:
                block_lines.append("")
            block_lines.append(f"{s_ic} {c_ic} <b>{html_escape(cat_title)}</b>")
            block_lines.append(f"└ {format_event_summary_html(ev.summary)}")

        blockquote = "<blockquote>" + "\n".join(block_lines) + "</blockquote>"
        lines = [
            header,
            "",
            f"{tg_em('server', prem)} <b>Сервер:</b> <b>{node_html}</b>{ip_part}",
            f"{tg_em('gear', prem)} <b>Роль:</b> <code>{role_html}</code>  ·  {tg_em('clock', prem)} <code>{time_html}</code>",
            "",
            blockquote,
            "",
            footer,
        ]
        return "\n".join(lines)

    def _flush_telegram(self) -> None:
        if not (self.tg_bot_token and self.tg_chat_id):
            return
        to_send: List[Event] = []
        for ev in self.events:
            if not ev.notify:
                continue
            key = ev.alert_key or f"{ev.check}:{ev.severity}"
            if self._should_notify(key, ev.severity):
                to_send.append(ev)
        if not to_send:
            return

        msg = self._build_telegram_alert(to_send)
        ok, detail = self.sys.send_telegram(self.tg_bot_token, self.tg_chat_id, msg)
        if not ok:
            self._log("WARN", f"telegram send failed: {detail}")

    def run_all(self) -> List[Event]:
        procs = self.sys.scan_processes()
        self.check_clock_drift()
        self.check_zombie_antiscanner(procs)
        self.check_containers_and_ports(procs)
        self.check_network_and_security(procs)
        self.check_haproxy_bridge()
        self.check_disk_pressure()
        self.check_conntrack_and_failed_units()

        self._flush_telegram()

        now_ts = int(self.sys.now())
        self.state["build"] = SELFHEAL_BUILD
        self.state["last_run_ts"] = now_ts
        self.state["last_ok"] = not any(ev.severity == "critical" for ev in self.events)
        recent = list(self.state.get("recent_events") or [])
        for ev in self.events:
            recent.append({"ts": now_ts, "check": ev.check, "severity": ev.severity, "summary": ev.summary})
        self.state["recent_events"] = recent[-25:]
        self._save_state()
        return self.events

    def send_test_alert(self) -> Tuple[bool, str]:
        if not (self.tg_bot_token and self.tg_chat_id):
            return False, "TG_BOT_TOKEN or TG_CHAT_ID not configured"
        prem = self.tg_premium_emoji
        node_html = enhance_node_name_html(self.node_name, prem)
        ip_part = f" · <code>{html_escape(self.node_ip)}</code>" if self.node_ip else ""
        role_html = html_escape(self._format_role_label())
        time_html = html_escape(self._format_local_time())
        msg = "\n".join(
            [
                f"{tg_em('shield', prem)} <b>SelfHeal · Диагностика связи</b>  #selfheal_ok",
                "",
                f"{tg_em('server', prem)} <b>Сервер:</b> <b>{node_html}</b>{ip_part}",
                f"{tg_em('gear', prem)} <b>Роль:</b> <code>{role_html}</code>  ·  {tg_em('clock', prem)} <code>{time_html}</code>",
                "",
                "<blockquote>"
                f"{tg_em('green_dot', prem)} <b>Статус:</b> активен (<code>{SELFHEAL_BUILD}</code>)\n"
                f"{tg_em('refresh', prem)} <b>Интервал:</b> каждые <code>2 мин</code>\n"
                f"{tg_em('fire', prem)} <b>Anti-flap:</b> макс. <code>{self.max_actions}</code> рестарта / <code>{self.action_window_sec // 60} мин</code>\n"
                f"{tg_em('lock', prem)} <b>Защита:</b> SSH и ребут хоста заблокированы на уровне кода"
                "</blockquote>",
                "",
                f"<i>{tg_em('sparkles', prem)} Уведомления настроены · канал готов к работе</i>",
            ]
        )
        return self.sys.send_telegram(self.tg_bot_token, self.tg_chat_id, msg)


def load_merged_config(
    conf_path: str = DEFAULT_CONF_PATH,
    kto_cfg_path: str = DEFAULT_KTO_CFG_PATH,
    watchdog_conf_path: str = DEFAULT_WATCHDOG_CONF_PATH,
) -> Dict[str, str]:
    merged: Dict[str, str] = {}
    for src in (kto_cfg_path, watchdog_conf_path, conf_path):
        for k, v in parse_kv_file(src).items():
            if v != "" or k not in merged:
                merged[k] = v
    return merged


def cmd_status(state_path: str, conf: Dict[str, str]) -> int:
    p = Path(state_path)
    print(f"kto-selfheal {SELFHEAL_BUILD}")
    print(f"  node      : {conf.get('NODE_NAME') or socket.gethostname()} ({conf.get('NODE_IP') or 'auto'})")
    print(f"  mode      : {conf.get('MACHINE_MODE') or 'node'}")
    tg_ok = bool((conf.get("TG_BOT_TOKEN") or "").strip() and (conf.get("TG_CHAT_ID") or "").strip())
    print(f"  telegram  : {'configured' if tg_ok else 'disabled (local log only)'}")
    if not p.is_file():
        print("  state     : no runs recorded yet")
        return 0
    try:
        st = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        print("  state     : unreadable")
        return 1
    last_ts = int(st.get("last_run_ts") or 0)
    last_str = (
        datetime.datetime.fromtimestamp(last_ts, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
        if last_ts
        else "never"
    )
    print(f"  last_run  : {last_str} ({'OK' if st.get('last_ok', True) else 'CRITICAL'})")
    streaks = st.get("fail_streaks") or {}
    if streaks:
        print(f"  streaks   : {streaks}")
    recent = st.get("recent_events") or []
    if recent:
        print("  recent    :")
        for item in recent[-5:]:
            ts_s = datetime.datetime.fromtimestamp(int(item["ts"]), tz=datetime.timezone.utc).strftime("%m-%d %H:%M")
            print(f"    [{ts_s}] {item['severity'].upper()} {item['check']}: {item['summary']}")
    else:
        print("  recent    : clean (no incidents)")
    return 0


def acquire_lock(lock_path: str):
    if fcntl is None:
        return None
    p = Path(lock_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fh = p.open("w", encoding="utf-8")
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        fh.close()
        return None
    return fh


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="kto-selfheal fleet watchdog")
    parser.add_argument("action", nargs="?", default="run", choices=["run", "status", "test-alert"])
    parser.add_argument("--dry-run", action="store_true", help="Inspect without mutating state or running fixes")
    parser.add_argument("--config", default=DEFAULT_CONF_PATH, help="Path to kto-selfheal.conf")
    parser.add_argument("--state", default=DEFAULT_STATE_PATH, help="Path to state.json")
    parser.add_argument("--log", default=DEFAULT_LOG_PATH, help="Path to log file")
    parser.add_argument("--lock", default=DEFAULT_LOCK_PATH, help="Path to flock file")
    args = parser.parse_args(list(argv) if argv is not None else None)

    conf = load_merged_config(conf_path=args.config)
    if args.action == "status":
        return cmd_status(args.state, conf)

    adapter = SystemAdapter(dry_run=args.dry_run)
    engine = SelfHealEngine(conf, adapter, state_path=args.state, log_path=args.log)

    if args.action == "test-alert":
        ok, detail = engine.send_test_alert()
        print(f"test-alert: {'OK' if ok else 'FAIL'} ({detail})")
        return 0 if ok else 1

    lock_fh = None
    if not args.dry_run and fcntl is not None:
        try:
            lock_fh = acquire_lock(args.lock)
            if lock_fh is None:
                return 0
        except OSError:
            lock_fh = None

    try:
        events = engine.run_all()
        if args.dry_run and not events:
            print("kto-selfheal: OK (no issues detected)")
        return 0
    finally:
        if lock_fh is not None and fcntl is not None:
            try:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
                lock_fh.close()
            except OSError:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
