import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple


ROOT = Path(__file__).resolve().parents[1]
KTO = (ROOT / "kto.sh").read_text(encoding="utf-8")
SELFHEAL_PATH = ROOT / "scripts" / "kto-selfheal.py"
SELFHEAL_SRC = SELFHEAL_PATH.read_text(encoding="utf-8")

COMPANION_BUILDS = (
    ("scripts/kto-additional-ips.sh", 'ADDITIONAL_IP_BUILD="v371"'),
    ("scripts/kto-bypass-node.sh", 'BYPASS_NODE_BUILD="v371"'),
    ("scripts/kto-dpi-preflight.py", 'DPI_PREFLIGHT_BUILD = "v371"'),
    ("scripts/kto-haproxy-bandwidth.sh", 'HAPROXY_BANDWIDTH_BUILD="v371"'),
    ("scripts/kto-haproxy-guard.sh", 'HAPROXY_GUARD_BUILD="v371"'),
    ("scripts/kto-mobile443.sh", 'MOBILE443_BUILD="v371"'),
    ("scripts/kto-remnawave-egress.sh", 'REMNA_EGRESS_BUILD="v371"'),
    ("scripts/kto-return-root.py", 'RETURN_ROOT_BUILD = "v371"'),
    ("scripts/kto-selfheal.py", 'SELFHEAL_BUILD = "v371"'),
    ("scripts/kto-ssh-port-key.py", 'SSH_PORT_KEY_BUILD = "v371"'),
    ("scripts/kto-stats-collector.py", 'COLLECTOR_BUILD = "v371"'),
    ("scripts/kto-stats-push.sh", 'PUSH_BUILD="v371"'),
)

BASH = next(
    (
        str(path)
        for path in (
            Path(shutil.which("bash") or "missing-bash"),
            Path(r"C:\Program Files\Git\bin\bash.exe"),
        )
        if path.is_file()
    ),
    None,
)


def load_selfheal_module():
    spec = importlib.util.spec_from_file_location("kto_selfheal", SELFHEAL_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["kto_selfheal"] = mod
    spec.loader.exec_module(mod)
    return mod


sh = load_selfheal_module()


def function_body(text: str, name: str) -> str:
    lines = text.splitlines(keepends=True)
    header = f"{name}() {{"
    start = next(i for i, ln in enumerate(lines) if ln.rstrip("\n") == header)
    heredoc_end = None
    for i in range(start + 1, len(lines)):
        ln = lines[i].rstrip("\n")
        if heredoc_end is not None:
            if ln == heredoc_end:
                heredoc_end = None
            continue
        m = re.search(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?\s*$", ln)
        if m:
            heredoc_end = m.group(1)
            continue
        if ln == "}":
            return "".join(lines[start : i + 1])
    raise ValueError(f"Unterminated function {name}")


def run_kto_bash(snippet: str, timeout: int = 30) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["KTO_TEST_PYTHON"] = sys.executable.replace("\\", "/")
    env["PYTHONUTF8"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    script = "set -Eeuo pipefail\nsource <(sed '/^main /d' kto.sh)\n" + snippet + "\n"
    return subprocess.run(
        [BASH, "-lc", script],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
        check=False,
    )


class FakeSystem(sh.SystemAdapter):
    def __init__(self) -> None:
        super().__init__(dry_run=False, proc_dir="/fakeproc")
        self.clock: float = 1797850000.0
        self.bins: set[str] = {
            "chronyc",
            "docker",
            "ss",
            "nft",
            "systemctl",
            "ip",
            "tc",
            "renice",
            "journalctl",
            "apt-get",
            "haproxy",
            "iptables",
            "sysctl",
        }
        self.existing_paths: set[str] = set()
        self.exec_paths: set[str] = set()
        self.files: Dict[str, str] = {}
        self.procs: List[Dict[str, Any]] = []
        self.disk_pct_sequence: List[float] = [30.0]
        self.ram_mb: int = 4096
        self.cmd_handler = None
        self.commands: List[Tuple[Tuple[str, ...], bool]] = []
        self.killed: List[Tuple[int, int]] = []
        self.alive_pids: set[int] = set()
        self.truncated_bytes: int = 0
        self.tg_messages: List[Tuple[str, str, str]] = []

    def now(self) -> float:
        return self.clock

    def which(self, name: str) -> Optional[str]:
        return f"/usr/bin/{name}" if name in self.bins else None

    def path_exists(self, path: str) -> bool:
        return path in self.existing_paths or path in self.files

    def path_is_executable(self, path: str) -> bool:
        return path in self.exec_paths

    def read_text(self, path: str) -> str:
        return self.files.get(path, "")

    def disk_usage_pct(self, mount: str = "/") -> Tuple[float, int, int]:
        if len(self.disk_pct_sequence) > 1:
            pct = self.disk_pct_sequence.pop(0)
        else:
            pct = self.disk_pct_sequence[0]
        return pct, int(pct * 1024**3), 100 * 1024**3

    def ram_total_mb(self) -> int:
        return self.ram_mb

    def scan_processes(self) -> List[Dict[str, Any]]:
        return list(self.procs)

    def run(self, argv: Sequence[str], timeout: int = 20, mutating: bool = False):
        key = tuple(argv)
        self.commands.append((key, mutating))
        if self.cmd_handler is not None:
            res = self.cmd_handler(key)
            if res is not None:
                return res
        return sh.CmdResult(0, "", "")

    def kill_pid(self, pid: int, sig: int) -> bool:
        self.killed.append((pid, int(sig)))
        return True

    def pid_exists(self, pid: int) -> bool:
        return pid in self.alive_pids

    def sleep(self, sec: float) -> None:
        pass

    def truncate_log(self, path: str, max_bytes: int, keep_bytes: int) -> int:
        return self.truncated_bytes

    def send_telegram(self, token: str, chat_id: str, text: str, timeout: int = 8) -> Tuple[bool, str]:
        self.tg_messages.append((token, chat_id, text))
        return True, "ok"


class V371StaticTests(unittest.TestCase):
    def test_version_pinned_and_all_build_v371_markers_synced(self):
        self.assertIn('SCRIPT_VERSION="1.4.8.8"', KTO)
        self.assertIn('SCRIPT_BUILD="v371"', KTO)
        self.assertIn('KTO_HAPROXY_FIREWALL_BUILD="v371"', KTO)
        for rel, marker in COMPANION_BUILDS:
            text = (ROOT / rel).read_text(encoding="utf-8")
            self.assertIn(marker, text, f"Missing {marker} in {rel}")

    def test_v371_wiring_opt_selfheal_logrotate_bloat_and_cli(self):
        storage = function_body(KTO, "opt_storage_guard")
        self.assertIn("opt_selfheal || true", storage)
        self.assertIn("$KTO_SELFHEAL_LOG_FILE", storage)

        bloat = function_body(KTO, "opt_disable_bloat")
        self.assertIn("fwupd-refresh.timer", bloat)
        self.assertIn("fwupd-refresh.service", bloat)

        main_body = function_body(KTO, "main")
        self.assertIn("selfheal|self-heal|watchdog-heal)", main_body)
        self.assertIn("selfheal-status|self-heal-status)", main_body)
        self.assertIn("selfheal-run|self-heal-run)", main_body)

        # Safety invariants: never reboot host, never touch sshd/ssh
        self.assertNotIn("systemctl reboot", SELFHEAL_SRC)
        self.assertNotIn('"reboot"', SELFHEAL_SRC)
        self.assertNotIn("sshd_config", SELFHEAL_SRC)
        self.assertNotIn("restart\", \"ssh", SELFHEAL_SRC)


class V371SelfHealEngineTests(unittest.TestCase):
    def _make_engine(self, fake: FakeSystem, extra_cfg: Optional[Dict[str, str]] = None):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        cfg = {
            "NODE_NAME": "TestNode",
            "NODE_IP": "1.2.3.4",
            "MACHINE_MODE": "node",
            "TG_BOT_TOKEN": "tok123",
            "TG_CHAT_ID": "-100123",
        }
        if extra_cfg:
            cfg.update(extra_cfg)
        engine = sh.SelfHealEngine(
            cfg,
            fake,
            state_path=str(Path(td.name) / "state.json"),
            log_path=str(Path(td.name) / "selfheal.log"),
        )
        return engine, Path(td.name)

    def test_clock_drift_triggers_chronyc_burst_and_makestep(self):
        fake = FakeSystem()
        stepped = {"done": False}

        def handler(cmd):
            if cmd == ("systemctl", "is-enabled", "chrony.service"):
                return sh.CmdResult(0, "enabled\n", "")
            if cmd == ("systemctl", "is-active", "chrony.service"):
                return sh.CmdResult(0, "active\n", "")
            if cmd == ("chronyc", "tracking"):
                if not stepped["done"]:
                    return sh.CmdResult(
                        0,
                        "System time     : 95400.123456 seconds slow of NTP time\nLeap status     : Not synchronised\n",
                        "",
                    )
                return sh.CmdResult(
                    0,
                    "System time     : 0.000421 seconds fast of NTP time\nLeap status     : Normal\n",
                    "",
                )
            if cmd == ("chronyc", "makestep"):
                stepped["done"] = True
                return sh.CmdResult(0, "200 OK\n", "")
            return None

        fake.cmd_handler = handler
        engine, _ = self._make_engine(fake)
        engine.check_clock_drift()
        engine._flush_telegram()

        cmds = [c for c, _ in fake.commands]
        self.assertIn(("chronyc", "burst", "4/4"), cmds)
        self.assertIn(("chronyc", "makestep"), cmds)
        self.assertEqual(len(engine.events), 1)
        self.assertEqual(engine.events[0].severity, "fixed")
        self.assertEqual(len(fake.tg_messages), 1)
        self.assertIn("Автофикс", fake.tg_messages[0][2])

    def test_remnanode_grace_period_2_strike_streak_and_anti_flap_cap(self):
        fake = FakeSystem()
        fake.exec_paths.add(sh.DEFAULT_REMNA_PRIORITY_SCRIPT)

        # Case A: freshly started container (20s old) -> grace period, no restart
        started_recent = "2026-12-21T11:26:20.123456789Z"
        fake.clock = sh.parse_iso8601_utc("2026-12-21T11:26:40Z")

        state_obj = {"running": True, "started": started_recent}

        def handler(cmd):
            if cmd == ("docker", "inspect", "remnanode"):
                payload = [{"State": {"Running": state_obj["running"], "Restarting": False, "StartedAt": state_obj["started"]}}]
                return sh.CmdResult(0, json.dumps(payload), "")
            if cmd == ("docker", "inspect", "caddy-selfsteal"):
                return sh.CmdResult(1, "", "No such object")
            if cmd == ("ss", "-H", "-tulnp"):
                return sh.CmdResult(0, "", "")
            return None

        fake.cmd_handler = handler
        engine, tmpdir = self._make_engine(fake)
        engine.check_containers_and_ports([])
        self.assertFalse(any(c[0][:2] == ("docker", "restart") for c in fake.commands))

        # Case B: container running 5 minutes, rw-core missing -> streak 1 (no restart), streak 2 (restart + priority)
        state_obj["started"] = "2026-12-21T11:20:00Z"
        engine.check_containers_and_ports([])
        self.assertEqual(engine.state["fail_streaks"].get("remnanode"), 1)
        self.assertFalse(any(c[0][:2] == ("docker", "restart") for c in fake.commands))

        engine.check_containers_and_ports([])
        cmds = [c for c, _ in fake.commands]
        self.assertIn(("docker", "restart", "--time", "5", "remnanode"), cmds)
        self.assertIn((sh.DEFAULT_REMNA_PRIORITY_SCRIPT,), cmds)
        self.assertEqual(engine.events[-1].severity, "fixed")

        # Case C: stopped container 2nd restart allowed, 3rd within 15m blocked by anti-flap -> CRITICAL
        state_obj["running"] = False
        fake.commands.clear()
        engine.check_containers_and_ports([])
        self.assertIn(("docker", "restart", "--time", "5", "remnanode"), [c for c, _ in fake.commands])

        fake.commands.clear()
        engine.check_containers_and_ports([])
        self.assertNotIn(("docker", "restart", "--time", "5", "remnanode"), [c for c, _ in fake.commands])
        self.assertEqual(engine.events[-1].severity, "critical")
        self.assertIn("Лимит автофиксов", engine.events[-1].summary)

    def test_hysteria2_only_node_without_caddy_has_zero_false_positives(self):
        fake = FakeSystem()
        fake.clock = sh.parse_iso8601_utc("2026-12-21T12:00:00Z")
        fake.procs = [{"pid": 420, "comm": "rw-core", "cmdline": "/usr/local/bin/rw-core", "nice": -5, "age_sec": 5000}]

        def handler(cmd):
            if cmd == ("docker", "inspect", "remnanode"):
                payload = [{"State": {"Running": True, "Restarting": False, "StartedAt": "2026-12-21T10:00:00Z"}}]
                return sh.CmdResult(0, json.dumps(payload), "")
            if cmd == ("docker", "inspect", "caddy-selfsteal"):
                return sh.CmdResult(1, "", "Error: No such object: caddy-selfsteal")
            if cmd == ("ss", "-H", "-tulnp"):
                out = (
                    'tcp LISTEN 0 511 0.0.0.0:1488 0.0.0.0:* users:(("node",pid=100,fd=10))\n'
                    'udp UNCONN 0 0 *:443 *:* users:(("rw-core",pid=420,fd=12))\n'
                )
                return sh.CmdResult(0, out, "")
            return None

        fake.cmd_handler = handler
        engine, _ = self._make_engine(fake, {"NODE_PROFILE": "hysteria2"})
        engine.check_containers_and_ports(fake.procs)
        self.assertEqual(engine.events, [])
        self.assertFalse(any(m for _, m in fake.commands))

    def test_network_repairs_nft_qdisc_and_strictly_preserves_htb(self):
        fake = FakeSystem()
        fake.existing_paths.add(sh.DEFAULT_LO_NOTRACK_NFT)
        fake.exec_paths.add(sh.DEFAULT_NIC_TUNE_SCRIPT)
        fake.procs = [
            {"pid": 111, "comm": "rw-core", "cmdline": "/usr/local/bin/rw-core", "nice": 0, "age_sec": 300},
            {"pid": 222, "comm": "rw-core", "cmdline": "/tmp/rw-core-test", "nice": 0, "age_sec": 5},
        ]
        qdisc_out = {"val": "qdisc fq_codel 0: root refcnt 2 limit 10240p\n"}

        def handler(cmd):
            if cmd == ("nft", "list", "table", "inet", "kto_lo_notrack"):
                return sh.CmdResult(1, "", "No such file or directory")
            if cmd == ("systemctl", "is-enabled", "kto-antiscanner-nft.service"):
                return sh.CmdResult(0, "enabled\n", "")
            if cmd == ("nft", "list", "table", "inet", "kto_antiscanner"):
                return sh.CmdResult(1, "", "No such file or directory")
            if cmd == ("systemctl", "is-enabled", "kto-torrent-guard.service"):
                return sh.CmdResult(0, "disabled\n", "")
            if cmd == ("ip", "-4", "route", "show", "default"):
                return sh.CmdResult(0, "default via 1.2.3.1 dev ens3 proto static\n", "")
            if cmd == ("tc", "qdisc", "show", "dev", "ens3"):
                return sh.CmdResult(0, qdisc_out["val"], "")
            return None

        fake.cmd_handler = handler
        engine, _ = self._make_engine(fake)
        engine.check_network_and_security(fake.procs)
        cmds = [c for c, _ in fake.commands]

        self.assertIn(("nft", "add", "table", "inet", "kto_lo_notrack"), cmds)
        self.assertIn(("nft", "-f", sh.DEFAULT_LO_NOTRACK_NFT), cmds)
        self.assertIn(("systemctl", "start", "kto-antiscanner-nft.service"), cmds)
        self.assertIn((sh.DEFAULT_NIC_TUNE_SCRIPT,), cmds)
        self.assertIn(("renice", "-n", "-5", "-p", "111"), cmds)
        self.assertNotIn(("renice", "-n", "-5", "-p", "222"), cmds)

        # Now active HTB shaper -> must NOT run kto-nic-tune.sh or tc replace
        fake.commands.clear()
        qdisc_out["val"] = "qdisc htb 1: root refcnt 2 r2q 10 default 0x10\n"
        engine.check_network_and_security([])
        cmds2 = [c for c, _ in fake.commands]
        self.assertNotIn((sh.DEFAULT_NIC_TUNE_SCRIPT,), cmds2)
        self.assertFalse(any(c[0] == "tc" and "replace" in c for c in cmds2))

    def test_disk_pressure_safe_cleanup_and_critical_alert(self):
        fake = FakeSystem()
        fake.disk_pct_sequence = [88.5, 71.0]
        fake.truncated_bytes = 90 * 1024 * 1024
        engine, _ = self._make_engine(fake)
        engine.check_disk_pressure()

        cmds = [c for c, _ in fake.commands]
        self.assertIn(("journalctl", "--vacuum-size=128M"), cmds)
        self.assertIn(("apt-get", "clean"), cmds)
        self.assertIn(("docker", "builder", "prune", "-af"), cmds)
        self.assertEqual(engine.events[-1].severity, "fixed")
        self.assertIn("88.5% -> 71.0%", engine.events[-1].summary)

        # Still >= 90% after cleanup -> critical
        fake.disk_pct_sequence = [93.0, 91.5]
        engine.check_disk_pressure()
        self.assertEqual(engine.events[-1].severity, "critical")

    def test_zombie_antiscanner_killed_and_short_run_preserved(self):
        fake = FakeSystem()
        fake.alive_pids = {555}
        fake.procs = [
            {"pid": 555, "comm": "bash", "cmdline": "/bin/bash /usr/local/bin/update-antiscanner.sh", "nice": 0, "age_sec": 3600},
            {"pid": 666, "comm": "bash", "cmdline": "/bin/bash /usr/local/bin/update-antiscanner.sh", "nice": 0, "age_sec": 120},
        ]

        def handler(cmd):
            if cmd == ("systemctl", "show", "antiscanner-update.service", "-p", "LoadState", "--value"):
                return sh.CmdResult(0, "loaded\n", "")
            return None

        fake.cmd_handler = handler
        engine, _ = self._make_engine(fake)
        engine.check_zombie_antiscanner(fake.procs)

        killed_pids = [pid for pid, _ in fake.killed]
        self.assertIn(555, killed_pids)
        self.assertNotIn(666, killed_pids)
        self.assertIn(("systemctl", "restart", "antiscanner-update.service"), [c for c, _ in fake.commands])
        self.assertEqual(engine.events[-1].severity, "fixed")

    def test_haproxy_bridge_fastpath_drift_and_guard_repair(self):
        fake = FakeSystem()
        fake.files[sh.DEFAULT_HAPROXY_CFG_PATH] = (
            "frontend f1\n"
            "  bind 80.93.187.236:443 backlog 65535\n"
            "  bind 80.93.187.236:9443 backlog 65535\n"
            "backend b1\n"
            "  server xray1 82.117.252.249:443 check\n"
            "  server xray_9443 200.234.81.213:443 check\n"
            "  server xray_old 1.1.1.1:443 disabled\n"
        )
        fake.exec_paths.add(sh.DEFAULT_HAPROXY_FASTPATH_SCRIPT)
        fake.exec_paths.add(sh.DEFAULT_HAPROXY_GUARD_SCRIPT)

        hp_state = {"active": True, "cfg_valid": True}

        def handler(cmd):
            if cmd == ("systemctl", "is-enabled", "haproxy.service"):
                return sh.CmdResult(0, "enabled\n", "")
            if cmd == ("systemctl", "is-active", "haproxy.service"):
                return sh.CmdResult(0 if hp_state["active"] else 3, "active\n" if hp_state["active"] else "failed\n", "")
            if cmd == ("ss", "-H", "-tln"):
                return sh.CmdResult(0, "LISTEN 0 65535 80.93.187.236:443 0.0.0.0:*\nLISTEN 0 65535 80.93.187.236:9443 0.0.0.0:*\n", "")
            if cmd == ("systemctl", "is-enabled", "kto-haproxy-fastpath.service"):
                return sh.CmdResult(0, "enabled\n", "")
            if cmd == ("iptables", "-t", "raw", "-S", "KTO_RAW_OUT"):
                return sh.CmdResult(
                    0,
                    "-N KTO_RAW_OUT\n-A KTO_RAW_OUT -d 82.117.252.249/32 -p tcp -m multiport --dports 443 -j CT --notrack\n",
                    "",
                )
            if cmd == ("haproxy", "-c", "-f", sh.DEFAULT_HAPROXY_CFG_PATH):
                return sh.CmdResult(0 if hp_state["cfg_valid"] else 1, "", "" if hp_state["cfg_valid"] else "parse error")
            return None

        fake.cmd_handler = handler
        engine, _ = self._make_engine(fake, {"MACHINE_MODE": "whitelist"})
        engine.check_haproxy_bridge()
        cmds = [c for c, _ in fake.commands]
        self.assertNotIn("haproxy_ports", engine.state.get("fail_streaks", {}))
        self.assertFalse(any(c == ("systemctl", "restart", "haproxy.service") for c in cmds))
        self.assertIn((sh.DEFAULT_HAPROXY_FASTPATH_SCRIPT, "apply"), cmds)
        self.assertIn("200.234.81.213", engine.events[-1].summary)

        # Verify both ss -H -tln (5-col) and ss -H -tulnp (6-col) parse cleanly
        t1, u1, _ = sh.parse_ss_listening_ports(
            "LISTEN 0 65535 80.93.187.236:443 0.0.0.0:*\nLISTEN 0 65535 [::]:20001 [::]:*\n"
        )
        self.assertEqual(t1, {443, 20001})
        self.assertEqual(u1, set())
        t2, u2, p2 = sh.parse_ss_listening_ports(
            'tcp LISTEN 0 511 0.0.0.0:1488 0.0.0.0:* users:(("node",pid=1,fd=3))\n'
            'udp UNCONN 0 0 *:443 *:* users:(("rw-core",pid=2,fd=4))\n'
        )
        self.assertEqual(t2, {1488})
        self.assertEqual(u2, {443})
        self.assertEqual(p2["rw-core"], {443})

        # Inactive haproxy + invalid config -> calls kto-haproxy-guard repair
        hp_state["active"] = False
        hp_state["cfg_valid"] = False
        fake.commands.clear()
        engine.check_haproxy_bridge()
        cmds2 = [c for c, _ in fake.commands]
        self.assertIn((sh.DEFAULT_HAPROXY_GUARD_SCRIPT, "repair"), cmds2)

    def test_conntrack_bump_fwupd_automask_and_telegram_cooldown(self):
        fake = FakeSystem()
        fake.ram_mb = 4096
        fake.files["/fakeproc/sys/net/netfilter/nf_conntrack_count"] = "235000\n"
        fake.files["/fakeproc/sys/net/netfilter/nf_conntrack_max"] = "262144\n"

        def handler(cmd):
            if cmd == ("systemctl", "--failed", "--no-legend", "--plain"):
                return sh.CmdResult(
                    0,
                    "fwupd-refresh.service loaded failed failed\n"
                    "systemd-networkd-wait-online.service loaded failed failed\n"
                    "weird-app.service loaded failed failed\n",
                    "",
                )
            if cmd == ("systemctl", "show", "fwupd.service", "-p", "LoadState", "--value"):
                return sh.CmdResult(0, "masked\n", "")
            if cmd == ("ip", "-4", "route", "show", "default"):
                return sh.CmdResult(0, "default via 1.2.3.1 dev ens3\n", "")
            return None

        fake.cmd_handler = handler
        engine, _ = self._make_engine(fake)
        engine.check_conntrack_and_failed_units()
        engine._flush_telegram()

        cmds = [c for c, _ in fake.commands]
        self.assertIn(("sysctl", "-w", "net.netfilter.nf_conntrack_max=393216"), cmds)
        self.assertIn(("systemctl", "mask", "fwupd-refresh.timer"), cmds)
        self.assertIn(("systemctl", "mask", "fwupd-refresh.service"), cmds)
        self.assertIn(("systemctl", "reset-failed", "fwupd-refresh.service"), cmds)
        self.assertIn(("systemctl", "reset-failed", "systemd-networkd-wait-online.service"), cmds)
        self.assertEqual(len(fake.tg_messages), 1)
        self.assertIn("weird-app.service", fake.tg_messages[0][2])
        self.assertNotIn("systemd-networkd-wait-online.service", fake.tg_messages[0][2])
        self.assertIn("6 ч", fake.tg_messages[0][2])

        # Second run 2 hours later (conntrack back to normal) -> warn alert still suppressed by 6h cooldown
        fake.files["/fakeproc/sys/net/netfilter/nf_conntrack_count"] = "10000\n"
        fake.clock += 7200.0
        engine.events.clear()
        engine.check_conntrack_and_failed_units()
        engine._flush_telegram()
        self.assertEqual(len(fake.tg_messages), 1)

    def test_stuck_elapsed_kto_timer_is_restarted_automatically(self):
        fake = FakeSystem()

        def handler(cmd):
            if cmd == ("systemctl", "is-enabled", "kto-stats-push.timer"):
                return sh.CmdResult(0, "enabled\n", "")
            if cmd == ("systemctl", "show", "kto-stats-push.timer", "-p", "SubState", "--value"):
                return sh.CmdResult(0, "elapsed\n", "")
            if cmd[:2] == ("systemctl", "is-enabled"):
                return sh.CmdResult(1, "not-found\n", "")
            if cmd == ("systemctl", "--failed", "--no-legend", "--plain"):
                return sh.CmdResult(0, "", "")
            return None

        fake.cmd_handler = handler
        engine, _ = self._make_engine(fake, {"MACHINE_MODE": "whitelist"})
        engine.check_conntrack_and_failed_units()
        cmds = [c for c, _ in fake.commands]
        self.assertIn(("systemctl", "restart", "kto-stats-push.timer"), cmds)
        self.assertEqual(engine.events[-1].severity, "fixed")
        self.assertIn("kto-stats-push.timer", engine.events[-1].summary)

    def test_telegram_card_uses_premium_emoji_flags_blockquote_and_plain_fallback(self):
        fake = FakeSystem()
        engine, _ = self._make_engine(
            fake,
            {"NODE_NAME": "🇩🇪 Германия", "NODE_IP": "5.231.45.21", "NODE_PROFILE": "reality"},
        )
        engine._add_event("clock", "fixed", "Синхронизированы часы: дрейф -95400.0s -> +0.001s")
        engine._flush_telegram()
        self.assertEqual(len(fake.tg_messages), 1)
        html_msg = fake.tg_messages[0][2]
        self.assertIn('<tg-emoji emoji-id="5285412361052660353">🔧</tg-emoji>', html_msg)
        self.assertIn('<tg-emoji emoji-id="5409324508299405361">🇩🇪</tg-emoji>', html_msg)
        self.assertIn("<blockquote>", html_msg)
        self.assertIn("Время · chrony", html_msg)
        self.assertIn("-95400.0s → +0.001s", html_msg)
        self.assertIn("#selfheal_fix", html_msg)

        # Plain-emoji mode (TG_PREMIUM_EMOJI=0) and strip helper
        plain_stripped = sh.strip_tg_emoji_tags(html_msg)
        self.assertNotIn("<tg-emoji", plain_stripped)
        self.assertIn("🇩🇪", plain_stripped)
        self.assertIn("🔧", plain_stripped)

        fake2 = FakeSystem()
        engine_plain, _ = self._make_engine(
            fake2,
            {"NODE_NAME": "🌉 Мост BR-80.93", "MACHINE_MODE": "whitelist", "TG_PREMIUM_EMOJI": "0"},
        )
        engine_plain.send_test_alert()
        self.assertEqual(len(fake2.tg_messages), 1)
        self.assertNotIn("<tg-emoji", fake2.tg_messages[0][2])
        self.assertIn("Мост HAProxy", fake2.tg_messages[0][2])


@unittest.skipUnless(BASH, "bash is unavailable")
class V371OptSelfHealBashTests(unittest.TestCase):
    def test_opt_selfheal_installs_script_preserves_existing_conf_and_skips_panel(self):
        res = run_kto_bash(
            r'''
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
events="$tmp/events"
: > "$events"

SUDO=()
SCRIPT_DIR="$PWD"
LOG_FILE="$tmp/kto.log"
MACHINE_MODE="node"
NODE_PROFILE="reality"
NODE_PORT="1488"
REMNA_CONTAINER="remnanode"
KTO_SELFHEAL_SCRIPT="$tmp/sbin/kto-selfheal.py"
KTO_SELFHEAL_CONF="$tmp/etc/kto-selfheal.conf"
KTO_SELFHEAL_UNIT="$tmp/systemd/kto-selfheal.service"
KTO_SELFHEAL_TIMER_UNIT="$tmp/systemd/kto-selfheal.timer"
KTO_SELFHEAL_STATE_DIR="$tmp/state"

command_exists() {
    case "$1" in
        python3|systemctl) return 0 ;;
        *) return 1 ;;
    esac
}
systemctl() {
    local IFS=' '
    printf 'systemctl %s\n' "$*" >> "$events"
    return 0
}
write_root_file_if_changed() {
    local dst="$1"
    local tmpf
    tmpf="$(mktemp)"
    cat > "$tmpf"
    mkdir -p "$(dirname "$dst")"
    if [[ -f "$dst" ]] && cmp -s "$tmpf" "$dst"; then
        rm -f "$tmpf"
        ROOT_FILE_UPDATED=0
        return 0
    fi
    mv -f "$tmpf" "$dst"
    ROOT_FILE_UPDATED=1
}
write_root_file_mode_if_changed() {
    local mode="$1" dst="$2"
    write_root_file_if_changed "$dst"
    chmod "$mode" "$dst"
}

opt_selfheal
test -x "$KTO_SELFHEAL_SCRIPT"
test -s "$KTO_SELFHEAL_CONF"
test -s "$KTO_SELFHEAL_UNIT"
test -s "$KTO_SELFHEAL_TIMER_UNIT"
grep -Fq 'SELFHEAL_BUILD = "v371"' "$KTO_SELFHEAL_SCRIPT"
grep -Fq 'OnUnitActiveSec=2min' "$KTO_SELFHEAL_TIMER_UNIT"
grep -Fxq 'systemctl daemon-reload' "$events"
grep -Fxq 'systemctl enable --now kto-selfheal.timer' "$events"

# Existing conf with TG token must NEVER be overwritten on re-run
printf 'TG_BOT_TOKEN="keep-secret"\nTG_CHAT_ID="-100999"\n' > "$KTO_SELFHEAL_CONF"
: > "$events"
opt_selfheal
grep -Fxq 'TG_BOT_TOKEN="keep-secret"' "$KTO_SELFHEAL_CONF"
! grep -Fxq 'systemctl daemon-reload' "$events"

# Panel mode is skipped unless KTO_SELFHEAL_FORCE=1
rm -f "$KTO_SELFHEAL_SCRIPT"
MACHINE_MODE="panel"
opt_selfheal
test ! -e "$KTO_SELFHEAL_SCRIPT"
KTO_SELFHEAL_FORCE=1 opt_selfheal
test -x "$KTO_SELFHEAL_SCRIPT"
'''
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


if __name__ == "__main__":
    unittest.main()
