import os
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
KTO = (ROOT / "kto.sh").read_text(encoding="utf-8")
PUSH = (ROOT / "scripts" / "kto-stats-push.sh").read_text(encoding="utf-8")
COMPANION_BUILDS = (
    ("scripts/kto-additional-ips.sh", 'ADDITIONAL_IP_BUILD="v371"'),
    ("scripts/kto-bypass-node.sh", 'BYPASS_NODE_BUILD="v371"'),
    ("scripts/kto-dpi-preflight.py", 'DPI_PREFLIGHT_BUILD = "v371"'),
    ("scripts/kto-haproxy-bandwidth.sh", 'HAPROXY_BANDWIDTH_BUILD="v371"'),
    ("scripts/kto-haproxy-guard.sh", 'HAPROXY_GUARD_BUILD="v371"'),
    ("scripts/kto-mobile443.sh", 'MOBILE443_BUILD="v371"'),
    ("scripts/kto-remnawave-egress.sh", 'REMNA_EGRESS_BUILD="v371"'),
    ("scripts/kto-return-root.py", 'RETURN_ROOT_BUILD = "v371"'),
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


class V370StaticTests(unittest.TestCase):
    def test_version_pinned_and_all_build_v370_markers_synced(self):
        self.assertIn('SCRIPT_VERSION="1.4.8.8"', KTO)
        self.assertIn('SCRIPT_BUILD="v371"', KTO)
        self.assertIn('KTO_HAPROXY_FIREWALL_BUILD="v371"', KTO)
        for rel, marker in COMPANION_BUILDS:
            text = (ROOT / rel).read_text(encoding="utf-8")
            self.assertIn(marker, text, f"Missing {marker} in {rel}")

    def test_v370_wiring_antiscanner_haproxy_conntrack_storage_and_cli(self):
        antiscanner = function_body(KTO, "install_antiscanner")
        self.assertIn("StartLimitIntervalSec=300", antiscanner)
        self.assertIn("StartLimitBurst=3", antiscanner)
        self.assertIn("Restart=on-failure", antiscanner)
        self.assertIn("RestartSec=30s", antiscanner)

        haproxy_apply = function_body(KTO, "apply_haproxy_routes_config")
        self.assertIn("Nice=-5", haproxy_apply)

        conntrack = function_body(KTO, "configure_conntrack_capacity")
        self.assertIn("net.netfilter.nf_conntrack_tcp_be_liberal = 1", conntrack)

        storage = function_body(KTO, "opt_storage_guard")
        self.assertIn("opt_noatime_root || true", storage)
        self.assertIn("opt_disable_bloat || true", storage)

        net = function_body(KTO, "opt_network_limits")
        self.assertIn("opt_service_priority || true", net)

        node_install = function_body(KTO, "do_install_remnawave_node")
        self.assertIn("opt_service_priority || true", node_install)

        main_body = function_body(KTO, "main")
        self.assertIn("service-priority|remna-priority|opt-priority)", main_body)

    def test_kto_stats_push_synced_with_v370_low_latency_sysctls(self):
        push_apply = function_body(PUSH, "optimize_apply_system")
        for expected in (
            "kernel.sched_autogroup_enabled = 0",
            "net.ipv4.tcp_autocorking = 0",
            "net.ipv4.tcp_notsent_lowat = 32768",
            "net.ipv4.udp_rmem_min = 65536",
            "net.ipv4.udp_wmem_min = 65536",
            "net.core.netdev_budget = ${netdev_budget}",
            "net.core.netdev_budget_usecs = ${netdev_budget_usecs}",
            "net.ipv4.tcp_limit_output_bytes = ${tcp_limit_output_bytes}",
        ):
            self.assertIn(expected, push_apply)


@unittest.skipUnless(BASH, "bash is unavailable")
class V370BehaviorTests(unittest.TestCase):
    def test_opt_firewall_and_system_check_lock_node_port_to_panel_ip(self):
        res = run_kto_bash(
            r'''
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
events="$tmp/events"
ufw_state="$tmp/ufw_status"
: > "$events"

SUDO=()
LOG_FILE="$tmp/kto.log"
MACHINE_MODE="node"
PANEL_IP="64.188.91.72"
NODE_PORT="1488"
HAPROXY_CONFIG_FILE="$tmp/haproxy.cfg"
KTO_UFW_LOCK_FILE="$tmp/ufw.lock"
KTO_BLOCK_SMTP=1
KTO_UFW_LOGGING="off"

managed_ssh_changes_enabled() { return 1; }
antiscanner_rules_count() { echo 0; }
ufw_active() { return 0; }
ufw_allowed_ports() { echo "443/tcp, 443/udp, 1488/tcp"; }
command_exists() {
    case "$1" in
        ufw|flock) return 0 ;;
        *) return 1 ;;
    esac
}
extract_haproxy_routes() { :; }
haproxy_listener_ports() { :; }
ensure_haproxy_firewall_guard() { return 0; }
repair_haproxy_firewall_rules() { return 0; }
system_check_row() { printf 'row %s|%s|%s\n' "$1" "$2" "$3" >> "$events"; }
ufw() {
    if [[ "$1" == "status" && "${2:-}" == "verbose" ]]; then
        printf 'Status: active\nLogging: off\n'
        return 0
    fi
    if [[ "$1" == "status" ]]; then
        cat "$ufw_state"
        return 0
    fi
    local IFS=' '
    printf 'ufw %s\n' "$*" >> "$events"
    return 0
}

cat > "$ufw_state" <<'EOF'
Status: active

To                         Action      From
--                         ------      ----
443/tcp                    ALLOW IN    Anywhere
443/udp                    ALLOW IN    Anywhere
1488/tcp                   ALLOW IN    Anywhere
25/tcp                     DENY OUT    Anywhere
25/udp                     DENY OUT    Anywhere
465/tcp                    DENY OUT    Anywhere
465/udp                    DENY OUT    Anywhere
587/tcp                    DENY OUT    Anywhere
587/udp                    DENY OUT    Anywhere
2525/tcp                   DENY OUT    Anywhere
2525/udp                   DENY OUT    Anywhere
EOF

SYSTEM_CHECK_NEEDS_FIREWALL=0
system_check_firewall 22
(( SYSTEM_CHECK_NEEDS_FIREWALL == 1 ))
grep -Fq '1488/tcp from 64.188.91.72' "$events"
grep -Fq '1488/tcp anywhere' "$events"

: > "$events"
opt_firewall 22
grep -Fxq 'ufw allow proto tcp from 64.188.91.72 to any port 1488 comment kto-panel' "$events"
grep -Fxq 'ufw --force delete allow 1488/tcp' "$events"

# Already locked to PANEL_IP -> clean system_check_firewall
cat > "$ufw_state" <<'EOF'
Status: active

To                         Action      From
--                         ------      ----
443/tcp                    ALLOW IN    Anywhere
443/udp                    ALLOW IN    Anywhere
1488/tcp                   ALLOW IN    64.188.91.72               # kto-panel
25/tcp                     DENY OUT    Anywhere
25/udp                     DENY OUT    Anywhere
465/tcp                    DENY OUT    Anywhere
465/udp                    DENY OUT    Anywhere
587/tcp                    DENY OUT    Anywhere
587/udp                    DENY OUT    Anywhere
2525/tcp                   DENY OUT    Anywhere
2525/udp                   DENY OUT    Anywhere
EOF

: > "$events"
SYSTEM_CHECK_NEEDS_FIREWALL=0
system_check_firewall 22
(( SYSTEM_CHECK_NEEDS_FIREWALL == 0 ))

# Explicit opt-out KTO_NODE_PORT_OPEN_ANY=1 allows legacy Anywhere rule
cat > "$ufw_state" <<'EOF'
Status: active

To                         Action      From
--                         ------      ----
443/tcp                    ALLOW IN    Anywhere
443/udp                    ALLOW IN    Anywhere
EOF
: > "$events"
KTO_NODE_PORT_OPEN_ANY=1 opt_firewall 22
grep -Fxq 'ufw allow 1488/tcp' "$events"
! grep -Fq 'from 64.188.91.72' "$events"
'''
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_opt_network_limits_low_latency_ram_tiers_and_hysteria2_buffers(self):
        res = run_kto_bash(
            r'''
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

SUDO=()
LOG_FILE="$tmp/kto.log"
MACHINE_MODE="node"
KTO_TUNING_SYSCTL_CONF="$tmp/99-kto-opt.conf"
KTO_LIMITS_CONF="$tmp/limits.conf"
KTO_SYSTEMD_LIMITS_CONF="$tmp/sys-limits.conf"
KTO_USER_LIMITS_CONF="$tmp/usr-limits.conf"

opt_dns_guard() { :; }
opt_ipv6_mode_guard() { :; }
cleanup_superseded_kto_files() { :; }
configure_conntrack_capacity() { return 0; }
run_sysctl_locked() { return 0; }
apply_cpu_performance_governor() { :; }
opt_nic_tune() { :; }
opt_service_priority() { :; }
cpu_count() { echo 4; }
cmd() { return 0; }
tee() { cat >/dev/null; }
write_root_file() {
    local dst="$1"
    command mkdir -p "$(dirname "$dst")"
    cat > "$dst"
}

# Tier 1: 2 GB RAM, Reality only
memory_total_mb() { echo 2048; }
NODE_PROFILE="reality"
opt_network_limits
grep -Fxq 'kernel.sched_autogroup_enabled = 0' "$KTO_TUNING_SYSCTL_CONF"
grep -Fxq 'net.ipv4.tcp_autocorking = 0' "$KTO_TUNING_SYSCTL_CONF"
grep -Fxq 'net.ipv4.tcp_notsent_lowat = 32768' "$KTO_TUNING_SYSCTL_CONF"
grep -Fxq 'net.core.netdev_budget = 600' "$KTO_TUNING_SYSCTL_CONF"
grep -Fxq 'net.core.netdev_budget_usecs = 8000' "$KTO_TUNING_SYSCTL_CONF"
grep -Fxq 'net.ipv4.tcp_limit_output_bytes = 262144' "$KTO_TUNING_SYSCTL_CONF"
grep -Fxq 'net.ipv4.udp_rmem_min = 65536' "$KTO_TUNING_SYSCTL_CONF"
grep -Fxq 'net.ipv4.udp_wmem_min = 65536' "$KTO_TUNING_SYSCTL_CONF"
grep -Fxq 'net.core.rmem_default = 131072' "$KTO_TUNING_SYSCTL_CONF"

# Tier 2: 4 GB RAM, Reality + Hysteria2 -> sock_def=4MB, high netdev_budget
memory_total_mb() { echo 4096; }
NODE_PROFILE="reality_hysteria2"
opt_network_limits
grep -Fxq 'net.core.netdev_budget = 1200' "$KTO_TUNING_SYSCTL_CONF"
grep -Fxq 'net.core.netdev_budget_usecs = 16000' "$KTO_TUNING_SYSCTL_CONF"
grep -Fxq 'net.ipv4.tcp_limit_output_bytes = 1048576' "$KTO_TUNING_SYSCTL_CONF"
grep -Fxq 'net.core.rmem_default = 4194304' "$KTO_TUNING_SYSCTL_CONF"
grep -Fxq 'net.core.wmem_default = 4194304' "$KTO_TUNING_SYSCTL_CONF"

# Tier 3: 8 GB RAM, Hysteria2 -> sock_def=8MB
memory_total_mb() { echo 8192; }
NODE_PROFILE="hysteria2"
opt_network_limits
grep -Fxq 'net.core.rmem_default = 8388608' "$KTO_TUNING_SYSCTL_CONF"
grep -Fxq 'net.core.wmem_default = 8388608' "$KTO_TUNING_SYSCTL_CONF"
'''
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_opt_nic_tune_r8169_napi_baremetal_cstates_lo_notrack_and_fq_tiers(self):
        res = run_kto_bash(
            r'''
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
bin="$tmp/bin"
sys_net="$tmp/sys/class/net"
sys_cpu="$tmp/sys/devices/system/cpu"
proc_dir="$tmp/proc"
events="$tmp/events"
mkdir -p "$bin" "$sys_net/eth0/queues/rx-0" "$proc_dir/sys/net/core"
for s in 0 1 2; do
    mkdir -p "$sys_cpu/cpu0/cpuidle/state${s}"
done
printf '2\n' > "$sys_cpu/cpu0/cpuidle/state0/latency"
printf '50\n' > "$sys_cpu/cpu0/cpuidle/state1/latency"
printf '120\n' > "$sys_cpu/cpu0/cpuidle/state2/latency"
printf '0\n' > "$sys_cpu/cpu0/cpuidle/state0/disable"
printf '0\n' > "$sys_cpu/cpu0/cpuidle/state1/disable"
printf '0\n' > "$sys_cpu/cpu0/cpuidle/state2/disable"
printf '0\n' > "$sys_net/eth0/napi_defer_hard_irqs"
printf '0\n' > "$sys_net/eth0/gro_flush_timeout"
: > "$sys_net/eth0/queues/rx-0/rps_cpus"
: > "$sys_net/eth0/queues/rx-0/rps_flow_cnt"
: > "$proc_dir/sys/net/core/rps_sock_flow_entries"
: > "$events"

cat > "$bin/ip" <<'EOF'
#!/usr/bin/env bash
if [[ "$1" == "-4" ]]; then
    echo "default via 10.0.0.1 dev eth0"
    exit 0
fi
printf 'ip %s\n' "$*" >> "$EVENTS_FILE"
EOF
cat > "$bin/ethtool" <<'EOF'
#!/usr/bin/env bash
if [[ "$1" == "-g" ]]; then
    printf 'Ring parameters for eth0:\nPre-set maximums:\nRX:\t256\nTX:\t256\nCurrent hardware settings:\nRX:\t256\nTX:\t256\n'
    exit 0
fi
if [[ "$1" == "-i" ]]; then
    printf 'driver: %s\nversion: 1.0\n' "${MOCK_NIC_DRIVER:-r8169}"
    exit 0
fi
printf 'ethtool %s\n' "$*" >> "$EVENTS_FILE"
EOF
cat > "$bin/tc" <<'EOF'
#!/usr/bin/env bash
if [[ "$1" == "qdisc" && "$2" == "show" ]]; then
    echo "qdisc fq_codel 0: root refcnt 2"
    exit 0
fi
printf 'tc %s\n' "$*" >> "$EVENTS_FILE"
EOF
cat > "$bin/nft" <<'EOF'
#!/usr/bin/env bash
printf 'nft %s\n' "$*" >> "$EVENTS_FILE"
EOF
cat > "$bin/systemd-detect-virt" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "${MOCK_VIRT:-none}"
EOF
chmod +x "$bin/ip" "$bin/ethtool" "$bin/tc" "$bin/nft" "$bin/systemd-detect-virt"

SUDO=()
LOG_FILE="$tmp/kto.log"
MACHINE_MODE="node"
NODE_PROFILE="reality_hysteria2"
KTO_NIC_TUNE_SCRIPT="$tmp/kto-nic-tune.sh"
KTO_NIC_TUNE_UNIT="$tmp/kto-nic-tune.service"
KTO_LO_NOTRACK_NFT_FILE="$tmp/kto-lo-notrack.nft"
KTO_NIC_TUNE_SKIP_APPLY=1
memory_total_mb() { echo 8192; }
command_exists() { return 1; }

opt_nic_tune
[[ -s "$KTO_LO_NOTRACK_NFT_FILE" ]]
grep -Fq 'iifname "lo" notrack' "$KTO_LO_NOTRACK_NFT_FILE"
grep -Fq 'oifname "lo" notrack' "$KTO_LO_NOTRACK_NFT_FILE"
bash -n "$KTO_NIC_TUNE_SCRIPT"
NIC_RUN="$tmp/nic-run.sh"
sed '/^PATH=/d' "$KTO_NIC_TUNE_SCRIPT" > "$NIC_RUN"
chmod +x "$NIC_RUN"

# Run generated script on bare-metal r8169 8-core host
EVENTS_FILE="$events" MOCK_NIC_DRIVER="r8169" MOCK_VIRT="none" \
    PATH="$bin:$PATH" KTO_SYS_NET="$sys_net" KTO_SYS_CPU="$sys_cpu" KTO_PROC_DIR="$proc_dir" \
    KTO_CPU_COUNT=8 bash "$NIC_RUN"

[[ "$(cat "$sys_net/eth0/napi_defer_hard_irqs")" == "1" ]]
[[ "$(cat "$sys_net/eth0/gro_flush_timeout")" == "10000" ]]
[[ "$(cat "$sys_cpu/cpu0/cpuidle/state0/disable")" == "0" ]]
[[ "$(cat "$sys_cpu/cpu0/cpuidle/state1/disable")" == "0" ]]
[[ "$(cat "$sys_cpu/cpu0/cpuidle/state2/disable")" == "1" ]]
grep -Fxq 'tc qdisc replace dev eth0 root fq limit 131072 flow_limit 8192 buckets 32768 orphan_mask 2047' "$events"
grep -Fxq "nft -f $KTO_LO_NOTRACK_NFT_FILE" "$events"

# Run on KVM virtio_net -> must NOT touch C-states or NAPI defer
printf '0\n' > "$sys_net/eth0/napi_defer_hard_irqs"
printf '0\n' > "$sys_net/eth0/gro_flush_timeout"
printf '0\n' > "$sys_cpu/cpu0/cpuidle/state2/disable"
EVENTS_FILE="$events" MOCK_NIC_DRIVER="virtio_net" MOCK_VIRT="kvm" \
    PATH="$bin:$PATH" KTO_SYS_NET="$sys_net" KTO_SYS_CPU="$sys_cpu" KTO_PROC_DIR="$proc_dir" \
    KTO_CPU_COUNT=8 bash "$NIC_RUN"

[[ "$(cat "$sys_net/eth0/napi_defer_hard_irqs")" == "0" ]]
[[ "$(cat "$sys_net/eth0/gro_flush_timeout")" == "0" ]]
[[ "$(cat "$sys_cpu/cpu0/cpuidle/state2/disable")" == "0" ]]
'''
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_opt_service_priority_node_skips_tmp_and_whitelist_renices_haproxy(self):
        res = run_kto_bash(
            r'''
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
bin="$tmp/bin"
proc_dir="$tmp/proc"
events="$tmp/events"
mkdir -p "$bin" "$proc_dir/101" "$proc_dir/202"
printf '/usr/local/bin/rw-core\0-c\0/etc/xray.json' > "$proc_dir/101/cmdline"
printf '/tmp/bench/rw-core\0-c\0/tmp/test.json' > "$proc_dir/202/cmdline"
: > "$events"

cat > "$bin/pgrep" <<'EOF'
#!/usr/bin/env bash
if [[ "$2" == "rw-core" ]]; then
    printf '101\n202\n'
elif [[ "$2" == "haproxy" ]]; then
    printf '303\n'
fi
EOF
cat > "$bin/renice" <<'EOF'
#!/usr/bin/env bash
printf 'renice %s\n' "$*" >> "$EVENTS_FILE"
EOF
chmod +x "$bin/pgrep" "$bin/renice"

SUDO=()
LOG_FILE="$tmp/kto.log"
MACHINE_MODE="node"
KTO_REMNA_PRIORITY_SCRIPT="$tmp/kto-remna-priority.sh"
KTO_REMNA_PRIORITY_UNIT="$tmp/kto-remna-priority.service"
KTO_REMNA_PRIORITY_TIMER_UNIT="$tmp/kto-remna-priority.timer"
KTO_REMNA_PRIORITY_TIMER="kto-remna-priority.timer"
KTO_SERVICE_PRIORITY_SKIP_APPLY=1
systemctl() { local IFS=' '; printf 'systemctl %s\n' "$*" >> "$events"; }
command_exists() {
    case "$1" in
        systemctl|pgrep|renice) return 0 ;;
        *) return 1 ;;
    esac
}

opt_service_priority
[[ -x "$KTO_REMNA_PRIORITY_SCRIPT" ]]
bash -n "$KTO_REMNA_PRIORITY_SCRIPT"
grep -Fq 'OnUnitActiveSec=5min' "$KTO_REMNA_PRIORITY_TIMER_UNIT"
grep -Fxq 'systemctl enable --now kto-remna-priority.timer' "$events"

PRIO_RUN="$tmp/prio-run.sh"
sed '/^PATH=/d' "$KTO_REMNA_PRIORITY_SCRIPT" > "$PRIO_RUN"
chmod +x "$PRIO_RUN"

EVENTS_FILE="$events" PATH="$bin:$PATH" KTO_PROC_DIR="$proc_dir" bash "$PRIO_RUN"
grep -Fxq 'renice -n -5 -p 101' "$events"
! grep -Fq 'renice -n -5 -p 202' "$events"

# Whitelist mode renices haproxy directly
: > "$events"
MACHINE_MODE="whitelist"
KTO_SERVICE_PRIORITY_SKIP_APPLY=0
EVENTS_FILE="$events" PATH="$bin:$PATH" opt_service_priority
grep -Fxq 'renice -n -5 -p 303' "$events"
'''
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_harden_selfsteal_caddy_upgrades_v1_to_v2_and_is_idempotent(self):
        res = run_kto_bash(
            r'''
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
caddyfile="$tmp/Caddyfile"
events="$tmp/events"
: > "$events"

cat > "$caddyfile" <<'EOF'
{
	servers {
		# kto-selfsteal-timeouts-v1
		timeouts {
			read_header 5s
			idle 15s
		}
		max_header_size 64KB
	}
}
:8443 {
	encode gzip
	respond "ok" 200
}
EOF

SUDO=()
LOG_FILE="$tmp/kto.log"
KTO_SELFSTEAL_CADDYFILE="$caddyfile"
KTO_SELFSTEAL_CADDY_CONTAINER="caddy-selfsteal"
docker() {
    local IFS=' '
    printf 'docker %s\n' "$*" >> "$events"
    return 0
}

harden_selfsteal_caddy
grep -Fq '# kto-selfsteal-timeouts-v2' "$caddyfile"
! grep -Fq '# kto-selfsteal-timeouts-v1' "$caddyfile"
grep -Fq 'read_header 3s' "$caddyfile"
grep -Fq 'idle 5s' "$caddyfile"
! grep -Fq 'read_body' "$caddyfile"
grep -Fq '# encode gzip (disabled by kto-opt)' "$caddyfile"
[[ "$(grep -c 'timeouts {' "$caddyfile")" -eq 1 ]]
grep -Fxq 'docker restart --time 3 caddy-selfsteal' "$events"

# Second call must be a no-op
: > "$events"
harden_selfsteal_caddy
[[ ! -s "$events" ]]
'''
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_opt_noatime_root_adds_noatime_idempotently(self):
        res = run_kto_bash(
            r'''
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mounts="$tmp/mounts"
fstab="$tmp/fstab"
events="$tmp/events"
: > "$events"

cat > "$mounts" <<'EOF'
/dev/sda1 / ext4 rw,relatime,errors=remount-ro 0 0
EOF
cat > "$fstab" <<'EOF'
# root fs
UUID=1111-2222 / ext4 errors=remount-ro,relatime 0 1
UUID=3333-4444 /boot ext4 defaults 0 2
EOF

SUDO=()
LOG_FILE="$tmp/kto.log"
KTO_PROC_MOUNTS="$mounts"
KTO_FSTAB_FILE="$fstab"
mount() { local IFS=' '; printf 'mount %s\n' "$*" >> "$events"; return 0; }
python3() { "$KTO_TEST_PYTHON" "$@"; }
command_exists() {
    case "$1" in
        python3) return 0 ;;
        *) return 1 ;;
    esac
}

opt_noatime_root
grep -Fxq 'mount -o remount,noatime /' "$events"
grep -Eq '^UUID=1111-2222[[:space:]]+/[[:space:]]+ext4[[:space:]]+errors=remount-ro,noatime[[:space:]]+0[[:space:]]+1$' "$fstab"
! grep -Fq 'relatime' "$fstab"
[[ -f "${fstab}.kto.bak" ]]

# Second run when already noatime -> no remount, no rewrite
cat > "$mounts" <<'EOF'
/dev/sda1 / ext4 rw,noatime,errors=remount-ro 0 0
EOF
: > "$events"
opt_noatime_root
[[ ! -s "$events" ]]
'''
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_opt_disable_bloat_respects_mdraid_and_multipath(self):
        res = run_kto_bash(
            r'''
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mdstat="$tmp/mdstat"
events="$tmp/events"
: > "$events"

SUDO=()
LOG_FILE="$tmp/kto.log"
KTO_PROC_MDSTAT="$mdstat"
command_exists() {
    case "$1" in
        systemctl|multipath) return 0 ;;
        *) return 1 ;;
    esac
}
run_systemctl_bounded() {
    shift
    if [[ "$1" == "show" ]]; then
        echo "loaded"
        return 0
    fi
    local IFS=' '
    printf 'systemctl %s\n' "$*" >> "$events"
    return 0
}

# Active md0 + multipath map -> must preserve mdmonitor & multipathd, mask bloat
printf 'Personalities : [raid1]\nmd0 : active raid1 sda1[0] sdb1[1]\n' > "$mdstat"
multipath() { echo "mpatha (3600) dm-0"; }
opt_disable_bloat
grep -Fxq 'systemctl mask ModemManager.service' "$events"
grep -Fxq 'systemctl mask fwupd.service' "$events"
grep -Fxq 'systemctl reset-failed' "$events"
! grep -Fq 'mdmonitor' "$events"
! grep -Fq 'multipathd' "$events"

# No mdraid and no multipath -> masks mdmonitor & multipathd too
: > "$events"
printf 'Personalities :\nunused devices: <none>\n' > "$mdstat"
multipath() { :; }
opt_disable_bloat
grep -Fxq 'systemctl mask mdmonitor.service' "$events"
grep -Fxq 'systemctl mask multipathd.service' "$events"
'''
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


if __name__ == "__main__":
    unittest.main()
