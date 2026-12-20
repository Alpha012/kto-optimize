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
MOBILE443 = (ROOT / "scripts" / "kto-mobile443.sh").read_text(encoding="utf-8")
TORRENT_INSTALL = (ROOT / "scripts" / "install-torrent-guard.sh").read_text(encoding="utf-8")
HAPROXY_BW = (ROOT / "scripts" / "kto-haproxy-bandwidth.sh").read_text(encoding="utf-8")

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


class V369StaticTests(unittest.TestCase):
    def test_version_pinned_and_build_v369_synced(self):
        self.assertIn('SCRIPT_VERSION="1.4.8.8"', KTO)
        self.assertIn('SCRIPT_BUILD="v370"', KTO)
        self.assertIn('KTO_HAPROXY_FIREWALL_BUILD="v370"', KTO)
        self.assertIn('PUSH_BUILD="v370"', PUSH)
        self.assertNotIn("vm.swappiness = 1", KTO)
        self.assertNotIn("vm.swappiness = 1", PUSH)

    def test_companion_scripts_hardening(self):
        self.assertIn("-o DPkg::Lock::Timeout=600 install -y chrony cpufrequtils", PUSH)
        self.assertIn("flock -w 30 \"$KTO_SYSCTL_LOCK_FILE\" sysctl --system", PUSH)
        self.assertIn("--connect-timeout 10 --max-time 60 --retry 2 --retry-delay 2", PUSH)
        self.assertIn("apt-get -o DPkg::Lock::Timeout=600 update -y", MOBILE443)
        self.assertIn("apt-get -o DPkg::Lock::Timeout=600 install -y", MOBILE443)
        self.assertIn("--connect-timeout 10 --max-time 60 --retry 2 --retry-delay 2", MOBILE443)
        self.assertIn("env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 update", TORRENT_INSTALL)
        self.assertIn("env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 install -y", TORRENT_INSTALL)
        self.assertEqual(HAPROXY_BW.count('< <(current_root_qdisc "$interface") || true'), 4)

    def test_emergency_storage_cleanup_protects_runtime_entries(self):
        body = function_body(KTO, "emergency_storage_cleanup")
        self.assertIn(
            "find /tmp -xdev -mindepth 1 -maxdepth 1 \\\n        ! -name 'systemd-private-*' ! -name '.*' ! -name 'ssh-*' ! -name 'kto-tune.log'",
            body,
        )
        self.assertIn(
            "find /var/tmp -xdev -mindepth 1 -maxdepth 1 \\\n        ! -name 'systemd-private-*' ! -name '.*'",
            body,
        )

    def test_haproxy_capacity_dropin_and_availability_sysctl(self):
        body = function_body(KTO, "apply_haproxy_routes_config")
        self.assertIn("Wants=network-online.target", body)
        self.assertIn("After=network-online.target", body)
        self.assertIn("Restart=on-failure", body)
        self.assertIn("RestartSec=3s", body)
        self.assertIn("net.ipv4.ip_nonlocal_bind = 1", body)
        self.assertIn('"$HAPROXY_FASTPATH_SCRIPT" apply', body)

    def test_opt_storage_guard_rotates_antiscanner_log_and_hardens_caddy(self):
        body = function_body(KTO, "opt_storage_guard")
        self.assertIn("$ANTISCANNER_LOG_FILE {", body)
        self.assertIn("harden_selfsteal_caddy || true", body)
        cleanup = function_body(KTO, "cleanup_superseded_kto_files")
        self.assertIn("/etc/sysctl.d/999-kto-opt.conf", cleanup)
        self.assertIn("KTO Fleet full optimization pack", cleanup)
        self.assertIn("/etc/systemd/journald.conf.d/99-kto-limit.conf", cleanup)

    def test_cli_exposes_nic_tune_and_haproxy_fastpath(self):
        main_body = function_body(KTO, "main")
        self.assertIn("nic-tune|opt-nic)", main_body)
        self.assertIn("haproxy-fastpath|haproxy-notrack)", main_body)
        self.assertIn("disable_haproxy_fastpath", main_body)


@unittest.skipUnless(BASH, "bash is unavailable")
class V369BehaviorTests(unittest.TestCase):
    def test_system_check_join_and_speedtest_and_write_root_cleanup(self):
        res = run_kto_bash(
            r'''
[[ "$(system_check_join a b c)" == "a, b, c" ]]
[[ "$(system_check_join only)" == "only" ]]
[[ "$(system_check_join)" == "" ]]

# speedtest_live_status must return 0 when upload is empty under set -e
out_file=$(mktemp)
tmp_box=$(mktemp -d)
trap 'rm -rf "$out_file" "$tmp_box"' EXIT
printf '   Server: Example\n   Download: 500 Mbps (data used: 100 MB)\n' > "$out_file"
status="$(speedtest_live_status "$out_file" 5)"
[[ "$status" == *"down: 500 Mbps"* ]]

# write_root_file_mode must remove temp file on install failure
SUDO=()
LOG_FILE="$tmp_box/kto.log"
install() { return 1; }
TMPDIR="$tmp_box/sub"
mkdir -p "$TMPDIR"
if printf 'hello\n' | write_root_file_mode 0644 "$tmp_box/target"; then
    exit 1
fi
[[ -z "$(ls -A "$TMPDIR")" ]]
'''
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_apt_install_quiet_unset_needrestart_and_suspend_forwarding(self):
        res = run_kto_bash(
            r'''
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
SUDO=()
LOG_FILE="$root/kto.log"
events="$root/events"
package_installed() { return 1; }
wait_for_apt_locks() { return 0; }
env() { printf '%s|' "$@"; printf '\n'; } >> "$events"

unset NEEDRESTART_MODE NEEDRESTART_SUSPEND
apt_install_quiet curl
grep -Fq 'DEBIAN_FRONTEND=noninteractive|apt-get|-o|DPkg::Lock::Timeout=600|' "$events"

: > "$events"
NEEDRESTART_MODE=a NEEDRESTART_SUSPEND=1 apt_install_quiet curl jq
grep -Fq 'NEEDRESTART_MODE=a|' "$events"
grep -Fq 'NEEDRESTART_SUSPEND=1|' "$events"
'''
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_gomemlimit_1gb_tier_and_multi_service_compose_targeting(self):
        res = run_kto_bash(
            r'''
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
SUDO=()
LOG_FILE="$root/kto.log"
REMNA_DIR="$root/remna"
mkdir -p "$REMNA_DIR"
MACHINE_MODE=node
python3() { "$KTO_TEST_PYTHON" "$@"; }

memory_total_mb() { echo 1024; }; [[ "$(recommended_gomemlimit)" == "768MiB" ]]
memory_total_mb() { echo 1536; }; [[ "$(recommended_gomemlimit)" == "1280MiB" ]]
memory_total_mb() { echo 0; };    [[ "$(recommended_gomemlimit)" == "1280MiB" ]]

# 1. Multi-service: caddy comes before remnanode; blank + comment + map-style env
memory_total_mb() { echo 1024; }
command_exists() { [[ "$1" == python3 ]]; }
cat > "$REMNA_DIR/docker-compose.yml" <<'EOF'
services:
  caddy:
    image: caddy:2
    environment:
      - TZ=UTC
  remnanode:
    image: remnawave/node:2.8.0
    environment:

      # port setting
      NODE_PORT: 1488
EOF
configure_remna_gomemlimit
[[ "$KTO_REMNA_GOMEMLIMIT_UPDATED" == "1" ]]
grep -Fq '      GOMEMLIMIT: 768MiB' "$REMNA_DIR/docker-compose.yml"
# Must NOT touch caddy block
! awk '/^  caddy:/,/^  remnanode:/ { if (/GOMEMLIMIT/) found=1 } END { exit found ? 0 : 1 }' "$REMNA_DIR/docker-compose.yml"
# Idempotent
configure_remna_gomemlimit
[[ "$KTO_REMNA_GOMEMLIMIT_UPDATED" == "0" ]]
[[ "$(grep -c 'GOMEMLIMIT' "$REMNA_DIR/docker-compose.yml")" == "1" ]]

# 2. Empty environment: [] expands cleanly
cat > "$REMNA_DIR/docker-compose.yml" <<'EOF'
services:
  remnanode:
    image: remnawave/node:2.8.0
    environment: []
EOF
configure_remna_gomemlimit
grep -Fq '      - GOMEMLIMIT=768MiB' "$REMNA_DIR/docker-compose.yml"

# 3. Failed docker compose config rejects change without modifying original file
cat > "$REMNA_DIR/docker-compose.yml" <<'EOF'
services:
  remnanode:
    image: remnawave/node:2.8.0
    environment: []
EOF
command_exists() { [[ "$1" == python3 || "$1" == docker ]]; }
docker() {
    if [[ "$1" == compose && "$2" == version ]]; then return 0; fi
    if [[ "$1" == compose && "$2" == -f ]]; then return 1; fi
    return 0
}
configure_remna_gomemlimit
[[ "$KTO_REMNA_GOMEMLIMIT_UPDATED" == "0" ]]
! grep -q 'GOMEMLIMIT' "$REMNA_DIR/docker-compose.yml"
'''
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_opt_swapfile_fallback_guards_and_creation(self):
        res = run_kto_bash(
            r'''
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
SUDO=()
LOG_FILE="$root/kto.log"
KTO_SWAPFILE="$root/swapfile"
KTO_FSTAB_FILE="$root/fstab"
: > "$KTO_FSTAB_FILE"
events="$root/events"
stage() { :; }
ok() { :; }
cmd() { local IFS=' '; printf '%s\n' "$*" >> "$events"; return 0; }
command_exists() { [[ "$1" == mkswap || "$1" == swapon || "$1" == fallocate ]]; }
zram_active() { return 1; }
swap_total_mb() { echo 0; }
memory_total_mb() { echo 1024; }
filesystem_available_kb() { echo 10000000; }

# Skip on btrfs
df() { printf 'Filesystem Type\n/dev/vda1 btrfs\n'; }
opt_swapfile_fallback
[[ ! -s "$events" ]]

# Skip when disk < 6 GiB
df() { printf 'Filesystem Type\n/dev/vda1 ext4\n'; }
filesystem_available_kb() { echo 2000000; }
opt_swapfile_fallback
[[ ! -s "$events" ]]

# Create 1024M swapfile on 1G RAM
filesystem_available_kb() { echo 10000000; }
opt_swapfile_fallback
grep -Fq "fallocate -l 1024M $KTO_SWAPFILE" "$events"
grep -Fq "chmod 0600 $KTO_SWAPFILE" "$events"
grep -Fq "mkswap $KTO_SWAPFILE" "$events"
grep -Fq "swapon -p 10 $KTO_SWAPFILE" "$events"
grep -Fqx "$KTO_SWAPFILE none swap sw,pri=10 0 0" "$KTO_FSTAB_FILE"

# 4G RAM -> 2048M, and fstab not duplicated
: > "$events"
memory_total_mb() { echo 4096; }
opt_swapfile_fallback
grep -Fq "fallocate -l 2048M $KTO_SWAPFILE" "$events"
[[ "$(grep -Fc "$KTO_SWAPFILE" "$KTO_FSTAB_FILE")" == "1" ]]
'''
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_select_xanmod_grub_entry_skips_redundant_rebuild(self):
        res = run_kto_bash(
            r'''
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
SUDO=()
LOG_FILE="$root/kto.log"
KTO_BOOT_DIR="$root/boot"
XANMOD_GRUB_DEFAULT_FILE="$root/99-kto-xanmod.cfg"
events="$root/events"
mkdir -p "$KTO_BOOT_DIR/grub"
google_cloud_detected() { return 1; }
xanmod_latest_version() { echo "7.3.7-x64v3-xanmod1"; }
prepare_xanmod_grub_state() { return 0; }
command_exists() { [[ "$1" == grub-set-default || "$1" == grub-editenv || "$1" == cmp ]]; }
cmd() { local IFS=' '; printf '%s\n' "$*" >> "$events"; return 0; }

cat > "$KTO_BOOT_DIR/initrd.img-7.3.7-x64v3-xanmod1" <<< "ok"
cat > "$XANMOD_GRUB_DEFAULT_FILE" <<'EOF'
# Managed by kto. Keep the selected XanMod entry across package updates.
GRUB_DEFAULT=saved
GRUB_SAVEDEFAULT=false
EOF
cat > "$KTO_BOOT_DIR/grub/grub.cfg" <<'EOF'
submenu 'Advanced options for Ubuntu' $menuentry_id_option 'gnulinux-advanced-abc' {
    menuentry 'Ubuntu, with Linux 7.3.7-x64v3-xanmod1' $menuentry_id_option 'gnulinux-7.3.7-x64v3-xanmod1-adv' {
EOF
cat > "$KTO_BOOT_DIR/grub/grubenv" <<< "saved_entry=gnulinux-advanced-abc>gnulinux-7.3.7-x64v3-xanmod1-adv"
grub-editenv() { printf 'saved_entry=gnulinux-advanced-abc>gnulinux-7.3.7-x64v3-xanmod1-adv\n'; }

select_xanmod_grub_entry
[[ ! -s "$events" ]]

# Missing initrd triggers update-initramfs -c and update-grub; drifted grubenv triggers grub-set-default
rm -f "$KTO_BOOT_DIR/initrd.img-7.3.7-x64v3-xanmod1"
grub-editenv() { printf 'saved_entry=other\n'; }
select_xanmod_grub_entry
grep -Fq 'update-initramfs -c -k 7.3.7-x64v3-xanmod1' "$events"
grep -Fq 'update-grub' "$events"
grep -Fq 'grub-set-default gnulinux-advanced-abc>gnulinux-7.3.7-x64v3-xanmod1-adv' "$events"
'''
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_opt_network_limits_and_conntrack_v369_and_whitelist_services(self):
        res = run_kto_bash(
            r'''
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
SUDO=()
LOG_FILE="$root/kto.log"
KTO_TUNING_SYSCTL_CONF="$root/99-kto-tuning.conf"
KTO_CONNTRACK_SYSCTL_CONF="$root/99-z-kto-conntrack.conf"
KTO_CONNTRACK_MODPROBE_CONF="$root/99-kto-nf-conntrack.conf"
KTO_LIMITS_CONF="$root/limits.conf"
KTO_SYSTEMD_LIMITS_CONF="$root/sys-limits.conf"
KTO_USER_LIMITS_CONF="$root/usr-limits.conf"
KTO_SYSCTL_LOCK_FILE="$root/sysctl.lock"
events="$root/events"
MACHINE_MODE=whitelist
opt_dns_guard() { :; }
opt_ipv6_mode_guard() { :; }
cleanup_superseded_kto_files() { :; }
apply_cpu_performance_governor() { printf 'gov-applied\n' >> "$events"; }
opt_nic_tune() { printf 'nic-tune-called\n' >> "$events"; }
tee() { cat >/dev/null; }
cpu_count() { echo 4; }
command_exists() { [[ "$1" == flock ]]; }
cmd() { local IFS=' '; printf 'cmd:%s\n' "$*" >> "$events"; return 0; }
ok() { :; }
sysctl() {
    case "$2" in
        net.netfilter.nf_conntrack_count) echo 100 ;;
        net.netfilter.nf_conntrack_max) echo 524288 ;;
        net.netfilter.nf_conntrack_buckets) echo 131072 ;;
        *) echo 0 ;;
    esac
}

memory_total_mb() { echo 1024; }
opt_network_limits
grep -Fxq 'net.ipv4.tcp_max_orphans = 65536' "$KTO_TUNING_SYSCTL_CONF"
grep -Fxq 'net.core.rps_sock_flow_entries = 32768' "$KTO_TUNING_SYSCTL_CONF"
grep -Fxq 'net.ipv4.tcp_notsent_lowat = 32768' "$KTO_TUNING_SYSCTL_CONF"
grep -Fxq 'fs.nr_open = 2097152' "$KTO_TUNING_SYSCTL_CONF"
grep -Fxq 'net.netfilter.nf_conntrack_udp_timeout = 30' "$KTO_CONNTRACK_SYSCTL_CONF"
grep -Fxq 'net.netfilter.nf_conntrack_udp_timeout_stream = 120' "$KTO_CONNTRACK_SYSCTL_CONF"
grep -Fq 'cmd:modprobe sch_fq' "$events"
grep -Fq "cmd:flock -w 30 $KTO_SYSCTL_LOCK_FILE sysctl -p $KTO_CONNTRACK_SYSCTL_CONF" "$events"
grep -Fq 'cmd:systemctl enable --now chrony' "$events"
grep -Fq 'gov-applied' "$events"
grep -Fq 'nic-tune-called' "$events"

# 8G RAM -> 262144 orphans & 65536 rfs_sock_flow_entries
sysctl() {
    case "$2" in
        net.netfilter.nf_conntrack_count) echo 100 ;;
        net.netfilter.nf_conntrack_max) echo 1048576 ;;
        net.netfilter.nf_conntrack_buckets) echo 262144 ;;
        *) echo 0 ;;
    esac
}
memory_total_mb() { echo 8192; }
opt_network_limits
grep -Fxq 'net.ipv4.tcp_max_orphans = 262144' "$KTO_TUNING_SYSCTL_CONF"
grep -Fxq 'net.core.rps_sock_flow_entries = 65536' "$KTO_TUNING_SYSCTL_CONF"
'''
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_opt_nic_tune_htb_preservation_mq_and_wide_cpumask(self):
        res = run_kto_bash(
            r'''
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
SUDO=()
LOG_FILE="$root/kto.log"
KTO_NIC_TUNE_SCRIPT="$root/kto-nic-tune.sh"
KTO_NIC_TUNE_UNIT="$root/kto-nic-tune.service"
KTO_LO_NOTRACK_NFT_FILE="$root/lo-notrack.nft"
KTO_NIC_TUNE_SKIP_APPLY=1
command_exists() { [[ "$1" == cmp ]]; }
cmd() { return 0; }
ok() { :; }

MACHINE_MODE=node
NODE_PROFILE=hysteria2
memory_total_mb() { echo 4096; }
opt_nic_tune
bash -n "$KTO_NIC_TUNE_SCRIPT"
grep -Fq 'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin' "$KTO_NIC_TUNE_SCRIPT"
grep -Fq 'FQ_FLOW_LIMIT="${KTO_FQ_FLOW_LIMIT:-8192}"' "$KTO_NIC_TUNE_SCRIPT"
NIC_RUN="$root/nic-run.sh"
sed '/^PATH=/d' "$KTO_NIC_TUNE_SCRIPT" > "$NIC_RUN"
chmod +x "$NIC_RUN"

# Mock sysfs/procfs and tools in PATH
bin="$root/bin"
mkdir -p "$bin" "$root/sys/eth0/queues/rx-0" "$root/proc/sys/net/core"
: > "$root/proc/sys/net/core/rps_sock_flow_entries"
events="$root/events"
export EVENTS="$events"
export MOCK_ROOT_QDISC="qdisc fq_codel 0: root refcnt 2"
cat > "$bin/ip" <<'EOF'
#!/usr/bin/env bash
if [[ "$*" == "-4 route show default" ]]; then
    echo "default via 10.0.0.1 dev eth0"
else
    echo "ip $*" >> "$EVENTS"
fi
EOF
cat > "$bin/tc" <<'EOF'
#!/usr/bin/env bash
if [[ "$1" == qdisc && "$2" == show ]]; then
    echo "$MOCK_ROOT_QDISC"
else
    echo "tc $*" >> "$EVENTS"
    if [[ "$*" == *"handle 1: mq"* ]]; then
        echo "qdisc mq 1: root" > "${EVENTS}.mq"
    fi
fi
EOF
cat > "$bin/ethtool" <<'EOF'
#!/usr/bin/env bash
if [[ "$1" == -g ]]; then
    printf 'Ring parameters for eth0:\nPre-set maximums:\nRX: 4096\nTX: 4096\nCurrent hardware settings:\nRX: 256\nTX: 256\n'
else
    echo "ethtool $*" >> "$EVENTS"
fi
EOF
chmod +x "$bin/ip" "$bin/tc" "$bin/ethtool"

# Case 1: RXQ=1, CORES=4, busy IRQ on CPU 0 -> mask e
printf '           CPU0       CPU1       CPU2       CPU3\n 25:     500000          0          0          0  PCI-MSI eth0\n' > "$root/proc/interrupts"
PATH="$bin:$PATH" KTO_SYS_NET="$root/sys" KTO_PROC_DIR="$root/proc" KTO_CPU_COUNT=4 bash "$NIC_RUN"
[[ "$(cat "$root/sys/eth0/queues/rx-0/rps_cpus")" == "e" ]]
[[ "$(cat "$root/sys/eth0/queues/rx-0/rps_flow_cnt")" == "65536" ]]
[[ "$(cat "$root/proc/sys/net/core/rps_sock_flow_entries")" == "65536" ]]
grep -Fxq 'ip link set dev eth0 txqueuelen 4096' "$events"
grep -Fxq 'ethtool -G eth0 rx 4096 tx 4096' "$events"
grep -Fxq 'tc qdisc replace dev eth0 root fq limit 131072 flow_limit 8192 buckets 32768 orphan_mask 2047' "$events"

# Case 2: CORES=64, busy IRQ on CPU 0 -> ffffffff,fffffffe
printf '           ' > "$root/proc/interrupts"
for ((i=0;i<64;i++)); do printf 'CPU%d ' "$i" >> "$root/proc/interrupts"; done
printf '\n 25: ' >> "$root/proc/interrupts"
printf '999999 ' >> "$root/proc/interrupts"
for ((i=1;i<64;i++)); do printf '0 ' >> "$root/proc/interrupts"; done
printf 'eth0\n' >> "$root/proc/interrupts"
PATH="$bin:$PATH" KTO_SYS_NET="$root/sys" KTO_PROC_DIR="$root/proc" KTO_CPU_COUNT=64 bash "$NIC_RUN"
[[ "$(cat "$root/sys/eth0/queues/rx-0/rps_cpus")" == "ffffffff,fffffffe" ]]

# Case 3: HTB active -> root qdisc untouched
: > "$events"
PATH="$bin:$PATH" MOCK_ROOT_QDISC="qdisc htb 1: root r2q 100 default 10" KTO_SYS_NET="$root/sys" KTO_PROC_DIR="$root/proc" KTO_CPU_COUNT=4 bash "$NIC_RUN"
! grep -q '^tc ' "$events"

# Case 4: RXQ=12 -> mq + hex parent 1:c + per-queue rps_cpus=0
for ((q=1;q<12;q++)); do mkdir -p "$root/sys/eth0/queues/rx-$q"; done
: > "$events"
cat > "$bin/tc" <<'EOF'
#!/usr/bin/env bash
if [[ "$1" == qdisc && "$2" == show ]]; then
    if [[ -f "${EVENTS}.mq_on" ]]; then echo "qdisc mq 1: root"; else echo "qdisc mq 0: root"; fi
else
    echo "tc $*" >> "$EVENTS"
    [[ "$*" == *"handle 1: mq"* ]] && : > "${EVENTS}.mq_on"
fi
EOF
chmod +x "$bin/tc"
PATH="$bin:$PATH" KTO_SYS_NET="$root/sys" KTO_PROC_DIR="$root/proc" KTO_CPU_COUNT=12 bash "$NIC_RUN"
grep -Fxq 'tc qdisc replace dev eth0 root handle 1: mq' "$events"
grep -Fxq 'tc qdisc replace dev eth0 parent 1:c fq limit 65536 flow_limit 4096 buckets 16384 orphan_mask 1023' "$events"
[[ "$(cat "$root/sys/eth0/queues/rx-0/rps_cpus")" == "0" ]]
[[ "$(cat "$root/sys/eth0/queues/rx-0/rps_flow_cnt")" == "5461" ]]
'''
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_antiscanner_nft_backend_hex_cleanup_and_count_and_fallback(self):
        res = run_kto_bash(
            r'''
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
SUDO=()
LOG_FILE="$root/main.log"
ANTISCANNER_SCRIPT="$root/update.sh"
ANTISCANNER_CACHE_FILE="$root/cache.list"
ANTISCANNER_LOG_FILE="$root/worker.log"
ANTISCANNER_NFT_FILE="$root/kto-antiscanner.nft"
ANTISCANNER_NFT_UNIT="$root/kto-antiscanner-nft.service"
KTO_UFW_LOCK_FILE="$root/ufw.lock"
KTO_SSH_FIREWALL_GUARD="$root/ssh-guard"
KTO_SSH_PORT_FILE="$root/ssh-port"
HAPROXY_FIREWALL_MANAGER="$root/haproxy-guard"
export KTO_ANTISCANNER_UFW_DIR="$root/ufw"
export KTO_ANTISCANNER_NFT_FILE="$ANTISCANNER_NFT_FILE"
mkdir -p "$KTO_ANTISCANNER_UFW_DIR"
printf '23525\n' > "$KTO_SSH_PORT_FILE"

cat > "$KTO_ANTISCANNER_UFW_DIR/user.rules" <<'EOF'
keep-this-rule
### tuple ### deny any any 0.0.0.0/0 any 198.51.100.0/24 in comment=416e74695363616e6e65722d426c6f636b
-A ufw-user-input -s 198.51.100.0/24 -j DROP -m comment --comment 'dapp_AntiScanner'

### tuple ### deny any any 0.0.0.0/0 any 203.0.113.0/24 in
-A ufw-user-input -s 203.0.113.0/24 -j DROP -m comment --comment 'AntiScanner-Block'
keep-bottom-rule
EOF
cat > "$KTO_ANTISCANNER_UFW_DIR/user6.rules" <<'EOF'
keep-v6-rule
### tuple ### deny any any ::/0 any 2001:db8:1::/48 in comment=416e74695363616e6e65722d426c6f636b
-A ufw6-user-input -s 2001:db8:1::/48 -j DROP
EOF

feed="$root/feed"
printf '192.0.2.0/25\n192.0.2.128/25\n2001:db8::/32\n' > "$feed"
events="$root/events"
: > "$events"
nft_loaded="$root/nft_loaded"
nft_fail="$root/nft_fail"

bin="$root/bin"
mkdir -p "$bin"
export EVENTS="$events" FEED="$feed" NFT_LOADED="$nft_loaded" NFT_FAIL="$nft_fail" NFT_OUT="$root/nft_applied"
cat > "$bin/nft" <<'EOF'
#!/usr/bin/env bash
echo "nft $*" >> "$EVENTS"
if [[ "$*" == "list tables" ]]; then exit 0; fi
if [[ "$*" == "add table inet kto_antiscanner" ]]; then exit 0; fi
if [[ "$1" == "-f" ]]; then
    if [[ -f "$NFT_FAIL" ]]; then exit 1; fi
    cp "$2" "$NFT_OUT"
    : > "$NFT_LOADED"
    exit 0
fi
if [[ "$*" == "list table inet kto_antiscanner" ]]; then
    [[ -f "$NFT_LOADED" ]] || exit 1
    cat <<'NFT'
table inet kto_antiscanner {
    set block_v4 {
        type ipv4_addr
        flags interval
        elements = { 192.0.2.0/24 }
    }
    set block_v6 {
        type ipv6_addr
        flags interval
        elements = { 2001:db8::/32 }
    }
}
NFT
    exit 0
fi
exit 0
EOF
cat > "$bin/curl" <<'EOF'
#!/usr/bin/env bash
while (( $# )); do
    if [[ "$1" == -o ]]; then cp "$FEED" "$2"; shift 2; else shift; fi
done
EOF
cat > "$bin/ufw" <<'EOF'
#!/usr/bin/env bash
echo "ufw $*" >> "$EVENTS"
if [[ "$1" == status ]]; then
    printf 'Status: active\n23525/tcp ALLOW IN Anywhere\n'
fi
EOF
cat > "$bin/flock" <<'EOF'
#!/usr/bin/env bash
echo "flock $*" >> "$EVENTS"
EOF
cat > "$bin/python3" <<EOF
#!/usr/bin/env bash
exec "$KTO_TEST_PYTHON" "\$@"
EOF
chmod +x "$bin"/*

managed_ssh_changes_enabled() { return 1; }
package_installed() { return 1; }
apt_install_quiet() { :; }
antiscanner_rules_count_orig() { antiscanner_rules_count; }
cmd() { local IFS=' '; printf 'cmd %s\n' "$*" >> "$events"; }
write_root_file() {
    if [[ "$1" == "$ANTISCANNER_SCRIPT" || "$1" == "$ANTISCANNER_NFT_UNIT" ]]; then
        cat > "$1"
    else
        cat > /dev/null
    fi
}
run_systemctl_bounded() { return 0; }

PATH="$bin:$PATH" install_antiscanner sync >/dev/null
bash -n "$ANTISCANNER_SCRIPT"
grep -Fq 'kto-antiscanner.nft' "$ANTISCANNER_NFT_UNIT"

# Run generated updater directly -> uses nftables, strips HEX & plaintext UFW rules
: > "$events"
PATH="$bin:$PATH" bash "$ANTISCANNER_SCRIPT"
grep -Fq '192.0.2.0/24' "$ANTISCANNER_NFT_FILE"
grep -Fq '2001:db8::/32' "$ANTISCANNER_NFT_FILE"
grep -Fq 'flags interval' "$ANTISCANNER_NFT_FILE"
grep -Fq '23525' "$ANTISCANNER_NFT_FILE"
! grep -Fq 'auto-merge' "$ANTISCANNER_NFT_FILE"
grep -Fxq 'keep-this-rule' "$KTO_ANTISCANNER_UFW_DIR/user.rules"
grep -Fxq 'keep-bottom-rule' "$KTO_ANTISCANNER_UFW_DIR/user.rules"
! grep -Eq '416e7469|AntiScanner-Block|tuple' "$KTO_ANTISCANNER_UFW_DIR/user.rules"
grep -Fxq 'keep-v6-rule' "$KTO_ANTISCANNER_UFW_DIR/user6.rules"
! grep -Eq '416e7469|ufw6-user-input|tuple' "$KTO_ANTISCANNER_UFW_DIR/user6.rules"
grep -Fxq 'ufw reload' "$events"
grep -Fq 'removed_legacy_ufw=3' "$ANTISCANNER_LOG_FILE"
[[ "$(PATH="$bin:$PATH" antiscanner_rules_count)" == "2" ]]

# Second run -> skips nft -f
: > "$events"
PATH="$bin:$PATH" bash "$ANTISCANNER_SCRIPT"
! grep -q '^nft -f ' "$events"
grep -Fq '[SKIP] blacklist unchanged' "$ANTISCANNER_LOG_FILE"

# Third run with nft -f failing in auto mode -> falls back to ufw insert
rm -f "$ANTISCANNER_CACHE_FILE" "$ANTISCANNER_NFT_FILE" "$nft_loaded"
: > "$nft_fail"
: > "$events"
PATH="$bin:$PATH" bash "$ANTISCANNER_SCRIPT"
grep -Fq 'falling back to ufw' "$ANTISCANNER_LOG_FILE"
[[ "$(grep -c '^ufw insert ' "$events")" == "2" ]]
'''
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_smtp_block_ufw_logging_and_firewall_lock_ordering(self):
        res = run_kto_bash(
            r'''
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
SUDO=()
LOG_FILE="$root/kto.log"
events="$root/events"
status_file="$root/ufw.status"
: > "$status_file"
MACHINE_MODE=node
command_exists() { [[ "$1" == ufw ]]; }
cmd() { local IFS=' '; printf '%s\n' "$*" >> "$events"; return 0; }
ufw() {
    if [[ "$*" == "status verbose" ]]; then
        printf 'Status: active\nLogging: on (low)\n'
    fi
}

opt_block_smtp "$status_file"
[[ "$(grep -c 'ufw deny out proto ' "$events")" == "8" ]]
: > "$events"
opt_block_smtp "$status_file"
[[ ! -s "$events" ]]

opt_ufw_logging_off
grep -Fxq 'ufw logging off' "$events"
: > "$events"
ufw() { printf 'Status: active\nLogging: off\n'; }
opt_ufw_logging_off
[[ ! -s "$events" ]]

# Verify opt_firewall releases FD 8 before calling guards
KTO_UFW_LOCK_FILE="$root/ufw.lock"
HAPROXY_CONFIG_FILE="$root/haproxy.cfg"
: > "$HAPROXY_CONFIG_FILE"
MACHINE_MODE=whitelist
google_cloud_detected() { return 1; }
command_exists() { [[ "$1" == ufw || "$1" == flock ]]; }
antiscanner_rules_count() { echo 0; }
ufw_active() { return 0; }
ensure_global_ssh_ufw_rule() { :; }
remove_ufw_allow_rules_for_port() { :; }
extract_haproxy_routes() { :; }
haproxy_listener_ports() { :; }
flock() { local IFS=' '; printf 'flock:%s\n' "$*" >> "$events"; return 0; }
install_ssh_firewall_guard() { printf 'ssh-guard\n' >> "$events"; }
ensure_haproxy_firewall_guard() { printf 'haproxy-guard\n' >> "$events"; }
repair_haproxy_firewall_rules() { printf 'haproxy-repair\n' >> "$events"; }
ufw() { printf 'Status: active\nLogging: off\n'; }
: > "$events"
opt_firewall 23525
unlock_ln="$(grep -n '^flock:-u 8$' "$events" | cut -d: -f1)"
guard_ln="$(grep -n '^ssh-guard$' "$events" | cut -d: -f1)"
hp_ln="$(grep -n '^haproxy-guard$' "$events" | cut -d: -f1)"
(( unlock_ln < guard_ln && unlock_ln < hp_ln ))
'''
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_harden_selfsteal_caddy_disables_gzip_and_avoids_duplicate_timeouts(self):
        res = run_kto_bash(
            r'''
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
SUDO=()
LOG_FILE="$root/kto.log"
KTO_SELFSTEAL_CADDYFILE="$root/Caddyfile"
KTO_SELFSTEAL_CADDY_CONTAINER=caddy-selfsteal
events="$root/events"
docker() { printf '%s\n' "$1" >> "$events"; return 0; }

# Fresh Caddyfile with encode gzip
cat > "$KTO_SELFSTEAL_CADDYFILE" <<'EOF'
{
    servers {
        protocols h1 h2
    }
}
:9443 {
    encode gzip
    respond 204
}
EOF
harden_selfsteal_caddy >/dev/null
grep -Fq '# kto-selfsteal-timeouts-v2' "$KTO_SELFSTEAL_CADDYFILE"
grep -Fq '# encode gzip (disabled by kto-opt)' "$KTO_SELFSTEAL_CADDYFILE"
! grep -Eq '^[[:space:]]*encode[[:space:]]+gzip' "$KTO_SELFSTEAL_CADDYFILE"
# Second run is a no-op
harden_selfsteal_caddy >/dev/null
[[ "$(grep -c '^restart$' "$events")" == "1" ]]

# Already has timeouts { (from fleet script) without marker + active encode gzip -> no duplicate timeouts
: > "$events"
cat > "$KTO_SELFSTEAL_CADDYFILE" <<'EOF'
{
    servers {
        timeouts {
            read_header 5s
            idle 15s
        }
    }
}
:9443 {
    encode gzip
}
EOF
harden_selfsteal_caddy >/dev/null
[[ "$(grep -c 'timeouts {' "$KTO_SELFSTEAL_CADDYFILE")" == "1" ]]
grep -Fq '# encode gzip (disabled by kto-opt)' "$KTO_SELFSTEAL_CADDYFILE"
'''
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_opt_haproxy_fastpath_chunking_ordering_and_mobile443_skip(self):
        res = run_kto_bash(
            r'''
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
SUDO=()
LOG_FILE="$root/kto.log"
HAPROXY_FASTPATH_SCRIPT="$root/fastpath.sh"
HAPROXY_FASTPATH_UNIT="$root/fastpath.service"
HAPROXY_CONFIG_FILE="$root/haproxy.cfg"
MOBILE443_CONFIG="$root/mobile443.conf"
KTO_SSH_PORT_FILE="$root/ssh-port"
KTO_HAPROXY_FASTPATH_SKIP_APPLY=1
MACHINE_MODE=whitelist
printf '23525\n' > "$KTO_SSH_PORT_FILE"
command_exists() { [[ "$1" == cmp ]]; }
cmd() { return 0; }
ok() { :; }

# 20 ports (10001..10019 + SSH 23525) + 2 backend servers
{
    echo "frontend vless_in"
    for ((p=10001;p<=10019;p++)); do echo "    bind 80.93.187.236:${p}"; done
    echo "    bind 80.93.187.236:23525"
    echo "backend b1"
    echo "    server s1 176.114.86.18:10443"
    echo "    server s2 176.114.86.18:20002"
    echo "    server loc 127.0.0.1:9443"
} > "$HAPROXY_CONFIG_FILE"

opt_haproxy_fastpath
bash -n "$HAPROXY_FASTPATH_SCRIPT"
grep -Fq 'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin' "$HAPROXY_FASTPATH_SCRIPT"
FP_RUN="$root/fp-run.sh"
sed '/^PATH=/d' "$HAPROXY_FASTPATH_SCRIPT" > "$FP_RUN"
chmod +x "$FP_RUN"

bin="$root/bin"
mkdir -p "$bin"
events="$root/events"
export EVENTS="$events" HOOKED_DIR="$root/hooked"
mkdir -p "$HOOKED_DIR"
cat > "$bin/iptables" <<'EOF'
#!/usr/bin/env bash
echo "ipt $*" >> "$EVENTS"
if [[ "$*" == *"-C INPUT -j KTO_FAST_IN"* ]]; then [[ -f "$HOOKED_DIR/in" ]]; exit $?; fi
if [[ "$*" == *"-I INPUT 1 -j KTO_FAST_IN"* ]]; then : > "$HOOKED_DIR/in"; exit 0; fi
if [[ "$*" == *"-D INPUT -j KTO_FAST_IN"* ]]; then rm -f "$HOOKED_DIR/in"; exit 0; fi
if [[ "$*" == *"-C PREROUTING -j KTO_RAW_PRE"* ]]; then [[ -f "$HOOKED_DIR/pre" ]]; exit $?; fi
if [[ "$*" == *"-I PREROUTING 1 -j KTO_RAW_PRE"* ]]; then : > "$HOOKED_DIR/pre"; exit 0; fi
if [[ "$*" == *"-D PREROUTING -j KTO_RAW_PRE"* ]]; then rm -f "$HOOKED_DIR/pre"; exit 0; fi
if [[ "$*" == *"-C OUTPUT -j KTO_RAW_OUT"* ]]; then [[ -f "$HOOKED_DIR/out" ]]; exit $?; fi
if [[ "$*" == *"-I OUTPUT 1 -j KTO_RAW_OUT"* ]]; then : > "$HOOKED_DIR/out"; exit 0; fi
if [[ "$*" == *"-D OUTPUT -j KTO_RAW_OUT"* ]]; then rm -f "$HOOKED_DIR/out"; exit 0; fi
exit 0
EOF
chmod +x "$bin/iptables"

PATH="$bin:$PATH" bash "$FP_RUN" apply
# SSH port 23525 must NEVER be excluded from conntrack
! grep -Fq '23525' "$events"
# Loopback 127.0.0.1 must be skipped
! grep -Fq '127.0.0.1' "$events"
# 19 frontend ports -> chunked into 15 + 4
[[ "$(grep -c 'A KTO_FAST_IN -d 80.93.187.236 -p tcp -m multiport --dports ' "$events")" == "2" ]]
# INPUT hook inserted BEFORE PREROUTING/OUTPUT NOTRACK hooks
in_ln="$(grep -n 'I INPUT 1 -j KTO_FAST_IN' "$events" | cut -d: -f1)"
pre_ln="$(grep -n 'I PREROUTING 1 -j KTO_RAW_PRE' "$events" | cut -d: -f1)"
out_ln="$(grep -n 'I OUTPUT 1 -j KTO_RAW_OUT' "$events" | cut -d: -f1)"
(( in_ln < pre_ln && in_ln < out_ln ))

# clear removes raw hooks BEFORE filter INPUT hook
: > "$events"
PATH="$bin:$PATH" bash "$FP_RUN" clear
d_pre="$(grep -n 'D PREROUTING -j KTO_RAW_PRE' "$events" | cut -d: -f1)"
d_out="$(grep -n 'D OUTPUT -j KTO_RAW_OUT' "$events" | cut -d: -f1)"
d_in="$(grep -n 'D INPUT -j KTO_FAST_IN' "$events" | cut -d: -f1)"
(( d_pre < d_in && d_out < d_in ))

# mobile443 enabled -> clears and skips apply
printf 'ENABLE_MOBILE_ALLOW=true\n' > "$MOBILE443_CONFIG"
: > "$events"
PATH="$bin:$PATH" bash "$FP_RUN" apply
! grep -q 'CT --notrack' "$events"
'''
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_kto_stats_push_optimize_ram_scaled_and_synced(self):
        env = os.environ.copy()
        env["PYTHONUTF8"] = "1"
        snippet = r'''
set -Eeuo pipefail
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
export KTO_MEMINFO_FILE="$root/meminfo"
export KTO_TUNING_SYSCTL_CONF="$root/99-kto-tuning.conf"
export KTO_LIMITS_CONF="$root/limits.conf"
export KTO_SYSTEMD_LIMITS_CONF="$root/sys.conf"
export KTO_USER_LIMITS_CONF="$root/usr.conf"
export KTO_SYSCTL_LOCK_FILE="$root/sysctl.lock"

source <(awk '
    /^opt_join_comma\(\)/ { keep=1 }
    /^optimize_missing_count\(\)/ { exit }
    keep
' scripts/kto-stats-push.sh)
source <(awk '
    /^optimize_apply_system\(\)/ { keep=1 }
    /^apply_optimize_task\(\)/ { exit }
    keep
' scripts/kto-stats-push.sh | sed 's/\${EUID:-\$(id -u)}/0/')

[[ "$(opt_join_comma chrony performance)" == "chrony, performance" ]]
printf 'MemTotal: 1048576 kB\n' > "$KTO_MEMINFO_FILE"
[[ "$(opt_network_buffer_values)" == $'131072\t16777216\t87380\t65536\t8388608\t262144' ]]
printf 'MemTotal: 4194304 kB\n' > "$KTO_MEMINFO_FILE"
[[ "$(opt_network_buffer_values)" == $'262144\t33554432\t131072\t65536\t16777216\t524288' ]]
printf 'MemTotal: 16777216 kB\n' > "$KTO_MEMINFO_FILE"
[[ "$(opt_network_buffer_values)" == $'262144\t67108864\t131072\t65536\t33554432\t1048576' ]]

# Apply on 1G RAM -> no 1048576 rmem_default, no vm.swappiness = 1, has v369 keys
printf 'MemTotal: 1048576 kB\n' > "$KTO_MEMINFO_FILE"
optimize_ensure_hostname_hosts() { :; }
modprobe() { :; }
flock() { echo "flock $*" >> "$root/events"; }
sysctl() { :; }
apt-get() { :; }
systemctl() { :; }
optimize_apply_system
grep -Fxq 'net.core.rmem_default = 131072' "$KTO_TUNING_SYSCTL_CONF"
grep -Fxq 'net.core.rmem_max = 16777216' "$KTO_TUNING_SYSCTL_CONF"
grep -Fxq 'net.ipv4.tcp_notsent_lowat = 32768' "$KTO_TUNING_SYSCTL_CONF"
grep -Fxq 'net.ipv4.tcp_max_orphans = 65536' "$KTO_TUNING_SYSCTL_CONF"
! grep -Fq 'vm.swappiness = 1' "$KTO_TUNING_SYSCTL_CONF"
! grep -Fq 'rmem_default = 1048576' "$KTO_TUNING_SYSCTL_CONF"
'''
        res = subprocess.run(
            [BASH, "-lc", snippet],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


if __name__ == "__main__":
    unittest.main()
