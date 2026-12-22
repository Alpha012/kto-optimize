#!/usr/bin/env bash
# shellcheck shell=bash

set -Eeuo pipefail
IFS=$'\n\t'

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || pwd)"
KTO_RAW_BASE="${KTO_RAW_BASE:-https://raw.githubusercontent.com/Alpha012/kto-optimize/main}"
SCRIPT_VERSION="1.4.8.8"
SCRIPT_BUILD="v371"
NODE_PORT="${KTO_NODE_PORT:-1488}"
PANEL_IP="${KTO_PANEL_IP:-64.188.91.72}"
WARP_INSTALL_URL="${KTO_WARP_INSTALL_URL:-https://raw.githubusercontent.com/tagashi666/vps-warp/main/warp_install.sh}"
WHITELIST_SSH_ALLOWED_IPS_DEFAULT="85.192.48.122 46.28.64.183 146.19.248.67 85.93.9.35 185.31.243.221 94.247.129.92 83.228.242.53 167.254.243.181 5.34.176.116 5.34.178.234 84.38.185.15 193.23.195.222"
WHITELIST_SSH_ALLOWED_IPS="${KTO_WHITELIST_SSH_ALLOWED_IPS:-$WHITELIST_SSH_ALLOWED_IPS_DEFAULT}"
WHITELIST_SSH_KEEP_CURRENT="${KTO_WHITELIST_SSH_KEEP_CURRENT:-1}"
FAIL2BAN_SSH_ALLOWLIST_CONF="/etc/fail2ban/jail.d/99-kto-ssh-allowlist.local"
KTO_SSH_PORT_FILE="${KTO_SSH_PORT_FILE:-/etc/kto-ssh-port}"
KTO_SSH_MANAGED_CONFIG="${KTO_SSH_MANAGED_CONFIG:-/etc/ssh/sshd_config.d/00-kto-managed.conf}"
KTO_SSH_BACKUP_DIR="${KTO_SSH_BACKUP_DIR:-/var/backups/kto-ssh}"
KTO_SSH_PORT_MIN="${KTO_SSH_PORT_MIN:-20000}"
KTO_SSH_PORT_MAX="${KTO_SSH_PORT_MAX:-29999}"
KTO_UFW_LOCK_FILE="${KTO_UFW_LOCK_FILE:-/run/lock/kto-ufw.lock}"
KTO_SSH_FIREWALL_GUARD="${KTO_SSH_FIREWALL_GUARD:-/usr/local/sbin/kto-ssh-firewall-guard}"
KTO_SSH_FIREWALL_GUARD_UNIT="${KTO_SSH_FIREWALL_GUARD_UNIT:-/etc/systemd/system/kto-ssh-firewall-guard.service}"
KTO_SSH_FIREWALL_GUARD_TIMER_UNIT="${KTO_SSH_FIREWALL_GUARD_TIMER_UNIT:-/etc/systemd/system/kto-ssh-firewall-guard.timer}"
KTO_SSH_FIREWALL_GUARD_SERVICE="${KTO_SSH_FIREWALL_GUARD_SERVICE:-kto-ssh-firewall-guard.service}"
KTO_SSH_FIREWALL_GUARD_TIMER="${KTO_SSH_FIREWALL_GUARD_TIMER:-kto-ssh-firewall-guard.timer}"
KTO_ROOT_BASE_PUBLIC_KEY="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA+KfaVqpqnjyC1l0zL0tcuJagv2PUvSAcLbLApbMT3O kto-fleet"
XANMOD_PACKAGE="${KTO_XANMOD_PACKAGE:-linux-xanmod-x64v3}"
XANMOD_KEY_URL="${KTO_XANMOD_KEY_URL:-https://dl.xanmod.org/archive.key}"
XANMOD_REPO_URL="${KTO_XANMOD_REPO_URL:-https://deb.xanmod.org}"
XANMOD_KEYRING="${KTO_XANMOD_KEYRING:-/etc/apt/keyrings/xanmod-archive-keyring.gpg}"
XANMOD_SOURCE_FILE="${KTO_XANMOD_SOURCE_FILE:-/etc/apt/sources.list.d/xanmod-release.list}"
XANMOD_GRUB_DEFAULT_FILE="${KTO_XANMOD_GRUB_DEFAULT_FILE:-/etc/default/grub.d/99-kto-xanmod.cfg}"
MOBILE443_DIR="/opt/mobile443"
MOBILE443_CONFIG="${MOBILE443_DIR}/config.conf"
MOBILE443_MANAGER="/usr/local/sbin/kto-mobile443"
ADDITIONAL_IP_MANAGER="/usr/local/sbin/kto-additional-ips"
REMNA_EGRESS_MANAGER="/usr/local/sbin/kto-remnawave-egress"
BYPASS_NODE_MANAGER="/usr/local/sbin/kto-bypass-node"
NGINX_MANAGER="/usr/local/sbin/kto-nginx"
TORRENT_GUARD_PREFIX="/opt/kto-torrent-guard"
TORRENT_GUARD_CONFIG="/etc/kto-torrent-guard.json"
TORRENT_GUARD_CLI="/usr/local/bin/kto-torrent"
TORRENT_GUARD_STATUS="/run/kto-torrent-guard/status.json"
CLEANUP_MANAGER="/usr/local/sbin/kto-server-cleanup"
SSH_PASSWORD_MANAGER="/usr/local/sbin/kto-ssh-password"
RETURN_ROOT_MANAGER="/usr/local/sbin/kto-return-root"
SSH_PORT_KEY_MANAGER="/usr/local/sbin/kto-ssh-port-key"
KTO_SSH_PASSWORD_MODE_FILE="/etc/kto-ssh-password.enabled"
REMNA_DIR="/opt/remnawave"
REMNA_CONTAINER="remnanode"
REMNA_LOGGING_OVERRIDE="${KTO_REMNA_LOGGING_OVERRIDE:-${REMNA_DIR}/docker-compose.override.yml}"
REMNA_NODE_IMAGE="${KTO_REMNA_NODE_IMAGE:-remnawave/node:2.8.0}"
CERT_DIR="/opt/remnawave"
CONFIG_FILE="/etc/kto-cfg.conf"
MACHINE_MODE="${KTO_MACHINE_MODE:-}"
NODE_PROFILE="${KTO_NODE_PROFILE:-}"
REMNA_API_URL="${KTO_REMNA_API_URL:-https://admin.ktoygaday.xyz}"
REMNA_API_TOKEN="${KTO_REMNA_API_TOKEN:-}"
if [[ -n "${KTO_LOG_FILE:-}" ]]; then
    LOG_FILE="$KTO_LOG_FILE"
elif [[ ${EUID:-$(id -u)} -eq 0 ]]; then
    LOG_FILE="/var/log/kto-tune.log"
else
    LOG_FILE="/tmp/kto-tune.log"
fi
ANTISCANNER_SCRIPT="/usr/local/bin/update-antiscanner.sh"
ANTISCANNER_URL="https://gist.githubusercontent.com/sngvy/07cee7ac810c9d222fbebddff8c1d1b8/raw/blacklist.txt"
ANTISCANNER_CACHE_FILE="${KTO_ANTISCANNER_CACHE_FILE:-/var/lib/kto/antiscanner.list}"
ANTISCANNER_LOG_FILE="${KTO_ANTISCANNER_LOG_FILE:-/var/log/antiscanner_update.log}"
ANTISCANNER_NFT_FILE="${KTO_ANTISCANNER_NFT_FILE:-/etc/nftables.d/kto-antiscanner.nft}"
ANTISCANNER_NFT_UNIT="${KTO_ANTISCANNER_NFT_UNIT:-/etc/systemd/system/kto-antiscanner-nft.service}"
ANTISCANNER_NFT_SERVICE="${KTO_ANTISCANNER_NFT_SERVICE:-kto-antiscanner-nft.service}"
ZRAM_SETUP_SCRIPT="/usr/local/sbin/kto-zram-setup"
ZRAM_SERVICE="kto-zram.service"
ZRAM_PERCENT="${KTO_ZRAM_PERCENT:-50}"
ZRAM_MAX_MB="${KTO_ZRAM_MAX_MB:-2048}"
KTO_SWAPFILE="${KTO_SWAPFILE:-/swapfile}"
STORAGE_GUARD_JOURNAL_CONF="/etc/systemd/journald.conf.d/99-kto-storage.conf"
KTO_LOGROTATE_CONF="/etc/logrotate.d/kto"
KTO_RUNTIME_TMPDIR="${KTO_RUNTIME_TMPDIR:-/run/kto-tmp}"
KTO_STORAGE_MIN_FREE_KB="${KTO_STORAGE_MIN_FREE_KB:-524288}"
KTO_STORAGE_MIN_FREE_INODES="${KTO_STORAGE_MIN_FREE_INODES:-2048}"
KTO_TUNING_SYSCTL_CONF="/etc/sysctl.d/99-kto-tuning.conf"
KTO_CONNTRACK_SYSCTL_CONF="/etc/sysctl.d/99-z-kto-conntrack.conf"
KTO_CONNTRACK_MODPROBE_CONF="/etc/modprobe.d/99-kto-nf-conntrack.conf"
KTO_LIMITS_CONF="/etc/security/limits.d/99-kto-limits.conf"
KTO_SYSTEMD_LIMITS_CONF="/etc/systemd/system.conf.d/99-kto-limits.conf"
KTO_USER_LIMITS_CONF="/etc/systemd/user.conf.d/99-kto-limits.conf"
KTO_NIC_TUNE_SCRIPT="${KTO_NIC_TUNE_SCRIPT:-/usr/local/sbin/kto-nic-tune.sh}"
KTO_NIC_TUNE_UNIT="${KTO_NIC_TUNE_UNIT:-/etc/systemd/system/kto-nic-tune.service}"
KTO_NIC_TUNE_SERVICE="${KTO_NIC_TUNE_SERVICE:-kto-nic-tune.service}"
KTO_LO_NOTRACK_NFT_FILE="${KTO_LO_NOTRACK_NFT_FILE:-/etc/nftables.d/kto-lo-notrack.nft}"
KTO_REMNA_PRIORITY_SCRIPT="${KTO_REMNA_PRIORITY_SCRIPT:-/usr/local/sbin/kto-remna-priority.sh}"
KTO_REMNA_PRIORITY_UNIT="${KTO_REMNA_PRIORITY_UNIT:-/etc/systemd/system/kto-remna-priority.service}"
KTO_REMNA_PRIORITY_TIMER_UNIT="${KTO_REMNA_PRIORITY_TIMER_UNIT:-/etc/systemd/system/kto-remna-priority.timer}"
KTO_REMNA_PRIORITY_TIMER="${KTO_REMNA_PRIORITY_TIMER:-kto-remna-priority.timer}"
KTO_SELFHEAL_SCRIPT="${KTO_SELFHEAL_SCRIPT:-/usr/local/sbin/kto-selfheal.py}"
KTO_SELFHEAL_CONF="${KTO_SELFHEAL_CONF:-/etc/kto-selfheal.conf}"
KTO_SELFHEAL_UNIT="${KTO_SELFHEAL_UNIT:-/etc/systemd/system/kto-selfheal.service}"
KTO_SELFHEAL_TIMER_UNIT="${KTO_SELFHEAL_TIMER_UNIT:-/etc/systemd/system/kto-selfheal.timer}"
KTO_SELFHEAL_TIMER="${KTO_SELFHEAL_TIMER:-kto-selfheal.timer}"
KTO_SELFHEAL_STATE_DIR="${KTO_SELFHEAL_STATE_DIR:-/var/lib/kto-selfheal}"
KTO_SELFHEAL_LOG_FILE="${KTO_SELFHEAL_LOG_FILE:-/var/log/kto-selfheal.log}"
HAPROXY_RESERVED_PORTS_SYSCTL_CONF="/etc/sysctl.d/99-z-kto-haproxy-ports.conf"
HAPROXY_CONFIG_FILE="${KTO_HAPROXY_CONFIG:-/etc/haproxy/haproxy.cfg}"
HAPROXY_BACKUP_DIR="${KTO_HAPROXY_BACKUP_DIR:-/var/backups/kto-haproxy}"
HAPROXY_BACKUP_KEEP="${KTO_HAPROXY_BACKUP_KEEP:-30}"
HAPROXY_FIREWALL_MANAGER="${KTO_HAPROXY_FIREWALL_MANAGER:-/usr/local/sbin/kto-haproxy-firewall}"
HAPROXY_FIREWALL_UNIT="${KTO_HAPROXY_FIREWALL_UNIT:-/etc/systemd/system/kto-haproxy-firewall.service}"
HAPROXY_FIREWALL_SERVICE="${KTO_HAPROXY_FIREWALL_SERVICE:-kto-haproxy-firewall.service}"
HAPROXY_FASTPATH_SCRIPT="${KTO_HAPROXY_FASTPATH_SCRIPT:-/usr/local/sbin/kto-haproxy-fastpath.sh}"
HAPROXY_FASTPATH_UNIT="${KTO_HAPROXY_FASTPATH_UNIT:-/etc/systemd/system/kto-haproxy-fastpath.service}"
HAPROXY_FASTPATH_SERVICE="${KTO_HAPROXY_FASTPATH_SERVICE:-kto-haproxy-fastpath.service}"
HAPROXY_BANDWIDTH_MANAGER="${KTO_HAPROXY_BANDWIDTH_MANAGER:-/usr/local/sbin/kto-haproxy-bandwidth}"
HAPROXY_BANDWIDTH_CONFIG="${KTO_HAPROXY_BANDWIDTH_CONFIG:-/etc/kto-haproxy-bandwidth.conf}"
HAPROXY_BANDWIDTH_UNIT="${KTO_HAPROXY_BANDWIDTH_UNIT:-/etc/systemd/system/kto-haproxy-bandwidth.service}"
HAPROXY_BANDWIDTH_SERVICE="${KTO_HAPROXY_BANDWIDTH_SERVICE:-kto-haproxy-bandwidth.service}"
HAPROXY_GUARD_MANAGER="${KTO_HAPROXY_GUARD_MANAGER:-/usr/local/sbin/kto-haproxy-guard}"
HAPROXY_GUARD_UNIT="${KTO_HAPROXY_GUARD_UNIT:-/etc/systemd/system/kto-haproxy-guard.service}"
HAPROXY_GUARD_TIMER_UNIT="${KTO_HAPROXY_GUARD_TIMER_UNIT:-/etc/systemd/system/kto-haproxy-guard.timer}"
HAPROXY_GUARD_SERVICE="${KTO_HAPROXY_GUARD_SERVICE:-kto-haproxy-guard.service}"
HAPROXY_GUARD_TIMER="${KTO_HAPROXY_GUARD_TIMER:-kto-haproxy-guard.timer}"
HAPROXY_AVAILABILITY_SYSCTL_CONF="${KTO_HAPROXY_AVAILABILITY_SYSCTL_CONF:-/etc/sysctl.d/99-z-kto-haproxy-availability.conf}"
HAPROXY_GUARD_DISABLED_FILE="${KTO_HAPROXY_GUARD_DISABLED_FILE:-/etc/kto-haproxy-guard.disabled}"
HAPROXY_ROUTES_DISABLED_FILE="${KTO_HAPROXY_ROUTES_DISABLED_FILE:-/etc/kto-haproxy-routes.disabled}"
HAPROXY_BACKEND_MAXCONN=15000
HAPROXY_GLOBAL_MIN_MAXCONN_DEFAULT=100000
HAPROXY_GLOBAL_MAX_MAXCONN_DEFAULT=200000
HAPROXY_CONNECTIONS_PER_CPU_DEFAULT=10000
HAPROXY_WRONG_SNI_GPC_LIMIT_DEFAULT=500
HAPROXY_SOURCE_CONN_RATE_LIMIT_DEFAULT=5000
DOCKER_DAEMON_JSON="/etc/docker/daemon.json"
MEMORY_GUARD_SYSCTL_CONF="/etc/sysctl.d/zz-kto-memory.conf"
DNS_GUARD_RESOLVED_CONF="/etc/systemd/resolved.conf.d/99-kto-dns.conf"
HOSTS_FILE="${KTO_HOSTS_FILE:-/etc/hosts}"
HOSTS_BACKUP_FILE="${KTO_HOSTS_BACKUP_FILE:-/etc/hosts.kto-backup}"
DPI_RESOLV_CONF_FILE="${KTO_DPI_RESOLV_CONF_FILE:-/etc/resolv.conf}"
DPI_RESOLVED_UPSTREAM_FILE="${KTO_DPI_RESOLVED_UPSTREAM_FILE:-/run/systemd/resolve/resolv.conf}"
DPI_PREFLIGHT_HELPER="${KTO_DPI_PREFLIGHT_HELPER:-/usr/local/lib/kto-dpi-preflight.py}"
IPV6_WHITELIST_SYSCTL_CONF="/etc/sysctl.d/98-kto-whitelist-ipv6.conf"
STATS_COLLECTOR_CONFIG="/etc/kto-stats-collector.conf"
STATS_COLLECTOR_SCRIPT="/usr/local/bin/kto-stats-collector"
STATS_COLLECTOR_SERVICE="kto-stats-collector.service"
STATS_COLLECTOR_STATE_DIR="/var/lib/kto-stats-collector"
STATS_PUSH_CONFIG="/etc/kto-stats-push.conf"
STATS_PUSH_SCRIPT="/usr/local/bin/kto-stats-push"
STATS_PUSH_HAPROXY_HELPER="/usr/local/lib/kto/kto.sh"
STATS_PUSH_TIMEOUT_DROPIN="/etc/systemd/system/kto-stats-push.service.d/99-kto-timeout.conf"
STATS_PUSH_SERVICE="kto-stats-push.service"
STATS_PUSH_TIMER="kto-stats-push.timer"
STATS_COLLECTOR_PORT_DEFAULT="${KTO_STATS_COLLECTOR_PORT_DEFAULT:-1337}"
STATS_COLLECTOR_URL_DEFAULT="${KTO_STATS_COLLECTOR_URL_DEFAULT:-http://${PANEL_IP}:${STATS_COLLECTOR_PORT_DEFAULT}}"
STATS_PUSH_INTERVAL_DEFAULT="${KTO_STATS_PUSH_INTERVAL_DEFAULT:-5}"
STATS_COLLECTOR_STALE_SEC_DEFAULT="60"
STATS_COLLECTOR_WL_OFFLINE_CONFIRM_SEC_DEFAULT="${KTO_COLLECTOR_WL_OFFLINE_CONFIRM_SEC_DEFAULT:-15}"
STATS_COLLECTOR_BL_STALE_SEC_DEFAULT="${KTO_COLLECTOR_BL_STALE_SEC_DEFAULT:-30}"
STATS_COLLECTOR_BL_OFFLINE_CONFIRM_SEC_DEFAULT="${KTO_COLLECTOR_BL_OFFLINE_CONFIRM_SEC_DEFAULT:-15}"
STATS_COLLECTOR_BL_STALE_FALLBACK_SEC_DEFAULT="${KTO_COLLECTOR_BL_STALE_FALLBACK_SEC_DEFAULT:-90}"
STATS_COLLECTOR_BL_PUSH_INTERVAL_SEC_DEFAULT="${KTO_COLLECTOR_BL_PUSH_INTERVAL_SEC_DEFAULT:-2}"
STATS_COLLECTOR_PUSH_MISS_WINDOW_SEC_DEFAULT="${KTO_COLLECTOR_PUSH_MISS_WINDOW_SEC_DEFAULT:-60}"
STATS_COLLECTOR_PUSH_MISS_THRESHOLD_DEFAULT="${KTO_COLLECTOR_PUSH_MISS_THRESHOLD_DEFAULT:-15}"
STATS_COLLECTOR_PUSH_MISS_ALERT_COOLDOWN_DEFAULT="${KTO_COLLECTOR_PUSH_MISS_ALERT_COOLDOWN_DEFAULT:-300}"
STATS_COLLECTOR_SCAN_ALERT_DELTA_DEFAULT="${KTO_COLLECTOR_SCAN_ALERT_DELTA_DEFAULT:-0}"
STATS_COLLECTOR_TZ_DEFAULT="Europe/Moscow"
STATS_ALLOWED_USER_ID_DEFAULT="646296998"
STATS_EXPECTED_NODES_DEFAULT="10"
IP_LIMIT_ENABLED_DEFAULT="${KTO_IP_LIMIT_ENABLED_DEFAULT:-0}"
IP_LIMIT_SOURCE_DEFAULT="${KTO_COLLECTOR_IP_LIMIT_SOURCE_DEFAULT:-remna}"
IP_LIMIT_MAX_IPS_DEFAULT="${KTO_IP_LIMIT_MAX_IPS_DEFAULT:-1}"
IP_LIMIT_MAX_EVENTS_DEFAULT="${KTO_IP_LIMIT_MAX_EVENTS_DEFAULT:-5000}"
IP_LIMIT_WINDOW_SEC_DEFAULT="${KTO_IP_LIMIT_WINDOW_SEC_DEFAULT:-60}"
IP_LIMIT_ALERT_COOLDOWN_DEFAULT="${KTO_IP_LIMIT_ALERT_COOLDOWN_DEFAULT:-600}"
IP_LIMIT_COLLECTOR_SCAN_SEC_DEFAULT="${KTO_COLLECTOR_IP_LIMIT_SCAN_SEC_DEFAULT:-60}"
IP_LIMIT_ALERT_THRESHOLD_DEFAULT="${KTO_COLLECTOR_IP_LIMIT_ALERT_THRESHOLD_DEFAULT:-20}"
IP_LIMIT_ALERT_TOP_DEFAULT="${KTO_COLLECTOR_IP_LIMIT_ALERT_TOP_DEFAULT:-20}"
IP_LIMIT_SCAN_SEC_DEFAULT="${KTO_IP_LIMIT_SCAN_SEC_DEFAULT:-120}"
IP_LIMIT_TAIL_LINES_DEFAULT="${KTO_IP_LIMIT_TAIL_LINES_DEFAULT:-5000}"
IP_LIMIT_XRAY_LOGS_DEFAULT="${KTO_IP_LIMIT_XRAY_LOGS_DEFAULT:-1}"
IP_LIMIT_ENFORCE_ENABLED_DEFAULT="${KTO_IP_LIMIT_ENFORCE_ENABLED_DEFAULT:-0}"
IP_LIMIT_DROP_ENABLED_DEFAULT="${KTO_IP_LIMIT_DROP_ENABLED_DEFAULT:-0}"
IP_LIMIT_PENALTY_SEC_DEFAULT="${KTO_IP_LIMIT_PENALTY_SEC_DEFAULT:-60}"
REMNA_API_CACHE_SEC_DEFAULT="${KTO_COLLECTOR_REMNA_API_CACHE_SEC_DEFAULT:-300}"
REMNA_API_INSECURE_DEFAULT="${KTO_COLLECTOR_REMNA_API_INSECURE_DEFAULT:-0}"
REMNA_NODE_ALERT_ENABLED_DEFAULT="${KTO_COLLECTOR_REMNA_NODE_ALERT_ENABLED_DEFAULT:-1}"
REMNA_NODE_POLL_SEC_DEFAULT="${KTO_COLLECTOR_REMNA_NODE_POLL_SEC_DEFAULT:-15}"
REMNA_OFFLINE_GUARD_ENABLED_DEFAULT="${KTO_COLLECTOR_REMNA_OFFLINE_GUARD_ENABLED_DEFAULT:-1}"
REMNA_OFFLINE_STATE_MAX_AGE_SEC_DEFAULT="${KTO_COLLECTOR_REMNA_OFFLINE_STATE_MAX_AGE_SEC_DEFAULT:-60}"
REMNA_OFFLINE_LOG_GRACE_SEC_DEFAULT="${KTO_COLLECTOR_REMNA_OFFLINE_LOG_GRACE_SEC_DEFAULT:-30}"
ASN_LOOKUP_ENABLED_DEFAULT="${KTO_COLLECTOR_ASN_LOOKUP_ENABLED_DEFAULT:-1}"
ASN_CACHE_SEC_DEFAULT="${KTO_COLLECTOR_ASN_CACHE_SEC_DEFAULT:-604800}"
ASN_TIMEOUT_SEC_DEFAULT="${KTO_COLLECTOR_ASN_TIMEOUT_SEC_DEFAULT:-2}"
PROXY_MONITOR_ENABLED_DEFAULT="${KTO_COLLECTOR_PROXY_MONITOR_ENABLED_DEFAULT:-1}"
PROXY_BOT_POLLING_DEFAULT="${KTO_COLLECTOR_PROXY_BOT_POLLING_DEFAULT:-1}"
PROXY_POLL_SEC_DEFAULT="${KTO_COLLECTOR_PROXY_POLL_SEC_DEFAULT:-60}"
PROXY_TIMEOUT_SEC_DEFAULT="${KTO_COLLECTOR_PROXY_TIMEOUT_SEC_DEFAULT:-8}"
PROXY_FAIL_CONFIRM_DEFAULT="${KTO_COLLECTOR_PROXY_FAIL_CONFIRM_DEFAULT:-2}"
PROXY_PROBE_HOST_DEFAULT="${KTO_COLLECTOR_PROXY_PROBE_HOST_DEFAULT:-www.google.com}"
PROXY_PROBE_PORT_DEFAULT="${KTO_COLLECTOR_PROXY_PROBE_PORT_DEFAULT:-443}"
PROXY_PROBE_PATH_DEFAULT="${KTO_COLLECTOR_PROXY_PROBE_PATH_DEFAULT:-/generate_204}"
SPEEDTEST_TIMEOUT="${KTO_SPEEDTEST_TIMEOUT:-240}"
SPEEDTEST_DOWNLOAD_TIMEOUT="${KTO_SPEEDTEST_DOWNLOAD_TIMEOUT:-180}"
SPEEDTEST_RU_URL="${KTO_SPEEDTEST_RU_URL:-https://bench.tlab.pw/bench.sh}"
DPI_DETECTOR_IMAGE="${KTO_DPI_DETECTOR_IMAGE:-ghcr.io/runnin4ik/dpi-detector:3.3.0}"
SPEEDTEST_STATIC_VERSION="1.2.0"
SPEEDTEST_PACKAGE_VERSION="1.2.0.84-1.ea6b6773cf"
SPEEDTEST_X86_64_ARCHIVE_SHA256="5690596c54ff9bed63fa3732f818a05dbc2db19ad36ed68f21ca5f64d5cfeeb7"
SPEEDTEST_AARCH64_ARCHIVE_SHA256="3953d231da3783e2bf8904b6dd72767c5c6e533e163d3742fd0437affa431bd3"
SPEEDTEST_AMD64_DEB_SHA256="35e084567a6388631fb10cf01e5e0d6b57a67d34ede2b72ba111b3d9164c8b94"
SPEEDTEST_ARM64_DEB_SHA256="98e7de9db3bf181d08bc67e647bcfc71349c8014e387289c08e54e5c55d82f37"
APT_UPDATED=0
TEST_SOURCE_IP=""
TEST_SOURCE_INTERFACE=""

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
PURPLE='\033[38;5;93m'
RED='\033[0;31m'
BOLD='\033[1m'
DIM='\033[2m'
NC='\033[0m'

SUDO=()
if [[ ${EUID:-$(id -u)} -ne 0 ]] && command -v sudo >/dev/null 2>&1; then
    SUDO=(sudo -n)
fi

prepare_runtime_tmpdir() {
    local candidate="${KTO_RUNTIME_TMPDIR:-/run/kto-tmp}"
    local fallback="${XDG_RUNTIME_DIR:-}"
    local available_kb

    if ! mkdir -p "$candidate" >/dev/null 2>&1 || ! chmod 0700 "$candidate" >/dev/null 2>&1; then
        if [[ -z "$fallback" || ! -d "$fallback" || ! -w "$fallback" ]]; then
            return 0
        fi
        candidate="${fallback%/}/kto-tmp"
        mkdir -p "$candidate" >/dev/null 2>&1 || return 0
        chmod 0700 "$candidate" >/dev/null 2>&1 || return 0
    fi

    [[ -d "$candidate" && -w "$candidate" ]] || return 0
    available_kb="$(df -Pk "$candidate" 2>/dev/null | awk 'NR == 2 {print $4; exit}')"
    [[ "$available_kb" =~ ^[0-9]+$ && "$available_kb" -ge 16384 ]] || return 0
    export TMPDIR="$candidate"
}

filesystem_available_kb() {
    df -Pk "${1:-/}" 2>/dev/null |
        awk 'NR == 2 {print $4 + 0; found=1; exit} END {if (!found) print 0}'
}

filesystem_available_inodes() {
    df -Pi "${1:-/}" 2>/dev/null |
        awk 'NR == 2 {print $4 + 0; found=1; exit} END {if (!found) print 0}'
}

storage_is_critical() {
    local available_kb available_inodes min_kb min_inodes
    min_kb="${KTO_STORAGE_MIN_FREE_KB:-524288}"
    min_inodes="${KTO_STORAGE_MIN_FREE_INODES:-2048}"
    [[ "$min_kb" =~ ^[0-9]+$ ]] || min_kb=524288
    [[ "$min_inodes" =~ ^[0-9]+$ ]] || min_inodes=2048
    available_kb="$(filesystem_available_kb /)"
    available_inodes="$(filesystem_available_inodes /)"
    [[ "$available_kb" =~ ^[0-9]+$ && "$available_inodes" =~ ^[0-9]+$ ]] || return 1
    (( available_kb < min_kb || available_inodes < min_inodes ))
}

truncate_log_if_oversized() {
    local path="$1" max_bytes="$2" size
    [[ -n "$path" && "$max_bytes" =~ ^[0-9]+$ ]] || return 0
    size="$("${SUDO[@]}" stat -c %s "$path" 2>/dev/null || true)"
    [[ "$size" =~ ^[0-9]+$ && "$size" -gt "$max_bytes" ]] || return 0
    "${SUDO[@]}" truncate -s 0 "$path" >/dev/null 2>&1 || true
}

emergency_storage_cleanup() {
    if command -v journalctl >/dev/null 2>&1; then
        "${SUDO[@]}" journalctl --vacuum-size=64M --vacuum-time=1d >/dev/null 2>&1 || true
    fi
    if command -v apt-get >/dev/null 2>&1; then
        "${SUDO[@]}" apt-get clean >/dev/null 2>&1 || true
    fi
    if command -v systemd-tmpfiles >/dev/null 2>&1; then
        "${SUDO[@]}" systemd-tmpfiles --clean >/dev/null 2>&1 || true
    fi

    "${SUDO[@]}" find /var/log -xdev -type f \
        \( -name '*.gz' -o -name '*.old' -o -name '*.1' \) -mtime +3 -delete >/dev/null 2>&1 || true
    "${SUDO[@]}" find /var/crash /var/lib/systemd/coredump -xdev -type f \
        -delete >/dev/null 2>&1 || true
    truncate_log_if_oversized "$LOG_FILE" 33554432
    prune_haproxy_backups 10

    storage_is_critical || return 0

    "${SUDO[@]}" find /var/lib/apt/lists -mindepth 1 -maxdepth 1 \
        -exec rm -rf -- {} + >/dev/null 2>&1 || true
    "${SUDO[@]}" find /tmp -xdev -mindepth 1 -maxdepth 1 \
        ! -name 'systemd-private-*' ! -name '.*' ! -name 'ssh-*' ! -name 'kto-tune.log' \
        -mtime +2 -exec rm -rf -- {} + >/dev/null 2>&1 || true
    "${SUDO[@]}" find /var/tmp -xdev -mindepth 1 -maxdepth 1 \
        ! -name 'systemd-private-*' ! -name '.*' \
        -mtime +7 -exec rm -rf -- {} + >/dev/null 2>&1 || true
    "${SUDO[@]}" find /var/log -xdev -type f -size +50M \
        ! -path '/var/log/journal/*' -exec truncate -s 0 {} + >/dev/null 2>&1 || true
    "${SUDO[@]}" find /var/lib/docker/containers -xdev -type f -name '*-json.log' \
        -size +20M -exec truncate -s 0 {} + >/dev/null 2>&1 || true
    if command -v docker >/dev/null 2>&1; then
        "${SUDO[@]}" docker image prune -af >/dev/null 2>&1 || true
        "${SUDO[@]}" docker builder prune -af >/dev/null 2>&1 || true
    fi
    sync >/dev/null 2>&1 || true
}

print_emergency_storage_audit() {
    local path

    echo '=== FILESYSTEM ===' >&2
    df -h / /tmp 1>&2 2>/dev/null || true
    df -ih / /tmp 1>&2 2>/dev/null || true
    for path in / /var /opt; do
        echo "=== DU ${path} ===" >&2
        if command -v timeout >/dev/null 2>&1; then
            "${SUDO[@]}" timeout 20s du -xhd1 "$path" 1>&2 2>/dev/null || true
        else
            "${SUDO[@]}" du -xhd1 "$path" 1>&2 2>/dev/null || true
        fi
    done
    if command -v lsof >/dev/null 2>&1; then
        echo '=== DELETED OPEN FILES >= 10 MiB ===' >&2
        "${SUDO[@]}" lsof +L1 2>/dev/null |
            awk 'NR == 1 || ($7 ~ /^[0-9]+$/ && $7 >= 10485760)' 1>&2 || true
    fi
    if command -v docker >/dev/null 2>&1; then
        echo '=== DOCKER DISK ===' >&2
        "${SUDO[@]}" docker system df 1>&2 2>/dev/null || true
    fi
}

startup_storage_preflight() {
    local action="${1:-menu}" before_kb after_kb after_inodes min_kb

    case "$action" in
        disk-clean|storage-clean|clean-disk|disk-audit|disk-usage|storage-audit)
            return 0
            ;;
    esac
    storage_is_critical || return 0

    min_kb="${KTO_STORAGE_MIN_FREE_KB:-524288}"
    [[ "$min_kb" =~ ^[0-9]+$ ]] || min_kb=524288
    before_kb="$(filesystem_available_kb /)"
    warn "На / осталось меньше $(( min_kb / 1024 )) MiB или заканчиваются inode; запускаю аварийную очистку."
    emergency_storage_cleanup
    after_kb="$(filesystem_available_kb /)"
    after_inodes="$(filesystem_available_inodes /)"

    if storage_is_critical; then
        fail "На / всё ещё недостаточно места: ${after_kb} KiB, inode ${after_inodes}. Настройку не начинаю."
        print_emergency_storage_audit
        fail "Запусти: bash kto.sh disk-clean, затем bash kto.sh disk-audit"
        return 1
    fi

    warn "Аварийная очистка освободила $(( (after_kb - before_kb) / 1024 )) MiB; доступно $(( after_kb / 1024 )) MiB."
}

on_error() {
    local rc=$?
    kto_tty_restore 2>/dev/null || true
    echo -e "\n${RED}[ОШИБКА]${NC} Строка ${1:-?}: ${2:-unknown}" >&2
    echo -e "${DIM}Лог: ${LOG_FILE}${NC}" >&2
    exit "$rc"
}
trap 'on_error "$LINENO" "$BASH_COMMAND"' ERR

init_log() {
    local log_dir
    log_dir="$(dirname "$LOG_FILE")"

    if [[ "$LOG_FILE" == /tmp/* ]]; then
        mkdir -p "$log_dir" >/dev/null 2>&1 || true
        touch "$LOG_FILE" >/dev/null 2>&1 || LOG_FILE="/tmp/kto-tune.log"
    else
        "${SUDO[@]}" mkdir -p "$log_dir" >/dev/null 2>&1 || true
        "${SUDO[@]}" touch "$LOG_FILE" >/dev/null 2>&1 || LOG_FILE="/tmp/kto-tune.log"
        if [[ ${EUID:-$(id -u)} -ne 0 && "$LOG_FILE" != /tmp/* ]]; then
            "${SUDO[@]}" chown "$(id -u):$(id -g)" "$LOG_FILE" >/dev/null 2>&1 || true
            "${SUDO[@]}" chmod 0640 "$LOG_FILE" >/dev/null 2>&1 || true
            if [[ ! -w "$LOG_FILE" ]]; then
                LOG_FILE="/tmp/kto-tune.log"
                touch "$LOG_FILE" >/dev/null 2>&1 || true
            fi
        fi
    fi

    echo "===== kto v${SCRIPT_VERSION} ${SCRIPT_BUILD} $(date -Is) =====" >> "$LOG_FILE" 2>/dev/null || true
}

header_line() {
    local text="$1"
    local style="${2:-}"
    local width=42
    local indent=$(( (width - ${#text}) / 2 ))
    (( indent < 0 )) && indent=0
    printf '%b%*s%s%b\n' "$style" "$indent" "" "$text" "$NC"
}

header() {
    if [[ "${KTO_HEADER_SOFT_CLEAR:-0}" == "1" ]]; then
        if [[ -t 1 ]]; then
            printf '\033[H\033[J'
        fi
    else
        printf '\033c'
    fi
    echo -e "${PURPLE}==========================================${NC}"
    header_line "kto" "${BOLD}${GREEN}"
    header_line "v${SCRIPT_VERSION}" "$DIM"
    header_line "$SCRIPT_BUILD" "$DIM"
    echo -e "${PURPLE}==========================================${NC}"
}

MENU_LABELS=()
MENU_ACTIONS=()
MENU_KEY=""
MENU_SELECTED_ACTION=""
MENU_SELECTED_INDEX=0
MENU_INLINE_CHOICE=""
KTO_TTY_INITIAL_STTY=""
MENU_TTY_SAVED_STTY=""
MENU_TTY_ACTIVE=0
MENU_TTY_CURSOR_HIDDEN=0

kto_tty_restore() {
    if [[ "${MENU_TTY_CURSOR_HIDDEN:-0}" == "1" ]]; then
        printf '\033[?25h' 2>/dev/null || true
        MENU_TTY_CURSOR_HIDDEN=0
    fi
    if [[ -t 0 ]]; then
        if [[ -n "${MENU_TTY_SAVED_STTY:-}" ]]; then
            stty "$MENU_TTY_SAVED_STTY" 2>/dev/null || true
            MENU_TTY_SAVED_STTY=""
        elif [[ -n "${KTO_TTY_INITIAL_STTY:-}" ]]; then
            stty "$KTO_TTY_INITIAL_STTY" 2>/dev/null || true
        fi
        # Always enforce echo & canonical mode on interactive TTY:
        # prevents Bash read -rsn1 unwind_protect from leaving -echo on SIGINT
        # and self-heals terminals that entered kto already stuck in -echo.
        stty echo icanon 2>/dev/null || true
    elif [[ "${MENU_TTY_ACTIVE:-0}" == "1" ]] && { : </dev/tty; } 2>/dev/null; then
        stty echo icanon </dev/tty 2>/dev/null || true
    fi
    MENU_TTY_SAVED_STTY=""
    MENU_TTY_ACTIVE=0
}

kto_tty_init() {
    if [[ -t 0 ]]; then
        if [[ -z "${KTO_TTY_INITIAL_STTY:-}" ]]; then
            KTO_TTY_INITIAL_STTY="$(stty -g 2>/dev/null || true)"
        fi
        trap 'kto_tty_restore' EXIT
        trap 'exit 130' INT
        trap 'exit 143' TERM
        trap 'exit 129' HUP
    fi
}

menu_is_interactive() {
    if [[ "${KTO_MENU_INTERACTIVE:-}" == "1" ]]; then
        return 0
    fi
    if [[ "${KTO_MENU_INTERACTIVE:-}" == "0" ]]; then
        return 1
    fi
    [[ -t 0 && -t 1 ]]
}

menu_tty_enter() {
    if [[ -t 0 ]]; then
        if [[ "${MENU_TTY_ACTIVE:-0}" != "1" ]]; then
            MENU_TTY_SAVED_STTY="$(stty -g 2>/dev/null || true)"
            MENU_TTY_ACTIVE=1
        fi
        stty -echo 2>/dev/null || true
    fi
    if [[ -t 1 ]]; then
        printf '\033[?25l'
        MENU_TTY_CURSOR_HIDDEN=1
    fi
}

menu_tty_leave() {
    kto_tty_restore
}

menu_read_key() {
    local key="" seq1="" seq2="" extra=""
    MENU_KEY="other"
    if ! IFS= read -rsn1 key; then
        MENU_KEY="eof"
        return 0
    fi
    case "$key" in
        ""|$'\r'|$'\n'|" ") MENU_KEY="enter" ;;
        0) MENU_KEY="zero" ;;
        [1-9]) MENU_KEY="digit:${key}" ;;
        q|Q|$'\x7f'|$'\x08') MENU_KEY="back" ;;
        k|K) MENU_KEY="up" ;;
        j|J) MENU_KEY="down" ;;
        $'\x1b')
            if ! IFS= read -rsn1 -t 0.05 seq1; then
                MENU_KEY="back"
                return 0
            fi
            if [[ "$seq1" == "[" || "$seq1" == "O" ]]; then
                if IFS= read -rsn1 -t 0.05 seq2; then
                    case "$seq2" in
                        A) MENU_KEY="up" ;;
                        B) MENU_KEY="down" ;;
                        C) MENU_KEY="enter" ;;
                        D) MENU_KEY="back" ;;
                        H) MENU_KEY="home" ;;
                        F) MENU_KEY="end" ;;
                        [0-9])
                            while IFS= read -rsn1 -t 0.02 extra; do
                                [[ "$extra" =~ ^[a-zA-Z~]$ ]] && break
                            done
                            case "$seq2" in
                                1|7) MENU_KEY="home" ;;
                                4|8) MENU_KEY="end" ;;
                                *) MENU_KEY="other" ;;
                            esac
                            ;;
                        *) MENU_KEY="other" ;;
                    esac
                fi
            fi
            ;;
        *) MENU_KEY="other" ;;
    esac
}

menu_pause() {
    local prompt="${1:-Нажмите любую клавишу, чтобы вернуться...}"
    local prev_exit_trap="" prev_int_trap="" prev_term_trap="" prev_hup_trap=""
    if ! menu_is_interactive; then
        return 0
    fi
    prev_exit_trap="$(trap -p EXIT 2>/dev/null || true)"
    prev_int_trap="$(trap -p INT 2>/dev/null || true)"
    prev_term_trap="$(trap -p TERM 2>/dev/null || true)"
    prev_hup_trap="$(trap -p HUP 2>/dev/null || true)"
    trap 'kto_tty_restore' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
    echo
    echo -ne "${PURPLE}>${NC} ${DIM}${prompt}${NC} "
    menu_read_key
    menu_tty_leave
    if [[ -n "$prev_int_trap" ]]; then eval "$prev_int_trap"; else trap - INT; fi
    if [[ -n "$prev_term_trap" ]]; then eval "$prev_term_trap"; else trap - TERM; fi
    if [[ -n "$prev_hup_trap" ]]; then eval "$prev_hup_trap"; else trap - HUP; fi
    if [[ -n "$prev_exit_trap" ]]; then eval "$prev_exit_trap"; else trap - EXIT; fi
    echo
}

menu_read_inline_choice() {
    local valid_digits="$1"
    local d="" prev_exit_trap="" prev_int_trap="" prev_term_trap="" prev_hup_trap=""
    MENU_INLINE_CHOICE=""
    if menu_is_interactive; then
        prev_exit_trap="$(trap -p EXIT 2>/dev/null || true)"
        prev_int_trap="$(trap -p INT 2>/dev/null || true)"
        prev_term_trap="$(trap -p TERM 2>/dev/null || true)"
        prev_hup_trap="$(trap -p HUP 2>/dev/null || true)"
        trap 'kto_tty_restore' EXIT
        trap 'exit 130' INT
        trap 'exit 143' TERM
        trap 'exit 129' HUP
        menu_tty_enter
        while true; do
            menu_read_key
            case "$MENU_KEY" in
                zero|back|eof)
                    MENU_INLINE_CHOICE="0"
                    break
                    ;;
                digit:*)
                    d="${MENU_KEY#digit:}"
                    if [[ "$valid_digits" == *"$d"* ]]; then
                        MENU_INLINE_CHOICE="$d"
                        break
                    fi
                    ;;
            esac
        done
        menu_tty_leave
        if [[ -n "$prev_int_trap" ]]; then eval "$prev_int_trap"; else trap - INT; fi
        if [[ -n "$prev_term_trap" ]]; then eval "$prev_term_trap"; else trap - TERM; fi
        if [[ -n "$prev_hup_trap" ]]; then eval "$prev_hup_trap"; else trap - HUP; fi
        if [[ -n "$prev_exit_trap" ]]; then eval "$prev_exit_trap"; else trap - EXIT; fi
        echo "$MENU_INLINE_CHOICE"
    else
        if ! read -r MENU_INLINE_CHOICE; then
            MENU_INLINE_CHOICE="0"
        fi
    fi
}

menu_render() {
    local title="$1"
    local back_label="$2"
    local header_text="$3"
    local cursor="$4"
    local interactive="$5"
    local soft_clear="${6:-0}"
    local count="${#MENU_LABELS[@]}"
    local i range_hint

    if [[ "$soft_clear" == "1" ]]; then
        KTO_HEADER_SOFT_CLEAR=1 header
    else
        header
    fi

    if [[ -n "$title" ]]; then
        printf '%b[ %s ]%b\n' "${BOLD}${PURPLE}" "$title" "${NC}"
    fi
    if [[ -n "$header_text" ]]; then
        printf '%s\n' "$header_text"
    fi

    for i in "${!MENU_LABELS[@]}"; do
        if [[ "$interactive" == "1" ]]; then
            if (( i == cursor )); then
                printf '%b %b%d) %s%b\n' "${BOLD}${PURPLE}>${NC}" "${BOLD}${GREEN}" "$((i + 1))" "${MENU_LABELS[$i]}" "${NC}"
            else
                printf '  %d) %s\n' "$((i + 1))" "${MENU_LABELS[$i]}"
            fi
        else
            printf '%d) %s\n' "$((i + 1))" "${MENU_LABELS[$i]}"
        fi
    done

    if [[ -n "$back_label" ]]; then
        if [[ "$interactive" == "1" ]]; then
            if (( cursor == count )); then
                printf '%b %b0) %s%b\n' "${BOLD}${PURPLE}>${NC}" "${BOLD}${GREEN}" "$back_label" "${NC}"
            else
                printf '  %b0) %s%b\n' "${DIM}" "$back_label" "${NC}"
            fi
        else
            printf '0) %s\n' "$back_label"
        fi
    fi

    echo -e "${PURPLE}==========================================${NC}"
    if [[ "$interactive" == "1" ]]; then
        if (( count == 1 )); then
            range_hint="1"
        else
            range_hint="1-${count}"
        fi
        if [[ -n "$back_label" ]]; then
            printf '%b↑/↓ выбор · Enter · %s сразу · 0/Esc/q %s%b\n' "${DIM}" "$range_hint" "${back_label,,}" "${NC}"
        else
            printf '%b↑/↓ выбор · Enter · %s сразу%b\n' "${DIM}" "$range_hint" "${NC}"
        fi
    else
        echo -ne "${PURPLE}>${NC} ${BOLD}Выберите действие:${NC} "
    fi
}

menu_select() {
    local title="${1:-}"
    local back_label="${2:-}"
    local header_text="${3:-}"
    local initial_cursor="${4:-0}"
    local count="${#MENU_LABELS[@]}"
    local total="$count"
    local cursor="$initial_cursor"
    local choice="" digit=0 prev_exit_trap="" prev_int_trap="" prev_term_trap="" prev_hup_trap=""

    MENU_SELECTED_ACTION=""
    MENU_SELECTED_INDEX=0
    if (( count == 0 )); then
        MENU_SELECTED_ACTION="__back__"
        return 0
    fi
    if [[ -n "$back_label" ]]; then
        total=$(( count + 1 ))
    fi
    if (( cursor < 0 || cursor >= total )); then
        cursor=0
    fi

    if ! menu_is_interactive; then
        menu_render "$title" "$back_label" "$header_text" 0 0 0
        if ! read -r choice; then
            MENU_SELECTED_ACTION="__eof__"
            return 0
        fi
        choice="${choice#"${choice%%[![:space:]]*}"}"
        choice="${choice%"${choice##*[![:space:]]}"}"
        if [[ -n "$back_label" && ( "$choice" == "0" || "${choice,,}" == "q" ) ]]; then
            MENU_SELECTED_ACTION="__back__"
            return 0
        fi
        if [[ "$choice" =~ ^[0-9]+$ ]] && (( 10#$choice >= 1 && 10#$choice <= count )); then
            MENU_SELECTED_INDEX=$(( 10#$choice - 1 ))
            MENU_SELECTED_ACTION="${MENU_ACTIONS[$MENU_SELECTED_INDEX]}"
            return 0
        fi
        MENU_SELECTED_ACTION="__invalid__:${choice}"
        return 0
    fi

    prev_exit_trap="$(trap -p EXIT 2>/dev/null || true)"
    prev_int_trap="$(trap -p INT 2>/dev/null || true)"
    prev_term_trap="$(trap -p TERM 2>/dev/null || true)"
    prev_hup_trap="$(trap -p HUP 2>/dev/null || true)"
    trap 'kto_tty_restore' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP

    menu_tty_enter
    menu_render "$title" "$back_label" "$header_text" "$cursor" 1 1

    while true; do
        menu_read_key
        case "$MENU_KEY" in
            eof)
                MENU_SELECTED_ACTION="__eof__"
                break
                ;;
            zero|back)
                if [[ -n "$back_label" ]]; then
                    MENU_SELECTED_ACTION="__back__"
                    break
                fi
                ;;
            digit:*)
                digit="${MENU_KEY#digit:}"
                if (( digit >= 1 && digit <= count )); then
                    MENU_SELECTED_INDEX=$(( digit - 1 ))
                    MENU_SELECTED_ACTION="${MENU_ACTIONS[$MENU_SELECTED_INDEX]}"
                    break
                fi
                ;;
            up)
                cursor=$(( (cursor - 1 + total) % total ))
                menu_render "$title" "$back_label" "$header_text" "$cursor" 1 1
                ;;
            down)
                cursor=$(( (cursor + 1) % total ))
                menu_render "$title" "$back_label" "$header_text" "$cursor" 1 1
                ;;
            home)
                cursor=0
                menu_render "$title" "$back_label" "$header_text" "$cursor" 1 1
                ;;
            end)
                cursor=$(( total - 1 ))
                menu_render "$title" "$back_label" "$header_text" "$cursor" 1 1
                ;;
            enter)
                if [[ -n "$back_label" && "$cursor" -eq "$count" ]]; then
                    MENU_SELECTED_ACTION="__back__"
                else
                    MENU_SELECTED_INDEX="$cursor"
                    MENU_SELECTED_ACTION="${MENU_ACTIONS[$cursor]}"
                fi
                break
                ;;
        esac
    done

    menu_tty_leave
    if [[ -n "$prev_int_trap" ]]; then
        eval "$prev_int_trap"
    else
        trap - INT
    fi
    if [[ -n "$prev_term_trap" ]]; then
        eval "$prev_term_trap"
    else
        trap - TERM
    fi
    if [[ -n "$prev_hup_trap" ]]; then
        eval "$prev_hup_trap"
    else
        trap - HUP
    fi
    if [[ -n "$prev_exit_trap" ]]; then
        eval "$prev_exit_trap"
    else
        trap - EXIT
    fi
}

stage() { echo -e "${PURPLE}[..]${NC} $*"; }
ok() { echo -e "${GREEN}[OK]${NC} $*"; }
warn() { echo -e "${YELLOW}[!]${NC} $*" >&2; }
fail() { echo -e "${RED}[ОШИБКА]${NC} $*" >&2; }

enable_utf8_tty() {
    if [[ -t 0 ]]; then
        stty iutf8 2>/dev/null || true
    fi
}

ensure_utf8_locale() {
    local charmap candidate candidate_charmap
    charmap="$(locale charmap 2>/dev/null || true)"
    case "$charmap" in
        UTF-8|UTF8|utf-8|utf8)
            enable_utf8_tty
            return 0
            ;;
    esac

    for candidate in C.UTF-8 C.utf8 en_US.UTF-8 ru_RU.UTF-8; do
        candidate_charmap="$(LC_ALL="$candidate" LANG="$candidate" locale charmap 2>/dev/null || true)"
        case "$candidate_charmap" in
            UTF-8|UTF8|utf-8|utf8)
                export LANG="$candidate"
                export LC_ALL="$candidate"
                enable_utf8_tty
                return 0
                ;;
        esac
    done

    warn "UTF-8 locale не найдена. Кириллица в интерактивном вводе может отображаться криво."
}

format_duration() {
    local total="$1"
    local hours minutes seconds
    hours=$(( total / 3600 ))
    minutes=$(( (total % 3600) / 60 ))
    seconds=$(( total % 60 ))

    if (( hours > 0 )); then
        printf '%dh %dm %ds' "$hours" "$minutes" "$seconds"
    elif (( minutes > 0 )); then
        printf '%dm %ds' "$minutes" "$seconds"
    else
        printf '%ds' "$seconds"
    fi
}

trim_whitespace() {
    local value="${1:-}"
    value="${value#"${value%%[![:space:]]*}"}"
    value="${value%"${value##*[![:space:]]}"}"
    printf '%s\n' "$value"
}

need_root() {
    if [[ ${#SUDO[@]} -eq 0 && ${EUID:-$(id -u)} -ne 0 ]]; then
        fail "Запусти от root или установи sudo."
        exit 1
    fi
    if [[ ${EUID:-$(id -u)} -ne 0 ]] && ! "${SUDO[@]}" true >/dev/null 2>&1; then
        if [[ -t 0 && -t 1 ]] && command_exists sudo; then
            info "Запрашиваю права sudo (введи пароль пользователя $(id -un 2>/dev/null || echo "${USER:-user}"))..."
            if sudo -v; then
                return 0
            fi
        fi
        fail "sudo требует пароль. Запусти от root или включи NOPASSWD для пользователя."
        exit 1
    fi
}

cmd() {
    "$@" >> "$LOG_FILE" 2>&1
}

run_bounded_command() {
    local timeout_sec="$1"
    shift

    if command_exists timeout; then
        timeout --foreground --signal=TERM --kill-after=3s "${timeout_sec}s" "$@"
    else
        "$@"
    fi
}

run_systemctl_bounded() {
    local timeout_sec="$1"
    shift
    run_bounded_command "$timeout_sec" "${SUDO[@]}" systemctl "$@"
}

must() {
    local title="$1"
    shift
    if ! "$@" >> "$LOG_FILE" 2>&1; then
        fail "$title"
        tail -n 25 "$LOG_FILE" >&2 || true
        return 1
    fi
}

run_live_capture_timeout() {
    local timeout_sec="$1"
    local output_file="$2"
    shift 2

    : > "$output_file"
    if command_exists timeout; then
        timeout --foreground "${timeout_sec}s" "$@" 2>&1 | tee -a "$LOG_FILE" "$output_file"
        return "${PIPESTATUS[0]}"
    fi

    "$@" 2>&1 | tee -a "$LOG_FILE" "$output_file"
    return "${PIPESTATUS[0]}"
}

PROGRESS_TOTAL=1
PROGRESS_CURRENT=0
PROGRESS_WIDTH=26
PROGRESS_CLEAR=""
PROGRESS_GREEN=""
PROGRESS_PURPLE=""
PROGRESS_RED=""
PROGRESS_DIM=""
PROGRESS_NC=""

init_progress_style() {
    [[ -t 1 ]] || return 0
    command -v tput >/dev/null 2>&1 || return 0
    [[ "${TERM:-}" != "dumb" ]] || return 0

    PROGRESS_CLEAR="$(tput el 2>/dev/null || true)"
    PROGRESS_GREEN="$(tput setaf 2 2>/dev/null || true)"
    PROGRESS_PURPLE="$(tput setaf 5 2>/dev/null || true)"
    PROGRESS_RED="$(tput setaf 1 2>/dev/null || true)"
    PROGRESS_DIM="$(tput dim 2>/dev/null || true)"
    PROGRESS_NC="$(tput sgr0 2>/dev/null || true)"
}

progress_bar() {
    local percent="$1"
    local filled empty bar gap
    filled=$(( percent * PROGRESS_WIDTH / 100 ))
    empty=$(( PROGRESS_WIDTH - filled ))
    printf -v bar '%*s' "$filled" ''
    printf -v gap '%*s' "$empty" ''
    bar="${bar// /#}"
    gap="${gap// /-}"
    printf '%s%s' "$bar" "$gap"
}

progress_line() {
    local percent="$1"
    local title="$2"
    local frame="$3"
    local frame_color="$PROGRESS_PURPLE"
    local bar_color="$PROGRESS_GREEN"

    if [[ "$frame" == "OK" ]]; then
        frame_color="$PROGRESS_GREEN"
    elif [[ "$frame" == "!" ]]; then
        frame_color="$PROGRESS_RED"
    fi

    printf '\r%s%s%s%s %3d%% [%s%s%s] %s%s%s' \
        "$PROGRESS_CLEAR" \
        "$frame_color" "$frame" "$PROGRESS_NC" \
        "$percent" \
        "$bar_color" "$(progress_bar "$percent")" "$PROGRESS_NC" \
        "$PROGRESS_DIM" "$title" "$PROGRESS_NC"
}

progress_start() {
    PROGRESS_TOTAL="$1"
    PROGRESS_CURRENT=0
    init_progress_style
    echo
}

progress_step() {
    local title="$1"
    shift

    local from to shown pid rc frame_idx frame started_at elapsed last_elapsed=-1 display_title
    local frames=('|' '/' '-' '\')
    from=$(( PROGRESS_CURRENT * 100 / PROGRESS_TOTAL ))
    to=$(( (PROGRESS_CURRENT + 1) * 100 / PROGRESS_TOTAL ))
    shown="$from"
    frame_idx=0
    started_at=$SECONDS
    display_title="$title"

    if [[ ! -t 1 ]]; then
        printf '[..] %3d%% [%s] %s\n' "$to" "$(progress_bar "$to")" "$title"
        if "$@" >> "$LOG_FILE" 2>&1; then
            PROGRESS_CURRENT=$(( PROGRESS_CURRENT + 1 ))
            printf '[OK] %s\n' "$title"
            return 0
        fi
        fail "$title"
        tail -n 25 "$LOG_FILE" >&2 || true
        return 1
    fi

    ("$@") >> "$LOG_FILE" 2>&1 &
    pid=$!

    while jobs -pr | grep -qx "$pid"; do
        elapsed=$(( SECONDS - started_at ))
        if (( elapsed != last_elapsed )); then
            display_title="${title} ($(format_duration "$elapsed"))"
            last_elapsed="$elapsed"
        fi
        frame="${frames[$frame_idx]}"
        progress_line "$shown" "$display_title" "$frame"
        sleep 0.12
        frame_idx=$(( (frame_idx + 1) % 4 ))
        if (( shown < to - 1 )); then
            shown=$(( shown + 1 ))
        fi
    done

    if wait "$pid"; then
        rc=0
    else
        rc=$?
    fi

    if (( rc != 0 )); then
        progress_line "$shown" "$title" '!'
        echo
        fail "$title"
        tail -n 25 "$LOG_FILE" >&2 || true
        return "$rc"
    fi

    PROGRESS_CURRENT=$(( PROGRESS_CURRENT + 1 ))
    progress_line "$to" "$title" 'OK'
}

parallel_run_tasks() {
    local parent_log="$LOG_FILE"
    local allow_fail="${KTO_PARALLEL_ALLOW_FAIL:-}"
    local tmp_dir idx title fn log pid rc critical_failed=0 optional_failed=0 joined
    local -a pids=()
    local -a titles=()
    local -a logs=()
    local -a failed_critical=()
    local -a failed_optional=()

    tmp_dir="$(mktemp -d)"

    while (( $# >= 2 )); do
        title="$1"
        fn="$2"
        shift 2
        idx="${#pids[@]}"
        log="${tmp_dir}/task-${idx}.log"
        (
            LOG_FILE="$log"
            echo "===== parallel ${title} $(date -Is) =====" >> "$LOG_FILE"
            "$fn"
        ) &
        pid="$!"
        pids+=("$pid")
        titles+=("$title")
        logs+=("$log")
    done

    for idx in "${!pids[@]}"; do
        if wait "${pids[$idx]}"; then
            echo "[OK] parallel: ${titles[$idx]}" >> "$parent_log"
        else
            rc=$?
            echo "[ERR] parallel: ${titles[$idx]} rc=${rc}" >> "$parent_log"
            if [[ -n "$allow_fail" && ",${allow_fail}," == *",${titles[$idx]},"* ]]; then
                optional_failed=1
                failed_optional+=("${titles[$idx]}")
            else
                critical_failed=1
                failed_critical+=("${titles[$idx]}")
            fi
        fi
    done

    for idx in "${!logs[@]}"; do
        {
            echo
            echo "===== parallel log: ${titles[$idx]} ====="
            cat "${logs[$idx]}" 2>/dev/null || true
        } >> "$parent_log"
    done

    if (( optional_failed != 0 )); then
        joined=""
        {
            echo
            echo "[WARN] parallel block finished with non-critical errors:"
            for title in "${failed_optional[@]}"; do
                echo " - ${title}"
                joined+="${joined:+, }${title}"
            done
        } >> "$parent_log"
        warn "Необязательный этап завершился с ошибкой (будет перепроверен): ${joined}"
    fi

    if (( critical_failed != 0 )); then
        joined=""
        {
            echo
            echo "[ERROR] parallel block failed in critical tasks:"
            for title in "${failed_critical[@]}"; do
                echo " - ${title}"
                joined+="${joined:+, }${title}"
            done
        } >> "$parent_log"
        fail "Ошибка параллельного этапа: ${joined}"
    fi

    rm -rf "$tmp_dir"
    (( critical_failed == 0 ))
}

command_exists() {
    command -v "$1" >/dev/null 2>&1
}

write_root_file_mode() {
    local mode="$1"
    local path="$2"
    local tmp rc
    tmp="$(mktemp)"
    cat > "$tmp"
    if "${SUDO[@]}" install -m "$mode" "$tmp" "$path" >> "$LOG_FILE" 2>&1; then
        rm -f "$tmp"
        return 0
    else
        rc=$?
        rm -f "$tmp"
        return "$rc"
    fi
}

write_root_file() {
    local path="$1"
    write_root_file_mode 0644 "$path"
}

ROOT_FILE_UPDATED=0

write_root_file_mode_if_changed() {
    local mode="$1"
    local path="$2"
    local tmp rc

    ROOT_FILE_UPDATED=0
    tmp="$(mktemp)"
    cat > "$tmp"
    if command_exists cmp && "${SUDO[@]}" cmp -s "$tmp" "$path" 2>/dev/null; then
        rm -f "$tmp"
        return 0
    fi
    if "${SUDO[@]}" install -m "$mode" "$tmp" "$path" >> "$LOG_FILE" 2>&1; then
        ROOT_FILE_UPDATED=1
        rm -f "$tmp"
        return 0
    else
        rc=$?
        rm -f "$tmp"
        return "$rc"
    fi
}

write_root_file_if_changed() {
    local path="$1"
    write_root_file_mode_if_changed 0644 "$path"
}

run_sysctl_locked() {
    local lock_file="${KTO_SYSCTL_LOCK_FILE:-/run/lock/kto-sysctl.lock}"
    if command_exists flock && "${SUDO[@]}" mkdir -p "$(dirname "$lock_file")" >/dev/null 2>&1; then
        cmd "${SUDO[@]}" flock -w 30 "$lock_file" sysctl "$@"
    else
        cmd "${SUDO[@]}" sysctl "$@"
    fi
}

install_asset_file() {
    local relative_path="$1"
    local target_path="$2"
    local mode="$3"
    local local_path="${SCRIPT_DIR}/${relative_path}"
    local raw_url="${KTO_RAW_BASE%/}/${relative_path}"
    local tmp
    local -a download_options=(--connect-timeout 10 --max-time 60 --retry 2 --retry-delay 2)
    if [[ "${4:-}" == "bounded" ]]; then
        download_options=(-q -4 --connect-timeout 5 --max-time 30 --retry 2 --retry-max-time 60)
    fi

    if [[ ! "$raw_url" =~ ^https:// ]] && [[ "${KTO_ALLOW_INSECURE_UPDATE_URL:-0}" != "1" ]]; then
        fail "Небезопасный URL asset: ${raw_url}"
        return 1
    fi

    if [[ -f "$local_path" ]]; then
        if ! "${SUDO[@]}" install -m "$mode" "$local_path" "$target_path" >> "$LOG_FILE" 2>&1; then
            fail "Не смог установить asset: ${relative_path}"
            return 1
        fi
        return
    fi

    if ! command_exists curl; then
        apt_install_with_update_if_missing curl
    fi

    tmp="$(mktemp)"
    if ! curl "${download_options[@]}" -fsSL "$raw_url" -o "$tmp" >> "$LOG_FILE" 2>&1; then
        rm -f "$tmp"
        fail "Не смог скачать asset: ${relative_path}"
        return 1
    fi
    if ! "${SUDO[@]}" install -m "$mode" "$tmp" "$target_path" >> "$LOG_FILE" 2>&1; then
        rm -f "$tmp"
        fail "Не смог установить asset: ${relative_path}"
        return 1
    fi
    rm -f "$tmp"
}

legacy_suffix() {
    printf '\166\160\156'
}

legacy_path() {
    local name="$1"
    local suffix
    suffix="$(legacy_suffix)"
    case "$name" in
        config) printf '/etc/kto-%s.conf\n' "$suffix" ;;
        log-root) printf '/var/log/kto-%s-tune.log\n' "$suffix" ;;
        log-tmp) printf '/tmp/kto-%s-tune.log\n' "$suffix" ;;
        logrotate) printf '/etc/logrotate.d/kto-%s\n' "$suffix" ;;
        sysctl) printf '/etc/sysctl.d/99-%s-tuning.conf\n' "$suffix" ;;
        limits) printf '/etc/security/limits.d/99-%s-limits.conf\n' "$suffix" ;;
        systemd-limits) printf '/etc/systemd/system.conf.d/99-%s-limits.conf\n' "$suffix" ;;
        user-limits) printf '/etc/systemd/user.conf.d/99-%s-limits.conf\n' "$suffix" ;;
        *) return 1 ;;
    esac
}

migrate_superseded_file() {
    local old_path="$1"
    local new_path="$2"
    local mode="${3:-0644}"

    "${SUDO[@]}" test -e "$old_path" 2>/dev/null || return 1
    if ! "${SUDO[@]}" test -e "$new_path" 2>/dev/null; then
        cmd "${SUDO[@]}" cp -a "$old_path" "$new_path" || return 1
        cmd "${SUDO[@]}" chmod "$mode" "$new_path" || true
    fi
    cmd "${SUDO[@]}" rm -f "$old_path" || true
    return 0
}

migrate_superseded_log() {
    local old_path="$1"

    "${SUDO[@]}" test -s "$old_path" 2>/dev/null || return 1
    if [[ "$old_path" != "$LOG_FILE" ]]; then
        cmd "${SUDO[@]}" sh -c 'cat "$1" >> "$2"' sh "$old_path" "$LOG_FILE" || true
    fi
    cmd "${SUDO[@]}" rm -f "$old_path" || true
}

migrate_superseded_kto_state() {
    local changed=0
    local old_logrotate

    migrate_superseded_file "$(legacy_path config)" "$CONFIG_FILE" 0600 && changed=1 || true
    migrate_superseded_file "$(legacy_path sysctl)" "$KTO_TUNING_SYSCTL_CONF" 0644 && changed=1 || true
    migrate_superseded_file "$(legacy_path limits)" "$KTO_LIMITS_CONF" 0644 && changed=1 || true
    migrate_superseded_file "$(legacy_path systemd-limits)" "$KTO_SYSTEMD_LIMITS_CONF" 0644 && changed=1 || true
    migrate_superseded_file "$(legacy_path user-limits)" "$KTO_USER_LIMITS_CONF" 0644 && changed=1 || true

    old_logrotate="$(legacy_path logrotate)"
    if "${SUDO[@]}" test -e "$old_logrotate" 2>/dev/null; then
        if ! "${SUDO[@]}" test -e "$KTO_LOGROTATE_CONF" 2>/dev/null; then
            write_root_file "$KTO_LOGROTATE_CONF" <<EOF
$LOG_FILE {
    size 10M
    rotate 5
    missingok
    notifempty
    compress
    delaycompress
    copytruncate
}
EOF
        fi
        cmd "${SUDO[@]}" rm -f "$old_logrotate" || true
        changed=1
    fi
    migrate_superseded_log "$(legacy_path log-root)" || true
    migrate_superseded_log "$(legacy_path log-tmp)" || true

    if (( changed == 1 )); then
        run_sysctl_locked --system || true
        cmd "${SUDO[@]}" systemctl daemon-reload || true
    fi
}

valid_machine_mode() {
    [[ "$1" == "node" || "$1" == "whitelist" || "$1" == "panel" ]]
}

managed_ssh_changes_enabled() {
    [[ "$MACHINE_MODE" != "node" ]] && ! google_cloud_detected
}

valid_node_profile() {
    [[ "$1" == "reality" || "$1" == "hysteria2" || "$1" == "reality_hysteria2" ]]
}

node_profile_label() {
    case "${NODE_PROFILE:-}" in
        reality) echo "Reality" ;;
        hysteria2) echo "Hysteria2" ;;
        reality_hysteria2) echo "Reality + Hysteria2" ;;
        *) echo "-" ;;
    esac
}

node_profile_includes_reality() {
    [[ "${NODE_PROFILE:-}" == "reality" || "${NODE_PROFILE:-}" == "reality_hysteria2" ]]
}

node_profile_includes_hysteria2() {
    [[ "${NODE_PROFILE:-}" == "hysteria2" || "${NODE_PROFILE:-}" == "reality_hysteria2" ]]
}

haproxy_mode_supported() {
    [[ "$MACHINE_MODE" == "whitelist" ]] ||
        { [[ "$MACHINE_MODE" == "node" ]] && node_profile_includes_reality; }
}

haproxy_base_port() {
    if [[ "$MACHINE_MODE" == "node" ]] && node_profile_includes_reality; then
        echo "8443"
    else
        echo "443"
    fi
}

config_label() {
    if [[ "$MACHINE_MODE" == "node" ]]; then
        echo "node / $(node_profile_label)"
    else
        echo "$MACHINE_MODE"
    fi
}

config_get() {
    local key="$1"
    local file="${2:-$CONFIG_FILE}"
    "${SUDO[@]}" awk -v key="$key" -F= '
        $1 == key {
            value = $0
            sub(/^[^=]*=/, "", value)
            gsub(/^"/, "", value)
            gsub(/"$/, "", value)
            gsub(/\\"/, "\"", value)
            gsub(/\\\$/, "$", value)
            gsub(/\\`/, "`", value)
            gsub(/\\\\/, "\\", value)
            print value
            exit
        }
    ' "$file" 2>/dev/null || true
}

escape_config_value() {
    local value="$1"
    value="${value//\\/\\\\}"
    value="${value//\"/\\\"}"
    value="${value//\$/\\\$}"
    value="${value//\`/\\\`}"
    printf '%s\n' "$value"
}

generate_node_uuid() {
    local value=""
    if [[ -r /proc/sys/kernel/random/uuid ]]; then
        read -r value < /proc/sys/kernel/random/uuid || true
    elif command_exists uuidgen; then
        value="$(uuidgen 2>/dev/null || true)"
    fi
    printf '%s\n' "${value,,}"
}

text_has_replacement_char() {
    [[ "$1" == *$'\357\277\275'* ]]
}

text_is_valid_utf8() {
    if ! command -v iconv >/dev/null 2>&1; then
        return 0
    fi
    printf '%s' "$1" | iconv -f UTF-8 -t UTF-8 >/dev/null 2>&1
}

text_has_bad_utf8() {
    text_has_replacement_char "$1" || ! text_is_valid_utf8 "$1"
}

load_machine_mode() {
    local saved_mode="" saved_profile="" saved_api_url="" saved_api_token="" source_file="$CONFIG_FILE"

    if [[ -n "$MACHINE_MODE" ]]; then
        if ! valid_machine_mode "$MACHINE_MODE"; then
            warn "KTO_MACHINE_MODE должен быть node, whitelist или panel. Игнорирую."
            MACHINE_MODE=""
        fi
    fi

    if [[ -n "$NODE_PROFILE" ]]; then
        if ! valid_node_profile "$NODE_PROFILE"; then
            warn "KTO_NODE_PROFILE должен быть reality, hysteria2 или reality_hysteria2. Игнорирую."
            NODE_PROFILE=""
        fi
    fi

    saved_mode="$("${SUDO[@]}" awk -F= '$1=="MACHINE_MODE"{gsub(/"/,"",$2); print $2; exit}' "$source_file" 2>/dev/null || true)"
    if [[ -z "$MACHINE_MODE" ]] && valid_machine_mode "$saved_mode"; then
        MACHINE_MODE="$saved_mode"
    fi

    saved_profile="$("${SUDO[@]}" awk -F= '$1=="NODE_PROFILE"{gsub(/"/,"",$2); print $2; exit}' "$source_file" 2>/dev/null || true)"
    if [[ -z "$NODE_PROFILE" ]] && valid_node_profile "$saved_profile"; then
        NODE_PROFILE="$saved_profile"
    fi

    saved_api_url="$(config_get REMNA_API_URL "$source_file")"
    if [[ -z "${KTO_REMNA_API_URL:-}" && -n "$saved_api_url" ]]; then
        REMNA_API_URL="$saved_api_url"
    fi

    saved_api_token="$(config_get REMNA_API_TOKEN "$source_file")"
    if [[ -z "${KTO_REMNA_API_TOKEN:-}" && -n "$saved_api_token" ]]; then
        REMNA_API_TOKEN="$saved_api_token"
    fi

    if [[ "$MACHINE_MODE" != "node" ]]; then
        NODE_PROFILE=""
    fi
}

save_machine_mode() {
    local safe_mode safe_profile safe_url safe_token
    safe_mode="$(escape_config_value "$MACHINE_MODE")"
    safe_profile="$(escape_config_value "$NODE_PROFILE")"
    safe_url="$(escape_config_value "$REMNA_API_URL")"
    safe_token="$(escape_config_value "$REMNA_API_TOKEN")"

    write_root_file_mode 0600 "$CONFIG_FILE" <<EOF
MACHINE_MODE="$safe_mode"
NODE_PROFILE="$safe_profile"
REMNA_API_URL="$safe_url"
REMNA_API_TOKEN="$safe_token"
EOF
}

compose_down_dir() {
    local dir="$1"
    if command_exists docker && "${SUDO[@]}" test -f "$dir/docker-compose.yml" 2>/dev/null; then
        (cd "$dir" && "${SUDO[@]}" docker compose down -v --remove-orphans) >> "$LOG_FILE" 2>&1 || true
    fi
}

clear_runtime_dir() {
    local dir="$1"
    case "$dir" in
        "$REMNA_DIR"|/opt/caddy|/opt/nginx-selfsteal)
            cmd "${SUDO[@]}" mkdir -p -- "$dir" || true
            cmd "${SUDO[@]}" find "$dir" -mindepth 1 -exec rm -rf -- {} + || true
            ;;
        *)
            warn "Пропускаю небезопасный путь очистки: $dir"
            ;;
    esac
}

cleanup_runtime_state() {
    need_root
    stage "Очищаю старую установку"

    compose_down_dir "$REMNA_DIR"
    compose_down_dir /opt/caddy
    compose_down_dir /opt/nginx-selfsteal

    if command_exists docker; then
        for container in "$REMNA_CONTAINER" caddy-selfsteal nginx-selfsteal; do
            cmd "${SUDO[@]}" docker rm -f "$container" || true
        done
    fi

    clear_runtime_dir "$REMNA_DIR"
    clear_runtime_dir /opt/caddy
    clear_runtime_dir /opt/nginx-selfsteal

    cmd "${SUDO[@]}" find /opt -maxdepth 1 -type d -name 'selfsteal-backup-*' -exec rm -rf -- {} + || true
    cmd "${SUDO[@]}" rm -f /dev/shm/nginx.sock || true
    cmd "${SUDO[@]}" systemctl disable --now haproxy || true

    if command_exists ufw; then
        cmd "${SUDO[@]}" ufw allow 443/tcp || true
        if [[ "$MACHINE_MODE" == "node" ]]; then
            cmd "${SUDO[@]}" ufw allow 443/udp || true
            cmd "${SUDO[@]}" ufw allow "${NODE_PORT}/tcp" || true
        else
            cmd "${SUDO[@]}" ufw --force delete allow 443/udp || true
            cmd "${SUDO[@]}" ufw --force delete allow "${NODE_PORT}/tcp" || true
        fi
        cmd "${SUDO[@]}" ufw --force delete allow 80/tcp || true
    fi
}

select_node_profile() {
    local raw_choice=""

    while true; do
        MENU_LABELS=("Reality" "Hysteria2" "Reality + Hysteria2")
        MENU_ACTIONS=("reality" "hysteria2" "reality_hysteria2")
        menu_select "ПРОФИЛЬ НОДЫ" ""
        case "$MENU_SELECTED_ACTION" in
            reality|hysteria2|reality_hysteria2)
                NODE_PROFILE="$MENU_SELECTED_ACTION"
                break
                ;;
            __eof__)
                return 1
                ;;
            __invalid__:*)
                raw_choice="${MENU_SELECTED_ACTION#__invalid__:}"
                case "$raw_choice" in
                    reality|Reality)
                        NODE_PROFILE="reality"
                        break
                        ;;
                    hysteria2|Hysteria2|hysteria|Hysteria)
                        NODE_PROFILE="hysteria2"
                        break
                        ;;
                    reality_hysteria2|reality+hysteria2|Reality+Hysteria2|combo|hybrid)
                        NODE_PROFILE="reality_hysteria2"
                        break
                        ;;
                esac
                fail "Неверный выбор"
                sleep 1
                ;;
            *)
                fail "Неверный выбор"
                sleep 1
                ;;
        esac
    done
}

select_machine_mode() {
    local raw_choice=""

    while true; do
        MENU_LABELS=("node" "whitelist" "panel")
        MENU_ACTIONS=("node" "whitelist" "panel")
        menu_select "РЕЖИМ МАШИНЫ" ""
        case "$MENU_SELECTED_ACTION" in
            node)
                MACHINE_MODE="node"
                break
                ;;
            whitelist)
                MACHINE_MODE="whitelist"
                NODE_PROFILE=""
                break
                ;;
            panel)
                MACHINE_MODE="panel"
                NODE_PROFILE=""
                break
                ;;
            __eof__)
                return 1
                ;;
            __invalid__:*)
                raw_choice="${MENU_SELECTED_ACTION#__invalid__:}"
                case "$raw_choice" in
                    node)
                        MACHINE_MODE="node"
                        break
                        ;;
                    whitelist)
                        MACHINE_MODE="whitelist"
                        NODE_PROFILE=""
                        break
                        ;;
                    panel)
                        MACHINE_MODE="panel"
                        NODE_PROFILE=""
                        break
                        ;;
                esac
                fail "Неверный выбор"
                sleep 1
                ;;
            *)
                fail "Неверный выбор"
                sleep 1
                ;;
        esac
    done

    if [[ "$MACHINE_MODE" == "node" ]]; then
        select_node_profile
    fi

    need_root
    save_machine_mode
}

reconfigure_machine_mode() {
    local old_mode="$MACHINE_MODE"
    local old_profile="$NODE_PROFILE"

    select_machine_mode

    if [[ "$old_mode" != "$MACHINE_MODE" || "$old_profile" != "$NODE_PROFILE" ]]; then
        header
        stage "Применяю новый конфиг"
        if [[ "$MACHINE_MODE" == "panel" || "$old_mode" == "panel" ]]; then
            warn "Автоочистка рантайма пропущена для режима panel."
        else
            cleanup_runtime_state
        fi
        save_machine_mode
        echo
        ok "Конфиг обновлён: $(config_label)"
        if [[ "$MACHINE_MODE" != "panel" && "$old_mode" != "panel" ]]; then
            ok "Старая нода/SelfSteal очищены"
        fi
    else
        echo
        ok "Настройки не изменились"
    fi
}

settings_menu() {
    local labels=() actions=() cursor=0

    while true; do
        labels=(
            "Проверка системы"
            "Очистка диска"
            "SSH: включить пароль root (ключи сохранить)"
            "Возвращение root"
            "SSH: сменить порт + вход по ключу"
            "SSH: только ключ всем (офнуть пароли)"
        )
        actions=(
            "system-check"
            "disk-clean"
            "ssh-password"
            "return-root"
            "ssh-port-key"
            "ssh-key-only"
        )
        if [[ "$MACHINE_MODE" == "panel" ]]; then
            labels+=("Удалить HAProxy / Nginx / Docker")
            actions+=("server-cleanup")
        fi
        labels+=("Изменение режима")
        actions+=("mode")

        MENU_LABELS=("${labels[@]}")
        MENU_ACTIONS=("${actions[@]}")
        menu_select "СИСТЕМА И SSH" "Назад" "" "$cursor"
        cursor="$MENU_SELECTED_INDEX"

        case "$MENU_SELECTED_ACTION" in
            system-check)
                system_check || true
                ;;
            disk-clean)
                clean_disk_now || true
                menu_pause
                ;;
            ssh-password)
                enable_ssh_password || true
                menu_pause
                ;;
            return-root)
                return_root_access || true
                menu_pause
                ;;
            ssh-port-key)
                configure_ssh_port_and_key || true
                menu_pause
                ;;
            ssh-key-only)
                configure_ssh_key_only || true
                menu_pause
                ;;
            server-cleanup)
                server_cleanup_menu || true
                ;;
            mode)
                reconfigure_machine_mode || true
                menu_pause
                ;;
            __back__|__eof__)
                return 0
                ;;
            *)
                fail "Неверный выбор"
                if ! menu_is_interactive; then
                    return 1
                fi
                sleep 1
                ;;
        esac
    done
}

ensure_machine_mode() {
    load_machine_mode
    if ! valid_machine_mode "$MACHINE_MODE"; then
        select_machine_mode
    elif [[ "$MACHINE_MODE" == "node" ]] && ! valid_node_profile "$NODE_PROFILE"; then
        select_node_profile
        need_root
        save_machine_mode
    fi
}

require_node_mode() {
    if [[ "$MACHINE_MODE" != "node" ]]; then
        fail "Этот пункт доступен только для режима node."
        exit 1
    fi
}

require_hysteria2_profile() {
    require_node_mode
    if ! node_profile_includes_hysteria2; then
        fail "SSL доступен только для профилей Hysteria2 и Reality + Hysteria2."
        exit 1
    fi
}

require_reality_profile() {
    require_node_mode
    if ! node_profile_includes_reality; then
        fail "SelfSteal доступен только для профилей Reality и Reality + Hysteria2."
        exit 1
    fi
}

require_whitelist_mode() {
    if [[ "$MACHINE_MODE" != "whitelist" ]]; then
        fail "Этот пункт доступен только для режима whitelist."
        exit 1
    fi
}

require_haproxy_mode() {
    if ! haproxy_mode_supported; then
        fail "HAProxy доступен для whitelist, Reality и Reality + Hysteria2."
        exit 1
    fi
}

require_push_mode() {
    if [[ "$MACHINE_MODE" != "node" && "$MACHINE_MODE" != "whitelist" ]]; then
        fail "Этот пункт доступен только для режима node или whitelist."
        exit 1
    fi
}

require_panel_mode() {
    if [[ "$MACHINE_MODE" != "panel" ]]; then
        fail "Этот пункт доступен только для режима panel."
        exit 1
    fi
}

apt_update_quiet() {
    if [[ "$APT_UPDATED" == "1" ]]; then
        echo "apt update skipped: cache already refreshed" >> "$LOG_FILE"
        return 0
    fi
    apt_update_force
}

apt_update_force() {
    wait_for_apt_locks || true
    "${SUDO[@]}" apt-get -o DPkg::Lock::Timeout=600 update >> "$LOG_FILE" 2>&1
    APT_UPDATED=1
}

package_installed() {
    local pkg="$1"
    dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q "install ok installed"
}

wait_for_apt_locks() {
    local waited=0
    local lock_info
    local locks=(
        /var/lib/apt/lists/lock
        /var/cache/apt/archives/lock
        /var/lib/dpkg/lock
        /var/lib/dpkg/lock-frontend
    )

    command_exists fuser || return 0
    while "${SUDO[@]}" fuser "${locks[@]}" >/dev/null 2>&1; do
        if (( waited == 0 )); then
            warn "apt занят другим процессом, жду освобождения lock."
        elif (( waited % 30 == 0 )); then
            lock_info="$("${SUDO[@]}" fuser "${locks[@]}" 2>/dev/null | tr '\n' ' ' | tr -s ' ' || true)"
            warn "apt всё ещё занят (${waited}s). ${lock_info}"
        fi
        if (( waited >= 600 )); then
            echo "apt lock wait timeout" >> "$LOG_FILE"
            return 1
        fi
        sleep 2
        waited=$(( waited + 2 ))
    done
}

apt_install_quiet() {
    local missing=() pkg
    local restart_env=()
    for pkg in "$@"; do
        if ! package_installed "$pkg"; then
            missing+=("$pkg")
        fi
    done

    if [[ ${#missing[@]} -eq 0 ]]; then
        echo "apt install skipped: already installed: $*" >> "$LOG_FILE"
        return 0
    fi

    wait_for_apt_locks || true
    # sudo may strip these settings unless they are passed to env explicitly.
    if [[ -n "${NEEDRESTART_MODE:-}" ]]; then
        restart_env+=("NEEDRESTART_MODE=$NEEDRESTART_MODE")
    fi
    if [[ -n "${NEEDRESTART_SUSPEND:-}" ]]; then
        restart_env+=("NEEDRESTART_SUSPEND=$NEEDRESTART_SUSPEND")
    fi
    "${SUDO[@]}" env DEBIAN_FRONTEND=noninteractive \
        ${restart_env[@]+"${restart_env[@]}"} \
        apt-get -o DPkg::Lock::Timeout=600 install -y \
        -o Dpkg::Options::="--force-confdef" \
        -o Dpkg::Options::="--force-confold" \
        ${missing[@]+"${missing[@]}"} >> "$LOG_FILE" 2>&1
}

apt_install_with_update_if_missing() {
    local missing=() pkg
    for pkg in "$@"; do
        if ! package_installed "$pkg"; then
            missing+=("$pkg")
        fi
    done

    if [[ ${#missing[@]} -eq 0 ]]; then
        echo "apt install skipped: already installed: $*" >> "$LOG_FILE"
        return 0
    fi

    if ! apt_update_quiet; then
        warn "apt update не прошёл, пробую ставить пакеты по текущему кешу apt."
    fi
    apt_install_quiet "${missing[@]}"
}

google_cloud_detected() {
    local markers
    case "$(uname -r)" in
        *-gcp|*-gcp-*|*-gke|*-gke-*) return 0 ;;
    esac
    # DMI/cloud-init still identify GCE after a custom kernel has been installed.
    # Do not query the metadata service: detection must also work without networking.
    markers="$(cat /sys/class/dmi/id/product_name /sys/class/dmi/id/sys_vendor \
        /var/lib/cloud/instance/datasource 2>/dev/null || true)"
    grep -qiE 'Google Compute Engine|^Google$|DataSourceGCE' <<< "$markers"
}

xanmod_boot_changes_present() {
    local path
    [[ "$(uname -r)" == *xanmod* ]] && return 0
    for path in "$XANMOD_GRUB_DEFAULT_FILE" /boot/vmlinuz-*xanmod* /lib/modules/*xanmod*; do
        [[ ! -e "$path" ]] || return 0
    done
    # Include unfinished installations before dpkg --configure -a can resume them.
    dpkg-query -W -f='${Status}\n' 'linux-*xanmod*' 2>/dev/null |
        grep -Eq ' (installed|unpacked|half-installed|half-configured|triggers-awaited|triggers-pending)$'
}

opt_cloud_boot_preflight() {
    google_cloud_detected || return 0
    if xanmod_boot_changes_present; then
        fail "GCloud: найдены XanMod или его настройки GRUB от прошлого запуска."
        warn "STOP: сначала проверь загрузку штатного linux-gcp через Serial console; не делай reboot вслепую."
        warn "Ядра и GRUB автоматически не удаляю. Инструкция: docs/gcloud-optimization.md"
        return 1
    fi
    ok "GCloud: сохраняю штатное ядро, GRUB, SSH, DNS и IPv6."
}

xanmod_kernel_versions() {
    find /lib/modules -mindepth 1 -maxdepth 1 -type d -printf '%f\n' 2>/dev/null |
        grep -E 'xanmod' | LC_ALL=C sort -V
}

xanmod_latest_version() {
    xanmod_kernel_versions | tail -n 1
}

xanmod_installed() {
    local version
    package_installed "$XANMOD_PACKAGE" || return 1
    version="$(xanmod_latest_version)"
    [[ -n "$version" ]] || return 1
    [[ -s "/boot/vmlinuz-${version}" && -d "/lib/modules/${version}" ]]
}

xanmod_source_configured() {
    [[ -s "$XANMOD_SOURCE_FILE" && -s "$XANMOD_KEYRING" ]] &&
        grep -Fq "$XANMOD_REPO_URL" "$XANMOD_SOURCE_FILE" 2>/dev/null
}

xanmod_x64v3_supported() {
    local loader output flags required flag

    for loader in /lib64/ld-linux-x86-64.so.2 /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2; do
        [[ -x "$loader" ]] || continue
        output="$(LC_ALL=C "$loader" --help 2>/dev/null || true)"
        if grep -Eq 'x86-64-v3[[:space:]]+\(supported' <<< "$output"; then
            return 0
        fi
        if grep -Eq 'x86-64-v3[[:space:]]+\(NOT supported' <<< "$output"; then
            return 1
        fi
    done

    flags=" $(awk -F: '/^flags[[:space:]]*:/ { print $2; exit }' /proc/cpuinfo 2>/dev/null) "
    required=(avx avx2 bmi1 bmi2 f16c fma movbe xsave)
    for flag in "${required[@]}"; do
        [[ "$flags" == *" ${flag} "* ]] || return 1
    done
    [[ "$flags" == *" abm "* || "$flags" == *" lzcnt "* ]]
}

secure_boot_enabled() {
    local state efivar value
    if command_exists mokutil; then
        state="$(LC_ALL=C mokutil --sb-state 2>/dev/null || true)"
        grep -qi 'SecureBoot enabled' <<< "$state"
        return
    fi
    efivar="$(find /sys/firmware/efi/efivars -maxdepth 1 -type f -name 'SecureBoot-*' 2>/dev/null | head -n 1)"
    [[ -n "$efivar" ]] || return 1
    value="$(od -An -t u1 -j 4 -N 1 "$efivar" 2>/dev/null | tr -d '[:space:]' || true)"
    [[ "$value" == "1" ]]
}

xanmod_boot_free_mb() {
    df -Pm /boot 2>/dev/null | awk 'NR == 2 { print $4; exit }'
}

xanmod_root_free_mb() {
    df -Pm / 2>/dev/null | awk 'NR == 2 { print $4; exit }'
}

managed_ssh_port() {
    local port=""
    if [[ -r "$KTO_SSH_PORT_FILE" ]]; then
        port="$(awk 'NR == 1 { print $1; exit }' "$KTO_SSH_PORT_FILE" 2>/dev/null || true)"
    elif [[ ${EUID:-$(id -u)} -ne 0 ]]; then
        port="$("${SUDO[@]}" awk 'NR == 1 { print $1; exit }' "$KTO_SSH_PORT_FILE" 2>/dev/null || true)"
    fi
    if [[ "$port" =~ ^[0-9]+$ ]] && (( 10#$port >= 1 && 10#$port <= 65535 )); then
        printf '%d\n' "$((10#$port))"
    fi
}

detect_ssh_port() {
    local port=""
    port="$(managed_ssh_port || true)"
    if [[ -z "$port" ]] && command_exists sshd; then
        port="$(sshd -T 2>/dev/null | awk '/^port / {print $2; exit}' || true)"
    fi
    if [[ -z "$port" && -r /etc/ssh/sshd_config ]]; then
        port="$(awk 'tolower($1)=="port" && $1 !~ /^#/ {print $2; exit}' /etc/ssh/sshd_config 2>/dev/null || true)"
    fi
    if [[ ! "$port" =~ ^[0-9]+$ ]] || (( 10#$port < 1 || 10#$port > 65535 )); then
        port=22
    fi
    printf '%d\n' "$((10#$port))"
}

ssh_port_is_listening() {
    local port="$1"
    command_exists ss || return 1
    ss -H -ltn 2>/dev/null |
        awk -v wanted="$port" '
            {
                address = $4
                sub(/^.*:/, "", address)
                if (address == wanted) found = 1
            }
            END { exit found ? 0 : 1 }
        '
}

choose_managed_ssh_port() {
    local current min max candidate attempt marker
    marker="$(managed_ssh_port || true)"
    if [[ -n "$marker" ]]; then
        printf '%s\n' "$marker"
        return 0
    fi

    current="$(detect_ssh_port)"
    if [[ "$current" =~ ^[0-9]+$ ]] && (( current != 22 )) && ssh_port_is_listening "$current"; then
        printf '%s\n' "$current"
        return 0
    fi

    min="$KTO_SSH_PORT_MIN"
    max="$KTO_SSH_PORT_MAX"
    [[ "$min" =~ ^[0-9]+$ ]] || min=20000
    [[ "$max" =~ ^[0-9]+$ ]] || max=29999
    min=$((10#$min))
    max=$((10#$max))
    if (( min < 1024 || max > 65535 || min >= max )); then
        min=20000
        max=29999
    fi

    for (( attempt = 0; attempt < 256; attempt++ )); do
        candidate=$(( min + (RANDOM * 32768 + RANDOM) % (max - min + 1) ))
        (( candidate != NODE_PORT )) || continue
        ssh_port_is_listening "$candidate" && continue
        printf '%s\n' "$candidate"
        return 0
    done
    return 1
}

validate_domain() {
    local domain="$1"
    [[ "$domain" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$ ]]
}

ask_domain() {
    local prompt="${1:-Введите домен}"
    local domain
    while true; do
        printf '%s: ' "$prompt" >&2
        read -r domain
        if validate_domain "$domain"; then
            echo "$domain"
            return 0
        fi
        fail "Некорректный домен. Пример: node.domain.com"
    done
}

ask_text() {
    local prompt="$1"
    local default="${2:-}"
    local value
    while true; do
        if [[ -n "$default" ]]; then
            printf '%s [%s]: ' "$prompt" "$default" >&2
        else
            printf '%s: ' "$prompt" >&2
        fi
        read -r value
        value="${value%$'\r'}"
        value="${value:-$default}"
        if [[ -n "$value" ]]; then
            printf '%s\n' "$value"
            return 0
        fi
        fail "Значение не может быть пустым"
    done
}

ask_optional_text() {
    local prompt="$1"
    local default="${2:-}"
    local value
    if [[ -n "$default" ]]; then
        printf '%s [%s]: ' "$prompt" "$default" >&2
    else
        printf '%s: ' "$prompt" >&2
    fi
    read -r value
    value="${value%$'\r'}"
    printf '%s\n' "${value:-$default}"
}

ask_int() {
    local prompt="$1"
    local default="$2"
    local min="${3:-1}"
    local max="${4:-2147483647}"
    local value
    while true; do
        value="$(ask_text "$prompt" "$default")"
        if [[ "$value" =~ ^[0-9]+$ ]] && (( value >= min && value <= max )); then
            echo "$value"
            return 0
        fi
        fail "Некорректное число. Диапазон: ${min}-${max}"
    done
}

generate_secret() {
    if command_exists openssl; then
        openssl rand -hex 32 2>/dev/null && return 0
    fi
    if command_exists od; then
        od -An -N32 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n' && echo && return 0
    fi
    date +%s%N
}

ask_secret_value() {
    local prompt="$1"
    local default="${2:-}"
    local value
    while true; do
        if [[ -n "$default" ]]; then
            printf '%s [сохранён, Enter оставить]: ' "$prompt" >&2
        else
            printf '%s: ' "$prompt" >&2
        fi
        read -r -s value || { kto_tty_restore; return 1; }
        [[ -t 0 ]] && stty echo icanon 2>/dev/null || true
        value="${value%$'\r'}"
        printf '\n' >&2
        if [[ -n "$value" ]]; then
            echo "$value"
            return 0
        fi
        if [[ -n "$default" ]]; then
            echo "$default"
            return 0
        fi
        fail "Значение не может быть пустым"
    done
}

validate_time_hm() {
    [[ "$1" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]]
}

normalize_time_hm() {
    local value="$1"
    value="${value//;/:}"
    value="${value//./:}"
    value="${value//,/:}"
    echo "$value"
}

ask_optional_time_hm() {
    local prompt="$1"
    local default="${2-}"
    local value
    while true; do
        value="$(ask_optional_text "$prompt" "$default")"
        value="$(normalize_time_hm "$value")"
        if [[ -z "$value" ]] || validate_time_hm "$value"; then
            echo "$value"
            return 0
        fi
        fail "Некорректное время. Пример: 00:05 или 23;59"
    done
}

ask_secret_key() {
    local secret
    while true; do
        printf 'Введите SECRET_KEY: ' >&2
        read -r -s secret
        printf '\n' >&2
        if [[ -n "$secret" ]]; then
            echo "$secret"
            return 0
        fi
        fail "SECRET_KEY не может быть пустым"
    done
}

ask_api_token() {
    local token
    while true; do
        printf 'Введите Remnawave API token: ' >&2
        read -r -s token
        printf '\n' >&2
        if [[ -n "$token" ]]; then
            echo "$token"
            return 0
        fi
        fail "API token не может быть пустым"
    done
}

validate_ipv4() {
    local ip="$1" octet
    local octets=()
    [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    IFS=. read -r -a octets <<< "$ip"
    for octet in "${octets[@]}"; do
        (( 10#$octet >= 0 && 10#$octet <= 255 )) || return 1
    done
}

normalize_haproxy_target() {
    local raw="${1:-}" ip port
    raw="${raw#"${raw%%[![:space:]]*}"}"
    raw="${raw%"${raw##*[![:space:]]}"}"
    [[ "$raw" != *[[:space:]]* ]] || return 1
    if [[ "$raw" == *:* ]]; then
        ip="${raw%%:*}"
        port="${raw#*:}"
    else
        ip="$raw"
        port="443"
    fi
    if ! validate_ipv4 "$ip"; then
        ip="${ip,,}"
        ip="${ip%.}"
        (( ${#ip} <= 253 )) || return 1
        [[ "$ip" != *[!a-z0-9.-]* && "$ip" == *[a-z]* ]] || return 1
        validate_domain "$ip" || return 1
    fi
    [[ "$port" =~ ^[0-9]{1,5}$ ]] || return 1
    port=$((10#$port))
    (( port >= 1 && port <= 65535 )) || return 1
    printf '%s:%d\n' "$ip" "$port"
}

render_haproxy_dns_resolvers() {
    cat <<'EOF'

# Managed DNS for hostname backends; keep the hostname in server lines.
resolvers kto_dns
    parse-resolv-conf
    resolve_retries 3
    timeout resolve 1s
    timeout retry 1s
    hold valid 10s
    hold nx 10s
    hold timeout 10s
    hold refused 10s
    hold other 10s
    hold obsolete 10s
EOF
}

normalize_haproxy_target_pool() {
    local raw="${1:-}" item target existing
    local -a items=() targets=()

    raw="${raw//;/,}"
    raw="${raw//[[:space:]]/,}"
    IFS=',' read -r -a items <<< "$raw"
    for item in "${items[@]}"; do
        [[ -n "$item" ]] || continue
        target="$(normalize_haproxy_target "$item" 2>/dev/null || true)"
        [[ -n "$target" ]] || return 1
        for existing in ${targets[@]+"${targets[@]}"}; do
            [[ "$existing" == "$target" ]] && continue 2
        done
        targets+=("$target")
    done

    (( ${#targets[@]} > 0 )) || return 1
    local IFS=','
    printf '%s\n' "${targets[*]}"
}

haproxy_target_pool_count() {
    local normalized
    local -a targets=()
    normalized="$(normalize_haproxy_target_pool "${1:-}" 2>/dev/null || true)"
    [[ -n "$normalized" ]] || return 1
    IFS=',' read -r -a targets <<< "$normalized"
    printf '%d\n' "${#targets[@]}"
}

normalize_haproxy_server_maxconn() {
    local raw="${1:-$HAPROXY_BACKEND_MAXCONN}"
    raw="${raw//[[:space:]]/}"
    case "${raw,,}" in
        ""|0|auto|default|none)
            ;;
        *)
            [[ "$raw" =~ ^[0-9]+$ ]] || return 1
            raw=$((10#$raw))
            (( raw >= 1 && raw <= 10000000 )) || return 1
            ;;
    esac
    printf '%d\n' "$HAPROXY_BACKEND_MAXCONN"
}

haproxy_server_maxconn_label() {
    normalize_haproxy_server_maxconn "${1:-$HAPROXY_BACKEND_MAXCONN}" >/dev/null || return 1
    printf 'фиксировано %s на backend\n' "$HAPROXY_BACKEND_MAXCONN"
}

normalize_haproxy_source_ip() {
    local raw="${1:-default}"
    raw="${raw//[[:space:]]/}"
    case "${raw,,}" in
        ""|auto|default) printf 'default\n'; return 0 ;;
    esac
    validate_ipv4 "$raw" || return 1
    printf '%s\n' "$raw"
}

canonicalize_haproxy_runtime_source_ip() {
    local source_ip default_ip

    source_ip="$(normalize_haproxy_source_ip "${1:-default}" 2>/dev/null || true)"
    [[ -n "$source_ip" ]] || return 1
    if [[ "$source_ip" != default ]]; then
        default_ip="$(haproxy_default_source_ip)"
        if validate_ipv4 "$default_ip" && [[ "$source_ip" == "$default_ip" ]]; then
            source_ip=default
        fi
    fi
    printf '%s\n' "$source_ip"
}

normalize_haproxy_listen_ip() {
    local raw="${1:-*}"
    raw="${raw//[[:space:]]/}"
    case "${raw,,}" in
        ""|\*|any|all|default|0.0.0.0) printf '*\n'; return 0 ;;
    esac
    validate_ipv4 "$raw" || return 1
    printf '%s\n' "$raw"
}

normalize_haproxy_send_proxy_v2() {
    local raw="${1:-0}"
    raw="${raw//[[:space:]]/}"
    case "${raw,,}" in
        ""|0|n|no|off|false|нет) printf '0\n'; return 0 ;;
        1|y|yes|on|true|да) printf '1\n'; return 0 ;;
    esac
    return 1
}

haproxy_send_proxy_v2_label() {
    if [[ "$(normalize_haproxy_send_proxy_v2 "${1:-0}" 2>/dev/null || printf '0')" == "1" ]]; then
        printf 'ON\n'
    else
        printf 'OFF\n'
    fi
}

haproxy_route_listen_ip() {
    normalize_haproxy_listen_ip "${1:-*}"
}

# Route TSV: port, backend pool, SNI, source IP, maxconn, listener IP, send-proxy-v2.
# Legacy rows without the seventh field intentionally mean send-proxy-v2 OFF.
print_haproxy_route() {
    local port="$1" target_pool="$2" sni="$3" source_ip="${4:-default}"
    local server_maxconn="${5:-default}" listen_ip="${6:-*}" send_proxy_v2="${7:-0}"

    sni="$(normalize_haproxy_sni_list "$sni")" || return 1
    source_ip="$(normalize_haproxy_source_ip "$source_ip")" || return 1
    server_maxconn="$(normalize_haproxy_server_maxconn "$server_maxconn")" || return 1
    listen_ip="$(normalize_haproxy_listen_ip "$listen_ip")" || return 1
    send_proxy_v2="$(normalize_haproxy_send_proxy_v2 "$send_proxy_v2")" || return 1
    if [[ "$listen_ip" != "*" ]]; then
        source_ip="$listen_ip"
    elif [[ "$source_ip" != "default" ]]; then
        listen_ip="$source_ip"
    fi

    if [[ "$send_proxy_v2" == "1" ]]; then
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
            "$port" "$target_pool" "$sni" "$source_ip" "$server_maxconn" "$listen_ip" "$send_proxy_v2"
    elif [[ "$listen_ip" != "*" ]]; then
        printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
            "$port" "$target_pool" "$sni" "$source_ip" "$server_maxconn" "$listen_ip"
    elif [[ "$server_maxconn" != default ]]; then
        printf '%s\t%s\t%s\t%s\t%s\n' \
            "$port" "$target_pool" "$sni" "$source_ip" "$server_maxconn"
    else
        printf '%s\t%s\t%s\t%s\n' "$port" "$target_pool" "$sni" "$source_ip"
    fi
}

haproxy_default_source_ip() {
    ip -4 route get 1.1.1.1 2>/dev/null |
        awk '{for (i=1; i<=NF; i++) if ($i == "src") {print $(i+1); exit}}' || true
}

haproxy_default_source_interface() {
    ip -4 route get 1.1.1.1 2>/dev/null |
        awk '{for (i=1; i<=NF; i++) if ($i == "dev") {print $(i+1); exit}}' || true
}

list_haproxy_additional_source_ips() {
    local default_interface default_ip line interface cidr source_ip route route_interface
    default_interface="$(haproxy_default_source_interface)"
    default_ip="$(haproxy_default_source_ip)"
    [[ -n "$default_interface" ]] || return 0
    validate_ipv4 "$default_ip" || return 0

    while read -r line; do
        interface="$(awk '{print $2}' <<< "$line")"
        interface="${interface%%@*}"
        cidr="$(awk '{print $4}' <<< "$line")"
        source_ip="${cidr%%/*}"
        [[ -n "$interface" && "$interface" != lo && "$interface" != "$default_interface" ]] || continue
        [[ "$source_ip" != "$default_ip" ]] || continue
        validate_ipv4 "$source_ip" || continue
        route="$(ip -4 route get 1.1.1.1 from "$source_ip" 2>/dev/null || true)"
        route_interface="$(awk '{for (i=1; i<=NF; i++) if ($i == "dev") {print $(i+1); exit}}' <<< "$route")"
        [[ "$route_interface" == "$interface" ]] || continue
        printf '%s\t%s\n' "$source_ip" "$interface"
    done < <(ip -4 -o address show scope global 2>/dev/null || true) |
        sort -t $'\t' -k2,2V -k1,1V |
        awk -F '\t' '!seen[$1]++'
}

list_test_source_ipv4s() {
    local default_ip default_interface line interface cidr source_ip route route_interface kind
    default_ip="$(haproxy_default_source_ip)"
    default_interface="$(haproxy_default_source_interface)"

    {
        if validate_ipv4 "$default_ip" && [[ -n "$default_interface" ]]; then
            printf '%s\t%s\t%s\n' "$default_ip" "$default_interface" "основной"
        fi

        while read -r line; do
            interface="$(awk '{print $2}' <<< "$line")"
            interface="${interface%%@*}"
            cidr="$(awk '{print $4}' <<< "$line")"
            source_ip="${cidr%%/*}"
            [[ -n "$interface" && "$interface" != lo && "$source_ip" != "$default_ip" ]] || continue
            validate_ipv4 "$source_ip" || continue
            route="$(ip -4 route get 1.1.1.1 from "$source_ip" 2>/dev/null || true)"
            route_interface="$(awk '{for (i=1; i<=NF; i++) if ($i == "dev") {print $(i+1); exit}}' <<< "$route")"
            [[ "$route_interface" == "$interface" ]] || continue
            kind="дополнительный"
            printf '%s\t%s\t%s\n' "$source_ip" "$interface" "$kind"
        done < <(ip -4 -o address show scope global 2>/dev/null | sort -k2,2V -k4,4V || true)
    } | awk -F '\t' 'NF >= 2 && !seen[$1]++'
}

list_haproxy_preparable_input_ips() {
    list_test_source_ipv4s | awk -F '\t' 'NF >= 2 && !seen[$1]++ { print $1 "\t" $2 }'
}

select_test_source_ipv4() {
    local requested="${1:-${KTO_TEST_SOURCE_IP:-}}" row source_ip interface kind choice index
    local -a rows=()
    TEST_SOURCE_IP=""
    TEST_SOURCE_INTERFACE=""
    requested="${requested//[[:space:]]/}"
    mapfile -t rows < <(list_test_source_ipv4s)

    if (( ${#rows[@]} == 0 )); then
        fail "Не найдено ни одного IPv4 с рабочим source-route"
        return 1
    fi

    if [[ -n "$requested" ]]; then
        for row in "${rows[@]}"; do
            IFS=$'\t' read -r source_ip interface kind <<< "$row"
            if [[ "$source_ip" == "$requested" ]]; then
                TEST_SOURCE_IP="$source_ip"
                TEST_SOURCE_INTERFACE="$interface"
                return 0
            fi
        done
        fail "IP ${requested} не найден среди рабочих исходящих адресов"
        return 1
    fi

    if (( ${#rows[@]} == 1 )); then
        IFS=$'\t' read -r TEST_SOURCE_IP TEST_SOURCE_INTERFACE _ <<< "${rows[0]}"
        return 0
    fi

    echo
    echo -e "${BOLD}${PURPLE}[ ИСХОДЯЩИЙ IP ДЛЯ ТЕСТА ]${NC}"
    for index in "${!rows[@]}"; do
        IFS=$'\t' read -r source_ip interface kind <<< "${rows[$index]}"
        printf ' %d) %s | %s | %s\n' "$(( index + 1 ))" "$source_ip" "$interface" "$kind"
    done

    while true; do
        echo -ne "${PURPLE}>${NC} ${BOLD}Выберите IP:${NC} "
        if ! read -r choice; then
            fail "Не удалось прочитать выбор IP"
            return 1
        fi
        if [[ "$choice" =~ ^[0-9]+$ ]]; then
            choice=$(( 10#$choice ))
            if (( choice >= 1 && choice <= ${#rows[@]} )); then
                IFS=$'\t' read -r TEST_SOURCE_IP TEST_SOURCE_INTERFACE _ <<< "${rows[$(( choice - 1 ))]}"
                return 0
            fi
        fi
        fail "Неверный выбор"
    done
}

write_btop_interface_config() {
    local source_config="$1" output_config="$2" interface="$3"

    if [[ ! "$interface" =~ ^[[:alnum:]_.:-]{1,15}$ ]]; then
        fail "Некорректное имя сетевого интерфейса: ${interface:-пусто}"
        return 1
    fi

    if [[ -r "$source_config" && -s "$source_config" ]]; then
        awk -v interface="$interface" '
            BEGIN {
                iface_written = 0
                boxes_written = 0
            }
            /^[[:space:]]*net_iface[[:space:]]*=/ {
                if (!iface_written) print "net_iface = \"" interface "\""
                iface_written = 1
                next
            }
            /^[[:space:]]*shown_boxes[[:space:]]*=/ {
                if (!boxes_written) {
                    line = $0
                    if (line !~ /(^|[[:space:]"])net([[:space:]"]|$)/) {
                        if (!sub(/"[[:space:]]*$/, " net\"", line)) {
                            line = "shown_boxes = \"cpu mem net proc\""
                        }
                    }
                    print line
                }
                boxes_written = 1
                next
            }
            { print }
            END {
                if (!boxes_written) print "shown_boxes = \"cpu mem net proc\""
                if (!iface_written) print "net_iface = \"" interface "\""
            }
        ' "$source_config" > "$output_config"
    else
        cat > "$output_config" <<EOF
# Temporary kto btop config. The user's btop config is not modified.
shown_boxes = "cpu mem net proc"
net_iface = "${interface}"
net_auto = true
net_sync = true
EOF
    fi

    [[ -s "$output_config" ]] || {
        fail "Не удалось подготовить временный btop config"
        return 1
    }
}

run_btop_with_config() {
    local config_file="$1" isolated_config_home="$2" help_text

    help_text="$(btop --help 2>&1 || true)"
    if grep -Eq -- '(^|[[:space:],])--config([=[:space:]]|$)' <<< "$help_text"; then
        btop --config "$config_file"
    elif grep -Eiq -- '(^|[[:space:]])-c([,[:space:]]|$).*(config|configuration)' <<< "$help_text"; then
        btop -c "$config_file"
    else
        XDG_CONFIG_HOME="$isolated_config_home" btop
    fi
}

run_btop_for_ip() {
    header
    require_whitelist_mode
    need_root
    local requested_ip="${1:-}" source_ip source_interface config_home user_config
    local temp_dir temp_config rc=0 interface_ips interface_ip_count

    if [[ ! -t 0 || ! -t 1 ]]; then
        fail "btop нужно запускать из интерактивного терминала"
        return 1
    fi
    select_test_source_ipv4 "$requested_ip" || return 1
    source_ip="$TEST_SOURCE_IP"
    source_interface="$TEST_SOURCE_INTERFACE"
    if [[ ! "$source_interface" =~ ^[[:alnum:]_.:-]{1,15}$ ]] ||
        ! ip link show dev "$source_interface" >/dev/null 2>&1; then
        fail "Интерфейс ${source_interface:-пусто} для IP ${source_ip} больше не доступен"
        return 1
    fi

    if ! command_exists btop; then
        stage "Устанавливаю btop"
        must "Установка btop" apt_install_with_update_if_missing btop || return 1
    fi
    command_exists btop || {
        fail "btop установлен, но команда не найдена в PATH"
        return 1
    }

    config_home="${XDG_CONFIG_HOME:-${HOME:-/root}/.config}"
    user_config="${config_home}/btop/btop.conf"
    temp_dir="$(mktemp -d)"
    mkdir -p "${temp_dir}/btop"
    temp_config="${temp_dir}/btop/btop.conf"
    if ! write_btop_interface_config "$user_config" "$temp_config" "$source_interface"; then
        rm -f "$temp_config"
        rmdir "${temp_dir}/btop" "$temp_dir" 2>/dev/null || true
        return 1
    fi

    interface_ips="$(list_test_source_ipv4s |
        awk -F '\t' -v interface="$source_interface" '$2 == interface { print $1 }' |
        sort -uV | paste -sd ',' -)"
    interface_ips="${interface_ips//,/, }"
    interface_ip_count="$(awk -F ',' 'NF && $1 != "" { print NF; next } { print 0 }' <<< "${interface_ips//, /,}")"

    echo
    ok "btop: ${source_ip} через ${source_interface}"
    if (( interface_ip_count > 1 )); then
        warn "На ${source_interface} несколько IP: ${interface_ips}. btop покажет их общий трафик по интерфейсу."
    else
        echo "Сетевой график закреплён за интерфейсом ${source_interface}."
    fi
    echo "Выход из btop: q"

    run_btop_with_config "$temp_config" "$temp_dir" || rc=$?
    rm -f "$temp_config"
    rmdir "${temp_dir}/btop" "$temp_dir" 2>/dev/null || true
    if (( rc != 0 && rc != 130 )); then
        fail "btop завершился с кодом ${rc}"
        return "$rc"
    fi
    return 0
}

list_multi_ip_monitor_interfaces() {
    list_test_source_ipv4s |
        awk -F '\t' '
            NF >= 2 && $1 != "" && $2 != "" {
                interface = $2
                if (!(interface in position)) {
                    position[interface] = ++count
                    order[count] = interface
                    kind[interface] = $3
                }
                if (ips[interface] != "") ips[interface] = ips[interface] ", "
                ips[interface] = ips[interface] $1
            }
            END {
                for (row_number = 1; row_number <= count; row_number++) {
                    interface = order[row_number]
                    printf "%s\t%s\t%s\n", interface, ips[interface], kind[interface]
                }
            }
        '
}

multi_ip_monitor_format_rate() {
    local output_name="$1" bps="${2:-0}" whole tenth formatted

    [[ "$bps" =~ ^[0-9]+$ ]] || bps=0
    if (( bps >= 1000000000 )); then
        whole=$(( bps / 1000000000 ))
        tenth=$(( (bps % 1000000000) / 100000000 ))
        formatted="${whole}.${tenth} Gb/s"
    elif (( bps >= 1000000 )); then
        whole=$(( bps / 1000000 ))
        tenth=$(( (bps % 1000000) / 100000 ))
        formatted="${whole}.${tenth} Mb/s"
    elif (( bps >= 1000 )); then
        whole=$(( bps / 1000 ))
        tenth=$(( (bps % 1000) / 100 ))
        formatted="${whole}.${tenth} Kb/s"
    else
        formatted="${bps} b/s"
    fi
    printf -v "$output_name" '%s' "$formatted"
}

multi_ip_monitor_format_bytes() {
    local output_name="$1" bytes="${2:-0}" divisor=1 unit="B" whole tenth formatted

    [[ "$bytes" =~ ^[0-9]+$ ]] || bytes=0
    if (( bytes >= 1125899906842624 )); then
        divisor=1125899906842624
        unit="PB"
    elif (( bytes >= 1099511627776 )); then
        divisor=1099511627776
        unit="TB"
    elif (( bytes >= 1073741824 )); then
        divisor=1073741824
        unit="GB"
    elif (( bytes >= 1048576 )); then
        divisor=1048576
        unit="MB"
    elif (( bytes >= 1024 )); then
        divisor=1024
        unit="KB"
    fi

    if (( divisor == 1 )); then
        formatted="${bytes} B"
    else
        whole=$(( bytes / divisor ))
        tenth=$(( (bytes % divisor) * 10 / divisor ))
        formatted="${whole}.${tenth} ${unit}"
    fi
    printf -v "$output_name" '%s' "$formatted"
}

multi_ip_monitor_fit_text() {
    local output_name="$1" text="$2" width="$3" fitted

    if (( width <= 0 )); then
        fitted=""
    elif (( ${#text} > width )); then
        if (( width == 1 )); then
            fitted="~"
        else
            fitted="${text:0:$(( width - 1 ))}~"
        fi
    else
        fitted="$text"
    fi
    printf -v "$output_name" '%s' "$fitted"
}

multi_ip_monitor_make_bar() {
    local output_name="$1" percent="${2:-0}" width="${3:-1}" filled empty result

    [[ "$percent" =~ ^[0-9]+$ ]] || percent=0
    (( percent < 0 )) && percent=0
    (( percent > 100 )) && percent=100
    (( width < 1 )) && width=1
    filled=$(( (percent * width + 50) / 100 ))
    (( filled > width )) && filled="$width"
    empty=$(( width - filled ))
    printf -v result '%*s' "$filled" ''
    result="${result// /#}"
    printf -v empty '%*s' "$empty" ''
    empty="${empty// /-}"
    result+="$empty"
    printf -v "$output_name" '%s' "$result"
}

run_multi_ip_cpu_monitor() {
    header
    require_whitelist_mode

    local refresh_sec="${KTO_MULTI_IP_MONITOR_REFRESH_SEC:-1}"
    local row interface ip_list kind rx tx previous delta elapsed_ms now_ms previous_ms
    local rx_bps tx_bps activity max_activity total_rx_bps total_tx_bps total_traffic_bytes
    local label user nice system idle iowait irq softirq steal total idle_total
    local previous_total previous_idle total_delta idle_delta busy_delta percent core
    local cpu_average=0 core_count=0 load1="-" load5="-" load15="-"
    local cols lines ip_width interface_width rate_width traffic_width show_peaks show_activity activity_width
    local network_count visible_network_count hidden_network_count network_index
    local cpu_columns cpu_cell_width cpu_bar_width cpu_rows max_cpu_columns available_cpu_rows needed_cpu_columns
    local screen line header_text ip_text rx_text tx_text traffic_text peak_rx_text peak_tx_text bar cpu_color
    local cell padding timestamp key="" alias_interfaces=0 monitor_stop=0
    local saved_int saved_term saved_hup saved_exit lower_key
    local purple=$'\033[38;5;141m' cyan=$'\033[38;5;45m' green=$'\033[38;5;48m'
    local yellow=$'\033[38;5;220m' red=$'\033[38;5;203m' dim=$'\033[2m'
    local bold=$'\033[1m' reset=$'\033[0m'
    local -a monitor_rows=() refreshed_rows=() core_percent=()
    local -A previous_rx=() previous_tx=() current_rx=() current_tx=() interface_total=()
    local -A peak_rx=() peak_tx=() cpu_previous_total=() cpu_previous_idle=()

    if [[ ! -t 0 || ! -t 1 ]]; then
        fail "Монитор всех IP нужно запускать из интерактивного терминала"
        return 1
    fi
    if ! [[ "$refresh_sec" =~ ^[0-9]+$ ]] || (( refresh_sec < 1 || refresh_sec > 10 )); then
        refresh_sec=1
    fi

    mapfile -t monitor_rows < <(list_multi_ip_monitor_interfaces)
    if (( ${#monitor_rows[@]} == 0 )); then
        fail "Не найдено IPv4-интерфейсов с рабочим source-route"
        return 1
    fi

    for row in "${monitor_rows[@]}"; do
        IFS=$'\t' read -r interface ip_list kind <<< "$row"
        rx=0
        tx=0
        if [[ -r "/sys/class/net/${interface}/statistics/rx_bytes" ]]; then
            IFS= read -r rx < "/sys/class/net/${interface}/statistics/rx_bytes" || rx=0
        fi
        if [[ -r "/sys/class/net/${interface}/statistics/tx_bytes" ]]; then
            IFS= read -r tx < "/sys/class/net/${interface}/statistics/tx_bytes" || tx=0
        fi
        [[ "$rx" =~ ^[0-9]+$ ]] || rx=0
        [[ "$tx" =~ ^[0-9]+$ ]] || tx=0
        previous_rx["$interface"]="$rx"
        previous_tx["$interface"]="$tx"
        peak_rx["$interface"]=0
        peak_tx["$interface"]=0
    done

    while IFS=$' \t' read -r label user nice system idle iowait irq softirq steal _; do
        [[ "$label" == "cpu" || "$label" =~ ^cpu[0-9]+$ ]] || break
        total=$(( ${user:-0} + ${nice:-0} + ${system:-0} + ${idle:-0} + ${iowait:-0} + ${irq:-0} + ${softirq:-0} + ${steal:-0} ))
        idle_total=$(( ${idle:-0} + ${iowait:-0} ))
        cpu_previous_total["$label"]="$total"
        cpu_previous_idle["$label"]="$idle_total"
    done < /proc/stat

    previous_ms="$(date +%s%3N 2>/dev/null || printf '%s000' "$(date +%s)")"
    saved_int="$(trap -p INT || true)"
    saved_term="$(trap -p TERM || true)"
    saved_hup="$(trap -p HUP || true)"
    saved_exit="$(trap -p EXIT || true)"
    trap 'monitor_stop=1' INT TERM HUP
    trap 'printf "\033[0m\033[?25h\033[?1049l"; kto_tty_restore' EXIT

    printf '\033[?1049h\033[2J\033[H\033[?25l'
    printf '%bСобираю первую сетевую и CPU-выборку...%b' "$purple" "$reset"

    while (( monitor_stop == 0 )); do
        key=""
        if IFS= read -rsn1 -t "$refresh_sec" key; then
            lower_key="${key,,}"
            if [[ "$lower_key" == "q" ]]; then
                break
            fi
            if [[ "$lower_key" == "r" ]]; then
                mapfile -t refreshed_rows < <(list_multi_ip_monitor_interfaces)
                if (( ${#refreshed_rows[@]} > 0 )); then
                    monitor_rows=("${refreshed_rows[@]}")
                    for row in "${monitor_rows[@]}"; do
                        IFS=$'\t' read -r interface ip_list kind <<< "$row"
                        if [[ -z "${previous_rx[$interface]+set}" ]]; then
                            rx=0
                            tx=0
                            if [[ -r "/sys/class/net/${interface}/statistics/rx_bytes" ]]; then
                                IFS= read -r rx < "/sys/class/net/${interface}/statistics/rx_bytes" || rx=0
                            fi
                            if [[ -r "/sys/class/net/${interface}/statistics/tx_bytes" ]]; then
                                IFS= read -r tx < "/sys/class/net/${interface}/statistics/tx_bytes" || tx=0
                            fi
                            [[ "$rx" =~ ^[0-9]+$ ]] || rx=0
                            [[ "$tx" =~ ^[0-9]+$ ]] || tx=0
                            previous_rx["$interface"]="$rx"
                            previous_tx["$interface"]="$tx"
                            peak_rx["$interface"]=0
                            peak_tx["$interface"]=0
                        fi
                    done
                fi
            fi
        fi
        (( monitor_stop == 0 )) || break

        now_ms="$(date +%s%3N 2>/dev/null || printf '%s000' "$(date +%s)")"
        elapsed_ms=$(( now_ms - previous_ms ))
        (( elapsed_ms >= 100 )) || elapsed_ms=$(( refresh_sec * 1000 ))
        previous_ms="$now_ms"
        current_rx=()
        current_tx=()
        total_rx_bps=0
        total_tx_bps=0
        total_traffic_bytes=0
        max_activity=0

        for row in "${monitor_rows[@]}"; do
            IFS=$'\t' read -r interface ip_list kind <<< "$row"
            rx=0
            tx=0
            if [[ -r "/sys/class/net/${interface}/statistics/rx_bytes" ]]; then
                IFS= read -r rx < "/sys/class/net/${interface}/statistics/rx_bytes" || rx=0
            fi
            if [[ -r "/sys/class/net/${interface}/statistics/tx_bytes" ]]; then
                IFS= read -r tx < "/sys/class/net/${interface}/statistics/tx_bytes" || tx=0
            fi
            [[ "$rx" =~ ^[0-9]+$ ]] || rx=0
            [[ "$tx" =~ ^[0-9]+$ ]] || tx=0
            previous="${previous_rx[$interface]:-$rx}"
            delta=$(( rx - previous ))
            (( delta >= 0 )) || delta=0
            rx_bps=$(( delta * 8000 / elapsed_ms ))
            previous="${previous_tx[$interface]:-$tx}"
            delta=$(( tx - previous ))
            (( delta >= 0 )) || delta=0
            tx_bps=$(( delta * 8000 / elapsed_ms ))
            previous_rx["$interface"]="$rx"
            previous_tx["$interface"]="$tx"
            current_rx["$interface"]="$rx_bps"
            current_tx["$interface"]="$tx_bps"
            interface_total["$interface"]=$(( rx + tx ))
            (( rx_bps > ${peak_rx[$interface]:-0} )) && peak_rx["$interface"]="$rx_bps"
            (( tx_bps > ${peak_tx[$interface]:-0} )) && peak_tx["$interface"]="$tx_bps"
            total_rx_bps=$(( total_rx_bps + rx_bps ))
            total_tx_bps=$(( total_tx_bps + tx_bps ))
            total_traffic_bytes=$(( total_traffic_bytes + rx + tx ))
            activity=$(( rx_bps + tx_bps ))
            (( activity > max_activity )) && max_activity="$activity"
        done

        core_percent=()
        cpu_average=0
        core_count=0
        while IFS=$' \t' read -r label user nice system idle iowait irq softirq steal _; do
            [[ "$label" == "cpu" || "$label" =~ ^cpu[0-9]+$ ]] || break
            total=$(( ${user:-0} + ${nice:-0} + ${system:-0} + ${idle:-0} + ${iowait:-0} + ${irq:-0} + ${softirq:-0} + ${steal:-0} ))
            idle_total=$(( ${idle:-0} + ${iowait:-0} ))
            previous_total="${cpu_previous_total[$label]:-$total}"
            previous_idle="${cpu_previous_idle[$label]:-$idle_total}"
            total_delta=$(( total - previous_total ))
            idle_delta=$(( idle_total - previous_idle ))
            if (( total_delta > 0 )); then
                busy_delta=$(( total_delta - idle_delta ))
                (( busy_delta >= 0 )) || busy_delta=0
                percent=$(( (busy_delta * 100 + total_delta / 2) / total_delta ))
            else
                percent=0
            fi
            (( percent > 100 )) && percent=100
            cpu_previous_total["$label"]="$total"
            cpu_previous_idle["$label"]="$idle_total"
            if [[ "$label" == "cpu" ]]; then
                cpu_average="$percent"
            else
                core="${label#cpu}"
                core_percent[$(( 10#$core ))]="$percent"
                core_count=$(( core_count + 1 ))
            fi
        done < /proc/stat
        if [[ -r /proc/loadavg ]]; then
            IFS=$' \t' read -r load1 load5 load15 _ < /proc/loadavg || true
        fi

        cols="$(tput cols 2>/dev/null || printf '120')"
        lines="$(tput lines 2>/dev/null || printf '40')"
        [[ "$cols" =~ ^[0-9]+$ ]] || cols=120
        [[ "$lines" =~ ^[0-9]+$ ]] || lines=40
        (( cols >= 60 )) || cols=60
        (( lines >= 12 )) || lines=12
        network_count="${#monitor_rows[@]}"

        cpu_columns=$(( cols / 23 ))
        (( cpu_columns >= 1 )) || cpu_columns=1
        (( cpu_columns <= 8 )) || cpu_columns=8
        available_cpu_rows=$(( lines - network_count - 11 ))
        if (( available_cpu_rows > 0 )); then
            needed_cpu_columns=$(( (core_count + available_cpu_rows - 1) / available_cpu_rows ))
            max_cpu_columns=$(( cols / 16 ))
            (( max_cpu_columns >= 1 )) || max_cpu_columns=1
            (( max_cpu_columns <= 12 )) || max_cpu_columns=12
            if (( needed_cpu_columns > cpu_columns && needed_cpu_columns <= max_cpu_columns )); then
                cpu_columns="$needed_cpu_columns"
            fi
        fi
        (( cpu_columns > core_count && core_count > 0 )) && cpu_columns="$core_count"
        (( cpu_columns >= 1 )) || cpu_columns=1
        cpu_rows=$(( (core_count + cpu_columns - 1) / cpu_columns ))
        visible_network_count="$network_count"
        if (( network_count + cpu_rows + 10 > lines )); then
            visible_network_count=$(( lines - cpu_rows - 10 ))
            (( visible_network_count >= 1 )) || visible_network_count=1
            (( visible_network_count <= network_count )) || visible_network_count="$network_count"
        fi
        hidden_network_count=$(( network_count - visible_network_count ))

        ip_width=22
        interface_width=9
        rate_width=11
        traffic_width=11
        show_peaks=0
        show_activity=0
        activity_width=12
        if (( cols >= 105 )); then
            ip_width=27
            interface_width=10
            show_peaks=1
        fi
        if (( cols >= 145 )); then
            ip_width=30
            rate_width=12
            show_activity=1
            activity_width=$(( cols - ip_width - interface_width - rate_width * 4 - traffic_width - 11 ))
            (( activity_width >= 8 )) || activity_width=8
            (( activity_width <= 24 )) || activity_width=24
        fi

        printf -v timestamp '%(%H:%M:%S)T' -1
        screen="${bold}${purple}kto LIVE${reset}  ${bold}Все IP + CPU${reset}  ${dim}${timestamp} · обновление ${refresh_sec}с${reset}"$'\n'
        screen+="${dim}Скорость считается по интерфейсам; ПРОГНАНО — RX + TX с момента запуска интерфейса.${reset}"$'\n\n'
        screen+="${bold}${cyan}СЕТЬ${reset}  ${dim}${network_count} интерфейс(ов)${reset}"$'\n'
        if (( show_peaks == 1 )); then
            printf -v header_text "%-${ip_width}s %-${interface_width}s %${rate_width}s %${rate_width}s %${traffic_width}s %${rate_width}s %${rate_width}s" \
                "IP" "ИНТЕРФЕЙС" "DOWN" "UP" "ПРОГНАНО" "ПИК DOWN" "ПИК UP"
        else
            printf -v header_text "%-${ip_width}s %-${interface_width}s %${rate_width}s %${rate_width}s %${traffic_width}s" \
                "IP" "ИНТЕРФЕЙС" "DOWN" "UP" "ПРОГНАНО"
        fi
        if (( show_activity == 1 )); then
            printf -v line " %-${activity_width}s" "АКТИВНОСТЬ"
            header_text+="$line"
        fi
        screen+="${dim}${header_text}${reset}"$'\n'

        alias_interfaces=0
        for row in "${monitor_rows[@]}"; do
            IFS=$'\t' read -r interface ip_list kind <<< "$row"
            [[ "$ip_list" == *,* ]] && alias_interfaces=$(( alias_interfaces + 1 ))
        done
        network_index=0
        for row in "${monitor_rows[@]}"; do
            (( network_index < visible_network_count )) || break
            IFS=$'\t' read -r interface ip_list kind <<< "$row"
            multi_ip_monitor_fit_text ip_text "$ip_list" "$ip_width"
            multi_ip_monitor_format_rate rx_text "${current_rx[$interface]:-0}"
            multi_ip_monitor_format_rate tx_text "${current_tx[$interface]:-0}"
            multi_ip_monitor_format_bytes traffic_text "${interface_total[$interface]:-0}"
            if (( show_peaks == 1 )); then
                multi_ip_monitor_format_rate peak_rx_text "${peak_rx[$interface]:-0}"
                multi_ip_monitor_format_rate peak_tx_text "${peak_tx[$interface]:-0}"
                printf -v line "%-${ip_width}s %-${interface_width}s %${rate_width}s %${rate_width}s %${traffic_width}s %${rate_width}s %${rate_width}s" \
                    "$ip_text" "$interface" "$rx_text" "$tx_text" "$traffic_text" "$peak_rx_text" "$peak_tx_text"
            else
                printf -v line "%-${ip_width}s %-${interface_width}s %${rate_width}s %${rate_width}s %${traffic_width}s" \
                    "$ip_text" "$interface" "$rx_text" "$tx_text" "$traffic_text"
            fi
            if (( show_activity == 1 )); then
                activity=$(( ${current_rx[$interface]:-0} + ${current_tx[$interface]:-0} ))
                if (( max_activity > 0 )); then
                    percent=$(( activity * 100 / max_activity ))
                else
                    percent=0
                fi
                multi_ip_monitor_make_bar bar "$percent" "$activity_width"
                line+=" ${green}${bar}${reset}"
            fi
            screen+="${line}"$'\n'
            network_index=$(( network_index + 1 ))
        done
        if (( hidden_network_count > 0 )); then
            screen+="${yellow}Ещё ${hidden_network_count} интерфейс(ов) скрыто: увеличьте высоту терминала.${reset}"$'\n'
        fi
        multi_ip_monitor_format_rate rx_text "$total_rx_bps"
        multi_ip_monitor_format_rate tx_text "$total_tx_bps"
        multi_ip_monitor_format_bytes traffic_text "$total_traffic_bytes"
        screen+="${bold}ИТОГО СЕЙЧАС: ↓ ${rx_text}  ↑ ${tx_text}  ·  ПРОГНАНО: ${traffic_text}${reset}"$'\n'
        if (( alias_interfaces > 0 )); then
            screen+="${yellow}На ${alias_interfaces} интерфейс(ах) несколько IP — для них показан общий трафик интерфейса.${reset}"$'\n'
        fi

        screen+=$'\n'
        screen+="${bold}${purple}CPU ПО ЯДРАМ${reset}  среднее ${bold}${cpu_average}%${reset}  ${dim}load ${load1} ${load5} ${load15}${reset}"$'\n'
        cpu_cell_width=$(( cols / cpu_columns ))
        cpu_bar_width=$(( cpu_cell_width - 12 ))
        (( cpu_bar_width >= 4 )) || cpu_bar_width=4
        (( cpu_bar_width <= 18 )) || cpu_bar_width=18
        for (( network_index = 0; network_index < cpu_rows; network_index++ )); do
            line=""
            for (( activity = 0; activity < cpu_columns; activity++ )); do
                core=$(( network_index * cpu_columns + activity ))
                (( core < core_count )) || continue
                percent="${core_percent[$core]:-0}"
                multi_ip_monitor_make_bar bar "$percent" "$cpu_bar_width"
                if (( percent >= 85 )); then
                    cpu_color="$red"
                elif (( percent >= 60 )); then
                    cpu_color="$yellow"
                else
                    cpu_color="$green"
                fi
                printf -v cell 'C%02d [%b%s%b] %3d%%' "$core" "$cpu_color" "$bar" "$reset" "$percent"
                padding=$(( cpu_cell_width - cpu_bar_width - 11 ))
                (( padding >= 1 )) || padding=1
                printf -v header_text '%*s' "$padding" ''
                line+="${cell}${header_text}"
            done
            screen+="${line}"$'\n'
        done
        screen+="${dim}q — выход · r — заново найти IP и интерфейсы${reset}"

        printf '\033[H%s\033[J' "$screen"
    done

    printf '\033[0m\033[?25h\033[?1049l'
    kto_tty_restore
    if [[ -n "$saved_int" ]]; then eval "$saved_int"; else trap - INT; fi
    if [[ -n "$saved_term" ]]; then eval "$saved_term"; else trap - TERM; fi
    if [[ -n "$saved_hup" ]]; then eval "$saved_hup"; else trap - HUP; fi
    if [[ -n "$saved_exit" ]]; then eval "$saved_exit"; else trap - EXIT; fi
    return 0
}

haproxy_additional_source_ip_available() {
    local wanted="$1"
    list_haproxy_additional_source_ips |
        awk -F '\t' -v wanted="$wanted" '$1 == wanted { found = 1 } END { exit found ? 0 : 1 }'
}

select_haproxy_additional_source_ip() {
    local routes_file="${1:-}" choice source_ip interface index used_count usage_label
    local -a entries=()
    mapfile -t entries < <(list_haproxy_additional_source_ips)

    if (( ${#entries[@]} == 0 )); then
        fail "Рабочих дополнительных IP не найдено. Сначала запусти «Проверить и завести дополнительные IP»."
        return 1
    fi
    if (( ${#entries[@]} == 1 )); then
        IFS=$'\t' read -r source_ip interface <<< "${entries[0]}"
        printf 'Доступен один дополнительный IP: %s (%s)\n' "$source_ip" "$interface" >&2
        printf '%s\n' "$source_ip"
        return 0
    fi

    printf 'Доступные дополнительные исходящие IP:\n' >&2
    for index in "${!entries[@]}"; do
        IFS=$'\t' read -r source_ip interface <<< "${entries[$index]}"
        used_count=0
        if [[ -n "$routes_file" && -s "$routes_file" ]]; then
            used_count="$(awk -F '\t' -v wanted="$source_ip" '$4 == wanted { count++ } END { print count + 0 }' "$routes_file")"
        fi
        usage_label=""
        [[ "$used_count" == 0 ]] || usage_label=" — маршрутов: ${used_count}"
        printf ' %d) %s (%s)%s\n' "$(( index + 1 ))" "$source_ip" "$interface" "$usage_label" >&2
    done
    while true; do
        printf '> ' >&2
        read -r choice
        if [[ "$choice" =~ ^[0-9]+$ ]]; then
            choice=$(( 10#$choice ))
            if (( choice >= 1 && choice <= ${#entries[@]} )); then
                IFS=$'\t' read -r source_ip interface <<< "${entries[$(( choice - 1 ))]}"
                printf '%s\n' "$source_ip"
                return 0
            fi
        fi
        fail "Неверный выбор"
    done
}

haproxy_source_label() {
    local source_ip="${1:-default}" default_ip
    source_ip="$(normalize_haproxy_source_ip "$source_ip" 2>/dev/null || printf 'default')"
    if [[ "$source_ip" != default ]]; then
        printf '%s\n' "$source_ip"
        return 0
    fi
    default_ip="$(haproxy_default_source_ip)"
    if [[ -n "$default_ip" ]]; then
        printf '%s (default)\n' "$default_ip"
    else
        printf 'системный default\n'
    fi
}

normalize_haproxy_sni_list() {
    local raw="${1:-}" token base existing
    local -a tokens=() normalized=()

    raw="$(trim_whitespace "$raw")"
    case "${raw,,}" in
        ""|\*|any|all) printf 'any\n'; return 0 ;;
    esac
    raw="${raw//,/ }"
    raw="${raw//;/ }"
    IFS=' ' read -r -a tokens <<< "$raw"
    for token in "${tokens[@]}"; do
        token="${token,,}"
        token="${token%.}"
        [[ -n "$token" ]] || continue
        case "$token" in
            \*|any|all) return 1 ;;
        esac
        base="$token"
        if [[ "$base" == \*.* ]]; then
            base="${base#*.}"
        fi
        validate_domain "$base" || return 1
        for existing in ${normalized[@]+"${normalized[@]}"}; do
            [[ "$existing" == "$token" ]] && continue 2
        done
        normalized+=("$token")
    done

    (( ${#normalized[@]} > 0 )) || return 1
    local IFS=' '
    printf '%s\n' "${normalized[*]}"
}

haproxy_sni_label() {
    local normalized
    normalized="$(normalize_haproxy_sni_list "${1:-}" 2>/dev/null || true)"
    if [[ "$normalized" == any ]]; then
        printf 'любой\n'
    else
        printf '%s\n' "${normalized:-некорректный}"
    fi
}

render_haproxy_sni_acl_lines() {
    local raw="${1:-}" normalized token
    local -a values=() exact_values=() wildcard_suffixes=()

    normalized="$(normalize_haproxy_sni_list "$raw")" || return 1
    [[ "$normalized" != any ]] || return 0
    IFS=' ' read -r -a values <<< "$normalized"
    for token in "${values[@]}"; do
        if [[ "$token" == \*.* ]]; then
            wildcard_suffixes+=(".${token#*.}")
        else
            exact_values+=("$token")
        fi
    done

    local IFS=' '
    if (( ${#exact_values[@]} > 0 )); then
        printf '    acl allowed_sni req.ssl_sni -i %s\n' "${exact_values[*]}"
    fi
    if (( ${#wildcard_suffixes[@]} > 0 )); then
        printf '    acl allowed_sni req.ssl_sni -m end -i %s\n' "${wildcard_suffixes[*]}"
    fi
}

current_ssh_client_ip() {
    local ip="${SSH_CLIENT:-}"
    ip="${ip%% *}"
    validate_ipv4 "$ip" && echo "$ip"
}

existing_kto_ssh_allowed_ips() {
    command_exists ufw || return 0
    "${SUDO[@]}" ufw status 2>/dev/null | awk '
        /ALLOW/ && /# kto-ssh/ {
            for (i = 3; i <= NF; i++) {
                if ($i ~ /^([0-9]{1,3}\.){3}[0-9]{1,3}$/) {
                    print $i
                    break
                }
            }
        }
    '
}

whitelist_ssh_allowed_ips() {
    local raw current ip
    raw="${WHITELIST_SSH_ALLOWED_IPS//,/ }"
    raw="${raw//;/ }"
    for ip in $raw; do
        validate_ipv4 "$ip" && echo "$ip"
    done

    while read -r ip; do
        validate_ipv4 "$ip" && echo "$ip"
    done < <(existing_kto_ssh_allowed_ips)

    if [[ "$WHITELIST_SSH_KEEP_CURRENT" != "0" ]]; then
        current="$(current_ssh_client_ip || true)"
        if [[ -n "$current" ]]; then
            echo "$current"
        fi
    fi
}

apply_whitelist_ssh_rules() {
    local ssh_port="$1"
    local ip attempt allowed_ips managed_port

    allowed_ips="$(whitelist_ssh_allowed_ips | sort -u)"

    # Once kto has migrated SSH to its persistent random port, that port must
    # stay globally reachable. Keep the old allowlist behavior only for nodes
    # which have not gone through the managed root-SSH migration yet.
    managed_port="$(managed_ssh_port 2>/dev/null || true)"
    if [[ -n "$managed_port" && "$ssh_port" == "$managed_port" ]]; then
        while read -r ip; do
            [[ -n "$ip" ]] || continue
            for (( attempt = 0; attempt < 16; attempt++ )); do
                "${SUDO[@]}" ufw --force delete allow proto tcp from "$ip" to any port "$ssh_port" >/dev/null 2>&1 || break
            done
        done <<< "$allowed_ips"
        ensure_global_ssh_ufw_rule "$ssh_port"
        return 0
    fi

    cmd "${SUDO[@]}" ufw --force delete allow "${ssh_port}/tcp" || true
    cmd "${SUDO[@]}" ufw --force delete allow ssh || true
    cmd "${SUDO[@]}" ufw --force delete allow OpenSSH || true
    while read -r ip; do
        [[ -n "$ip" ]] || continue
        for (( attempt = 0; attempt < 16; attempt++ )); do
            "${SUDO[@]}" ufw --force delete allow proto tcp from "$ip" to any port "$ssh_port" >/dev/null 2>&1 || break
        done
        ufw_add_rule_first allow proto tcp from "$ip" to any port "$ssh_port" comment 'kto-ssh' || true
    done <<< "$allowed_ips"
}

ufw_add_rule_first() {
    command_exists ufw || return 1

    # `prepend` works for both empty and populated rule lists. Keep fallbacks
    # for older UFW releases which do not implement it.
    if "${SUDO[@]}" ufw prepend "$@" >> "$LOG_FILE" 2>&1; then
        return 0
    fi
    if "${SUDO[@]}" ufw insert 1 "$@" >> "$LOG_FILE" 2>&1; then
        return 0
    fi
    "${SUDO[@]}" ufw "$@" >> "$LOG_FILE" 2>&1
}

ssh_service_name() {
    if systemctl cat ssh.service >/dev/null 2>&1; then
        printf 'ssh\n'
    elif systemctl cat sshd.service >/dev/null 2>&1; then
        printf 'sshd\n'
    else
        return 1
    fi
}

ufw_allow_rule_numbers_for_port() {
    local port="$1"
    command_exists ufw || return 0
    "${SUDO[@]}" ufw status numbered 2>/dev/null | awk -v port="$port" -v tcp="${port}/tcp" '
        $0 ~ /ALLOW/ {
            number = $0
            sub(/^[[:space:]]*\[[[:space:]]*/, "", number)
            sub(/\].*$/, "", number)
            gsub(/[[:space:]]/, "", number)
            if (number !~ /^[0-9]+$/) next

            target = $0
            sub(/^[^]]*\][[:space:]]*/, "", target)
            sub(/[[:space:]]+ALLOW.*/, "", target)
            gsub(/[[:space:]]/, "", target)
            is_port = (target == tcp || target == tcp "(v6)" || target == port || target == port "(v6)")
            is_service = (port == "22" && (target == "ssh" || target == "ssh(v6)" || target == "OpenSSH" || target == "OpenSSH(v6)"))
            if (is_port || is_service) print number
        }
    ' | sort -rn
}

ufw_global_allow_exists_for_port() {
    local port="$1"
    command_exists ufw || return 1
    "${SUDO[@]}" ufw status 2>/dev/null | awk -v port="$port" -v tcp="${port}/tcp" '
        $0 !~ /\(v6\)/ && $0 ~ /ALLOW/ {
            target = $1
            gsub(/[[:space:]]/, "", target)
            is_target = (target == tcp || target == port ||
                (port == "22" && (target == "ssh" || target == "OpenSSH")))
            if (!is_target) next
            for (i = 2; i <= NF; i++) {
                if ($i != "ALLOW") continue
                if ($(i + 1) == "OUT" || $(i + 1) == "FWD") continue
                source_field = i + 1
                if ($source_field == "IN") source_field++
                if ($source_field == "Anywhere") found = 1
            }
        }
        END { exit found ? 0 : 1 }
    '
}

ufw_global_allow_declared_for_port() {
    local port="$1"
    command_exists ufw || return 1
    "${SUDO[@]}" ufw show added 2>/dev/null | awk -v port="$port" '
        $1 == "ufw" {
            is_allow = is_tcp = is_port = 0
            is_input = is_global = 1
            for (i = 2; i <= NF; i++) {
                if ($i == "allow") is_allow = 1
                if ($i == "route" || $i == "out") is_input = 0
                if ($i == "proto" && $(i + 1) == "tcp") is_tcp = 1
                if ($i == port "/tcp") {
                    is_tcp = 1
                    is_port = 1
                }
                if ($i == "port" && $(i + 1) == port) is_port = 1
                if ($i == "from" && $(i + 1) != "any" &&
                    $(i + 1) != "0.0.0.0/0" && $(i + 1) != "::/0") is_global = 0
            }
            if (is_allow && is_tcp && is_port && is_input && is_global) found = 1
        }
        END { exit found ? 0 : 1 }
    '
}

remove_inactive_ufw_global_allow_rules_for_port() {
    local port="$1"
    "${SUDO[@]}" ufw --force delete allow proto tcp to any port "$port" >> "$LOG_FILE" 2>&1 || true
    "${SUDO[@]}" ufw --force delete allow "${port}/tcp" >> "$LOG_FILE" 2>&1 || true
    if [[ "$port" == "22" ]]; then
        "${SUDO[@]}" ufw --force delete allow ssh >> "$LOG_FILE" 2>&1 || true
        "${SUDO[@]}" ufw --force delete allow OpenSSH >> "$LOG_FILE" 2>&1 || true
    fi
}

ufw_global_allow_rule_numbers_for_port() {
    local port="$1"
    command_exists ufw || return 0
    "${SUDO[@]}" ufw status numbered 2>/dev/null | awk -v port="$port" -v tcp="${port}/tcp" '
        $0 ~ /ALLOW/ && $0 ~ /Anywhere/ {
            number = $0
            sub(/^[[:space:]]*\[[[:space:]]*/, "", number)
            sub(/\].*$/, "", number)
            gsub(/[[:space:]]/, "", number)
            if (number !~ /^[0-9]+$/) next

            target = $0
            sub(/^[^]]*\][[:space:]]*/, "", target)
            sub(/[[:space:]]+ALLOW.*/, "", target)
            gsub(/[[:space:]]/, "", target)
            is_port = (target == tcp || target == tcp "(v6)" || target == port || target == port "(v6)")
            is_service = (port == "22" && (target == "ssh" || target == "ssh(v6)" || target == "OpenSSH" || target == "OpenSSH(v6)"))
            if (is_port || is_service) print number
        }
    ' | sort -rn
}

remove_ufw_allow_rules_for_port() {
    local port="$1" number
    local -a numbers=()
    command_exists ufw || return 0
    mapfile -t numbers < <(ufw_allow_rule_numbers_for_port "$port")
    for number in "${numbers[@]}"; do
        [[ "$number" =~ ^[0-9]+$ ]] || continue
        "${SUDO[@]}" ufw --force delete "$number" >> "$LOG_FILE" 2>&1 || true
    done
    if ! ufw_active; then
        remove_inactive_ufw_global_allow_rules_for_port "$port"
    fi
}

ensure_global_ssh_ufw_rule() {
    local port="$1" number ufw_was_active=0
    local -a numbers=()
    command_exists ufw || return 0
    ufw_active && ufw_was_active=1 || true

    if (( ufw_was_active == 1 )); then
        mapfile -t numbers < <(ufw_global_allow_rule_numbers_for_port "$port")
        if printf '%s\n' "${numbers[@]}" | grep -qx '1'; then
            return 0
        fi

        # AntiScanner adds deny rules with `insert 1`. Recreate the managed SSH
        # allow at the very top so a matching blacklist entry cannot lock us out.
        for number in "${numbers[@]}"; do
            [[ "$number" =~ ^[0-9]+$ ]] || continue
            "${SUDO[@]}" ufw --force delete "$number" >> "$LOG_FILE" 2>&1 || true
        done
    else
        # `ufw status numbered` hides configured rules while UFW is inactive.
        # Delete an older equivalent declaration so `prepend` cannot skip it as
        # a duplicate left by an interrupted migration.
        remove_inactive_ufw_global_allow_rules_for_port "$port"
    fi
    if ! ufw_add_rule_first allow proto tcp to any port "$port" comment 'kto-ssh-open'; then
        fail "UFW: не удалось открыть SSH-порт ${port}/tcp"
        return 1
    fi

    if (( ufw_was_active == 0 )); then
        if ufw_global_allow_declared_for_port "$port"; then
            echo "ufw inactive: staged managed SSH allow ${port}/tcp with prepend" >> "$LOG_FILE"
            return 0
        fi
        fail "UFW: правило SSH ${port}/tcp не сохранилось в конфигурации"
        return 1
    fi

    mapfile -t numbers < <(ufw_global_allow_rule_numbers_for_port "$port")
    if ! printf '%s\n' "${numbers[@]}" | grep -qx '1'; then
        fail "UFW: SSH-порт ${port}/tcp не удалось поставить выше блокирующих правил"
        return 1
    fi
}

install_ssh_firewall_guard() {
    local managed_port
    managed_port="$(managed_ssh_port 2>/dev/null || true)"
    [[ -n "$managed_port" ]] || return 0
    command_exists ufw || return 0

    write_root_file_mode 0755 "$KTO_SSH_FIREWALL_GUARD" <<EOF
#!/usr/bin/env bash
set -Eeuo pipefail
export LC_ALL=C
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

PORT_FILE='${KTO_SSH_PORT_FILE}'
LOCK_FILE='${KTO_UFW_LOCK_FILE}'
SSH_PORT="\$(awk 'NR == 1 {print \$1; exit}' "\$PORT_FILE" 2>/dev/null || true)"
[[ "\$SSH_PORT" =~ ^[0-9]+\$ ]] && (( 10#\$SSH_PORT >= 1 && 10#\$SSH_PORT <= 65535 )) || exit 0
command -v ufw >/dev/null 2>&1 || exit 0
ufw status 2>/dev/null | grep -q '^Status: active' || exit 0

mkdir -p "\$(dirname "\$LOCK_FILE")"
if command -v flock >/dev/null 2>&1; then
    exec 9>"\$LOCK_FILE"
    flock -w 30 9 || exit 0
fi

global_rule_numbers() {
    ufw status numbered 2>/dev/null | awk -v port="\$SSH_PORT" -v tcp="\${SSH_PORT}/tcp" '
        \$0 ~ /ALLOW/ && \$0 ~ /Anywhere/ {
            number = \$0
            sub(/^[[:space:]]*\[[[:space:]]*/, "", number)
            sub(/\].*\$/, "", number)
            gsub(/[[:space:]]/, "", number)
            if (number !~ /^[0-9]+\$/) next
            target = \$0
            sub(/^[^]]*\][[:space:]]*/, "", target)
            sub(/[[:space:]]+ALLOW.*/, "", target)
            gsub(/[[:space:]]/, "", target)
            is_port = (target == tcp || target == tcp "(v6)" || target == port || target == port "(v6)")
            is_service = (port == "22" && (target == "ssh" || target == "ssh(v6)" || target == "OpenSSH" || target == "OpenSSH(v6)"))
            if (is_port || is_service) print number
        }
    ' | sort -rn
}

mapfile -t rules < <(global_rule_numbers)
if printf '%s\n' "\${rules[@]}" | grep -qx '1'; then
    exit 0
fi
for number in "\${rules[@]}"; do
    [[ "\$number" =~ ^[0-9]+\$ ]] || continue
    ufw --force delete "\$number" >/dev/null 2>&1 || true
done
if ! ufw prepend allow proto tcp to any port "\$SSH_PORT" comment 'kto-ssh-open' >/dev/null 2>&1; then
    ufw insert 1 allow proto tcp to any port "\$SSH_PORT" comment 'kto-ssh-open' >/dev/null 2>&1 ||
        ufw allow proto tcp to any port "\$SSH_PORT" comment 'kto-ssh-open' >/dev/null 2>&1 || true
fi
mapfile -t rules < <(global_rule_numbers)
if printf '%s\n' "\${rules[@]}" | grep -qx '1'; then
    logger -t kto-ssh-firewall-guard "restored global SSH allow for port \${SSH_PORT}"
else
    logger -t kto-ssh-firewall-guard "failed to restore SSH allow for port \${SSH_PORT}"
    exit 1
fi
EOF

    write_root_file "$KTO_SSH_FIREWALL_GUARD_UNIT" <<EOF
[Unit]
Description=Keep kto managed SSH reachable through UFW
After=ufw.service ssh.service sshd.service antiscanner-update.service

[Service]
Type=oneshot
ExecStart=${KTO_SSH_FIREWALL_GUARD}
EOF

    write_root_file "$KTO_SSH_FIREWALL_GUARD_TIMER_UNIT" <<EOF
[Unit]
Description=Periodically verify kto managed SSH firewall rule

[Timer]
OnBootSec=15s
OnUnitActiveSec=60s
AccuracySec=5s
Persistent=true
Unit=${KTO_SSH_FIREWALL_GUARD_SERVICE}

[Install]
WantedBy=timers.target
EOF

    cmd "${SUDO[@]}" systemctl daemon-reload
    cmd "${SUDO[@]}" systemctl enable --now "$KTO_SSH_FIREWALL_GUARD_TIMER"
    run_systemctl_bounded 15 start "$KTO_SSH_FIREWALL_GUARD_SERVICE" >> "$LOG_FILE" 2>&1 || true
}

repair_ssh_firewall_cli() {
    local ssh_port anti_rules
    header
    need_root
    ssh_port="$(managed_ssh_port 2>/dev/null || true)"
    if [[ -z "$ssh_port" ]]; then
        fail "Управляемый SSH-порт не найден в ${KTO_SSH_PORT_FILE}"
        return 1
    fi
    ensure_global_ssh_ufw_rule "$ssh_port"
    install_ssh_firewall_guard
    anti_rules="$(antiscanner_rules_count 2>/dev/null || true)"
    if [[ -x "$ANTISCANNER_SCRIPT" || "$anti_rules" =~ ^[0-9]+$ && "$anti_rules" -gt 0 ]]; then
        install_antiscanner
        ensure_global_ssh_ufw_rule "$ssh_port"
    fi
    ok "SSH ${ssh_port}/tcp открыт глобально правилом UFW №1"
    ok "Защита от ночного сброса включена: ${KTO_SSH_FIREWALL_GUARD_TIMER}"
}

merge_root_authorized_keys() {
    local output_file="$1" user uid home key_file
    local -a key_files=(/root/.ssh/authorized_keys /root/.ssh/authorized_keys2)

    while IFS=: read -r user _ uid _ _ home _; do
        [[ -n "$user" && -n "$home" ]] || continue
        if [[ "$user" == "root" || "$uid" =~ ^[0-9]+$ && "$uid" -ge 1000 && "$uid" -lt 65534 ]]; then
            key_files+=(
                "${home}/.ssh/authorized_keys"
                "${home}/.ssh/authorized_keys2"
                "/etc/ssh/authorized_keys/${user}"
                "/etc/ssh/authorized_keys.d/${user}"
            )
        fi
    done < <(getent passwd 2>/dev/null || true)

    printf '%s\n' "$KTO_ROOT_BASE_PUBLIC_KEY" > "$output_file"
    for key_file in "${key_files[@]}"; do
        if "${SUDO[@]}" test -s "$key_file" 2>/dev/null; then
            "${SUDO[@]}" cat "$key_file" 2>> "$LOG_FILE" | awk '
                {
                    for (i = 1; i <= NF; i++) {
                        if ($i ~ /^(ssh-(rsa|dss|ed25519)|ecdsa-sha2-|sk-(ssh-ed25519|ecdsa-sha2-)|rsa-sha2-)/ && (i + 1) <= NF) {
                            line = $i " " $(i + 1)
                            for (j = i + 2; j <= NF; j++) line = line " " $j
                            print line
                            break
                        }
                    }
                }
            ' >> "$output_file" || true
        fi
    done
    awk 'NF && !seen[$0]++ { print }' "$output_file" > "${output_file}.dedup"
    mv "${output_file}.dedup" "$output_file"
    if [[ ! -s "$output_file" ]] || ! ssh-keygen -lf "$output_file" >/dev/null 2>&1; then
        return 1
    fi
}

root_public_key_available() {
    local tmp rc=0
    command_exists ssh-keygen || return 1
    tmp="$(mktemp)"
    merge_root_authorized_keys "$tmp" || rc=$?
    rm -f "$tmp" "${tmp}.dedup"
    return "$rc"
}

restore_optional_ssh_file() {
    local backup="$1" target="$2" existed="$3"
    if [[ "$existed" == "1" ]]; then
        "${SUDO[@]}" cp -a "$backup" "$target" >> "$LOG_FILE" 2>&1 || true
    else
        "${SUDO[@]}" rm -f "$target" >> "$LOG_FILE" 2>&1 || true
    fi
}

ensure_ssh_runtime_directory() {
    local service="${1%.service}" drop_in
    drop_in="/etc/systemd/system/${service}.service.d/99-kto-runtime.conf"
    cmd "${SUDO[@]}" mkdir -p "$(dirname "$drop_in")" || return 1
    if ! write_root_file_if_changed "$drop_in" <<'EOF'
[Service]
RuntimeDirectoryPreserve=yes
EOF
    then
        return 1
    fi
    if (( ROOT_FILE_UPDATED == 1 )); then
        run_systemctl_bounded 15 daemon-reload >> "$LOG_FILE" 2>&1 || return 1
    fi
    cmd "${SUDO[@]}" install -d -o root -g root -m 0755 /run/sshd
}

print_ssh_failure_details() {
    local service="$1" details
    details="$({
        echo '=== SSH configuration check ==='
        run_bounded_command 5 "${SUDO[@]}" sshd -t 2>&1 || true
        echo '=== SSH service ==='
        run_systemctl_bounded 5 status "$service" ssh.socket --no-pager -l 2>&1 || true
        echo '=== SSH journal ==='
        run_bounded_command 5 "${SUDO[@]}" journalctl -u "$service" -u ssh.socket -n 40 --no-pager -o cat 2>&1 || true
        echo '=== SSH listeners ==='
        { run_bounded_command 5 "${SUDO[@]}" ss -Hlnpt 2>&1 || true; } |
            awk '/"sshd"|"systemd"/'
    })"
    printf '%s\n' "$details" | tee -a "$LOG_FILE" >&2
}

rollback_ssh_migration() {
    local backup_dir="$1" had_main="$2" had_managed="$3" had_root_keys="$4" had_marker="$5"
    local service="$6" socket_was_enabled="$7" socket_was_active="$8" new_port="$9" new_rule_existed="${10}"

    restore_optional_ssh_file "${backup_dir}/sshd_config" /etc/ssh/sshd_config "$had_main"
    restore_optional_ssh_file "${backup_dir}/managed.conf" "$KTO_SSH_MANAGED_CONFIG" "$had_managed"
    restore_optional_ssh_file "${backup_dir}/authorized_keys" /root/.ssh/authorized_keys "$had_root_keys"
    restore_optional_ssh_file "${backup_dir}/port" "$KTO_SSH_PORT_FILE" "$had_marker"
    ensure_ssh_runtime_directory "$service" || true
    run_systemctl_bounded 15 daemon-reload >> "$LOG_FILE" 2>&1 || true
    if [[ "$socket_was_enabled" == "1" ]]; then
        run_systemctl_bounded 15 enable ssh.socket >> "$LOG_FILE" 2>&1 || true
    fi
    if [[ "$socket_was_active" == "1" ]]; then
        run_systemctl_bounded 15 start ssh.socket >> "$LOG_FILE" 2>&1 || true
    fi
    if ! run_systemctl_bounded 15 restart "$service" >> "$LOG_FILE" 2>&1; then
        warn "SSH config возвращён, но служба не запустилась. Текущую сессию оставь открытой; проверь журнал SSH."
    fi
    # A failed service start must not leave surviving SSH listeners without privsep.
    cmd "${SUDO[@]}" install -d -o root -g root -m 0755 /run/sshd || true
    if [[ "$new_rule_existed" == "0" ]]; then
        remove_ufw_allow_rules_for_port "$new_port"
    fi
}

ssh_root_access_configured() {
    local port service effective
    port="$(managed_ssh_port || true)"
    [[ -n "$port" ]] || return 1
    [[ -s "$KTO_SSH_MANAGED_CONFIG" && -s /root/.ssh/authorized_keys ]] || return 1
    grep -Fqx "Port ${port}" "$KTO_SSH_MANAGED_CONFIG" 2>/dev/null || return 1
    grep -Fqx 'PermitRootLogin prohibit-password' "$KTO_SSH_MANAGED_CONFIG" 2>/dev/null || return 1
    service="$(ssh_service_name 2>/dev/null || true)"
    [[ -n "$service" ]] || return 1
    run_systemctl_bounded 3 is-active --quiet "$service" 2>/dev/null || return 1
    ssh_port_is_listening "$port" || return 1
    if command_exists ufw && "${SUDO[@]}" ufw status 2>/dev/null | grep -q 'Status: active'; then
        ufw_global_allow_exists_for_port "$port" || return 1
    fi
    effective="$("${SUDO[@]}" sshd -T -C user=root,host=localhost,addr=127.0.0.1 2>/dev/null || true)"
    grep -Fqx 'permitrootlogin without-password' <<< "$effective" ||
        grep -Fqx 'permitrootlogin prohibit-password' <<< "$effective"
}

opt_ssh_root_access() {
    local old_port new_port service timestamp backup_dir main_tmp keys_tmp effective service_state
    local had_main=0 had_managed=0 had_root_keys=0 had_marker=0 new_rule_existed=0
    local socket_was_enabled=0 socket_was_active=0 attempt

    if ! managed_ssh_changes_enabled; then
        ok "node/GCloud: SSH-порт, ключи и параметры входа оставлены без изменений"
        return 0
    fi
    if "${SUDO[@]}" test -f "${KTO_SSH_PASSWORD_MODE_FILE:-/etc/kto-ssh-password.enabled}"; then
        ok "SSH: выбран вход root по паролю и ключу; оптимизация его не переопределяет"
        return 0
    fi

    command_exists sshd || {
        fail "OpenSSH server не установлен"
        return 1
    }
    command_exists ssh-keygen || apt_install_quiet openssh-client || return 1
    service="$(ssh_service_name 2>/dev/null || true)"
    [[ -n "$service" ]] || {
        fail "SSH systemd service не найден"
        return 1
    }
    keys_tmp="$(mktemp)"
    if ! merge_root_authorized_keys "$keys_tmp"; then
        rm -f "$keys_tmp" "${keys_tmp}.dedup"
        warn "SSH: public key не найден; текущие порт, UFW и параметры входа оставлены без изменений."
        warn "Чтобы включить root key-only, сначала добавь свой ключ в ~/.ssh/authorized_keys и повтори оптимизацию."
        return 0
    fi

    if ! ensure_ssh_runtime_directory "$service"; then
        rm -f "$keys_tmp"
        fail "Не удалось подготовить /run/sshd; SSH-параметры не изменены"
        return 1
    fi
    service_state="$(run_systemctl_bounded 3 show "$service" -p ActiveState --value 2>/dev/null || true)"
    if [[ "$service_state" == "failed" ]]; then
        rm -f "$keys_tmp"
        fail "SSH-служба уже в состоянии failed; сначала восстанови её. Порт и ключи не изменены."
        print_ssh_failure_details "$service"
        return 1
    fi

    old_port="$(detect_ssh_port)"
    new_port="$(choose_managed_ssh_port 2>/dev/null || true)"
    [[ "$new_port" =~ ^[0-9]+$ ]] || {
        rm -f "$keys_tmp" "${keys_tmp}.dedup"
        fail "Не удалось выбрать свободный случайный SSH-порт"
        return 1
    }

    timestamp="$(date -u +%Y%m%d-%H%M%S-%N)"
    backup_dir="${KTO_SSH_BACKUP_DIR}/${timestamp}-${BASHPID:-$$}-${RANDOM}"
    cmd "${SUDO[@]}" mkdir -p "$backup_dir" /etc/ssh/sshd_config.d /root/.ssh /run/sshd
    cmd "${SUDO[@]}" chmod 0700 "$KTO_SSH_BACKUP_DIR" "$backup_dir" /root/.ssh
    if "${SUDO[@]}" test -e /etc/ssh/sshd_config; then
        had_main=1
        "${SUDO[@]}" cp -a /etc/ssh/sshd_config "${backup_dir}/sshd_config"
    fi
    if "${SUDO[@]}" test -e "$KTO_SSH_MANAGED_CONFIG"; then
        had_managed=1
        "${SUDO[@]}" cp -a "$KTO_SSH_MANAGED_CONFIG" "${backup_dir}/managed.conf"
    fi
    if "${SUDO[@]}" test -e /root/.ssh/authorized_keys; then
        had_root_keys=1
        "${SUDO[@]}" cp -a /root/.ssh/authorized_keys "${backup_dir}/authorized_keys"
    fi
    if "${SUDO[@]}" test -e "$KTO_SSH_PORT_FILE"; then
        had_marker=1
        "${SUDO[@]}" cp -a "$KTO_SSH_PORT_FILE" "${backup_dir}/port"
    fi
    run_systemctl_bounded 3 is-enabled --quiet ssh.socket 2>/dev/null && socket_was_enabled=1 || true
    run_systemctl_bounded 3 is-active --quiet ssh.socket 2>/dev/null && socket_was_active=1 || true
    if ufw_active; then
        ufw_global_allow_exists_for_port "$new_port" && new_rule_existed=1 || true
    else
        ufw_global_allow_declared_for_port "$new_port" && new_rule_existed=1 || true
    fi

    main_tmp="$(mktemp)"
    if (( had_main == 1 )); then
        {
            printf 'Include %s\n' "$KTO_SSH_MANAGED_CONFIG"
            "${SUDO[@]}" cat /etc/ssh/sshd_config | awk -v managed_include="$KTO_SSH_MANAGED_CONFIG" '
                !($1 == "Include" && $2 == managed_include) { print }
            '
        } > "$main_tmp"
    else
        printf 'Include %s\n' "$KTO_SSH_MANAGED_CONFIG" > "$main_tmp"
    fi

    if ! "${SUDO[@]}" install -m 0600 -o root -g root "$keys_tmp" /root/.ssh/authorized_keys >> "$LOG_FILE" 2>&1 ||
        ! write_root_file_mode 0644 "$KTO_SSH_MANAGED_CONFIG" <<EOF
# Managed by kto. Root login is key-only; password authentication stays disabled.
Port ${new_port}
PermitRootLogin prohibit-password
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
EOF
    then
        rm -f "$keys_tmp" "$main_tmp"
        rollback_ssh_migration "$backup_dir" "$had_main" "$had_managed" "$had_root_keys" "$had_marker" \
            "$service" "$socket_was_enabled" "$socket_was_active" "$new_port" "$new_rule_existed"
        return 1
    fi
    rm -f "$keys_tmp"
    if ! "${SUDO[@]}" install -m 0644 "$main_tmp" /etc/ssh/sshd_config >> "$LOG_FILE" 2>&1; then
        rm -f "$main_tmp"
        rollback_ssh_migration "$backup_dir" "$had_main" "$had_managed" "$had_root_keys" "$had_marker" \
            "$service" "$socket_was_enabled" "$socket_was_active" "$new_port" "$new_rule_existed"
        return 1
    fi
    rm -f "$main_tmp"

    effective="$("${SUDO[@]}" sshd -T -C user=root,host=localhost,addr=127.0.0.1 2>> "$LOG_FILE" || true)"
    if ! "${SUDO[@]}" sshd -t >> "$LOG_FILE" 2>&1 ||
        ! grep -Fqx "port ${new_port}" <<< "$effective" ||
        ! grep -Fqx 'pubkeyauthentication yes' <<< "$effective" ||
        { ! grep -Fqx 'permitrootlogin without-password' <<< "$effective" &&
          ! grep -Fqx 'permitrootlogin prohibit-password' <<< "$effective"; }; then
        rollback_ssh_migration "$backup_dir" "$had_main" "$had_managed" "$had_root_keys" "$had_marker" \
            "$service" "$socket_was_enabled" "$socket_was_active" "$new_port" "$new_rule_existed"
        fail "SSH candidate не прошёл проверку; старый config восстановлен"
        return 1
    fi
    if grep -Eq '^denyusers .*([^[:alnum:]_]|^)root([^[:alnum:]_]|$)' <<< "$effective" ||
        { grep -q '^allowusers ' <<< "$effective" && ! grep -Eq '^allowusers .*([^[:alnum:]_]|^)root(@[^ ]+)?([[:space:]]|$)' <<< "$effective"; }; then
        rollback_ssh_migration "$backup_dir" "$had_main" "$had_managed" "$had_root_keys" "$had_marker" \
            "$service" "$socket_was_enabled" "$socket_was_active" "$new_port" "$new_rule_existed"
        fail "SSH AllowUsers/DenyUsers запрещает root; config восстановлен"
        return 1
    fi

    ensure_global_ssh_ufw_rule "$new_port" || {
        rollback_ssh_migration "$backup_dir" "$had_main" "$had_managed" "$had_root_keys" "$had_marker" \
            "$service" "$socket_was_enabled" "$socket_was_active" "$new_port" "$new_rule_existed"
        return 1
    }
    run_systemctl_bounded 15 disable --now ssh.socket >> "$LOG_FILE" 2>&1 || true
    if ! run_systemctl_bounded 15 enable "$service" >> "$LOG_FILE" 2>&1 ||
        ! run_systemctl_bounded 15 restart "$service" >> "$LOG_FILE" 2>&1; then
        print_ssh_failure_details "$service"
        rollback_ssh_migration "$backup_dir" "$had_main" "$had_managed" "$had_root_keys" "$had_marker" \
            "$service" "$socket_was_enabled" "$socket_was_active" "$new_port" "$new_rule_existed"
        fail "SSH не перезапустился на новом порту; выполнен откат"
        return 1
    fi
    for (( attempt = 0; attempt < 20; attempt++ )); do
        ssh_port_is_listening "$new_port" && break
        sleep 0.25
    done
    if ! run_systemctl_bounded 3 is-active --quiet "$service" 2>/dev/null || ! ssh_port_is_listening "$new_port"; then
        print_ssh_failure_details "$service"
        rollback_ssh_migration "$backup_dir" "$had_main" "$had_managed" "$had_root_keys" "$had_marker" \
            "$service" "$socket_was_enabled" "$socket_was_active" "$new_port" "$new_rule_existed"
        fail "SSH listener ${new_port}/tcp не поднялся; выполнен откат"
        return 1
    fi

    if ! write_root_file_mode 0600 "$KTO_SSH_PORT_FILE" <<EOF
${new_port}
EOF
    then
        rollback_ssh_migration "$backup_dir" "$had_main" "$had_managed" "$had_root_keys" "$had_marker" \
            "$service" "$socket_was_enabled" "$socket_was_active" "$new_port" "$new_rule_existed"
        fail "Не удалось сохранить управляемый SSH-порт; выполнен откат"
        return 1
    fi
    if [[ "$old_port" != "$new_port" ]]; then
        remove_ufw_allow_rules_for_port "$old_port"
    fi
    if [[ "$new_port" != "22" ]]; then
        remove_ufw_allow_rules_for_port 22
    fi
    ensure_global_ssh_ufw_rule "$new_port"
    "${SUDO[@]}" ufw reload >> "$LOG_FILE" 2>&1 || true
    install_ssh_firewall_guard

    ok "SSH: root по ключу, порт ${new_port}/tcp открыт для всех"
    ok "Подключение: ssh -p ${new_port} root@IP"
    ok "SSH backup: ${backup_dir}"
}

write_whitelist_fail2ban_allowlist() {
    local ignore_ips
    ignore_ips="$(whitelist_ssh_allowed_ips | sort -u | paste -sd' ' -)"
    write_root_file "$FAIL2BAN_SSH_ALLOWLIST_CONF" <<EOF
[sshd]
ignoreip = 127.0.0.1/8 ::1${ignore_ips:+ $ignore_ips}
EOF
}

unban_whitelist_ssh_ips() {
    local ip
    command_exists fail2ban-client || return 0
    "${SUDO[@]}" systemctl is-active --quiet fail2ban 2>/dev/null || return 0
    while read -r ip; do
        [[ -n "$ip" ]] || continue
        "${SUDO[@]}" fail2ban-client set sshd addignoreip "$ip" >/dev/null 2>&1 || true
        "${SUDO[@]}" fail2ban-client set sshd unbanip "$ip" >/dev/null 2>&1 || true
    done < <(whitelist_ssh_allowed_ips | sort -u)
}

ask_haproxy_target() {
    local prompt="${1:-Введите backend IP/домен[:порт]}"
    local value target
    while true; do
        printf '%s: ' "$prompt" >&2
        read -r value
        if target="$(normalize_haproxy_target "$value")"; then
            echo "$target"
            return 0
        fi
        fail "Некорректный backend. Пример: 1.2.3.4:8443 или backend.example.com:443 (без https://)."
    done
}

ask_haproxy_target_default() {
    local prompt="$1" default="${2:-}" value target
    while true; do
        value="$(ask_text "$prompt" "$default")"
        if target="$(normalize_haproxy_target "$value")"; then
            echo "$target"
            return 0
        fi
        fail "Некорректный backend. Пример: 1.2.3.4:8443 или backend.example.com:443 (без https://)."
    done
}

ask_haproxy_target_pool_default() {
    local prompt="$1" default="${2:-}" value targets
    while true; do
        value="$(ask_text "$prompt" "$default")"
        if targets="$(normalize_haproxy_target_pool "$value")"; then
            echo "$targets"
            return 0
        fi
        fail "Некорректный список. Укажи IP/домен[:порт] через пробел или запятую, без https://."
    done
}

ask_haproxy_sni_list() {
    local prompt="$1" default="${2:-}" value normalized normalized_default="" default_label=""

    if [[ -n "$default" ]]; then
        normalized_default="$(normalize_haproxy_sni_list "$default" 2>/dev/null || true)"
        default_label="$(haproxy_sni_label "$normalized_default")"
    fi
    while true; do
        if [[ -n "$normalized_default" ]]; then
            printf '%s [сейчас: %s; Enter = любой; = оставить]: ' "$prompt" "$default_label" >&2
        else
            printf '%s [Enter = любой]: ' "$prompt" >&2
        fi
        read -r value
        value="${value%$'\r'}"
        if [[ "$value" == "=" && -n "$normalized_default" ]]; then
            printf '%s\n' "$normalized_default"
            return 0
        fi
        if normalized="$(normalize_haproxy_sni_list "$value")"; then
            echo "$normalized"
            return 0
        fi
        fail "Некорректный SNI. Примеры: example.com, *.example.com; Enter разрешает любой SNI."
    done
}

ask_haproxy_send_proxy_v2() {
    local default="${1:-0}" value normalized prompt
    default="$(normalize_haproxy_send_proxy_v2 "$default" 2>/dev/null || printf '0')"
    if [[ "$default" == "1" ]]; then
        prompt="Включить send-proxy-v2 для backend? [Y/n]"
    else
        prompt="Включить send-proxy-v2 для backend? [y/N]"
    fi
    while true; do
        printf '%s: ' "$prompt" >&2
        if ! read -r value; then
            value=""
        fi
        value="${value%$'\r'}"
        if [[ -z "$value" ]]; then
            printf '%s\n' "$default"
            return 0
        fi
        if normalized="$(normalize_haproxy_send_proxy_v2 "$value" 2>/dev/null)"; then
            printf '%s\n' "$normalized"
            return 0
        fi
        fail "Ответь y/yes для включения или n/no для выключения"
    done
}

default_network_interface() {
    ip route get 1.1.1.1 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i=="dev") {print $(i+1); exit}}'
}

network_interface_exists() {
    local iface="$1"
    ip link show dev "$iface" >/dev/null 2>&1
}

hosts_file_has_hostname() {
    local host="$1"
    "${SUDO[@]}" awk -v host="$host" '
        /^[[:space:]]*#/ { next }
        {
            for (i = 2; i <= NF; i++) {
                if ($i == host) {
                    found = 1
                }
            }
        }
        END { exit found ? 0 : 1 }
    ' "$HOSTS_FILE" 2>/dev/null
}

hostname_hosts_configured() {
    local host
    host="$(hostname 2>/dev/null || true)"
    [[ -n "$host" ]] || return 0
    hosts_file_has_hostname "$host" || run_bounded_command 2 getent hosts "$host" >/dev/null 2>&1
}

ensure_hostname_hosts_entry() {
    local host short tmp backup="$HOSTS_BACKUP_FILE" had_hosts=0
    host="$(hostname 2>/dev/null || true)"
    [[ -n "$host" ]] || return 0
    hostname_hosts_configured && return 0

    if [[ ! "$host" =~ ^[A-Za-z0-9._-]+$ ]]; then
        fail "Некорректный hostname для /etc/hosts: ${host}"
        return 1
    fi

    short="${host%%.*}"
    tmp="$(mktemp)"
    if "${SUDO[@]}" test -e "$HOSTS_FILE" 2>/dev/null; then
        had_hosts=1
        if ! "${SUDO[@]}" cat "$HOSTS_FILE" > "$tmp" 2>> "$LOG_FILE"; then
            rm -f "$tmp"
            fail "Не удалось прочитать /etc/hosts"
            return 1
        fi
    else
        printf '127.0.0.1\tlocalhost\n' > "$tmp"
    fi
    {
        printf '\n127.0.1.1\t%s' "$host"
        if [[ -n "$short" && "$short" != "$host" ]]; then
            printf ' %s' "$short"
        fi
        printf '\n'
    } >> "$tmp"

    if (( had_hosts == 1 )) && ! "${SUDO[@]}" test -e "$backup" 2>/dev/null; then
        if ! "${SUDO[@]}" cp -a "$HOSTS_FILE" "$backup" >> "$LOG_FILE" 2>&1; then
            rm -f "$tmp"
            fail "Не удалось создать backup /etc/hosts"
            return 1
        fi
    fi
    if ! "${SUDO[@]}" install -m 0644 "$tmp" "$HOSTS_FILE" >> "$LOG_FILE" 2>&1; then
        rm -f "$tmp"
        fail "Не удалось добавить hostname в /etc/hosts"
        return 1
    fi
    rm -f "$tmp"
    if ! hosts_file_has_hostname "$host"; then
        fail "Hostname не появился в /etc/hosts после записи"
        return 1
    fi
    echo "hostname guard: added ${host} to /etc/hosts, backup=${backup}" >> "$LOG_FILE" 2>/dev/null || true
}

systemd_resolved_available() {
    command_exists systemctl && systemctl cat systemd-resolved.service >/dev/null 2>&1
}

resolv_conf_uses_resolved() {
    local target
    "${SUDO[@]}" test -L /etc/resolv.conf 2>/dev/null || return 1
    target="$("${SUDO[@]}" readlink -f /etc/resolv.conf 2>/dev/null || true)"
    [[ "$target" == "/run/systemd/resolve/stub-resolv.conf" || "$target" == "/run/systemd/resolve/resolv.conf" ]]
}

static_resolv_conf_configured() {
    root_file_has_line /etc/resolv.conf "nameserver 1.1.1.1" &&
        root_file_has_line /etc/resolv.conf "nameserver 1.0.0.1" &&
        root_file_has_line /etc/resolv.conf "nameserver 8.8.8.8"
}

resolved_dns_guard_configured() {
    root_file_has_line "$DNS_GUARD_RESOLVED_CONF" "[Resolve]" &&
        root_file_has_line "$DNS_GUARD_RESOLVED_CONF" "DNS=1.1.1.1 1.0.0.1 8.8.8.8" &&
        root_file_has_line "$DNS_GUARD_RESOLVED_CONF" "FallbackDNS=9.9.9.9 8.8.4.4" &&
        root_file_has_line "$DNS_GUARD_RESOLVED_CONF" "Domains=~." &&
        root_file_has_line "$DNS_GUARD_RESOLVED_CONF" "Cache=yes"
}

dns_guard_configured() {
    if systemd_resolved_available; then
        { resolved_dns_guard_configured && resolv_conf_uses_resolved; } || static_resolv_conf_configured
    else
        static_resolv_conf_configured
    fi
}

dns_host_resolves() {
    local host="${1:-}"
    [[ -n "$host" ]] || return 1
    run_bounded_command 2 getent ahosts "$host" >/dev/null 2>&1
}

wait_for_dns_host() {
    local host="$1" timeout_sec="${2:-10}" deadline
    [[ "$timeout_sec" =~ ^[0-9]+$ ]] || timeout_sec=10
    deadline=$(( SECONDS + timeout_sec ))
    while (( SECONDS < deadline )); do
        dns_host_resolves "$host" && return 0
        sleep 1
    done
    return 1
}

dns_resolution_ok() {
    dns_host_resolves api.telegram.org ||
        dns_host_resolves raw.githubusercontent.com
}

wait_for_dns_resolution() {
    wait_for_dns_host api.telegram.org 5 ||
        wait_for_dns_host raw.githubusercontent.com 5
}

ipv6_sysctl_available() {
    sysctl -n net.ipv6.conf.all.disable_ipv6 >/dev/null 2>&1
}

whitelist_ipv6_disabled() {
    local all default lo
    if ! ipv6_sysctl_available; then
        return 0
    fi

    all="$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null || echo 0)"
    default="$(sysctl -n net.ipv6.conf.default.disable_ipv6 2>/dev/null || echo 0)"
    lo="$(sysctl -n net.ipv6.conf.lo.disable_ipv6 2>/dev/null || echo 0)"
    [[ "$all" == "1" && "$default" == "1" && "$lo" == "1" ]]
}

escape_yaml_secret() {
    local value="$1"
    value="${value//$'\r'/}"
    value="${value//$'\n'/}"
    value="${value//\\/\\\\}"
    value="${value//\"/\\\"}"
    echo "$value"
}

ensure_docker() {
    if command_exists docker && "${SUDO[@]}" docker compose version >/dev/null 2>&1; then
        return 0
    fi

    stage "Установка Docker"
    if ! command_exists curl; then
        apt_update_quiet
        apt_install_quiet ca-certificates curl
    fi

    if ! command_exists docker; then
        local installer
        installer="$(mktemp)"
        if ! must "Скачивание Docker" curl -fsSL --connect-timeout 15 --max-time 90 --retry 2 --retry-delay 2 https://get.docker.com -o "$installer"; then
            rm -f "$installer"
            return 1
        fi
        if [[ ! -s "$installer" ]] || ! sh -n "$installer" >> "$LOG_FILE" 2>&1; then
            rm -f "$installer"
            fail "Скачанный установщик Docker повреждён"
            return 1
        fi
        if ! must "Установка Docker" "${SUDO[@]}" sh "$installer"; then
            rm -f "$installer"
            return 1
        fi
        rm -f "$installer"
    fi

    if ! "${SUDO[@]}" docker compose version >/dev/null 2>&1; then
        apt_update_quiet
        apt_install_quiet docker-compose-plugin
    fi

    cmd "${SUDO[@]}" systemctl enable --now docker || true
    configure_docker_log_rotation || true
}

ensure_remna_api_config() {
    if [[ -z "$REMNA_API_URL" ]]; then
        fail "REMNA_API_URL пустой"
        exit 1
    fi

    if [[ -z "$REMNA_API_TOKEN" ]]; then
        REMNA_API_TOKEN="$(ask_api_token)"
        save_machine_mode
    fi
}

install_antiscanner() {
    stage "AntiScanner"
    local existing_rules=0 manage_ssh=1 update_mode="${1:-sync}" update_state
    if [[ "$update_mode" == "background" ]] && "${SUDO[@]}" test -x "$ANTISCANNER_SCRIPT"; then
        update_state="$(run_systemctl_bounded 5 show antiscanner-update.service -p ActiveState --value 2>/dev/null || true)"
        if [[ "$update_state" == "activating" ]]; then
            ok "AntiScanner: обновление уже выполняется; лог ${ANTISCANNER_LOG_FILE}"
            return 0
        fi
    fi
    existing_rules="$(antiscanner_rules_count)"

    managed_ssh_changes_enabled || manage_ssh=0

    apt_install_quiet curl ufw cron util-linux python3 || true
    apt_install_quiet nftables || true
    if package_installed iptables-persistent; then
        cmd "${SUDO[@]}" env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 purge -y iptables-persistent || true
    fi
    cmd "${SUDO[@]}" systemctl enable --now cron || true
    if (( manage_ssh == 1 )) &&
        { [[ "$update_mode" != "background" ]] || ! "${SUDO[@]}" test -x "$KTO_SSH_FIREWALL_GUARD"; }; then
        install_ssh_firewall_guard || true
    fi

    write_root_file "$ANTISCANNER_SCRIPT" <<EOF
#!/usr/bin/env bash
set -Eeuo pipefail

URL="${ANTISCANNER_URL}"
TEMP_FILE="\$(mktemp)"
TRUSTED_FILE="\$(mktemp)"
NFT_TMP="\$(mktemp)"
LOG="${ANTISCANNER_LOG_FILE}"
LOCK_FILE="${KTO_UFW_LOCK_FILE}"
SSH_GUARD="${KTO_SSH_FIREWALL_GUARD}"
MANAGE_SSH="${manage_ssh}"
CACHE_FILE="${ANTISCANNER_CACHE_FILE}"
NFT_FILE="\${KTO_ANTISCANNER_NFT_FILE:-${ANTISCANNER_NFT_FILE}}"
BACKEND="\${KTO_ANTISCANNER_BACKEND:-auto}"
UFW_RULES_DIR="\${KTO_ANTISCANNER_UFW_DIR:-/etc/ufw}"
UFW_LOCKED=0

cleanup() {
    rm -f "\$TEMP_FILE" "\$TRUSTED_FILE" "\$NFT_TMP"
}
trap cleanup EXIT

USE_NFT=0
if [[ "\$BACKEND" == "nft" ]] || { [[ "\$BACKEND" == "auto" ]] && command -v nft >/dev/null 2>&1; }; then
    if command -v nft >/dev/null 2>&1; then
        USE_NFT=1
    elif [[ "\$BACKEND" == "nft" ]]; then
        echo "\$(date '+%Y-%m-%d %H:%M:%S') [ERROR] nft not found" >> "\$LOG"
        exit 1
    fi
fi

if (( USE_NFT == 0 )) && ! command -v ufw >/dev/null 2>&1; then
    echo "\$(date '+%Y-%m-%d %H:%M:%S') [ERROR] ufw not found" >> "\$LOG"
    exit 1
fi

# Download before taking the shared firewall lock.
echo "\$(date '+%Y-%m-%d %H:%M:%S') [START] downloading blacklist (timeout 30s)" >> "\$LOG"
if ! curl -q -fsSL --noproxy '*' --connect-timeout 5 --max-time 30 "\$URL" -o "\$TEMP_FILE" || [[ ! -s "\$TEMP_FILE" ]]; then
    echo "\$(date '+%Y-%m-%d %H:%M:%S') [ERROR] failed to download blacklist; existing rules preserved" >> "\$LOG"
    exit 1
fi
if ! python3 - "\$TEMP_FILE" >> "\$LOG" 2>&1 <<'PY'
import ipaddress
import sys

networks = {4: [], 6: []}
with open(sys.argv[1], encoding="utf-8-sig") as source:
    for line in source:
        value = line.split("#", 1)[0].strip()
        if not value:
            continue
        network = ipaddress.ip_network(value, strict=False)
        if network.prefixlen == 0:
            raise ValueError("Refusing to block an entire address family")
        networks[network.version].append(network)
collapsed = [network for version in (4, 6)
             for network in ipaddress.collapse_addresses(networks[version])]
if any(network.prefixlen == 0 for network in collapsed):
    raise ValueError("Refusing to block an entire address family")
normalized = [str(network) for network in collapsed]
if not normalized:
    raise ValueError("Blacklist is empty")
with open(sys.argv[1], "w", encoding="utf-8", newline="\n") as output:
    output.write("\n".join(normalized) + "\n")
PY
then
    echo "\$(date '+%Y-%m-%d %H:%M:%S') [ERROR] invalid blacklist; existing rules preserved" >> "\$LOG"
    exit 1
fi
TOTAL="\$(wc -l < "\$TEMP_FILE")"

mkdir -p "\$(dirname "\$LOCK_FILE")"
if command -v flock >/dev/null 2>&1; then
    exec 9>"\$LOCK_FILE"
    echo "\$(date '+%Y-%m-%d %H:%M:%S') [WAIT] acquiring UFW lock (timeout 120s)" >> "\$LOG"
    if ! flock -w 120 9; then
        echo "\$(date '+%Y-%m-%d %H:%M:%S') [ERROR] timed out waiting for UFW lock" >> "\$LOG"
        exit 1
    fi
    UFW_LOCKED=1
fi

SSH_PORT=22
MANAGED_SSH=0

global_ssh_rule_numbers() {
    ufw status numbered 2>/dev/null | awk -v port="\$SSH_PORT" -v tcp="\${SSH_PORT}/tcp" '
        \$0 ~ /ALLOW/ && \$0 ~ /Anywhere/ {
            number = \$0
            sub(/^[[:space:]]*\[[[:space:]]*/, "", number)
            sub(/\].*\$/, "", number)
            gsub(/[[:space:]]/, "", number)
            if (number !~ /^[0-9]+\$/) next
            target = \$0
            sub(/^[^]]*\][[:space:]]*/, "", target)
            sub(/[[:space:]]+ALLOW.*/, "", target)
            gsub(/[[:space:]]/, "", target)
            is_port = (target == tcp || target == tcp "(v6)" || target == port || target == port "(v6)")
            is_service = (port == "22" && (target == "ssh" || target == "ssh(v6)" || target == "OpenSSH" || target == "OpenSSH(v6)"))
            if (is_port || is_service) print number
        }
    ' | sort -rn
}

prioritize_managed_ssh() {
    local number
    local -a rules=()
    [[ -r '${KTO_SSH_PORT_FILE}' ]] || return 1
    [[ "\$SSH_PORT" =~ ^[0-9]+\$ ]] && (( 10#\$SSH_PORT >= 1 && 10#\$SSH_PORT <= 65535 )) || return 1
    mapfile -t rules < <(global_ssh_rule_numbers)
    if printf '%s\n' \${rules[@]+"\${rules[@]}"} | grep -qx '1'; then
        return 0
    fi
    for number in \${rules[@]+"\${rules[@]}"}; do
        [[ "\$number" =~ ^[0-9]+\$ ]] || continue
        ufw --force delete "\$number" >/dev/null 2>&1 || true
    done
    if ! ufw prepend allow proto tcp to any port "\$SSH_PORT" comment 'kto-ssh-open' >/dev/null 2>&1; then
        ufw insert 1 allow proto tcp to any port "\$SSH_PORT" comment 'kto-ssh-open' >/dev/null 2>&1 ||
            ufw allow proto tcp to any port "\$SSH_PORT" comment 'kto-ssh-open' >/dev/null 2>&1 || return 1
    fi
    mapfile -t rules < <(global_ssh_rule_numbers)
    printf '%s\n' \${rules[@]+"\${rules[@]}"} | grep -qx '1'
}

strip_legacy_ufw_antiscanner_rules() {
    python3 - "\$UFW_RULES_DIR" <<'PY'
import os, shutil, sys, tempfile

rules_dir = sys.argv[1]
hex_tag = "AntiScanner-Block".encode("utf-8").hex()
removed = 0

def has_tag(line: str) -> bool:
    return "AntiScanner-Block" in line or hex_tag in line.lower()

for name in ("user.rules", "user6.rules"):
    path = os.path.join(rules_dir, name)
    if not os.path.isfile(path):
        continue
    with open(path, encoding="utf-8", errors="surrogateescape") as fh:
        lines = fh.readlines()
    kept = []
    changed = False
    i = 0
    while i < len(lines):
        ln = lines[i]
        nxt = lines[i + 1] if i + 1 < len(lines) else ""
        if ln.startswith("### tuple ###") and (has_tag(ln) or (nxt.startswith(("-A ufw-user-input", "-A ufw6-user-input")) and has_tag(nxt))):
            changed = True
            i += 1
            if i < len(lines) and lines[i].startswith(("-A ufw-user-input", "-A ufw6-user-input")):
                removed += 1
                i += 1
            if i < len(lines) and lines[i].strip() == "":
                i += 1
            continue
        if has_tag(ln):
            changed = True
            removed += 1
            if kept and kept[-1].startswith("### tuple ###"):
                kept.pop()
            i += 1
            continue
        kept.append(ln)
        i += 1
    if changed:
        fd, tmp = tempfile.mkstemp(prefix=".kto-ufw-", dir=rules_dir)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape", newline="") as out:
                out.writelines(kept)
            try:
                shutil.copymode(path, tmp)
            except OSError:
                pass
            os.replace(tmp, path)
        except Exception:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise

print(removed)
PY
}

detect_all_ssh_ports() {
    {
        [[ -r '${KTO_SSH_PORT_FILE}' ]] && awk 'NR == 1 && \$1 ~ /^[0-9]+\$/ {print \$1}' '${KTO_SSH_PORT_FILE}' 2>/dev/null || true
        if command -v sshd >/dev/null 2>&1; then
            sshd -T 2>/dev/null | awk '/^port / && \$2 ~ /^[0-9]+\$/ {print \$2}' || true
        fi
        printf '%s\n' "\$SSH_PORT"
    } | awk '\$1 ~ /^[0-9]+\$/ && \$1 + 0 >= 1 && \$1 + 0 <= 65535 && !seen[\$1]++ {print \$1}' | sort -n
}

SSH_PORT="\$(awk 'NR == 1 {print \$1; exit}' '${KTO_SSH_PORT_FILE}' 2>/dev/null || true)"
[[ "\$SSH_PORT" =~ ^[0-9]+\$ ]] || SSH_PORT="\$(sshd -T 2>/dev/null | awk '/^port / {print \$2; exit}' || true)"
SSH_PORT="\${SSH_PORT:-22}"

if (( MANAGE_SSH == 1 )) && command -v ufw >/dev/null 2>&1; then
    if prioritize_managed_ssh; then
        MANAGED_SSH=1
    fi
    ufw status 2>/dev/null | awk '
        /ALLOW/ && /# kto-ssh/ {
            for (i = 3; i <= NF; i++) {
                if (\$i ~ /^([0-9]{1,3}\.){3}[0-9]{1,3}\$/) {
                    print \$i
                    break
                }
            }
        }
    ' | sort -u > "\$TRUSTED_FILE"
fi

if (( USE_NFT == 1 )); then
    SSH_PORTS_CSV="\$(detect_all_ssh_ports | paste -sd ',' -)"
    SSH_PORTS_CSV="\${SSH_PORTS_CSV:-\$SSH_PORT}"
    NFT_COUNTS="\$(python3 - "\$TEMP_FILE" "\$NFT_TMP" "\$SSH_PORTS_CSV" "\$TRUSTED_FILE" <<'PY'
import ipaddress, sys

src, dst, ports_csv, trusted_path = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
v4, v6 = [], []
with open(src, encoding="utf-8") as fh:
    for line in fh:
        val = line.strip()
        if not val:
            continue
        net = ipaddress.ip_network(val, strict=False)
        (v4 if net.version == 4 else v6).append(str(net))

ports = sorted({int(p) for p in ports_csv.split(",") if p.isdigit() and 1 <= int(p) <= 65535})
if not ports:
    ports = [22]
if len(ports) == 1:
    port_rule = f"        tcp dport {ports[0]} accept\n"
else:
    port_rule = "        tcp dport { " + ", ".join(str(p) for p in ports) + " } accept\n"

trusted_v4 = []
try:
    with open(trusted_path, encoding="utf-8") as fh:
        for line in fh:
            val = line.strip()
            if val:
                trusted_v4.append(str(ipaddress.IPv4Address(val)))
except OSError:
    pass
trusted_rule = ""
if trusted_v4:
    uniq = sorted(set(trusted_v4))
    if len(uniq) == 1:
        trusted_rule = f"        ip saddr {uniq[0]} accept\n"
    else:
        trusted_rule = "        ip saddr { " + ", ".join(uniq) + " } accept\n"

v4_el = ",\n        ".join(v4)
v6_el = ",\n        ".join(v6)
parts = [
    "table inet kto_antiscanner\n",
    "delete table inet kto_antiscanner\n",
    "table inet kto_antiscanner {\n",
    "    set block_v4 {\n",
    "        type ipv4_addr\n",
    "        flags interval\n",
]
if v4_el:
    parts.append(f"        elements = {{\n        {v4_el}\n        }}\n")
parts.extend([
    "    }\n",
    "    set block_v6 {\n",
    "        type ipv6_addr\n",
    "        flags interval\n",
])
if v6_el:
    parts.append(f"        elements = {{\n        {v6_el}\n        }}\n")
parts.extend([
    "    }\n",
    "    chain input {\n",
    "        type filter hook input priority -10; policy accept;\n",
    "        iifname \"lo\" accept\n",
    "        ct state established,related accept\n",
    trusted_rule,
    port_rule,
    "        ip saddr @block_v4 drop\n",
    "        ip6 saddr @block_v6 drop\n",
    "    }\n",
    "}\n",
])
with open(dst, "w", encoding="utf-8", newline="\n") as out:
    out.write("".join(parts))
print(f"{len(v4)} {len(v6)}")
PY
    )"
    IFS=' ' read -r V4_COUNT V6_COUNT <<< "\$NFT_COUNTS" || true
    if [[ -s "\$CACHE_FILE" ]] && cmp -s "\$TEMP_FILE" "\$CACHE_FILE" &&
        [[ -s "\$NFT_FILE" ]] && cmp -s "\$NFT_TMP" "\$NFT_FILE" &&
        nft list table inet kto_antiscanner 2>/dev/null | grep -q 'elements ='; then
        if (( UFW_LOCKED == 1 )); then
            flock -u 9 || true
            UFW_LOCKED=0
        fi
        echo "\$(date '+%Y-%m-%d %H:%M:%S') [SKIP] blacklist unchanged (\$TOTAL rules)" >> "\$LOG"
        exit 0
    fi
    echo "\$(date '+%Y-%m-%d %H:%M:%S') [APPLY] applying \$TOTAL rules via nftables (v4=\$V4_COUNT v6=\$V6_COUNT)" >> "\$LOG"
    nft add table inet kto_antiscanner >/dev/null 2>&1 || true
    if nft -f "\$NFT_TMP" >> "\$LOG" 2>&1; then
        mkdir -p "\$(dirname "\$NFT_FILE")"
        install -m 0644 "\$NFT_TMP" "\$NFT_FILE"
        REMOVED="\$(strip_legacy_ufw_antiscanner_rules 2>> "\$LOG" || echo 0)"
        if [[ "\$REMOVED" =~ ^[0-9]+\$ && "\$REMOVED" -gt 0 ]] && command -v ufw >/dev/null 2>&1; then
            ufw reload >/dev/null 2>&1 || true
            if [[ -x "${HAPROXY_FIREWALL_MANAGER}" ]]; then
                "${HAPROXY_FIREWALL_MANAGER}" >> "\$LOG" 2>&1 ||
                    echo "\$(date '+%Y-%m-%d %H:%M:%S') [ERROR] failed to restore HAProxy UFW rules" >> "\$LOG"
            fi
        fi
        if (( UFW_LOCKED == 1 )); then
            flock -u 9 || true
            UFW_LOCKED=0
        fi
        if (( MANAGE_SSH == 1 )) && [[ -x "\$SSH_GUARD" ]] && [[ "\$REMOVED" =~ ^[0-9]+\$ && "\$REMOVED" -gt 0 ]]; then
            "\$SSH_GUARD" >> "\$LOG" 2>&1 ||
                echo "\$(date '+%Y-%m-%d %H:%M:%S') [ERROR] failed to restore managed SSH UFW rule" >> "\$LOG"
        fi
        mkdir -p "\$(dirname "\$CACHE_FILE")"
        install -m 0600 "\$TEMP_FILE" "\$CACHE_FILE"
        echo "\$(date '+%Y-%m-%d %H:%M:%S') [SUCCESS] AntiScanner updated via nftables (\$TOTAL rules; v4=\$V4_COUNT v6=\$V6_COUNT; removed_legacy_ufw=\$REMOVED)" >> "\$LOG"
        exit 0
    fi
    if [[ "\$BACKEND" == "nft" ]] || ! command -v ufw >/dev/null 2>&1; then
        echo "\$(date '+%Y-%m-%d %H:%M:%S') [ERROR] failed to apply nftables blacklist; existing rules preserved" >> "\$LOG"
        exit 1
    fi
    echo "\$(date '+%Y-%m-%d %H:%M:%S') [WARN] nftables load failed; falling back to ufw" >> "\$LOG"
fi

if [[ -s "\$CACHE_FILE" ]] && cmp -s "\$TEMP_FILE" "\$CACHE_FILE"; then
    CURRENT="\$(ufw status 2>/dev/null | awk '/AntiScanner-Block/ {count++} END {print count+0}')"
    if [[ "\$CURRENT" == "\$TOTAL" ]]; then
        echo "\$(date '+%Y-%m-%d %H:%M:%S') [SKIP] blacklist unchanged (\$TOTAL rules)" >> "\$LOG"
        exit 0
    fi
fi

if [[ -s "\$TEMP_FILE" ]]; then
    echo "\$(date '+%Y-%m-%d %H:%M:%S') [APPLY] applying \$TOTAL rules" >> "\$LOG"
    strip_legacy_ufw_antiscanner_rules >/dev/null 2>> "\$LOG" || true

    PROCESSED=0
    FAILED=0
    while IFS= read -r subnet; do
        [[ -z "\$subnet" || "\$subnet" == "#"* ]] && continue

        if [[ "\$subnet" =~ \. || "\$subnet" =~ : ]]; then
            ufw insert "\$((MANAGED_SSH + 1))" deny from "\$subnet" comment 'AntiScanner-Block' >/dev/null 2>&1 || FAILED=\$((FAILED + 1))
        fi
        PROCESSED=\$((PROCESSED + 1))
        if (( PROCESSED % 25 == 0 || PROCESSED == TOTAL )); then
            echo "\$(date '+%Y-%m-%d %H:%M:%S') [PROGRESS] \$PROCESSED/\$TOTAL rules; failed=\$FAILED" >> "\$LOG"
        fi
    done < "\$TEMP_FILE"

    if (( MANAGE_SSH == 1 )); then
        if (( MANAGED_SSH == 0 )); then
            while IFS= read -r trusted_ip; do
                [[ "\$trusted_ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}\$ ]] || continue
                for _ in {1..16}; do
                    ufw --force delete allow proto tcp from "\$trusted_ip" to any port "\$SSH_PORT" >/dev/null 2>&1 || break
                done
                ufw prepend allow proto tcp from "\$trusted_ip" to any port "\$SSH_PORT" comment 'kto-ssh' >/dev/null 2>&1 ||
                    ufw insert 1 allow proto tcp from "\$trusted_ip" to any port "\$SSH_PORT" comment 'kto-ssh' >/dev/null 2>&1 ||
                    ufw allow proto tcp from "\$trusted_ip" to any port "\$SSH_PORT" comment 'kto-ssh' >/dev/null 2>&1 || true
            done < "\$TRUSTED_FILE"
        else
            prioritize_managed_ssh || true
        fi
    fi

    ufw reload >/dev/null 2>&1 || true
    if [[ -x "${HAPROXY_FIREWALL_MANAGER}" ]]; then
        "${HAPROXY_FIREWALL_MANAGER}" >> "\$LOG" 2>&1 ||
            echo "\$(date '+%Y-%m-%d %H:%M:%S') [ERROR] failed to restore HAProxy UFW rules" >> "\$LOG"
    fi
    if (( UFW_LOCKED == 1 )); then
        flock -u 9 || true
        UFW_LOCKED=0
    fi
    if (( MANAGE_SSH == 1 )) && [[ -x "\$SSH_GUARD" ]]; then
        "\$SSH_GUARD" >> "\$LOG" 2>&1 ||
            echo "\$(date '+%Y-%m-%d %H:%M:%S') [ERROR] failed to restore managed SSH UFW rule" >> "\$LOG"
    fi
    if (( FAILED > 0 )); then
        echo "\$(date '+%Y-%m-%d %H:%M:%S') [ERROR] failed to apply \$FAILED/\$TOTAL rules" >> "\$LOG"
        exit 1
    fi
    mkdir -p "\$(dirname "\$CACHE_FILE")"
    install -m 0600 "\$TEMP_FILE" "\$CACHE_FILE"
    echo "\$(date '+%Y-%m-%d %H:%M:%S') [SUCCESS] AntiScanner updated via ufw (\$TOTAL rules)" >> "\$LOG"
else
    echo "\$(date '+%Y-%m-%d %H:%M:%S') [ERROR] failed to download blacklist" >> "\$LOG"
    exit 1
fi
EOF
    cmd "${SUDO[@]}" chmod +x "$ANTISCANNER_SCRIPT"

    cmd "${SUDO[@]}" bash -c "(crontab -l 2>/dev/null | grep -v '$ANTISCANNER_SCRIPT' ; echo '20 3 * * * $ANTISCANNER_SCRIPT >> /var/log/antiscanner_update.log 2>&1') | crontab -"

    write_root_file /etc/systemd/system/antiscanner-update.service <<EOF
[Unit]
Description=Update AntiScanner Blocklist on Boot
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=3

[Service]
Type=oneshot
ExecStart=${ANTISCANNER_SCRIPT}
RemainAfterExit=yes
Restart=on-failure
RestartSec=30s
Nice=10

[Install]
WantedBy=multi-user.target
EOF

    write_root_file "$ANTISCANNER_NFT_UNIT" <<EOF
[Unit]
Description=Load KTO AntiScanner nftables interval sets
After=network-pre.target ufw.service
Wants=network-pre.target
ConditionPathExists=${ANTISCANNER_NFT_FILE}

[Service]
Type=oneshot
ExecStart=/bin/sh -c 'nft_bin="\$(command -v nft || true)"; [ -n "\$nft_bin" ] || exit 0; "\$nft_bin" add table inet kto_antiscanner 2>/dev/null || true; exec "\$nft_bin" -f "${ANTISCANNER_NFT_FILE}"'
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF

    cmd "${SUDO[@]}" systemctl daemon-reload
    cmd "${SUDO[@]}" systemctl enable "$ANTISCANNER_NFT_SERVICE" || true
    cmd "${SUDO[@]}" systemctl enable antiscanner-update.service
    if [[ "$existing_rules" =~ ^[0-9]+$ && "$existing_rules" -gt 0 ]] &&
        { [[ "${KTO_ANTISCANNER_BACKEND:-auto}" == "ufw" ]] || "${SUDO[@]}" test -s "$ANTISCANNER_NFT_FILE" 2>/dev/null || ! command_exists nft || ! "${SUDO[@]}" nft list tables >/dev/null 2>&1; }; then
        echo "AntiScanner update skipped: rules already present ($existing_rules)" >> "$LOG_FILE"
    elif [[ "$update_mode" == "background" ]]; then
        update_state="$(run_systemctl_bounded 5 show antiscanner-update.service -p ActiveState --value 2>/dev/null || true)"
        if [[ "$update_state" == "activating" ]]; then
            ok "AntiScanner: обновление уже выполняется; лог /var/log/antiscanner_update.log"
        elif run_systemctl_bounded 10 --no-block restart antiscanner-update.service >> "$LOG_FILE" 2>&1; then
            ok "AntiScanner: обновление запланировано в фоне; лог /var/log/antiscanner_update.log"
        else
            fail "Не удалось запланировать AntiScanner; проверь systemctl status antiscanner-update.service"
            return 1
        fi
    else
        cmd "${SUDO[@]}" "$ANTISCANNER_SCRIPT" || true
    fi
}

opt_prepare_system() {
    opt_cloud_boot_preflight || return 1
    cmd "${SUDO[@]}" systemctl stop unattended-upgrades || true
    cmd "${SUDO[@]}" dpkg --configure -a || true
    cmd "${SUDO[@]}" apt-get clean || true
    cmd "${SUDO[@]}" apt-get autoclean || true
    if [[ "${KTO_DESTRUCTIVE_CLEANUP:-0}" == "1" ]]; then
        cmd "${SUDO[@]}" env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 autoremove --purge -y || true
    fi
    if command_exists journalctl; then
        cmd "${SUDO[@]}" journalctl --vacuum-size=256M --vacuum-time=7d || true
    fi
    cmd "${SUDO[@]}" rm -f /etc/apt/sources.list.d/ookla_speedtest-cli.list || true
    if package_installed snapd && [[ "${KTO_PURGE_SNAPD:-0}" == "1" ]]; then
        cmd "${SUDO[@]}" systemctl disable --now snapd.socket snapd.service || true
        cmd "${SUDO[@]}" env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 purge -y snapd || true
    elif package_installed snapd; then
        echo "snapd purge skipped: set KTO_PURGE_SNAPD=1 to remove it" >> "$LOG_FILE"
    fi
}

optimization_packages() {
    local packages cpus
    packages=(ca-certificates curl wget gnupg2 ufw openssl dnsutils jq logrotate ethtool iproute2 nftables)
    if [[ "$MACHINE_MODE" == "node" || "$MACHINE_MODE" == "whitelist" ]]; then
        packages+=(chrony cpufrequtils tar xz-utils)
        cpus="$(cpu_count)"
        if (( cpus > 1 )); then
            packages+=(irqbalance)
        fi
    fi
    printf '%s\n' "${packages[@]}"
}

opt_install_packages() {
    local packages
    mapfile -t packages < <(optimization_packages)
    apt_update_quiet
    apt_install_quiet "${packages[@]}"
}

optimization_fast_packages() {
    {
        optimization_packages
        printf '%s\n' cron fail2ban util-linux kmod python3
    } | awk 'NF && !seen[$0]++'
}

opt_install_fast_packages() {
    local packages
    mapfile -t packages < <(optimization_fast_packages)
    apt_update_quiet
    apt_install_quiet "${packages[@]}"
}

backup_resolv_conf() {
    if "${SUDO[@]}" test -e /etc/resolv.conf 2>/dev/null && ! "${SUDO[@]}" test -e /etc/resolv.conf.kto-backup 2>/dev/null; then
        cmd "${SUDO[@]}" cp -a /etc/resolv.conf /etc/resolv.conf.kto-backup || true
    fi
}

write_static_resolv_conf() {
    backup_resolv_conf
    cmd "${SUDO[@]}" rm -f /etc/resolv.conf || true
    write_root_file /etc/resolv.conf <<'EOF'
nameserver 1.1.1.1
nameserver 1.0.0.1
nameserver 8.8.8.8
options timeout:2 attempts:3 rotate
EOF
}

opt_dns_guard() {
    if google_cloud_detected; then
        echo "GCloud: provider DNS preserved (metadata/internal DNS)" >> "$LOG_FILE"
        return 0
    fi
    ensure_hostname_hosts_entry

    if dns_resolution_ok && [[ "${KTO_FORCE_DNS_GUARD:-0}" != "1" ]]; then
        echo "DNS guard skipped: current resolver works" >> "$LOG_FILE"
        return 0
    fi

    if systemd_resolved_available; then
        cmd "${SUDO[@]}" mkdir -p /etc/systemd/resolved.conf.d
        write_root_file "$DNS_GUARD_RESOLVED_CONF" <<'EOF'
[Resolve]
DNS=1.1.1.1 1.0.0.1 8.8.8.8
FallbackDNS=9.9.9.9 8.8.4.4
Domains=~.
DNSSEC=no
DNSOverTLS=no
DNSStubListener=yes
Cache=yes
EOF
        cmd "${SUDO[@]}" systemctl enable --now systemd-resolved || true
        cmd "${SUDO[@]}" systemctl restart systemd-resolved || true
        if "${SUDO[@]}" test -e /run/systemd/resolve/stub-resolv.conf 2>/dev/null; then
            backup_resolv_conf
            cmd "${SUDO[@]}" ln -sfn /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf || true
        elif "${SUDO[@]}" test -e /run/systemd/resolve/resolv.conf 2>/dev/null; then
            backup_resolv_conf
            cmd "${SUDO[@]}" ln -sfn /run/systemd/resolve/resolv.conf /etc/resolv.conf || true
        fi
        if command_exists resolvectl; then
            cmd "${SUDO[@]}" resolvectl flush-caches || true
        fi
    else
        write_static_resolv_conf
    fi

    if ! wait_for_dns_resolution; then
        echo "DNS guard fallback: static /etc/resolv.conf" >> "$LOG_FILE"
        write_static_resolv_conf
    fi

    if ! dns_resolution_ok; then
        warn "DNS всё ещё не резолвит api.telegram.org/raw.githubusercontent.com. Проверь /etc/resolv.conf, провайдера или IPv6."
    fi
}

opt_ipv6_mode_guard() {
    if google_cloud_detected; then
        echo "GCloud: provider IPv6 configuration preserved" >> "$LOG_FILE"
        return 0
    fi
    if [[ "$MACHINE_MODE" == "whitelist" ]]; then
        write_root_file "$IPV6_WHITELIST_SYSCTL_CONF" <<'EOF'
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
net.ipv6.conf.lo.disable_ipv6 = 1
EOF
        cmd "${SUDO[@]}" sysctl -w net.ipv6.conf.all.disable_ipv6=1 || true
        cmd "${SUDO[@]}" sysctl -w net.ipv6.conf.default.disable_ipv6=1 || true
        cmd "${SUDO[@]}" sysctl -w net.ipv6.conf.lo.disable_ipv6=1 || true
    elif "${SUDO[@]}" test -f "$IPV6_WHITELIST_SYSCTL_CONF" 2>/dev/null; then
        cmd "${SUDO[@]}" rm -f "$IPV6_WHITELIST_SYSCTL_CONF"
        cmd "${SUDO[@]}" sysctl -w net.ipv6.conf.all.disable_ipv6=0 || true
        cmd "${SUDO[@]}" sysctl -w net.ipv6.conf.default.disable_ipv6=0 || true
        cmd "${SUDO[@]}" sysctl -w net.ipv6.conf.lo.disable_ipv6=0 || true
    fi
}

configure_docker_log_rotation() {
    command_exists docker || return 0

    local tmp backup
    tmp="$(mktemp)"
    cmd "${SUDO[@]}" mkdir -p "$(dirname "$DOCKER_DAEMON_JSON")"

    if "${SUDO[@]}" test -s "$DOCKER_DAEMON_JSON" 2>/dev/null && command_exists jq && "${SUDO[@]}" jq -e . "$DOCKER_DAEMON_JSON" >/dev/null 2>&1; then
        if ! "${SUDO[@]}" jq '. + {"log-driver":"json-file"} | ."log-opts" = ((."log-opts" // {}) + {"max-size":"20m","max-file":"3"})' "$DOCKER_DAEMON_JSON" > "$tmp" 2>> "$LOG_FILE"; then
            rm -f "$tmp"
            echo "Docker log rotation skipped: jq merge failed" >> "$LOG_FILE"
            return 0
        fi
    elif "${SUDO[@]}" test -s "$DOCKER_DAEMON_JSON" 2>/dev/null && command_exists python3; then
        if ! "${SUDO[@]}" python3 - "$DOCKER_DAEMON_JSON" > "$tmp" 2>> "$LOG_FILE" <<'PY'
import json, sys
from pathlib import Path
data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
if not isinstance(data, dict):
    raise ValueError("daemon.json root must be an object")
data["log-driver"] = "json-file"
opts = data.get("log-opts")
if not isinstance(opts, dict):
    opts = {}
opts["max-size"] = "20m"
opts["max-file"] = "3"
data["log-opts"] = opts
print(json.dumps(data, indent=2))
PY
        then
            rm -f "$tmp"
            echo "Docker log rotation skipped: python3 merge failed" >> "$LOG_FILE"
            return 0
        fi
    elif "${SUDO[@]}" test -f "$DOCKER_DAEMON_JSON" 2>/dev/null && ! command_exists jq; then
        rm -f "$tmp"
        echo "Docker log rotation skipped: jq and python3 not installed and daemon.json exists" >> "$LOG_FILE"
        return 0
    else
        cat > "$tmp" <<'EOF'
{
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "20m",
    "max-file": "3"
  }
}
EOF
    fi

    local docker_cfg_changed=1
    if "${SUDO[@]}" test -f "$DOCKER_DAEMON_JSON" 2>/dev/null &&
        "${SUDO[@]}" cmp -s "$tmp" "$DOCKER_DAEMON_JSON" 2>/dev/null; then
        docker_cfg_changed=0
    fi

    if (( docker_cfg_changed == 1 )); then
        if "${SUDO[@]}" test -f "$DOCKER_DAEMON_JSON" 2>/dev/null; then
            backup="${DOCKER_DAEMON_JSON}.kto-backup-$(date +%Y%m%d%H%M%S)"
            cmd "${SUDO[@]}" cp -a "$DOCKER_DAEMON_JSON" "$backup" || true
        fi
        cmd "${SUDO[@]}" install -m 0644 "$tmp" "$DOCKER_DAEMON_JSON"
    fi
    rm -f "$tmp"

    if [[ "${KTO_DESTRUCTIVE_CLEANUP:-0}" == "1" ]]; then
        cmd "${SUDO[@]}" find /var/lib/docker/containers -type f -name '*-json.log' -size +100M -exec truncate -s 0 {} + || true
        cmd "${SUDO[@]}" docker image prune -af || true
        cmd "${SUDO[@]}" docker builder prune -af || true
    fi
    if (( docker_cfg_changed == 1 )); then
        cmd "${SUDO[@]}" systemctl reload docker || true
    fi
}

remnanode_log_rotation_active() {
    local logging

    logging="$("${SUDO[@]}" docker inspect --format \
        '{{.HostConfig.LogConfig.Type}}|{{index .HostConfig.LogConfig.Config "max-size"}}|{{index .HostConfig.LogConfig.Config "max-file"}}' \
        "$REMNA_CONTAINER" 2>/dev/null || true)"
    [[ "$logging" == "json-file|20m|3" ]]
}

ensure_existing_remnanode_log_rotation() {
    local compose_file="${REMNA_DIR}/docker-compose.yml" tmp running

    command_exists docker || return 0
    "${SUDO[@]}" test -f "$compose_file" 2>/dev/null || return 0
    "${SUDO[@]}" docker compose version >/dev/null 2>&1 || return 0
    remnanode_log_rotation_active && return 0

    if ! "${SUDO[@]}" grep -Eq '^[[:space:]]+max-size:[[:space:]]+"?20m"?[[:space:]]*$' "$compose_file" 2>/dev/null; then
        if "${SUDO[@]}" test -e "$REMNA_LOGGING_OVERRIDE" 2>/dev/null &&
            ! "${SUDO[@]}" grep -Fqx '# Managed by kto. Limits Remnawave container logs.' "$REMNA_LOGGING_OVERRIDE" 2>/dev/null; then
            warn "Docker logging override уже существует и не управляется kto; remnanode не меняю."
            return 0
        fi

        tmp="$(mktemp)"
        cat > "$tmp" <<'EOF'
# Managed by kto. Limits Remnawave container logs.
services:
  remnanode:
    logging:
      driver: json-file
      options:
        max-size: "20m"
        max-file: "3"
EOF
        if ! (cd "$REMNA_DIR" && "${SUDO[@]}" docker compose \
            -f "$compose_file" -f "$tmp" config >/dev/null) >> "$LOG_FILE" 2>&1; then
            rm -f "$tmp"
            warn "Не удалось проверить Docker logging override для remnanode."
            return 0
        fi
        write_root_file_if_changed "$REMNA_LOGGING_OVERRIDE" < "$tmp"
        rm -f "$tmp"
    fi

    running="$("${SUDO[@]}" docker inspect --format '{{.State.Running}}' "$REMNA_CONTAINER" 2>/dev/null || true)"
    [[ "$running" == "true" ]] || return 0
    if ! (cd "$REMNA_DIR" && "${SUDO[@]}" docker compose up -d --no-deps --force-recreate \
        "$REMNA_CONTAINER") >> "$LOG_FILE" 2>&1; then
        warn "Не удалось пересоздать remnanode с ограничением логов."
        return 0
    fi
    if remnanode_log_rotation_active; then
        echo "Remnanode Docker logs limited to 20m x 3" >> "$LOG_FILE" 2>/dev/null || true
    else
        warn "Remnanode перезапущен, но лимит Docker-логов не подтвердился."
    fi
}

truncate_large_var_logs() {
    [[ "${KTO_DESTRUCTIVE_CLEANUP:-0}" == "1" ]] || return 0
    cmd "${SUDO[@]}" find /var/log -xdev -type f -size +256M \
        ! -path '/var/log/journal/*' \
        -printf 'truncate large log: %s %p\n' || true
    cmd "${SUDO[@]}" find /var/log -xdev -type f -size +256M \
        ! -path '/var/log/journal/*' \
        -exec truncate -s 0 {} + || true
}

cleanup_superseded_kto_files() {
    local path

    for path in /etc/sysctl.d/99-*-tuning.conf; do
        [[ -e "$path" ]] || continue
        [[ "$path" == "$KTO_TUNING_SYSCTL_CONF" ]] && continue
        if "${SUDO[@]}" grep -qs 'net.ipv4.tcp_congestion_control = bbr' "$path" &&
            "${SUDO[@]}" grep -qs 'net.core.default_qdisc = fq' "$path"; then
            cmd "${SUDO[@]}" rm -f "$path" || true
        fi
    done

    for path in /etc/security/limits.d/99-*-limits.conf; do
        [[ -e "$path" ]] || continue
        [[ "$path" == "$KTO_LIMITS_CONF" ]] && continue
        if "${SUDO[@]}" grep -qs 'nofile 1048576' "$path"; then
            cmd "${SUDO[@]}" rm -f "$path" || true
        fi
    done

    for path in /etc/systemd/system.conf.d/99-*-limits.conf /etc/systemd/user.conf.d/99-*-limits.conf; do
        [[ -e "$path" ]] || continue
        [[ "$path" == "$KTO_SYSTEMD_LIMITS_CONF" || "$path" == "$KTO_USER_LIMITS_CONF" ]] && continue
        if "${SUDO[@]}" grep -qs 'DefaultLimitNOFILE=1048576' "$path"; then
            cmd "${SUDO[@]}" rm -f "$path" || true
        fi
    done

    for path in /etc/logrotate.d/kto-*; do
        [[ -e "$path" ]] || continue
        [[ "$path" == "$KTO_LOGROTATE_CONF" ]] && continue
        cmd "${SUDO[@]}" rm -f "$path" || true
    done

    if "${SUDO[@]}" test -f /etc/sysctl.d/999-kto-opt.conf 2>/dev/null &&
        "${SUDO[@]}" grep -qs 'KTO Fleet full optimization pack' /etc/sysctl.d/999-kto-opt.conf; then
        cmd "${SUDO[@]}" rm -f /etc/sysctl.d/999-kto-opt.conf || true
    fi
    if "${SUDO[@]}" test -f /etc/systemd/journald.conf.d/99-kto-limit.conf 2>/dev/null &&
        "${SUDO[@]}" grep -qsE '^SystemMaxUse=(32|64)M$' /etc/systemd/journald.conf.d/99-kto-limit.conf &&
        "${SUDO[@]}" grep -qsE '^RuntimeMaxUse=32M$' /etc/systemd/journald.conf.d/99-kto-limit.conf &&
        "${SUDO[@]}" grep -qsE '^MaxRetentionSec=7day$' /etc/systemd/journald.conf.d/99-kto-limit.conf; then
        cmd "${SUDO[@]}" rm -f /etc/systemd/journald.conf.d/99-kto-limit.conf || true
    fi
}

opt_noatime_root() {
    local fstab="${KTO_FSTAB_FILE:-/etc/fstab}" mounts="${KTO_PROC_MOUNTS:-/proc/mounts}"
    local root_fstype root_opts
    [[ "${KTO_NOATIME_ROOT:-1}" == "1" ]] || return 0
    [[ -r "$mounts" ]] || return 0

    IFS=$'\t' read -r root_fstype root_opts < <(awk '$2 == "/" { printf "%s\t%s\n", $3, $4; exit }' "$mounts" 2>/dev/null || true)
    case "${root_fstype:-}" in
        ext4|xfs|btrfs) ;;
        *) return 0 ;;
    esac

    if [[ ",${root_opts}," != *",noatime,"* ]]; then
        cmd "${SUDO[@]}" mount -o remount,noatime / || true
    fi

    if [[ -r "$fstab" ]] && command_exists python3; then
        local tmp_fstab rc=0
        tmp_fstab="$(mktemp)"
        if python3 - "$fstab" "$tmp_fstab" <<'PY'
import sys
src, dst = sys.argv[1], sys.argv[2]
changed = False
out = []
with open(src, "r", encoding="utf-8") as f:
    for line in f:
        s = line.strip()
        if not s or s.startswith("#"):
            out.append(line)
            continue
        parts = line.split()
        if len(parts) >= 4 and parts[1] == "/" and parts[2] in ("ext4", "xfs", "btrfs"):
            opts = [o for o in parts[3].split(",") if o]
            if "noatime" not in opts:
                opts = [o for o in opts if o not in ("relatime", "atime", "strictatime")]
                opts.append("noatime")
                parts[3] = ",".join(opts)
                out.append("\t".join(parts) + "\n")
                changed = True
                continue
        out.append(line)
if changed:
    with open(dst, "w", encoding="utf-8", newline="\n") as f:
        f.writelines(out)
    sys.exit(0)
sys.exit(3)
PY
        then
            "${SUDO[@]}" cp -a "$fstab" "${fstab}.kto.bak" >> "$LOG_FILE" 2>&1 || true
            "${SUDO[@]}" install -m 0644 "$tmp_fstab" "$fstab" >> "$LOG_FILE" 2>&1 || true
            ok "Файловая система /: включён noatime"
        else
            rc=$?
            (( rc == 3 )) || true
        fi
        rm -f "$tmp_fstab"
    fi
}

opt_disable_bloat() {
    local unit load_state has_mdraid=0 has_multipath=0 mdstat="${KTO_PROC_MDSTAT:-/proc/mdstat}"
    local -a units=(ModemManager.service udisks2.service packagekit.service fwupd.service fwupd-refresh.timer fwupd-refresh.service apport.service)
    [[ "${KTO_DISABLE_BLOAT:-1}" == "1" ]] || return 0
    command_exists systemctl || return 0

    if [[ -r "$mdstat" ]] && grep -Eq '^md[0-9]+[[:space:]]*:' "$mdstat" 2>/dev/null; then
        has_mdraid=1
    fi
    if (( has_mdraid == 0 )); then
        units+=(mdmonitor.service mdmonitor-oneshot.timer mdmonitor-oneshot.service)
    fi

    if command_exists multipath && [[ -n "$("${SUDO[@]}" multipath -ll 2>/dev/null || true)" ]]; then
        has_multipath=1
    fi
    if (( has_multipath == 0 )); then
        units+=(multipathd.service multipathd.socket)
    fi

    for unit in "${units[@]}"; do
        load_state="$(run_systemctl_bounded 3 show "$unit" -p LoadState --value 2>/dev/null || true)"
        [[ -n "$load_state" && "$load_state" != "not-found" && "$load_state" != "masked" ]] || continue
        run_systemctl_bounded 5 stop "$unit" >> "$LOG_FILE" 2>&1 || true
        run_systemctl_bounded 5 disable "$unit" >> "$LOG_FILE" 2>&1 || true
        run_systemctl_bounded 5 mask "$unit" >> "$LOG_FILE" 2>&1 || true
    done
    run_systemctl_bounded 5 reset-failed >> "$LOG_FILE" 2>&1 || true
}

opt_storage_guard() {
    cmd "${SUDO[@]}" apt-get clean || true
    cmd "${SUDO[@]}" apt-get autoclean || true
    if [[ "${KTO_DESTRUCTIVE_CLEANUP:-0}" == "1" ]]; then
        cmd "${SUDO[@]}" env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 autoremove --purge -y || true
    fi

    cmd "${SUDO[@]}" mkdir -p /etc/systemd/journald.conf.d /etc/logrotate.d
    cleanup_superseded_kto_files
    write_root_file_if_changed "$STORAGE_GUARD_JOURNAL_CONF" <<'EOF'
[Journal]
SystemMaxUse=256M
SystemKeepFree=512M
RuntimeMaxUse=64M
RuntimeKeepFree=128M
MaxRetentionSec=7day
MaxFileSec=1day
EOF

    if command_exists journalctl; then
        cmd "${SUDO[@]}" journalctl --vacuum-size=256M --vacuum-time=7d || true
    fi
    if (( ROOT_FILE_UPDATED == 1 )); then
        cmd "${SUDO[@]}" systemctl restart systemd-journald || true
    fi

    write_root_file_if_changed "$KTO_LOGROTATE_CONF" <<EOF
$LOG_FILE {
    size 10M
    rotate 5
    missingok
    notifempty
    compress
    delaycompress
    copytruncate
}

$ANTISCANNER_LOG_FILE {
    size 5M
    rotate 3
    missingok
    notifempty
    compress
    delaycompress
    copytruncate
}

$KTO_SELFHEAL_LOG_FILE {
    size 5M
    rotate 3
    missingok
    notifempty
    compress
    delaycompress
    copytruncate
}
EOF
    if command_exists logrotate; then
        cmd "${SUDO[@]}" logrotate "$KTO_LOGROTATE_CONF" || true
    fi

    if [[ "${KTO_DESTRUCTIVE_CLEANUP:-0}" == "1" ]]; then
        cmd "${SUDO[@]}" find /tmp -xdev -mindepth 1 -maxdepth 1 \
            ! -name 'systemd-private-*' ! -name '.*' ! -name 'ssh-*' ! -name 'kto-tune.log' \
            -mtime +2 -exec rm -rf -- {} + || true
        cmd "${SUDO[@]}" find /var/tmp -xdev -mindepth 1 -maxdepth 1 \
            ! -name 'systemd-private-*' ! -name '.*' \
            -mtime +7 -exec rm -rf -- {} + || true
        cmd "${SUDO[@]}" find /var/crash -type f -delete || true
        cmd "${SUDO[@]}" find /var/lib/systemd/coredump -type f -mtime +1 -delete || true
        cmd "${SUDO[@]}" find /var/log -xdev -type f \( -name '*.gz' -o -name '*.old' -o -name '*.1' \) -mtime +14 -delete || true
        truncate_large_var_logs
    fi

    configure_docker_log_rotation
    ensure_existing_remnanode_log_rotation
    opt_noatime_root || true
    opt_disable_bloat || true
    if "${SUDO[@]}" test -s "${KTO_SELFSTEAL_CADDYFILE:-/opt/caddy/Caddyfile}" 2>/dev/null; then
        harden_selfsteal_caddy || true
    fi
    opt_selfheal || true
}

print_disk_usage_top() {
    echo
    echo -e "${BOLD}${PURPLE}[ КРУПНЕЙШЕЕ НА ДИСКЕ ]${NC}"
    if command_exists timeout; then
        "${SUDO[@]}" timeout 30s du -xhd1 / 2>/dev/null | sort -hr | head -n 12 || true
    else
        "${SUDO[@]}" du -xhd1 / 2>/dev/null | sort -hr | head -n 12 || true
    fi

    echo
    echo -e "${BOLD}${PURPLE}[ КРУПНЕЙШЕЕ В /VAR ]${NC}"
    if command_exists timeout; then
        "${SUDO[@]}" timeout 30s du -xhd1 /var 2>/dev/null | sort -hr | head -n 12 || true
    else
        "${SUDO[@]}" du -xhd1 /var 2>/dev/null | sort -hr | head -n 12 || true
    fi

    echo
    echo -e "${BOLD}${PURPLE}[ КРУПНЫЕ ЛОГИ ]${NC}"
    if command_exists timeout; then
        "${SUDO[@]}" timeout 30s du -ahx /var/log 2>/dev/null | sort -hr | head -n 20 || true
    else
        "${SUDO[@]}" du -ahx /var/log 2>/dev/null | sort -hr | head -n 20 || true
    fi

    if command_exists docker; then
        echo
        echo -e "${BOLD}${PURPLE}[ DOCKER DISK ]${NC}"
        "${SUDO[@]}" docker system df 2>/dev/null || true
    fi
}

clean_disk_now() {
    header
    need_root
    local used

    stage "Очищаю диск"
    emergency_storage_cleanup
    KTO_DESTRUCTIVE_CLEANUP=1 opt_storage_guard

    used="$(root_disk_used_percent)"
    ok "Очистка диска завершена"
    print_row "root disk" "${used}% used"
    print_row "apt archives" "$(format_mb "$(apt_cache_usage_mb)")"
    print_row "apt lists" "$(format_mb "$(apt_lists_usage_mb)")"
    if [[ "$used" =~ ^[0-9]+$ && "$used" -ge 90 ]]; then
        warn "Диск всё ещё забит. Авточистка уже сделала безопасное; дальше надо смотреть крупнейшие директории."
        print_disk_usage_top
    fi
}

recommended_gomemlimit() {
    local mem_mb
    mem_mb="$(memory_total_mb)"
    [[ "$mem_mb" =~ ^[0-9]+$ ]] || mem_mb=0
    if (( mem_mb >= 24576 )); then
        printf '14GiB\n'
    elif (( mem_mb >= 15360 )); then
        printf '10GiB\n'
    elif (( mem_mb >= 10240 )); then
        printf '7GiB\n'
    elif (( mem_mb >= 6144 )); then
        printf '5GiB\n'
    elif (( mem_mb >= 3072 )); then
        printf '2560MiB\n'
    elif (( mem_mb > 0 && mem_mb < 1536 )); then
        printf '768MiB\n'
    else
        printf '1280MiB\n'
    fi
}

KTO_REMNA_GOMEMLIMIT_UPDATED=0

configure_remna_gomemlimit() {
    local compose_file="${REMNA_DIR}/docker-compose.yml" limit tmp status=""
    KTO_REMNA_GOMEMLIMIT_UPDATED=0
    [[ "$MACHINE_MODE" == "node" ]] || return 0
    "${SUDO[@]}" test -s "$compose_file" 2>/dev/null || return 0
    command_exists python3 || return 0
    limit="$(recommended_gomemlimit)"
    tmp="$(mktemp)"
    status="$("${SUDO[@]}" python3 - "$compose_file" "$limit" "$tmp" 2>> "$LOG_FILE" <<'PY' || true
import re, sys
from pathlib import Path

src = Path(sys.argv[1])
limit = sys.argv[2]
dst = Path(sys.argv[3])
txt = src.read_text(encoding="utf-8")
lines = txt.splitlines(keepends=True)
if lines and not lines[-1].endswith(("\n", "\r")):
    lines[-1] += "\n"

def indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))

def is_blank_or_comment(line: str) -> bool:
    s = line.strip()
    return not s or s.startswith("#")

# Locate services: block at top level
services_start = None
services_end = len(lines)
for i, ln in enumerate(lines):
    if re.match(r"^services:\s*(#.*)?$", ln):
        services_start = i + 1
        continue
    if services_start is not None and not is_blank_or_comment(ln) and indent_of(ln) == 0:
        services_end = i
        break

if services_start is None:
    raise SystemExit(0)

# Enumerate direct service blocks under services:
svc_indent = None
services = []
for i in range(services_start, services_end):
    ln = lines[i]
    if is_blank_or_comment(ln):
        continue
    ind = indent_of(ln)
    if svc_indent is None:
        svc_indent = ind
    if ind == svc_indent:
        m = re.match(r"^([ ]*)([A-Za-z0-9_.-]+):\s*(#.*)?$", ln)
        if m:
            services.append([m.group(2), i, services_end])

for idx in range(len(services) - 1):
    services[idx][2] = services[idx + 1][1]

target = None
for name, s, e in services:
    if name == "remnanode":
        target = (s, e)
        break
if target is None:
    for name, s, e in services:
        if any(re.match(r"^[ ]+image:\s*['\"]?remnawave/node\b", lines[j]) for j in range(s + 1, e)):
            target = (s, e)
            break
if target is None:
    raise SystemExit(0)

s, e = target
for j in range(s + 1, e):
    ln = lines[j]
    if is_blank_or_comment(ln):
        continue
    if re.match(r"^[ ]*(-\s*['\"]?GOMEMLIMIT=|['\"]?GOMEMLIMIT['\"]?\s*:)", ln):
        raise SystemExit(0)

inserted = False
env_idx = None
for j in range(s + 1, e):
    ln = lines[j]
    if is_blank_or_comment(ln):
        continue
    if indent_of(ln) > svc_indent and re.match(r"^[ ]+environment:\s*(\[\s*\]|\{\s*\})?\s*(#.*)?$", ln):
        # Ensure it's a direct property of the target service
        env_idx = j
        break

out = list(lines)
if env_idx is not None:
    env_ln = out[env_idx]
    env_ind = " " * indent_of(env_ln)
    if re.match(r"^[ ]+environment:\s*\[\s*\]\s*(#.*)?$", env_ln):
        out[env_idx] = f"{env_ind}environment:\n{env_ind}  - GOMEMLIMIT={limit}\n"
        inserted = True
    elif re.match(r"^[ ]+environment:\s*\{\s*\}\s*(#.*)?$", env_ln):
        out[env_idx] = f"{env_ind}environment:\n{env_ind}  GOMEMLIMIT: {limit}\n"
        inserted = True
    else:
        child_ind = env_ind + "  "
        is_list = True
        for k in range(env_idx + 1, e):
            cln = out[k]
            if is_blank_or_comment(cln):
                continue
            cind = indent_of(cln)
            if cind <= len(env_ind):
                break
            cm = re.match(r"^([ ]+)(-\s+)?", cln)
            if cm:
                child_ind = cm.group(1)
                is_list = bool(cm.group(2))
            break
        entry = f"{child_ind}- GOMEMLIMIT={limit}\n" if is_list else f"{child_ind}GOMEMLIMIT: {limit}\n"
        out.insert(env_idx + 1, entry)
        inserted = True
else:
    for j in range(s + 1, e):
        ln = out[j]
        if re.match(r"^([ ]+)image:\s*", ln):
            ind = " " * indent_of(ln)
            out.insert(j + 1, f"{ind}environment:\n{ind}  - GOMEMLIMIT={limit}\n")
            inserted = True
            break

if inserted:
    dst.write_text("".join(out), encoding="utf-8", newline="\n")
    print("UPDATED")
PY
)"
    if [[ "$status" != "UPDATED" || ! -s "$tmp" ]]; then
        rm -f "$tmp"
        return 0
    fi
    if command_exists docker && "${SUDO[@]}" docker compose version >/dev/null 2>&1; then
        if ! (cd "$REMNA_DIR" && "${SUDO[@]}" docker compose -f "$tmp" config >/dev/null) >> "$LOG_FILE" 2>&1; then
            rm -f "$tmp"
            warn "Не удалось проверить docker-compose.yml после добавления GOMEMLIMIT; файл оставлен без изменений."
            return 0
        fi
    fi
    "${SUDO[@]}" cp -a "$compose_file" "${compose_file}.kto-backup-gomemlimit" >> "$LOG_FILE" 2>&1 || true
    if "${SUDO[@]}" install -m 0644 "$tmp" "$compose_file" >> "$LOG_FILE" 2>&1; then
        KTO_REMNA_GOMEMLIMIT_UPDATED=1
        echo "Remnanode GOMEMLIMIT=${limit} added (applies on next container recreate)" >> "$LOG_FILE"
    fi
    rm -f "$tmp"
}

opt_swapfile_fallback() {
    local swapfile="${KTO_SWAPFILE:-/swapfile}"
    local fstab="${KTO_FSTAB_FILE:-/etc/fstab}"
    local fstype free_kb mem_mb size_mb=2048

    [[ "${KTO_SWAPFILE_FALLBACK:-1}" == "1" ]] || return 0
    zram_active && return 0
    (( $(swap_total_mb) == 0 )) || return 0
    zram_recommended || return 0

    fstype="$(df -PT / 2>/dev/null | awk 'NR == 2 {print $2; exit}' || true)"
    case "$fstype" in
        ""|tmpfs|overlay|btrfs|zfs|nfs|nfs4|cifs|fuse*|squashfs)
            echo "swapfile fallback skipped: unsupported root fstype=${fstype:-unknown}" >> "$LOG_FILE"
            return 0
            ;;
    esac

    free_kb="$(filesystem_available_kb /)"
    if [[ ! "$free_kb" =~ ^[0-9]+$ ]] || (( free_kb < 6291456 )); then
        echo "swapfile fallback skipped: insufficient free disk on / (${free_kb:-0} KiB)" >> "$LOG_FILE"
        return 0
    fi
    if ! command_exists mkswap || ! command_exists swapon; then
        echo "swapfile fallback skipped: mkswap/swapon not found" >> "$LOG_FILE"
        return 0
    fi
    if awk -v sf="$swapfile" '$1 == sf {found=1} END{exit found ? 0 : 1}' /proc/swaps 2>/dev/null; then
        return 0
    fi

    mem_mb="$(memory_total_mb)"
    if [[ "$mem_mb" =~ ^[0-9]+$ ]] && (( mem_mb > 0 && mem_mb <= 1024 )); then
        size_mb=1024
    fi

    stage "Создаю резервный дисковый swapfile (${size_mb}M)"
    "${SUDO[@]}" rm -f "$swapfile" >/dev/null 2>&1 || true
    if ! { command_exists fallocate && cmd "${SUDO[@]}" fallocate -l "${size_mb}M" "$swapfile"; }; then
        if ! cmd "${SUDO[@]}" dd if=/dev/zero "of=${swapfile}" bs=1M "count=${size_mb}" status=none; then
            "${SUDO[@]}" rm -f "$swapfile" >/dev/null 2>&1 || true
            return 1
        fi
    fi
    if ! cmd "${SUDO[@]}" chmod 0600 "$swapfile" ||
        ! cmd "${SUDO[@]}" mkswap "$swapfile" ||
        ! cmd "${SUDO[@]}" swapon -p 10 "$swapfile"; then
        "${SUDO[@]}" rm -f "$swapfile" >/dev/null 2>&1 || true
        return 1
    fi
    if "${SUDO[@]}" test -f "$fstab" 2>/dev/null &&
        ! "${SUDO[@]}" awk -v sf="$swapfile" '!/^[[:space:]]*#/ && $1 == sf {found=1} END{exit found ? 0 : 1}' "$fstab" 2>/dev/null; then
        printf '%s none swap sw,pri=10 0 0\n' "$swapfile" | "${SUDO[@]}" tee -a "$fstab" >/dev/null 2>&1 || true
    fi
    ok "Резервный swapfile активирован: ${swapfile} (${size_mb}M)"
}

opt_memory_guard() {
    local swappiness=10

    if zram_recommended; then
        if ! opt_zram optional; then
            warn "Продолжаю настройку памяти без ZRAM."
            if ! opt_swapfile_fallback; then
                warn "Дисковый swapfile не создан; сервер остаётся без swap."
            fi
        fi
    fi
    if zram_active; then
        swappiness=100
    fi

    write_root_file "$MEMORY_GUARD_SYSCTL_CONF" <<EOF
vm.swappiness = $swappiness
vm.vfs_cache_pressure = 150
vm.dirty_background_ratio = 5
vm.dirty_ratio = 20
vm.page-cluster = 0
EOF
    run_sysctl_locked --system || true
    configure_remna_gomemlimit || true
}

configure_xanmod_repository() {
    local key_tmp keyring_tmp codename fingerprint

    if google_cloud_detected; then
        fail "GCloud: подключение XanMod отключено; используй штатное ядро linux-gcp."
        return 1
    fi

    codename="$(awk -F= '$1 == "VERSION_CODENAME" { gsub(/"/, "", $2); print $2; exit }' /etc/os-release 2>/dev/null || true)"
    [[ -n "$codename" ]] || {
        fail "XanMod: не удалось определить Ubuntu codename"
        return 1
    }
    command_exists gpg || apt_install_quiet gnupg2 || return 1
    key_tmp="$(mktemp)"
    keyring_tmp="$(mktemp)"
    if command_exists curl; then
        if ! curl -fsSL --connect-timeout 10 --max-time 60 "$XANMOD_KEY_URL" -o "$key_tmp"; then
            rm -f "$key_tmp" "$keyring_tmp"
            fail "XanMod: не удалось скачать официальный signing key"
            return 1
        fi
    elif command_exists wget; then
        if ! wget -q --timeout=60 -O "$key_tmp" "$XANMOD_KEY_URL"; then
            rm -f "$key_tmp" "$keyring_tmp"
            fail "XanMod: не удалось скачать официальный signing key"
            return 1
        fi
    else
        rm -f "$key_tmp" "$keyring_tmp"
        fail "XanMod: curl/wget не найден"
        return 1
    fi
    fingerprint="$(gpg --batch --show-keys --with-colons "$key_tmp" 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }')"
    if [[ ! "$fingerprint" =~ ^[A-Fa-f0-9]{40,64}$ ]] ||
        ! gpg --batch --yes --dearmor --output "$keyring_tmp" "$key_tmp" >/dev/null 2>&1 ||
        [[ ! -s "$keyring_tmp" ]]; then
        rm -f "$key_tmp" "$keyring_tmp"
        fail "XanMod: официальный signing key не прошёл проверку"
        return 1
    fi
    cmd "${SUDO[@]}" mkdir -p /etc/apt/keyrings
    if ! "${SUDO[@]}" install -m 0644 "$keyring_tmp" "$XANMOD_KEYRING" >> "$LOG_FILE" 2>&1; then
        rm -f "$key_tmp" "$keyring_tmp"
        fail "XanMod: не удалось установить signing key"
        return 1
    fi
    rm -f "$key_tmp" "$keyring_tmp"

    write_root_file "$XANMOD_SOURCE_FILE" <<EOF
deb [signed-by=${XANMOD_KEYRING}] ${XANMOD_REPO_URL} ${codename} main
EOF
    APT_UPDATED=0
    if ! apt_update_force; then
        fail "XanMod: apt update после подключения репозитория не прошёл"
        return 1
    fi
    printf 'XanMod signing key fingerprint: %s\n' "$fingerprint" >> "$LOG_FILE"
}

xanmod_release_available() {
    local codename="$1" release_url
    release_url="${XANMOD_REPO_URL%/}/dists/${codename}/InRelease"

    if command_exists curl; then
        curl -fsSIL --retry 2 --retry-delay 2 --connect-timeout 10 --max-time 30 \
            "$release_url" >/dev/null 2>&1 && return 0
    fi
    if command_exists wget; then
        wget -q --spider --timeout=30 --tries=2 "$release_url" >/dev/null 2>&1 && return 0
    fi
    return 1
}

prepare_xanmod_grub_state() {
    if google_cloud_detected; then
        fail "GCloud: изменение GRUB для XanMod заблокировано."
        return 1
    fi
    command_exists update-grub || {
        fail "XanMod: update-grub не найден"
        return 1
    }

    if awk '
        /^[[:space:]]*#/ || NF < 2 { next }
        $2 == "/boot" { found = 1 }
        END { exit found ? 0 : 1 }
    ' /etc/fstab 2>/dev/null &&
        ! awk '$2 == "/boot" { found = 1 } END { exit found ? 0 : 1 }' /proc/mounts 2>/dev/null; then
        warn "XanMod: /boot указан в fstab, но не смонтирован; пробую смонтировать перед изменением загрузчика."
        cmd "${SUDO[@]}" mkdir -p /boot
        if ! cmd "${SUDO[@]}" mount /boot; then
            fail "XanMod: отдельный /boot не удалось смонтировать; загрузчик оставлен без изменений"
            return 1
        fi
    fi

    if ! cmd "${SUDO[@]}" mkdir -p /boot/grub; then
        fail "XanMod: не удалось подготовить /boot/grub"
        return 1
    fi
    if command_exists grub-editenv && [[ ! -e /boot/grub/grubenv ]]; then
        if ! cmd "${SUDO[@]}" grub-editenv /boot/grub/grubenv create; then
            warn "XanMod: grubenv не создался; попробую обновить grub.cfg без сохранённого entry."
        fi
    fi
}

select_xanmod_grub_entry() {
    local version submenu_id entry_id saved_entry current_saved=""
    local boot_dir="${KTO_BOOT_DIR:-/boot}" need_grub_update=0
    if google_cloud_detected; then
        fail "GCloud: выбор XanMod в GRUB заблокирован."
        return 1
    fi
    version="$(xanmod_latest_version)"
    [[ -n "$version" ]] || return 1

    prepare_xanmod_grub_state || return 1
    if [[ ! -s "${boot_dir}/initrd.img-${version}" ]]; then
        cmd "${SUDO[@]}" update-initramfs -c -k "$version" || return 1
        need_grub_update=1
    elif [[ "${KTO_FORCE_INITRAMFS:-0}" == "1" ]]; then
        cmd "${SUDO[@]}" update-initramfs -u -k "$version" || return 1
        need_grub_update=1
    fi
    write_root_file_if_changed "$XANMOD_GRUB_DEFAULT_FILE" <<'EOF'
# Managed by kto. Keep the selected XanMod entry across package updates.
GRUB_DEFAULT=saved
GRUB_SAVEDEFAULT=false
EOF
    if (( ROOT_FILE_UPDATED == 1 )); then
        need_grub_update=1
    fi
    if [[ ! -s "${boot_dir}/grub/grub.cfg" ]] ||
        ! grep -Fq "$version" "${boot_dir}/grub/grub.cfg" 2>/dev/null; then
        need_grub_update=1
    fi
    if (( need_grub_update == 1 )); then
        cmd "${SUDO[@]}" update-grub || return 1
    fi

    if ! command_exists grub-set-default || [[ ! -s "${boot_dir}/grub/grub.cfg" ]]; then
        warn "XanMod установлен, но grub-set-default недоступен; GRUB выберет самое новое ядро автоматически."
        return 0
    fi
    submenu_id="$(awk '
        /^submenu / && /gnulinux-advanced/ {
            if (match($0, /(--id|\$menuentry_id_option)[[:space:]]+\047[^\047]+\047/)) {
                s = substr($0, RSTART, RLENGTH)
                sub(/^[^\047]*\047/, "", s)
                sub(/\047$/, "", s)
                print s
                exit
            }
        }
    ' "${boot_dir}/grub/grub.cfg" 2>/dev/null || true)"
    entry_id="$(awk -v version="$version" '
        /^[[:space:]]*menuentry / && index($0, version) && $0 !~ /recovery mode/ {
            if (match($0, /(--id|\$menuentry_id_option)[[:space:]]+\047[^\047]+\047/)) {
                s = substr($0, RSTART, RLENGTH)
                sub(/^[^\047]*\047/, "", s)
                sub(/\047$/, "", s)
                print s
                exit
            }
        }
    ' "${boot_dir}/grub/grub.cfg" 2>/dev/null || true)"
    if [[ -z "$entry_id" ]]; then
        warn "XanMod установлен, но его GRUB entry не найден; оставляю безопасный автоматический выбор нового ядра."
        return 0
    fi
    saved_entry="$entry_id"
    [[ -z "$submenu_id" ]] || saved_entry="${submenu_id}>${entry_id}"
    if command_exists grub-editenv && [[ -r "${boot_dir}/grub/grubenv" ]]; then
        current_saved="$("${SUDO[@]}" grub-editenv "${boot_dir}/grub/grubenv" list 2>/dev/null |
            awk -F= '$1 == "saved_entry" { sub(/^[^=]*=/, ""); print; exit }' || true)"
    fi
    if [[ "$current_saved" == "$saved_entry" ]]; then
        printf 'XanMod GRUB saved entry already set: %s\n' "$saved_entry" >> "$LOG_FILE"
        return 0
    fi
    if ! cmd "${SUDO[@]}" grub-set-default "$saved_entry"; then
        fail "XanMod: не удалось выбрать kernel в GRUB"
        return 1
    fi
    printf 'XanMod GRUB saved entry: %s\n' "$saved_entry" >> "$LOG_FILE"
}

opt_xanmod_kernel() {
    local attempt installed=0 free_mb root_free_mb version codename

    if google_cloud_detected; then
        opt_cloud_boot_preflight || return 1
        echo "XanMod skipped: Google Cloud; keeping provider kernel and bootloader" >> "$LOG_FILE"
        return 0
    fi
    if [[ "$(uname -m)" != "x86_64" ]] || ! grep -qi '^ID=ubuntu' /etc/os-release 2>/dev/null; then
        echo "XanMod skipped: non-Ubuntu or non-amd64" >> "$LOG_FILE"
        return 0
    fi
    if ! xanmod_x64v3_supported; then
        fail "XanMod x64v3 не поддерживается этим CPU. Текущее ядро оставлено без изменений."
        return 1
    fi
    if secure_boot_enabled; then
        fail "XanMod: Secure Boot включён. Сохраняю подписанное штатное ядро; установку пропускаю."
        return 1
    fi
    free_mb="$(xanmod_boot_free_mb)"
    if [[ "$free_mb" =~ ^[0-9]+$ ]] && (( free_mb < 300 )); then
        fail "XanMod: в /boot свободно ${free_mb} MB, нужно минимум 300 MB"
        return 1
    fi

    if xanmod_installed; then
        select_xanmod_grub_entry || return 1
        echo "XanMod skipped: x64v3 package and boot artifacts already installed" >> "$LOG_FILE"
        return 0
    fi

    root_free_mb="$(xanmod_root_free_mb)"
    if [[ "$root_free_mb" =~ ^[0-9]+$ ]] && (( root_free_mb < 1500 )); then
        fail "XanMod: на / свободно ${root_free_mb} MB, для безопасной установки нужно минимум 1500 MB"
        return 1
    fi

    codename="$(awk -F= '$1 == "VERSION_CODENAME" { gsub(/"/, "", $2); print $2; exit }' /etc/os-release 2>/dev/null || true)"
    if [[ -z "$codename" ]] ||
        { ! apt-cache show "$XANMOD_PACKAGE" >/dev/null 2>&1 && ! xanmod_release_available "$codename"; }; then
        fail "XanMod: официальный репозиторий не публикует Ubuntu ${codename:-unknown}. Текущее ядро оставлено без изменений."
        return 1
    fi
    if ! xanmod_source_configured; then
        configure_xanmod_repository || return 1
    fi

    apt_update_quiet || echo "XanMod apt update failed, trying current apt cache" >> "$LOG_FILE"
    for attempt in 1 2 3; do
        if (( attempt > 1 )); then
            printf 'XanMod install retry %s\n' "$attempt" >> "$LOG_FILE"
            cmd "${SUDO[@]}" dpkg --configure -a || true
            apt_update_force || true
        fi
        if package_installed "$XANMOD_PACKAGE"; then
            if "${SUDO[@]}" env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 \
                install --reinstall -y "$XANMOD_PACKAGE" >> "$LOG_FILE" 2>&1 && xanmod_installed; then
                installed=1
                break
            fi
        elif apt_install_quiet "$XANMOD_PACKAGE" && xanmod_installed; then
            installed=1
            break
        fi
        sleep $(( attempt * 2 ))
    done
    if (( installed == 0 )); then
        fail "XanMod x64v3 не установился после повторов; текущее ядро и GRUB не изменены"
        return 1
    fi

    version="$(xanmod_latest_version)"
    if [[ -z "$version" || ! -s "/boot/vmlinuz-${version}" || ! -d "/lib/modules/${version}" ]]; then
        fail "XanMod: после установки отсутствуют kernel или modules"
        return 1
    fi
    select_xanmod_grub_entry || return 1
    ok "XanMod x64v3 ${version} установлен и выбран для следующей загрузки"
    if grep -RqsE 'damentz.*liquorix|liquorix' /etc/apt/sources.list /etc/apt/sources.list.d 2>/dev/null; then
        warn "Liquorix оставлен установленным как аварийный fallback; активным после reboot будет XanMod."
    fi
}

opt_kernel_final_check() {
    if google_cloud_detected; then
        opt_cloud_boot_preflight || return 1
        echo "Kernel final check: GCloud provider kernel preserved" >> "$LOG_FILE"
        return 0
    fi
    if [[ "$(uname -m)" != "x86_64" ]] || ! grep -qi '^ID=ubuntu' /etc/os-release 2>/dev/null; then
        return 0
    fi
    if xanmod_installed; then
        select_xanmod_grub_entry || warn "XanMod установлен, но не удалось повторно проверить GRUB selection."
        echo "XanMod final check: package and boot artifacts installed" >> "$LOG_FILE"
        return 0
    fi
    warn "XanMod x64v3 не установлен после первого этапа, повторяю отдельно."
    if opt_xanmod_kernel && xanmod_installed; then
        ok "XanMod x64v3 установлен. После оптимизации нужен reboot."
        return 0
    fi
    warn "XanMod x64v3 не удалось установить. Остальная оптимизация продолжена; смотри лог: $LOG_FILE"
    return 0
}

opt_kernel_network_memory_parallel() {
    KTO_PARALLEL_ALLOW_FAIL="kernel" parallel_run_tasks \
        "kernel" opt_xanmod_kernel \
        "network limits" opt_network_limits \
        "memory guard" opt_memory_guard
}

conntrack_capacity_values() {
    local mem_mb target_max target_buckets current_max current_buckets override
    mem_mb="$(memory_total_mb)"
    [[ "$mem_mb" =~ ^[0-9]+$ ]] || mem_mb=0

    if (( mem_mb >= 24576 )); then
        target_max=4194304
    elif (( mem_mb >= 12288 )); then
        target_max=2097152
    elif (( mem_mb >= 6144 )); then
        target_max=1048576
    elif (( mem_mb >= 3072 )); then
        target_max=524288
    else
        target_max=262144
    fi

    override="${KTO_CONNTRACK_MAX:-}"
    if [[ "$override" =~ ^[0-9]+$ ]] && (( 10#$override >= 65536 && 10#$override <= 8388608 )); then
        target_max=$((10#$override))
    fi

    current_max="$(sysctl -n net.netfilter.nf_conntrack_max 2>/dev/null || echo 0)"
    if [[ "$current_max" =~ ^[0-9]+$ ]] && (( current_max > target_max )); then
        target_max="$current_max"
    fi
    target_buckets=$(( target_max / 4 ))
    (( target_buckets >= 16384 )) || target_buckets=16384

    current_buckets="$(sysctl -n net.netfilter.nf_conntrack_buckets 2>/dev/null || echo 0)"
    if [[ "$current_buckets" =~ ^[0-9]+$ ]] && (( current_buckets > target_buckets )); then
        target_buckets="$current_buckets"
    fi
    printf '%s\t%s\n' "$target_max" "$target_buckets"
}

configure_conntrack_capacity() {
    local target_max target_buckets current_buckets applied_max count percent
    cmd "${SUDO[@]}" modprobe nf_conntrack || true
    if ! sysctl -n net.netfilter.nf_conntrack_count >/dev/null 2>&1; then
        echo "conntrack skipped: kernel module is unavailable" >> "$LOG_FILE"
        return 0
    fi

    IFS=$'\t' read -r target_max target_buckets < <(conntrack_capacity_values)
    write_root_file "$KTO_CONNTRACK_SYSCTL_CONF" <<EOF || return 1
# Managed by kto. Capacity is selected from available system memory.
net.netfilter.nf_conntrack_max = ${target_max}
net.netfilter.nf_conntrack_tcp_timeout_established = 10800
net.netfilter.nf_conntrack_tcp_timeout_time_wait = 30
net.netfilter.nf_conntrack_tcp_timeout_fin_wait = 60
net.netfilter.nf_conntrack_tcp_timeout_close_wait = 60
net.netfilter.nf_conntrack_tcp_timeout_last_ack = 30
net.netfilter.nf_conntrack_udp_timeout = 30
net.netfilter.nf_conntrack_udp_timeout_stream = 120
net.netfilter.nf_conntrack_generic_timeout = 120
net.netfilter.nf_conntrack_tcp_be_liberal = 1
EOF
    write_root_file "$KTO_CONNTRACK_MODPROBE_CONF" <<EOF || return 1
# Managed by kto. Applied when nf_conntrack is loaded at boot.
options nf_conntrack hashsize=${target_buckets}
EOF

    if ! run_sysctl_locked -p "$KTO_CONNTRACK_SYSCTL_CONF"; then
        fail "Не удалось применить параметры conntrack"
        return 1
    fi

    current_buckets="$(sysctl -n net.netfilter.nf_conntrack_buckets 2>/dev/null || echo 0)"
    if [[ "$current_buckets" =~ ^[0-9]+$ ]] && (( current_buckets < target_buckets )); then
        if ! cmd "${SUDO[@]}" sysctl -w "net.netfilter.nf_conntrack_buckets=${target_buckets}"; then
            if [[ -e /sys/module/nf_conntrack/parameters/hashsize ]]; then
                printf '%s\n' "$target_buckets" | "${SUDO[@]}" tee \
                    /sys/module/nf_conntrack/parameters/hashsize >> "$LOG_FILE" 2>&1 || \
                    warn "Hash-таблица conntrack увеличится после reboot"
            fi
        fi
    fi

    applied_max="$(sysctl -n net.netfilter.nf_conntrack_max 2>/dev/null || echo 0)"
    count="$(sysctl -n net.netfilter.nf_conntrack_count 2>/dev/null || echo 0)"
    if [[ ! "$applied_max" =~ ^[0-9]+$ || "$applied_max" -lt "$target_max" ]]; then
        fail "Conntrack max не применился: ${applied_max:-неизвестно}, ожидалось ${target_max}"
        return 1
    fi
    if [[ "$count" =~ ^[0-9]+$ && "$applied_max" =~ ^[0-9]+$ && "$applied_max" -gt 0 ]]; then
        percent=$(( count * 100 / applied_max ))
    else
        percent=0
    fi
    ok "Conntrack: ${count}/${applied_max} (${percent}%), buckets=${target_buckets}"
}

fix_conntrack_capacity_cli() {
    header
    need_root
    stage "Исправляю ёмкость conntrack без очистки живых соединений"
    configure_conntrack_capacity
}

network_buffer_values() {
    local mem_mb sock_def sock_max tcp_rdef tcp_wdef tcp_max optmem_max
    mem_mb="$(memory_total_mb)"
    [[ "$mem_mb" =~ ^[0-9]+$ ]] || mem_mb=0

    if (( mem_mb >= 8192 )); then
        sock_def=262144
        sock_max=67108864
        tcp_rdef=131072
        tcp_wdef=65536
        tcp_max=33554432
        optmem_max=1048576
    elif (( mem_mb >= 3072 )); then
        sock_def=262144
        sock_max=33554432
        tcp_rdef=131072
        tcp_wdef=65536
        tcp_max=16777216
        optmem_max=524288
    else
        sock_def=131072
        sock_max=16777216
        tcp_rdef=87380
        tcp_wdef=65536
        tcp_max=8388608
        optmem_max=262144
    fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$sock_def" "$sock_max" "$tcp_rdef" "$tcp_wdef" "$tcp_max" "$optmem_max"
}

apply_cpu_performance_governor() {
    local gov_file
    for gov_file in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do
        [[ -e "$gov_file" ]] || continue
        printf 'performance\n' | "${SUDO[@]}" tee "$gov_file" >/dev/null 2>&1 || true
    done
}

opt_nic_tune() {
    local mem_mb fq_limit fq_flow_limit fq_buckets fq_orphan_mask rfs_entries script_updated=0 unit_updated=0 lo_updated=0
    mem_mb="$(memory_total_mb)"
    [[ "$mem_mb" =~ ^[0-9]+$ ]] || mem_mb=0
    if (( mem_mb > 0 && mem_mb < 3072 )); then
        fq_limit=32768
        fq_flow_limit=1024
        fq_buckets=8192
        fq_orphan_mask=1023
        rfs_entries=32768
    else
        fq_limit=131072
        fq_flow_limit=4096
        fq_buckets=32768
        fq_orphan_mask=2047
        rfs_entries=65536
    fi
    if [[ "$MACHINE_MODE" == "node" ]] && node_profile_includes_hysteria2; then
        if (( mem_mb >= 3072 )); then
            fq_flow_limit=8192
        else
            fq_flow_limit=2048
        fi
    fi

    cmd "${SUDO[@]}" mkdir -p "$(dirname "$KTO_NIC_TUNE_SCRIPT")" "$(dirname "$KTO_NIC_TUNE_UNIT")" || true
    if [[ "${KTO_LO_NOTRACK:-1}" == "1" ]] && "${SUDO[@]}" mkdir -p "$(dirname "$KTO_LO_NOTRACK_NFT_FILE")" 2>/dev/null; then
        if write_root_file_if_changed "$KTO_LO_NOTRACK_NFT_FILE" <<'EOF'
flush table inet kto_lo_notrack
table inet kto_lo_notrack {
    chain prerouting {
        type filter hook prerouting priority raw; policy accept;
        iifname "lo" notrack
    }
    chain output {
        type filter hook output priority raw; policy accept;
        oifname "lo" notrack
    }
}
EOF
        then
            lo_updated="$ROOT_FILE_UPDATED"
        fi
    fi

    write_root_file_mode_if_changed 0755 "$KTO_NIC_TUNE_SCRIPT" <<EOF
#!/usr/bin/env bash
set -Eeuo pipefail
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

SYS_NET="\${KTO_SYS_NET:-/sys/class/net}"
PROC_DIR="\${KTO_PROC_DIR:-/proc}"
FQ_LIMIT="\${KTO_FQ_LIMIT:-${fq_limit}}"
FQ_FLOW_LIMIT="\${KTO_FQ_FLOW_LIMIT:-${fq_flow_limit}}"
FQ_BUCKETS="\${KTO_FQ_BUCKETS:-${fq_buckets}}"
FQ_ORPHAN_MASK="\${KTO_FQ_ORPHAN_MASK:-${fq_orphan_mask}}"
RFS_ENTRIES="\${KTO_RFS_ENTRIES:-${rfs_entries}}"
LO_NOTRACK_NFT="\${KTO_LO_NOTRACK_NFT_FILE:-${KTO_LO_NOTRACK_NFT_FILE}}"

IF="\${KTO_NIC_IFACE:-}"
if [[ -z "\$IF" ]] && command -v ip >/dev/null 2>&1; then
    IF="\$(ip -4 route show default 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if (\$i == "dev") { print \$(i + 1); exit }}' || true)"
fi
[[ -n "\$IF" ]] || exit 0
case "\$IF" in
    lo|warp*|wg*|docker*|veth*|br-*|ifb*|virbr*|tailscale*|tun*) exit 0 ;;
esac
[[ -d "\${SYS_NET}/\${IF}" ]] || exit 0

if command -v ip >/dev/null 2>&1; then
    ip link set dev "\$IF" txqueuelen 4096 >/dev/null 2>&1 || true
fi

CUR_RX=""
if command -v ethtool >/dev/null 2>&1; then
    RING_INFO="\$(ethtool -g "\$IF" 2>/dev/null || true)"
    if [[ -n "\$RING_INFO" ]]; then
        MAX_RX="\$(awk '/Pre-set maximums:/{f=1;next} /Current hardware settings:/{f=0} f && /^RX:/{print \$2; exit}' <<< "\$RING_INFO")"
        CUR_RX="\$(awk '/Current hardware settings:/{f=1;next} f && /^RX:/{print \$2; exit}' <<< "\$RING_INFO")"
        MAX_TX="\$(awk '/Pre-set maximums:/{f=1;next} /Current hardware settings:/{f=0} f && /^TX:/{print \$2; exit}' <<< "\$RING_INFO")"
        CUR_TX="\$(awk '/Current hardware settings:/{f=1;next} f && /^TX:/{print \$2; exit}' <<< "\$RING_INFO")"
        RING_ARGS=()
        if [[ "\$MAX_RX" =~ ^[0-9]+\$ && "\$CUR_RX" =~ ^[0-9]+\$ && "\$MAX_RX" -ge 1024 ]]; then
            TARGET_RX="\$MAX_RX"
            (( TARGET_RX > 4096 )) && TARGET_RX=4096
            (( CUR_RX < TARGET_RX )) && RING_ARGS+=(rx "\$TARGET_RX")
        fi
        if [[ "\$MAX_TX" =~ ^[0-9]+\$ && "\$CUR_TX" =~ ^[0-9]+\$ && "\$MAX_TX" -ge 1024 ]]; then
            TARGET_TX="\$MAX_TX"
            (( TARGET_TX > 4096 )) && TARGET_TX=4096
            (( CUR_TX < TARGET_TX )) && RING_ARGS+=(tx "\$TARGET_TX")
        fi
        if (( \${#RING_ARGS[@]} > 0 )); then
            ethtool -G "\$IF" "\${RING_ARGS[@]}" >/dev/null 2>&1 || true
        fi
    fi

    # Small-ring Realtek r8169 NICs (256-slot RX ring) benefit strongly from lightweight NAPI batching
    NIC_DRV="\${KTO_NIC_DRIVER:-\$(ethtool -i "\$IF" 2>/dev/null | awk '/^driver:/{print \$2; exit}' || true)}"
    if [[ "\$NIC_DRV" == "r8169" ]] && { [[ -z "\$CUR_RX" ]] || [[ "\$CUR_RX" =~ ^[0-9]+\$ && "\$CUR_RX" -le 512 ]]; }; then
        [[ -w "\${SYS_NET}/\${IF}/napi_defer_hard_irqs" ]] && printf '1\n' > "\${SYS_NET}/\${IF}/napi_defer_hard_irqs" 2>/dev/null || true
        [[ -w "\${SYS_NET}/\${IF}/gro_flush_timeout" ]] && printf '10000\n' > "\${SYS_NET}/\${IF}/gro_flush_timeout" 2>/dev/null || true
    fi
fi

CORES="\${KTO_CPU_COUNT:-\$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)}"
[[ "\$CORES" =~ ^[0-9]+\$ && "\$CORES" -gt 0 ]] || CORES=1

# Disable high-latency deep C-states (>=100us wakeup) on physical bare-metal servers
if [[ "\${KTO_DISABLE_DEEP_CSTATES:-1}" == "1" && "\$CORES" -ge 4 ]]; then
    VIRT_TYPE="\${KTO_VIRT_TYPE:-}"
    if [[ -z "\$VIRT_TYPE" ]] && command -v systemd-detect-virt >/dev/null 2>&1; then
        VIRT_TYPE="\$(systemd-detect-virt 2>/dev/null || true)"
    fi
    if [[ "\$VIRT_TYPE" == "none" ]]; then
        for state_dir in "\${KTO_SYS_CPU:-/sys/devices/system/cpu}"/cpu*/cpuidle/state*; do
            [[ -r "\${state_dir}/latency" && -w "\${state_dir}/disable" ]] || continue
            lat="\$(cat "\${state_dir}/latency" 2>/dev/null || echo 0)"
            if [[ "\$lat" =~ ^[0-9]+\$ && "\$lat" -ge 100 ]]; then
                printf '1\n' > "\${state_dir}/disable" 2>/dev/null || true
            fi
        done
    fi
fi

RXQ=0
for qdir in "\${SYS_NET}/\${IF}/queues"/rx-*; do
    [[ -d "\$qdir" ]] && RXQ=\$(( RXQ + 1 ))
done

build_rps_cpumask() {
    local cores="\$1" busy_csv="\${2:-}"
    local words=\$(( (cores + 31) / 32 ))
    local w c start end word hex out=""
    for (( w = words - 1; w >= 0; w-- )); do
        start=\$(( w * 32 ))
        end=\$(( start + 31 ))
        (( end >= cores )) && end=\$(( cores - 1 ))
        word=0
        for (( c = start; c <= end; c++ )); do
            if [[ -n "\$busy_csv" && ",\${busy_csv}," == *",\${c},"* ]]; then
                continue
            fi
            word=\$(( word | (1 << (c - start)) ))
        done
        if [[ -z "\$out" ]]; then
            if (( word == 0 && w > 0 )); then
                continue
            fi
            printf -v hex '%x' "\$word"
            out="\$hex"
        else
            printf -v hex '%08x' "\$word"
            out="\${out},\${hex}"
        fi
    done
    printf '%s\n' "\${out:-0}"
}

detect_busy_irq_cpus() {
    local iface="\$1" cores="\$2" dev_name="" interrupts="\${PROC_DIR}/interrupts"
    (( cores >= 3 )) || return 0
    [[ -r "\$interrupts" ]] || return 0
    if [[ -L "\${SYS_NET}/\${iface}/device" ]]; then
        dev_name="\$(basename "\$(readlink -f "\${SYS_NET}/\${iface}/device" 2>/dev/null || true)" 2>/dev/null || true)"
    fi
    awk -v iface="\$iface" -v dev="\$dev_name" -v cores="\$cores" '
        BEGIN { count = 0 }
        {
            matched = (index(\$0, iface) > 0)
            if (!matched && dev != "" && index(\$0, dev) > 0) matched = 1
            if (!matched) next
            if (NF < cores + 1) next
            maxv = -1; maxc = -1
            for (i = 2; i <= cores + 1; i++) {
                if (\$i !~ /^[0-9]+\$/) { maxc = -1; break }
                v = \$i + 0
                if (v > maxv) { maxv = v; maxc = i - 2 }
            }
            if (maxc >= 0 && maxv > 1000 && !seen[maxc]++) {
                busy[count++] = maxc
            }
        }
        END {
            if (count > 0 && count < cores) {
                for (i = 0; i < count; i++) {
                    printf "%s%d", (i ? "," : ""), busy[i]
                }
                printf "\n"
            }
        }
    ' "\$interrupts" 2>/dev/null || true
}

if [[ -w "\${PROC_DIR}/sys/net/core/rps_sock_flow_entries" ]]; then
    printf '%s\n' "\$RFS_ENTRIES" > "\${PROC_DIR}/sys/net/core/rps_sock_flow_entries" 2>/dev/null || true
elif command -v sysctl >/dev/null 2>&1; then
    sysctl -qw "net.core.rps_sock_flow_entries=\${RFS_ENTRIES}" >/dev/null 2>&1 || true
fi

if (( RXQ == 1 && CORES > 1 )); then
    BUSY_CPUS="\$(detect_busy_irq_cpus "\$IF" "\$CORES")"
    MASK="\$(build_rps_cpumask "\$CORES" "\$BUSY_CPUS")"
    [[ "\$MASK" == "0" ]] && MASK="\$(build_rps_cpumask "\$CORES" "")"
    printf '%s\n' "\$MASK" > "\${SYS_NET}/\${IF}/queues/rx-0/rps_cpus" 2>/dev/null || true
    printf '%s\n' "\$RFS_ENTRIES" > "\${SYS_NET}/\${IF}/queues/rx-0/rps_flow_cnt" 2>/dev/null || true
elif (( RXQ > 1 )); then
    PER_Q=\$(( RFS_ENTRIES / RXQ ))
    (( PER_Q < 1024 )) && PER_Q=1024
    for qdir in "\${SYS_NET}/\${IF}/queues"/rx-*; do
        [[ -d "\$qdir" ]] || continue
        printf '0\n' > "\${qdir}/rps_cpus" 2>/dev/null || true
        printf '%s\n' "\$PER_Q" > "\${qdir}/rps_flow_cnt" 2>/dev/null || true
    done
fi

if command -v tc >/dev/null 2>&1; then
    ROOT_QDISC="\$(tc qdisc show dev "\$IF" 2>/dev/null | awk '/(^|[[:space:]])root([[:space:]]|\$)/ { print \$2; exit }' || true)"
    if [[ "\$ROOT_QDISC" != "htb" ]]; then
        if (( RXQ > 1 )); then
            if tc qdisc replace dev "\$IF" root handle 1: mq >/dev/null 2>&1 &&
                tc qdisc show dev "\$IF" 2>/dev/null | grep -Eq '^qdisc mq 1:.*root'; then
                for (( q = 1; q <= RXQ; q++ )); do
                    printf -v qhex '%x' "\$q"
                    tc qdisc replace dev "\$IF" parent "1:\${qhex}" fq limit 65536 flow_limit 4096 buckets 16384 orphan_mask 1023 >/dev/null 2>&1 || true
                done
            else
                tc qdisc replace dev "\$IF" root fq limit "\$FQ_LIMIT" flow_limit "\$FQ_FLOW_LIMIT" buckets "\$FQ_BUCKETS" orphan_mask "\$FQ_ORPHAN_MASK" >/dev/null 2>&1 || true
            fi
        else
            tc qdisc replace dev "\$IF" root fq limit "\$FQ_LIMIT" flow_limit "\$FQ_FLOW_LIMIT" buckets "\$FQ_BUCKETS" orphan_mask "\$FQ_ORPHAN_MASK" >/dev/null 2>&1 || true
        fi
    fi
fi

# Bypass netfilter conntrack on loopback (Xray <-> SelfSteal Caddy / local IPC)
if [[ "\${KTO_LO_NOTRACK:-1}" == "1" && -s "\$LO_NOTRACK_NFT" ]] && command -v nft >/dev/null 2>&1; then
    nft add table inet kto_lo_notrack >/dev/null 2>&1 || true
    nft -f "\$LO_NOTRACK_NFT" >/dev/null 2>&1 || true
fi
EOF
    script_updated="$ROOT_FILE_UPDATED"

    write_root_file_if_changed "$KTO_NIC_TUNE_UNIT" <<EOF
[Unit]
Description=KTO NIC RPS/RFS, FQ qdisc, Loopback NOTRACK & Ring Buffer Tuning
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=${KTO_NIC_TUNE_SCRIPT}
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
    unit_updated="$ROOT_FILE_UPDATED"

    if (( unit_updated == 1 )) && command_exists systemctl; then
        cmd "${SUDO[@]}" systemctl daemon-reload || true
    fi
    if command_exists systemctl; then
        cmd "${SUDO[@]}" systemctl enable "$KTO_NIC_TUNE_SERVICE" || true
    fi
    if [[ "${KTO_NIC_TUNE_SKIP_APPLY:-0}" != "1" ]] && "${SUDO[@]}" test -x "$KTO_NIC_TUNE_SCRIPT" 2>/dev/null; then
        cmd "${SUDO[@]}" "$KTO_NIC_TUNE_SCRIPT" || true
    fi
    (( script_updated == 1 || unit_updated == 1 || lo_updated == 1 )) && ok "NIC tune: RPS/RFS + fq + rings + lo-notrack настроены" || true
}

opt_service_priority() {
    local script_updated=0 unit_updated=0 timer_updated=0 hp_pid
    [[ "${KTO_SERVICE_PRIORITY:-1}" == "1" ]] || return 0
    if [[ "$MACHINE_MODE" == "node" ]]; then
        cmd "${SUDO[@]}" mkdir -p "$(dirname "$KTO_REMNA_PRIORITY_SCRIPT")" "$(dirname "$KTO_REMNA_PRIORITY_UNIT")" || true
        write_root_file_mode_if_changed 0755 "$KTO_REMNA_PRIORITY_SCRIPT" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

command -v pgrep >/dev/null 2>&1 || exit 0
command -v renice >/dev/null 2>&1 || exit 0
PROC_DIR="${KTO_PROC_DIR:-/proc}"
while IFS= read -r pid; do
    [[ "$pid" =~ ^[0-9]+$ ]] || continue
    if [[ -r "${PROC_DIR}/${pid}/cmdline" ]] && tr '\0' ' ' < "${PROC_DIR}/${pid}/cmdline" 2>/dev/null | grep -Fq '/tmp/'; then
        continue
    fi
    renice -n -5 -p "$pid" >/dev/null 2>&1 || true
done < <(pgrep -x rw-core 2>/dev/null || true)
EOF
        script_updated="$ROOT_FILE_UPDATED"

        write_root_file_if_changed "$KTO_REMNA_PRIORITY_UNIT" <<EOF
[Unit]
Description=Keep Remnawave rw-core CPU priority at nice -5
After=docker.service network-online.target

[Service]
Type=oneshot
ExecStart=${KTO_REMNA_PRIORITY_SCRIPT}
EOF
        unit_updated="$ROOT_FILE_UPDATED"

        write_root_file_if_changed "$KTO_REMNA_PRIORITY_TIMER_UNIT" <<EOF
[Unit]
Description=Periodically ensure Remnawave rw-core runs at nice -5

[Timer]
OnBootSec=45s
OnUnitActiveSec=5min
AccuracySec=30s

[Install]
WantedBy=timers.target
EOF
        timer_updated="$ROOT_FILE_UPDATED"

        if (( unit_updated == 1 || timer_updated == 1 )) && command_exists systemctl; then
            cmd "${SUDO[@]}" systemctl daemon-reload || true
        fi
        if command_exists systemctl; then
            cmd "${SUDO[@]}" systemctl enable --now "$KTO_REMNA_PRIORITY_TIMER" || true
        fi
        if [[ "${KTO_SERVICE_PRIORITY_SKIP_APPLY:-0}" != "1" ]] && "${SUDO[@]}" test -x "$KTO_REMNA_PRIORITY_SCRIPT" 2>/dev/null; then
            cmd "${SUDO[@]}" "$KTO_REMNA_PRIORITY_SCRIPT" || true
        fi
        (( script_updated == 1 || unit_updated == 1 || timer_updated == 1 )) && ok "Приоритет rw-core (nice -5) и таймер настроены" || true
    elif [[ "$MACHINE_MODE" == "whitelist" ]]; then
        if [[ "${KTO_SERVICE_PRIORITY_SKIP_APPLY:-0}" != "1" ]] && command_exists pgrep && command_exists renice; then
            while IFS= read -r hp_pid; do
                [[ "$hp_pid" =~ ^[0-9]+$ ]] || continue
                cmd "${SUDO[@]}" renice -n -5 -p "$hp_pid" || true
            done < <(pgrep -x haproxy 2>/dev/null || true)
        fi
    fi
}

opt_selfheal() {
    local unit_updated=0 timer_updated=0 conf_created=0
    [[ "${KTO_SELFHEAL:-1}" == "1" ]] || return 0
    if [[ "$MACHINE_MODE" != "node" && "$MACHINE_MODE" != "whitelist" && "${KTO_SELFHEAL_FORCE:-0}" != "1" ]]; then
        return 0
    fi
    command_exists python3 || return 0

    cmd "${SUDO[@]}" mkdir -p "$(dirname "$KTO_SELFHEAL_SCRIPT")" "$(dirname "$KTO_SELFHEAL_CONF")" "$(dirname "$KTO_SELFHEAL_UNIT")" "$KTO_SELFHEAL_STATE_DIR" || true
    install_asset_file "scripts/kto-selfheal.py" "$KTO_SELFHEAL_SCRIPT" 0755 bounded || return 1

    if ! "${SUDO[@]}" test -s "$KTO_SELFHEAL_CONF" 2>/dev/null; then
        write_root_file_mode_if_changed 0600 "$KTO_SELFHEAL_CONF" <<EOF
# kto-selfheal configuration (${SCRIPT_BUILD})
# Optional Telegram alerts (leave empty for local logging only):
TG_BOT_TOKEN=""
TG_CHAT_ID=""
MACHINE_MODE="${MACHINE_MODE}"
NODE_PROFILE="${NODE_PROFILE}"
NODE_PORT="${NODE_PORT}"
REMNA_CONTAINER="${REMNA_CONTAINER}"
EOF
        conf_created="$ROOT_FILE_UPDATED"
    fi

    write_root_file_if_changed "$KTO_SELFHEAL_UNIT" <<EOF
[Unit]
Description=kto-selfheal lightweight fleet watchdog (${SCRIPT_BUILD})
After=network-online.target docker.service haproxy.service

[Service]
Type=oneshot
ExecStart=/usr/bin/env python3 ${KTO_SELFHEAL_SCRIPT} run
Nice=10
IOSchedulingClass=best-effort
TimeoutStartSec=90
EOF
    unit_updated="$ROOT_FILE_UPDATED"

    write_root_file_if_changed "$KTO_SELFHEAL_TIMER_UNIT" <<EOF
[Unit]
Description=Run kto-selfheal watchdog every 2 minutes

[Timer]
OnBootSec=90s
OnUnitActiveSec=2min
AccuracySec=15s
RandomizedDelaySec=10s
Persistent=false

[Install]
WantedBy=timers.target
EOF
    timer_updated="$ROOT_FILE_UPDATED"

    if (( unit_updated == 1 || timer_updated == 1 )) && command_exists systemctl; then
        cmd "${SUDO[@]}" systemctl daemon-reload || true
    fi
    if command_exists systemctl; then
        cmd "${SUDO[@]}" systemctl enable --now "$KTO_SELFHEAL_TIMER" || true
    fi
    (( unit_updated == 1 || timer_updated == 1 || conf_created == 1 )) && ok "SelfHeal watchdog (${KTO_SELFHEAL_TIMER}) настроен" || true
}

opt_network_limits() {
    local sock_def sock_max tcp_rdef tcp_wdef tcp_max optmem_max mem_mb tcp_max_orphans rfs_entries
    local netdev_budget netdev_budget_usecs tcp_limit_output_bytes
    opt_dns_guard
    opt_ipv6_mode_guard
    cleanup_superseded_kto_files

    IFS=$'\t' read -r sock_def sock_max tcp_rdef tcp_wdef tcp_max optmem_max < <(network_buffer_values)
    mem_mb="$(memory_total_mb)"
    [[ "$mem_mb" =~ ^[0-9]+$ ]] || mem_mb=0
    if (( mem_mb >= 4096 )); then
        tcp_max_orphans=262144
    else
        tcp_max_orphans=65536
    fi
    if (( mem_mb > 0 && mem_mb < 3072 )); then
        rfs_entries=32768
        netdev_budget=600
        netdev_budget_usecs=8000
        tcp_limit_output_bytes=262144
    else
        rfs_entries=65536
        netdev_budget=1200
        netdev_budget_usecs=16000
        tcp_limit_output_bytes=1048576
    fi
    if [[ "$MACHINE_MODE" == "node" ]] && node_profile_includes_hysteria2; then
        if (( mem_mb >= 8192 )); then
            sock_def=8388608
        elif (( mem_mb >= 4096 )); then
            sock_def=4194304
        fi
    fi

    cmd "${SUDO[@]}" modprobe sch_fq || true
    cmd "${SUDO[@]}" modprobe tcp_bbr || true
    write_root_file "$KTO_TUNING_SYSCTL_CONF" <<EOF
fs.file-max = 2097152
fs.nr_open = 2097152
fs.inotify.max_user_instances = 8192
fs.inotify.max_user_watches = 524288
kernel.sched_autogroup_enabled = 0
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.somaxconn = 65535
net.core.netdev_max_backlog = 65536
net.core.netdev_budget = ${netdev_budget}
net.core.netdev_budget_usecs = ${netdev_budget_usecs}
net.core.dev_weight = 128
net.core.rps_sock_flow_entries = ${rfs_entries}
net.ipv4.tcp_max_syn_backlog = 262144
net.ipv4.tcp_max_tw_buckets = 1440000
net.ipv4.tcp_max_orphans = ${tcp_max_orphans}
net.ipv4.tcp_fin_timeout = 15
net.ipv4.tcp_tw_reuse = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_no_metrics_save = 1
net.ipv4.tcp_autocorking = 0
net.ipv4.tcp_notsent_lowat = 32768
net.ipv4.tcp_limit_output_bytes = ${tcp_limit_output_bytes}
net.ipv4.tcp_orphan_retries = 1
net.ipv4.tcp_retries2 = 8
net.ipv4.tcp_syn_retries = 3
net.ipv4.tcp_synack_retries = 2
net.ipv4.tcp_rfc1337 = 1
net.ipv4.ip_local_port_range = 10000 65535
net.ipv4.tcp_keepalive_time = 600
net.ipv4.tcp_keepalive_intvl = 30
net.ipv4.tcp_keepalive_probes = 5
net.ipv4.udp_rmem_min = 65536
net.ipv4.udp_wmem_min = 65536
net.core.rmem_default = ${sock_def}
net.core.rmem_max = ${sock_max}
net.core.wmem_default = ${sock_def}
net.core.wmem_max = ${sock_max}
net.core.optmem_max = ${optmem_max}
net.ipv4.tcp_rmem = 4096 ${tcp_rdef} ${tcp_max}
net.ipv4.tcp_wmem = 4096 ${tcp_wdef} ${tcp_max}
EOF
    configure_conntrack_capacity || return 1
    run_sysctl_locked --system || true

    write_root_file "$KTO_LIMITS_CONF" <<'EOF'
* soft nofile 1048576
* hard nofile 1048576
root soft nofile 1048576
root hard nofile 1048576
EOF
    cmd "${SUDO[@]}" mkdir -p /etc/systemd/system.conf.d /etc/systemd/user.conf.d
    write_root_file "$KTO_SYSTEMD_LIMITS_CONF" <<'EOF'
[Manager]
DefaultLimitNOFILE=1048576
EOF
    write_root_file "$KTO_USER_LIMITS_CONF" <<'EOF'
[Manager]
DefaultLimitNOFILE=1048576
EOF
    cmd "${SUDO[@]}" systemctl daemon-reload || true
    if [[ "$MACHINE_MODE" == "node" || "$MACHINE_MODE" == "whitelist" ]]; then
        echo 'GOVERNOR="performance"' | "${SUDO[@]}" tee /etc/default/cpufrequtils >> "$LOG_FILE" 2>&1 || true
        cmd "${SUDO[@]}" systemctl enable --now chrony || true
        if (( $(cpu_count) > 1 )); then
            cmd "${SUDO[@]}" systemctl enable --now irqbalance || true
        else
            echo "irqbalance skipped: single CPU" >> "$LOG_FILE"
        fi
        cmd "${SUDO[@]}" systemctl restart cpufrequtils || true
        apply_cpu_performance_governor
        opt_nic_tune || true
        opt_service_priority || true
    fi
}

ufw_status_rule_from_allowed() {
    local rule="$1" ip="$2"
    awk -v rule="$rule" -v ip="$ip" '
        $0 !~ /\(v6\)/ && $1 == rule {
            for (i = 2; i <= NF; i++) {
                if ($i != "ALLOW") continue
                if ($(i + 1) == "OUT" || $(i + 1) == "FWD") continue
                source_field = i + 1
                if ($source_field == "IN") source_field++
                if ($source_field == ip) found = 1
            }
        }
        END { exit found ? 0 : 1 }
    '
}

ufw_status_rule_denied_out() {
    local rule="$1"
    awk -v rule="$rule" '
        $0 !~ /\(v6\)/ && $1 == rule {
            for (i = 2; i <= NF; i++) {
                if ($i == "DENY" && $(i + 1) == "OUT") found = 1
            }
        }
        END { exit found ? 0 : 1 }
    '
}

opt_block_smtp() {
    local status_file="${1:-}" tmp_status="" port proto
    [[ "${KTO_BLOCK_SMTP:-1}" == "1" ]] || return 0
    [[ "$MACHINE_MODE" == "node" || "$MACHINE_MODE" == "whitelist" ]] || return 0
    command_exists ufw || return 0

    if [[ -z "$status_file" || ! -r "$status_file" ]]; then
        tmp_status="$(mktemp)"
        "${SUDO[@]}" ufw status > "$tmp_status" 2>/dev/null || true
        status_file="$tmp_status"
    fi
    for port in 25 465 587 2525; do
        for proto in tcp udp; do
            if ! ufw_status_rule_denied_out "${port}/${proto}" < "$status_file"; then
                cmd "${SUDO[@]}" ufw deny out proto "$proto" to any port "$port" comment 'kto-block-smtp' || true
                printf '%s/%s DENY OUT Anywhere # kto-block-smtp\n' "$port" "$proto" >> "$status_file"
            fi
        done
    done
    [[ -z "$tmp_status" ]] || rm -f "$tmp_status"
}

opt_ufw_logging_off() {
    [[ "${KTO_UFW_LOGGING:-off}" == "off" ]] || return 0
    command_exists ufw || return 0
    if ! "${SUDO[@]}" ufw status verbose 2>/dev/null | grep -Eqi '^Logging:[[:space:]]*off'; then
        cmd "${SUDO[@]}" ufw logging off || true
    fi
}

disable_haproxy_fastpath() {
    if "${SUDO[@]}" test -x "$HAPROXY_FASTPATH_SCRIPT" 2>/dev/null; then
        cmd "${SUDO[@]}" "$HAPROXY_FASTPATH_SCRIPT" clear || true
    fi
    if command_exists systemctl && "${SUDO[@]}" systemctl is-enabled --quiet "$HAPROXY_FASTPATH_SERVICE" 2>/dev/null; then
        cmd "${SUDO[@]}" systemctl disable "$HAPROXY_FASTPATH_SERVICE" || true
    fi
}

opt_haproxy_fastpath() {
    local script_updated=0 unit_updated=0
    if [[ "${KTO_HAPROXY_FASTPATH:-1}" != "1" ]] || [[ "$MACHINE_MODE" != "whitelist" ]]; then
        return 0
    fi
    if mobile443_lte_configured; then
        echo "HAProxy fastpath skipped: mobile443 LTE filter is active" >> "$LOG_FILE"
        disable_haproxy_fastpath || true
        return 0
    fi
    if ! "${SUDO[@]}" test -s "$HAPROXY_CONFIG_FILE" 2>/dev/null; then
        return 0
    fi

    cmd "${SUDO[@]}" mkdir -p "$(dirname "$HAPROXY_FASTPATH_SCRIPT")" "$(dirname "$HAPROXY_FASTPATH_UNIT")" || true
    write_root_file_mode_if_changed 0755 "$HAPROXY_FASTPATH_SCRIPT" <<EOF
#!/usr/bin/env bash
set -Eeuo pipefail
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

CONFIG="\${KTO_HAPROXY_CONFIG:-${HAPROXY_CONFIG_FILE}}"
MOBILE443_CFG="\${KTO_MOBILE443_CONFIG:-${MOBILE443_CONFIG}}"
SSH_PORT_FILE="\${KTO_SSH_PORT_FILE:-${KTO_SSH_PORT_FILE}}"
ACTION="\${1:-apply}"

command -v iptables >/dev/null 2>&1 || exit 0
iptables -t raw -L -n >/dev/null 2>&1 || exit 0

clear_rules() {
    # Remove raw NOTRACK hooks BEFORE removing filter KTO_FAST_IN so untracked packets are never dropped.
    while iptables -t raw -C PREROUTING -j KTO_RAW_PRE >/dev/null 2>&1; do
        iptables -t raw -D PREROUTING -j KTO_RAW_PRE >/dev/null 2>&1 || break
    done
    while iptables -t raw -C OUTPUT -j KTO_RAW_OUT >/dev/null 2>&1; do
        iptables -t raw -D OUTPUT -j KTO_RAW_OUT >/dev/null 2>&1 || break
    done
    iptables -t raw -F KTO_RAW_PRE >/dev/null 2>&1 || true
    iptables -t raw -X KTO_RAW_PRE >/dev/null 2>&1 || true
    iptables -t raw -F KTO_RAW_OUT >/dev/null 2>&1 || true
    iptables -t raw -X KTO_RAW_OUT >/dev/null 2>&1 || true

    while iptables -t filter -C INPUT -j KTO_FAST_IN >/dev/null 2>&1; do
        iptables -t filter -D INPUT -j KTO_FAST_IN >/dev/null 2>&1 || break
    done
    iptables -t filter -F KTO_FAST_IN >/dev/null 2>&1 || true
    iptables -t filter -X KTO_FAST_IN >/dev/null 2>&1 || true
}

if [[ "\$ACTION" == "clear" || "\$ACTION" == "disable" || "\$ACTION" == "stop" ]]; then
    clear_rules
    exit 0
fi

if [[ -s "\$MOBILE443_CFG" ]] && grep -Eq '^ENABLE_MOBILE_ALLOW=(true|"true")\$' "\$MOBILE443_CFG" 2>/dev/null; then
    clear_rules
    exit 0
fi
[[ -s "\$CONFIG" ]] || { clear_rules; exit 0; }

SSH_PORTS="\$( {
    [[ -r "\$SSH_PORT_FILE" ]] && awk 'NR == 1 && \$1 ~ /^[0-9]+\$/ {print \$1}' "\$SSH_PORT_FILE" 2>/dev/null || true
    if command -v sshd >/dev/null 2>&1; then
        sshd -T 2>/dev/null | awk '/^port / && \$2 ~ /^[0-9]+\$/ {print \$2}' || true
    fi
} | awk '\$1 ~ /^[0-9]+\$/ && !seen[\$1]++ {print \$1}' | paste -sd ',' - )"

PARSED="\$(awk -v ssh_csv="\$SSH_PORTS" '
    BEGIN {
        n = split(ssh_csv, sp, ",")
        for (i = 1; i <= n; i++) if (sp[i] != "") ssh[sp[i]] = 1
    }
    function is_ipv4(s) {
        return (s ~ /^([0-9]{1,3}\.){3}[0-9]{1,3}\$/)
    }
    function add_pair(kind, ip, port) {
        if (port !~ /^[0-9]+\$/) return
        port = port + 0
        if (port < 1 || port > 65535) return
        if (kind == "F" && (port in ssh)) return
        if (ip == "127.0.0.1" || ip == "localhost" || ip == "::1") return
        if (ip == "" || ip == "*" || ip == "0.0.0.0") ip = "*"
        else if (!is_ipv4(ip)) return
        key = kind "\t" ip "\t" port
        if (!seen[key]++) print key
    }
    /^[[:space:]]*#/ || NF == 0 { next }
    \$1 == "frontend" || \$1 == "backend" || \$1 == "listen" || \$1 == "global" || \$1 == "defaults" {
        section = \$1
        next
    }
    (section == "frontend" || section == "listen") && \$1 == "bind" {
        c = split(\$2, eps, ",")
        for (i = 1; i <= c; i++) {
            ep = eps[i]
            gsub(/^"|"\$/, "", ep)
            if (ep ~ /^(unix@|abns@|fd@)/) continue
            if (ep ~ /^\[/) continue
            if (ep ~ /^[0-9]+\$/) {
                add_pair("F", "*", ep)
            } else {
                p = ep; sub(/^.*:/, "", p); sub(/[^0-9].*\$/, "", p)
                h = ep; sub(/:[^:]*\$/, "", h)
                add_pair("F", h, p)
            }
        }
    }
    (section == "backend" || section == "listen") && \$1 == "server" && NF >= 3 {
        ep = \$3
        gsub(/^"|"\$/, "", ep)
        if (ep ~ /^\[/) next
        p = ep; sub(/^.*:/, "", p); sub(/[^0-9].*\$/, "", p)
        h = ep; sub(/:[^:]*\$/, "", h)
        if (is_ipv4(h)) add_pair("B", h, p)
    }
' "\$CONFIG" | LC_ALL=C sort -t \$'\t' -k1,1 -k2,2 -k3,3n)"

if [[ -z "\$PARSED" ]]; then
    clear_rules
    exit 0
fi

# Verify CT --notrack target support before modifying chains
iptables -t raw -N KTO_RAW_PRE >/dev/null 2>&1 || true
iptables -t raw -N KTO_RAW_OUT >/dev/null 2>&1 || true
iptables -t filter -N KTO_FAST_IN >/dev/null 2>&1 || true

iptables -t raw -N KTO_RAW_PROBE >/dev/null 2>&1 || true
iptables -t raw -F KTO_RAW_PROBE >/dev/null 2>&1 || true
if ! iptables -t raw -A KTO_RAW_PROBE -p tcp --dport 443 -j CT --notrack >/dev/null 2>&1; then
    iptables -t raw -F KTO_RAW_PROBE >/dev/null 2>&1 || true
    iptables -t raw -X KTO_RAW_PROBE >/dev/null 2>&1 || true
    clear_rules
    exit 0
fi
iptables -t raw -F KTO_RAW_PROBE >/dev/null 2>&1 || true
iptables -t raw -X KTO_RAW_PROBE >/dev/null 2>&1 || true

# Group ports per (kind, ip) into comma-separated chunks of at most 15 ports (iptables multiport limit)
CHUNKS="\$(awk -F '\t' '
    {
        g = \$1 "\t" \$2
        cnt[g]++
        buf[g] = (cnt[g] == 1 ? \$3 : buf[g] "," \$3)
        if (cnt[g] == 15) {
            print g "\t" buf[g]
            cnt[g] = 0
            buf[g] = ""
        }
    }
    END {
        for (g in cnt) if (cnt[g] > 0) print g "\t" buf[g]
    }
' <<< "\$PARSED" | LC_ALL=C sort)"

# 1. Populate filter KTO_FAST_IN and hook INPUT 1 FIRST
iptables -t filter -F KTO_FAST_IN
while IFS=\$'\\t' read -r kind ip chunk; do
    [[ -n "\$chunk" ]] || continue
    if [[ "\$kind" == "F" ]]; then
        if [[ "\$ip" == "*" ]]; then
            iptables -t filter -A KTO_FAST_IN -p tcp -m multiport --dports "\$chunk" -j ACCEPT
        else
            iptables -t filter -A KTO_FAST_IN -d "\$ip" -p tcp -m multiport --dports "\$chunk" -j ACCEPT
        fi
    else
        iptables -t filter -A KTO_FAST_IN -s "\$ip" -p tcp -m multiport --sports "\$chunk" -j ACCEPT
    fi
done <<< "\$CHUNKS"
if ! iptables -t filter -C INPUT -j KTO_FAST_IN >/dev/null 2>&1; then
    iptables -t filter -I INPUT 1 -j KTO_FAST_IN
fi

# 2. Populate raw NOTRACK chains and hook PREROUTING/OUTPUT
iptables -t raw -F KTO_RAW_PRE
iptables -t raw -F KTO_RAW_OUT
while IFS=\$'\\t' read -r kind ip chunk; do
    [[ -n "\$chunk" ]] || continue
    if [[ "\$kind" == "F" ]]; then
        if [[ "\$ip" == "*" ]]; then
            iptables -t raw -A KTO_RAW_PRE -p tcp -m multiport --dports "\$chunk" -j CT --notrack
            iptables -t raw -A KTO_RAW_OUT -p tcp -m multiport --sports "\$chunk" -j CT --notrack
        else
            iptables -t raw -A KTO_RAW_PRE -d "\$ip" -p tcp -m multiport --dports "\$chunk" -j CT --notrack
            iptables -t raw -A KTO_RAW_OUT -s "\$ip" -p tcp -m multiport --sports "\$chunk" -j CT --notrack
        fi
    else
        iptables -t raw -A KTO_RAW_OUT -d "\$ip" -p tcp -m multiport --dports "\$chunk" -j CT --notrack
        iptables -t raw -A KTO_RAW_PRE -s "\$ip" -p tcp -m multiport --sports "\$chunk" -j CT --notrack
    fi
done <<< "\$CHUNKS"
if ! iptables -t raw -C PREROUTING -j KTO_RAW_PRE >/dev/null 2>&1; then
    iptables -t raw -I PREROUTING 1 -j KTO_RAW_PRE
fi
if ! iptables -t raw -C OUTPUT -j KTO_RAW_OUT >/dev/null 2>&1; then
    iptables -t raw -I OUTPUT 1 -j KTO_RAW_OUT
fi
EOF
    script_updated="$ROOT_FILE_UPDATED"

    write_root_file_if_changed "$HAPROXY_FASTPATH_UNIT" <<EOF
[Unit]
Description=KTO HAProxy stateless NOTRACK fastpath
After=ufw.service network-online.target haproxy.service
Wants=network-online.target
ConditionPathExists=${HAPROXY_CONFIG_FILE}

[Service]
Type=oneshot
ExecStart=${HAPROXY_FASTPATH_SCRIPT} apply
ExecStop=${HAPROXY_FASTPATH_SCRIPT} clear
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
    unit_updated="$ROOT_FILE_UPDATED"

    if (( unit_updated == 1 )) && command_exists systemctl; then
        cmd "${SUDO[@]}" systemctl daemon-reload || true
    fi
    if command_exists systemctl; then
        cmd "${SUDO[@]}" systemctl enable "$HAPROXY_FASTPATH_SERVICE" || true
    fi
    if [[ "${KTO_HAPROXY_FASTPATH_SKIP_APPLY:-0}" != "1" ]] && "${SUDO[@]}" test -x "$HAPROXY_FASTPATH_SCRIPT" 2>/dev/null; then
        cmd "${SUDO[@]}" "$HAPROXY_FASTPATH_SCRIPT" apply || true
    fi
    (( script_updated == 1 || unit_updated == 1 )) && ok "HAProxy fastpath (NOTRACK) настроен" || true
}

opt_firewall() {
    local ssh_port="$1"
    (
        local anti_rules routes_file ports_file ufw_status_file port ufw_was_active=0 ufw_locked=0
        routes_file="$(mktemp)"
        ports_file="$(mktemp)"
        ufw_status_file="$(mktemp)"
        trap 'if (( ufw_locked == 1 )); then flock -u 8 2>/dev/null || true; exec 8>&- 2>/dev/null || true; fi; rm -f "$routes_file" "$ports_file" "$ufw_status_file"' EXIT

        anti_rules="$(antiscanner_rules_count)"
        ufw_active && ufw_was_active=1 || true

        if command_exists flock && "${SUDO[@]}" mkdir -p "$(dirname "$KTO_UFW_LOCK_FILE")" >/dev/null 2>&1; then
            if exec 8>"$KTO_UFW_LOCK_FILE" 2>/dev/null && flock -w 120 8; then
                ufw_locked=1
            fi
        fi

        if managed_ssh_changes_enabled; then
            if [[ "${KTO_UFW_RESET:-0}" == "1" ]]; then
                cmd "${SUDO[@]}" ufw --force reset
            elif [[ "$anti_rules" =~ ^[0-9]+$ && "$anti_rules" -gt 0 ]]; then
                echo "ufw reset skipped: preserving AntiScanner rules ($anti_rules)" >> "$LOG_FILE"
            else
                echo "ufw reset skipped: preserving existing rules" >> "$LOG_FILE"
            fi
            cmd "${SUDO[@]}" ufw default deny incoming
            cmd "${SUDO[@]}" ufw default allow outgoing
            ensure_global_ssh_ufw_rule "$ssh_port"
            if [[ "$ssh_port" != "22" ]]; then
                remove_ufw_allow_rules_for_port 22
                ensure_global_ssh_ufw_rule "$ssh_port"
            fi
        else
            echo "node/GCloud: UFW reset/defaults and SSH rules preserved" >> "$LOG_FILE"
        fi
        local haproxy_routes_unparsed=0
        extract_haproxy_routes "$HAPROXY_CONFIG_FILE" > "$routes_file" || true
        if "${SUDO[@]}" test -s "$HAPROXY_CONFIG_FILE" 2>/dev/null && [[ ! -s "$routes_file" ]]; then
            haproxy_routes_unparsed=1
            warn "HAProxy config ${HAPROXY_CONFIG_FILE} не распознан; дополнительные порты HAProxy в UFW оставлены без изменений."
        fi
        haproxy_listener_ports "$routes_file" > "$ports_file" || true
        "${SUDO[@]}" ufw status > "$ufw_status_file" 2>/dev/null || true
        if [[ "$MACHINE_MODE" == "whitelist" ]]; then
            if [[ -s "$ports_file" ]]; then
                while IFS= read -r port; do
                    if ! ufw_status_rule_open_to_any "${port}/tcp" < "$ufw_status_file"; then
                        cmd "${SUDO[@]}" ufw allow "${port}/tcp"
                        printf '%s/tcp ALLOW IN Anywhere\n' "$port" >> "$ufw_status_file"
                    fi
                done < "$ports_file"
            else
                if ! ufw_status_rule_open_to_any "443/tcp" < "$ufw_status_file"; then
                    cmd "${SUDO[@]}" ufw allow 443/tcp
                    printf '443/tcp ALLOW IN Anywhere\n' >> "$ufw_status_file"
                fi
            fi
        else
            if ! ufw_status_rule_open_to_any "443/tcp" < "$ufw_status_file"; then
                cmd "${SUDO[@]}" ufw allow 443/tcp
                printf '443/tcp ALLOW IN Anywhere\n' >> "$ufw_status_file"
            fi
            if [[ -s "$ports_file" ]]; then
                while IFS= read -r port; do
                    [[ "$port" == "443" ]] && continue
                    if ! ufw_status_rule_open_to_any "${port}/tcp" < "$ufw_status_file"; then
                        cmd "${SUDO[@]}" ufw allow "${port}/tcp"
                        printf '%s/tcp ALLOW IN Anywhere\n' "$port" >> "$ufw_status_file"
                    fi
                done < "$ports_file"
            fi
        fi
        if [[ "$MACHINE_MODE" == "node" ]]; then
            if ! ufw_status_rule_open_to_any "443/udp" < "$ufw_status_file"; then
                cmd "${SUDO[@]}" ufw allow 443/udp
            fi
            if [[ "${KTO_NODE_PORT_OPEN_ANY:-0}" != "1" && -n "${PANEL_IP:-}" ]]; then
                if ! ufw_status_rule_from_allowed "${NODE_PORT}/tcp" "$PANEL_IP" < "$ufw_status_file"; then
                    cmd "${SUDO[@]}" ufw allow proto tcp from "$PANEL_IP" to any port "$NODE_PORT" comment 'kto-panel'
                    printf '%s/tcp ALLOW IN %s # kto-panel\n' "$NODE_PORT" "$PANEL_IP" >> "$ufw_status_file"
                fi
                if ufw_status_rule_open_to_any "${NODE_PORT}/tcp" < "$ufw_status_file"; then
                    cmd "${SUDO[@]}" ufw --force delete allow "${NODE_PORT}/tcp" || true
                fi
            elif ! ufw_status_rule_open_to_any "${NODE_PORT}/tcp" < "$ufw_status_file"; then
                cmd "${SUDO[@]}" ufw allow "${NODE_PORT}/tcp"
            fi
        else
            cmd "${SUDO[@]}" ufw --force delete allow 443/udp || true
            if (( haproxy_routes_unparsed == 0 )) && ! grep -Fqx "$NODE_PORT" "$ports_file"; then
                cmd "${SUDO[@]}" ufw --force delete allow "${NODE_PORT}/tcp" || true
            fi
        fi
        if (( ufw_was_active == 1 )) || managed_ssh_changes_enabled; then
            opt_block_smtp "$ufw_status_file" || true
            opt_ufw_logging_off || true
        fi
        if managed_ssh_changes_enabled; then
            cmd "${SUDO[@]}" ufw --force enable
        elif (( ufw_was_active == 1 )); then
            cmd "${SUDO[@]}" ufw reload || true
        else
            warn "Режим node: UFW оставлен выключенным, SSH и firewall defaults не менялись"
        fi
        # Release UFW lock before invoking guards/helpers that may acquire it themselves.
        if (( ufw_locked == 1 )); then
            flock -u 8 2>/dev/null || true
            exec 8>&- 2>/dev/null || true
            ufw_locked=0
        fi
        if managed_ssh_changes_enabled; then
            install_ssh_firewall_guard
        fi
        ensure_haproxy_firewall_guard || return 1
        if (( ufw_was_active == 1 )) || managed_ssh_changes_enabled; then
            repair_haproxy_firewall_rules "$routes_file" || return 1
        fi
        if [[ "$MACHINE_MODE" == "whitelist" ]] && "${SUDO[@]}" test -s "$HAPROXY_CONFIG_FILE" 2>/dev/null; then
            opt_haproxy_fastpath || true
        fi
    )
}

opt_haproxy_firewall_final_check() {
    if ! managed_ssh_changes_enabled && ! ufw_active; then
        echo "node/GCloud: HAProxy UFW final check skipped because UFW is inactive" >> "$LOG_FILE"
        return 0
    fi
    ensure_haproxy_firewall_guard
    repair_haproxy_firewall_rules
}

opt_antiscanner() {
    install_antiscanner background
}

opt_fail2ban() {
    local ssh_port

    if ! managed_ssh_changes_enabled; then
        ok "node/GCloud: настройки Fail2ban для SSH оставлены без изменений"
        return 0
    fi

    ssh_port="$(detect_ssh_port)"
    apt_install_quiet fail2ban || true
    write_root_file /etc/fail2ban/jail.d/99-kto-sshd.conf <<EOF
[sshd]
enabled = true
port = ${ssh_port}
bantime = 1h
findtime = 10m
maxretry = 5
EOF
    if [[ "$MACHINE_MODE" == "whitelist" ]]; then
        write_whitelist_fail2ban_allowlist
    elif "${SUDO[@]}" test -f "$FAIL2BAN_SSH_ALLOWLIST_CONF" 2>/dev/null; then
        cmd "${SUDO[@]}" rm -f "$FAIL2BAN_SSH_ALLOWLIST_CONF"
    fi
    cmd "${SUDO[@]}" systemctl enable --now fail2ban || true
    cmd "${SUDO[@]}" systemctl restart fail2ban || true
    if [[ "$MACHINE_MODE" == "whitelist" ]]; then
        unban_whitelist_ssh_ips
    fi
}

opt_zram() {
    need_root
    local mode="${1:-strict}"
    local size rc

    if zram_active; then
        ok "ZRAM уже активен: $(zram_swap_summary)"
        return 0
    fi

    if ! command_exists zramctl || ! command_exists modprobe; then
        apt_update_quiet
        apt_install_quiet util-linux kmod
    fi
    if ! command_exists zramctl; then
        if [[ "$mode" == "optional" ]]; then
            warn "zramctl не найден, ZRAM пропущен."
        else
            fail "zramctl не найден"
        fi
        return 1
    fi
    if ! command_exists modprobe; then
        if [[ "$mode" == "optional" ]]; then
            warn "modprobe не найден, ZRAM пропущен."
        else
            fail "modprobe не найден"
        fi
        return 1
    fi
    if ! "${SUDO[@]}" modprobe zram >/dev/null 2>&1; then
        if [[ "$mode" == "optional" ]]; then
            warn "ZRAM не поддерживается ядром/провайдером, пропускаю."
        else
            fail "ZRAM не поддерживается ядром/провайдером"
        fi
        return 1
    fi

    size="$(recommended_zram_mb)"
    stage "Настраиваю ZRAM ($(format_mb "$size"))"

    write_root_file_mode 0755 "$ZRAM_SETUP_SCRIPT" <<EOF
#!/usr/bin/env bash
set -Eeuo pipefail
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

SIZE_MB="\${KTO_ZRAM_SIZE_MB:-$size}"
PREFERRED_ALGO="\${KTO_ZRAM_ALGO:-zstd}"

if awk '\$1 ~ /^\\/dev\\/zram/ {found=1} END{exit found ? 0 : 1}' /proc/swaps 2>/dev/null; then
    exit 0
fi

modprobe zram num_devices=1 2>/dev/null || modprobe zram

dev=""
for algo in "\$PREFERRED_ALGO" lz4 lzo-rle lzo; do
    if dev="\$(zramctl --find --size "\${SIZE_MB}M" --algorithm "\$algo" 2>/dev/null)"; then
        break
    fi
done

if [[ -z "\$dev" ]]; then
    dev="\$(zramctl --find --size "\${SIZE_MB}M" 2>/dev/null || true)"
fi

if [[ -z "\$dev" && -b /dev/zram0 ]]; then
    zramctl --reset /dev/zram0 2>/dev/null || true
    for algo in "\$PREFERRED_ALGO" lz4 lzo-rle lzo; do
        if dev="\$(zramctl --find --size "\${SIZE_MB}M" --algorithm "\$algo" 2>/dev/null)"; then
            break
        fi
    done
fi

[[ -n "\$dev" ]]
mkswap -f "\$dev" >/dev/null
swapon -p 100 "\$dev"
EOF

    write_root_file "/etc/systemd/system/${ZRAM_SERVICE}" <<EOF
[Unit]
Description=kto ZRAM swap
Documentation=man:zramctl(8) man:swapon(8)
After=local-fs.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${ZRAM_SETUP_SCRIPT}
ExecStop=/bin/sh -c 'for dev in /dev/zram*; do [ -b "\$dev" ] || continue; swapoff "\$dev" 2>/dev/null || true; zramctl --reset "\$dev" 2>/dev/null || true; done'

[Install]
WantedBy=multi-user.target
EOF

    cmd "${SUDO[@]}" systemctl daemon-reload
    if "${SUDO[@]}" systemctl enable --now "$ZRAM_SERVICE" >> "$LOG_FILE" 2>&1; then
        rc=0
    else
        rc=$?
        "${SUDO[@]}" systemctl disable --now "$ZRAM_SERVICE" >> "$LOG_FILE" 2>&1 || true
        "${SUDO[@]}" systemctl reset-failed "$ZRAM_SERVICE" >> "$LOG_FILE" 2>&1 || true
        if [[ "$mode" == "optional" ]]; then
            warn "ZRAM service не запустился, пропускаю."
        else
            fail "Включение ZRAM"
            tail -n 25 "$LOG_FILE" >&2 || true
        fi
        return "$rc"
    fi

    if zram_active; then
        ok "ZRAM включен: $(zram_swap_summary)"
    else
        "${SUDO[@]}" systemctl disable --now "$ZRAM_SERVICE" >> "$LOG_FILE" 2>&1 || true
        "${SUDO[@]}" systemctl reset-failed "$ZRAM_SERVICE" >> "$LOG_FILE" 2>&1 || true
        if [[ "$mode" == "optional" ]]; then
            warn "ZRAM service запустился, но swap не активен; пропускаю."
        else
            fail "ZRAM service запустился, но swap не активен"
        fi
        return 1
    fi
}

SYSTEM_CHECK_MISSING=0
SYSTEM_CHECK_WARNINGS=0
SYSTEM_CHECK_NEEDS_PREPARE=0
SYSTEM_CHECK_NEEDS_PACKAGES=0
SYSTEM_CHECK_NEEDS_KERNEL=0
SYSTEM_CHECK_NEEDS_SSH=0
SYSTEM_CHECK_NEEDS_NETWORK=0
SYSTEM_CHECK_NEEDS_FIREWALL=0
SYSTEM_CHECK_NEEDS_ANTISCANNER=0
SYSTEM_CHECK_NEEDS_FAIL2BAN=0
SYSTEM_CHECK_NEEDS_ZRAM=0
SYSTEM_CHECK_NEEDS_STORAGE=0
SYSTEM_CHECK_NEEDS_MEMORY_GUARD=0

system_check_reset() {
    SYSTEM_CHECK_MISSING=0
    SYSTEM_CHECK_WARNINGS=0
    SYSTEM_CHECK_NEEDS_PREPARE=0
    SYSTEM_CHECK_NEEDS_PACKAGES=0
    SYSTEM_CHECK_NEEDS_KERNEL=0
    SYSTEM_CHECK_NEEDS_SSH=0
    SYSTEM_CHECK_NEEDS_NETWORK=0
    SYSTEM_CHECK_NEEDS_FIREWALL=0
    SYSTEM_CHECK_NEEDS_ANTISCANNER=0
    SYSTEM_CHECK_NEEDS_FAIL2BAN=0
    SYSTEM_CHECK_NEEDS_ZRAM=0
    SYSTEM_CHECK_NEEDS_STORAGE=0
    SYSTEM_CHECK_NEEDS_MEMORY_GUARD=0
    SYSTEM_CHECK_NEEDS_TORRENT_GUARD=0
}

system_check_badge() {
    local status="$1"
    case "$status" in
        ok) echo -e "${GREEN}OK${NC}" ;;
        miss) echo -e "${RED}TODO${NC}" ;;
        warn) echo -e "${YELLOW}WARN${NC}" ;;
        skip) echo -e "${DIM}SKIP${NC}" ;;
        *) echo -e "${RED}?${NC}" ;;
    esac
}

system_check_row() {
    local status="$1"
    local name="$2"
    local value="$3"

    case "$status" in
        miss) SYSTEM_CHECK_MISSING=$(( SYSTEM_CHECK_MISSING + 1 )) ;;
        warn) SYSTEM_CHECK_WARNINGS=$(( SYSTEM_CHECK_WARNINGS + 1 )) ;;
    esac

    printf " %-22s %b %b\n" "$name" "$value" "$(system_check_badge "$status")"
}

system_check_join() {
    local out="" item
    for item in "$@"; do
        if [[ -z "$out" ]]; then
            out="$item"
        else
            out+=", ${item}"
        fi
    done
    printf '%s\n' "$out"
}

root_file_has_line() {
    local file="$1"
    local line="$2"
    "${SUDO[@]}" test -f "$file" 2>/dev/null || return 1
    "${SUDO[@]}" grep -Fqx "$line" "$file" 2>/dev/null
}

root_file_contains() {
    local file="$1"
    local pattern="$2"
    "${SUDO[@]}" test -f "$file" 2>/dev/null || return 1
    "${SUDO[@]}" grep -Eq "$pattern" "$file" 2>/dev/null
}

cpu_count() {
    local count
    count="$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)"
    [[ "$count" =~ ^[0-9]+$ && "$count" -gt 0 ]] || count=1
    echo "$count"
}

meminfo_mb() {
    local key="$1"
    awk -v key="${key}:" '$1 == key {printf "%d\n", $2 / 1024; found=1; exit} END{if (!found) print 0}' /proc/meminfo 2>/dev/null
}

memory_total_mb() {
    meminfo_mb MemTotal
}

memory_available_mb() {
    meminfo_mb MemAvailable
}

swap_total_mb() {
    meminfo_mb SwapTotal
}

format_mb() {
    local mb="$1"
    if (( mb >= 1024 )); then
        awk -v mb="$mb" 'BEGIN{printf "%.1fG", mb / 1024}'
    else
        printf '%dM' "$mb"
    fi
}

zram_active() {
    awk '$1 ~ /^\/dev\/zram/ {found=1} END{exit found ? 0 : 1}' /proc/swaps 2>/dev/null
}

zram_swap_summary() {
    local summary
    summary="$(awk '$1 ~ /^\/dev\/zram/ {printf "%s %dM ", $1, int($3 / 1024)}' /proc/swaps 2>/dev/null | xargs 2>/dev/null || true)"
    echo "${summary:-active}"
}

zram_percent() {
    local percent="${ZRAM_PERCENT:-50}"
    [[ "$percent" =~ ^[0-9]+$ && "$percent" -ge 10 && "$percent" -le 200 ]] || percent=50
    echo "$percent"
}

zram_max_mb() {
    local max_mb="${ZRAM_MAX_MB:-2048}"
    [[ "$max_mb" =~ ^[0-9]+$ && "$max_mb" -ge 128 ]] || max_mb=2048
    echo "$max_mb"
}

recommended_zram_mb() {
    local total percent max_mb size
    total="$(memory_total_mb)"
    percent="$(zram_percent)"
    max_mb="$(zram_max_mb)"
    size=$(( total * percent / 100 ))
    (( size < 128 )) && size=128
    (( size > max_mb )) && size="$max_mb"
    echo "$size"
}

zram_recommended() {
    local total swap
    total="$(memory_total_mb)"
    swap="$(swap_total_mb)"
    (( total > 0 && total <= 16384 && swap == 0 )) || return 1
    ! zram_active
}

memory_oom_count() {
    local tmp rc count
    tmp="$(mktemp)"

    if command_exists timeout && command_exists journalctl; then
        if "${SUDO[@]}" timeout 4s journalctl -k -b --no-pager -n 3000 > "$tmp" 2>/dev/null; then
            count="$(grep -Eci 'out of memory|oom-killer|killed process' "$tmp" || true)"
            rm -f "$tmp"
            echo "${count:-0}"
            return 0
        fi
        rc=$?
        echo "OOM journalctl skipped: rc=${rc}" >> "$LOG_FILE" 2>/dev/null || true
    fi

    if command_exists timeout && command_exists dmesg; then
        if "${SUDO[@]}" timeout 4s dmesg > "$tmp" 2>/dev/null; then
            count="$(tail -n 3000 "$tmp" | grep -Eci 'out of memory|oom-killer|killed process' || true)"
            rm -f "$tmp"
            echo "${count:-0}"
            return 0
        fi
        rc=$?
        echo "OOM dmesg skipped: rc=${rc}" >> "$LOG_FILE" 2>/dev/null || true
    fi

    rm -f "$tmp"
    echo "timeout"
}

root_disk_used_percent() {
    df -P / 2>/dev/null | awk 'NR == 2 {gsub(/%/, "", $5); print $5; found=1} END{if (!found) print 0}'
}

apt_cache_usage_mb() {
    "${SUDO[@]}" du -sm /var/cache/apt/archives 2>/dev/null | awk '{sum += $1} END{print sum + 0}'
}

apt_lists_usage_mb() {
    "${SUDO[@]}" du -sm /var/lib/apt/lists 2>/dev/null | awk '{sum += $1} END{print sum + 0}'
}

journald_storage_guard_configured() {
    root_file_has_line "$STORAGE_GUARD_JOURNAL_CONF" "SystemMaxUse=256M" &&
        root_file_has_line "$STORAGE_GUARD_JOURNAL_CONF" "SystemKeepFree=512M" &&
        root_file_has_line "$STORAGE_GUARD_JOURNAL_CONF" "RuntimeMaxUse=64M" &&
        root_file_has_line "$STORAGE_GUARD_JOURNAL_CONF" "RuntimeKeepFree=128M" &&
        root_file_has_line "$STORAGE_GUARD_JOURNAL_CONF" "MaxRetentionSec=7day"
}

kto_logrotate_configured() {
    root_file_contains "$KTO_LOGROTATE_CONF" 'size[[:space:]]+10M' &&
        root_file_contains "$KTO_LOGROTATE_CONF" 'rotate[[:space:]]+5' &&
        root_file_contains "$KTO_LOGROTATE_CONF" 'copytruncate' &&
        root_file_contains "$KTO_LOGROTATE_CONF" 'antiscanner'
}

docker_log_rotation_configured() {
    root_file_contains "$DOCKER_DAEMON_JSON" '"log-driver"[[:space:]]*:[[:space:]]*"json-file"' &&
        root_file_contains "$DOCKER_DAEMON_JSON" '"max-size"[[:space:]]*:' &&
        root_file_contains "$DOCKER_DAEMON_JSON" '"max-file"[[:space:]]*:'
}

memory_guard_configured() {
    root_file_has_line "$MEMORY_GUARD_SYSCTL_CONF" "vm.vfs_cache_pressure = 150" &&
        root_file_has_line "$MEMORY_GUARD_SYSCTL_CONF" "vm.dirty_background_ratio = 5" &&
        root_file_has_line "$MEMORY_GUARD_SYSCTL_CONF" "vm.dirty_ratio = 20" &&
        root_file_has_line "$MEMORY_GUARD_SYSCTL_CONF" "vm.page-cluster = 0"
}

haproxy_config_listener_ports() {
    local config="${1:-$HAPROXY_CONFIG_FILE}"
    "${SUDO[@]}" test -s "$config" 2>/dev/null || return 0
    "${SUDO[@]}" awk '
        function emit_listener(endpoint, port, host) {
            gsub(/^"|"$/, "", endpoint)
            if (endpoint ~ /^(unix@|abns@|fd@)/) return
            if (endpoint ~ /^[0-9]+$/) {
                port = endpoint
                host = "*"
            } else {
                port = endpoint
                sub(/^.*:/, "", port)
                sub(/[^0-9].*$/, "", port)
                host = endpoint
                sub(/:[^:]*$/, "", host)
                gsub(/^\[/, "", host)
                gsub(/\]$/, "", host)
            }
            if (host == "localhost" || host == "127.0.0.1" || host == "::1") return
            if (port ~ /^[0-9]+$/ && port + 0 >= 1 && port + 0 <= 65535) print port + 0
        }
        $1 == "frontend" { section = "frontend"; next }
        $1 == "global" || $1 == "defaults" || $1 == "backend" || $1 == "listen" {
            section = $1
            next
        }
        section == "frontend" && $1 == "bind" {
            count = split($2, endpoints, ",")
            for (i = 1; i <= count; i++) emit_listener(endpoints[i])
        }
    ' "$config" 2>/dev/null | LC_ALL=C sort -nu
}

haproxy_listener_ports() {
    local routes_file="${1:-}" config="${2:-$HAPROXY_CONFIG_FILE}"
    {
        if [[ -n "$routes_file" && -s "$routes_file" ]]; then
            awk -F '\t' '$1 ~ /^[0-9]+$/ && $1 + 0 >= 1 && $1 + 0 <= 65535 { print $1 + 0 }' "$routes_file"
        fi
        haproxy_config_listener_ports "$config" || true
    } | awk '/^[0-9]+$/ && !seen[$1]++ { print $1 }' | LC_ALL=C sort -n
}

ufw_status_rule_open_to_any() {
    local rule="$1"
    awk -v rule="$rule" '
        $0 !~ /\(v6\)/ && $1 == rule {
            for (i = 2; i <= NF; i++) {
                if ($i != "ALLOW") continue
                if ($(i + 1) == "OUT" || $(i + 1) == "FWD") continue
                source_field = i + 1
                if ($source_field == "IN") source_field++
                if ($source_field == "Anywhere") found = 1
            }
        }
        END { exit found ? 0 : 1 }
    '
}

ufw_active() {
    command_exists ufw && "${SUDO[@]}" ufw status 2>/dev/null |
        awk '$1 == "Status:" && $2 == "active" { active=1 } END { exit active ? 0 : 1 }'
}

ufw_rule_allowed() {
    local rule="$1"
    command_exists ufw || return 1
    "${SUDO[@]}" ufw status 2>/dev/null \
        | awk -v rule="$rule" '
            $0 !~ /\(v6\)/ && $1 == rule {
                for (i = 2; i <= NF; i++) {
                    if ($i == "ALLOW" && $(i + 1) != "OUT" && $(i + 1) != "FWD") found = 1
                }
            }
            END { exit found ? 0 : 1 }
        '
}

ufw_rule_open_to_any() {
    local rule="$1"
    command_exists ufw || return 1
    "${SUDO[@]}" ufw status 2>/dev/null | ufw_status_rule_open_to_any "$rule"
}

repair_haproxy_firewall_rules() {
    local routes_file="${1:-}" ports_file status_file port added=0 failed=0 status_failed=0

    ports_file="$(mktemp)"
    status_file="$(mktemp)"
    haproxy_listener_ports "$routes_file" > "$ports_file"
    if [[ ! -s "$ports_file" ]]; then
        rm -f "$ports_file" "$status_file"
        return 0
    fi
    if ! command_exists ufw ||
        ! "${SUDO[@]}" ufw status > "$status_file" 2>/dev/null ||
        ! awk '$1 == "Status:" && $2 == "active" { active=1 } END { exit active ? 0 : 1 }' "$status_file"; then
        rm -f "$ports_file" "$status_file"
        fail "HAProxy listener-ы найдены, но UFW не активен"
        return 1
    fi

    while IFS= read -r port; do
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        if ufw_status_rule_open_to_any "${port}/tcp" < "$status_file"; then
            continue
        fi
        if cmd "${SUDO[@]}" ufw allow "${port}/tcp" comment 'kto-haproxy'; then
            added=$(( added + 1 ))
        elif cmd "${SUDO[@]}" ufw allow "${port}/tcp"; then
            added=$(( added + 1 ))
        fi
    done < "$ports_file"

    if ! "${SUDO[@]}" ufw status > "$status_file" 2>/dev/null; then
        failed=1
        status_failed=1
    else
        while IFS= read -r port; do
            [[ "$port" =~ ^[0-9]+$ ]] || continue
            if ! ufw_status_rule_open_to_any "${port}/tcp" < "$status_file"; then
                fail "UFW не создал глобальное IPv4-правило для HAProxy ${port}/tcp"
                failed=$(( failed + 1 ))
            fi
        done < "$ports_file"
    fi
    rm -f "$ports_file" "$status_file"

    if (( failed == 0 && added > 0 )); then
        ok "Восстановлено HAProxy IPv4-правил: ${added}"
    elif (( status_failed == 1 )); then
        fail "Не удалось повторно прочитать HAProxy IPv4-правила UFW"
    elif (( failed > 0 && added > 0 )); then
        warn "UFW восстановил не все HAProxy IPv4-правила: ${added}"
    fi
    (( failed == 0 ))
}

ensure_haproxy_firewall_guard() {
    local listener_ports manager_current=0 unit_current=0
    listener_ports="$(haproxy_config_listener_ports "$HAPROXY_CONFIG_FILE")"
    [[ -n "$listener_ports" ]] || return 0

    if "${SUDO[@]}" test -x "$HAPROXY_FIREWALL_MANAGER" 2>/dev/null &&
        "${SUDO[@]}" grep -Fqx 'KTO_HAPROXY_FIREWALL_BUILD="v371"' "$HAPROXY_FIREWALL_MANAGER" 2>/dev/null; then
        manager_current=1
    fi
    if "${SUDO[@]}" test -s "$HAPROXY_FIREWALL_UNIT" 2>/dev/null &&
        "${SUDO[@]}" grep -Fq "ExecStart=${HAPROXY_FIREWALL_MANAGER}" "$HAPROXY_FIREWALL_UNIT" 2>/dev/null; then
        unit_current=1
    fi

    if (( manager_current == 0 )); then
        write_root_file "$HAPROXY_FIREWALL_MANAGER" <<'EOF'
#!/usr/bin/env bash
set -Eeuo pipefail

KTO_HAPROXY_FIREWALL_BUILD="v371"
CONFIG="${KTO_HAPROXY_CONFIG:-/etc/haproxy/haproxy.cfg}"

command -v ufw >/dev/null 2>&1 || exit 0
[[ -s "$CONFIG" ]] || exit 0
STATUS_FILE="$(mktemp)"
PORTS_FILE="$(mktemp)"
cleanup() { rm -f "$STATUS_FILE" "$PORTS_FILE"; }
trap cleanup EXIT
ufw status > "$STATUS_FILE" 2>/dev/null || exit 0
awk '$1 == "Status:" && $2 == "active" { active=1 } END { exit active ? 0 : 1 }' "$STATUS_FILE" || exit 0

listener_ports() {
    awk '
        function emit_listener(endpoint, port, host) {
            gsub(/^"|"$/, "", endpoint)
            if (endpoint ~ /^(unix@|abns@|fd@)/) return
            if (endpoint ~ /^[0-9]+$/) {
                port = endpoint
                host = "*"
            } else {
                port = endpoint
                sub(/^.*:/, "", port)
                sub(/[^0-9].*$/, "", port)
                host = endpoint
                sub(/:[^:]*$/, "", host)
                gsub(/^\[/, "", host)
                gsub(/\]$/, "", host)
            }
            if (host == "localhost" || host == "127.0.0.1" || host == "::1") return
            if (port ~ /^[0-9]+$/ && port + 0 >= 1 && port + 0 <= 65535) print port + 0
        }
        $1 == "frontend" { section = "frontend"; next }
        $1 == "global" || $1 == "defaults" || $1 == "backend" || $1 == "listen" {
            section = $1
            next
        }
        section == "frontend" && $1 == "bind" {
            count = split($2, endpoints, ",")
            for (i = 1; i <= count; i++) emit_listener(endpoints[i])
        }
    ' "$CONFIG" | LC_ALL=C sort -nu
}

rule_open_to_any() {
    local rule="$1" status_file="$2"
    awk -v rule="$rule" '
        $0 !~ /\(v6\)/ && $1 == rule {
            for (i = 2; i <= NF; i++) {
                if ($i != "ALLOW") continue
                if ($(i + 1) == "OUT" || $(i + 1) == "FWD") continue
                source_field = i + 1
                if ($source_field == "IN") source_field++
                if ($source_field == "Anywhere") found = 1
            }
        }
        END { exit found ? 0 : 1 }
    ' "$status_file"
}

failed=0
restored=0
listener_ports > "$PORTS_FILE"
while IFS= read -r port; do
    [[ "$port" =~ ^[0-9]+$ ]] || continue
    rule_open_to_any "${port}/tcp" "$STATUS_FILE" && continue
    if ufw allow "${port}/tcp" comment 'kto-haproxy' >/dev/null 2>&1 ||
        ufw allow "${port}/tcp" >/dev/null 2>&1; then
        restored=$(( restored + 1 ))
    fi
done < "$PORTS_FILE"

if ! ufw status > "$STATUS_FILE" 2>/dev/null; then
    echo "kto-haproxy-firewall: failed to read UFW status after repair" >&2
    failed=1
else
    while IFS= read -r port; do
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        if rule_open_to_any "${port}/tcp" "$STATUS_FILE"; then
            continue
        fi
        echo "kto-haproxy-firewall: failed to restore IPv4 ${port}/tcp" >&2
        failed=$(( failed + 1 ))
    done < "$PORTS_FILE"
fi

(( restored == 0 )) || echo "kto-haproxy-firewall: restored ${restored} rule(s)"
(( failed == 0 ))
EOF
        cmd "${SUDO[@]}" chmod 0755 "$HAPROXY_FIREWALL_MANAGER"
    fi

    if (( unit_current == 0 )); then
        write_root_file "$HAPROXY_FIREWALL_UNIT" <<EOF
[Unit]
Description=Restore IPv4 UFW rules for HAProxy listeners
After=network-online.target ufw.service haproxy.service antiscanner-update.service
Wants=network-online.target
ConditionPathExists=${HAPROXY_CONFIG_FILE}

[Service]
Type=oneshot
ExecStart=${HAPROXY_FIREWALL_MANAGER}

[Install]
WantedBy=multi-user.target
EOF
        cmd "${SUDO[@]}" systemctl daemon-reload
    fi
    "${SUDO[@]}" systemctl is-enabled --quiet "$HAPROXY_FIREWALL_SERVICE" 2>/dev/null ||
        cmd "${SUDO[@]}" systemctl enable "$HAPROXY_FIREWALL_SERVICE"
}

install_haproxy_guard() {
    local manager_updated=0 unit_updated=0 timer_updated=0 sysctl_updated=0

    "${SUDO[@]}" rm -f "$HAPROXY_GUARD_DISABLED_FILE"
    install_asset_file scripts/kto-haproxy-guard.sh "$HAPROXY_GUARD_MANAGER" 0755 || return 1
    manager_updated=1

    if write_root_file_if_changed "$HAPROXY_AVAILABILITY_SYSCTL_CONF" <<'EOF'
# Keep unrelated HAProxy routes online while a configured floating/additional IP is temporarily absent.
net.ipv4.ip_nonlocal_bind = 1
EOF
    then
        sysctl_updated="$ROOT_FILE_UPDATED"
    else
        fail "Не удалось записать HAProxy availability sysctl"
        return 1
    fi

    if write_root_file_if_changed "$HAPROXY_GUARD_UNIT" <<EOF
[Unit]
Description=KTO HAProxy safe self-healing guard
Wants=network-online.target
After=network-online.target
ConditionPathExists=${HAPROXY_CONFIG_FILE}

[Service]
Type=oneshot
ExecStart=${HAPROXY_GUARD_MANAGER} repair
TimeoutStartSec=75
Nice=10
UMask=0077
EOF
    then
        unit_updated="$ROOT_FILE_UPDATED"
    else
        fail "Не удалось записать HAProxy guard service"
        return 1
    fi

    if write_root_file_if_changed "$HAPROXY_GUARD_TIMER_UNIT" <<EOF
[Unit]
Description=Periodic KTO HAProxy health and recovery check

[Timer]
OnBootSec=20s
OnUnitActiveSec=30s
AccuracySec=5s
RandomizedDelaySec=3s
Unit=${HAPROXY_GUARD_SERVICE}
Persistent=true

[Install]
WantedBy=timers.target
EOF
    then
        timer_updated="$ROOT_FILE_UPDATED"
    else
        fail "Не удалось записать HAProxy guard timer"
        return 1
    fi

    if (( manager_updated == 1 || unit_updated == 1 || timer_updated == 1 )); then
        if ! run_systemctl_bounded 20 daemon-reload >> "$LOG_FILE" 2>&1; then
            fail "Не удалось обновить systemd для HAProxy guard"
            return 1
        fi
    fi
    if (( sysctl_updated == 1 )) ||
        [[ "$(sysctl -n net.ipv4.ip_nonlocal_bind 2>/dev/null || true)" != "1" ]]; then
        if ! "${SUDO[@]}" sysctl -w net.ipv4.ip_nonlocal_bind=1 >> "$LOG_FILE" 2>&1; then
            fail "Не удалось включить HAProxy non-local bind"
            return 1
        fi
    fi
    if ! run_systemctl_bounded 20 enable --now "$HAPROXY_GUARD_TIMER" >> "$LOG_FILE" 2>&1; then
        fail "Не удалось включить HAProxy guard timer"
        return 1
    fi
    run_bounded_command 25 "${SUDO[@]}" "$HAPROXY_GUARD_MANAGER" repair >> "$LOG_FILE" 2>&1 || true
    ok "HAProxy автолечение включено: проверка каждые 30 секунд"
}

ensure_haproxy_guard() {
    local current=1
    if "${SUDO[@]}" test -e "$HAPROXY_GUARD_DISABLED_FILE" 2>/dev/null; then
        return 0
    fi
    if ! "${SUDO[@]}" test -x "$HAPROXY_GUARD_MANAGER" 2>/dev/null ||
        ! "${SUDO[@]}" grep -Fqx "HAPROXY_GUARD_BUILD=\"${SCRIPT_BUILD}\"" "$HAPROXY_GUARD_MANAGER" 2>/dev/null; then
        current=0
    fi
    if ! "${SUDO[@]}" test -s "$HAPROXY_GUARD_UNIT" 2>/dev/null ||
        ! "${SUDO[@]}" grep -Fqx "ExecStart=${HAPROXY_GUARD_MANAGER} repair" "$HAPROXY_GUARD_UNIT" 2>/dev/null; then
        current=0
    fi
    if ! "${SUDO[@]}" test -s "$HAPROXY_GUARD_TIMER_UNIT" 2>/dev/null ||
        ! "${SUDO[@]}" grep -Fqx 'OnUnitActiveSec=30s' "$HAPROXY_GUARD_TIMER_UNIT" 2>/dev/null; then
        current=0
    fi
    if ! root_file_has_line "$HAPROXY_AVAILABILITY_SYSCTL_CONF" 'net.ipv4.ip_nonlocal_bind = 1'; then
        current=0
    fi
    if (( current == 0 )); then
        install_haproxy_guard
        return
    fi

    if [[ "$(sysctl -n net.ipv4.ip_nonlocal_bind 2>/dev/null || true)" != "1" ]]; then
        "${SUDO[@]}" sysctl -w net.ipv4.ip_nonlocal_bind=1 >> "$LOG_FILE" 2>&1 || return 1
    fi
    if ! run_systemctl_bounded 5 is-enabled --quiet "$HAPROXY_GUARD_TIMER" >/dev/null 2>&1 ||
        ! run_systemctl_bounded 5 is-active --quiet "$HAPROXY_GUARD_TIMER" >/dev/null 2>&1; then
        run_systemctl_bounded 20 enable --now "$HAPROXY_GUARD_TIMER" >> "$LOG_FILE" 2>&1 || return 1
    fi
}

show_haproxy_guard_status() {
    header
    require_haproxy_mode
    need_root
    if ! "${SUDO[@]}" test -x "$HAPROXY_GUARD_MANAGER" 2>/dev/null; then
        warn "HAProxy автолечение ещё не установлено"
        return 1
    fi
    if "${SUDO[@]}" test -e "$HAPROXY_GUARD_DISABLED_FILE" 2>/dev/null; then
        warn "Фоновая проверка отключена вручную"
    fi
    run_bounded_command 25 "${SUDO[@]}" "$HAPROXY_GUARD_MANAGER" status
}

repair_haproxy_with_guard() {
    header
    require_haproxy_mode
    need_root
    ensure_haproxy_guard || return 1
    run_bounded_command 75 "${SUDO[@]}" "$HAPROXY_GUARD_MANAGER" repair
    run_bounded_command 25 "${SUDO[@]}" "$HAPROXY_GUARD_MANAGER" status
}

disable_haproxy_guard() {
    header
    require_haproxy_mode
    need_root
    run_systemctl_bounded 20 disable --now "$HAPROXY_GUARD_TIMER" >> "$LOG_FILE" 2>&1 || true
    write_root_file "$HAPROXY_GUARD_DISABLED_FILE" <<'EOF'
# Background HAProxy self-healing was disabled from the kto menu.
EOF
    ok "HAProxy guard timer выключен"
    warn "net.ipv4.ip_nonlocal_bind оставлен включённым, чтобы отсутствующий IP не уронил остальные маршруты."
}

haproxy_guard_menu() {
    local header_text="" cursor=0

    while true; do
        if "${SUDO[@]}" test -x "$HAPROXY_GUARD_MANAGER" 2>/dev/null; then
            header_text="$(run_bounded_command 25 "${SUDO[@]}" "$HAPROXY_GUARD_MANAGER" status || true)"
        else
            header_text="Статус: не установлено"
        fi
        header_text+=$'\n'

        MENU_LABELS=(
            "Включить или обновить автолечение"
            "Проверить и починить сейчас"
            "Только проверить состояние"
            "Выключить фоновую проверку"
        )
        MENU_ACTIONS=("install" "repair" "status" "disable")
        menu_select "АВТОЛЕЧЕНИЕ HAPROXY" "Назад" "$header_text" "$cursor"
        cursor="$MENU_SELECTED_INDEX"

        case "$MENU_SELECTED_ACTION" in
            install) install_haproxy_guard || true; menu_pause ;;
            repair) repair_haproxy_with_guard || true; menu_pause ;;
            status) show_haproxy_guard_status || true; menu_pause ;;
            disable) disable_haproxy_guard || true; menu_pause ;;
            __back__|__eof__) return 0 ;;
            *)
                fail "Неверный выбор"
                if ! menu_is_interactive; then
                    return 1
                fi
                ;;
        esac
    done
}

ufw_rule_from_allowed() {
    local rule="$1"
    local ip="$2"
    command_exists ufw || return 1
    "${SUDO[@]}" ufw status 2>/dev/null \
        | awk -v rule="$rule" -v ip="$ip" '
            $0 !~ /\(v6\)/ && $1 == rule {
                for (i = 2; i <= NF; i++) {
                    if ($i != "ALLOW") continue
                    if ($(i + 1) == "OUT" || $(i + 1) == "FWD") continue
                    source_field = i + 1
                    if ($source_field == "IN") source_field++
                    if ($source_field == ip) found = 1
                }
            }
            END { exit found ? 0 : 1 }
        '
}

system_check_prepare_state() {
    local issues=() dpkg_audit

    if package_installed snapd && [[ "${KTO_PURGE_SNAPD:-0}" == "1" ]]; then
        issues+=("snapd установлен")
    fi
    if "${SUDO[@]}" test -e /etc/apt/sources.list.d/ookla_speedtest-cli.list 2>/dev/null; then
        issues+=("старый Ookla apt source")
    fi
    if command_exists dpkg; then
        dpkg_audit="$(dpkg --audit 2>/dev/null || true)"
        if [[ -n "$dpkg_audit" ]]; then
            issues+=("dpkg требует configure")
        fi
    fi

    if (( ${#issues[@]} == 0 )); then
        system_check_row ok "prepare" "очистка не требуется"
    else
        SYSTEM_CHECK_NEEDS_PREPARE=1
        system_check_row miss "prepare" "$(system_check_join "${issues[@]}")"
    fi
}

system_check_packages() {
    local packages=() missing=() pkg
    mapfile -t packages < <(optimization_packages)
    for pkg in "${packages[@]}"; do
        if ! package_installed "$pkg"; then
            missing+=("$pkg")
        fi
    done

    if (( ${#missing[@]} == 0 )); then
        system_check_row ok "packages" "базовый набор установлен"
    else
        SYSTEM_CHECK_NEEDS_PACKAGES=1
        system_check_row miss "packages" "нет: $(system_check_join "${missing[@]}")"
    fi
}

system_check_kernel() {
    local kernel
    kernel="$(uname -r)"

    if google_cloud_detected; then
        SYSTEM_CHECK_NEEDS_KERNEL=0
        if xanmod_boot_changes_present; then
            system_check_row warn "GCloud kernel" "найден XanMod/GRUB override; нужна ручная проверка до reboot"
        else
            system_check_row ok "GCloud kernel" "$kernel; автоматическая замена ядра отключена"
        fi
        return 0
    fi
    if [[ "$(uname -m)" != "x86_64" ]] || ! grep -qi '^ID=ubuntu' /etc/os-release 2>/dev/null; then
        system_check_row skip "xanmod x64v3" "не Ubuntu amd64"
        return 0
    fi
    if ! xanmod_x64v3_supported; then
        system_check_row warn "xanmod x64v3" "CPU не поддерживает x86-64-v3; kernel не меняю"
        return 0
    fi
    if secure_boot_enabled; then
        system_check_row warn "xanmod x64v3" "Secure Boot включён; установка заблокирована"
        return 0
    fi

    if xanmod_installed; then
        if [[ "$kernel" == *xanmod* ]]; then
            system_check_row ok "xanmod x64v3" "$kernel"
        else
            system_check_row warn "xanmod x64v3" "установлен $(xanmod_latest_version), текущее ядро: $kernel; нужен reboot"
        fi
        return 0
    fi

    SYSTEM_CHECK_NEEDS_KERNEL=1
    if xanmod_source_configured; then
        system_check_row miss "xanmod x64v3" "repo есть, kernel не установлен"
    else
        system_check_row miss "xanmod x64v3" "официальный repo и kernel не установлены"
    fi
}

system_check_ssh_root_access() {
    local port effective service

    if ! managed_ssh_changes_enabled; then
        system_check_row skip "ssh" "node/GCloud: порт, ключи и параметры входа сохраняются"
        return 0
    fi

    port="$(detect_ssh_port)"
    if "${SUDO[@]}" test -f "${KTO_SSH_PASSWORD_MODE_FILE:-/etc/kto-ssh-password.enabled}"; then
        effective="$("${SUDO[@]}" sshd -T -C user=root,host=localhost,addr=127.0.0.1 2>/dev/null || true)"
        service="$(ssh_service_name 2>/dev/null || true)"
        if [[ -n "$service" ]] && run_systemctl_bounded 3 is-active --quiet "$service" &&
            ssh_port_is_listening "$port" && grep -Fqx 'permitrootlogin yes' <<< "$effective" &&
            grep -Fqx 'passwordauthentication yes' <<< "$effective" &&
            grep -Fqx 'pubkeyauthentication yes' <<< "$effective" &&
            grep -Fqx 'authenticationmethods any' <<< "$effective"; then
            system_check_row ok "ssh root" "пароль + ключ, ${port}/tcp; настройки сохраняются"
        else
            system_check_row warn "ssh root" "выбран пароль + ключ, но настройки отличаются; запусти ssh-password"
        fi
        return 0
    fi
    if ssh_root_access_configured; then
        system_check_row ok "ssh root" "key-only, ${port}/tcp открыт для всех"
    elif ! root_public_key_available; then
        system_check_row warn "ssh root" "нет public key; текущий SSH не будет изменён"
    else
        SYSTEM_CHECK_NEEDS_SSH=1
        system_check_row miss "ssh root" "нужен стабильный случайный порт и root key-only"
    fi
}

system_check_memory() {
    local total available swap zram_size oom_count swappiness
    total="$(memory_total_mb)"
    available="$(memory_available_mb)"
    swap="$(swap_total_mb)"
    zram_size="$(recommended_zram_mb)"

    if (( total > 0 )); then
        system_check_row ok "RAM" "$(format_mb "$available") available / $(format_mb "$total") total"
    else
        system_check_row warn "RAM" "не смог прочитать /proc/meminfo"
    fi

    if zram_active; then
        system_check_row ok "zram" "$(zram_swap_summary)"
    elif (( swap > 0 )); then
        system_check_row ok "swap" "$(format_mb "$swap") active"
    elif zram_recommended; then
        SYSTEM_CHECK_NEEDS_ZRAM=1
        system_check_row warn "swap/zram" "нет; рекомендую ZRAM $(format_mb "$zram_size")"
    else
        system_check_row skip "swap/zram" "нет; RAM $(format_mb "$total"), опционально"
    fi

    oom_count="$(memory_oom_count)"
    if [[ "$oom_count" =~ ^[0-9]+$ && "$oom_count" -gt 0 ]]; then
        system_check_row warn "OOM" "${oom_count} events в текущей загрузке"
    elif [[ "$oom_count" =~ ^[0-9]+$ ]]; then
        system_check_row ok "OOM" "не найдено в последних kernel logs"
    else
        system_check_row skip "OOM" "проверка пропущена (${oom_count})"
    fi

    swappiness="$(sysctl -n vm.swappiness 2>/dev/null || echo "-")"
    if memory_guard_configured; then
        system_check_row ok "memory guard" "swappiness=${swappiness}"
    else
        SYSTEM_CHECK_NEEDS_MEMORY_GUARD=1
        system_check_row miss "memory guard" "нет $MEMORY_GUARD_SYSCTL_CONF"
    fi

    if [[ "$MACHINE_MODE" == "node" ]] && "${SUDO[@]}" test -s "${REMNA_DIR}/docker-compose.yml" 2>/dev/null; then
        if "${SUDO[@]}" grep -q 'GOMEMLIMIT' "${REMNA_DIR}/docker-compose.yml" 2>/dev/null; then
            system_check_row ok "remnanode GOMEMLIMIT" "задан в docker-compose.yml"
        else
            SYSTEM_CHECK_NEEDS_MEMORY_GUARD=1
            system_check_row miss "remnanode GOMEMLIMIT" "нет в docker-compose.yml (рекомендую $(recommended_gomemlimit))"
        fi
    fi
}

system_check_storage() {
    local used cache lists
    used="$(root_disk_used_percent)"
    cache="$(apt_cache_usage_mb)"
    lists="$(apt_lists_usage_mb)"

    if [[ "$used" =~ ^[0-9]+$ && "$used" -ge 95 ]]; then
        SYSTEM_CHECK_NEEDS_STORAGE=1
        system_check_row miss "root disk" "${used}% used, критично: автоочистка + ручной аудит"
    elif [[ "$used" =~ ^[0-9]+$ && "$used" -ge 90 ]]; then
        system_check_row warn "root disk" "${used}% used, мало места; запусти очистку/аудит"
    elif [[ "$used" =~ ^[0-9]+$ && "$used" -ge 80 ]]; then
        system_check_row warn "root disk" "${used}% used"
    elif [[ "$used" =~ ^[0-9]+$ ]]; then
        system_check_row ok "root disk" "${used}% used"
    else
        system_check_row warn "root disk" "не смог прочитать df"
    fi

    if [[ "$cache" =~ ^[0-9]+$ && "$cache" -ge 512 ]]; then
        SYSTEM_CHECK_NEEDS_STORAGE=1
        system_check_row miss "apt archives" "$(format_mb "$cache"), можно чистить"
    elif [[ "$cache" =~ ^[0-9]+$ && "$cache" -ge 128 ]]; then
        system_check_row warn "apt archives" "$(format_mb "$cache"), не критично"
    else
        system_check_row ok "apt archives" "$(format_mb "${cache:-0}")"
    fi

    if [[ "$lists" =~ ^[0-9]+$ && "$lists" -ge 512 ]]; then
        system_check_row skip "apt lists" "$(format_mb "$lists"), индекс пакетов после apt update"
    elif [[ "$lists" =~ ^[0-9]+$ ]]; then
        system_check_row ok "apt lists" "$(format_mb "$lists")"
    else
        system_check_row skip "apt lists" "не смог прочитать"
    fi

    if journald_storage_guard_configured; then
        system_check_row ok "journald" "limit 256M / 7d"
    else
        SYSTEM_CHECK_NEEDS_STORAGE=1
        system_check_row miss "journald" "лимит логов не настроен"
    fi

    if kto_logrotate_configured; then
        system_check_row ok "kto logrotate" "size 10M, rotate 5"
    else
        SYSTEM_CHECK_NEEDS_STORAGE=1
        system_check_row miss "kto logrotate" "нет ротации $LOG_FILE"
    fi

    if command_exists docker; then
        if docker_log_rotation_configured; then
            system_check_row ok "docker logs" "json-file max-size/max-file"
        else
            SYSTEM_CHECK_NEEDS_STORAGE=1
            system_check_row miss "docker logs" "нет log rotation"
        fi
    else
        system_check_row skip "docker logs" "docker не установлен"
    fi

    local caddyfile="${KTO_SELFSTEAL_CADDYFILE:-/opt/caddy/Caddyfile}"
    if "${SUDO[@]}" test -s "$caddyfile" 2>/dev/null; then
        if { "${SUDO[@]}" grep -Fq '# kto-selfsteal-timeouts-v1' "$caddyfile" 2>/dev/null ||
                "${SUDO[@]}" grep -Eq '^[[:space:]]*timeouts[[:space:]]*\{' "$caddyfile" 2>/dev/null; } &&
            ! "${SUDO[@]}" grep -Eq '^[[:space:]]*encode[[:space:]]+gzip([[:space:]]|$)' "$caddyfile" 2>/dev/null; then
            system_check_row ok "selfsteal caddy" "timeouts ok, gzip off"
        else
            SYSTEM_CHECK_NEEDS_STORAGE=1
            system_check_row miss "selfsteal caddy" "нужны timeouts / отключить encode gzip"
        fi
    fi
}

system_check_network_limits() {
    local cc qdisc limits_ok=1 sysctl_file_ok=1 service_issues=() cpus
    local ct_count ct_max ct_percent ct_target ct_buckets ct_config_ok=1
    cc="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo "-")"
    qdisc="$(sysctl -n net.core.default_qdisc 2>/dev/null || echo "-")"

    if google_cloud_detected; then
        system_check_row skip "hostname" "GCloud: cloud-init / guest agent управляет hostname"
    elif hostname_hosts_configured; then
        system_check_row ok "hostname" "$(hostname 2>/dev/null || echo "-")"
    else
        SYSTEM_CHECK_NEEDS_NETWORK=1
        system_check_row miss "hostname" "нет записи в /etc/hosts"
    fi

    if google_cloud_detected; then
        system_check_row skip "dns guard" "GCloud: DNS провайдера не заменяется публичным"
    elif dns_guard_configured; then
        if systemd_resolved_available && resolved_dns_guard_configured && resolv_conf_uses_resolved; then
            system_check_row ok "dns guard" "forced через systemd-resolved"
        elif static_resolv_conf_configured; then
            system_check_row ok "dns guard" "static /etc/resolv.conf"
        else
            system_check_row ok "dns guard" "настроен"
        fi
    elif dns_resolution_ok; then
        system_check_row ok "dns guard" "системный DNS работает, сохраняю"
    else
        SYSTEM_CHECK_NEEDS_NETWORK=1
        system_check_row miss "dns guard" "DNS не работает, нужен fallback"
    fi

    if dns_resolution_ok; then
        system_check_row ok "dns resolve" "api.telegram.org/raw.githubusercontent.com"
    elif google_cloud_detected; then
        system_check_row warn "dns resolve" "проверь DNS/DHCP/VPC; автоматическая подмена DNS отключена"
    else
        SYSTEM_CHECK_NEEDS_NETWORK=1
        system_check_row miss "dns resolve" "внешние домены не резолвятся"
    fi

    if google_cloud_detected; then
        system_check_row skip "ipv6" "GCloud: сохраняю сетевые настройки провайдера"
    elif [[ "$MACHINE_MODE" == "whitelist" ]]; then
        if whitelist_ipv6_disabled; then
            system_check_row ok "ipv6" "disabled для whitelist"
        else
            SYSTEM_CHECK_NEEDS_NETWORK=1
            system_check_row miss "ipv6" "на whitelist должен быть выключен"
        fi
    elif "${SUDO[@]}" test -f "$IPV6_WHITELIST_SYSCTL_CONF" 2>/dev/null; then
        SYSTEM_CHECK_NEEDS_NETWORK=1
        system_check_row miss "ipv6" "найден whitelist-disable, уберу"
    else
        system_check_row skip "ipv6" "node: не отключаю"
    fi

    if [[ "$cc" == "bbr" && "$qdisc" == "fq" ]]; then
        system_check_row ok "BBR + FQ" "${cc} + ${qdisc}"
    else
        SYSTEM_CHECK_NEEDS_NETWORK=1
        system_check_row miss "BBR + FQ" "${cc} + ${qdisc}"
    fi

    ct_count="$(sysctl -n net.netfilter.nf_conntrack_count 2>/dev/null || true)"
    ct_max="$(sysctl -n net.netfilter.nf_conntrack_max 2>/dev/null || true)"
    if [[ "$ct_count" =~ ^[0-9]+$ && "$ct_max" =~ ^[0-9]+$ && "$ct_max" -gt 0 ]]; then
        ct_percent=$(( ct_count * 100 / ct_max ))
        if (( ct_count >= ct_max || ct_percent >= 95 )); then
            SYSTEM_CHECK_NEEDS_NETWORK=1
            system_check_row miss "conntrack" "${ct_count}/${ct_max} (${ct_percent}%), пакеты теряются"
        elif (( ct_percent >= 75 )); then
            SYSTEM_CHECK_NEEDS_NETWORK=1
            system_check_row warn "conntrack" "${ct_count}/${ct_max} (${ct_percent}%), мало запаса"
        else
            system_check_row ok "conntrack" "${ct_count}/${ct_max} (${ct_percent}%)"
        fi

        IFS=$'\t' read -r ct_target ct_buckets < <(conntrack_capacity_values)
        root_file_has_line "$KTO_CONNTRACK_SYSCTL_CONF" \
            "net.netfilter.nf_conntrack_max = ${ct_target}" || ct_config_ok=0
        root_file_has_line "$KTO_CONNTRACK_SYSCTL_CONF" \
            "net.netfilter.nf_conntrack_tcp_timeout_established = 10800" || ct_config_ok=0
        root_file_has_line "$KTO_CONNTRACK_SYSCTL_CONF" \
            "net.netfilter.nf_conntrack_tcp_timeout_time_wait = 30" || ct_config_ok=0
        root_file_has_line "$KTO_CONNTRACK_SYSCTL_CONF" \
            "net.netfilter.nf_conntrack_udp_timeout = 30" || ct_config_ok=0
        root_file_has_line "$KTO_CONNTRACK_MODPROBE_CONF" \
            "options nf_conntrack hashsize=${ct_buckets}" || ct_config_ok=0
        if (( ct_config_ok == 1 )); then
            system_check_row ok "conntrack config" "max ${ct_target}, buckets ${ct_buckets}"
        else
            SYSTEM_CHECK_NEEDS_NETWORK=1
            system_check_row miss "conntrack config" "не настроен под объём RAM"
        fi
    else
        system_check_row skip "conntrack" "kernel module не используется"
    fi

    local _sock_def sock_max _tcp_rdef _tcp_wdef _tcp_max _optmem_max
    IFS=$'\t' read -r _sock_def sock_max _tcp_rdef _tcp_wdef _tcp_max _optmem_max < <(network_buffer_values)
    root_file_has_line "$KTO_TUNING_SYSCTL_CONF" "net.ipv4.tcp_congestion_control = bbr" || sysctl_file_ok=0
    root_file_has_line "$KTO_TUNING_SYSCTL_CONF" "net.core.default_qdisc = fq" || sysctl_file_ok=0
    root_file_has_line "$KTO_TUNING_SYSCTL_CONF" "fs.file-max = 2097152" || sysctl_file_ok=0
    root_file_has_line "$KTO_TUNING_SYSCTL_CONF" "net.ipv4.ip_local_port_range = 10000 65535" || sysctl_file_ok=0
    root_file_has_line "$KTO_TUNING_SYSCTL_CONF" "net.core.rmem_max = ${sock_max}" || sysctl_file_ok=0
    root_file_has_line "$KTO_TUNING_SYSCTL_CONF" "net.ipv4.tcp_notsent_lowat = 131072" || sysctl_file_ok=0
    if [[ "$sysctl_file_ok" == "1" ]]; then
        system_check_row ok "sysctl file" "$KTO_TUNING_SYSCTL_CONF"
    else
        SYSTEM_CHECK_NEEDS_NETWORK=1
        system_check_row miss "sysctl file" "нет или неполный $KTO_TUNING_SYSCTL_CONF"
    fi

    root_file_has_line "$KTO_LIMITS_CONF" "* soft nofile 1048576" || limits_ok=0
    root_file_has_line "$KTO_LIMITS_CONF" "* hard nofile 1048576" || limits_ok=0
    root_file_has_line "$KTO_SYSTEMD_LIMITS_CONF" "DefaultLimitNOFILE=1048576" || limits_ok=0
    root_file_has_line "$KTO_USER_LIMITS_CONF" "DefaultLimitNOFILE=1048576" || limits_ok=0
    if [[ "$limits_ok" == "1" ]]; then
        system_check_row ok "limits" "nofile 1048576"
    else
        SYSTEM_CHECK_NEEDS_NETWORK=1
        system_check_row miss "limits" "nofile/systemd limits не настроены"
    fi

    if [[ "$MACHINE_MODE" == "node" || "$MACHINE_MODE" == "whitelist" ]]; then
        [[ "$(service_ok chrony)" == "1" ]] || service_issues+=("chrony")
        root_file_has_line /etc/default/cpufrequtils 'GOVERNOR="performance"' || service_issues+=("cpufrequtils")
        if (( ${#service_issues[@]} == 0 )); then
            system_check_row ok "node services" "chrony, performance"
        else
            SYSTEM_CHECK_NEEDS_NETWORK=1
            system_check_row miss "node services" "нет: $(system_check_join "${service_issues[@]}")"
        fi

        cpus="$(cpu_count)"
        if (( cpus <= 1 )); then
            system_check_row skip "irqbalance" "${cpus} CPU, балансировать нечего"
        elif [[ "$(service_ok irqbalance)" == "1" ]]; then
            system_check_row ok "irqbalance" "${cpus} CPU"
        else
            SYSTEM_CHECK_NEEDS_NETWORK=1
            system_check_row miss "irqbalance" "не active, CPU: ${cpus}"
        fi

        if "${SUDO[@]}" test -x "$KTO_NIC_TUNE_SCRIPT" 2>/dev/null &&
            "${SUDO[@]}" systemctl is-enabled --quiet "$KTO_NIC_TUNE_SERVICE" 2>/dev/null; then
            system_check_row ok "nic tune" "$KTO_NIC_TUNE_SERVICE"
        else
            SYSTEM_CHECK_NEEDS_NETWORK=1
            system_check_row miss "nic tune" "RPS/RFS + fq + rings не настроены"
        fi
    fi
}

system_check_firewall() {
    local ssh_port="$1"
    local missing=() extra=() routes_file ports_file ufw_status_file port managed_port priority_rules

    routes_file="$(mktemp)"
    ports_file="$(mktemp)"
    ufw_status_file="$(mktemp)"

    if ! command_exists ufw; then
        SYSTEM_CHECK_NEEDS_FIREWALL=1
        system_check_row miss "ufw" "не установлен"
        rm -f "$routes_file" "$ports_file" "$ufw_status_file"
        return 0
    fi

    if ufw_active; then
        system_check_row ok "ufw" "active"
    elif ! managed_ssh_changes_enabled; then
        system_check_row skip "ufw" "inactive; node/GCloud не включает его, чтобы не менять SSH-доступ"
        rm -f "$routes_file" "$ports_file" "$ufw_status_file"
        return 0
    else
        SYSTEM_CHECK_NEEDS_FIREWALL=1
        system_check_row miss "ufw" "не active"
    fi

    if managed_ssh_changes_enabled; then
        ufw_global_allow_exists_for_port "$ssh_port" || missing+=("${ssh_port}/tcp global")
        managed_port="$(managed_ssh_port 2>/dev/null || true)"
        if [[ -n "$managed_port" && "$managed_port" == "$ssh_port" ]]; then
            priority_rules="$(ufw_global_allow_rule_numbers_for_port "$ssh_port")"
            grep -qx '1' <<< "$priority_rules" || missing+=("${ssh_port}/tcp priority")
            "${SUDO[@]}" systemctl is-enabled --quiet "$KTO_SSH_FIREWALL_GUARD_TIMER" 2>/dev/null ||
                missing+=("ssh guard")
        fi
        if [[ "$ssh_port" != "22" ]] && ufw_rule_allowed "22/tcp"; then
            extra+=("22/tcp")
        fi
    fi
    local haproxy_routes_unparsed=0
    extract_haproxy_routes "$HAPROXY_CONFIG_FILE" > "$routes_file"
    if "${SUDO[@]}" test -s "$HAPROXY_CONFIG_FILE" 2>/dev/null && [[ ! -s "$routes_file" ]]; then
        haproxy_routes_unparsed=1
        system_check_row warn "haproxy ports" "config ${HAPROXY_CONFIG_FILE} не распознан; проверь порты вручную"
    fi
    haproxy_listener_ports "$routes_file" > "$ports_file"
    if [[ "$MACHINE_MODE" != "whitelist" || ! -s "$ports_file" ]]; then
        printf '443\n' >> "$ports_file"
    fi
    LC_ALL=C sort -nu -o "$ports_file" "$ports_file"
    "${SUDO[@]}" ufw status > "$ufw_status_file" 2>/dev/null || true
    while IFS= read -r port; do
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        ufw_status_rule_open_to_any "${port}/tcp" < "$ufw_status_file" || missing+=("${port}/tcp")
    done < "$ports_file"
    if [[ "$MACHINE_MODE" == "node" ]]; then
        ufw_status_rule_open_to_any "443/udp" < "$ufw_status_file" || missing+=("443/udp")
        if [[ "${KTO_NODE_PORT_OPEN_ANY:-0}" != "1" && -n "${PANEL_IP:-}" ]]; then
            ufw_status_rule_from_allowed "${NODE_PORT}/tcp" "$PANEL_IP" < "$ufw_status_file" || missing+=("${NODE_PORT}/tcp from ${PANEL_IP}")
            ufw_status_rule_open_to_any "${NODE_PORT}/tcp" < "$ufw_status_file" && extra+=("${NODE_PORT}/tcp anywhere")
        else
            ufw_status_rule_open_to_any "${NODE_PORT}/tcp" < "$ufw_status_file" || missing+=("${NODE_PORT}/tcp")
        fi
    else
        ufw_rule_allowed "443/udp" && extra+=("443/udp")
        if (( haproxy_routes_unparsed == 0 )) && ! grep -Fqx "$NODE_PORT" "$ports_file"; then
            ufw_rule_allowed "${NODE_PORT}/tcp" && extra+=("${NODE_PORT}/tcp")
        fi
    fi

    if (( ${#missing[@]} == 0 && ${#extra[@]} == 0 )); then
        system_check_row ok "ufw rules" "$(ufw_allowed_ports)"
    else
        SYSTEM_CHECK_NEEDS_FIREWALL=1
        if (( ${#missing[@]} > 0 && ${#extra[@]} > 0 )); then
            system_check_row miss "ufw rules" "нет: $(system_check_join "${missing[@]}"); лишние: $(system_check_join "${extra[@]}")"
        elif (( ${#missing[@]} > 0 )); then
            system_check_row miss "ufw rules" "нет: $(system_check_join "${missing[@]}")"
        else
            system_check_row miss "ufw rules" "лишние: $(system_check_join "${extra[@]}")"
        fi
    fi
    if [[ "$MACHINE_MODE" == "node" || "$MACHINE_MODE" == "whitelist" ]] && ufw_active; then
        if [[ "${KTO_BLOCK_SMTP:-1}" == "1" ]]; then
            local smtp_missing=0 smtp_port smtp_proto
            for smtp_port in 25 465 587 2525; do
                for smtp_proto in tcp udp; do
                    ufw_status_rule_denied_out "${smtp_port}/${smtp_proto}" < "$ufw_status_file" || smtp_missing=1
                done
            done
            if (( smtp_missing == 0 )); then
                system_check_row ok "smtp block" "25/465/587/2525 out denied"
            else
                SYSTEM_CHECK_NEEDS_FIREWALL=1
                system_check_row miss "smtp block" "нет исходящего блока SMTP (анти-спам)"
            fi
        fi
        if [[ "${KTO_UFW_LOGGING:-off}" == "off" ]]; then
            if "${SUDO[@]}" ufw status verbose 2>/dev/null | grep -Eqi '^Logging:[[:space:]]*off'; then
                system_check_row ok "ufw logging" "off"
            else
                SYSTEM_CHECK_NEEDS_FIREWALL=1
                system_check_row warn "ufw logging" "включён (риск роста /var/log/ufw.log)"
            fi
        fi
    fi

    rm -f "$routes_file" "$ports_file" "$ufw_status_file"
}

system_check_antiscanner() {
    local rules enabled=0 details=()
    rules="$(antiscanner_rules_count)"
    "${SUDO[@]}" systemctl is-enabled --quiet antiscanner-update.service 2>/dev/null && enabled=1 || true

    [[ -x "$ANTISCANNER_SCRIPT" ]] || details+=("скрипт")
    [[ "$rules" =~ ^[0-9]+$ && "$rules" -gt 0 ]] || details+=("rules=${rules}")
    [[ "$enabled" == "1" ]] || details+=("systemd")

    if (( ${#details[@]} == 0 )); then
        system_check_row ok "antiscanner" "${rules} rules"
    else
        SYSTEM_CHECK_NEEDS_ANTISCANNER=1
        system_check_row miss "antiscanner" "нет: $(system_check_join "${details[@]}")"
    fi
}

system_check_fail2ban() {
    local missing=()

    if ! managed_ssh_changes_enabled; then
        system_check_row skip "fail2ban" "node/GCloud: SSH-защита сохраняется как есть"
        return 0
    fi

    package_installed fail2ban || missing+=("package")
    [[ "$(service_ok fail2ban)" == "1" ]] || missing+=("service")
    [[ "$(file_ok /etc/fail2ban/jail.d/99-kto-sshd.conf)" == "1" ]] || missing+=("jail")
    if [[ "$MACHINE_MODE" == "whitelist" ]]; then
        [[ "$(file_ok "$FAIL2BAN_SSH_ALLOWLIST_CONF")" == "1" ]] || missing+=("ssh allowlist")
    fi

    if (( ${#missing[@]} == 0 )); then
        system_check_row ok "fail2ban" "ssh guard"
    else
        SYSTEM_CHECK_NEEDS_FAIL2BAN=1
        system_check_row miss "fail2ban" "нет: $(system_check_join "${missing[@]}")"
    fi
}

torrent_guard_v3_active() {
    "${SUDO[@]}" systemctl is-active --quiet kto-torrent-guard.service 2>/dev/null &&
        "${SUDO[@]}" test -s "$TORRENT_GUARD_CONFIG" 2>/dev/null &&
        "${SUDO[@]}" grep -Eq '"engine"[[:space:]]*:[[:space:]]*"(kernel|hybrid)"' "$TORRENT_GUARD_CONFIG" 2>/dev/null &&
        "${SUDO[@]}" grep -Eq '"mode"[[:space:]]*:[[:space:]]*"enforce"' "$TORRENT_GUARD_CONFIG" 2>/dev/null
}

opt_torrent_guard() {
    local tmp_dir installer rc=0
    local -a opts=(--engine kernel --mode enforce --ttl 600)

    if [[ "$MACHINE_MODE" != "node" ]] || google_cloud_detected; then
        echo "torrent guard skipped: only enabled automatically for non-GCloud node mode" >> "$LOG_FILE"
        return 0
    fi
    if torrent_guard_v3_active; then
        echo "torrent guard already active (v3 enforce)" >> "$LOG_FILE"
        return 0
    fi

    # Clean up legacy v1/v2 or partial install before clean v3 kernel install (never touches Xray/SSH/UFW/Docker).
    if "${SUDO[@]}" test -e "$TORRENT_GUARD_PREFIX" 2>/dev/null ||
        "${SUDO[@]}" test -e "$TORRENT_GUARD_CONFIG" 2>/dev/null ||
        "${SUDO[@]}" test -e "$TORRENT_GUARD_CLI" 2>/dev/null; then
        if "${SUDO[@]}" test -x "$TORRENT_GUARD_CLI" 2>/dev/null; then
            "${SUDO[@]}" "$TORRENT_GUARD_CLI" uninstall >> "$LOG_FILE" 2>&1 || true
        fi
        "${SUDO[@]}" systemctl disable --now kto-torrent-guard.service >> "$LOG_FILE" 2>&1 || true
        "${SUDO[@]}" rm -rf "$TORRENT_GUARD_PREFIX" "$TORRENT_GUARD_CONFIG" "$TORRENT_GUARD_CLI" \
            /etc/systemd/system/kto-torrent-guard.service \
            /etc/systemd/system/kto-torrent-capture@.service >> "$LOG_FILE" 2>&1 || true
        "${SUDO[@]}" systemctl daemon-reload >> "$LOG_FILE" 2>&1 || true
        if command_exists nft; then
            "${SUDO[@]}" nft delete table inet kto_torrent_guard >> "$LOG_FILE" 2>&1 || true
        fi
    fi

    tmp_dir="$(mktemp -d)" || return 0
    installer="${tmp_dir}/install-torrent-guard.sh"
    if ! install_asset_file scripts/install-torrent-guard.sh "$installer" 0644 bounded >> "$LOG_FILE" 2>&1; then
        rm -rf -- "$tmp_dir"
        warn "Torrent Guard: не удалось загрузить установщик; пропускаю."
        return 0
    fi
    if [[ -n "${SCRIPT_DIR:-}" && -f "${SCRIPT_DIR}/scripts/kto-torrent-guard.py" ]]; then
        opts+=(--local-guard "${SCRIPT_DIR}/scripts/kto-torrent-guard.py")
    fi
    if (( ${#SUDO[@]} > 0 )); then
        "${SUDO[@]}" env "KTO_RAW_BASE=${KTO_RAW_BASE:-}" bash "$installer" "${opts[@]}" </dev/null >> "$LOG_FILE" 2>&1 || rc=$?
    else
        env "KTO_RAW_BASE=${KTO_RAW_BASE:-}" bash "$installer" "${opts[@]}" </dev/null >> "$LOG_FILE" 2>&1 || rc=$?
    fi
    rm -rf -- "$tmp_dir"
    if (( rc != 0 )); then
        warn "Torrent Guard не установился (exit=${rc}); смотри ${LOG_FILE}"
    fi
    return 0
}

system_check_torrent_guard() {
    if [[ "$MACHINE_MODE" != "node" ]] || google_cloud_detected; then
        system_check_row skip "torrent guard" "автоматически только для обычных выходных нод"
        return 0
    fi
    if torrent_guard_v3_active; then
        system_check_row ok "torrent guard" "v3 kernel/enforce активен"
    elif "${SUDO[@]}" systemctl is-active --quiet kto-torrent-guard.service 2>/dev/null; then
        SYSTEM_CHECK_NEEDS_TORRENT_GUARD=1
        system_check_row miss "torrent guard" "устаревшая версия или observe; обновлю до v3 kernel/enforce"
    else
        SYSTEM_CHECK_NEEDS_TORRENT_GUARD=1
        system_check_row miss "torrent guard" "не установлен (v3 kernel/enforce)"
    fi
}

system_check_apply_missing() {
    local ssh_port="$1"
    local steps=0 started_at duration

    opt_cloud_boot_preflight || return 1
    (( SYSTEM_CHECK_NEEDS_PREPARE == 1 )) && steps=$(( steps + 1 ))
    (( SYSTEM_CHECK_NEEDS_PACKAGES == 1 )) && steps=$(( steps + 1 ))
    (( SYSTEM_CHECK_NEEDS_KERNEL == 1 )) && steps=$(( steps + 1 ))
    if managed_ssh_changes_enabled; then
        (( SYSTEM_CHECK_NEEDS_SSH == 1 )) && steps=$(( steps + 1 ))
        (( SYSTEM_CHECK_NEEDS_FAIL2BAN == 1 )) && steps=$(( steps + 1 ))
    fi
    (( SYSTEM_CHECK_NEEDS_NETWORK == 1 )) && steps=$(( steps + 1 ))
    (( SYSTEM_CHECK_NEEDS_FIREWALL == 1 )) && steps=$(( steps + 1 ))
    (( SYSTEM_CHECK_NEEDS_ANTISCANNER == 1 )) && steps=$(( steps + 1 ))
    (( SYSTEM_CHECK_NEEDS_STORAGE == 1 )) && steps=$(( steps + 1 ))
    (( SYSTEM_CHECK_NEEDS_MEMORY_GUARD == 1 )) && steps=$(( steps + 1 ))
    (( SYSTEM_CHECK_NEEDS_TORRENT_GUARD == 1 )) && steps=$(( steps + 1 ))

    if (( steps == 0 )); then
        ok "Недостающих действий нет."
        return 0
    fi

    export NEEDRESTART_MODE=a
    export NEEDRESTART_SUSPEND=1

    started_at="$(date +%s)"
    progress_start "$steps"
    (( SYSTEM_CHECK_NEEDS_PREPARE == 1 )) && progress_step "Готовлю систему" opt_prepare_system
    (( SYSTEM_CHECK_NEEDS_PACKAGES == 1 )) && progress_step "Ставлю пакеты" opt_install_packages
    (( SYSTEM_CHECK_NEEDS_KERNEL == 1 )) && progress_step "Ставлю XanMod x64v3" opt_xanmod_kernel
    if managed_ssh_changes_enabled && (( SYSTEM_CHECK_NEEDS_SSH == 1 )); then
        progress_step "Настраиваю root SSH" opt_ssh_root_access
        ssh_port="$(detect_ssh_port)"
    fi
    (( SYSTEM_CHECK_NEEDS_NETWORK == 1 )) && progress_step "Настраиваю сеть" opt_network_limits
    (( SYSTEM_CHECK_NEEDS_STORAGE == 1 )) && progress_step "Настраиваю хранение" opt_storage_guard
    (( SYSTEM_CHECK_NEEDS_MEMORY_GUARD == 1 )) && progress_step "Настраиваю память" opt_memory_guard
    (( SYSTEM_CHECK_NEEDS_FIREWALL == 1 )) && progress_step "Настраиваю firewall" opt_firewall "$ssh_port"
    if managed_ssh_changes_enabled && (( SYSTEM_CHECK_NEEDS_FAIL2BAN == 1 )); then
        progress_step "Настраиваю Fail2ban" opt_fail2ban
    fi
    opt_haproxy_firewall_final_check
    (( SYSTEM_CHECK_NEEDS_ANTISCANNER == 1 )) && progress_step "Подключаю AntiScanner" opt_antiscanner
    (( SYSTEM_CHECK_NEEDS_TORRENT_GUARD == 1 )) && progress_step "Настраиваю Torrent Guard" opt_torrent_guard

    echo
    duration=$(( $(date +%s) - started_at ))
    ok "Недостающие блоки применены"
    ok "Время: $(format_duration "$duration")"
}

system_check_pause() {
    menu_pause "Нажмите любую клавишу, чтобы вернуться..."
}

system_check() {
    header
    need_root
    system_check_reset

    local ssh_port choice valid_digits=""
    ssh_port="$(detect_ssh_port)"

    echo -e "${BOLD}${PURPLE}[ ПРОВЕРКА СИСТЕМЫ ]${NC}"
    print_row "mode" "$MACHINE_MODE"
    if [[ "$MACHINE_MODE" == "node" ]]; then
        print_row "profile" "$(node_profile_label)"
    fi
    print_row "ssh port" "$ssh_port"

    echo
    echo -e "${BOLD}${PURPLE}[ ПАМЯТЬ ]${NC}"
    system_check_memory

    echo
    echo -e "${BOLD}${PURPLE}[ ДИСК ]${NC}"
    system_check_storage

    echo
    echo -e "${BOLD}${PURPLE}[ OPTIMIZATION AUDIT ]${NC}"
    system_check_prepare_state
    system_check_packages
    system_check_kernel
    system_check_ssh_root_access
    system_check_network_limits
    system_check_firewall "$ssh_port"
    system_check_antiscanner
    system_check_fail2ban
    system_check_torrent_guard

    echo
    echo -e "${BOLD}${PURPLE}[ ВЫВОД ]${NC}"
    if (( SYSTEM_CHECK_MISSING == 0 && SYSTEM_CHECK_NEEDS_ZRAM == 0 )); then
        ok "Критичных недостающих блоков не найдено."
        if (( SYSTEM_CHECK_WARNINGS > 0 )); then
            warn "Есть предупреждения, но автоматического исправления не требуется."
        fi
        system_check_pause
        return 0
    fi

    if (( SYSTEM_CHECK_MISSING > 0 )); then
        warn "Найдено блоков к исправлению: ${SYSTEM_CHECK_MISSING}"
    elif (( SYSTEM_CHECK_NEEDS_ZRAM == 1 )); then
        warn "Критичных недостающих блоков нет, но для VPS без swap рекомендую ZRAM."
    fi
    if (( SYSTEM_CHECK_WARNINGS > 0 )); then
        warn "Предупреждений: ${SYSTEM_CHECK_WARNINGS}"
    fi
    echo
    if (( SYSTEM_CHECK_MISSING > 0 )); then
        echo -e "1) Исправить только недостающее"
        echo -e "2) Запустить полную оптимизацию"
        valid_digits+="12"
    fi
    if (( SYSTEM_CHECK_NEEDS_ZRAM == 1 )); then
        echo -e "3) Включить ZRAM ($(format_mb "$(recommended_zram_mb)"))"
        valid_digits+="3"
    fi
    echo -e "0) Ничего не делать"
    echo -e "${PURPLE}==========================================${NC}"
    echo -ne "${PURPLE}>${NC} ${BOLD}Выберите действие:${NC} "
    menu_read_inline_choice "$valid_digits"
    choice="$MENU_INLINE_CHOICE"

    case "$choice" in
        1)
            if (( SYSTEM_CHECK_MISSING > 0 )); then
                system_check_apply_missing "$ssh_port"
            else
                fail "Неверный выбор"
            fi
            ;;
        2)
            if (( SYSTEM_CHECK_MISSING > 0 )); then
                optimize_system
            else
                fail "Неверный выбор"
            fi
            ;;
        3)
            if (( SYSTEM_CHECK_NEEDS_ZRAM == 1 )); then
                opt_zram
            else
                fail "Неверный выбор"
            fi
            ;;
        0)
            ok "Оставил систему без изменений."
            ;;
        *)
            fail "Неверный выбор"
            ;;
    esac

    system_check_pause
}

optimize_system() {
    header
    need_root
    opt_cloud_boot_preflight || return 1
    local ssh_port started_at duration steps=11
    started_at="$(date +%s)"
    ssh_port="$(detect_ssh_port)"

    if ! managed_ssh_changes_enabled; then
        steps=$(( steps - 2 ))
    fi
    if [[ "$MACHINE_MODE" == "node" ]] && ! google_cloud_detected; then
        steps=$(( steps + 1 ))
    fi

    export NEEDRESTART_MODE=a
    export NEEDRESTART_SUSPEND=1

    progress_start "$steps"
    progress_step "Готовлю систему" opt_prepare_system
    progress_step "Ставлю базовые пакеты" opt_install_fast_packages
    progress_step "Kernel, сеть и память" opt_kernel_network_memory_parallel
    progress_step "Проверяю kernel" opt_kernel_final_check
    if managed_ssh_changes_enabled; then
        progress_step "Настраиваю root SSH" opt_ssh_root_access
        ssh_port="$(detect_ssh_port)"
    fi
    progress_step "Настраиваю хранение" opt_storage_guard
    progress_step "Мигрирую HAProxy" upgrade_haproxy_if_configured
    progress_step "Настраиваю firewall" opt_firewall "$ssh_port"
    if managed_ssh_changes_enabled; then
        progress_step "Настраиваю Fail2ban" opt_fail2ban
    fi
    progress_step "Проверяю HAProxy firewall" opt_haproxy_firewall_final_check
    progress_step "Подключаю AntiScanner" opt_antiscanner
    if [[ "$MACHINE_MODE" == "node" ]] && ! google_cloud_detected; then
        progress_step "Настраиваю Torrent Guard" opt_torrent_guard
    fi

    echo
    duration=$(( $(date +%s) - started_at ))
    ssh_port="$(detect_ssh_port)"
    if google_cloud_detected; then
        ok "Оптимизация завершена без замены ядра на XanMod. Reboot нужен только по требованиям обновлений ОС."
    else
        ok "Оптимизация завершена. Перед sudo reboot дождись завершения AntiScanner."
    fi
    ok "AntiScanner: обновление списка выполняется отдельно; статус — systemctl status antiscanner-update.service"
    if managed_ssh_changes_enabled; then
        ok "SSH-порт: ${ssh_port}/tcp"
        ok "Подключение: ssh -p ${ssh_port} root@IP"
    else
        ok "SSH сохранён без изменений (текущий порт: ${ssh_port}/tcp)"
    fi
    ok "Время: $(format_duration "$duration")"
}

do_install_remnawave_node() {
    local secret escaped gomemlimit
    secret="$1"
    if [[ -z "$secret" ]]; then
        fail "SECRET_KEY не может быть пустым"
        exit 1
    fi
    escaped="$(escape_yaml_secret "$secret")"
    gomemlimit="$(recommended_gomemlimit)"

    ensure_docker

    stage "Готовлю Remnawave Node ($(node_profile_label))"
    cmd "${SUDO[@]}" mkdir -p "$REMNA_DIR"
    if node_profile_includes_hysteria2; then
        write_root_file "$REMNA_DIR/docker-compose.yml" <<EOF
services:
  remnanode:
    container_name: remnanode
    hostname: remnanode
    image: ${REMNA_NODE_IMAGE}
    network_mode: host
    restart: always
    logging:
      driver: json-file
      options:
        max-size: "20m"
        max-file: "3"
    cap_add:
      - NET_ADMIN
    ulimits:
      nofile:
        soft: 1048576
        hard: 1048576
    volumes:
      - /opt/remnawave:/opt/remnawave:ro
    environment:
      - NODE_PORT=${NODE_PORT}
      - SECRET_KEY="${escaped}"
      - GOMEMLIMIT=${gomemlimit}
EOF
    else
        write_root_file "$REMNA_DIR/docker-compose.yml" <<EOF
services:
  remnanode:
    container_name: remnanode
    hostname: remnanode
    image: ${REMNA_NODE_IMAGE}
    network_mode: host
    restart: always
    logging:
      driver: json-file
      options:
        max-size: "20m"
        max-file: "3"
    cap_add:
      - NET_ADMIN
    ulimits:
      nofile:
        soft: 1048576
        hard: 1048576
    environment:
      - NODE_PORT=${NODE_PORT}
      - SECRET_KEY="${escaped}"
      - GOMEMLIMIT=${gomemlimit}
EOF
    fi

    stage "Запускаю контейнер"
    if ! (cd "$REMNA_DIR" && "${SUDO[@]}" docker compose config >/dev/null) >> "$LOG_FILE" 2>&1; then
        fail "docker-compose.yml"
        tail -n 25 "$LOG_FILE" >&2 || true
        exit 1
    fi
    if ! (cd "$REMNA_DIR" && "${SUDO[@]}" docker compose pull) >> "$LOG_FILE" 2>&1; then
        fail "Docker compose pull"
        tail -n 25 "$LOG_FILE" >&2 || true
        exit 1
    fi
    if ! (cd "$REMNA_DIR" && "${SUDO[@]}" docker compose up -d) >> "$LOG_FILE" 2>&1; then
        fail "Docker compose up -d"
        tail -n 25 "$LOG_FILE" >&2 || true
        exit 1
    fi
    opt_service_priority || true

    echo
    ok "Нода запущена"
    echo -e "Логи: ${BOLD}sudo docker logs -f remnanode${NC}"
}

install_remnawave_node() {
    header
    require_node_mode
    need_root
    local secret
    secret="$(ask_secret_key)"
    do_install_remnawave_node "$secret"
}

do_install_selfsteal() {
    local domain="$1"
    local installer_url="${KTO_SELFSTEAL_INSTALL_URL:-https://raw.githubusercontent.com/DigneZzZ/remnawave-scripts/main/selfsteal.sh}"
    if ! validate_domain "$domain"; then
        fail "Некорректный домен для SelfSteal"
        exit 1
    fi
    stage "Устанавливаю SelfSteal"
    must "SelfSteal install" \
        "${SUDO[@]}" env \
        GIT_TERMINAL_PROMPT=0 \
        GCM_INTERACTIVE=Never \
        GIT_ASKPASS=/bin/false \
        SSH_ASKPASS=/bin/false \
        bash -c '
            set -Eeuo pipefail
            installer_url="$1"
            domain="$2"
            installer="$(mktemp /tmp/kto-selfsteal.XXXXXX)"
            trap '\''rm -f -- "$installer"'\'' EXIT

            curl -fsSL \
                --connect-timeout 15 \
                --max-time 120 \
                --retry 3 \
                --retry-delay 2 \
                --retry-all-errors \
                -o "$installer" \
                "$installer_url"

            if ! grep -q "Selfsteal" "$installer" || ! grep -q "SCRIPT_VERSION=" "$installer"; then
                echo "SelfSteal: GitHub вернул некорректный файл вместо установщика" >&2
                exit 1
            fi

            bash "$installer" --force --domain "$domain" install
        ' _ "$installer_url" "$domain"
    harden_selfsteal_caddy

    echo
    ok "SelfSteal установлен"
}

harden_selfsteal_caddy() {
    local caddyfile="${KTO_SELFSTEAL_CADDYFILE:-/opt/caddy/Caddyfile}"
    local container="${KTO_SELFSTEAL_CADDY_CONTAINER:-caddy-selfsteal}"
    local marker="# kto-selfsteal-timeouts-v2"
    local legacy_marker="# kto-selfsteal-timeouts-v1"
    local has_v2=0 has_v1=0 has_timeouts=0 has_gzip=0
    local tmp backup

    if ! "${SUDO[@]}" test -s "$caddyfile" 2>/dev/null; then
        warn "SelfSteal Caddyfile не найден, HTTP-таймауты не применены"
        return 0
    fi
    if "${SUDO[@]}" grep -Fq "$marker" "$caddyfile" 2>/dev/null; then
        has_v2=1
        has_timeouts=1
    elif "${SUDO[@]}" grep -Fq "$legacy_marker" "$caddyfile" 2>/dev/null; then
        has_v1=1
        has_timeouts=1
    elif "${SUDO[@]}" grep -Eq '^[[:space:]]*timeouts[[:space:]]*\{' "$caddyfile" 2>/dev/null; then
        has_timeouts=1
    fi
    if "${SUDO[@]}" grep -Eq '^[[:space:]]*encode[[:space:]]+gzip([[:space:]]|$)' "$caddyfile" 2>/dev/null; then
        has_gzip=1
    fi
    if (( has_timeouts == 1 && has_v1 == 0 && has_gzip == 0 )); then
        ok "SelfSteal Caddy: защитные таймауты уже применены"
        return 0
    fi

    stage "Добавляю безопасные таймауты SelfSteal Caddy"
    tmp="$(mktemp)"
    backup="${caddyfile}.kto.bak"
    if (( has_timeouts == 0 )); then
        if ! "${SUDO[@]}" awk -v marker="$marker" '
            !inserted && $0 ~ /^[[:space:]]*servers[[:space:]]*[{][[:space:]]*$/ {
                print
                print "\t\t" marker
                print "\t\ttimeouts {"
                print "\t\t\tread_header 3s"
                print "\t\t\tidle 5s"
                print "\t\t}"
                print "\t\tmax_header_size 64KB"
                inserted = 1
                next
            }
            { print }
            END { if (!inserted) exit 42 }
        ' "$caddyfile" > "$tmp"; then
            rm -f "$tmp"
            fail "Не нашёл глобальный servers-блок в $caddyfile"
            return 1
        fi
    else
        "${SUDO[@]}" cat "$caddyfile" > "$tmp"
        if (( has_v1 == 1 )); then
            sed -i -E \
                -e "s/${legacy_marker}/${marker}/" \
                -e 's/^([[:space:]]*)read_header[[:space:]]+5s$/\1read_header 3s/' \
                -e 's/^([[:space:]]*)idle[[:space:]]+15s$/\1idle 5s/' "$tmp"
        fi
    fi
    if (( has_gzip == 1 )); then
        sed -i -E 's/^([[:space:]]*)(encode[[:space:]]+gzip([[:space:]].*)?)$/\1# \2 (disabled by kto-opt)/' "$tmp"
    fi

    "${SUDO[@]}" cp -a "$caddyfile" "$backup" >> "$LOG_FILE" 2>&1
    "${SUDO[@]}" install -m 0644 "$tmp" "$caddyfile" >> "$LOG_FILE" 2>&1
    rm -f "$tmp"

    if ! "${SUDO[@]}" docker inspect "$container" >/dev/null 2>&1; then
        warn "Контейнер $container не найден; таймауты сохранены и применятся при его запуске"
        return 0
    fi
    if ! "${SUDO[@]}" docker exec "$container" caddy validate --config /etc/caddy/Caddyfile >> "$LOG_FILE" 2>&1; then
        "${SUDO[@]}" install -m 0644 "$backup" "$caddyfile" >> "$LOG_FILE" 2>&1 || true
        fail "Caddy отклонил конфиг с таймаутами; предыдущий файл восстановлен"
        return 1
    fi
    if ! "${SUDO[@]}" docker restart --time 3 "$container" >> "$LOG_FILE" 2>&1; then
        "${SUDO[@]}" install -m 0644 "$backup" "$caddyfile" >> "$LOG_FILE" 2>&1 || true
        "${SUDO[@]}" docker restart --time 3 "$container" >> "$LOG_FILE" 2>&1 || true
        fail "Не удалось перезапустить $container; предыдущий файл восстановлен"
        return 1
    fi

    ok "SelfSteal Caddy: read_header=3s, idle=5s, max_header=64KB"
}

harden_selfsteal_caddy_now() {
    header
    need_root
    harden_selfsteal_caddy
}

install_selfsteal() {
    header
    require_reality_profile
    need_root
    local domain
    domain="$(ask_domain "Введите домен")"
    do_install_selfsteal "$domain"
}

warp_wgcf_generate() {
    local attempt output rc
    for attempt in 1 2 3; do
        printf '[WARP] Генерация профиля через API Cloudflare: %s/3\n' "$attempt" >&3
        if output="$(timeout --signal=TERM --kill-after=3s 40s /usr/local/bin/wgcf "$@" 2>&1)"; then
            printf '%s\n' "$output" >&3
            return 0
        else
            rc=$?
        fi
        printf '%s\n' "$output" >&3
        if [[ "$rc" -ne 124 ]] && ! grep -qiE \
            'TLS handshake|context deadline|i/o timeout|connection (reset|refused)|unexpected EOF|temporary failure|no such host|network is unreachable|HTTP[^[:digit:]]*(429|502|503|504)' <<< "$output"; then
            printf '[WARP] Ошибка не похожа на временную сетевую. Аккаунт не сбрасываю.\n' >&3
            return "$rc"
        fi
        if [[ "$attempt" -lt 3 ]]; then
            printf '[WARP] Временная ошибка API; повторяю без перерегистрации аккаунта.\n' >&3
            sleep "$(( attempt * 2 ))"
        fi
    done
    printf '[WARP] API Cloudflare недоступен после 3 попыток. Аккаунт сохранён.\n' >&3
    printf '[WARP] Нужен рабочий выход к api.cloudflareclient.com:443 или генерация профиля на другой машине.\n' >&3
    printf '[WARP] Это ещё не проверка UDP-туннеля. Смена WireGuard endpoint здесь не поможет.\n' >&3
    return "$rc"
}

warp_write_installer_launcher() {
    local target="$1"
    # Upstream redirects wgcf output to /dev/null. FD 3 survives those
    # redirects and feeds the outer tee without modifying upstream code.
    {
        printf '%s\n' '#!/usr/bin/env bash' 'exec 3>&1'
        declare -f warp_wgcf_generate
        printf '%s\n' \
            'wgcf() {' \
            '    if [[ "${1:-}" == generate ]]; then' \
            '        warp_wgcf_generate "$@"' \
            '    else' \
            '        /usr/local/bin/wgcf "$@"' \
            '    fi' \
            '}' \
            'export -f wgcf warp_wgcf_generate' \
            'source "$1"'
    } > "$target"
}

do_install_warp_native() {
    local script launcher install_rc trace tool
    stage "VPS-WARP: автоматическая установка tagashi666/vps-warp"
    if ! command_exists systemctl || ! run_systemctl_bounded 10 show-environment >> "$LOG_FILE" 2>&1; then
        fail "VPS-WARP требует работающий systemd. Устанавливай на хосте, не внутри Docker."
        return 1
    fi

    stage "Готовлю зависимости без вопросов и замены ядра"
    if ! NEEDRESTART_MODE=l apt_install_with_update_if_missing \
        ca-certificates curl wget wireguard-tools iproute2 iptables iputils-ping util-linux coreutils </dev/null; then
        fail "Не удалось установить зависимости VPS-WARP; подробности: $LOG_FILE"
        tail -n 25 "$LOG_FILE" >&2 || true
        return 1
    fi
    for tool in setsid timeout wg-quick ip iptables ping curl wget; do
        if ! command_exists "$tool"; then
            fail "Не найдена команда $tool после установки зависимостей VPS-WARP"
            return 1
        fi
    done

    stage "Скачиваю и проверяю установщик VPS-WARP"
    script="$(mktemp)" || return 1
    if ! must "Скачивание VPS-WARP" curl -q -fSL --connect-timeout 10 --max-time 90 \
        --retry 2 --retry-max-time 120 --proto '=https' --proto-redir '=https' \
        "$WARP_INSTALL_URL" -o "$script"; then
        rm -f "$script"
        return 1
    fi

    if [[ ! -s "$script" ]] || ! bash -n "$script" >> "$LOG_FILE" 2>&1; then
        rm -f "$script"
        fail "Скачанный установщик VPS-WARP повреждён"
        tail -n 25 "$LOG_FILE" >&2 || true
        return 1
    fi

    launcher="$(mktemp)" || { rm -f "$script"; return 1; }
    if ! warp_write_installer_launcher "$launcher" \
        || ! bash -n "$launcher" >> "$LOG_FILE" 2>&1; then
        rm -f "$script" "$launcher"
        fail "Не удалось подготовить автоматический запуск VPS-WARP"
        return 1
    fi

    stage "Устанавливаю: русский язык, WARP+ пропускаю. Лог: $LOG_FILE"
    # Detach /dev/tty, isolate stdin from the menu, and run timeout INSIDE
    # the new session so it can terminate the installer's children as well.
    if printf '2\n\n' | "${SUDO[@]}" env \
        HOME=/root TERM="${TERM:-xterm}" DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l \
        setsid --wait timeout --signal=TERM --kill-after=15s 900s bash "$launcher" "$script" 2>&1 | tee -a "$LOG_FILE"; then
        install_rc=0
    else
        install_rc="${PIPESTATUS[1]}"
        [[ "$install_rc" -ne 0 ]] || install_rc=1
    fi
    rm -f "$script" "$launcher"
    if [[ "$install_rc" -ne 0 ]]; then
        if [[ "$install_rc" -eq 124 ]]; then
            fail "Установка VPS-WARP превысила 15 минут и остановлена; подробности: $LOG_FILE"
        elif [[ "$install_rc" -eq 137 ]]; then
            fail "Установщик VPS-WARP получил SIGKILL: возможен таймаут или нехватка памяти; лог: $LOG_FILE"
        else
            fail "VPS-WARP не установился (код $install_rc); подробности: $LOG_FILE"
        fi
        tail -n 25 "$LOG_FILE" >&2 || true
        return 1
    fi

    stage "Проверяю туннель и автоматическое восстановление WARP"
    if ! "${SUDO[@]}" test -s /etc/wireguard/warp.conf \
        || ! "${SUDO[@]}" test -x /usr/local/bin/vps-warp \
        || ! run_systemctl_bounded 10 is-active --quiet wg-quick@warp \
        || ! run_systemctl_bounded 10 is-active --quiet warp-watchdog.timer; then
        run_systemctl_bounded 10 status wg-quick@warp warp-watchdog.timer --no-pager >> "$LOG_FILE" 2>&1 || true
        fail "VPS-WARP завершил установку, но туннель или watchdog не активен"
        tail -n 25 "$LOG_FILE" >&2 || true
        return 1
    fi

    stage "Проверяю интернет именно через WARP"
    if trace="$("${SUDO[@]}" curl -q -4 -fsS --noproxy '*' --interface warp \
        --connect-timeout 5 --max-time 20 https://www.cloudflare.com/cdn-cgi/trace 2>> "$LOG_FILE")" \
        && grep -qE '^warp=(on|plus)$' <<< "${trace//$'\r'/}"; then
        ok "VPS-WARP установлен: туннель работает, watchdog активен"
    else
        warn "VPS-WARP установлен, но выход через Cloudflare не подтверждён."
        warn "Проверь UDP у провайдера и выполни: vps-warp rotate; vps-warp"
        warn "Лог: $LOG_FILE"
        return 1
    fi

    ok "Для Xray: outbound WARP с sockopt.mark=255 и domainStrategy=ForceIPv4."
    echo "Профиль Remnawave не меняю. Управление: vps-warp"
}

install_warp_native() {
    header
    require_node_mode
    need_root
    do_install_warp_native
}

speedtest_row() {
    local label="$1"
    local value="$2"
    [[ -n "$value" ]] || return 0
    printf " %-11s %b\n" "$label" "$value"
}

speedtest_clean_output() {
    local output="$1"
    output="${output//$'\r'/$'\n'}"
    output="$(sed -r 's/\x1B\[[0-9;?]*[ -/]*[@-~]//g' <<< "$output")"
    sed -E '/^[[:space:]]*(Download|Upload):.*\[[^]]*\][[:space:]]*[0-9]+%/d' <<< "$output"
}

speedtest_live_status() {
    local output_file="$1"
    local elapsed="$2"
    local output server latency download upload

    output="$(cat "$output_file" 2>/dev/null || true)"
    output="${output//$'\r'/$'\n'}"
    output="$(sed -r 's/\x1B\[[0-9;?]*[ -/]*[@-~]//g' <<< "$output")"

    server="$(awk '/^[[:space:]]*Server:/ {sub(/^[[:space:]]*Server:[[:space:]]*/, ""); print; exit}' <<< "$output")"
    latency="$(awk '/^[[:space:]]*Idle Latency:/ {sub(/^[[:space:]]*Idle Latency:[[:space:]]*/, ""); sub(/[[:space:]]+\(.*/, ""); print; exit}' <<< "$output")"
    download="$(awk '
        /^[[:space:]]*Download:.*\(data used:/ {line=$0}
        END {sub(/^[[:space:]]*Download:[[:space:]]*/, "", line); sub(/[[:space:]]+\(data used:.*/, "", line); print line}
    ' <<< "$output")"
    upload="$(awk '
        /^[[:space:]]*Upload:.*\(data used:/ {line=$0}
        END {sub(/^[[:space:]]*Upload:[[:space:]]*/, "", line); sub(/[[:space:]]+\(data used:.*/, "", line); print line}
    ' <<< "$output")"

    if [[ -z "$download" ]] && grep -Eq '^[[:space:]]*Download:' <<< "$output"; then
        download="идёт"
    fi
    if [[ -z "$upload" ]] && grep -Eq '^[[:space:]]*Upload:' <<< "$output"; then
        upload="идёт"
    fi

    printf '[..] Speedtest %ss' "$elapsed"
    [[ -n "$server" ]] && printf ' | server: %.36s' "$server"
    [[ -n "$latency" ]] && printf ' | ping: %s' "$latency"
    [[ -n "$download" ]] && printf ' | down: %s' "$download"
    [[ -n "$upload" ]] && printf ' | up: %s' "$upload" || true
}

run_speedtest_live() {
    local output_file="$1"
    shift
    local pid rc start now elapsed

    : > "$output_file"
    if command_exists timeout; then
        timeout --foreground "${SPEEDTEST_TIMEOUT}s" "$@" > "$output_file" 2>&1 &
    else
        "$@" > "$output_file" 2>&1 &
    fi
    pid=$!
    start="$(date +%s)"

    while kill -0 "$pid" 2>/dev/null; do
        now="$(date +%s)"
        elapsed=$(( now - start ))
        printf '\r\033[K%s' "$(speedtest_live_status "$output_file" "$elapsed")"
        sleep 1
    done

    if wait "$pid"; then
        rc=0
    else
        rc=$?
    fi
    printf '\r\033[K'
    cat "$output_file" >> "$LOG_FILE" 2>/dev/null || true
    return "$rc"
}

print_speedtest_result() {
    local output="$1"
    local filtered server isp latency download download_detail upload upload_detail loss url

    output="$(speedtest_clean_output "$output")"
    filtered="$(sed -n '/Speedtest by Ookla/,/Result URL:/p' <<< "$output")"
    [[ -n "$filtered" ]] || return 1

    server="$(awk '/^[[:space:]]*Server:/ {sub(/^[[:space:]]*Server:[[:space:]]*/, ""); print; exit}' <<< "$filtered")"
    isp="$(awk '/^[[:space:]]*ISP:/ {sub(/^[[:space:]]*ISP:[[:space:]]*/, ""); print; exit}' <<< "$filtered")"
    latency="$(awk '/^[[:space:]]*Idle Latency:/ {sub(/^[[:space:]]*Idle Latency:[[:space:]]*/, ""); print; exit}' <<< "$filtered")"
    download="$(awk '/^[[:space:]]*Download:/ {line=$0} END {sub(/^[[:space:]]*Download:[[:space:]]*/, "", line); print line}' <<< "$filtered")"
    download_detail="$(awk '
        /^[[:space:]]*Download:/ {seen=1; detail=""; next}
        seen && /^[[:space:]]+[0-9.]+[[:space:]]+ms/ {sub(/^[[:space:]]+/,""); detail=$0; seen=0}
        END {print detail}
    ' <<< "$filtered")"
    upload="$(awk '/^[[:space:]]*Upload:/ {line=$0} END {sub(/^[[:space:]]*Upload:[[:space:]]*/, "", line); print line}' <<< "$filtered")"
    upload_detail="$(awk '
        /^[[:space:]]*Upload:/ {seen=1; detail=""; next}
        seen && /^[[:space:]]+[0-9.]+[[:space:]]+ms/ {sub(/^[[:space:]]+/,""); detail=$0; seen=0}
        END {print detail}
    ' <<< "$filtered")"
    loss="$(awk '/^[[:space:]]*Packet Loss:/ {sub(/^[[:space:]]*Packet Loss:[[:space:]]*/, ""); print; exit}' <<< "$filtered")"
    url="$(awk '/^[[:space:]]*Result URL:/ {sub(/^[[:space:]]*Result URL:[[:space:]]*/, ""); print; exit}' <<< "$filtered")"

    [[ -n "$download" || -n "$upload" || -n "$latency" ]] || return 1

    echo -e "${BOLD}${PURPLE}[ SPEEDTEST BY OOKLA ]${NC}"
    speedtest_row "Server" "$server"
    speedtest_row "ISP" "$isp"
    speedtest_row "Latency" "$latency"
    speedtest_row "Download" "${GREEN}${download}${NC}"
    speedtest_row "" "$download_detail"
    speedtest_row "Upload" "${GREEN}${upload}${NC}"
    speedtest_row "" "$upload_detail"
    speedtest_row "Loss" "$loss"
    speedtest_row "Result" "$url"
}

speedtest_binary_works() {
    local binary="$1" version_output
    [[ -x "$binary" ]] || return 1
    if command_exists timeout; then
        version_output="$(timeout --foreground 10s "$binary" --version 2>&1 || true)"
    else
        version_output="$("$binary" --version 2>&1 || true)"
    fi
    grep -qi 'Speedtest by Ookla' <<< "$version_output"
}

speedtest_find_binary() {
    local binary
    for binary in /usr/local/bin/speedtest /usr/bin/speedtest; do
        if speedtest_binary_works "$binary"; then
            printf '%s\n' "$binary"
            return 0
        fi
    done
    return 1
}

speedtest_platform_profile() {
    local arch="${1:-}"
    case "$arch" in
        x86_64|amd64)
            printf '%s\t%s\t%s\t%s\t%s\n' \
                "https://install.speedtest.net/app/cli/ookla-speedtest-${SPEEDTEST_STATIC_VERSION}-linux-x86_64.tgz" \
                "$SPEEDTEST_X86_64_ARCHIVE_SHA256" \
                "https://packagecloud.io/ookla/speedtest-cli/packages/debian/bullseye/speedtest_${SPEEDTEST_PACKAGE_VERSION}_amd64.deb/download.deb" \
                "$SPEEDTEST_AMD64_DEB_SHA256" \
                "amd64"
            ;;
        aarch64|arm64)
            printf '%s\t%s\t%s\t%s\t%s\n' \
                "https://install.speedtest.net/app/cli/ookla-speedtest-${SPEEDTEST_STATIC_VERSION}-linux-aarch64.tgz" \
                "$SPEEDTEST_AARCH64_ARCHIVE_SHA256" \
                "https://packagecloud.io/ookla/speedtest-cli/packages/debian/bullseye/speedtest_${SPEEDTEST_PACKAGE_VERSION}_arm64.deb/download.deb" \
                "$SPEEDTEST_ARM64_DEB_SHA256" \
                "arm64"
            ;;
        *) return 1 ;;
    esac
}

speedtest_fetch_url() {
    local label="$1" url="$2" destination="$3" output_file="$4"
    rm -f "$destination"
    if command_exists curl; then
        stage "${label}: скачиваю через curl"
        if run_live_capture_timeout "$SPEEDTEST_DOWNLOAD_TIMEOUT" "$output_file" \
            curl -fL --progress-bar --connect-timeout 10 --retry 2 --retry-delay 2 \
            --max-time "$SPEEDTEST_DOWNLOAD_TIMEOUT" -o "$destination" "$url" && [[ -s "$destination" ]]; then
            ok "${label}: curl"
            return 0
        fi
        warn "${label}: обычный curl не сработал, пробую IPv4."
        rm -f "$destination"

        stage "${label}: повтор через curl IPv4"
        if run_live_capture_timeout "$SPEEDTEST_DOWNLOAD_TIMEOUT" "$output_file" \
            curl -4 -fL --progress-bar --connect-timeout 10 --retry 3 --retry-delay 2 \
            --max-time "$SPEEDTEST_DOWNLOAD_TIMEOUT" -o "$destination" "$url" && [[ -s "$destination" ]]; then
            ok "${label}: curl IPv4"
            return 0
        fi
        warn "${label}: curl IPv4 не сработал, пробую wget IPv4."
        rm -f "$destination"
    fi

    if command_exists wget; then
        stage "${label}: резерв через wget IPv4"
        if run_live_capture_timeout "$SPEEDTEST_DOWNLOAD_TIMEOUT" "$output_file" \
            wget -4 --timeout=20 --tries=3 -O "$destination" "$url" && [[ -s "$destination" ]]; then
            ok "${label}: wget IPv4"
            return 0
        fi
        rm -f "$destination"
    fi
    return 1
}

speedtest_verify_sha256() {
    local file="$1" expected="$2" actual
    [[ -s "$file" ]] || return 1
    actual="$(sha256sum "$file" 2>/dev/null | awk '{ print tolower($1) }')"
    if [[ -z "$actual" || "$actual" != "${expected,,}" ]]; then
        printf 'Speedtest checksum mismatch: file=%s expected=%s actual=%s\n' \
            "$file" "$expected" "${actual:--}" >> "$LOG_FILE"
        return 1
    fi
}

speedtest_install_static_archive() {
    local archive_url="$1" archive_hash="$2"
    local archive output_file extract_dir
    archive="$(mktemp)"
    output_file="$(mktemp)"
    extract_dir="$(mktemp -d)"

    if ! speedtest_fetch_url "Ookla CLI" "$archive_url" "$archive" "$output_file"; then
        rm -f "$archive" "$output_file"
        rm -rf "$extract_dir"
        return 1
    fi
    rm -f "$output_file"
    if ! speedtest_verify_sha256 "$archive" "$archive_hash"; then
        warn "Ookla CLI: контрольная сумма архива не совпала."
        rm -f "$archive"
        rm -rf "$extract_dir"
        return 1
    fi
    if ! tar -tzf "$archive" 2>> "$LOG_FILE" | grep -qx 'speedtest' ||
        ! tar xzf "$archive" -C "$extract_dir" speedtest >> "$LOG_FILE" 2>&1 ||
        ! "${SUDO[@]}" install -m 0755 "$extract_dir/speedtest" /usr/local/bin/speedtest >> "$LOG_FILE" 2>&1; then
        warn "Ookla CLI: архив не удалось безопасно распаковать."
        rm -f "$archive"
        rm -rf "$extract_dir"
        return 1
    fi
    rm -f "$archive"
    rm -rf "$extract_dir"
    if ! speedtest_binary_works /usr/local/bin/speedtest; then
        warn "Ookla CLI: установленный статический бинарник не запускается."
        "${SUDO[@]}" rm -f /usr/local/bin/speedtest >> "$LOG_FILE" 2>&1 || true
        return 1
    fi
    ok "Официальный Ookla CLI установлен в /usr/local/bin"
}

speedtest_install_packagecloud_deb() {
    local deb_url="$1" deb_hash="$2" expected_arch="$3"
    local package_dir package_file output_file package_name package_arch
    package_dir="$(mktemp -d)"
    package_file="${package_dir}/speedtest.deb"
    output_file="$(mktemp)"

    if ! speedtest_fetch_url "Ookla Packagecloud" "$deb_url" "$package_file" "$output_file"; then
        rm -f "$output_file"
        rm -rf "$package_dir"
        return 1
    fi
    rm -f "$output_file"
    if ! speedtest_verify_sha256 "$package_file" "$deb_hash"; then
        warn "Ookla Packagecloud: контрольная сумма пакета не совпала."
        rm -rf "$package_dir"
        return 1
    fi
    package_name="$(dpkg-deb -f "$package_file" Package 2>/dev/null || true)"
    package_arch="$(dpkg-deb -f "$package_file" Architecture 2>/dev/null || true)"
    if [[ "$package_name" != "speedtest" || "$package_arch" != "$expected_arch" ]]; then
        warn "Ookla Packagecloud: пакет имеет неожиданные метаданные."
        rm -rf "$package_dir"
        return 1
    fi
    if ! "${SUDO[@]}" env DEBIAN_FRONTEND=noninteractive \
        apt-get -o DPkg::Lock::Timeout=600 install -y "$package_file" >> "$LOG_FILE" 2>&1; then
        warn "Ookla Packagecloud: apt не смог установить проверенный пакет."
        rm -rf "$package_dir"
        return 1
    fi
    rm -rf "$package_dir"
    if ! speedtest_binary_works /usr/bin/speedtest; then
        warn "Ookla Packagecloud: установленный пакет не запускается."
        return 1
    fi
    ok "Официальный Ookla CLI установлен через Packagecloud"
}

install_speedtest() {
    header
    need_root
    local output filtered output_file arch rc server_id binary profile requested_source_ip source_ip source_interface
    local archive_url archive_hash deb_url deb_hash deb_arch
    local -a speedtest_args speedtest_retry_args

    server_id="${1:-${KTO_SPEEDTEST_SERVER_ID:-}}"
    requested_source_ip="${2:-}"
    if [[ -n "$server_id" ]] && ! [[ "$server_id" =~ ^[0-9]+$ ]]; then
        fail "Speedtest server id должен быть числом"
        return 1
    fi
    select_test_source_ipv4 "$requested_source_ip" || return 1
    source_ip="$TEST_SOURCE_IP"
    source_interface="$TEST_SOURCE_INTERFACE"

    stage "Готовлю Speedtest"
    binary="$(speedtest_find_binary 2>/dev/null || true)"
    if [[ -z "$binary" ]]; then
        if [[ -e /usr/local/bin/speedtest ]]; then
            warn "Старый Speedtest в /usr/local/bin не отвечает, удаляю."
            cmd "${SUDO[@]}" rm -f /usr/local/bin/speedtest || true
        fi
        cmd "${SUDO[@]}" env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 remove -y speedtest-cli || true
        if package_installed speedtest && ! speedtest_binary_works /usr/bin/speedtest; then
            cmd "${SUDO[@]}" env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 remove -y speedtest || true
        fi
        cmd "${SUDO[@]}" rm -f /usr/bin/speedtest /usr/local/bin/speedtest || true

        if ! apt_install_with_update_if_missing ca-certificates curl wget tar coreutils; then
            warn "Не все утилиты скачивания поставились через apt, использую уже доступные."
        fi
        if ! command_exists tar || ! command_exists sha256sum ||
            { ! command_exists curl && ! command_exists wget; }; then
            fail "Для установки Speedtest нужны tar, sha256sum и curl либо wget"
            return 1
        fi

        arch="$(uname -m)"
        if ! profile="$(speedtest_platform_profile "$arch")"; then
            fail "Архитектура ${arch} не поддерживается официальным Ookla CLI"
            return 1
        fi
        IFS=$'\t' read -r archive_url archive_hash deb_url deb_hash deb_arch <<< "$profile"

        if ! speedtest_install_packagecloud_deb "$deb_url" "$deb_hash" "$deb_arch"; then
            warn "Ookla Packagecloud не сработал, пробую резервный статический архив."
            if ! speedtest_install_static_archive "$archive_url" "$archive_hash"; then
                fail "Speedtest не установился ни одним способом"
                warn "Проверены официальный Packagecloud и статический архив через curl, curl IPv4 и wget IPv4."
                return 1
            fi
        fi

        binary="$(speedtest_find_binary 2>/dev/null || true)"
        if [[ -z "$binary" ]]; then
            fail "Speedtest установлен, но рабочий бинарник не найден"
            return 1
        fi
    else
        echo "Speedtest binary skipped: already installed at $binary" >> "$LOG_FILE"
        ok "Ookla CLI уже установлен: ${binary}"
    fi

    speedtest_args=("$binary" --accept-license --accept-gdpr --progress=yes --ip="$source_ip")
    speedtest_retry_args=("$binary" --accept-license --accept-gdpr --progress=no --ip="$source_ip")
    if [[ -n "$server_id" ]]; then
        speedtest_args+=(--server-id="$server_id")
        speedtest_retry_args+=(--server-id="$server_id")
        ok "Сервер Speedtest: ${server_id}"
    fi
    ok "Исходящий IP теста: ${source_ip} (${source_interface})"

    echo
    stage "Запускаю Speedtest"
    output_file="$(mktemp)"
    if run_speedtest_live "$output_file" "${speedtest_args[@]}"; then
        rc=0
    else
        rc=$?
    fi
    echo
    output="$(cat "$output_file" 2>/dev/null || true)"
    if print_speedtest_result "$output"; then
        rm -f "$output_file"
        return 0
    fi
    if (( rc != 0 )); then
        if (( rc == 124 )); then
            rm -f "$output_file"
            fail "Speedtest завис дольше ${SPEEDTEST_TIMEOUT}s"
            return 1
        fi
        warn "Ookla завершился с кодом ${rc}, пробую повтор без progress."
        : > "$output_file"
        if run_speedtest_live "$output_file" "${speedtest_retry_args[@]}"; then
            rc=0
        else
            rc=$?
        fi
        echo
        output="$(cat "$output_file" 2>/dev/null || true)"
        if print_speedtest_result "$output"; then
            rm -f "$output_file"
            return 0
        fi
        if (( rc != 0 )); then
            rm -f "$output_file"
            fail "Speedtest"
            printf '%s\n' "$(speedtest_clean_output "$output")" >&2
            return "$rc"
        fi
    fi
    rm -f "$output_file"

    warn "Не смог красиво распарсить результат, оставляю сырой вывод."
    output="$(speedtest_clean_output "$output")"
    filtered="$(sed -n '/Speedtest by Ookla/,/Result URL:/p' <<< "$output")"
    if [[ -n "$filtered" ]]; then
        printf '%s\n' "$filtered"
    else
        printf '%s\n' "$output"
    fi
}

write_speedtest_ru_bind_wrapper() {
    local output_file="$1" executable="$2"
    shift 2
    {
        printf '#!/usr/bin/env bash\nexec'
        printf ' %q' "$executable" "$@"
        printf ' "$@"\n'
    } > "$output_file"
    chmod 0755 "$output_file"
}

download_speedtest_ru_bench() {
    local output_file="$1" source_ip="${2:-}"
    local -a wget_args=(--no-proxy -4 -q -O "$output_file" --timeout=20 --tries=3)
    local -a curl_args=(-q -4 --noproxy '*' -fsSL --connect-timeout 10 --max-time 45 \
        --retry 2 --retry-delay 2 -o "$output_file")

    [[ -z "$source_ip" ]] || wget_args+=("--bind-address=${source_ip}")
    if wget "${wget_args[@]}" "$SPEEDTEST_RU_URL"; then
        return 0
    fi

    warn "wget не скачал RU bench, пробую curl"
    [[ -z "$source_ip" ]] || curl_args+=(--interface "$source_ip")
    curl "${curl_args[@]}" "$SPEEDTEST_RU_URL"
}

speedtest_ru() {
    header
    need_root
    local source_ip="${1:-}" bench_script bind_dir="" route_line route_interface actual_ip
    local real_iperf3 real_ping real_wget real_curl

    stage "Запускаю Speedtest (RU)"
    select_test_source_ipv4 "$source_ip" || return 1
    source_ip="$TEST_SOURCE_IP"
    route_interface="$TEST_SOURCE_INTERFACE"
    route_line="$(ip -4 route get 1.1.1.1 from "$source_ip" 2>/dev/null || true)"
    if [[ -z "$route_line" || -z "$route_interface" ]]; then
        fail "Для ${source_ip} нет рабочего source-route. Сначала запусти настройку дополнительных IP."
        return 1
    fi
    stage "Тест через ${source_ip} (${route_interface})"
    apt_install_with_update_if_missing wget curl ca-certificates iperf3 iproute2 iputils-ping

    bench_script="$(mktemp)"
    cleanup_speedtest_ru() {
        trap - RETURN
        rm -f "$bench_script"
        [[ -z "$bind_dir" ]] || rm -rf "$bind_dir"
    }
    trap cleanup_speedtest_ru RETURN

    stage "Скачиваю ${SPEEDTEST_RU_URL}"
    if ! download_speedtest_ru_bench "$bench_script" "$source_ip"; then
        fail "Не удалось скачать RU bench через доступные сетевые пути"
        return 1
    fi
    if ! head -n 1 "$bench_script" | grep -Eq '^#!.*bash' \
        || ! grep -q '^speed_test()' "$bench_script" \
        || ! bash -n "$bench_script"; then
        fail "${SPEEDTEST_RU_URL} вернул невалидный Bash-скрипт"
        return 1
    fi

    echo "running: ${SPEEDTEST_RU_URL}${source_ip:+ source=${source_ip}}" >> "$LOG_FILE"
    real_iperf3="$(command -v iperf3)"
    real_ping="$(command -v ping)"
    real_wget="$(command -v wget)"
    real_curl="$(command -v curl)"
    bind_dir="$(mktemp -d)"
    write_speedtest_ru_bind_wrapper "$bind_dir/iperf3" "$real_iperf3" -B "$source_ip"
    write_speedtest_ru_bind_wrapper "$bind_dir/ping" "$real_ping" -I "$source_ip"
    write_speedtest_ru_bind_wrapper "$bind_dir/wget" "$real_wget" --no-proxy -4 "--bind-address=${source_ip}"
    write_speedtest_ru_bind_wrapper "$bind_dir/curl" "$real_curl" --noproxy '*' -4 --interface "$source_ip"

    actual_ip="$($real_curl -4 --noproxy '*' --interface "$source_ip" -fsS \
        --connect-timeout 5 --max-time 10 https://api.ipify.org 2>/dev/null || true)"
    if validate_ipv4 "$actual_ip"; then
        if [[ "$actual_ip" == "$source_ip" ]]; then
            ok "Внешний IP теста: ${actual_ip}"
        else
            warn "Source ${source_ip} выходит наружу как ${actual_ip} (NAT)"
        fi
    else
        warn "Не удалось проверить внешний IP, но source-route найден: ${route_line}"
    fi
    echo "speedtest-ru source=${source_ip} route=${route_line}" >> "$LOG_FILE"
    env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u all_proxy \
        PATH="${bind_dir}:${PATH}" bash "$bench_script"
}

NETTEST_DNS_BAD=0
NETTEST_HTTPS_BAD=0
NETTEST_RAW_OK=0
NETTEST_RAW_BAD=0
NETTEST_PING_BAD=0
NETTEST_WARN=0
NETTEST_SOURCE_IP=""
NETTEST_SOURCE_INTERFACE=""

network_test_badge() {
    case "$1" in
        ok) printf '%bOK%b' "$GREEN" "$NC" ;;
        warn) printf '%bWARN%b' "$YELLOW" "$NC" ;;
        fail) printf '%bFAIL%b' "$RED" "$NC" ;;
        skip) printf '%bSKIP%b' "$DIM" "$NC" ;;
        *) printf '%s' "$1" ;;
    esac
}

network_test_row() {
    local name="$1"
    local value="$2"
    local status="${3:-}"
    if [[ -n "$status" ]]; then
        printf " %-22s %b %b\n" "$name" "$value" "$(network_test_badge "$status")"
    else
        printf " %-22s %b\n" "$name" "$value"
    fi
}

network_test_short() {
    local text="$1"
    text="${text//$'\r'/ }"
    text="${text//$'\n'/ }"
    text="$(sed -E 's/[[:space:]]+/ /g; s/^[[:space:]]+//; s/[[:space:]]+$//' <<< "$text")"
    printf '%.160s' "$text"
}

network_test_resolve() {
    local host="$1"
    local ips status
    if command_exists dig; then
        ips="$(dig -4 -b "$NETTEST_SOURCE_IP" "$host" A +time=4 +tries=1 +short 2>/dev/null |
            awk '/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/' | sort -u | paste -sd ' ' - || true)"
    else
        ips="$(getent ahostsv4 "$host" 2>/dev/null | awk '{print $1}' | sort -u | paste -sd ' ' - || true)"
    fi
    if [[ -n "$ips" ]]; then
        status="ok"
    else
        status="fail"
        (( NETTEST_DNS_BAD += 1 ))
        ips="не резолвится"
    fi
    network_test_row "DNS ${host}" "$ips" "$status"
}

network_test_tcp() {
    local host="$1"
    local port="${2:-443}"
    local timeout_sec="${3:-4}"
    if command_exists python3; then
        python3 - "$NETTEST_SOURCE_IP" "$host" "$port" "$timeout_sec" >/dev/null 2>&1 <<'PY'
import socket
import sys

source_ip, host, port, timeout = sys.argv[1], sys.argv[2], int(sys.argv[3]), float(sys.argv[4])
for family, socktype, proto, _, address in socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM):
    sock = socket.socket(family, socktype, proto)
    try:
        sock.settimeout(timeout)
        sock.bind((source_ip, 0))
        sock.connect(address)
        raise SystemExit(0)
    except OSError:
        pass
    finally:
        sock.close()
raise SystemExit(1)
PY
        return $?
    fi
    command_exists nc || return 127
    nc -4 -z -s "$NETTEST_SOURCE_IP" -w "$timeout_sec" "$host" "$port" >/dev/null 2>&1
}

network_test_https() {
    local label="$1"
    local url="$2"
    local output rc status
    if ! command_exists curl; then
        network_test_row "$label" "curl не найден" "skip"
        (( NETTEST_WARN += 1 ))
        return 0
    fi

    if output="$(curl -4 --noproxy '*' --interface "$NETTEST_SOURCE_IP" -sS -o /dev/null \
        -w 'http=%{http_code} connect=%{time_connect}s tls=%{time_appconnect}s total=%{time_total}s ip=%{remote_ip}' \
        --connect-timeout 4 -m 10 "$url" 2>&1)"; then
        rc=0
    else
        rc=$?
    fi

    output="$(network_test_short "$output")"
    if (( rc == 0 )); then
        status="ok"
    else
        status="fail"
        (( NETTEST_HTTPS_BAD += 1 ))
        output="rc=${rc} ${output}"
    fi
    network_test_row "$label" "$output" "$status"
}

network_test_raw_ip() {
    local ip="$1"
    local output rc status tcp_status
    if network_test_tcp "$ip" 443 4; then
        tcp_status="tcp=ok"
    else
        tcp_status="tcp=fail"
    fi

    if ! command_exists curl; then
        network_test_row "raw ${ip}" "${tcp_status}; curl не найден" "skip"
        (( NETTEST_WARN += 1 ))
        return 0
    fi

    if output="$(curl -4 --noproxy '*' --interface "$NETTEST_SOURCE_IP" -sS -o /dev/null \
        -w 'http=%{http_code} connect=%{time_connect}s tls=%{time_appconnect}s total=%{time_total}s' \
        --resolve "raw.githubusercontent.com:443:${ip}" \
        --connect-timeout 4 -m 10 https://raw.githubusercontent.com/ 2>&1)"; then
        rc=0
    else
        rc=$?
    fi

    output="$(network_test_short "$output")"
    if (( rc == 0 )); then
        status="ok"
        (( NETTEST_RAW_OK += 1 ))
    else
        status="fail"
        (( NETTEST_RAW_BAD += 1 ))
        output="rc=${rc} ${output}"
    fi
    network_test_row "raw ${ip}" "${tcp_status}; ${output}" "$status"
}

network_test_ping() {
    local target="$1"
    local label="${2:-$1}"
    local tmp loss loss_percent rtt status ping_rc=0
    if ! command_exists ping; then
        network_test_row "ping ${label}" "ping не найден" "skip"
        (( NETTEST_WARN += 1 ))
        return 0
    fi

    tmp="$(mktemp)"
    ping -4 -I "$NETTEST_SOURCE_IP" -c 10 -i 0.2 -W 2 "$target" > "$tmp" 2>&1 || ping_rc=$?
    loss="$(awk -F',' '/packet loss/ {gsub(/^[[:space:]]+|[[:space:]]+$/, "", $3); print $3; exit}' "$tmp" 2>/dev/null || true)"
    loss_percent="$(sed -nE 's/.* ([0-9]+([.][0-9]+)?)% packet loss.*/\1/p' "$tmp" | tail -n 1)"
    [[ -z "$loss_percent" ]] || loss="${loss_percent}%"
    rtt="$(awk -F'/' '/^(rtt|round-trip)/ {print $5 " ms"; exit}' "$tmp" 2>/dev/null || true)"
    rm -f "$tmp"
    if [[ -n "$loss_percent" ]] && awk -v loss="$loss_percent" 'BEGIN { exit !(loss > 0) }'; then
        status="warn"
        (( NETTEST_PING_BAD += 1 ))
    elif (( ping_rc != 0 )) || [[ -z "$loss_percent" ]]; then
        status="warn"
        (( NETTEST_PING_BAD += 1 ))
    else
        status="ok"
    fi
    network_test_row "ping ${label}" "loss=${loss:-?}${rtt:+ avg=${rtt}}" "$status"
}

network_test_mtr() {
    local target="$1"
    local label="${2:-$1}"
    local out
    local -a mtr_args=(-4 -a "$NETTEST_SOURCE_IP" -T -P 443 -c 5 -r)
    if ! command_exists mtr; then
        network_test_row "mtr ${label}" "mtr не установлен" "skip"
        return 0
    fi
    out="$(mtr "${mtr_args[@]}" "$target" 2>/dev/null | tail -n 4 | sed 's/^[[:space:]]*//' | paste -sd ' | ' - || true)"
    network_test_row "mtr ${label}" "$(network_test_short "${out:-нет вывода}")"
}

network_test_conntrack() {
    local count maximum percent status="ok" recent_full=0
    count="$(sysctl -n net.netfilter.nf_conntrack_count 2>/dev/null || true)"
    maximum="$(sysctl -n net.netfilter.nf_conntrack_max 2>/dev/null || true)"
    if [[ ! "$count" =~ ^[0-9]+$ || ! "$maximum" =~ ^[0-9]+$ || "$maximum" -le 0 ]]; then
        network_test_row "conntrack" "не используется" "skip"
        return 0
    fi

    percent=$(( count * 100 / maximum ))
    if (( count >= maximum || percent >= 95 )); then
        status="fail"
        (( NETTEST_CONNTRACK_BAD += 1 ))
    elif (( percent >= 75 )); then
        status="warn"
        (( NETTEST_WARN += 1 ))
    fi
    network_test_row "conntrack" "${count}/${maximum} (${percent}%)" "$status"

    if dmesg 2>/dev/null | tail -n 200 | grep -F 'nf_conntrack: table full, dropping packet' >/dev/null; then
        recent_full=1
    fi
    if (( recent_full == 1 )); then
        network_test_row "conntrack drops" "в последних kernel-сообщениях был table full" "warn"
        (( NETTEST_WARN += 1 ))
    fi
}

network_test_extra_target() {
    local target="$1"
    [[ -n "$target" ]] || return 0
    echo
    echo -e "${BOLD}${PURPLE}[ TARGET: ${target} ]${NC}"

    if [[ "$target" =~ ^https?:// ]]; then
        network_test_https "$target" "$target"
        return 0
    fi

    if [[ "$target" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        if network_test_tcp "$target" 443 4; then
            network_test_row "tcp ${target}:443" "порт открыт" "ok"
        else
            network_test_row "tcp ${target}:443" "нет соединения" "fail"
            (( NETTEST_HTTPS_BAD += 1 ))
        fi
        network_test_ping "$target" "$target"
        return 0
    fi

    network_test_resolve "$target"
    network_test_https "https ${target}" "https://${target}/"
    network_test_mtr "$target" "$target"
}

network_test() {
    header
    local iface route_line default_route src_ip mtu dns_line host gateway ip target requested_source_ip
    local -a raw_ips default_hosts extra_targets
    requested_source_ip="${KTO_TEST_SOURCE_IP:-}"
    if [[ "${1:-}" == "--source-ip" ]]; then
        if (( $# < 2 )); then
            fail "После --source-ip нужен IPv4"
            return 1
        fi
        requested_source_ip="$2"
        shift 2
    fi
    select_test_source_ipv4 "$requested_source_ip" || return 1
    NETTEST_SOURCE_IP="$TEST_SOURCE_IP"
    NETTEST_SOURCE_INTERFACE="$TEST_SOURCE_INTERFACE"
    extra_targets=("$@")
    raw_ips=(185.199.108.133 185.199.109.133 185.199.110.133 185.199.111.133)
    default_hosts=(raw.githubusercontent.com github.com api.github.com)

    NETTEST_DNS_BAD=0
    NETTEST_HTTPS_BAD=0
    NETTEST_RAW_OK=0
    NETTEST_RAW_BAD=0
    NETTEST_PING_BAD=0
    NETTEST_CONNTRACK_BAD=0
    NETTEST_WARN=0

    echo -e "${BOLD}${PURPLE}[ СЕТЬ ]${NC}"
    route_line="$(ip -4 route get 1.1.1.1 from "$NETTEST_SOURCE_IP" 2>/dev/null || true)"
    iface="$(awk '{for (i=1; i<=NF; i++) if ($i=="dev") {print $(i+1); exit}}' <<< "$route_line")"
    src_ip="$(awk '{for (i=1; i<=NF; i++) if ($i=="src") {print $(i+1); exit}}' <<< "$route_line")"
    [[ -n "$src_ip" ]] || src_ip="$NETTEST_SOURCE_IP"
    gateway="$(awk '{for (i=1; i<=NF; i++) if ($i=="via") {print $(i+1); exit}}' <<< "$route_line")"
    default_route="$(ip -4 route show default 2>/dev/null | head -n 1 || true)"
    if [[ -n "$iface" ]]; then
        mtu="$(ip -o link show dev "$iface" 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i=="mtu") {print $(i+1); exit}}' || true)"
    else
        mtu=""
    fi
    network_test_row "interface" "${iface:--}${src_ip:+ src=${src_ip}}${mtu:+ mtu=${mtu}}"
    network_test_row "source route" "${route_line:--}"
    network_test_row "default route" "${default_route:--}"

    if command_exists resolvectl; then
        dns_line="$(resolvectl dns 2>/dev/null | sed -E 's/^[[:space:]]+//' | paste -sd '; ' - || true)"
    else
        dns_line="$(awk '/^nameserver/ {print $2}' /etc/resolv.conf 2>/dev/null | paste -sd ' ' - || true)"
    fi
    network_test_row "dns servers" "${dns_line:--}"

    echo
    echo -e "${BOLD}${PURPLE}[ DNS ]${NC}"
    for host in "${default_hosts[@]}"; do
        network_test_resolve "$host"
    done

    echo
    echo -e "${BOLD}${PURPLE}[ HTTPS ]${NC}"
    network_test_https "raw" "https://raw.githubusercontent.com/"
    network_test_https "github" "https://github.com/"
    network_test_https "api.github" "https://api.github.com/"
    network_test_https "cloudflare" "https://1.1.1.1/cdn-cgi/trace"
    network_test_https "google dns" "https://8.8.8.8/"

    echo
    echo -e "${BOLD}${PURPLE}[ RAW GITHUB IP ]${NC}"
    for ip in "${raw_ips[@]}"; do
        network_test_raw_ip "$ip"
    done

    echo
    echo -e "${BOLD}${PURPLE}[ CONNTRACK ]${NC}"
    network_test_conntrack

    echo
    echo -e "${BOLD}${PURPLE}[ LOSS ]${NC}"
    [[ -n "$gateway" ]] && network_test_ping "$gateway" "gateway"
    network_test_ping "1.1.1.1" "1.1.1.1"
    network_test_ping "8.8.8.8" "8.8.8.8"
    network_test_mtr "raw.githubusercontent.com" "raw"

    for target in "${extra_targets[@]}"; do
        network_test_extra_target "$target"
    done

    echo
    echo -e "${BOLD}${PURPLE}[ ИТОГ ]${NC}"
    if (( NETTEST_DNS_BAD > 0 )); then
        network_test_row "DNS" "есть проблемы резолва (${NETTEST_DNS_BAD})" "fail"
    else
        network_test_row "DNS" "резолвится" "ok"
    fi

    if (( NETTEST_RAW_BAD > 0 && NETTEST_RAW_OK > 0 )); then
        network_test_row "raw GitHub" "часть IP живая, часть тупит: похоже на маршрут/Fastly" "warn"
    elif (( NETTEST_RAW_BAD > 0 )); then
        network_test_row "raw GitHub" "все raw IP плохие" "fail"
    else
        network_test_row "raw GitHub" "все raw IP отвечают" "ok"
    fi

    if (( NETTEST_HTTPS_BAD > 0 )); then
        network_test_row "HTTPS" "есть таймауты/ошибки (${NETTEST_HTTPS_BAD})" "fail"
    else
        network_test_row "HTTPS" "базовые цели открываются" "ok"
    fi

    if (( NETTEST_PING_BAD > 0 )); then
        network_test_row "ICMP" "есть потери/таймауты, но ICMP у провайдера может резаться" "warn"
    else
        network_test_row "ICMP" "без явных потерь" "ok"
    fi

    if (( NETTEST_CONNTRACK_BAD > 0 )); then
        network_test_row "conntrack" "переполнен или уже дропал пакеты; запусти conntrack-fix" "fail"
    else
        network_test_row "conntrack" "нет признаков переполнения" "ok"
    fi

    if (( NETTEST_DNS_BAD > 0 || NETTEST_HTTPS_BAD > 0 || NETTEST_RAW_BAD > 0 || NETTEST_CONNTRACK_BAD > 0 )); then
        echo
        if (( NETTEST_CONNTRACK_BAD > 0 )); then
            warn "Conntrack переполнен: kernel отбрасывает новые пакеты. Запусти: kto.sh conntrack-fix"
        fi
        if (( NETTEST_DNS_BAD > 0 || NETTEST_HTTPS_BAD > 0 || NETTEST_RAW_BAD > 0 )); then
            warn "Если github/api живые, а raw IP выборочно таймаутятся - это обычно маршрут провайдера до Fastly/GitHub, а не Ubuntu."
            warn "Для временного костыля можно прибить raw.githubusercontent.com к рабочему IP из блока RAW GITHUB IP."
        fi
        return 0
    fi

    echo
    ok "Сеть выглядит нормально по базовым проверкам."
}

tspu_ip_tcp_probe() {
    local source_ip="$1"
    local target_ip="$2"
    local port="$3"
    local timeout_sec="${4:-3}"
    local attempts="${5:-2}"
    local output state details

    if ! command_exists python3; then
        network_test_row "TCP ${port}" "python3 не найден" "skip"
        return 4
    fi

    if ! output="$(python3 - "$source_ip" "$target_ip" "$port" "$timeout_sec" "$attempts" 2>&1 <<'PY'
import errno
import socket
import sys
import time

source_ip = sys.argv[1]
target_ip = sys.argv[2]
port = int(sys.argv[3])
timeout = float(sys.argv[4])
attempts = int(sys.argv[5])
outcomes = []
latencies = []
last_error = "-"

for attempt in range(attempts):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    started = time.monotonic()
    try:
        sock.bind((source_ip, 0))
        code = sock.connect_ex((target_ip, port))
        elapsed_ms = (time.monotonic() - started) * 1000
        latencies.append(elapsed_ms)
        if code == 0:
            outcomes.append("open")
        elif code == errno.ECONNREFUSED:
            outcomes.append("refused")
            last_error = "ECONNREFUSED"
        elif code == errno.ETIMEDOUT:
            outcomes.append("timeout")
            last_error = "ETIMEDOUT"
        else:
            outcomes.append("error")
            last_error = errno.errorcode.get(code, "ERR" + str(code))
    except socket.timeout:
        outcomes.append("timeout")
        last_error = "ETIMEDOUT"
    except OSError as exc:
        outcomes.append("error")
        last_error = errno.errorcode.get(exc.errno or 0, exc.__class__.__name__)
    finally:
        sock.close()
    if attempt + 1 < attempts:
        time.sleep(0.15)

opened = outcomes.count("open")
refused = outcomes.count("refused")
timed_out = outcomes.count("timeout")
failed = outcomes.count("error")
if opened == attempts:
    state = "open"
elif opened or (refused and refused < attempts):
    state = "unstable"
elif refused == attempts:
    state = "closed"
elif timed_out == attempts:
    state = "timeout"
else:
    state = "error"

parts = [
    "open={}/{}".format(opened, attempts),
    "refused={}".format(refused),
    "timeout={}".format(timed_out),
]
if failed:
    parts.append("error={}".format(failed))
if latencies:
    parts.append("avg={:.1f}ms".format(sum(latencies) / len(latencies)))
if last_error != "-":
    parts.append("last={}".format(last_error))
print(state + "\t" + " ".join(parts))
PY
)"; then
        network_test_row "TCP ${port}" "probe error: $(network_test_short "$output")" "fail"
        return 4
    fi

    IFS=$'\t' read -r state details <<< "$output"
    case "$state" in
        open)
            network_test_row "TCP ${port}" "$details" "ok"
            return 0
            ;;
        unstable)
            network_test_row "TCP ${port}" "$details" "warn"
            return 1
            ;;
        closed)
            network_test_row "TCP ${port}" "$details" "warn"
            return 2
            ;;
        timeout)
            network_test_row "TCP ${port}" "$details" "fail"
            return 3
            ;;
        *)
            network_test_row "TCP ${port}" "${details:-неизвестная ошибка}" "fail"
            return 4
            ;;
    esac
}

TSPU_TARGET_IP=""
TSPU_TARGET_PORT=""
TSPU_TARGET_HAS_PORT=0

parse_tspu_ipv4_target() {
    local raw="${1:-}" ip port

    raw="$(trim_whitespace "$raw")"
    raw="${raw//[[:space:]]/}"
    [[ -n "$raw" ]] || return 1

    if [[ "$raw" == *:* ]]; then
        [[ "$raw" != *:*:* ]] || return 1
        ip="${raw%%:*}"
        port="${raw#*:}"
        validate_ipv4 "$ip" || return 1
        [[ "$port" =~ ^[0-9]{1,5}$ ]] || return 1
        port=$(( 10#$port ))
        (( port >= 1 && port <= 65535 )) || return 1
        TSPU_TARGET_PORT="$port"
        TSPU_TARGET_HAS_PORT=1
    else
        ip="$raw"
        validate_ipv4 "$ip" || return 1
        TSPU_TARGET_PORT=""
        TSPU_TARGET_HAS_PORT=0
    fi

    TSPU_TARGET_IP="$ip"
}

MTR_BATCH_TARGET_COUNT=0
MTR_BATCH_INVALID_COUNT=0
MTR_BATCH_DUPLICATE_COUNT=0

parse_mtr_batch_targets() {
    local input_file="$1"
    local output_file="$2"
    local line raw token ip port label key current_label=""
    local line_number=0 max_targets="${KTO_MTR_BATCH_MAX_TARGETS:-64}"
    local -A seen=()

    [[ "$max_targets" =~ ^[0-9]+$ ]] || max_targets=64
    (( max_targets >= 1 && max_targets <= 256 )) || max_targets=64
    MTR_BATCH_TARGET_COUNT=0
    MTR_BATCH_INVALID_COUNT=0
    MTR_BATCH_DUPLICATE_COUNT=0
    : > "$output_file"

    while IFS= read -r raw || [[ -n "$raw" ]]; do
        (( line_number += 1 ))
        line="${raw%$'\r'}"
        line="$(trim_whitespace "$line")"
        [[ -n "$line" ]] || continue
        [[ "$line" == \#* ]] && continue
        case "$line" in
            done|DONE|Done|готово|ГОТОВО|Готово|end|END|конец|КОНЕЦ) continue ;;
        esac

        token=""
        if [[ "$line" =~ ([0-9]{1,3}([.][0-9]{1,3}){3})(:([^[:space:]]+))? ]]; then
            token="${BASH_REMATCH[0]}"
        elif [[ "$line" == *: ]]; then
            current_label="$(trim_whitespace "${line%:}")"
            if [[ -z "$current_label" ]]; then
                fail "Строка ${line_number}: пустое название группы"
                (( MTR_BATCH_INVALID_COUNT += 1 ))
            fi
            continue
        else
            fail "Строка ${line_number}: не найден IPv4 или IPv4:порт: ${line}"
            (( MTR_BATCH_INVALID_COUNT += 1 ))
            continue
        fi

        if ! parse_tspu_ipv4_target "$token"; then
            fail "Строка ${line_number}: некорректная цель ${token}"
            (( MTR_BATCH_INVALID_COUNT += 1 ))
            continue
        fi
        ip="$TSPU_TARGET_IP"
        port="${TSPU_TARGET_PORT:-443}"
        key="${ip}:${port}"
        if [[ -n "${seen[$key]:-}" ]]; then
            (( MTR_BATCH_DUPLICATE_COUNT += 1 ))
            continue
        fi
        if (( MTR_BATCH_TARGET_COUNT >= max_targets )); then
            fail "Строка ${line_number}: превышен лимит ${max_targets} целей"
            (( MTR_BATCH_INVALID_COUNT += 1 ))
            continue
        fi

        label="${line/"$token"/}"
        label="$(sed -E 's/^[[:space:]]*[-|:=>]+[[:space:]]*//; s/[[:space:]]*[-|:=>]+[[:space:]]*$//' <<< "$label")"
        label="$(trim_whitespace "$label")"
        label="${label//$'\t'/ }"
        [[ -n "$label" ]] || label="$current_label"
        [[ -n "$label" ]] || label="цель $(( MTR_BATCH_TARGET_COUNT + 1 ))"
        label="$(printf '%s' "$label" | cut -c1-80)"

        seen["$key"]=1
        (( MTR_BATCH_TARGET_COUNT += 1 ))
        printf '%s\t%s\t%s\n' "$label" "$ip" "$port" >> "$output_file"
    done < "$input_file"

    if (( MTR_BATCH_TARGET_COUNT == 0 )); then
        fail "Не найдено ни одной корректной цели для MTR"
        return 1
    fi
    if (( MTR_BATCH_INVALID_COUNT > 0 )); then
        fail "Исправь некорректные строки: ${MTR_BATCH_INVALID_COUNT}"
        return 1
    fi
}

collect_mtr_batch_input() {
    local output_file="$1"
    shift
    local line

    : > "$output_file"
    if (( $# > 0 )); then
        printf '%s\n' "$@" > "$output_file"
    elif [[ ! -t 0 ]]; then
        cat > "$output_file"
    else
        echo -e "${BOLD}${PURPLE}[ ЦЕЛИ TCP-MTR ]${NC}"
        echo "Вставь IPv4:порт по одному на строку. Можно указывать подписи и группы:"
        echo "  95.85.252.203:443 - клиент 1"
        echo "  клиент 5:"
        echo "  82.27.0.247:8443"
        echo "Пустые строки разрешены. Для запуска введи отдельной строкой: ГОТОВО"
        echo
        while IFS= read -r line; do
            line="${line%$'\r'}"
            case "$line" in
                done|DONE|Done|готово|ГОТОВО|Готово|end|END|конец|КОНЕЦ) break ;;
            esac
            printf '%s\n' "$line" >> "$output_file"
        done
    fi

    if [[ ! -s "$output_file" ]]; then
        fail "Список целей пуст"
        return 1
    fi
}

run_mtr_batch_target() {
    local index="$1"
    local label="$2"
    local source_ip="$3"
    local source_interface="$4"
    local target_ip="$5"
    local target_port="$6"
    local cycles="$7"
    local interval="$8"
    local max_hops="$9"
    local timeout_sec="${10}"
    local result_dir="${11}"
    local result_file status_file route_line route_interface route_source rc=0

    printf -v result_file '%s/%03d.txt' "$result_dir" "$index"
    printf -v status_file '%s/%03d.status' "$result_dir" "$index"
    {
        echo "===== ${label} | ${target_ip}:${target_port} ====="
        echo "Источник: ${source_ip} (${source_interface})"
        if ! route_line="$(ip -4 route get "$target_ip" from "$source_ip" 2>&1)"; then
            echo "Маршрут: ошибка: ${route_line}"
            printf '65\n' > "$status_file"
            return 0
        fi
        route_interface="$(awk '{for (i=1; i<=NF; i++) if ($i=="dev") {print $(i+1); exit}}' <<< "$route_line")"
        route_source="$(awk '{for (i=1; i<=NF; i++) if ($i=="from" || $i=="src") {print $(i+1); exit}}' <<< "$route_line")"
        echo "Маршрут: ${route_line}"
        if [[ "$route_interface" != "$source_interface" || ( -n "$route_source" && "$route_source" != "$source_ip" ) ]]; then
            echo "Ошибка: маршрут ушёл не через ${source_ip}/${source_interface}"
            printf '66\n' > "$status_file"
            return 0
        fi
        echo

        if run_bounded_command "$timeout_sec" "${SUDO[@]}" mtr \
            -4 -a "$source_ip" -T -P "$target_port" -c "$cycles" -i "$interval" \
            -m "$max_hops" -r -w -b "$target_ip"; then
            rc=0
        else
            rc=$?
        fi
        echo
        if (( rc == 0 )); then
            echo "Статус: завершено"
        elif (( rc == 124 || rc == 137 )); then
            echo "Статус: таймаут ${timeout_sec}s"
        else
            echo "Статус: mtr завершился с кодом ${rc}"
        fi
        printf '%s\n' "$rc" > "$status_file"
    } > "$result_file" 2>&1
    return 0
}

run_mtr_batch() {
    header
    local requested_source_ip="${KTO_TEST_SOURCE_IP:-}"
    local source_ip source_interface
    local cycles="${KTO_MTR_BATCH_CYCLES:-100}"
    local interval="${KTO_MTR_BATCH_INTERVAL:-0.2}"
    local parallel="${KTO_MTR_BATCH_PARALLEL:-4}"
    local max_hops="${KTO_MTR_BATCH_MAX_HOPS:-30}"
    local timeout_sec="${KTO_MTR_BATCH_TIMEOUT_SEC:-90}"
    local result_dir raw_file targets_file label target_ip target_port
    local index=0 completed=0 failed=0 pid status result_file status_file
    local -a pids=()

    if [[ "$MACHINE_MODE" == "panel" ]]; then
        fail "Пакетный TCP-MTR доступен для node и whitelist."
        return 1
    fi
    [[ "$cycles" =~ ^[0-9]+$ ]] && (( cycles >= 10 && cycles <= 500 )) || cycles=100
    [[ "$parallel" =~ ^[0-9]+$ ]] && (( parallel >= 1 && parallel <= 8 )) || parallel=4
    [[ "$max_hops" =~ ^[0-9]+$ ]] && (( max_hops >= 5 && max_hops <= 64 )) || max_hops=30
    [[ "$timeout_sec" =~ ^[0-9]+$ ]] && (( timeout_sec >= 20 && timeout_sec <= 600 )) || timeout_sec=90
    [[ "$interval" =~ ^(0[.][1-9][0-9]*|[1-9][0-9]*([.][0-9]+)?)$ ]] || interval=0.2

    select_test_source_ipv4 "$requested_source_ip" || return 1
    source_ip="$TEST_SOURCE_IP"
    source_interface="$TEST_SOURCE_INTERFACE"
    need_root
    must "Установка TCP-MTR" apt_install_with_update_if_missing iproute2 mtr-tiny

    result_dir="$(mktemp -d "${TMPDIR:-/tmp}/kto-mtr-batch.XXXXXX")" || {
        fail "Не удалось создать каталог результатов"
        return 1
    }
    chmod 0755 "$result_dir" 2>/dev/null || true
    raw_file="${result_dir}/input.txt"
    targets_file="${result_dir}/targets.tsv"
    if ! collect_mtr_batch_input "$raw_file" "$@"; then
        return 1
    fi
    if ! parse_mtr_batch_targets "$raw_file" "$targets_file"; then
        warn "Исходный ввод сохранён: ${raw_file}"
        return 1
    fi
    (( MTR_BATCH_DUPLICATE_COUNT == 0 )) || warn "Повторяющихся целей пропущено: ${MTR_BATCH_DUPLICATE_COUNT}"

    echo
    echo -e "${BOLD}${PURPLE}[ ПАКЕТНЫЙ TCP-MTR ]${NC}"
    network_test_row "Исходящий IP" "$source_ip"
    network_test_row "Интерфейс" "$source_interface"
    network_test_row "Целей" "$MTR_BATCH_TARGET_COUNT"
    network_test_row "Параллельно" "$parallel"
    network_test_row "Проб на цель" "$cycles"
    network_test_row "Результаты" "$result_dir"
    echo

    while IFS=$'\t' read -r label target_ip target_port; do
        (( index += 1 ))
        stage "[${index}/${MTR_BATCH_TARGET_COUNT}] ${label} | ${target_ip}:${target_port}"
        run_mtr_batch_target "$index" "$label" "$source_ip" "$source_interface" \
            "$target_ip" "$target_port" "$cycles" "$interval" "$max_hops" \
            "$timeout_sec" "$result_dir" &
        pids+=("$!")
        if (( ${#pids[@]} >= parallel )); then
            wait "${pids[0]}" || true
            pids=("${pids[@]:1}")
        fi
    done < "$targets_file"
    for pid in "${pids[@]}"; do
        wait "$pid" || true
    done

    echo
    echo -e "${BOLD}${PURPLE}[ РЕЗУЛЬТАТЫ TCP-MTR ]${NC}"
    for (( index=1; index<=MTR_BATCH_TARGET_COUNT; index++ )); do
        printf -v result_file '%s/%03d.txt' "$result_dir" "$index"
        printf -v status_file '%s/%03d.status' "$result_dir" "$index"
        echo
        if [[ -s "$result_file" ]]; then
            cat "$result_file"
        else
            echo "===== цель ${index} ====="
            echo "Статус: результат не создан"
        fi
        status="$(cat "$status_file" 2>/dev/null || echo 255)"
        if [[ "$status" == 0 ]]; then
            (( completed += 1 ))
        else
            (( failed += 1 ))
        fi
    done

    echo
    echo -e "${BOLD}${PURPLE}[ ИТОГ ]${NC}"
    network_test_row "Завершено" "${completed}/${MTR_BATCH_TARGET_COUNT}" "$([[ $failed -eq 0 ]] && echo ok || echo warn)"
    network_test_row "Файлы" "$result_dir"
    if (( failed > 0 )); then
        warn "Не завершилось целей: ${failed}. Детали сохранены в ${result_dir}"
        return 1
    fi
    ok "TCP-MTR завершён для ${completed} целей"
}

tspu_ip_http_probe() {
    local source_ip="$1"
    local target_ip="$2"
    local scheme="$3"
    local port="$4"
    local label="${scheme^^} ${port}"
    local url="${scheme}://${target_ip}:${port}/"
    local output rc status
    local -a curl_args=(
        -q -4 --noproxy '*' --interface "$source_ip"
        -sS -o /dev/null
        -w 'http=%{http_code} connect=%{time_connect}s tls=%{time_appconnect}s total=%{time_total}s remote=%{remote_ip}'
        --connect-timeout 4 --max-time 8
    )

    if ! command_exists curl; then
        network_test_row "$label" "curl не найден" "skip"
        return 4
    fi
    [[ "$scheme" == "https" ]] && curl_args+=(-k)

    if output="$(curl "${curl_args[@]}" "$url" 2>&1)"; then
        rc=0
    else
        rc=$?
    fi
    output="$(network_test_short "$output")"

    case "$rc" in
        0)
            status="ok"
            ;;
        7)
            status="warn"
            output="rc=7 порт закрыт или соединение отклонено; ${output}"
            ;;
        28)
            status="fail"
            output="rc=28 таймаут; ${output}"
            ;;
        35|52|56)
            status="warn"
            output="rc=${rc} TCP достигнут, протокол не ответил; ${output}"
            ;;
        *)
            status="fail"
            output="rc=${rc} ${output}"
            ;;
    esac
    network_test_row "$label" "$output" "$status"

    case "$rc" in
        0) return 0 ;;
        7|35|52|56) return 2 ;;
        28) return 3 ;;
        *) return 4 ;;
    esac
}

tspu_ip_path_mtu_probe() {
    local source_ip="$1"
    local target_ip="$2"
    local payload found_payload=""
    local -a payloads=(1472 1400 1200)

    if ! command_exists ping; then
        network_test_row "Path MTU" "ping не найден" "skip"
        return 0
    fi

    for payload in "${payloads[@]}"; do
        if run_bounded_command 5 ping -4 -I "$source_ip" -c 1 -W 2 -M do -s "$payload" \
            "$target_ip" >/dev/null 2>&1; then
            found_payload="$payload"
            break
        fi
    done

    if [[ -z "$found_payload" ]]; then
        network_test_row "Path MTU" "не определить: цель может блокировать ICMP" "skip"
    elif (( found_payload == 1472 )); then
        network_test_row "Path MTU" "$(( found_payload + 28 )) B проходит" "ok"
    else
        network_test_row "Path MTU" "не меньше $(( found_payload + 28 )) B; 1500 B не прошёл" "warn"
    fi
}

tspu_ip_trace() {
    local source_ip="$1"
    local target_ip="$2"
    local port="${3:-443}"
    local output rc

    echo
    echo -e "${BOLD}${PURPLE}[ TCP-ТРАССА :${port} ]${NC}"
    if ! command_exists mtr; then
        network_test_row "mtr" "mtr не установлен" "skip"
        return 0
    fi

    if output="$(run_bounded_command 25 "${SUDO[@]}" mtr -4 -n -a "$source_ip" \
        -T -P "$port" -c 5 -m 20 -r -w "$target_ip" 2>&1)"; then
        rc=0
    else
        rc=$?
    fi
    output="$(sed -n '1,22p' <<< "$output")"
    if [[ -n "$output" ]]; then
        printf '%s\n' "$output"
    else
        network_test_row "mtr" "нет вывода" "warn"
    fi
    (( rc == 0 )) || warn "mtr завершился с кодом ${rc}; промежуточные узлы могут не отвечать на probe."
}

run_tspu_ip_test() {
    header
    local requested_source_ip="${1:-}" target_input="${2:-}" target_ip target_port="" target_label
    local target_has_port=0
    local source_ip source_interface route_line route_interface route_source
    local tcp80_rc=4 tcp443_rc=4 tcp_target_rc=4 http_rc=4 https_rc=4 trace_port=443 ping_ok=0
    local tcp_open=0 tcp_reachable=0 tcp_timeout=0 tcp_total=0 rc
    local -a tcp_results=()
    local -a packages=(curl iproute2 iputils-ping python3)

    if [[ "$MACHINE_MODE" == "panel" ]]; then
        fail "Проверка ТСПУ (IP) доступна для node и whitelist."
        return 1
    fi

    select_test_source_ipv4 "$requested_source_ip" || return 1
    source_ip="$TEST_SOURCE_IP"
    source_interface="$TEST_SOURCE_INTERFACE"

    target_input="$(trim_whitespace "$target_input")"
    while ! parse_tspu_ipv4_target "$target_input"; do
        [[ -z "$target_input" ]] || fail "Некорректная цель: ${target_input}. Нужен IPv4 или IPv4:порт."
        target_input="$(trim_whitespace "$(ask_text "Целевой IPv4 или IPv4:порт")")"
    done
    target_ip="$TSPU_TARGET_IP"
    target_port="$TSPU_TARGET_PORT"
    target_has_port="$TSPU_TARGET_HAS_PORT"
    target_label="$target_ip"
    (( target_has_port == 0 )) || target_label+=":${target_port}"

    need_root
    command_exists mtr || packages+=(mtr-tiny)
    must "Установка зависимостей проверки ТСПУ (IP)" \
        apt_install_with_update_if_missing "${packages[@]}"

    NETTEST_SOURCE_IP="$source_ip"
    NETTEST_SOURCE_INTERFACE="$source_interface"
    NETTEST_PING_BAD=0
    NETTEST_WARN=0

    echo -e "${BOLD}${PURPLE}[ ПРОВЕРКА ТСПУ (IP) ]${NC}"
    network_test_row "Исходящий IP" "$source_ip"
    network_test_row "Интерфейс" "$source_interface"
    network_test_row "Целевой IP" "$target_ip"
    (( target_has_port == 0 )) || network_test_row "Целевой порт" "$target_port"

    if ! route_line="$(ip -4 route get "$target_ip" from "$source_ip" 2>&1)"; then
        network_test_row "Маршрут" "$(network_test_short "$route_line")" "fail"
        fail "До ${target_ip} нет маршрута от ${source_ip}"
        return 1
    fi
    route_interface="$(awk '{for (i=1; i<=NF; i++) if ($i=="dev") {print $(i+1); exit}}' <<< "$route_line")"
    route_source="$(awk '{for (i=1; i<=NF; i++) if ($i=="from" || $i=="src") {print $(i+1); exit}}' <<< "$route_line")"
    if [[ "$route_interface" != "$source_interface" || ( -n "$route_source" && "$route_source" != "$source_ip" ) ]]; then
        network_test_row "Маршрут" "$(network_test_short "$route_line")" "fail"
        fail "Маршрут ушёл не через выбранный IP/интерфейс; тест остановлен."
        return 1
    fi
    network_test_row "Маршрут" "$(network_test_short "$route_line")" "ok"

    echo
    echo -e "${BOLD}${PURPLE}[ ДОСТУПНОСТЬ ]${NC}"
    network_test_ping "$target_ip" "$target_ip"
    (( NETTEST_PING_BAD == 0 )) && ping_ok=1

    if (( target_has_port == 1 )); then
        if tspu_ip_tcp_probe "$source_ip" "$target_ip" "$target_port"; then tcp_target_rc=0; else tcp_target_rc=$?; fi
        tcp_results+=("$tcp_target_rc")
        if tspu_ip_http_probe "$source_ip" "$target_ip" http "$target_port"; then http_rc=0; else http_rc=$?; fi
        if tspu_ip_http_probe "$source_ip" "$target_ip" https "$target_port"; then https_rc=0; else https_rc=$?; fi
        trace_port="$target_port"
    else
        if tspu_ip_tcp_probe "$source_ip" "$target_ip" 80; then tcp80_rc=0; else tcp80_rc=$?; fi
        if tspu_ip_tcp_probe "$source_ip" "$target_ip" 443; then tcp443_rc=0; else tcp443_rc=$?; fi
        tcp_results+=("$tcp80_rc" "$tcp443_rc")
        if tspu_ip_http_probe "$source_ip" "$target_ip" http 80; then http_rc=0; else http_rc=$?; fi
        if tspu_ip_http_probe "$source_ip" "$target_ip" https 443; then https_rc=0; else https_rc=$?; fi
    fi
    tspu_ip_path_mtu_probe "$source_ip" "$target_ip"

    if (( target_has_port == 0 && tcp443_rc >= 3 && tcp80_rc < 3 )); then
        trace_port=80
    fi
    tspu_ip_trace "$source_ip" "$target_ip" "$trace_port"

    tcp_total="${#tcp_results[@]}"
    for rc in "${tcp_results[@]}"; do
        case "$rc" in
            0)
                (( tcp_open += 1 ))
                (( tcp_reachable += 1 ))
                ;;
            1|2) (( tcp_reachable += 1 )) ;;
            3) (( tcp_timeout += 1 )) ;;
        esac
    done

    echo
    echo -e "${BOLD}${PURPLE}[ ИТОГ ]${NC}"
    if (( tcp_open > 0 )); then
        network_test_row "Сетевой путь" "открытых TCP-портов: ${tcp_open}/${tcp_total}" "ok"
        (( tcp_timeout == 0 )) || network_test_row "Фильтрация" "TCP-порт уходит в таймаут" "warn"
    elif (( tcp_reachable > 0 )); then
        network_test_row "Сетевой путь" "цель отвечает RST или нестабильно" "warn"
    elif (( ping_ok == 1 )); then
        if (( target_has_port == 1 )); then
            network_test_row "Фильтрация" "ICMP проходит, TCP ${target_port} не отвечает" "warn"
        else
            network_test_row "Фильтрация" "ICMP проходит, TCP 80/443 не отвечает" "warn"
        fi
    else
        if (( target_has_port == 1 )); then
            network_test_row "Сетевой путь" "нет ответа по ICMP и TCP ${target_port}" "fail"
        else
            network_test_row "Сетевой путь" "нет ответа по ICMP и TCP 80/443" "fail"
        fi
    fi

    if (( target_has_port == 1 && tcp_target_rc == 0 && http_rc != 0 && https_rc != 0 )); then
        network_test_row "HTTP(S) ${target_port}" "TCP открыт, прикладной ответ не получен" "warn"
        warn "На порту может быть не HTTP(S) либо сервер требует доменный SNI. Это само по себе не означает блокировку."
    elif (( target_has_port == 0 && tcp443_rc == 0 && https_rc != 0 )); then
        network_test_row "HTTPS" "TCP 443 открыт, но запрос по IP не завершился" "warn"
        warn "Сервер может требовать доменный SNI; это само по себе не означает блокировку."
    elif (( http_rc == 0 || https_rc == 0 )); then
        network_test_row "HTTP(S)" "получен прикладной ответ" "ok"
    fi

    if (( target_has_port == 1 )); then
        echo "tspu-ip source=${source_ip} interface=${source_interface} target=${target_label} tcp=${tcp_target_rc} http=${http_rc} https=${https_rc}" >> "$LOG_FILE" 2>/dev/null || true
    else
        echo "tspu-ip source=${source_ip} interface=${source_interface} target=${target_ip} tcp80=${tcp80_rc} tcp443=${tcp443_rc} http=${http_rc} https=${https_rc}" >> "$LOG_FILE" 2>/dev/null || true
    fi
    warn "Один замер не доказывает ТСПУ. Для сравнения повтори ту же цель с другим исходящим IP."
    ok "Проверка ${source_ip} -> ${target_label} завершена"
}

DPI_RESOLV_SNAPSHOT_DIR=""
DPI_RESOLV_CHANGED=0

dpi_detector_snapshot_resolver() {
    [[ -z "$DPI_RESOLV_SNAPSHOT_DIR" ]] || return 0

    DPI_RESOLV_SNAPSHOT_DIR="$(mktemp -d)"
    if "${SUDO[@]}" test -e "$DPI_RESOLV_CONF_FILE" 2>/dev/null ||
        "${SUDO[@]}" test -L "$DPI_RESOLV_CONF_FILE" 2>/dev/null; then
        if ! "${SUDO[@]}" cp -a "$DPI_RESOLV_CONF_FILE" "${DPI_RESOLV_SNAPSHOT_DIR}/resolv.conf" >> "$LOG_FILE" 2>&1; then
            rm -rf "$DPI_RESOLV_SNAPSHOT_DIR"
            DPI_RESOLV_SNAPSHOT_DIR=""
            fail "Не удалось сохранить текущий /etc/resolv.conf"
            return 1
        fi
        : > "${DPI_RESOLV_SNAPSHOT_DIR}/present"
    else
        : > "${DPI_RESOLV_SNAPSHOT_DIR}/missing"
    fi
}

dpi_detector_restore_resolver() {
    local snapshot_dir="$DPI_RESOLV_SNAPSHOT_DIR" rc=0
    [[ -n "$snapshot_dir" && -d "$snapshot_dir" ]] || return 0

    if (( DPI_RESOLV_CHANGED == 1 )); then
        if ! "${SUDO[@]}" rm -f "$DPI_RESOLV_CONF_FILE" >> "$LOG_FILE" 2>&1; then
            rc=1
        elif [[ -e "${snapshot_dir}/present" ]] &&
            ! "${SUDO[@]}" cp -a "${snapshot_dir}/resolv.conf" "$DPI_RESOLV_CONF_FILE" >> "$LOG_FILE" 2>&1; then
            rc=1
        fi
        if (( rc == 0 )); then
            echo "dpi-detector resolver: original /etc/resolv.conf restored" >> "$LOG_FILE" 2>/dev/null || true
        else
            warn "Не удалось автоматически вернуть исходный /etc/resolv.conf; snapshot: ${snapshot_dir}"
        fi
    fi

    if (( rc == 0 )); then
        rm -rf "$snapshot_dir"
    fi
    DPI_RESOLV_SNAPSHOT_DIR=""
    DPI_RESOLV_CHANGED=0
    return "$rc"
}

dpi_detector_use_resolved_upstream() {
    local upstream="$DPI_RESOLVED_UPSTREAM_FILE"
    "${SUDO[@]}" test -s "$upstream" 2>/dev/null || return 1
    "${SUDO[@]}" awk '
        $1 == "nameserver" && $2 !~ /^127\./ && $2 != "::1" { found = 1 }
        END { exit found ? 0 : 1 }
    ' "$upstream" 2>/dev/null || return 1
    dpi_detector_snapshot_resolver || return 1
    DPI_RESOLV_CHANGED=1
    "${SUDO[@]}" rm -f "$DPI_RESOLV_CONF_FILE" >> "$LOG_FILE" 2>&1 || return 1
    "${SUDO[@]}" ln -s "$upstream" "$DPI_RESOLV_CONF_FILE" >> "$LOG_FILE" 2>&1 || return 1
}

dpi_detector_use_public_resolver() {
    local tmp
    tmp="$(mktemp)"
    cat > "$tmp" <<'EOF'
nameserver 1.1.1.1
nameserver 8.8.8.8
nameserver 9.9.9.9
options timeout:2 attempts:2 rotate
EOF
    if ! dpi_detector_snapshot_resolver; then
        rm -f "$tmp"
        return 1
    fi
    DPI_RESOLV_CHANGED=1
    if ! "${SUDO[@]}" rm -f "$DPI_RESOLV_CONF_FILE" >> "$LOG_FILE" 2>&1 ||
        ! "${SUDO[@]}" install -m 0644 "$tmp" "$DPI_RESOLV_CONF_FILE" >> "$LOG_FILE" 2>&1; then
        rm -f "$tmp"
        return 1
    fi
    rm -f "$tmp"
}

dpi_detector_dns_diagnostics() {
    local nameservers resolved_state ufw_output
    nameservers="$("${SUDO[@]}" awk '$1 == "nameserver" { print $2 }' "$DPI_RESOLV_CONF_FILE" 2>/dev/null | paste -sd ',' - || true)"
    resolved_state="$(run_systemctl_bounded 3 is-active systemd-resolved 2>/dev/null || true)"
    ufw_output="$("${SUDO[@]}" ufw status verbose 2>/dev/null | awk -F: '/Default:/ { gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); print $2; exit }' || true)"
    echo "dpi-detector dns failure: nameservers=${nameservers:--} resolved=${resolved_state:-unknown} ufw_default=${ufw_output:--}" >> "$LOG_FILE" 2>/dev/null || true
    warn "DNS: ${nameservers:--}; systemd-resolved: ${resolved_state:-unknown}; UFW: ${ufw_output:--}"
}

dpi_detector_prepare_registry_dns() {
    local host="${1:-ghcr.io}"

    dns_host_resolves "$host" && return 0
    warn "DNS не резолвит ${host}. Пробую безопасное временное восстановление."

    if systemd_resolved_available; then
        run_systemctl_bounded 10 restart systemd-resolved >> "$LOG_FILE" 2>&1 || true
        if command_exists resolvectl; then
            run_bounded_command 5 "${SUDO[@]}" resolvectl flush-caches >> "$LOG_FILE" 2>&1 || true
        fi
        if wait_for_dns_host "$host" 4; then
            ok "DNS восстановлен после перезапуска systemd-resolved"
            return 0
        fi

        if dpi_detector_use_resolved_upstream && wait_for_dns_host "$host" 5; then
            warn "Локальный DNS stub 127.0.0.53 недоступен. На время теста включён upstream resolver."
            return 0
        fi
    fi

    if dpi_detector_use_public_resolver && wait_for_dns_host "$host" 6; then
        warn "На время теста включены прямые DNS 1.1.1.1/8.8.8.8. Исходный resolver будет возвращён автоматически."
        return 0
    fi

    dpi_detector_dns_diagnostics
    dpi_detector_restore_resolver || true
    fail "DNS не удалось восстановить для ${host}. Проверь OUTPUT/loopback firewall и доступ к UDP/TCP 53."
    return 1
}

dpi_detector_docker_ready() {
    local deadline
    if run_bounded_command 5 "${SUDO[@]}" docker info >/dev/null 2>&1; then
        return 0
    fi
    command_exists systemctl || {
        fail "Docker daemon недоступен, systemctl не найден"
        return 1
    }

    stage "Запускаю Docker daemon"
    run_systemctl_bounded 20 enable --now docker >> "$LOG_FILE" 2>&1 || true
    deadline=$(( SECONDS + 15 ))
    while (( SECONDS < deadline )); do
        if run_bounded_command 5 "${SUDO[@]}" docker info >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    fail "Docker daemon не отвечает"
    return 1
}

dpi_detector_image_cached() {
    run_bounded_command 10 "${SUDO[@]}" docker image inspect "$DPI_DETECTOR_IMAGE" >/dev/null 2>&1
}

dpi_detector_pull_image() {
    local output_file timeout_sec rc reason
    output_file="$(mktemp)"
    timeout_sec="${KTO_DPI_PULL_TIMEOUT:-180}"
    [[ "$timeout_sec" =~ ^[0-9]+$ && "$timeout_sec" -ge 30 ]] || timeout_sec=180

    stage "Обновляю DPI Detector ${DPI_DETECTOR_IMAGE}"
    if run_bounded_command "$timeout_sec" "${SUDO[@]}" docker pull "$DPI_DETECTOR_IMAGE" 2>&1 |
        tee -a "$LOG_FILE" "$output_file"; then
        rm -f "$output_file"
        return 0
    fi
    rc="${PIPESTATUS[0]}"

    if dpi_detector_image_cached; then
        warn "Registry временно недоступен, использую уже скачанный ${DPI_DETECTOR_IMAGE}."
        echo "dpi-detector pull failed rc=${rc}; cached image selected" >> "$LOG_FILE" 2>/dev/null || true
        rm -f "$output_file"
        return 0
    fi

    reason="ошибка registry или сети"
    if (( rc == 124 )); then
        reason="таймаут загрузки (${timeout_sec}s)"
    elif grep -Eqi 'no space left|insufficient space' "$output_file"; then
        reason="на диске закончилось место"
    elif grep -Eqi 'lookup .*(:53|no such host)|server misbehaving|operation not permitted' "$output_file"; then
        reason="DNS или firewall блокирует резолв registry"
    elif grep -Eqi 'cannot connect to the docker daemon|is the docker daemon running' "$output_file"; then
        reason="Docker daemon недоступен"
    elif grep -Eqi 'TLS handshake timeout|SSL connection timeout|i/o timeout|connection timed out' "$output_file"; then
        reason="таймаут маршрута/TLS до ghcr.io"
    elif grep -Eqi 'unauthorized|denied' "$output_file"; then
        reason="registry отклонил доступ к образу"
    fi
    rm -f "$output_file"
    fail "Не удалось скачать DPI Detector: ${reason}; локального образа нет"
    return 1
}

dpi_detector_prepare_image() {
    ensure_hostname_hosts_entry || return 1

    if ! command_exists docker || ! "${SUDO[@]}" docker compose version >/dev/null 2>&1; then
        dpi_detector_prepare_registry_dns ghcr.io || return 1
    fi
    ensure_docker
    dpi_detector_docker_ready || return 1
    dpi_detector_prepare_registry_dns ghcr.io || return 1
    dpi_detector_pull_image
}

install_dpi_preflight_helper() {
    install_asset_file scripts/kto-dpi-preflight.py "$DPI_PREFLIGHT_HELPER" 0644
}

ensure_dpi_preflight_helper() {
    if "${SUDO[@]}" test -r "$DPI_PREFLIGHT_HELPER" 2>/dev/null &&
        "${SUDO[@]}" grep -Fqx "DPI_PREFLIGHT_BUILD = \"${SCRIPT_BUILD}\"" \
            "$DPI_PREFLIGHT_HELPER" 2>/dev/null; then
        return 0
    fi

    stage "Обновляю preflight целей DPI Detector"
    install_dpi_preflight_helper
}

dpi_detector_export_targets() {
    local output_file="$1"

    if ! run_bounded_command 20 "${SUDO[@]}" docker run --rm \
        --network none \
        --user 65534:65534 \
        --cap-drop ALL \
        --security-opt no-new-privileges:true \
        --read-only \
        --entrypoint cat \
        "$DPI_DETECTOR_IMAGE" /app/tcp16.json > "$output_file" 2>> "$LOG_FILE"; then
        fail "Не удалось получить tcp16.json из ${DPI_DETECTOR_IMAGE}"
        return 1
    fi
    if [[ ! -s "$output_file" ]]; then
        fail "DPI Detector вернул пустой tcp16.json"
        return 1
    fi
    chmod 0644 "$output_file"
}

dpi_detector_probe_targets() {
    local input_file="$1" output_file="$2" uid="$3" container_name="$4"
    local connect_timeout concurrency attempts command_timeout

    connect_timeout="${KTO_DPI_PREFLIGHT_CONNECT_TIMEOUT:-2.0}"
    concurrency="${KTO_DPI_PREFLIGHT_CONCURRENCY:-48}"
    attempts="${KTO_DPI_PREFLIGHT_ATTEMPTS:-1}"
    command_timeout="${KTO_DPI_PREFLIGHT_RUN_TIMEOUT:-60}"
    [[ "$connect_timeout" =~ ^[0-9]+([.][0-9]+)?$ ]] || connect_timeout=2.0
    [[ "$concurrency" =~ ^[0-9]+$ && "$concurrency" -ge 1 && "$concurrency" -le 256 ]] || concurrency=48
    [[ "$attempts" =~ ^[0-9]+$ && "$attempts" -ge 1 && "$attempts" -le 5 ]] || attempts=1
    [[ "$command_timeout" =~ ^[0-9]+$ && "$command_timeout" -ge 15 ]] || command_timeout=60

    if ! run_bounded_command "$command_timeout" "${SUDO[@]}" docker run --rm \
        --name "$container_name" \
        --network host \
        --user "${uid}:${uid}" \
        --cap-drop ALL \
        --security-opt no-new-privileges:true \
        --pids-limit 256 \
        --read-only \
        --tmpfs "/tmp:rw,nosuid,nodev,noexec,size=32m" \
        --env HOME=/tmp \
        --env PYTHONDONTWRITEBYTECODE=1 \
        --volume "${DPI_PREFLIGHT_HELPER}:/opt/kto-dpi-preflight.py:ro" \
        --volume "${input_file}:/opt/kto-tcp16.json:ro" \
        --entrypoint python \
        "$DPI_DETECTOR_IMAGE" /opt/kto-dpi-preflight.py probe \
        --input /opt/kto-tcp16.json \
        --timeout "$connect_timeout" \
        --concurrency "$concurrency" \
        --attempts "$attempts" > "$output_file" 2>> "$LOG_FILE"; then
        "${SUDO[@]}" docker rm -f "$container_name" >/dev/null 2>&1 || true
        return 1
    fi
    [[ -s "$output_file" ]]
}

dpi_detector_combine_targets() {
    local work_dir="$1" summary_file="$2"
    local host_uid host_gid min_kept min_ratio

    host_uid="$(id -u)"
    host_gid="$(id -g)"
    min_kept="${KTO_DPI_PREFLIGHT_MIN_TARGETS:-10}"
    min_ratio="${KTO_DPI_PREFLIGHT_MIN_RATIO:-0.35}"
    [[ "$min_kept" =~ ^[0-9]+$ && "$min_kept" -ge 1 ]] || min_kept=10
    [[ "$min_ratio" =~ ^(0([.][0-9]+)?|1([.]0+)?)$ ]] || min_ratio=0.35

    run_bounded_command 30 "${SUDO[@]}" docker run --rm \
        --network none \
        --user "${host_uid}:${host_gid}" \
        --cap-drop ALL \
        --security-opt no-new-privileges:true \
        --pids-limit 64 \
        --read-only \
        --tmpfs "/tmp:rw,nosuid,nodev,noexec,size=16m" \
        --env HOME=/tmp \
        --env PYTHONDONTWRITEBYTECODE=1 \
        --volume "${DPI_PREFLIGHT_HELPER}:/opt/kto-dpi-preflight.py:ro" \
        --volume "${work_dir}:/work:rw" \
        --entrypoint python \
        "$DPI_DETECTOR_IMAGE" /opt/kto-dpi-preflight.py combine \
        --input /work/tcp16.original.json \
        --selected /work/selected.json \
        --reference /work/reference.json \
        --output /work/tcp16.filtered.json \
        --min-kept "$min_kept" \
        --min-kept-ratio "$min_ratio" > "$summary_file" 2>> "$LOG_FILE"
}

dpi_detector_print_preflight_summary() {
    local summary_file="$1"
    local total kept skipped selected_alive reference_alive differential unverified shown remaining

    total="$(awk -F '\t' '$1 == "TOTAL" { print $2; exit }' "$summary_file")"
    kept="$(awk -F '\t' '$1 == "KEPT" { print $2; exit }' "$summary_file")"
    skipped="$(awk -F '\t' '$1 == "SKIPPED" { print $2; exit }' "$summary_file")"
    selected_alive="$(awk -F '\t' '$1 == "SELECTED_ALIVE" { print $2; exit }' "$summary_file")"
    reference_alive="$(awk -F '\t' '$1 == "REFERENCE_ALIVE" { print $2; exit }' "$summary_file")"
    differential="$(awk -F '\t' '$1 == "DIFFERENTIAL" { print $2; exit }' "$summary_file")"
    unverified="$(awk -F '\t' '$1 == "UNVERIFIED" { print $2; exit }' "$summary_file")"
    if [[ ! "$total" =~ ^[0-9]+$ || ! "$kept" =~ ^[0-9]+$ || ! "$skipped" =~ ^[0-9]+$ ]]; then
        fail "Не удалось прочитать результат preflight DPI Detector"
        return 1
    fi

    echo
    echo -e "${BOLD}[ ПРЕДПРОВЕРКА TCP16 ]${NC}"
    ok "Доступных целей: ${kept}/${total}"
    echo " Выбранный маршрут: ${selected_alive:-0}/${total} TCP-портов"
    echo " Обычный маршрут:   ${reference_alive:-0}/${total} TCP-портов"
    if [[ "${differential:-0}" =~ ^[0-9]+$ ]] && (( differential > 0 )); then
        warn "Недоступны через выбранный IP, но живы через обычный маршрут: ${differential}. Они оставлены в тесте."
    fi
    if [[ "${unverified:-0}" =~ ^[0-9]+$ ]] && (( unverified > 0 )); then
        warn "Недоступны с обоих маршрутов целыми ASN-группами: ${unverified}. Они оставлены как возможная фильтрация."
    fi
    if (( skipped == 0 )); then
        return 0
    fi

    warn "Пропущены отдельные недоступные цели, у которых живы соседи того же ASN: ${skipped}"
    shown=0
    while IFS=$'\t' read -r kind target_id provider ip port selected_reason reference_reason; do
        [[ "$kind" == "SKIP" ]] || continue
        printf ' - %s | %s:%s | %s | %s / %s\n' \
            "$target_id" "$ip" "$port" "$provider" "$selected_reason" "$reference_reason"
        shown=$(( shown + 1 ))
        (( shown >= 8 )) && break
    done < "$summary_file"
    remaining=$(( skipped - shown ))
    (( remaining <= 0 )) || echo " ... и ещё ${remaining}"
}

dpi_detector_prepare_targets() {
    local work_dir="$1" selected_uid="$2" selected_container="$3" reference_container="$4"
    local enabled original_file selected_file reference_file summary_file reference_uid

    DPI_PREFLIGHT_TARGET_FILE=""
    enabled="${KTO_DPI_PREFLIGHT_ENABLED:-1}"
    if [[ "$enabled" == "0" ]]; then
        warn "Preflight целей DPI Detector отключён через KTO_DPI_PREFLIGHT_ENABLED=0."
        return 0
    fi
    [[ "$enabled" == "1" ]] || enabled=1

    ensure_dpi_preflight_helper || return 1
    mkdir -p "$work_dir"
    chmod 0755 "$work_dir"
    original_file="${work_dir}/tcp16.original.json"
    selected_file="${work_dir}/selected.json"
    reference_file="${work_dir}/reference.json"
    summary_file="${work_dir}/summary.tsv"
    reference_uid="$(id -u)"

    dpi_detector_export_targets "$original_file" || return 1
    stage "Проверяю TCP16 через выбранный IP"
    if ! dpi_detector_probe_targets "$original_file" "$selected_file" "$selected_uid" "$selected_container"; then
        fail "Preflight не смог проверить цели через выбранный IP"
        return 1
    fi
    stage "Сверяю TCP16 через обычный маршрут"
    if ! dpi_detector_probe_targets "$original_file" "$reference_file" "$reference_uid" "$reference_container"; then
        fail "Preflight не смог проверить цели через обычный маршрут"
        return 1
    fi
    if ! dpi_detector_combine_targets "$work_dir" "$summary_file"; then
        fail "Доступно слишком мало целей TCP16 или preflight вернул некорректные данные"
        [[ -s "$summary_file" ]] && cat "$summary_file" >&2
        return 1
    fi
    [[ -s "${work_dir}/tcp16.filtered.json" ]] || {
        fail "Preflight не создал итоговый tcp16.json"
        return 1
    }
    dpi_detector_print_preflight_summary "$summary_file" || return 1
    DPI_PREFLIGHT_TARGET_FILE="${work_dir}/tcp16.filtered.json"
}

dpi_detector_policy_slot() {
    local offset uid table priority used_uids rules table_routes
    used_uids="$(ps -e -o uid= 2>/dev/null | awk '{$1=$1; if ($1 != "") print $1}' | sort -u || true)"
    rules="$(ip -4 rule show 2>/dev/null || true)"

    for (( offset = 0; offset < 1000; offset++ )); do
        uid=$(( 61000 + offset ))
        table=$(( 61000 + offset ))
        priority=$(( 21000 + offset ))
        grep -qx "$uid" <<< "$used_uids" && continue
        getent passwd "$uid" >/dev/null 2>&1 && continue
        grep -Eq "^${priority}:" <<< "$rules" && continue
        grep -Eq "(^|[[:space:]])(lookup|table)[[:space:]]+${table}([[:space:]]|$)" <<< "$rules" && continue
        if grep -RqsE "^[[:space:]]*${table}[[:space:]]" /etc/iproute2/rt_tables /etc/iproute2/rt_tables.d 2>/dev/null; then
            continue
        fi
        table_routes="$(ip -4 route show table "$table" 2>/dev/null || true)"
        [[ -z "$table_routes" ]] || continue
        printf '%s\t%s\t%s\n' "$uid" "$table" "$priority"
        return 0
    done
    return 1
}

dpi_detector_prepare_source_policy() {
    local source_ip="$1" interface="$2" uid="$3" table="$4" priority="$5"
    local rule_help route_line route_interface gateway check_line check_interface check_source

    rule_help="$(ip -4 rule help 2>&1 || true)"
    if ! grep -q 'uidrange' <<< "$rule_help"; then
        fail "Этот iproute2 не поддерживает uidrange для безопасного выбора IP"
        return 1
    fi

    route_line="$(ip -4 route get 1.1.1.1 from "$source_ip" 2>/dev/null || true)"
    route_interface="$(awk '{for (i=1; i<=NF; i++) if ($i == "dev") {print $(i+1); exit}}' <<< "$route_line")"
    gateway="$(awk '{for (i=1; i<=NF; i++) if ($i == "via") {print $(i+1); exit}}' <<< "$route_line")"
    if [[ "$route_interface" != "$interface" ]]; then
        fail "Source-route ${source_ip} больше не ведёт через ${interface}"
        return 1
    fi

    if [[ -n "$gateway" ]]; then
        if ! "${SUDO[@]}" ip -4 route add table "$table" default via "$gateway" dev "$interface" \
            onlink src "$source_ip" >> "$LOG_FILE" 2>&1; then
            fail "Не удалось создать временный маршрут ТСПУ через ${source_ip}"
            return 1
        fi
    elif ! "${SUDO[@]}" ip -4 route add table "$table" default dev "$interface" \
        src "$source_ip" >> "$LOG_FILE" 2>&1; then
        fail "Не удалось создать временный маршрут ТСПУ через ${source_ip}"
        return 1
    fi

    if ! "${SUDO[@]}" ip -4 rule add priority "$priority" uidrange "${uid}-${uid}" \
        lookup "$table" >> "$LOG_FILE" 2>&1; then
        "${SUDO[@]}" ip -4 route flush table "$table" >/dev/null 2>&1 || true
        fail "Не удалось закрепить контейнер ТСПУ за ${source_ip}"
        return 1
    fi
    "${SUDO[@]}" ip -4 route flush cache >/dev/null 2>&1 || true

    check_line="$(ip -4 route get 1.1.1.1 uid "$uid" 2>/dev/null || true)"
    check_interface="$(awk '{for (i=1; i<=NF; i++) if ($i == "dev") {print $(i+1); exit}}' <<< "$check_line")"
    check_source="$(awk '{for (i=1; i<=NF; i++) if ($i == "src") {print $(i+1); exit}}' <<< "$check_line")"
    if [[ "$check_interface" != "$interface" || "$check_source" != "$source_ip" ]]; then
        fail "Проверка временного маршрута не прошла: ${check_line:-нет маршрута}"
        return 1
    fi
    echo "dpi-detector policy uid=${uid} table=${table} priority=${priority} route=${check_line}" >> "$LOG_FILE"
}

dpi_detector_cleanup() {
    local container_name="${1:-}" table="${2:-}" priority="${3:-}"
    local extra_container
    shift 3 || true
    if command_exists docker; then
        for extra_container in "$container_name" "$@"; do
            [[ -n "$extra_container" ]] || continue
            "${SUDO[@]}" docker rm -f "$extra_container" >/dev/null 2>&1 || true
        done
    fi
    if [[ -n "$priority" ]]; then
        "${SUDO[@]}" ip -4 rule del priority "$priority" >/dev/null 2>&1 || true
    fi
    if [[ -n "$table" ]]; then
        "${SUDO[@]}" ip -4 route flush table "$table" >/dev/null 2>&1 || true
    fi
    if [[ -n "$priority" || -n "$table" ]]; then
        "${SUDO[@]}" ip -4 route flush cache >/dev/null 2>&1 || true
    fi
}

run_dpi_detector() {
    header
    local requested_source_ip="${1:-}" source_ip source_interface
    local slot uid table priority container_name security_options rc=0
    local preflight_dir preflight_selected_name preflight_reference_name

    if [[ "$MACHINE_MODE" == "panel" ]]; then
        fail "Проверка ТСПУ доступна для node и whitelist."
        return 1
    fi
    need_root
    select_test_source_ipv4 "$requested_source_ip" || return 1
    source_ip="$TEST_SOURCE_IP"
    source_interface="$TEST_SOURCE_INTERFACE"

    if (
        local -a docker_args detector_args
        DPI_RESOLV_SNAPSHOT_DIR=""
        DPI_RESOLV_CHANGED=0
        container_name=""
        preflight_dir=""
        preflight_selected_name=""
        preflight_reference_name=""
        table=""
        priority=""
        trap 'dpi_detector_cleanup "$container_name" "$table" "$priority" "$preflight_selected_name" "$preflight_reference_name"; [[ -z "$preflight_dir" ]] || rm -rf -- "$preflight_dir"; dpi_detector_restore_resolver || true' EXIT
        trap 'exit 130' INT TERM HUP

        dpi_detector_prepare_image || exit 1
        security_options="$(run_bounded_command 5 "${SUDO[@]}" docker info --format '{{join .SecurityOptions ","}}' 2>/dev/null || true)"
        if grep -Eqi 'userns|rootless' <<< "$security_options"; then
            fail "Docker userns/rootless не поддерживается безопасной привязкой проверки ТСПУ"
            exit 1
        fi

        slot="$(dpi_detector_policy_slot 2>/dev/null || true)"
        if [[ -z "$slot" ]]; then
            fail "Не удалось найти свободные UID и routing table для проверки ТСПУ"
            exit 1
        fi
        IFS=$'\t' read -r uid table priority <<< "$slot"
        container_name="kto-dpi-detector-${uid}-$$"
        preflight_selected_name="${container_name}-selected"
        preflight_reference_name="${container_name}-reference"
        preflight_dir="$(mktemp -d)"

        stage "Закрепляю тест за ${source_ip} (${source_interface})"
        dpi_detector_prepare_source_policy "$source_ip" "$source_interface" "$uid" "$table" "$priority" || exit 1
        dpi_detector_prepare_targets "$preflight_dir" "$uid" \
            "$preflight_selected_name" "$preflight_reference_name" || exit 1

        docker_args=(
            run --rm --name "$container_name"
            --network host
            --user "${uid}:${uid}"
            --cap-drop ALL
            --security-opt no-new-privileges:true
            --pids-limit 512
            --read-only
            --tmpfs "/tmp:rw,nosuid,nodev,noexec,size=128m"
            --env HOME=/tmp
            --env PYTHONDONTWRITEBYTECODE=1
            --env "TERM=${TERM:-xterm-256color}"
            --init
        )
        if [[ -n "$DPI_PREFLIGHT_TARGET_FILE" ]]; then
            docker_args+=(--volume "${DPI_PREFLIGHT_TARGET_FILE}:/app/tcp16.json:ro")
        fi
        detector_args=(--batch)
        if [[ -t 0 && -t 1 ]]; then
            docker_args+=(-it)
        else
            detector_args=(-t 123 --batch)
            warn "Терминал не интерактивный: запускаю стандартные тесты 1, 2, 3."
        fi

        stage "Проверка ТСПУ через ${source_ip} (${source_interface})"
        warn "Активный zapret, системный proxy или принудительный WARP может исказить результат."
        "${SUDO[@]}" docker "${docker_args[@]}" "$DPI_DETECTOR_IMAGE" "${detector_args[@]}"
    ); then
        rc=0
    else
        rc=$?
    fi

    if (( rc != 0 )); then
        fail "DPI Detector завершился с кодом ${rc}"
        return "$rc"
    fi
    ok "Проверка ТСПУ завершена, временный контейнер и маршруты удалены"
}

install_additional_ip_manager() {
    install_asset_file scripts/kto-additional-ips.sh "$ADDITIONAL_IP_MANAGER" 0755
}

ensure_additional_ip_manager() {
    if "${SUDO[@]}" test -x "$ADDITIONAL_IP_MANAGER" 2>/dev/null &&
        "${SUDO[@]}" grep -Fqx "ADDITIONAL_IP_BUILD=\"${SCRIPT_BUILD}\"" "$ADDITIONAL_IP_MANAGER" 2>/dev/null; then
        return 0
    fi
    install_additional_ip_manager
}

setup_additional_ips() {
    header
    need_root
    stage "Проверяю дополнительные IP и source routes"
    must "Установка сетевых зависимостей" apt_install_with_update_if_missing curl python3 iproute2 netplan.io procps
    ensure_additional_ip_manager
    "${SUDO[@]}" "$ADDITIONAL_IP_MANAGER" setup
}

optimize_additional_ip_networks() {
    header
    need_root
    stage "Проверяю и восстанавливаю сеть всех IP"
    must "Установка сетевых зависимостей" apt_install_with_update_if_missing curl python3 iproute2 netplan.io procps
    ensure_additional_ip_manager
    "${SUDO[@]}" "$ADDITIONAL_IP_MANAGER" optimize
}

add_static_additional_ips() {
    header
    need_root
    stage "Добавление статических дополнительных IP (/32)"
    must "Установка сетевых зависимостей" apt_install_with_update_if_missing curl python3 iproute2 procps
    ensure_additional_ip_manager
    "${SUDO[@]}" "$ADDITIONAL_IP_MANAGER" add "$@"
}

remove_static_additional_ips() {
    header
    need_root
    stage "Удаление статических дополнительных IP"
    must "Установка сетевых зависимостей" apt_install_with_update_if_missing curl python3 iproute2 procps
    ensure_additional_ip_manager
    "${SUDO[@]}" "$ADDITIONAL_IP_MANAGER" remove "$@"
}

install_remna_egress_manager() {
    install_asset_file scripts/kto-remnawave-egress.sh "$REMNA_EGRESS_MANAGER" 0755
}

ensure_remna_egress_manager() {
    if "${SUDO[@]}" test -x "$REMNA_EGRESS_MANAGER" 2>/dev/null &&
        "${SUDO[@]}" grep -Fqx "REMNA_EGRESS_BUILD=\"${SCRIPT_BUILD}\"" "$REMNA_EGRESS_MANAGER" 2>/dev/null; then
        return 0
    fi
    install_remna_egress_manager
}

configure_remnawave_egress() {
    header
    require_node_mode
    if ! node_profile_includes_reality; then
        fail "Выбор исходящего IP доступен для Reality и Reality + Hysteria2."
        return 1
    fi
    need_root
    must "Установка зависимостей Remnawave egress" apt_install_with_update_if_missing curl jq iproute2 libc-bin
    ensure_remna_api_config
    ensure_remna_egress_manager
    "${SUDO[@]}" env \
        KTO_REMNA_API_URL="$REMNA_API_URL" \
        KTO_REMNA_API_TOKEN="$REMNA_API_TOKEN" \
        KTO_REMNA_API_INSECURE="${KTO_REMNA_API_INSECURE:-0}" \
        KTO_NODE_PROFILE="$NODE_PROFILE" \
        "$REMNA_EGRESS_MANAGER" "${1:-menu}"
}

install_bypass_node_manager() {
    install_asset_file scripts/kto-bypass-node.sh "$BYPASS_NODE_MANAGER" 0755
}

ensure_bypass_node_manager() {
    if "${SUDO[@]}" test -x "$BYPASS_NODE_MANAGER" 2>/dev/null &&
        "${SUDO[@]}" grep -Fqx "BYPASS_NODE_BUILD=\"${SCRIPT_BUILD}\"" "$BYPASS_NODE_MANAGER" 2>/dev/null; then
        return 0
    fi
    install_bypass_node_manager
}

list_bypass_node_projects() {
    local marker proj
    for marker in /opt/*/.kto-quota-node; do
        [[ -f "$marker" ]] || continue
        proj="$(basename "$(dirname "$marker")")"
        printf '%s\n' "$proj"
    done
}

select_bypass_node_project() {
    local -a found=()
    local line proj
    while IFS= read -r line; do
        [[ -n "$line" ]] && found+=("$line")
    done < <(list_bypass_node_projects)
    if (( ${#found[@]} == 1 )); then
        printf '%s\n' "${found[0]}"
        return 0
    fi
    if (( ${#found[@]} > 1 )); then
        echo -e "${DIM}Найдены проекты: ${found[*]}${NC}" >&2
    fi
    proj="$(ask_text "Имя проекта bypass-ноды" "${found[0]:-remnanode-bypass}")"
    printf '%s\n' "$proj"
}

bypass_node_menu() {
    require_node_mode
    need_root
    local cursor=0 proj=""

    while true; do
        MENU_LABELS=(
            "Установить ноду для обходов"
            "Статус ноды обходов"
            "Логи ноды обходов"
            "Запустить ноду обходов"
            "Остановить ноду обходов"
            "Перезапустить ноду обходов"
            "Удалить ноду обходов"
        )
        MENU_ACTIONS=(
            "install"
            "status"
            "logs"
            "start"
            "stop"
            "restart"
            "remove"
        )
        menu_select "НОДА ДЛЯ ОБХОДОВ (REMNAWAVE)" "Назад" "" "$cursor"
        cursor="$MENU_SELECTED_INDEX"

        case "$MENU_SELECTED_ACTION" in
            install)
                header
                ensure_bypass_node_manager
                "${SUDO[@]}" "$BYPASS_NODE_MANAGER" install || true
                menu_pause
                ;;
            status|logs|start|stop|restart|remove)
                header
                ensure_bypass_node_manager
                proj="$(select_bypass_node_project)" || { menu_pause; continue; }
                "${SUDO[@]}" "$BYPASS_NODE_MANAGER" "$MENU_SELECTED_ACTION" --project "$proj" || true
                menu_pause
                ;;
            __back__|__eof__) return 0 ;;
            *)
                fail "Неверный выбор"
                if ! menu_is_interactive; then
                    return 1
                fi
                sleep 1
                ;;
        esac
    done
}

manage_bypass_node() {
    if (( $# == 0 )); then
        bypass_node_menu
        return
    fi
    case "${1:-}" in
        help|--help|-h)
            need_root
            ensure_bypass_node_manager
            "${SUDO[@]}" "$BYPASS_NODE_MANAGER" "$1"
            return
            ;;
        menu)
            bypass_node_menu
            return
            ;;
    esac
    header
    require_node_mode
    need_root
    ensure_bypass_node_manager
    "${SUDO[@]}" "$BYPASS_NODE_MANAGER" "$@"
}

download_ip_test_script() {
    local url="$1" output_file="$2" source_ip="$3"
    local -a curl_args=(-q -4 --noproxy '*' --interface "$source_ip" -fsSL \
        --connect-timeout 10 --max-time 45 --retry 2 --retry-delay 2 -o "$output_file")
    local -a wget_args=(--no-proxy -4 "--bind-address=${source_ip}" -q -O "$output_file" \
        --timeout=20 --tries=3)

    if command_exists curl && curl "${curl_args[@]}" "$url"; then
        return 0
    fi
    warn "curl не скачал тест через ${source_ip}, пробую wget"
    command_exists wget && wget "${wget_args[@]}" "$url"
}

validate_ip_test_script() {
    local script="$1" label="$2"
    if [[ ! -s "$script" ]] || ! head -n 1 "$script" | grep -Eq '^#!.*(bash|sh)' || ! bash -n "$script"; then
        fail "${label} вернул невалидный Bash-скрипт"
        return 1
    fi
}

ipcheck_place() {
    header
    local source_ip="${1:-}" script rc=0
    select_test_source_ipv4 "$source_ip" || return 1
    source_ip="$TEST_SOURCE_IP"
    stage "Проверяю IP.Check.Place через ${source_ip} (${TEST_SOURCE_INTERFACE})"
    script="$(mktemp)"
    if ! download_ip_test_script "https://IP.Check.Place" "$script" "$source_ip" ||
        ! validate_ip_test_script "$script" "IP.Check.Place"; then
        rm -f "$script"
        return 1
    fi
    # Upstream IP.Check.Place ends with `[[ $IPV6work -ne 0 && $IPV6check -ne 0 ]]&&check_IP "$IPV6" 6`
    # without a trailing `exit 0`, so passing `-4` returns exit code 1 even after a complete IPv4 report.
    if tail -n 1 "$script" | grep -Eq '^\[\[ \$IPV6work -ne 0 && \$IPV6check -ne 0 \]\][[:space:]]*&&[[:space:]]*check_IP '; then
        printf '\nexit 0\n' >> "$script"
    fi
    if env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u all_proxy \
        bash "$script" -4 -i "$source_ip" -l en; then
        rc=0
    else
        rc=$?
        warn "IP.Check.Place завершился с кодом ${rc}, вывод выше оставил как есть."
    fi
    rm -f "$script"
    return 0
}

ipcheck_region() {
    header
    local source_ip="${1:-}" script
    select_test_source_ipv4 "$source_ip" || return 1
    source_ip="$TEST_SOURCE_IP"
    stage "Проверяю регион IP через ${source_ip} (${TEST_SOURCE_INTERFACE})"
    script="$(mktemp)"
    if ! download_ip_test_script "https://raw.githubusercontent.com/Davoyan/ipregion/main/ipregion.sh" "$script" "$source_ip" ||
        ! validate_ip_test_script "$script" "Region Check"; then
        rm -f "$script"
        return 1
    fi
    if env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u all_proxy \
        bash "$script" --ipv4 --interface "$source_ip"; then
        :
    else
        warn "Region Check завершился с нестандартным кодом, вывод выше оставил как есть."
    fi
    rm -f "$script"
    return 0
}

container_running() {
    local name="$1"
    command_exists docker && "${SUDO[@]}" docker ps --format '{{.Names}}' 2>/dev/null | grep -qx "$name"
}

do_issue_ssl_certificate() {
    local domain="$1"
    local email had_80=0 opened_80=0 issue_rc=0 acme_installer="" c
    local -a stopped=()
    if ! validate_domain "$domain"; then
        fail "Некорректный домен для SSL"
        exit 1
    fi
    email="admin@${domain}"

    stage "Генерация SSL"
    apt_update_quiet
    apt_install_quiet cron socat curl openssl
    cmd "${SUDO[@]}" systemctl enable --now cron || true
    cmd "${SUDO[@]}" mkdir -p "$CERT_DIR"

    if ! "${SUDO[@]}" test -x /root/.acme.sh/acme.sh; then
        acme_installer="$(mktemp)"
        if ! curl -fsSL --connect-timeout 15 --max-time 60 --retry 2 --retry-delay 2 \
            https://get.acme.sh -o "$acme_installer" >> "$LOG_FILE" 2>&1 ||
            [[ ! -s "$acme_installer" ]] ||
            ! sh -n "$acme_installer" >> "$LOG_FILE" 2>&1; then
            rm -f "$acme_installer"
            fail "Не удалось безопасно скачать установщик acme.sh"
            return 1
        fi
        if ! "${SUDO[@]}" env HOME=/root sh "$acme_installer" "email=${email}" --force >> "$LOG_FILE" 2>&1; then
            rm -f "$acme_installer"
            fail "Не удалось установить acme.sh"
            tail -n 25 "$LOG_FILE" >&2 || true
            return 1
        fi
        rm -f "$acme_installer"
    fi

    cmd "${SUDO[@]}" env HOME=/root /root/.acme.sh/acme.sh --set-default-ca --server letsencrypt

    if command_exists ufw && "${SUDO[@]}" ufw status 2>/dev/null | grep -q "Status: active"; then
        if "${SUDO[@]}" ufw status 2>/dev/null | grep -Eq '^80/tcp[[:space:]]+ALLOW|^80[[:space:]]+ALLOW'; then
            had_80=1
        else
            cmd "${SUDO[@]}" ufw allow 80/tcp
            opened_80=1
        fi
    fi

    for c in remnanode caddy-selfsteal nginx-selfsteal; do
        if container_running "$c"; then
            stopped+=("$c")
            cmd "${SUDO[@]}" docker stop "$c" || true
        fi
    done

    if "${SUDO[@]}" env HOME=/root /root/.acme.sh/acme.sh \
        --issue --standalone -d "$domain" \
        --key-file "${CERT_DIR}/privkey.key" \
        --fullchain-file "${CERT_DIR}/fullchain.pem" \
        --force >> "$LOG_FILE" 2>&1; then
        issue_rc=0
    else
        issue_rc=$?
    fi

    for c in ${stopped[@]+"${stopped[@]}"}; do
        cmd "${SUDO[@]}" docker start "$c" || true
    done

    if (( opened_80 == 1 && had_80 == 0 )) && command_exists ufw && "${SUDO[@]}" ufw status 2>/dev/null | grep -q "Status: active"; then
        cmd "${SUDO[@]}" ufw --force delete allow 80/tcp || true
    fi

    if (( issue_rc != 0 )); then
        fail "Не удалось выпустить сертификат. Проверь DNS и порт 80."
        tail -n 25 "$LOG_FILE" >&2 || true
        return 1
    fi

    ok "Сертификат выпущен"
    echo
    echo -e "Ключ:      ${BOLD}${CERT_DIR}/privkey.key${NC}"
    echo -e "Fullchain: ${BOLD}${CERT_DIR}/fullchain.pem${NC}"
}

issue_ssl_certificate() {
    header
    require_hysteria2_profile
    need_root
    local domain
    domain="$(ask_domain "Введите домен")"
    do_issue_ssl_certificate "$domain"
}

install_common_stack() {
    header
    require_node_mode
    need_root
    local secret domain started_at duration

    secret="$(ask_secret_key)"
    domain="$(ask_domain "Введите домен")"

    started_at="$(date +%s)"
    echo

    if [[ "$NODE_PROFILE" == "reality" ]]; then
        stage "Общее поднятие Reality"
        do_install_remnawave_node "$secret"
        do_install_selfsteal "$domain"
        do_install_warp_native
    elif [[ "$NODE_PROFILE" == "hysteria2" ]]; then
        stage "Общее поднятие Hysteria2"
        do_issue_ssl_certificate "$domain"
        do_install_remnawave_node "$secret"
        do_install_warp_native
    elif [[ "$NODE_PROFILE" == "reality_hysteria2" ]]; then
        stage "Общее поднятие Reality + Hysteria2"
        do_issue_ssl_certificate "$domain"
        do_install_remnawave_node "$secret"
        do_install_selfsteal "$domain"
        do_install_warp_native
    else
        fail "Неизвестный профиль node"
        exit 1
    fi

    duration=$(( $(date +%s) - started_at ))
    echo
    ok "Общее поднятие завершено"
    ok "Время: $(format_duration "$duration")"
}

haproxy_tcp_port_owned_by_haproxy() {
    local wanted="$1" listen_ip="${2:-*}"
    listen_ip="$(normalize_haproxy_listen_ip "$listen_ip" 2>/dev/null || true)"
    [[ -n "$listen_ip" ]] || return 1
    command_exists ss || return 1
    "${SUDO[@]}" ss -H -ltnp "( sport = :${wanted} )" 2>/dev/null | awk -v wanted="$wanted" -v wanted_ip="$listen_ip" '
        {
            endpoint = $4
            count = split(endpoint, parts, ":")
            port = parts[count]
            host = endpoint
            sub(/:[^:]*$/, "", host)
            gsub(/^\[/, "", host)
            gsub(/\]$/, "", host)
            wildcard = (host == "" || host == "*" || host == "0.0.0.0" || host == "::")
            address_matches = (wanted_ip == "*" ? wildcard : host == wanted_ip)
            if (port == wanted && address_matches && tolower($0) ~ /haproxy/) found = 1
        }
        END { exit found ? 0 : 1 }
    '
}

haproxy_tcp_port_socket_details() {
    local wanted="$1" listen_ip="${2:-*}"
    listen_ip="$(normalize_haproxy_listen_ip "$listen_ip" 2>/dev/null || true)"
    [[ -n "$listen_ip" ]] || return 1
    command_exists ss || return 1
    "${SUDO[@]}" ss -H -tanp "( sport = :${wanted} )" 2>/dev/null | awk -v wanted="$wanted" -v wanted_ip="$listen_ip" '
        {
            endpoint = $4
            count = split(endpoint, parts, ":")
            port = parts[count]
            host = endpoint
            sub(/:[^:]*$/, "", host)
            gsub(/^\[/, "", host)
            gsub(/\]$/, "", host)
            wildcard = (host == "" || host == "*" || host == "0.0.0.0" || host == "::")
            address_conflicts = (wanted_ip == "*" ? 1 : (wildcard || host == wanted_ip))
            if (port == wanted && address_conflicts) {
                print
                found = 1
            }
        }
        END { exit found ? 0 : 1 }
    '
}

haproxy_tcp_port_has_socket() {
    local wanted="$1" listen_ip="${2:-*}"
    local sockets rc=0
    listen_ip="$(normalize_haproxy_listen_ip "$listen_ip" 2>/dev/null || true)"
    [[ -n "$listen_ip" ]] || return 1
    command_exists ss || return 1
    sockets="$(run_bounded_command 3 "${SUDO[@]}" ss -H -tan "( sport = :${wanted} )" 2>/dev/null)" || rc=$?
    if (( rc != 0 )); then
        printf 'ss timeout/error while checking %s:%s, rc=%s\n' \
            "$listen_ip" "$wanted" "$rc" >> "$LOG_FILE" 2>/dev/null || true
        return 0
    fi
    awk -v wanted="$wanted" -v wanted_ip="$listen_ip" '
            {
                endpoint = $4
                count = split(endpoint, parts, ":")
                port = parts[count]
                host = endpoint
                sub(/:[^:]*$/, "", host)
                gsub(/^\[/, "", host)
                gsub(/\]$/, "", host)
                wildcard = (host == "" || host == "*" || host == "0.0.0.0" || host == "::")
                address_conflicts = (wanted_ip == "*" ? 1 : (wildcard || host == wanted_ip))
                if (port == wanted && address_conflicts) found = 1
            }
            END { exit found ? 0 : 1 }
        ' <<< "$sockets"
}

haproxy_route_ports_are_free() {
    local routes_file="$1" port _target _sni _source _maxconn listen_ip _send_proxy_v2

    while IFS=$'\t' read -r port _target _sni _source _maxconn listen_ip _send_proxy_v2; do
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        listen_ip="$(haproxy_route_listen_ip "$listen_ip")"
        # Owner lookup (-p) is intentionally avoided here. It becomes very
        # expensive when the previous HAProxy worker owns many connections.
        if haproxy_tcp_port_has_socket "$port" "$listen_ip" >/dev/null 2>&1; then
            return 1
        fi
    done < "$routes_file"
    return 0
}

haproxy_service_is_stopped() {
    local service_state active_state="" main_pid="" key value

    service_state="$(run_systemctl_bounded 3 show haproxy -p ActiveState -p MainPID 2>/dev/null || true)"
    while IFS='=' read -r key value; do
        case "$key" in
            ActiveState) active_state="$value" ;;
            MainPID) main_pid="$value" ;;
        esac
    done <<< "$service_state"
    [[ "$main_pid" == "0" ]] || return 1
    [[ "$active_state" == "inactive" || "$active_state" == "failed" ]]
}

wait_for_haproxy_stopped_and_ports_free() {
    local routes_file="$1" max_wait_sec="${2:-5}" deadline

    [[ "$max_wait_sec" =~ ^[0-9]+$ ]] || max_wait_sec=5
    max_wait_sec=$((10#$max_wait_sec))
    (( max_wait_sec >= 1 && max_wait_sec <= 30 )) || max_wait_sec=5
    deadline=$(( SECONDS + max_wait_sec ))

    while :; do
        # Do not dump active HAProxy connection tables while the service is still
        # draining. Busy proxies can have hundreds of thousands of TCP sockets.
        if haproxy_service_is_stopped && haproxy_route_ports_are_free "$routes_file"; then
            return 0
        fi
        (( SECONDS >= deadline )) && break
        sleep 0.25
    done
    return 1
}

kill_stale_haproxy_route_listeners() {
    local routes_file="$1" signal="${2:-KILL}"
    local port _target _sni _source _maxconn listen_ip _send_proxy_v2 endpoint_label details listeners connected
    local foreign pids pid comm foreign_found=0 socket_filter

    while IFS=$'\t' read -r port _target _sni _source _maxconn listen_ip _send_proxy_v2; do
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        listen_ip="$(haproxy_route_listen_ip "$listen_ip")"
        endpoint_label="${listen_ip}:${port}"
        details="$(haproxy_tcp_port_socket_details "$port" "$listen_ip" 2>/dev/null || true)"
        [[ -n "$details" ]] || continue

        listeners="$(printf '%s\n' "$details" | awk 'toupper($1) == "LISTEN"' || true)"
        connected="$(printf '%s\n' "$details" | awk 'toupper($1) != "LISTEN"' || true)"
        foreign="$(printf '%s\n' "$listeners" | grep -vi haproxy || true)"
        if [[ -n "$foreign" ]]; then
            fail "HAProxy listener ${endpoint_label}/tcp занят чужим процессом:"
            printf '%s\n' "$foreign" >&2
            foreign_found=1
            continue
        fi

        if [[ -n "$connected" ]]; then
            warn "Закрываю исходящие TCP-соединения, занявшие ${endpoint_label}/tcp"
            socket_filter="( sport = :${port} )"
            [[ "$listen_ip" == "*" ]] || socket_filter="( src ${listen_ip} and sport = :${port} )"
            "${SUDO[@]}" ss -K state connected "$socket_filter" >> "$LOG_FILE" 2>&1 || true
        fi

        pids="$(printf '%s\n' "$listeners" | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u || true)"
        while IFS= read -r pid; do
            [[ "$pid" =~ ^[0-9]+$ ]] || continue
            comm="$("${SUDO[@]}" cat "/proc/${pid}/comm" 2>/dev/null || true)"
            [[ "$comm" == haproxy* ]] || continue
            warn "Завершаю stale HAProxy PID ${pid}, который держит ${endpoint_label}/tcp"
            "${SUDO[@]}" kill "-${signal}" "$pid" >> "$LOG_FILE" 2>&1 || true
        done <<< "$pids"
    done < "$routes_file"

    (( foreign_found == 0 ))
}

report_haproxy_busy_route_ports() {
    local routes_file="$1" port _target _sni _source _maxconn listen_ip _send_proxy_v2 details

    while IFS=$'\t' read -r port _target _sni _source _maxconn listen_ip _send_proxy_v2; do
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        listen_ip="$(haproxy_route_listen_ip "$listen_ip")"
        details="$(haproxy_tcp_port_socket_details "$port" "$listen_ip" 2>/dev/null || true)"
        if [[ -n "$details" ]]; then
            fail "Listener ${listen_ip}:${port}/tcp всё ещё занят:"
            printf '%s\n' "$details" >&2
        fi
    done < "$routes_file"
}

haproxy_missing_listener_ports() {
    local routes_file="$1"

    # Service state is checked separately, so endpoint verification does not
    # need ss -p. Resolving process owners can scan every FD of a busy HAProxy.
    { haproxy_tcp_listener_endpoints 2>/dev/null || true; } | awk -F '\t' -v routes_file="$routes_file" '
        {
            listeners[$1 SUBSEP $2] = 1
        }
        END {
            while ((getline route < routes_file) > 0) {
                field_count = split(route, fields, "\t")
                route_port = fields[1]
                if (route_port !~ /^[0-9]+$/) continue
                listen_ip = (field_count >= 6 && fields[6] != "" ? fields[6] : "*")
                if (!listeners[listen_ip SUBSEP route_port]) {
                    print listen_ip ":" route_port
                }
            }
            close(routes_file)
        }
    '
    return 0
}

haproxy_tcp_listener_endpoints() {
    command_exists ss || return 1
    "${SUDO[@]}" ss -H -ltn 2>/dev/null | awk '
        {
            endpoint = $4
            count = split(endpoint, parts, ":")
            port = parts[count]
            host = endpoint
            sub(/:[^:]*$/, "", host)
            gsub(/^\[/, "", host)
            gsub(/\]$/, "", host)
            if (host == "" || host == "0.0.0.0" || host == "::") host = "*"
            if (port ~ /^[0-9]+$/ && !seen[host SUBSEP port]++) {
                print host "\t" port
            }
        }
    '
}

wait_for_haproxy_routes() {
    local routes_file="$1"
    local attempts="${KTO_HAPROXY_STARTUP_ATTEMPTS:-20}"
    local max_wait_sec="${KTO_HAPROXY_STARTUP_TIMEOUT_SEC:-5}"
    local attempt missing deadline

    [[ "$attempts" =~ ^[0-9]+$ ]] || attempts=20
    attempts=$((10#$attempts))
    (( attempts >= 1 && attempts <= 120 )) || attempts=20
    [[ "$max_wait_sec" =~ ^[0-9]+$ ]] || max_wait_sec=5
    max_wait_sec=$((10#$max_wait_sec))
    (( max_wait_sec >= 1 && max_wait_sec <= 30 )) || max_wait_sec=5
    deadline=$(( SECONDS + max_wait_sec ))

    for (( attempt = 1; attempt <= attempts; attempt++ )); do
        if run_systemctl_bounded 3 is-active --quiet haproxy 2>/dev/null; then
            missing="$(haproxy_missing_listener_ports "$routes_file")"
            if [[ -z "$missing" ]]; then
                return 0
            fi
        fi
        (( SECONDS >= deadline )) && break
        sleep 0.25
    done

    missing="$(haproxy_missing_listener_ports "$routes_file")"
    missing="${missing//$'\n'/, }"
    if [[ -n "$missing" ]]; then
        warn "HAProxy не слушает настроенные адреса: ${missing}"
    else
        warn "HAProxy не перешёл в active после применения config"
    fi
    return 1
}

start_haproxy_cleanly() {
    local routes_file="$1"

    reserve_haproxy_route_ports "$routes_file" || return 1
    stage "Останавливаю старый HAProxy"
    run_systemctl_bounded 10 --no-block stop haproxy >> "$LOG_FILE" 2>&1 || true
    if ! wait_for_haproxy_stopped_and_ports_free "$routes_file" 5; then
        warn "HAProxy или его порты не освободились за 5 секунд, очищаю зависшие сокеты."
        run_systemctl_bounded 10 kill --kill-who=all --signal=KILL haproxy.service >> "$LOG_FILE" 2>&1 || true
        kill_stale_haproxy_route_listeners "$routes_file" KILL || return 1
        if ! wait_for_haproxy_stopped_and_ports_free "$routes_file" 5; then
            report_haproxy_busy_route_ports "$routes_file"
            return 1
        fi
    fi

    run_systemctl_bounded 10 reset-failed haproxy >> "$LOG_FILE" 2>&1 || true
    stage "Запускаю HAProxy"
    if ! run_systemctl_bounded 10 --no-block start haproxy >> "$LOG_FILE" 2>&1; then
        return 1
    fi
    wait_for_haproxy_routes "$routes_file"
}

print_haproxy_failure_details() {
    local config="${1:-/etc/haproxy/haproxy.cfg}"
    local details

    details="$({
        echo "=== HAProxy service ==="
        run_systemctl_bounded 5 status haproxy --no-pager -l 2>&1 || true
        echo "=== HAProxy journal ==="
        "${SUDO[@]}" journalctl -u haproxy -n 40 --no-pager -o cat 2>&1 || true
        echo "=== HAProxy limits ==="
        run_systemctl_bounded 5 show haproxy -p LimitNOFILE -p LimitNPROC -p MainPID 2>&1 || true
        echo "=== HAProxy capacity ==="
        "${SUDO[@]}" grep -E '^[[:space:]]*(maxconn|maxpipes|nosplice|nbthread)[[:space:]]' "$config" 2>&1 || true
        echo "=== HAProxy listeners ==="
        run_bounded_command 3 "${SUDO[@]}" ss -H -ltn 2>&1 || true
    })"

    printf '\n%s\n' "$details" >> "$LOG_FILE" 2>/dev/null || true
    echo >&2
    printf '%s\n' "$details" | tail -n 60 >&2
}

reload_haproxy_gracefully() {
    local routes_file="${1:-}"

    if run_systemctl_bounded 3 is-active --quiet haproxy 2>/dev/null; then
        stage "Перезагружаю HAProxy"
        if run_systemctl_bounded 15 reload haproxy >> "$LOG_FILE" 2>&1; then
            if [[ -z "$routes_file" ]] || wait_for_haproxy_routes "$routes_file"; then
                ok "HAProxy применён через reload"
                return 0
            fi
            warn "HAProxy reload завершился без рабочих listener-портов, делаю чистый start."
        else
            warn "HAProxy reload не прошёл, делаю чистый start."
        fi
    fi

    if [[ -n "$routes_file" ]] && start_haproxy_cleanly "$routes_file"; then
        ok "HAProxy применён через чистый start"
        return 0
    elif [[ -z "$routes_file" ]] && run_systemctl_bounded 15 restart haproxy >> "$LOG_FILE" 2>&1; then
        ok "HAProxy применён через restart"
        return 0
    fi
    print_haproxy_failure_details
    fail "HAProxy не запустил все настроенные listener-порты"
    return 1
}

canonicalize_haproxy_routes() {
    local routes_file="$1"
    local port target_pool sni source_ip server_maxconn listen_ip send_proxy_v2
    local normalized_target_pool normalized_sni normalized_source_ip normalized_server_maxconn normalized_listen_ip normalized_send_proxy_v2
    local canonical_sni route_line normalized_routes=""

    [[ -s "$routes_file" ]] || return 1
    while IFS=$'\t' read -r port target_pool sni source_ip server_maxconn listen_ip send_proxy_v2; do
        [[ "$port" =~ ^[0-9]+$ ]] || return 1
        port=$((10#$port))
        (( port >= 1 && port <= 65535 )) || return 1
        normalized_target_pool="$(normalize_haproxy_target_pool "$target_pool" 2>/dev/null || true)"
        normalized_sni="$(normalize_haproxy_sni_list "$sni" 2>/dev/null || true)"
        normalized_source_ip="$(normalize_haproxy_source_ip "${source_ip:-default}" 2>/dev/null || true)"
        normalized_server_maxconn="$(normalize_haproxy_server_maxconn "${server_maxconn:-default}" 2>/dev/null || true)"
        normalized_listen_ip="$(normalize_haproxy_listen_ip "${listen_ip:-*}" 2>/dev/null || true)"
        normalized_send_proxy_v2="$(normalize_haproxy_send_proxy_v2 "${send_proxy_v2:-0}" 2>/dev/null || true)"
        [[ -n "$normalized_target_pool" && -n "$normalized_sni" && -n "$normalized_source_ip" && -n "$normalized_server_maxconn" && -n "$normalized_listen_ip" && -n "$normalized_send_proxy_v2" ]] || return 1
        if [[ "$normalized_listen_ip" != "*" ]]; then
            normalized_source_ip="$normalized_listen_ip"
        elif [[ "$normalized_source_ip" != "default" ]]; then
            normalized_listen_ip="$normalized_source_ip"
        fi
        canonical_sni="$(printf '%s\n' "$normalized_sni" | tr ' ' '\n' | awk 'NF' | LC_ALL=C sort -u | paste -sd' ' -)"
        [[ -n "$canonical_sni" ]] || return 1
        printf -v route_line '%s\t%s\t%s\t%s\t%s\t%s\t%s' \
            "$port" "$normalized_target_pool" "$canonical_sni" \
            "$normalized_source_ip" "$normalized_server_maxconn" "$normalized_listen_ip" "$normalized_send_proxy_v2"
        normalized_routes+="${route_line}"$'\n'
    done < "$routes_file"
    [[ -n "$normalized_routes" ]] || return 1
    printf '%s' "$normalized_routes" |
        LC_ALL=C sort -s -t $'\t' -k1,1n -k6,6 -k2,2 -k3,3 -k4,4 -k5,5 -k7,7
}

haproxy_routes_round_trip_equal() {
    local expected_file="$1" parsed_file="$2" expected_normalized parsed_normalized log_file
    local rc=1

    expected_normalized="$(mktemp)"
    parsed_normalized="$(mktemp)"
    log_file="${LOG_FILE:-/tmp/kto-tune.log}"
    if canonicalize_haproxy_routes "$expected_file" > "$expected_normalized" &&
        canonicalize_haproxy_routes "$parsed_file" > "$parsed_normalized"; then
        if cmp -s "$expected_normalized" "$parsed_normalized"; then
            rc=0
        else
            {
                echo "=== HAProxy semantic round-trip mismatch ==="
                diff -u "$expected_normalized" "$parsed_normalized" || true
            } >> "$log_file" 2>/dev/null || true
        fi
    else
        echo "HAProxy semantic round-trip normalization failed" >> "$log_file" 2>/dev/null || true
    fi
    rm -f "$expected_normalized" "$parsed_normalized"
    return "$rc"
}

extract_haproxy_routes() {
    local config="${1:-/etc/haproxy/haproxy.cfg}"
    local raw port target_pool sni source_ip server_maxconn listen_ip send_proxy_v2
    local normalized_target_pool normalized_sni normalized_source_ip normalized_server_maxconn normalized_listen_ip normalized_send_proxy_v2
    local normalized_routes="" route_line

    "${SUDO[@]}" test -s "$config" 2>/dev/null || return 0
    raw="$("${SUDO[@]}" awk '
        $1 == "frontend" {
            section = "frontend"
            name = $2
            if (!(name in frontend_seen)) {
                frontend_order[++frontend_count] = name
                frontend_seen[name] = 1
            }
            next
        }
        $1 == "backend" {
            section = "backend"
            name = $2
            next
        }
        $1 == "global" || $1 == "defaults" || $1 == "listen" || $1 == "resolvers" {
            section = $1
            name = $2
            next
        }
        section == "frontend" && $1 == "bind" && !(name in frontend_port) {
            address = $2
            split(address, addresses, ",")
            address = addresses[1]
            if (address ~ /^[0-9]+$/) {
                port = address
                listen_ip = "*"
            } else {
                port = address
                sub(/^.*:/, "", port)
                sub(/[^0-9].*$/, "", port)
                listen_ip = address
                sub(/:[^:]*$/, "", listen_ip)
                gsub(/^\[/, "", listen_ip)
                gsub(/\]$/, "", listen_ip)
                if (listen_ip == "" || listen_ip == "0.0.0.0" || listen_ip == "::") listen_ip = "*"
            }
            frontend_port[name] = port
            frontend_listen_ip[name] = listen_ip
            next
        }
        section == "frontend" && $1 == "#" && $2 == "kto-sni-mode" && $3 == "any" {
            frontend_sni[name] = "any"
            next
        }
        section == "frontend" && $1 == "acl" && $2 == "allowed_sni" && $3 == "req.ssl_sni" {
            suffix_match = 0
            for (i = 1; i <= NF; i++) {
                if ($i == "-m" && $(i + 1) == "end") suffix_match = 1
            }
            for (i = 1; i <= NF; i++) {
                if ($i == "-i") {
                    for (j = i + 1; j <= NF; j++) {
                        if ($j ~ /^#/) break
                        value = $j
                        if (suffix_match && value ~ /^\./) value = "*" value
                        frontend_sni[name] = frontend_sni[name] (frontend_sni[name] == "" ? "" : " ") value
                    }
                    break
                }
            }
            next
        }
        section == "frontend" && $1 == "default_backend" {
            frontend_backend[name] = $2
            next
        }
        section == "backend" && $1 == "#" && $2 == "kto-server-maxconn" {
            backend_declared_maxconn[name] = $3
            next
        }
        section == "backend" && $1 == "server" {
            target = $3
            source = "default"
            maxconn = "default"
            proxy_v2 = "0"
            for (i = 4; i <= NF; i++) {
                if ($i == "source" && (i + 1) <= NF) {
                    source = $(i + 1)
                } else if ($i == "maxconn" && (i + 1) <= NF) {
                    maxconn = $(i + 1)
                } else if ($i == "send-proxy-v2") {
                    proxy_v2 = "1"
                }
            }
            if (!(name in backend_target)) {
                backend_target[name] = target
                backend_source[name] = source
                backend_maxconn[name] = maxconn
                backend_proxy_v2[name] = proxy_v2
            } else {
                backend_target[name] = backend_target[name] "," target
                if (backend_source[name] != source || backend_maxconn[name] != maxconn || backend_proxy_v2[name] != proxy_v2) {
                    backend_inconsistent[name] = 1
                }
            }
            next
        }
        END {
            for (i = 1; i <= frontend_count; i++) {
                frontend = frontend_order[i]
                backend = frontend_backend[frontend]
                if (frontend_port[frontend] != "" && frontend_sni[frontend] != "" &&
                    backend != "" && backend_target[backend] != "" && backend_inconsistent[backend]) {
                    exit 2
                }
            }
            for (i = 1; i <= frontend_count; i++) {
                frontend = frontend_order[i]
                backend = frontend_backend[frontend]
                if (frontend_port[frontend] != "" && frontend_sni[frontend] != "" &&
                    backend_target[backend] != "" && !backend_inconsistent[backend]) {
                    source = backend_source[backend]
                    if (source == "") source = "default"
                    maxconn = backend_declared_maxconn[backend]
                    if (maxconn == "") maxconn = backend_maxconn[backend]
                    if (maxconn == "") maxconn = "default"
                    proxy_v2 = backend_proxy_v2[backend]
                    if (proxy_v2 == "") proxy_v2 = "0"
                    listen_ip = frontend_listen_ip[frontend]
                    if (listen_ip == "") listen_ip = "*"
                    printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", frontend_port[frontend], backend_target[backend], frontend_sni[frontend], source, maxconn, listen_ip, proxy_v2
                }
            }
        }
    ' "$config" 2>/dev/null || true)"

    while IFS=$'\t' read -r port target_pool sni source_ip server_maxconn listen_ip send_proxy_v2; do
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        port=$((10#$port))
        (( port >= 1 && port <= 65535 )) || continue
        normalized_target_pool="$(normalize_haproxy_target_pool "$target_pool" 2>/dev/null || true)"
        normalized_sni="$(normalize_haproxy_sni_list "$sni" 2>/dev/null || true)"
        normalized_source_ip="$(normalize_haproxy_source_ip "${source_ip:-default}" 2>/dev/null || true)"
        normalized_server_maxconn="$(normalize_haproxy_server_maxconn "${server_maxconn:-default}" 2>/dev/null || true)"
        normalized_listen_ip="$(normalize_haproxy_listen_ip "${listen_ip:-*}" 2>/dev/null || true)"
        normalized_send_proxy_v2="$(normalize_haproxy_send_proxy_v2 "${send_proxy_v2:-0}" 2>/dev/null || true)"
        [[ -n "$normalized_target_pool" && -n "$normalized_sni" && -n "$normalized_source_ip" && -n "$normalized_server_maxconn" && -n "$normalized_listen_ip" && -n "$normalized_send_proxy_v2" ]] || return 0
        route_line="$(print_haproxy_route "$port" "$normalized_target_pool" "$normalized_sni" \
            "$normalized_source_ip" "$normalized_server_maxconn" "$normalized_listen_ip" "$normalized_send_proxy_v2")" || return 0
        normalized_routes+="${route_line}"$'\n'
    done <<< "$raw"
    [[ -n "$normalized_routes" ]] || return 0
    printf '%s' "$normalized_routes" | sort -s -t $'\t' -k1,1n
}

haproxy_remote_report_json() {
    local output

    command_exists jq || {
        echo '[]'
        return 1
    }

    if ! output="$(extract_haproxy_routes | jq -Rn '
        [inputs
        | select(length > 0)
        | split("\t")
        | {
            port: (.[0] | tonumber),
            targets: (.[1] | split(",") | map(select(length > 0))),
            sni: (.[2] | split(" ") | map(select(length > 0)) | sort),
            source_ip: (.[3] // "default"),
            server_maxconn: ((.[4] // "auto") | if test("^[0-9]+$") then tonumber else "auto" end),
            listen_ip: (.[5] // "*"),
            send_proxy_v2: ((.[6] // "0") == "1")
          }]
    ')"; then
        echo '[]'
        return 1
    fi
    printf '%s\n' "$output"
}

haproxy_remote_apply_json() {
    local input_file routes_file previous_routes_file canonical_current canonical_wanted
    local port target_pool sni source_ip server_maxconn listen_ip send_proxy_v2 normalized route_count target_count sni_count
    local already_disabled=0

    command_exists jq || {
        fail "jq не найден: удалённое управление HAProxy недоступно"
        return 1
    }
    need_root
    input_file="$(mktemp)"
    routes_file="$(mktemp)"
    previous_routes_file="$(mktemp)"
    canonical_current="$(mktemp)"
    canonical_wanted="$(mktemp)"
    cat > "$input_file"

    if "${SUDO[@]}" test -s "$HAPROXY_CONFIG_FILE" 2>/dev/null &&
        ! "${SUDO[@]}" grep -Fq '# Managed by kto. Edit routes through the HAProxy menu.' "$HAPROXY_CONFIG_FILE" 2>/dev/null; then
        rm -f "$input_file" "$routes_file" "$previous_routes_file" "$canonical_current" "$canonical_wanted"
        fail "Текущий HAProxy config не управляется kto; удалённая перезапись заблокирована"
        return 1
    fi

    if ! jq -e '
        type == "array" and
        length <= 128 and
        all(.[];
            type == "object" and
            ((.targets | type) == "array") and (.targets | length >= 1 and length <= 64) and
            ((.sni | type) == "array") and (.sni | length <= 64) and
            ((has("send_proxy_v2") | not) or ((.send_proxy_v2 | type) == "boolean"))
        )
    ' "$input_file" >/dev/null 2>&1; then
        rm -f "$input_file" "$routes_file" "$previous_routes_file" "$canonical_current" "$canonical_wanted"
        fail "Collector прислал некорректный список HAProxy-маршрутов"
        return 1
    fi

    route_count="$(jq -r 'length' "$input_file")"
    if (( route_count == 0 )); then
        extract_haproxy_routes > "$previous_routes_file"
        if ! "${SUDO[@]}" test -e "$HAPROXY_CONFIG_FILE" 2>/dev/null &&
            "${SUDO[@]}" test -e "$HAPROXY_ROUTES_DISABLED_FILE" 2>/dev/null &&
            ! run_systemctl_bounded 5 is-active --quiet haproxy >/dev/null 2>&1 &&
            ! run_systemctl_bounded 5 is-enabled --quiet haproxy >/dev/null 2>&1 &&
            ! "${SUDO[@]}" test -e "$HAPROXY_BANDWIDTH_CONFIG" 2>/dev/null; then
            already_disabled=1
        fi
        if (( already_disabled == 0 )) && ! deactivate_all_haproxy_routes "$previous_routes_file"; then
            rm -f "$input_file" "$routes_file" "$previous_routes_file" "$canonical_current" "$canonical_wanted"
            return 1
        fi
        rm -f "$input_file" "$routes_file" "$previous_routes_file" "$canonical_current" "$canonical_wanted"
        if (( already_disabled == 1 )); then
            printf '{"ok":true,"changed":false,"routes":0}\n'
        else
            printf '{"ok":true,"changed":true,"routes":0}\n'
        fi
        return 0
    fi

    while IFS=$'\t' read -r port target_pool sni source_ip server_maxconn listen_ip send_proxy_v2; do
        [[ "$port" =~ ^[0-9]+$ ]] || {
            rm -f "$input_file" "$routes_file" "$previous_routes_file" "$canonical_current" "$canonical_wanted"
            fail "Некорректный входной HAProxy-порт"
            return 1
        }
        port=$((10#$port))
        (( port >= 1 && port <= 65535 )) || {
            rm -f "$input_file" "$routes_file" "$previous_routes_file" "$canonical_current" "$canonical_wanted"
            fail "HAProxy-порт вне диапазона: $port"
            return 1
        }
        normalized="$(normalize_haproxy_target_pool "$target_pool" 2>/dev/null || true)"
        [[ -n "$normalized" ]] || {
            rm -f "$input_file" "$routes_file" "$previous_routes_file" "$canonical_current" "$canonical_wanted"
            fail "Некорректный backend у ${listen_ip:-*}:${port}"
            return 1
        }
        target_pool="$normalized"
        target_count="$(haproxy_target_pool_count "$target_pool" 2>/dev/null || echo 0)"
        (( target_count >= 1 && target_count <= 64 )) || {
            rm -f "$input_file" "$routes_file" "$previous_routes_file" "$canonical_current" "$canonical_wanted"
            fail "Слишком большой backend-пул у ${listen_ip:-*}:${port}"
            return 1
        }
        sni="$(normalize_haproxy_sni_list "$sni" 2>/dev/null || true)"
        [[ -n "$sni" ]] || {
            rm -f "$input_file" "$routes_file" "$previous_routes_file" "$canonical_current" "$canonical_wanted"
            fail "Некорректный SNI у ${listen_ip:-*}:${port}"
            return 1
        }
        sni_count="$(tr ' ' '\n' <<< "$sni" | awk 'NF { count++ } END { print count + 0 }')"
        (( sni_count >= 1 && sni_count <= 64 )) || {
            rm -f "$input_file" "$routes_file" "$previous_routes_file" "$canonical_current" "$canonical_wanted"
            fail "Слишком большой SNI allow-list у ${listen_ip:-*}:${port}"
            return 1
        }
        source_ip="$(canonicalize_haproxy_runtime_source_ip "${source_ip:-default}" 2>/dev/null || true)"
        server_maxconn="$(normalize_haproxy_server_maxconn "${server_maxconn:-default}" 2>/dev/null || true)"
        send_proxy_v2="$(normalize_haproxy_send_proxy_v2 "${send_proxy_v2:-0}" 2>/dev/null || true)"
        [[ -n "$source_ip" && -n "$server_maxconn" && -n "$send_proxy_v2" ]] || {
            rm -f "$input_file" "$routes_file" "$previous_routes_file" "$canonical_current" "$canonical_wanted"
            fail "Некорректные параметры HAProxy-маршрута"
            return 1
        }
        listen_ip="$(haproxy_route_ip_for_source "$source_ip" 2>/dev/null || true)"
        if [[ -z "$listen_ip" ]]; then
            rm -f "$input_file" "$routes_file" "$previous_routes_file" "$canonical_current" "$canonical_wanted"
            fail "Для выходного IP ${source_ip} нет рабочего локального source-route"
            return 1
        fi
        print_haproxy_route "$port" "$target_pool" "$sni" "$source_ip" "$server_maxconn" "$listen_ip" "$send_proxy_v2" >> "$routes_file"
    done < <(jq -r '
        .[]
        | [
            (.port // "" | tostring),
            ((.targets // []) | map(tostring) | join(",")),
            ((.sni // []) | map(tostring) | if length == 0 then "any" else join(" ") end),
            (.source_ip // "default" | tostring),
            (.server_maxconn // "default" | tostring),
            (.listen_ip // "*" | tostring),
            ((.send_proxy_v2 // false) | if . then "1" else "0" end)
          ]
        | @tsv
    ' "$input_file")

    route_count="$(haproxy_route_count "$routes_file")"
    if (( route_count < 1 || route_count > 128 )) || ! canonicalize_haproxy_routes "$routes_file" > "$canonical_wanted"; then
        rm -f "$input_file" "$routes_file" "$previous_routes_file" "$canonical_current" "$canonical_wanted"
        fail "Семантическая проверка HAProxy-маршрутов не прошла"
        return 1
    fi

    extract_haproxy_routes > "$previous_routes_file"
    if [[ -s "$previous_routes_file" ]] && canonicalize_haproxy_routes "$previous_routes_file" > "$canonical_current" &&
        cmp -s "$canonical_current" "$canonical_wanted"; then
        rm -f "$input_file" "$routes_file" "$previous_routes_file" "$canonical_current" "$canonical_wanted"
        printf '{"ok":true,"changed":false,"routes":%s}\n' "$route_count"
        return 0
    fi

    # Route and bandwidth state are reconciled once below. Running the generic
    # post-apply pass here used to rebuild every tc filter before cleanup.
    if ! apply_haproxy_routes_config "$routes_file" 1; then
        rm -f "$input_file" "$routes_file" "$previous_routes_file" "$canonical_current" "$canonical_wanted"
        return 1
    fi
    sync_haproxy_firewall "$routes_file" "$previous_routes_file"
    reconcile_haproxy_bandwidth_after_route_change "$routes_file" "$previous_routes_file" || true

    rm -f "$input_file" "$routes_file" "$previous_routes_file" "$canonical_current" "$canonical_wanted"
    printf '{"ok":true,"changed":true,"routes":%s}\n' "$route_count"
}

haproxy_bandwidth_remote_report_json() {
    local limits_file

    command_exists jq || {
        echo '[]'
        return 1
    }
    limits_file="$(mktemp)"
    if ! load_haproxy_bandwidth_config "$limits_file"; then
        rm -f "$limits_file"
        echo '[]'
        return 1
    fi
    jq -Rn '
        [inputs
        | select(length > 0)
        | split("\t")
        | {ip: .[0], rate_mbit: (.[1] | tonumber)}]
        | sort_by(.ip | split(".") | map(tonumber))
    ' < "$limits_file"
    rm -f "$limits_file"
}

haproxy_bandwidth_remote_apply_json() {
    local input_file previous_file next_file had_config=0 ip rate extra limit_count
    local -A seen=()

    command_exists jq || {
        fail "jq не найден: удалённое управление скоростью HAProxy недоступно"
        return 1
    }
    need_root
    input_file="$(mktemp)"
    previous_file="$(mktemp)"
    next_file="$(mktemp)"
    cat > "$input_file"

    if ! jq -e '
        type == "array" and length <= 64 and
        all(.[];
            type == "object" and
            ((.ip | type) == "string") and
            ((.rate_mbit | type) == "number") and
            (.rate_mbit == (.rate_mbit | floor)) and
            (.rate_mbit >= 1 and .rate_mbit <= 100000)
        )
    ' "$input_file" >/dev/null 2>&1; then
        rm -f "$input_file" "$previous_file" "$next_file"
        fail "Collector прислал некорректные лимиты скорости HAProxy"
        return 1
    fi

    : > "$next_file"
    while IFS=$'\t' read -r ip rate extra; do
        if [[ -n "${extra:-}" ]] || ! validate_ipv4 "$ip" || ! validate_haproxy_bandwidth_rate "$rate"; then
            rm -f "$input_file" "$previous_file" "$next_file"
            fail "Некорректный лимит скорости для ${ip:-пустого IP}"
            return 1
        fi
        if [[ -n "${seen[$ip]+x}" ]]; then
            rm -f "$input_file" "$previous_file" "$next_file"
            fail "Для ${ip} прислано несколько лимитов скорости"
            return 1
        fi
        if ! haproxy_input_ip_available "$ip"; then
            rm -f "$input_file" "$previous_file" "$next_file"
            fail "Входной IP ${ip} не найден на локальных интерфейсах"
            return 1
        fi
        rate=$((10#$rate))
        seen[$ip]="$rate"
        printf '%s\t%s\n' "$ip" "$rate" >> "$next_file"
    done < <(jq -r '.[] | [(.ip | tostring), (.rate_mbit | tostring)] | @tsv' "$input_file")
    sort -t $'\t' -k1,1V -o "$next_file" "$next_file"
    limit_count="$(awk 'NF { count++ } END { print count + 0 }' "$next_file")"

    if ! "${SUDO[@]}" test -s "$HAPROXY_CONFIG_FILE" 2>/dev/null; then
        rm -f "$input_file" "$previous_file" "$next_file"
        fail "HAProxy ещё не настроен"
        return 1
    fi
    ensure_haproxy_bandwidth_manager || {
        rm -f "$input_file" "$previous_file" "$next_file"
        return 1
    }
    "${SUDO[@]}" test -e "$HAPROXY_BANDWIDTH_CONFIG" 2>/dev/null && had_config=1
    if ! load_haproxy_bandwidth_config "$previous_file"; then
        rm -f "$input_file" "$previous_file" "$next_file"
        return 1
    fi
    if cmp -s "$previous_file" "$next_file"; then
        rm -f "$input_file" "$previous_file" "$next_file"
        printf '{"ok":true,"changed":false,"limits":%s}\n' "$limit_count"
        return 0
    fi
    if ! commit_haproxy_bandwidth_config "$previous_file" "$next_file" "$had_config"; then
        rm -f "$input_file" "$previous_file" "$next_file"
        return 1
    fi
    rm -f "$input_file" "$previous_file" "$next_file"
    printf '{"ok":true,"changed":true,"limits":%s}\n' "$limit_count"
}

haproxy_route_file_has_endpoint() {
    local routes_file="$1" wanted_port="$2" wanted_ip
    wanted_ip="$(normalize_haproxy_listen_ip "${3:-*}" 2>/dev/null || true)"
    [[ -n "$wanted_ip" ]] || return 1
    awk -F '\t' -v wanted_port="$wanted_port" -v wanted_ip="$wanted_ip" '
        {
            listen_ip = ($6 == "" ? "*" : $6)
            if ($1 == wanted_port && listen_ip == wanted_ip) found = 1
        }
        END { exit found ? 0 : 1 }
    ' "$routes_file"
}

haproxy_route_file_conflicts_endpoint() {
    local routes_file="$1" wanted_port="$2" wanted_ip
    wanted_ip="$(normalize_haproxy_listen_ip "${3:-*}" 2>/dev/null || true)"
    [[ -n "$wanted_ip" ]] || return 1
    awk -F '\t' -v wanted_port="$wanted_port" -v wanted_ip="$wanted_ip" '
        {
            listen_ip = ($6 == "" ? "*" : $6)
            if ($1 == wanted_port && (wanted_ip == "*" || listen_ip == "*" || listen_ip == wanted_ip)) found = 1
        }
        END { exit found ? 0 : 1 }
    ' "$routes_file"
}

haproxy_route_count() {
    awk -F '\t' 'NF >= 3 { count++ } END { print count + 0 }' "$1"
}

haproxy_route_ports() {
    local routes_file="$1"
    awk -F '\t' '$1 ~ /^[0-9]+$/ { print $1 }' "$routes_file" 2>/dev/null |
        LC_ALL=C sort -n -u
}

haproxy_route_port_sets_equal() {
    local current_routes="$1" previous_routes="$2"
    cmp -s \
        <(haproxy_route_ports "$current_routes") \
        <(haproxy_route_ports "$previous_routes")
}

reserved_port_list_contains() {
    local list="${1//[[:space:]]/}" wanted="$2" item first last
    local -a entries=()
    local IFS=','

    [[ "$wanted" =~ ^[0-9]+$ ]] || return 1
    wanted=$((10#$wanted))
    read -r -a entries <<< "$list"
    for item in "${entries[@]}"; do
        if [[ "$item" =~ ^[0-9]+$ ]]; then
            (( wanted == 10#$item )) && return 0
        elif [[ "$item" =~ ^([0-9]+)-([0-9]+)$ ]]; then
            first=$((10#${BASH_REMATCH[1]}))
            last=$((10#${BASH_REMATCH[2]}))
            (( wanted >= first && wanted <= last )) && return 0
        fi
    done
    return 1
}

merge_reserved_port_list() {
    local list="${1//[[:space:]]/}" port="$2"
    if reserved_port_list_contains "$list" "$port"; then
        printf '%s\n' "$list"
    elif [[ -n "$list" ]]; then
        printf '%s,%s\n' "$list" "$port"
    else
        printf '%s\n' "$port"
    fi
}

reserve_haproxy_route_ports() {
    local routes_file="$1" current merged port desired_line changed=0
    command_exists sysctl || {
        fail "sysctl не найден: не могу зарезервировать HAProxy-порты"
        return 1
    }

    current="$("${SUDO[@]}" sysctl -n net.ipv4.ip_local_reserved_ports 2>/dev/null || true)"
    current="${current//[[:space:]]/}"
    merged="$current"
    while IFS=$'\t' read -r port _; do
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        if ! reserved_port_list_contains "$merged" "$port"; then
            merged="$(merge_reserved_port_list "$merged" "$port")"
            changed=1
        fi
    done < "$routes_file"
    [[ -n "$merged" ]] || return 0

    desired_line="net.ipv4.ip_local_reserved_ports = ${merged}"
    if ! root_file_has_line "$HAPROXY_RESERVED_PORTS_SYSCTL_CONF" "$desired_line"; then
        write_root_file "$HAPROXY_RESERVED_PORTS_SYSCTL_CONF" <<EOF
# Managed by kto. Existing reservations are preserved when HAProxy routes change.
${desired_line}
EOF
    fi
    if (( changed == 1 )); then
        if ! "${SUDO[@]}" sysctl -w "net.ipv4.ip_local_reserved_ports=${merged}" >> "$LOG_FILE" 2>&1; then
            fail "Не удалось зарезервировать HAProxy-порты: ${merged}"
            return 1
        fi
        ok "Зарезервированы локальные порты HAProxy: ${merged}"
    fi
}

haproxy_nofile_limit() {
    local requested="${KTO_HAPROXY_NOFILE_LIMIT:-1048576}"
    local kernel_max

    if [[ ! "$requested" =~ ^[0-9]+$ ]]; then
        requested=1048576
    else
        requested=$((10#$requested))
        (( requested >= 8192 )) || requested=1048576
    fi

    kernel_max="$(cat /proc/sys/fs/nr_open 2>/dev/null || true)"
    if [[ "$kernel_max" =~ ^[0-9]+$ ]]; then
        kernel_max=$((10#$kernel_max))
        if (( kernel_max >= 8192 && requested > kernel_max )); then
            requested="$kernel_max"
        fi
    fi
    echo "$requested"
}

recommended_haproxy_maxconn() {
    local override="${KTO_HAPROXY_MAXCONN:-}"
    local total_mb maxconn nofile_limit fds_per_connection fd_reserve fd_cap
    local cpus per_cpu cpu_cap
    local conntrack_max conntrack_cap

    if [[ "$override" =~ ^[0-9]+$ ]]; then
        maxconn=$(( 10#$override ))
        (( maxconn >= 1000 && maxconn <= 10000000 )) || maxconn=0
    else
        maxconn=0
    fi

    if (( maxconn == 0 )); then
        total_mb="$(memory_total_mb)"
        [[ "$total_mb" =~ ^[0-9]+$ ]] || total_mb=0
        (( total_mb > 0 )) || total_mb=2048
        maxconn=$(( total_mb * 16 ))

        cpus="$(cpu_count)"
        [[ "$cpus" =~ ^[0-9]+$ ]] || cpus=1
        cpus=$((10#$cpus))
        (( cpus >= 1 )) || cpus=1
        per_cpu="${KTO_HAPROXY_CONNECTIONS_PER_CPU:-$HAPROXY_CONNECTIONS_PER_CPU_DEFAULT}"
        [[ "$per_cpu" =~ ^[0-9]+$ ]] || per_cpu="$HAPROXY_CONNECTIONS_PER_CPU_DEFAULT"
        per_cpu=$((10#$per_cpu))
        if (( per_cpu < 500 || per_cpu > 10000 )); then
            per_cpu="$HAPROXY_CONNECTIONS_PER_CPU_DEFAULT"
        fi
        cpu_cap=$(( cpus * per_cpu ))
        (( maxconn <= cpu_cap )) || maxconn="$cpu_cap"
    fi
    # This is the intended operating range. Hard descriptor and conntrack caps
    # below may still lower it when the host cannot safely sustain 100k.
    (( maxconn < HAPROXY_GLOBAL_MIN_MAXCONN_DEFAULT )) && maxconn="$HAPROXY_GLOBAL_MIN_MAXCONN_DEFAULT"
    (( maxconn > HAPROXY_GLOBAL_MAX_MAXCONN_DEFAULT )) && maxconn="$HAPROXY_GLOBAL_MAX_MAXCONN_DEFAULT"

    nofile_limit="$(haproxy_nofile_limit)"
    fds_per_connection="${KTO_HAPROXY_FDS_PER_CONNECTION:-3}"
    [[ "$fds_per_connection" =~ ^[0-9]+$ ]] || fds_per_connection=3
    fds_per_connection=$((10#$fds_per_connection))
    (( fds_per_connection >= 2 && fds_per_connection <= 8 )) || fds_per_connection=3

    fd_reserve="${KTO_HAPROXY_FD_RESERVE:-8192}"
    [[ "$fd_reserve" =~ ^[0-9]+$ ]] || fd_reserve=8192
    fd_reserve=$((10#$fd_reserve))
    if (( fd_reserve < 1024 || fd_reserve >= nofile_limit / 2 )); then
        fd_reserve=$(( nofile_limit / 16 ))
    fi

    # splice-* can make HAProxy reserve roughly three descriptors per connection.
    fd_cap=$(( (nofile_limit - fd_reserve) / fds_per_connection ))
    if (( fd_cap >= 1000 )); then
        fd_cap=$(( fd_cap / 1000 * 1000 ))
    fi
    (( fd_cap >= 1000 )) || fd_cap=1000
    (( maxconn <= fd_cap )) || maxconn="$fd_cap"

    conntrack_max="$(sysctl -n net.netfilter.nf_conntrack_max 2>/dev/null || echo 0)"
    if [[ "$conntrack_max" =~ ^[0-9]+$ ]] && (( conntrack_max >= 65536 )); then
        # A proxied TCP session normally occupies a client-side and a backend-side
        # conntrack entry. Keep another 25% of the table free for host traffic.
        conntrack_cap=$(( conntrack_max * 3 / 8 ))
        (( conntrack_cap >= 1000 )) && conntrack_cap=$(( conntrack_cap / 1000 * 1000 ))
        (( conntrack_cap >= 1000 )) || conntrack_cap=1000
        (( maxconn <= conntrack_cap )) || maxconn="$conntrack_cap"
    fi
    if (( maxconn >= 1000 )); then
        maxconn=$(( maxconn / 1000 * 1000 ))
    fi
    (( maxconn >= 1000 )) || maxconn=1000
    echo "$maxconn"
}

haproxy_pool_server_maxconn() {
    local global_maxconn="${1:-0}" target_count="${2:-0}" ceiling="${3:-$HAPROXY_BACKEND_MAXCONN}"

    [[ "$global_maxconn" =~ ^[0-9]+$ ]] || return 1
    [[ "$target_count" =~ ^[0-9]+$ ]] || return 1
    global_maxconn=$((10#$global_maxconn))
    target_count=$((10#$target_count))
    (( global_maxconn >= 1 && target_count >= 1 )) || return 1

    normalize_haproxy_server_maxconn "$ceiling" >/dev/null || return 1
    printf '%d\n' "$HAPROXY_BACKEND_MAXCONN"
}

haproxy_wrong_sni_gpc_limit() {
    local value="${KTO_HAPROXY_WRONG_SNI_GPC_LIMIT:-$HAPROXY_WRONG_SNI_GPC_LIMIT_DEFAULT}"
    [[ "$value" =~ ^[0-9]+$ ]] || value="$HAPROXY_WRONG_SNI_GPC_LIMIT_DEFAULT"
    value=$((10#$value))
    if (( value < 10 || value > 100000 )); then
        value="$HAPROXY_WRONG_SNI_GPC_LIMIT_DEFAULT"
    fi
    printf '%d\n' "$value"
}

haproxy_source_conn_rate_limit() {
    local value="${KTO_HAPROXY_SOURCE_CONN_RATE_LIMIT:-$HAPROXY_SOURCE_CONN_RATE_LIMIT_DEFAULT}"
    [[ "$value" =~ ^[0-9]+$ ]] || value="$HAPROXY_SOURCE_CONN_RATE_LIMIT_DEFAULT"
    value=$((10#$value))
    if (( value < 100 || value > 100000 )); then
        value="$HAPROXY_SOURCE_CONN_RATE_LIMIT_DEFAULT"
    fi
    printf '%d\n' "$value"
}

haproxy_thread_count() {
    local override="${KTO_HAPROXY_NBTHREAD:-auto}"
    local auto_max="${KTO_HAPROXY_AUTO_THREADS_MAX:-32}"
    local threads

    if [[ "$override" =~ ^[0-9]+$ ]]; then
        threads=$((10#$override))
        if (( threads >= 1 && threads <= 64 )); then
            printf '%d\n' "$threads"
            return 0
        fi
    fi

    threads="$(cpu_count)"
    [[ "$threads" =~ ^[0-9]+$ ]] || threads=1
    threads=$((10#$threads))
    if [[ "$auto_max" =~ ^[0-9]+$ ]]; then
        auto_max=$((10#$auto_max))
    else
        auto_max=32
    fi
    (( auto_max >= 1 && auto_max <= 64 )) || auto_max=32
    (( threads <= auto_max )) || threads="$auto_max"
    (( threads >= 1 )) || threads=1
    printf '%d\n' "$threads"
}

render_haproxy_routes_config() {
    local routes_file="$1" output_file="$2"
    local port backend_target_pool allowed_sni source_ip server_maxconn listen_ip send_proxy_v2
    local normalized_target_pool normalized_sni normalized_source_ip normalized_server_maxconn normalized_listen_ip normalized_send_proxy_v2
    local frontend_name backend_name server_name source_clause proxy_protocol_clause target index dns_clause uses_dns=0
    local endpoint_key bind_address route_index name_suffix
    local haproxy_threads haproxy_maxconn wrong_sni_gpc_limit source_conn_rate_limit effective_server_maxconn route_count=0
    local -a backend_targets=()
    local -A seen_endpoints=() seen_port_any=() seen_port_wildcard=() rendered_ports=()

    while IFS=$'\t' read -r port backend_target_pool allowed_sni source_ip server_maxconn listen_ip send_proxy_v2; do
        [[ "$port" =~ ^[0-9]+$ ]] || {
            fail "Некорректный входной HAProxy порт: ${port:-пусто}"
            return 1
        }
        port=$((10#$port))
        (( port >= 1 && port <= 65535 )) || {
            fail "HAProxy порт вне диапазона: $port"
            return 1
        }
        normalized_target_pool="$(normalize_haproxy_target_pool "$backend_target_pool" 2>/dev/null || true)"
        normalized_sni="$(normalize_haproxy_sni_list "$allowed_sni" 2>/dev/null || true)"
        normalized_source_ip="$(normalize_haproxy_source_ip "${source_ip:-default}" 2>/dev/null || true)"
        normalized_server_maxconn="$(normalize_haproxy_server_maxconn "${server_maxconn:-default}" 2>/dev/null || true)"
        normalized_listen_ip="$(normalize_haproxy_listen_ip "${listen_ip:-*}" 2>/dev/null || true)"
        normalized_send_proxy_v2="$(normalize_haproxy_send_proxy_v2 "${send_proxy_v2:-0}" 2>/dev/null || true)"
        [[ -n "$normalized_target_pool" && -n "$normalized_sni" && -n "$normalized_source_ip" && -n "$normalized_server_maxconn" && -n "$normalized_listen_ip" && -n "$normalized_send_proxy_v2" ]] || {
            fail "Некорректный HAProxy маршрут на порту $port"
            return 1
        }
        IFS=',' read -r -a backend_targets <<< "$normalized_target_pool"
        for target in "${backend_targets[@]}"; do
            if ! validate_ipv4 "${target%:*}"; then
                uses_dns=1
            fi
        done
        if [[ "$normalized_listen_ip" != "*" ]]; then
            normalized_source_ip="$normalized_listen_ip"
        elif [[ "$normalized_source_ip" != "default" ]]; then
            normalized_listen_ip="$normalized_source_ip"
        fi
        endpoint_key="${normalized_listen_ip}|${port}"
        [[ -z "${seen_endpoints[$endpoint_key]+x}" ]] || {
            fail "HAProxy listener ${normalized_listen_ip}:${port} указан дважды"
            return 1
        }
        if [[ "$normalized_listen_ip" == "*" && -n "${seen_port_any[$port]+x}" ]] ||
            [[ "$normalized_listen_ip" != "*" && -n "${seen_port_wildcard[$port]+x}" ]]; then
            fail "HAProxy wildcard *:${port} нельзя совмещать с отдельным IP на том же порту"
            return 1
        fi
        seen_endpoints[$endpoint_key]=1
        seen_port_any[$port]=1
        [[ "$normalized_listen_ip" == "*" ]] && seen_port_wildcard[$port]=1
        route_count=$(( route_count + 1 ))
    done < "$routes_file"
    (( route_count > 0 )) || {
        fail "Список HAProxy маршрутов пуст"
        return 1
    }

    haproxy_threads="$(haproxy_thread_count)"
    haproxy_maxconn="$(recommended_haproxy_maxconn)"
    wrong_sni_gpc_limit="$(haproxy_wrong_sni_gpc_limit)"
    source_conn_rate_limit="$(haproxy_source_conn_rate_limit)"

    cat > "$output_file" <<EOF
# Managed by kto. Edit routes through the HAProxy menu.
global
    maxconn ${haproxy_maxconn}
    nbthread ${haproxy_threads}
    spread-checks 5
    stats socket /run/haproxy/admin.sock mode 660 level admin expose-fd listeners
    tune.ssl.default-dh-param 2048

defaults
    mode tcp

    option clitcpka
    option srvtcpka
    option tcp-smart-accept
    option tcp-smart-connect
    option splice-auto
    option splice-request
    option splice-response
    option redispatch

    retries 2
    timeout connect 4s
    timeout queue 4s
    timeout client 1m
    timeout server 1m
    timeout tunnel 15m
    timeout client-fin 30s
    timeout server-fin 30s
    timeout check 3s

    default-server inter 10s fastinter 2s downinter 10s fall 3 rise 2

backend wrong_sni_names
    stick-table type string len 160 size 100k expire 30m store gpc0
EOF

    if (( uses_dns == 1 )); then
        render_haproxy_dns_resolvers >> "$output_file"
    fi

    while IFS=$'\t' read -r port backend_target_pool allowed_sni source_ip server_maxconn listen_ip send_proxy_v2; do
        port=$((10#$port))
        backend_target_pool="$(normalize_haproxy_target_pool "$backend_target_pool")"
        allowed_sni="$(normalize_haproxy_sni_list "$allowed_sni")"
        source_ip="$(normalize_haproxy_source_ip "${source_ip:-default}")"
        server_maxconn="$(normalize_haproxy_server_maxconn "${server_maxconn:-default}")"
        listen_ip="$(normalize_haproxy_listen_ip "${listen_ip:-*}")"
        send_proxy_v2="$(normalize_haproxy_send_proxy_v2 "${send_proxy_v2:-0}")"
        if [[ "$listen_ip" != "*" ]]; then
            source_ip="$listen_ip"
        elif [[ "$source_ip" != "default" ]]; then
            listen_ip="$source_ip"
        fi
        bind_address="$listen_ip"
        source_clause=""
        proxy_protocol_clause=""
        [[ "$source_ip" == default ]] || source_clause=" source ${source_ip}"
        [[ "$send_proxy_v2" == "1" ]] && proxy_protocol_clause=" send-proxy-v2"
        backend_targets=()
        IFS=',' read -r -a backend_targets <<< "$backend_target_pool"
        route_index="${rendered_ports[$port]:-0}"
        rendered_ports[$port]=$(( route_index + 1 ))
        if (( route_index == 0 && port == 443 )); then
            frontend_name="vless_in"
            backend_name="vless_pool"
        elif (( route_index == 0 )); then
            frontend_name="vless_in_${port}"
            backend_name="vless_pool_${port}"
        else
            name_suffix="${listen_ip//./_}"
            frontend_name="vless_in_${port}_${name_suffix}"
            backend_name="vless_pool_${port}_${name_suffix}"
        fi

        cat >> "$output_file" <<EOF

# -------------------------
# FRONTEND : ${listen_ip}:${port}
# -------------------------
frontend ${frontend_name}
    bind ${bind_address}:${port} backlog 65535
    stick-table type ip size 100k expire 5m store gpc0,conn_rate(10s)
    tcp-request connection track-sc0 src
    tcp-request connection silent-drop if { src_get_gpc0 gt ${wrong_sni_gpc_limit} }
    tcp-request connection silent-drop if { src_conn_rate gt ${source_conn_rate_limit} }
    tcp-request inspect-delay 5s
    acl clienthello req.ssl_hello_type 1
EOF
        if [[ "$allowed_sni" == any ]]; then
            cat >> "$output_file" <<EOF
    # kto-sni-mode any
    tcp-request content accept if clienthello
    tcp-request content reject if WAIT_END
EOF
        else
            cat >> "$output_file" <<EOF
    # kto-sni-mode allow-list
    acl has_sni req.ssl_sni -m found
EOF
            render_haproxy_sni_acl_lines "$allowed_sni" >> "$output_file"
            cat >> "$output_file" <<EOF
    tcp-request content sc-inc-gpc0(0) if clienthello !allowed_sni
    tcp-request content track-sc1 req.ssl_sni,lower table wrong_sni_names if clienthello has_sni !allowed_sni
    tcp-request content sc-inc-gpc0(1) if clienthello has_sni !allowed_sni
    tcp-request content accept if clienthello allowed_sni
    tcp-request content reject if clienthello !allowed_sni
    tcp-request content reject if WAIT_END
EOF
        fi
        cat >> "$output_file" <<EOF
    default_backend ${backend_name}

backend ${backend_name}
    mode tcp
    balance leastconn
    # kto-server-maxconn ${server_maxconn}

EOF
        effective_server_maxconn="$(haproxy_pool_server_maxconn "$haproxy_maxconn" "${#backend_targets[@]}" "$server_maxconn")" || {
            fail "Не удалось рассчитать maxconn backend для ${listen_ip}:${port}"
            return 1
        }
        for index in "${!backend_targets[@]}"; do
            target="${backend_targets[$index]}"
            dns_clause=""
            if ! validate_ipv4 "${target%:*}"; then
                dns_clause=" resolvers kto_dns resolve-prefer ipv4 resolve-opts allow-dup-ip init-addr last,none"
            fi
            if (( ${#backend_targets[@]} == 1 )); then
                if (( port == 443 )); then
                    server_name="xray1"
                else
                    server_name="xray_${port}"
                fi
            else
                server_name="xray$(( index + 1 ))"
            fi
            printf '    server %s %s check weight 10%s%s maxconn %s%s\n' \
                "$server_name" "$target" "$source_clause" "$proxy_protocol_clause" "$effective_server_maxconn" "$dns_clause" >> "$output_file"
        done
    done < "$routes_file"
}

HAPROXY_LAST_BACKUP=""

prune_haproxy_backups() {
    local keep="${1:-$HAPROXY_BACKUP_KEEP}" backup
    local -a stale_backups=()

    [[ "$keep" =~ ^[0-9]+$ ]] || keep=30
    (( keep >= 1 )) || keep=1
    "${SUDO[@]}" test -d "$HAPROXY_BACKUP_DIR" 2>/dev/null || return 0
    mapfile -t stale_backups < <(
        "${SUDO[@]}" find "$HAPROXY_BACKUP_DIR" -maxdepth 1 -type f -name 'haproxy-*.cfg' \
            -printf '%T@\t%p\n' 2>/dev/null |
            sort -t $'\t' -k1,1nr |
            tail -n "+$(( keep + 1 ))" |
            cut -f2-
    )
    for backup in "${stale_backups[@]}"; do
        [[ -n "$backup" ]] || continue
        "${SUDO[@]}" rm -f -- "$backup" "${backup}.sha256" >/dev/null 2>&1 || true
    done
}

create_haproxy_persistent_backup() {
    local label="${1:-before-apply}" config="${2:-$HAPROXY_CONFIG_FILE}"
    local safe_label timestamp backup checksum_file tmp checksum_tmp expected actual

    HAPROXY_LAST_BACKUP=""
    "${SUDO[@]}" test -s "$config" 2>/dev/null || return 0
    command_exists sha256sum || {
        fail "sha256sum не найден, безопасный HAProxy backup не создан"
        return 1
    }

    safe_label="$(printf '%s' "$label" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9_-')"
    [[ -n "$safe_label" ]] || safe_label="backup"
    timestamp="$(date -u +%Y%m%d-%H%M%S-%N)"
    backup="${HAPROXY_BACKUP_DIR}/haproxy-${timestamp}-${safe_label}-${BASHPID:-$$}-${RANDOM}.cfg"
    checksum_file="${backup}.sha256"
    tmp="$(mktemp)"
    checksum_tmp="$(mktemp)"

    if ! "${SUDO[@]}" cat "$config" > "$tmp" || [[ ! -s "$tmp" ]]; then
        rm -f "$tmp" "$checksum_tmp"
        fail "Не удалось прочитать текущий HAProxy config для backup"
        return 1
    fi
    expected="$(sha256sum "$tmp" | awk '{print $1}')"
    printf '%s  %s\n' "$expected" "$(basename "$backup")" > "$checksum_tmp"

    if ! "${SUDO[@]}" mkdir -p "$HAPROXY_BACKUP_DIR" >> "$LOG_FILE" 2>&1 ||
        ! "${SUDO[@]}" chmod 0700 "$HAPROXY_BACKUP_DIR" >> "$LOG_FILE" 2>&1 ||
        ! "${SUDO[@]}" install -m 0600 "$tmp" "$backup" >> "$LOG_FILE" 2>&1 ||
        ! "${SUDO[@]}" install -m 0600 "$checksum_tmp" "$checksum_file" >> "$LOG_FILE" 2>&1; then
        "${SUDO[@]}" rm -f "$backup" "$checksum_file" >> "$LOG_FILE" 2>&1 || true
        rm -f "$tmp" "$checksum_tmp"
        fail "Не удалось сохранить постоянный HAProxy backup"
        return 1
    fi
    actual="$("${SUDO[@]}" sha256sum "$backup" 2>/dev/null | awk '{print $1}' || true)"
    rm -f "$tmp" "$checksum_tmp"
    if [[ -z "$actual" || "$actual" != "$expected" ]]; then
        "${SUDO[@]}" rm -f "$backup" "$checksum_file" >> "$LOG_FILE" 2>&1 || true
        fail "Проверка записанного HAProxy backup не прошла"
        return 1
    fi

    HAPROXY_LAST_BACKUP="$backup"
    printf 'HAProxy backup: %s\n' "$backup" >> "$LOG_FILE" 2>/dev/null || true
    prune_haproxy_backups
}

verify_haproxy_backup() {
    local backup="$1" checksum_file="${1}.sha256" expected actual

    "${SUDO[@]}" test -s "$backup" 2>/dev/null || return 1
    "${SUDO[@]}" test -s "$checksum_file" 2>/dev/null || return 1
    command_exists sha256sum || return 1
    expected="$("${SUDO[@]}" awk 'NR == 1 { print $1; exit }' "$checksum_file" 2>/dev/null || true)"
    actual="$("${SUDO[@]}" sha256sum "$backup" 2>/dev/null | awk '{print $1}' || true)"
    [[ "$expected" =~ ^[a-fA-F0-9]{64}$ && "$actual" == "$expected" ]]
}

list_haproxy_backups() {
    "${SUDO[@]}" test -d "$HAPROXY_BACKUP_DIR" 2>/dev/null || return 0
    "${SUDO[@]}" find "$HAPROXY_BACKUP_DIR" -maxdepth 1 -type f -name 'haproxy-*.cfg' \
        -printf '%T@\t%p\n' 2>/dev/null | sort -t $'\t' -k1,1nr | cut -f2-
}

apply_haproxy_routes_config() {
    local routes_file="$1"
    local skip_bandwidth_reapply="${2:-0}"
    local force_clean_start="${3:-0}"
    local config="$HAPROXY_CONFIG_FILE"
    local tmp_config backup backup_routes had_config=0 haproxy_threads haproxy_maxconn haproxy_nofile route_count activation_ready=1
    local capacity_updated=0 config_changed=1

    HAPROXY_LAST_BACKUP=""
    ensure_haproxy_package
    tmp_config="$(mktemp)"
    backup="$(mktemp)"
    backup_routes="$(mktemp)"
    if ! render_haproxy_routes_config "$routes_file" "$tmp_config"; then
        rm -f "$tmp_config" "$backup" "$backup_routes"
        return 1
    fi

    stage "Проверяю HAProxy config"
    if ! "${SUDO[@]}" haproxy -c -f "$tmp_config" >> "$LOG_FILE" 2>&1; then
        rm -f "$tmp_config" "$backup" "$backup_routes"
        fail "Проверка HAProxy config"
        tail -n 25 "$LOG_FILE" >&2 || true
        return 1
    fi
    if ! reserve_haproxy_route_ports "$routes_file"; then
        rm -f "$tmp_config" "$backup" "$backup_routes"
        return 1
    fi

    if "${SUDO[@]}" test -s "$config" 2>/dev/null; then
        had_config=1
        "${SUDO[@]}" cat "$config" > "$backup"
        extract_haproxy_routes "$backup" > "$backup_routes"
        if cmp -s "$tmp_config" "$backup"; then
            config_changed=0
        else
            if ! create_haproxy_persistent_backup "before-apply" "$config"; then
                rm -f "$tmp_config" "$backup" "$backup_routes"
                return 1
            fi
            "${SUDO[@]}" cp -a "$config" "${config}.kto.bak" >> "$LOG_FILE" 2>&1 || true
        fi
    fi

    if (( config_changed == 1 )); then
        stage "Применяю HAProxy config"
        "${SUDO[@]}" install -m 0644 "$tmp_config" "$config" >> "$LOG_FILE" 2>&1
    fi

    cmd "${SUDO[@]}" mkdir -p /etc/systemd/system/haproxy.service.d
    if write_root_file_if_changed "$HAPROXY_AVAILABILITY_SYSCTL_CONF" <<'EOF'
# Keep unrelated HAProxy routes online while a configured floating/additional IP is temporarily absent.
net.ipv4.ip_nonlocal_bind = 1
EOF
    then
        if (( ROOT_FILE_UPDATED == 1 )); then
            run_sysctl_locked -p "$HAPROXY_AVAILABILITY_SYSCTL_CONF" || true
        fi
    fi
    haproxy_nofile="$(haproxy_nofile_limit)"
    if write_root_file_if_changed /etc/systemd/system/haproxy.service.d/99-kto-capacity.conf <<EOF
[Unit]
Wants=network-online.target
After=network-online.target

[Service]
Nice=-5
LimitNOFILE=${haproxy_nofile}
Restart=on-failure
RestartSec=3s
EOF
    then
        capacity_updated="$ROOT_FILE_UPDATED"
    else
        fail "Не удалось записать systemd-настройки HAProxy"
        activation_ready=0
    fi
    if (( activation_ready == 1 && capacity_updated == 1 )); then
        stage "Обновляю systemd-настройки HAProxy"
        if ! run_systemctl_bounded 20 daemon-reload >> "$LOG_FILE" 2>&1; then
            fail "systemd daemon-reload не завершился за 20 секунд"
            activation_ready=0
        fi
    fi
    if (( activation_ready == 1 )) && ! run_systemctl_bounded 5 is-enabled --quiet haproxy >> "$LOG_FILE" 2>&1; then
        if ! run_systemctl_bounded 20 enable haproxy >> "$LOG_FILE" 2>&1; then
            warn "Не удалось включить автозапуск HAProxy за 20 секунд"
        fi
    fi

    if [[ "$force_clean_start" != "1" ]] &&
        (( activation_ready == 1 && config_changed == 0 && capacity_updated == 0 )) &&
        run_systemctl_bounded 3 is-active --quiet haproxy 2>/dev/null &&
        [[ -z "$(haproxy_missing_listener_ports "$routes_file")" ]]; then
        ok "HAProxy config уже актуален, reload не требуется"
    elif (( activation_ready == 1 )) && [[ "$force_clean_start" == "1" ]] &&
        start_haproxy_cleanly "$routes_file"; then
        ok "HAProxy запущен заново без старых worker-процессов"
    elif [[ "$force_clean_start" == "1" ]] || (( activation_ready == 0 )) || ! reload_haproxy_gracefully "$routes_file"; then
        "${SUDO[@]}" cp -a "$config" "${config}.kto.failed" >> "$LOG_FILE" 2>&1 || true
        warn "Неудачный config сохранён: ${config}.kto.failed"
        warn "Новый конфиг не запустился, возвращаю предыдущий."
        if (( had_config == 1 )); then
            "${SUDO[@]}" install -m 0644 "$backup" "$config" >> "$LOG_FILE" 2>&1
            if [[ -s "$backup_routes" ]] && start_haproxy_cleanly "$backup_routes"; then
                ok "Предыдущий HAProxy config восстановлен"
            elif [[ ! -s "$backup_routes" ]] && \
                run_systemctl_bounded 10 reset-failed haproxy >> "$LOG_FILE" 2>&1 && \
                run_systemctl_bounded 15 start haproxy >> "$LOG_FILE" 2>&1; then
                ok "Предыдущий HAProxy config восстановлен"
            else
                fail "Предыдущий HAProxy config тоже не запускается"
                print_haproxy_failure_details "$config"
            fi
        else
            "${SUDO[@]}" rm -f "$config" >> "$LOG_FILE" 2>&1 || true
            run_systemctl_bounded 10 --no-block stop haproxy >> "$LOG_FILE" 2>&1 || true
        fi
        rm -f "$tmp_config" "$backup" "$backup_routes"
        tail -n 25 "$LOG_FILE" >&2 || true
        return 1
    fi

    rm -f "$tmp_config" "$backup" "$backup_routes"
    if ! "${SUDO[@]}" rm -f "$HAPROXY_ROUTES_DISABLED_FILE" >> "$LOG_FILE" 2>&1; then
        warn "HAProxy работает, но не удалось убрать marker ${HAPROXY_ROUTES_DISABLED_FILE}"
    fi
    haproxy_threads="$(haproxy_thread_count)"
    haproxy_maxconn="$(recommended_haproxy_maxconn)"
    route_count="$(haproxy_route_count "$routes_file")"
    ok "HAProxy маршрутов: ${route_count}"
    ok "HAProxy capacity: maxconn=${haproxy_maxconn}, nofile=${haproxy_nofile}, threads=${haproxy_threads}"
    [[ -z "$HAPROXY_LAST_BACKUP" ]] || ok "Backup: ${HAPROXY_LAST_BACKUP}"
    if [[ "$skip_bandwidth_reapply" != "1" ]] &&
        "${SUDO[@]}" test -s "$HAPROXY_BANDWIDTH_CONFIG" 2>/dev/null; then
        if ! reapply_haproxy_bandwidth_limits; then
            warn "HAProxy работает, но лимиты входных IP не переприменились. Запусти haproxy-limit-status."
        fi
    fi
    if [[ "$MACHINE_MODE" == "whitelist" ]] && "${SUDO[@]}" test -x "$HAPROXY_FASTPATH_SCRIPT" 2>/dev/null; then
        if ! "${SUDO[@]}" "$HAPROXY_FASTPATH_SCRIPT" apply >> "$LOG_FILE" 2>&1; then
            warn "HAProxy работает, но правила fastpath (NOTRACK) не обновились."
        fi
    fi
}

ensure_haproxy_package() {
    # Route edits need only HAProxy and ss. socat is an optional diagnostics
    # dependency and must not trigger apt during an otherwise local edit.
    if command_exists haproxy && command_exists ss; then
        return 0
    fi
    stage "Устанавливаю HAProxy"
    must "apt update" apt_update_quiet
    must "Установка HAProxy" apt_install_quiet haproxy socat iproute2
}

validate_haproxy_bandwidth_rate() {
    local rate="${1:-}"
    [[ "$rate" =~ ^[0-9]+$ ]] || return 1
    (( ${#rate} <= 6 )) || return 1
    rate=$((10#$rate))
    (( rate >= 1 && rate <= 100000 ))
}

install_haproxy_bandwidth_manager() {
    local unit_updated=0
    install_asset_file scripts/kto-haproxy-bandwidth.sh "$HAPROXY_BANDWIDTH_MANAGER" 0755 || return 1
    if write_root_file_if_changed "$HAPROXY_BANDWIDTH_UNIT" <<EOF
[Unit]
Description=KTO per-input-IP and per-direction HAProxy bandwidth shaper
Wants=network-online.target
After=network-online.target haproxy.service kto-additional-ip-routes.service

[Service]
Type=oneshot
ExecStart=${HAPROXY_BANDWIDTH_MANAGER} apply
ExecReload=${HAPROXY_BANDWIDTH_MANAGER} apply
ExecStop=${HAPROXY_BANDWIDTH_MANAGER} clear
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
    then
        unit_updated="$ROOT_FILE_UPDATED"
    else
        fail "Не удалось записать systemd unit лимитов HAProxy"
        return 1
    fi
    if (( unit_updated == 1 )); then
        if ! run_systemctl_bounded 20 daemon-reload >> "$LOG_FILE" 2>&1; then
            fail "Не удалось обновить systemd для лимитов HAProxy"
            return 1
        fi
    fi
    if ! run_systemctl_bounded 5 is-enabled --quiet "$HAPROXY_BANDWIDTH_SERVICE" >> "$LOG_FILE" 2>&1; then
        if ! run_systemctl_bounded 20 enable "$HAPROXY_BANDWIDTH_SERVICE" >> "$LOG_FILE" 2>&1; then
            fail "Не удалось включить автозапуск лимитов HAProxy"
            return 1
        fi
    fi
}

ensure_haproxy_bandwidth_manager() {
    if "${SUDO[@]}" test -x "$HAPROXY_BANDWIDTH_MANAGER" 2>/dev/null &&
        "${SUDO[@]}" grep -Fqx "HAPROXY_BANDWIDTH_BUILD=\"${SCRIPT_BUILD}\"" "$HAPROXY_BANDWIDTH_MANAGER" 2>/dev/null &&
        "${SUDO[@]}" test -s "$HAPROXY_BANDWIDTH_UNIT" 2>/dev/null &&
        "${SUDO[@]}" grep -Fqx "ExecStart=${HAPROXY_BANDWIDTH_MANAGER} apply" "$HAPROXY_BANDWIDTH_UNIT" 2>/dev/null; then
        if ! run_systemctl_bounded 5 is-enabled --quiet "$HAPROXY_BANDWIDTH_SERVICE" >> "$LOG_FILE" 2>&1; then
            run_systemctl_bounded 20 enable "$HAPROXY_BANDWIDTH_SERVICE" >> "$LOG_FILE" 2>&1 || {
                fail "Не удалось включить автозапуск лимитов HAProxy"
                return 1
            }
        fi
        return 0
    fi
    must "Установка зависимостей лимита HAProxy" apt_install_with_update_if_missing iproute2 util-linux kmod || return 1
    install_haproxy_bandwidth_manager
}

require_local_haproxy_bandwidth_manager() {
    if "${SUDO[@]}" test -x "$HAPROXY_BANDWIDTH_MANAGER" 2>/dev/null; then
        return 0
    fi
    fail "Локальный менеджер лимитов HAProxy не установлен"
    warn "Автоматическая операция не скачивает компоненты. Открой меню лимитов HAProxy и установи лимит один раз."
    return 1
}

load_haproxy_bandwidth_config() {
    local output_file="$1" raw_file line_number=0 ip rate extra numeric_rate
    local -A seen=()

    : > "$output_file"
    if ! "${SUDO[@]}" test -e "$HAPROXY_BANDWIDTH_CONFIG" 2>/dev/null; then
        return 0
    fi
    raw_file="$(mktemp)"
    if ! "${SUDO[@]}" cat "$HAPROXY_BANDWIDTH_CONFIG" > "$raw_file"; then
        rm -f "$raw_file"
        fail "Не удалось прочитать ${HAPROXY_BANDWIDTH_CONFIG}"
        return 1
    fi
    while IFS=$'\t' read -r ip rate extra; do
        line_number=$(( line_number + 1 ))
        ip="${ip//$'\r'/}"
        rate="${rate//$'\r'/}"
        [[ -n "$ip" && "${ip:0:1}" != "#" ]] || continue
        if [[ -n "${extra:-}" ]] || ! validate_ipv4 "$ip" || ! validate_haproxy_bandwidth_rate "$rate"; then
            rm -f "$raw_file"
            fail "Некорректная строка ${line_number} в ${HAPROXY_BANDWIDTH_CONFIG}"
            return 1
        fi
        numeric_rate=$((10#$rate))
        if [[ -n "${seen[$ip]+x}" && "${seen[$ip]}" != "$numeric_rate" ]]; then
            rm -f "$raw_file"
            fail "Для ${ip} указано несколько разных лимитов"
            return 1
        fi
        seen[$ip]="$numeric_rate"
    done < "$raw_file"
    rm -f "$raw_file"

    for ip in "${!seen[@]}"; do
        printf '%s\t%s\n' "$ip" "${seen[$ip]}"
    done | sort -t $'\t' -k1,1V > "$output_file"
}

list_haproxy_input_ips() {
    local default_ip
    default_ip="$(haproxy_default_source_ip)"
    ip -4 -o address show scope global 2>/dev/null | awk -v default_ip="$default_ip" '
        {
            interface = $2
            sub(/@.*/, "", interface)
            split($4, cidr, "/")
            if (cidr[1] != "") {
                priority = (cidr[1] == default_ip ? 0 : 1)
                print priority "\t" cidr[1] "\t" interface
            }
        }
    ' | sort -t $'\t' -k1,1n -k3,3V -k2,2V | awk -F '\t' '!seen[$2]++ { print $2 "\t" $3 }'
}

haproxy_input_ip_available() {
    local wanted="$1"
    list_haproxy_input_ips |
        awk -F '\t' -v wanted="$wanted" '$1 == wanted { found = 1 } END { exit found ? 0 : 1 }'
}

haproxy_route_ip_for_source() {
    local source_ip actual_ip

    source_ip="$(canonicalize_haproxy_runtime_source_ip "${1:-default}" 2>/dev/null || true)"
    [[ -n "$source_ip" ]] || return 1
    if [[ "$source_ip" == "default" ]]; then
        actual_ip="$(haproxy_default_source_ip)"
    else
        actual_ip="$source_ip"
    fi
    validate_ipv4 "$actual_ip" || return 1
    haproxy_input_ip_available "$actual_ip" || return 1
    ip -4 route get 1.1.1.1 from "$actual_ip" >/dev/null 2>&1 || return 1
    printf '%s\n' "$actual_ip"
}

haproxy_default_listen_ip_for_source() {
    haproxy_route_ip_for_source "${1:-default}"
}

select_haproxy_route_source_ip() {
    local routes_file="${1:-}" current_source="${2:-}" current_ip="" default_ip
    local row source_ip interface kind choice index used_count marker
    local -a rows=()

    mapfile -t rows < <(list_test_source_ipv4s)
    (( ${#rows[@]} > 0 )) || {
        fail "Не найдено IPv4 с рабочим source-route"
        return 1
    }
    default_ip="$(haproxy_default_source_ip)"
    if [[ -n "$current_source" ]]; then
        current_ip="$(haproxy_route_ip_for_source "$current_source" 2>/dev/null || true)"
    fi

    printf 'Выберите IP HAProxy (вход и выход будут одинаковыми):\n' >&2
    for index in "${!rows[@]}"; do
        IFS=$'\t' read -r source_ip interface kind <<< "${rows[$index]}"
        used_count=0
        if [[ -n "$routes_file" && -s "$routes_file" ]]; then
            used_count="$(awk -F '\t' -v wanted="$source_ip" -v default_ip="$default_ip" '
                {
                    source = ($4 == "" || $4 == "default" ? default_ip : $4)
                    if (source == wanted) count++
                }
                END { print count + 0 }
            ' "$routes_file")"
        fi
        marker=""
        [[ "$source_ip" == "$current_ip" ]] && marker=" | текущий"
        printf ' %d) %s | %s | %s | маршрутов: %s%s\n' \
            "$(( index + 1 ))" "$source_ip" "$interface" "$kind" "$used_count" "$marker" >&2
    done

    while true; do
        printf '> ' >&2
        read -r choice || return 1
        if [[ "$choice" =~ ^[0-9]+$ ]]; then
            choice=$((10#$choice))
            if (( choice >= 1 && choice <= ${#rows[@]} )); then
                IFS=$'\t' read -r source_ip interface kind <<< "${rows[$(( choice - 1 ))]}"
                canonicalize_haproxy_runtime_source_ip "$source_ip"
                return
            fi
        fi
        fail "Неверный выбор"
    done
}

haproxy_bandwidth_current_rate() {
    local wanted="$1"
    "${SUDO[@]}" awk -F '\t' -v wanted="$wanted" '$1 == wanted { print $2; exit }' \
        "$HAPROXY_BANDWIDTH_CONFIG" 2>/dev/null || true
}

print_haproxy_bandwidth_limits() {
    local limits_file ip rate
    limits_file="$(mktemp)"
    if ! load_haproxy_bandwidth_config "$limits_file"; then
        rm -f "$limits_file"
        return 1
    fi
    echo -e "${BOLD}${PURPLE}[ ЛИМИТ СКОРОСТИ ПО ВХОДНОМУ IP ]${NC}"
    if [[ ! -s "$limits_file" ]]; then
        echo "Не настроен. Все входные IP без ограничения скорости."
    else
        while IFS=$'\t' read -r ip rate; do
            printf '%-15s %s Mbit/s RX + %s Mbit/s TX\n' "$ip" "$rate" "$rate"
        done < "$limits_file"
    fi
    echo "RX и TX ограничиваются отдельно. Лимит затрагивает только TCP listener-портов HAProxy."
    rm -f "$limits_file"
}

select_haproxy_input_ip() {
    local choice ip interface rate index
    local -a entries=()
    mapfile -t entries < <(list_haproxy_input_ips)
    if (( ${#entries[@]} == 0 )); then
        fail "На машине не найдено локальных IPv4"
        return 1
    fi
    if (( ${#entries[@]} == 1 )); then
        IFS=$'\t' read -r ip interface <<< "${entries[0]}"
        printf 'Доступен один входной IP: %s (%s)\n' "$ip" "$interface" >&2
        printf '%s\n' "$ip"
        return 0
    fi

    printf 'Выберите входной IP HAProxy:\n' >&2
    for index in "${!entries[@]}"; do
        IFS=$'\t' read -r ip interface <<< "${entries[$index]}"
        rate="$(haproxy_bandwidth_current_rate "$ip")"
        printf ' %d) %s (%s)%s\n' "$(( index + 1 ))" "$ip" "$interface" "${rate:+ — сейчас ${rate} Mbit/s на направление}" >&2
    done
    printf ' 0) Назад\n' >&2
    while true; do
        printf '> ' >&2
        read -r choice
        [[ "$choice" == "0" ]] && return 1
        if [[ "$choice" =~ ^[0-9]+$ ]]; then
            choice=$((10#$choice))
            if (( choice >= 1 && choice <= ${#entries[@]} )); then
                IFS=$'\t' read -r ip interface <<< "${entries[$(( choice - 1 ))]}"
                printf '%s\n' "$ip"
                return 0
            fi
        fi
        fail "Неверный выбор"
    done
}

select_configured_haproxy_bandwidth_ip() {
    local limits_file choice ip rate index
    local -a entries=()
    limits_file="$(mktemp)"
    if ! load_haproxy_bandwidth_config "$limits_file"; then
        rm -f "$limits_file"
        return 1
    fi
    mapfile -t entries < "$limits_file"
    rm -f "$limits_file"
    if (( ${#entries[@]} == 0 )); then
        warn "Ограниченных входных IP нет"
        return 1
    fi
    printf 'Выберите лимит для удаления:\n' >&2
    for index in "${!entries[@]}"; do
        IFS=$'\t' read -r ip rate <<< "${entries[$index]}"
        printf ' %d) %s — %s Mbit/s RX + %s Mbit/s TX\n' \
            "$(( index + 1 ))" "$ip" "$rate" "$rate" >&2
    done
    printf ' 0) Назад\n' >&2
    while true; do
        printf '> ' >&2
        read -r choice
        [[ "$choice" == "0" ]] && return 1
        if [[ "$choice" =~ ^[0-9]+$ ]]; then
            choice=$((10#$choice))
            if (( choice >= 1 && choice <= ${#entries[@]} )); then
                IFS=$'\t' read -r ip rate <<< "${entries[$(( choice - 1 ))]}"
                printf '%s\n' "$ip"
                return 0
            fi
        fi
        fail "Неверный выбор"
    done
}

reapply_haproxy_bandwidth_limits() {
    local timeout_sec="${KTO_HAPROXY_BANDWIDTH_APPLY_TIMEOUT_SEC:-45}"

    [[ "$timeout_sec" =~ ^[0-9]+$ ]] || timeout_sec=45
    timeout_sec=$((10#$timeout_sec))
    (( timeout_sec >= 10 && timeout_sec <= 120 )) || timeout_sec=45
    require_local_haproxy_bandwidth_manager || return 1
    stage "Применяю лимиты выбранных входных IP HAProxy"
    if ! run_bounded_command "$timeout_sec" "${SUDO[@]}" "$HAPROXY_BANDWIDTH_MANAGER" apply; then
        fail "Не удалось применить лимиты входных IP HAProxy за ${timeout_sec} секунд"
        return 1
    fi
    if run_systemctl_bounded 2 is-failed --quiet "$HAPROXY_BANDWIDTH_SERVICE" >> "$LOG_FILE" 2>&1; then
        run_systemctl_bounded 3 reset-failed "$HAPROXY_BANDWIDTH_SERVICE" >> "$LOG_FILE" 2>&1 || true
    fi
}

commit_haproxy_bandwidth_config() {
    local previous_file="$1" next_file="$2" had_config="$3" restored=1
    if ! write_root_file_mode 0600 "$HAPROXY_BANDWIDTH_CONFIG" < "$next_file"; then
        fail "Не удалось сохранить ${HAPROXY_BANDWIDTH_CONFIG}"
        return 1
    fi
    if reapply_haproxy_bandwidth_limits; then
        return 0
    fi

    warn "Возвращаю предыдущие лимиты."
    if (( had_config == 1 )); then
        write_root_file_mode 0600 "$HAPROXY_BANDWIDTH_CONFIG" < "$previous_file" || restored=0
    else
        "${SUDO[@]}" rm -f "$HAPROXY_BANDWIDTH_CONFIG" >> "$LOG_FILE" 2>&1 || restored=0
    fi
    if (( restored == 0 )); then
        "${SUDO[@]}" "$HAPROXY_BANDWIDTH_MANAGER" clear || true
        run_systemctl_bounded 20 disable "$HAPROXY_BANDWIDTH_SERVICE" >> "$LOG_FILE" 2>&1 || true
        fail "Не удалось вернуть файл лимитов. Kernel-лимиты очищены, автозапуск отключён."
        return 1
    fi
    if ! "${SUDO[@]}" "$HAPROXY_BANDWIDTH_MANAGER" apply; then
        warn "Предыдущие kernel-фильтры тоже не восстановились; трафик оставлен без лимита."
    else
        ok "Предыдущие лимиты восстановлены"
    fi
    return 1
}

set_haproxy_input_bandwidth_limit() {
    local input_ip="$1" rate="$2" previous_file next_file had_config=0
    if ! validate_ipv4 "$input_ip" || ! haproxy_input_ip_available "$input_ip"; then
        fail "Входной IP ${input_ip:-пусто} не найден на локальных интерфейсах"
        return 1
    fi
    if ! validate_haproxy_bandwidth_rate "$rate"; then
        fail "Некорректный лимит. Допустимо: 1-100000 Mbit/s"
        return 1
    fi
    rate=$((10#$rate))
    if ! "${SUDO[@]}" test -s "$HAPROXY_CONFIG_FILE" 2>/dev/null; then
        fail "HAProxy ещё не настроен"
        return 1
    fi
    ensure_haproxy_bandwidth_manager || return 1

    previous_file="$(mktemp)"
    next_file="$(mktemp)"
    "${SUDO[@]}" test -e "$HAPROXY_BANDWIDTH_CONFIG" 2>/dev/null && had_config=1
    if ! load_haproxy_bandwidth_config "$previous_file"; then
        rm -f "$previous_file" "$next_file"
        return 1
    fi
    awk -F '\t' -v wanted="$input_ip" '$1 != wanted { print }' "$previous_file" > "$next_file"
    printf '%s\t%s\n' "$input_ip" "$rate" >> "$next_file"
    sort -t $'\t' -k1,1V -o "$next_file" "$next_file"

    if commit_haproxy_bandwidth_config "$previous_file" "$next_file" "$had_config"; then
        rm -f "$previous_file" "$next_file"
        ok "${input_ip}: HAProxy ограничен до ${rate} Mbit/s отдельно на RX и TX"
        ok "Другие IP и не-HAProxy трафик не ограничены"
        return 0
    fi
    rm -f "$previous_file" "$next_file"
    return 1
}

remove_haproxy_input_bandwidth_limit() {
    local input_ip="$1" manager_mode="${2:-latest}" previous_file next_file had_config=0
    validate_ipv4 "$input_ip" || {
        fail "Некорректный IPv4: ${input_ip:-пусто}"
        return 1
    }
    if [[ "$manager_mode" == "local" ]]; then
        require_local_haproxy_bandwidth_manager || return 1
    else
        ensure_haproxy_bandwidth_manager || return 1
    fi
    previous_file="$(mktemp)"
    next_file="$(mktemp)"
    "${SUDO[@]}" test -e "$HAPROXY_BANDWIDTH_CONFIG" 2>/dev/null && had_config=1
    if ! load_haproxy_bandwidth_config "$previous_file"; then
        rm -f "$previous_file" "$next_file"
        return 1
    fi
    if ! awk -F '\t' -v wanted="$input_ip" '$1 == wanted { found = 1 } END { exit found ? 0 : 1 }' "$previous_file"; then
        rm -f "$previous_file" "$next_file"
        warn "Для ${input_ip} лимит уже отсутствует"
        return 0
    fi
    awk -F '\t' -v wanted="$input_ip" '$1 != wanted { print }' "$previous_file" > "$next_file"
    if commit_haproxy_bandwidth_config "$previous_file" "$next_file" "$had_config"; then
        rm -f "$previous_file" "$next_file"
        ok "${input_ip}: лимит HAProxy удалён"
        return 0
    fi
    rm -f "$previous_file" "$next_file"
    return 1
}

set_haproxy_input_bandwidth_limit_interactive() {
    local input_ip current_rate rate
    input_ip="$(select_haproxy_input_ip)" || return 1
    current_rate="$(haproxy_bandwidth_current_rate "$input_ip")"
    rate="$(ask_int "Лимит для ${input_ip} на каждое направление, Mbit/s" "${current_rate:-2000}" 1 100000)"
    set_haproxy_input_bandwidth_limit "$input_ip" "$rate"
}

remove_haproxy_input_bandwidth_limit_interactive() {
    local input_ip
    input_ip="$(select_configured_haproxy_bandwidth_ip)" || return 1
    remove_haproxy_input_bandwidth_limit "$input_ip"
}

show_haproxy_bandwidth_status() {
    ensure_haproxy_bandwidth_manager || return 1
    "${SUDO[@]}" "$HAPROXY_BANDWIDTH_MANAGER" status
    if run_systemctl_bounded 5 is-enabled --quiet "$HAPROXY_BANDWIDTH_SERVICE" >/dev/null 2>&1; then
        printf 'Автозапуск: enabled\n'
    else
        printf 'Автозапуск: disabled\n'
    fi
}

clear_all_haproxy_bandwidth_limits() {
    if ! "${SUDO[@]}" test -x "$HAPROXY_BANDWIDTH_MANAGER" 2>/dev/null; then
        if "${SUDO[@]}" test -e "$HAPROXY_BANDWIDTH_CONFIG" 2>/dev/null; then
            fail "Менеджер лимитов отсутствует; config оставлен без изменений"
            return 1
        fi
        ok "Лимиты скорости уже отсутствуют"
        return 0
    fi
    stage "Снимаю все kernel-лимиты HAProxy"
    if ! run_bounded_command 20 "${SUDO[@]}" "$HAPROXY_BANDWIDTH_MANAGER" clear; then
        fail "Не удалось очистить kernel-фильтры HAProxy"
        return 1
    fi
    "${SUDO[@]}" rm -f "$HAPROXY_BANDWIDTH_CONFIG" >> "$LOG_FILE" 2>&1 || {
        fail "Kernel-фильтры сняты, но ${HAPROXY_BANDWIDTH_CONFIG} не удалён"
        return 1
    }
    run_systemctl_bounded 20 disable "$HAPROXY_BANDWIDTH_SERVICE" >> "$LOG_FILE" 2>&1 || true
    ok "Все лимиты скорости HAProxy сняты"
}

clear_all_haproxy_bandwidth_limits_cli() {
    header
    require_haproxy_mode
    need_root
    clear_all_haproxy_bandwidth_limits
}

haproxy_bandwidth_menu() {
    local header_text="" cursor=0

    while true; do
        if ! header_text="$(print_haproxy_bandwidth_limits)"; then
            return 1
        fi
        header_text+=$'\n'

        MENU_LABELS=(
            "Добавить или изменить лимит"
            "Убрать лимит с IP"
            "Переприменить лимиты"
            "Подробный статус и счётчики"
            "Снять все лимиты скорости"
        )
        MENU_ACTIONS=("set" "remove" "reapply" "status" "clear")
        menu_select "ОГРАНИЧЕНИЕ СКОРОСТИ HAPROXY" "Назад" "$header_text" "$cursor"
        cursor="$MENU_SELECTED_INDEX"

        case "$MENU_SELECTED_ACTION" in
            set) set_haproxy_input_bandwidth_limit_interactive || true; menu_pause ;;
            remove) remove_haproxy_input_bandwidth_limit_interactive || true; menu_pause ;;
            reapply) ensure_haproxy_bandwidth_manager && reapply_haproxy_bandwidth_limits || true; menu_pause ;;
            status) show_haproxy_bandwidth_status || true; menu_pause ;;
            clear) clear_all_haproxy_bandwidth_limits || true; menu_pause ;;
            __back__|__eof__) return 0 ;;
            *)
                fail "Неверный выбор"
                if ! menu_is_interactive; then
                    return 1
                fi
                ;;
        esac
    done
}

set_haproxy_input_bandwidth_limit_cli() {
    header
    require_haproxy_mode
    need_root
    if (( $# != 2 )); then
        fail "Использование: haproxy-limit INPUT_IP MBIT_PER_DIRECTION"
        return 1
    fi
    set_haproxy_input_bandwidth_limit "$1" "$2"
}

remove_haproxy_input_bandwidth_limit_cli() {
    header
    require_haproxy_mode
    need_root
    if (( $# != 1 )); then
        fail "Использование: haproxy-limit-off INPUT_IP"
        return 1
    fi
    remove_haproxy_input_bandwidth_limit "$1"
}

show_haproxy_bandwidth_status_cli() {
    header
    require_haproxy_mode
    need_root
    show_haproxy_bandwidth_status
}

apply_haproxy_bandwidth_limits_cli() {
    header
    require_haproxy_mode
    need_root
    ensure_haproxy_bandwidth_manager || return 1
    reapply_haproxy_bandwidth_limits
}

sync_haproxy_firewall() {
    local routes_file="${1:-}" previous_routes_file="${2:-}"
    local ssh_port port generated_routes="" current_ports_file previous_known=0 failed=0
    local -A checked_previous_ports=()
    command_exists ufw || return 0
    ufw_active || return 0

    local haproxy_routes_unparsed=0
    if [[ -z "$routes_file" || ! -s "$routes_file" ]]; then
        generated_routes="$(mktemp)"
        extract_haproxy_routes > "$generated_routes" || true
        routes_file="$generated_routes"
        if "${SUDO[@]}" test -s "$HAPROXY_CONFIG_FILE" 2>/dev/null && [[ ! -s "$routes_file" ]]; then
            haproxy_routes_unparsed=1
            warn "HAProxy config ${HAPROXY_CONFIG_FILE} не распознан; существующие UFW-порты оставлены без удаления."
        fi
    fi
    current_ports_file="$(mktemp)"
    haproxy_listener_ports "$routes_file" > "$current_ports_file" || true
    [[ -n "$previous_routes_file" && -s "$previous_routes_file" ]] && previous_known=1
    if [[ "$MACHINE_MODE" == "whitelist" && "$previous_known" == "0" ]]; then
        ssh_port="$(detect_ssh_port)"
        apply_whitelist_ssh_rules "$ssh_port"
    fi
    repair_haproxy_firewall_rules "$routes_file" || failed=$(( failed + 1 ))

    if (( haproxy_routes_unparsed == 0 )) && [[ -n "$previous_routes_file" && -s "$previous_routes_file" ]]; then
        while IFS=$'\t' read -r port _target _sni _source _maxconn _listen _send_proxy_v2; do
            [[ "$port" =~ ^[0-9]+$ ]] || continue
            [[ -z "${checked_previous_ports[$port]+x}" ]] || continue
            checked_previous_ports[$port]=1
            if ! grep -Fqx "$port" "$current_ports_file"; then
                if [[ "$MACHINE_MODE" == "node" && ( "$port" == "443" || "$port" == "$NODE_PORT" ) ]]; then
                    continue
                fi
                cmd "${SUDO[@]}" ufw --force delete allow "${port}/tcp" || true
            fi
        done < "$previous_routes_file"
    fi

    if [[ "$MACHINE_MODE" == "whitelist" && "$previous_known" == "0" ]]; then
        cmd "${SUDO[@]}" ufw --force delete allow 443/udp || true
        if (( haproxy_routes_unparsed == 0 )) && ! grep -Fqx "$NODE_PORT" "$current_ports_file"; then
            cmd "${SUDO[@]}" ufw --force delete allow "${NODE_PORT}/tcp" || true
        fi
    fi
    ensure_haproxy_firewall_guard || failed=$(( failed + 1 ))
    rm -f "$current_ports_file"
    [[ -z "$generated_routes" ]] || rm -f "$generated_routes"
    (( failed == 0 ))
}

configure_haproxy_backend() {
    header
    require_haproxy_mode
    need_root
    local backend_target allowed_sni source_ip listen_ip send_proxy_v2 routes_file previous_routes_file base_port
    base_port="$(haproxy_base_port)"
    source_ip="$(select_haproxy_route_source_ip)" || return 1
    listen_ip="$(haproxy_route_ip_for_source "$source_ip")" || return 1
    if haproxy_tcp_port_listening "$base_port" "$listen_ip"; then
        fail "TCP listener ${listen_ip}:${base_port} уже занят. HAProxy config не изменён."
        if [[ "$MACHINE_MODE" == "node" ]]; then
            warn "Проверь, не использует ли Xray/gRPC адрес ${listen_ip}:${base_port}, и освободи его перед установкой HAProxy."
        fi
        return 1
    fi
    backend_target="$(ask_haproxy_target "Введите backend IP/домен[:порт]")"
    allowed_sni="$(ask_haproxy_sni_list "Введите разрешенный SNI")"
    send_proxy_v2="$(ask_haproxy_send_proxy_v2 0)"

    routes_file="$(mktemp)"
    previous_routes_file="$(mktemp)"
    extract_haproxy_routes > "$previous_routes_file"
    print_haproxy_route "$base_port" "$backend_target" "$allowed_sni" "$source_ip" \
        "$HAPROXY_BACKEND_MAXCONN" "$listen_ip" "$send_proxy_v2" > "$routes_file"

    if apply_haproxy_routes_config "$routes_file"; then
        sync_haproxy_firewall "$routes_file" "$previous_routes_file"
        ensure_haproxy_guard || warn "HAProxy работает, но автолечение не установилось"
        ok "HAProxy установлен: ${listen_ip}:${base_port}/tcp -> ${backend_target}"
        ok "Входной и исходящий IP: ${listen_ip}"
        ok "Разрешенный SNI: $(haproxy_sni_label "$allowed_sni")"
        ok "send-proxy-v2: $(haproxy_send_proxy_v2_label "$send_proxy_v2")"
    else
        rm -f "$routes_file" "$previous_routes_file"
        return 1
    fi
    rm -f "$routes_file" "$previous_routes_file"
}

print_haproxy_routes() {
    local routes_file="$1" port target_pool sni source_ip server_maxconn listen_ip send_proxy_v2
    local source_label target_label pool_count shown=0
    echo -e "${BOLD}${PURPLE}[ МАРШРУТЫ ]${NC}"
    while IFS=$'\t' read -r port target_pool sni source_ip server_maxconn listen_ip send_proxy_v2; do
        [[ -n "$port" ]] || continue
        shown=$(( shown + 1 ))
        listen_ip="$(haproxy_route_listen_ip "$listen_ip")"
        source_label="$(haproxy_source_label "${source_ip:-default}")"
        pool_count="$(haproxy_target_pool_count "$target_pool" 2>/dev/null || printf '0')"
        if (( pool_count > 1 )); then
            target_label="пул: ${pool_count} backend"
        else
            target_label="$target_pool"
        fi
        printf ' %s:%s -> %s | SNI: %s | Выход: %s | PROXY v2: %s\n' \
            "$listen_ip" "$port" "$target_label" "$(haproxy_sni_label "$sni")" "$source_label" \
            "$(haproxy_send_proxy_v2_label "${send_proxy_v2:-0}")"
    done < "$routes_file"
    if (( shown == 0 )); then
        if "${SUDO[@]}" test -e "$HAPROXY_ROUTES_DISABLED_FILE" 2>/dev/null; then
            printf ' Маршруты отключены; HAProxy остановлен. Добавление маршрута включит его снова.\n'
        else
            printf ' Маршрутов пока нет.\n'
        fi
    fi
}

check_haproxy_bindings() {
    local routes_file="$1" port _target _sni _source _maxconn listen_ip _send_proxy_v2
    local endpoint scope runtime_status total=0 ok_count=0 problem_count=0 result=0 listeners_file

    command_exists ss || {
        fail "ss не найден: проверить runtime-бинды невозможно"
        return 1
    }
    listeners_file="$(mktemp)"
    if ! haproxy_tcp_listener_endpoints > "$listeners_file"; then
        rm -f "$listeners_file"
        fail "Не удалось получить список TCP listener-ов"
        return 1
    fi

    echo -e "${BOLD}${PURPLE}[ ПРОВЕРКА БИНДОВ HAPROXY ]${NC}"
    while IFS=$'\t' read -r port _target _sni _source _maxconn listen_ip _send_proxy_v2; do
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        listen_ip="$(haproxy_route_listen_ip "$listen_ip")"
        endpoint="${listen_ip}:${port}"
        if [[ "$listen_ip" == "*" ]]; then
            scope="FULL: занимает ${port}/tcp на всех IP"
        else
            scope="ТОЧЕЧНЫЙ: только IP ${listen_ip}"
        fi

        if grep -Fqx -- "${listen_ip}"$'\t'"${port}" "$listeners_file"; then
            runtime_status="OK"
            ok_count=$(( ok_count + 1 ))
        elif [[ "$listen_ip" != "*" ]] && grep -Fqx -- "*"$'\t'"${port}" "$listeners_file"; then
            runtime_status="ОШИБКА: HAProxy реально слушает *:${port} на всех IP"
            problem_count=$(( problem_count + 1 ))
        elif awk -F '\t' -v wanted="$port" '$2 == wanted { found = 1 } END { exit found ? 0 : 1 }' "$listeners_file"; then
            runtime_status="ОШИБКА: порт слушается на другом адресе"
            problem_count=$(( problem_count + 1 ))
        else
            runtime_status="ОШИБКА: не слушается"
            problem_count=$(( problem_count + 1 ))
        fi
        total=$(( total + 1 ))
        printf ' %s — %s | Runtime: %s\n' "$endpoint" "$scope" "$runtime_status"
    done < "$routes_file"

    echo
    printf 'Проверено: %s | OK: %s | Проблем: %s\n' "$total" "$ok_count" "$problem_count"
    (( total > 0 && problem_count == 0 )) || result=1
    rm -f "$listeners_file"
    return "$result"
}

haproxy_backend_health_report() {
    awk -F ',' '
        NR == 1 && $0 ~ /^#/ {
            sub(/^#[[:space:]]*/, "", $1)
            for (i = 1; i <= NF; i++) column[$i] = i
            header = 1
            next
        }
        header == 1 {
            proxy = $(column["pxname"])
            server = $(column["svname"])
            status = $(column["status"])
            check_status = (column["check_status"] ? $(column["check_status"]) : "-")
            gsub(/\r/, "", status)
            gsub(/\r/, "", check_status)
            if (server == "BACKEND") {
                pools++
                if (status ~ /^DOWN/) pools_down++
                next
            }
            if (server == "" || server == "FRONTEND") next
            servers++
            if (status ~ /^UP/) {
                servers_up++
            } else if (status ~ /^DOWN/) {
                servers_down++
                if (detail_count < 12) {
                    detail_count++
                    details[detail_count] = proxy "/" server "\t" status "\t" check_status
                }
            } else {
                servers_other++
            }
        }
        END {
            printf "S\t%d\t%d\t%d\t%d\t%d\t%d\n", \
                pools + 0, pools_down + 0, servers + 0, servers_up + 0, \
                servers_down + 0, servers_other + 0
            for (i = 1; i <= detail_count; i++) print "D\t" details[i]
        }
    '
}

HAPROXY_DIAG_ERRORS=0
HAPROXY_DIAG_WARNINGS=0

haproxy_diagnostic_row() {
    local status="$1" name="$2" value="$3"
    case "$status" in
        fail) HAPROXY_DIAG_ERRORS=$(( HAPROXY_DIAG_ERRORS + 1 )) ;;
        warn) HAPROXY_DIAG_WARNINGS=$(( HAPROXY_DIAG_WARNINGS + 1 )) ;;
    esac
    network_test_row "$name" "$value" "$status"
}

stabilize_haproxy() {
    header
    require_haproxy_mode
    need_root
    local routes_file

    routes_file="$(mktemp)"
    extract_haproxy_routes > "$routes_file"
    if [[ ! -s "$routes_file" ]]; then
        rm -f "$routes_file"
        fail "Текущий HAProxy config не распознан; аварийный restart отменён"
        return 1
    fi
    warn "Все текущие HAProxy-сессии разорвутся один раз и переподключатся."
    if apply_haproxy_routes_config "$routes_file" 1 1; then
        rm -f "$routes_file"
        ok "HAProxy стабилизирован: старые worker-процессы удалены, маршруты сохранены"
        return 0
    fi
    rm -f "$routes_file"
    return 1
}

stabilize_haproxy_interactive() {
    local answer
    echo -ne "${YELLOW}Чисто перезапустить HAProxy и разорвать текущие сессии один раз? [y/N]:${NC} "
    read -r answer
    [[ "${answer,,}" =~ ^(y|yes|д|да)$ ]] || {
        warn "Стабилизация отменена"
        return 0
    }
    stabilize_haproxy
}

repair_haproxy_firewall_cli() {
    local ports ports_label
    header
    need_root
    ports="$(haproxy_config_listener_ports "$HAPROXY_CONFIG_FILE")"
    if [[ -z "$ports" ]]; then
        fail "В HAProxy config не найдено внешних frontend bind"
        return 1
    fi
    ensure_haproxy_firewall_guard
    repair_haproxy_firewall_rules
    ports_label="$(awk '{ printf "%s%s/tcp", separator, $1; separator=", " } END { print "" }' <<< "$ports")"
    ok "HAProxy firewall проверен: ${ports_label}"
}

diagnose_haproxy() {
    header
    require_haproxy_mode
    need_root

    local routes_file config_output config_rc=0 service_info active_state="" sub_state="" main_pid="" nofile=""
    local key value route_count missing missing_count reserved port _target _sni source_ip _maxconn listen_ip _send_proxy_v2
    local exact_inputs=0 bad_inputs=0 explicit_sources=0 bad_sources=0 default_source
    local backend_stats health_report summary_line marker pools pools_down servers servers_up servers_down servers_other
    local detail_line status_output status_summary ufw_status missing_firewall=0 result=0
    local process_info process_summary process_count=0 process_cpu="0" process_rss_kb=0 process_rss_mb=0
    local config_threads conntrack_count conntrack_max conntrack_percent capacity_summary guard_timer_state guard_nonlocal
    local -A seen_inputs=() seen_sources=() seen_ports=()

    HAPROXY_DIAG_ERRORS=0
    HAPROXY_DIAG_WARNINGS=0
    routes_file="$(mktemp)"
    extract_haproxy_routes > "$routes_file"

    echo -e "${BOLD}${PURPLE}[ ДИАГНОСТИКА HAPROXY ]${NC}"
    if [[ ! -s "$HAPROXY_CONFIG_FILE" ]]; then
        if "${SUDO[@]}" test -e "$HAPROXY_ROUTES_DISABLED_FILE" 2>/dev/null; then
            haproxy_diagnostic_row skip "config" "маршруты отключены штатно"
            if run_systemctl_bounded 5 is-active --quiet haproxy >/dev/null 2>&1; then
                haproxy_diagnostic_row warn "service" "active без config; останови HAProxy или повтори удаление маршрутов"
            else
                haproxy_diagnostic_row ok "service" "остановлен"
            fi
            rm -f "$routes_file"
            return 0
        fi
        haproxy_diagnostic_row fail "config" "${HAPROXY_CONFIG_FILE} не найден"
        rm -f "$routes_file"
        return 1
    fi

    route_count="$(haproxy_route_count "$routes_file")"
    if (( route_count > 0 )); then
        haproxy_diagnostic_row ok "маршруты" "${route_count} распознано"
    else
        haproxy_diagnostic_row fail "маршруты" "config не распознан"
    fi

    config_output="$(run_bounded_command 8 "${SUDO[@]}" haproxy -c -f "$HAPROXY_CONFIG_FILE" 2>&1)" || config_rc=$?
    if (( config_rc == 0 )); then
        haproxy_diagnostic_row ok "config check" "валиден"
    else
        haproxy_diagnostic_row fail "config check" "haproxy -c: rc=${config_rc}"
        printf '%s\n' "$config_output" | tail -n 5 | sed 's/^/   /'
    fi

    service_info="$(run_systemctl_bounded 4 show haproxy \
        -p ActiveState -p SubState -p MainPID -p LimitNOFILE 2>/dev/null || true)"
    while IFS='=' read -r key value; do
        case "$key" in
            ActiveState) active_state="$value" ;;
            SubState) sub_state="$value" ;;
            MainPID) main_pid="$value" ;;
            LimitNOFILE) nofile="$value" ;;
        esac
    done <<< "$service_info"
    if [[ "$active_state" == "active" && "$sub_state" == "running" && "$main_pid" =~ ^[1-9][0-9]*$ ]]; then
        haproxy_diagnostic_row ok "service" "active/running, PID ${main_pid}"
    else
        haproxy_diagnostic_row fail "service" "${active_state:-unknown}/${sub_state:-unknown}, PID ${main_pid:-0}"
    fi

    process_info="$(run_bounded_command 4 "${SUDO[@]}" ps -C haproxy -o pid=,ppid=,stat=,%cpu=,rss= 2>/dev/null || true)"
    process_summary="$(awk '
        NF >= 5 {
            count++
            cpu += $4
            rss += $5
        }
        END { printf "%d\t%.1f\t%d\n", count + 0, cpu + 0, rss + 0 }
    ' <<< "$process_info")"
    IFS=$'\t' read -r process_count process_cpu process_rss_kb <<< "$process_summary"
    process_rss_mb=$(( process_rss_kb / 1024 ))
    if (( process_count > 2 )); then
        haproxy_diagnostic_row warn "процессы" "${process_count}, включая старые worker; CPU ${process_cpu}%, RAM ${process_rss_mb} MB"
    elif (( process_count > 0 )); then
        haproxy_diagnostic_row ok "процессы" "${process_count}; CPU ${process_cpu}%, RAM ${process_rss_mb} MB"
    else
        haproxy_diagnostic_row fail "процессы" "не найдены"
    fi

    missing="$(haproxy_missing_listener_ports "$routes_file")"
    missing_count="$(awk 'NF { count++ } END { print count + 0 }' <<< "$missing")"
    if (( route_count > 0 && missing_count == 0 )); then
        haproxy_diagnostic_row ok "listener-ы" "${route_count}/${route_count} слушаются"
    else
        haproxy_diagnostic_row fail "listener-ы" "$(( route_count - missing_count ))/${route_count}; нет: ${missing//$'\n'/, }"
    fi

    default_source="$(haproxy_default_source_ip)"
    while IFS=$'\t' read -r port _target _sni source_ip _maxconn listen_ip _send_proxy_v2; do
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        listen_ip="$(haproxy_route_listen_ip "$listen_ip")"
        if [[ "$listen_ip" != "*" && -z "${seen_inputs[$listen_ip]+x}" ]]; then
            seen_inputs[$listen_ip]=1
            exact_inputs=$(( exact_inputs + 1 ))
            haproxy_input_ip_available "$listen_ip" || bad_inputs=$(( bad_inputs + 1 ))
        fi
        source_ip="$(normalize_haproxy_source_ip "${source_ip:-default}" 2>/dev/null || true)"
        if [[ "$source_ip" != "default" && -n "$source_ip" && -z "${seen_sources[$source_ip]+x}" ]]; then
            seen_sources[$source_ip]=1
            explicit_sources=$(( explicit_sources + 1 ))
            if ! haproxy_input_ip_available "$source_ip" ||
                ! ip -4 route get 1.1.1.1 from "$source_ip" >/dev/null 2>&1; then
                bad_sources=$(( bad_sources + 1 ))
            fi
        fi
        seen_ports[$port]=1
    done < "$routes_file"
    while IFS= read -r port; do
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        seen_ports[$port]=1
    done < <(haproxy_config_listener_ports "$HAPROXY_CONFIG_FILE")
    if (( bad_inputs == 0 )); then
        haproxy_diagnostic_row ok "входные IP" "${exact_inputs} точечных, wildcard поддерживается"
    else
        haproxy_diagnostic_row fail "входные IP" "не найдены: ${bad_inputs}/${exact_inputs}"
    fi
    if validate_ipv4 "$default_source" && (( bad_sources == 0 )); then
        haproxy_diagnostic_row ok "source routes" "default ${default_source}, дополнительных ${explicit_sources}"
    else
        haproxy_diagnostic_row fail "source routes" "default ${default_source:-нет}, ошибок ${bad_sources}/${explicit_sources}"
    fi

    reserved="$(sysctl -n net.ipv4.ip_local_reserved_ports 2>/dev/null || true)"
    for port in "${!seen_ports[@]}"; do
        reserved_port_list_contains "$reserved" "$port" || missing_firewall=$(( missing_firewall + 1 ))
    done
    if (( missing_firewall == 0 )); then
        haproxy_diagnostic_row ok "reserved ports" "все HAProxy-порты исключены из ephemeral"
    else
        haproxy_diagnostic_row warn "reserved ports" "не зарезервировано: ${missing_firewall}"
    fi

    if command_exists socat && [[ -S /run/haproxy/admin.sock ]]; then
        backend_stats="$(printf 'show stat\n' | run_bounded_command 5 "${SUDO[@]}" \
            socat -t 3 - UNIX-CONNECT:/run/haproxy/admin.sock 2>/dev/null || true)"
        health_report="$(haproxy_backend_health_report <<< "$backend_stats")"
        summary_line="$(grep -m1 $'^S\t' <<< "$health_report" || true)"
        IFS=$'\t' read -r marker pools pools_down servers servers_up servers_down servers_other <<< "$summary_line"
        pools="${pools:-0}"; pools_down="${pools_down:-0}"; servers="${servers:-0}"
        servers_up="${servers_up:-0}"; servers_down="${servers_down:-0}"; servers_other="${servers_other:-0}"
        if (( pools_down > 0 )); then
            haproxy_diagnostic_row fail "backend-ы" "пулов DOWN ${pools_down}/${pools}; серверов UP ${servers_up}/${servers}"
        elif (( servers_down > 0 || servers_other > 0 )); then
            haproxy_diagnostic_row warn "backend-ы" "UP ${servers_up}/${servers}, DOWN ${servers_down}, прочих ${servers_other}"
        elif (( servers > 0 )); then
            haproxy_diagnostic_row ok "backend-ы" "UP ${servers_up}/${servers}, пулов ${pools}"
        else
            haproxy_diagnostic_row warn "backend-ы" "stats socket не вернул серверы"
        fi
        while IFS=$'\t' read -r marker detail_line value status_summary; do
            [[ "$marker" == "D" ]] || continue
            printf '   DOWN %-28s %s | %s\n' "$detail_line" "$value" "$status_summary"
        done <<< "$health_report"
    else
        haproxy_diagnostic_row warn "backend-ы" "stats socket недоступен"
    fi

    if command_exists ufw; then
        ufw_status="$(run_bounded_command 5 "${SUDO[@]}" ufw status 2>/dev/null || true)"
        if grep -q 'Status: active' <<< "$ufw_status"; then
            missing_firewall=0
            for port in "${!seen_ports[@]}"; do
                ufw_status_rule_open_to_any "${port}/tcp" <<< "$ufw_status" ||
                    missing_firewall=$(( missing_firewall + 1 ))
            done
            if (( missing_firewall == 0 )); then
                haproxy_diagnostic_row ok "firewall" "UFW active, все порты разрешены"
            else
                haproxy_diagnostic_row fail "firewall" "нет ALLOW для ${missing_firewall} HAProxy-портов"
            fi
        else
            haproxy_diagnostic_row warn "firewall" "UFW выключен"
        fi
    else
        haproxy_diagnostic_row skip "firewall" "UFW не установлен"
    fi

    if "${SUDO[@]}" test -e "$HAPROXY_GUARD_DISABLED_FILE" 2>/dev/null; then
        haproxy_diagnostic_row skip "автолечение" "отключено вручную"
    elif "${SUDO[@]}" test -x "$HAPROXY_GUARD_MANAGER" 2>/dev/null; then
        guard_timer_state="$(run_systemctl_bounded 5 is-active "$HAPROXY_GUARD_TIMER" 2>/dev/null || true)"
        guard_nonlocal="$(sysctl -n net.ipv4.ip_nonlocal_bind 2>/dev/null || true)"
        if [[ "$guard_timer_state" == "active" && "$guard_nonlocal" == "1" ]]; then
            haproxy_diagnostic_row ok "автолечение" "timer active, non-local bind включён"
        else
            haproxy_diagnostic_row warn "автолечение" "timer=${guard_timer_state:-inactive}, non-local bind=${guard_nonlocal:-?}"
        fi
    else
        haproxy_diagnostic_row warn "автолечение" "не установлено"
    fi

    if "${SUDO[@]}" test -s "$HAPROXY_BANDWIDTH_CONFIG" 2>/dev/null; then
        if "${SUDO[@]}" test -x "$HAPROXY_BANDWIDTH_MANAGER" 2>/dev/null; then
            status_output="$(run_bounded_command 12 "${SUDO[@]}" "$HAPROXY_BANDWIDTH_MANAGER" status 2>&1 || true)"
            status_summary="$(awk '
                /^(Фильтров:|Итог:)/ {
                    if (summary != "") summary = summary " | "
                    summary = summary $0
                }
                END { print summary }
            ' <<< "$status_output")"
            if grep -Fq 'Итог: РАБОТАЕТ' <<< "$status_output"; then
                haproxy_diagnostic_row ok "лимиты скорости" "${status_summary:-работают}"
            else
                haproxy_diagnostic_row fail "лимиты скорости" "${status_summary:-ошибка проверки}"
            fi
        else
            haproxy_diagnostic_row fail "лимиты скорости" "manager не установлен"
        fi
    else
        haproxy_diagnostic_row skip "лимиты скорости" "не настроены"
    fi

    value="$(awk '$1 == "maxconn" { print $2; exit }' "$HAPROXY_CONFIG_FILE")"
    config_threads="$(awk '$1 == "nbthread" { print $2; exit }' "$HAPROXY_CONFIG_FILE")"
    conntrack_count="$(sysctl -n net.netfilter.nf_conntrack_count 2>/dev/null || true)"
    conntrack_max="$(sysctl -n net.netfilter.nf_conntrack_max 2>/dev/null || true)"
    capacity_summary="maxconn=${value:-unknown}, nofile=${nofile:-unknown}, threads=${config_threads:-unknown}"
    if [[ "$conntrack_count" =~ ^[0-9]+$ && "$conntrack_max" =~ ^[1-9][0-9]*$ ]]; then
        conntrack_percent=$(( conntrack_count * 100 / conntrack_max ))
        capacity_summary+=", conntrack=${conntrack_count}/${conntrack_max} (${conntrack_percent}%)"
    else
        conntrack_percent=0
    fi
    if [[ "$value" =~ ^[1-9][0-9]*$ && "$nofile" =~ ^[1-9][0-9]*$ ]]; then
        if (( conntrack_percent >= 75 )); then
            haproxy_diagnostic_row warn "capacity" "$capacity_summary"
        else
            haproxy_diagnostic_row ok "capacity" "$capacity_summary"
        fi
    else
        haproxy_diagnostic_row warn "capacity" "$capacity_summary"
    fi
    echo
    if (( HAPROXY_DIAG_ERRORS > 0 )); then
        printf '%bИтог: ОШИБКА%b | ошибок: %s | предупреждений: %s\n' \
            "$RED" "$NC" "$HAPROXY_DIAG_ERRORS" "$HAPROXY_DIAG_WARNINGS"
        result=1
    elif (( HAPROXY_DIAG_WARNINGS > 0 )); then
        printf '%bИтог: РАБОТАЕТ С ПРЕДУПРЕЖДЕНИЯМИ%b | предупреждений: %s\n' \
            "$YELLOW" "$NC" "$HAPROXY_DIAG_WARNINGS"
    else
        printf '%bИтог: РАБОТАЕТ%b\n' "$GREEN" "$NC"
    fi
    rm -f "$routes_file"
    return "$result"
}

select_haproxy_route() {
    local routes_file="$1" mode="${2:-all}" choice index=0 route_index=0
    local port target_pool sni source_ip server_maxconn listen_ip send_proxy_v2 source_label target_label pool_count
    local -a route_keys=()

    printf '%s\n' "Выберите HAProxy-маршрут:" >&2
    while IFS=$'\t' read -r port target_pool sni source_ip server_maxconn listen_ip send_proxy_v2; do
        [[ -n "$port" ]] || continue
        route_index=$(( route_index + 1 ))
        if [[ "$mode" == "extra" && "$route_index" == 1 ]]; then
            continue
        fi
        listen_ip="$(haproxy_route_listen_ip "$listen_ip")"
        route_keys+=("${port}"$'\t'"${listen_ip}")
        index=$(( index + 1 ))
        source_label="$(haproxy_source_label "${source_ip:-default}")"
        pool_count="$(haproxy_target_pool_count "$target_pool" 2>/dev/null || printf '0')"
        if (( pool_count > 1 )); then
            target_label="пул ${pool_count} backend"
        else
            target_label="$target_pool"
        fi
        printf ' %d) %s:%s/tcp -> %s | выход %s | %s\n' \
            "$index" "$listen_ip" "$port" "$target_label" "$source_label" "$sni" >&2
    done < "$routes_file"

    if (( ${#route_keys[@]} == 0 )); then
        fail "Дополнительных HAProxy-маршрутов нет"
        return 1
    fi

    while true; do
        printf '> ' >&2
        read -r choice
        if [[ "$choice" =~ ^[0-9]+$ ]]; then
            choice=$(( 10#$choice ))
            if (( choice >= 1 && choice <= ${#route_keys[@]} )); then
                printf '%s\n' "${route_keys[$((choice - 1))]}"
                return 0
            fi
        fi
        fail "Неверный выбор"
    done
}

select_haproxy_route_for_delete() {
    local routes_file="$1" choice index selected_ip ip display_ip ports route_count
    local port target_pool sni source_ip server_maxconn listen_ip send_proxy_v2 source_label target_label pool_count
    local -a input_ips=() route_rows=()

    mapfile -t input_ips < <(
        awk -F '\t' 'NF >= 3 { print ($6 == "" ? "*" : $6) }' "$routes_file" |
            LC_ALL=C sort -uV
    )
    if (( ${#input_ips[@]} == 0 )); then
        fail "HAProxy-маршруты не найдены"
        return 1
    fi

    printf '%s\n' "Выберите входной IP маршрута:" >&2
    for index in "${!input_ips[@]}"; do
        ip="${input_ips[$index]}"
        display_ip="$ip"
        [[ "$ip" == "*" ]] && display_ip="* (все локальные IP)"
        ports="$(awk -F '\t' -v wanted="$ip" '
            {
                listen_ip = ($6 == "" ? "*" : $6)
                if (listen_ip == wanted && $1 ~ /^[0-9]+$/) print $1
            }
        ' "$routes_file" | sort -n -u | paste -sd ',' -)"
        ports="${ports//,/, }"
        route_count="$(awk -F '\t' -v wanted="$ip" '
            {
                listen_ip = ($6 == "" ? "*" : $6)
                if (listen_ip == wanted) count++
            }
            END { print count + 0 }
        ' "$routes_file")"
        printf ' %d) %s | портов: %s | маршрутов: %s\n' \
            "$(( index + 1 ))" "$display_ip" "${ports:-нет}" "$route_count" >&2
    done
    printf ' 0) Назад\n' >&2

    while true; do
        printf '> ' >&2
        read -r choice
        if [[ "$choice" == "0" ]]; then
            warn "Удаление отменено"
            return 1
        fi
        if [[ "$choice" =~ ^[0-9]+$ ]]; then
            choice=$((10#$choice))
            if (( choice >= 1 && choice <= ${#input_ips[@]} )); then
                selected_ip="${input_ips[$(( choice - 1 ))]}"
                break
            fi
        fi
        fail "Неверный выбор"
    done

    mapfile -t route_rows < <(awk -F '\t' -v wanted="$selected_ip" '
        {
            listen_ip = ($6 == "" ? "*" : $6)
            if (listen_ip == wanted) print
        }
    ' "$routes_file" | sort -s -t $'\t' -k1,1n)
    if (( ${#route_rows[@]} == 0 )); then
        fail "Маршруты для ${selected_ip} больше не найдены"
        return 1
    fi

    display_ip="$selected_ip"
    [[ "$selected_ip" == "*" ]] && display_ip="* (все локальные IP)"
    if (( ${#route_rows[@]} == 1 )); then
        IFS=$'\t' read -r port target_pool sni source_ip server_maxconn listen_ip send_proxy_v2 <<< "${route_rows[0]}"
        printf 'Единственный маршрут для %s: %s/tcp\n' "$display_ip" "$port" >&2
        printf '%s\t%s\n' "$port" "$selected_ip"
        return 0
    fi

    printf 'Выберите порт для %s:\n' "$display_ip" >&2
    for index in "${!route_rows[@]}"; do
        IFS=$'\t' read -r port target_pool sni source_ip server_maxconn listen_ip send_proxy_v2 <<< "${route_rows[$index]}"
        source_label="$(haproxy_source_label "${source_ip:-default}")"
        pool_count="$(haproxy_target_pool_count "$target_pool" 2>/dev/null || printf '0')"
        if (( pool_count > 1 )); then
            target_label="пул ${pool_count} backend"
        else
            target_label="$target_pool"
        fi
        printf ' %d) %s/tcp -> %s | выход %s | SNI: %s\n' \
            "$(( index + 1 ))" "$port" "$target_label" "$source_label" "$(haproxy_sni_label "$sni")" >&2
    done
    printf ' 0) Назад\n' >&2

    while true; do
        printf '> ' >&2
        read -r choice
        if [[ "$choice" == "0" ]]; then
            warn "Удаление отменено"
            return 1
        fi
        if [[ "$choice" =~ ^[0-9]+$ ]]; then
            choice=$((10#$choice))
            if (( choice >= 1 && choice <= ${#route_rows[@]} )); then
                IFS=$'\t' read -r port target_pool sni source_ip server_maxconn listen_ip send_proxy_v2 <<< "${route_rows[$(( choice - 1 ))]}"
                printf '%s\t%s\n' "$port" "$selected_ip"
                return 0
            fi
        fi
        fail "Неверный выбор"
    done
}

default_haproxy_extra_port() {
    local routes_file="$1" listen_ip base_port port
    listen_ip="$(normalize_haproxy_listen_ip "${2:-*}")" || return 1
    base_port="$(haproxy_base_port)"
    if [[ "$listen_ip" == "*" ]]; then
        port=8443
    else
        port="$base_port"
    fi
    while (( port <= 65535 )); do
        if ! haproxy_route_file_conflicts_endpoint "$routes_file" "$port" "$listen_ip"; then
            echo "$port"
            return 0
        fi
        port=$(( port + 1 ))
    done
    return 1
}

haproxy_tcp_port_listening() {
    local wanted="$1" listen_ip="${2:-*}"
    haproxy_tcp_port_socket_details "$wanted" "$listen_ip" 2>/dev/null |
        awk 'toupper($1) == "LISTEN" { found = 1 } END { exit found ? 0 : 1 }'
}

add_haproxy_route_with_source() {
    local routes_file="$1" source_ip="${2:-auto}"
    local listen_ip default_port port backend_target allowed_sni send_proxy_v2 next_file
    if [[ "$source_ip" == "auto" ]]; then
        source_ip="$(select_haproxy_route_source_ip "$routes_file")" || return 1
    fi
    source_ip="$(canonicalize_haproxy_runtime_source_ip "$source_ip" 2>/dev/null || true)"
    if [[ -z "$source_ip" ]]; then
        fail "Некорректный исходящий IP"
        return 1
    fi
    listen_ip="$(haproxy_route_ip_for_source "$source_ip" 2>/dev/null || true)"
    if [[ -z "$listen_ip" ]]; then
        fail "Для IP $(haproxy_source_label "$source_ip") нет рабочего локального source-route"
        return 1
    fi

    default_port="$(default_haproxy_extra_port "$routes_file" "$listen_ip")" || {
        fail "Нет свободного HAProxy-порта"
        return 1
    }

    while true; do
        port="$(ask_int "Входной HAProxy порт" "$default_port" 1 65535)"
        if haproxy_route_file_conflicts_endpoint "$routes_file" "$port" "$listen_ip"; then
            fail "HAProxy listener ${listen_ip}:${port} конфликтует с уже настроенным маршрутом"
            if [[ "$listen_ip" != "*" ]] && haproxy_route_file_has_endpoint "$routes_file" "$port" "*"; then
                warn "Сначала измени существующий *:${port} через пункт 1 и привяжи его к конкретному входному IP."
            fi
            continue
        fi
        if haproxy_tcp_port_listening "$port" "$listen_ip"; then
            fail "TCP listener ${listen_ip}:${port} уже занят другим процессом"
            continue
        fi
        break
    done

    backend_target="$(ask_haproxy_target_default "Backend IP/домен[:порт]")"
    allowed_sni="$(ask_haproxy_sni_list "Разрешенный SNI")"
    send_proxy_v2="$(ask_haproxy_send_proxy_v2 0)"
    next_file="$(mktemp)"
    cp "$routes_file" "$next_file"
    print_haproxy_route "$port" "$backend_target" "$allowed_sni" "$source_ip" \
        "$HAPROXY_BACKEND_MAXCONN" "$listen_ip" "$send_proxy_v2" >> "$next_file"

    if apply_haproxy_routes_config "$next_file"; then
        sync_haproxy_firewall "$next_file" "$routes_file"
        mv "$next_file" "$routes_file"
        ok "Добавлен HAProxy listener ${listen_ip}:${port}: ${backend_target}"
        ok "Входной и исходящий IP: ${listen_ip}"
        ok "maxconn backend: $(haproxy_server_maxconn_label "$HAPROXY_BACKEND_MAXCONN")"
        ok "send-proxy-v2: $(haproxy_send_proxy_v2_label "$send_proxy_v2")"
        return 0
    fi
    rm -f "$next_file"
    return 1
}

add_haproxy_route() {
    add_haproxy_route_with_source "$1" auto
}

add_haproxy_source_route() {
    add_haproxy_route_with_source "$1" auto
}

set_haproxy_pool_route() {
    local routes_file="$1" port="$2" source_ip="$3" allowed_sni="$4" server_maxconn="$5" target_pool="$6"
    local listen_ip="${7:-*}" send_proxy_v2="${8:-preserve}"
    local normalized_source_ip normalized_sni normalized_maxconn normalized_pool normalized_listen_ip normalized_send_proxy_v2
    local pool_count next_file sorted_file current_port current_pool current_sni current_source current_maxconn current_listen current_send_proxy_v2
    local replaced=0

    [[ "$port" =~ ^[0-9]+$ ]] || {
        fail "Некорректный входной HAProxy порт: ${port:-пусто}"
        return 1
    }
    port=$((10#$port))
    (( port >= 1 && port <= 65535 )) || {
        fail "HAProxy порт вне диапазона: $port"
        return 1
    }
    normalized_source_ip="$(canonicalize_haproxy_runtime_source_ip "$source_ip" 2>/dev/null || true)"
    normalized_sni="$(normalize_haproxy_sni_list "$allowed_sni" 2>/dev/null || true)"
    normalized_maxconn="$(normalize_haproxy_server_maxconn "$server_maxconn" 2>/dev/null || true)"
    normalized_pool="$(normalize_haproxy_target_pool "$target_pool" 2>/dev/null || true)"
    normalized_listen_ip="$(haproxy_route_ip_for_source "$normalized_source_ip" 2>/dev/null || true)"
    if [[ "$send_proxy_v2" == "preserve" && -n "$normalized_listen_ip" ]]; then
        send_proxy_v2="$(awk -F '\t' -v port="$port" -v listen_ip="$normalized_listen_ip" '
            {
                current_listen = ($6 == "" ? "*" : $6)
                if ($1 == port && current_listen == listen_ip) {
                    print ($7 == "" ? "0" : $7)
                    found = 1
                    exit
                }
            }
            END { if (!found) print "0" }
        ' "$routes_file")"
    fi
    normalized_send_proxy_v2="$(normalize_haproxy_send_proxy_v2 "$send_proxy_v2" 2>/dev/null || true)"
    pool_count="$(haproxy_target_pool_count "$normalized_pool" 2>/dev/null || true)"
    if [[ -z "$normalized_source_ip" || -z "$normalized_sni" || -z "$normalized_maxconn" || -z "$normalized_pool" || -z "$normalized_listen_ip" || -z "$normalized_send_proxy_v2" ]] ||
        (( pool_count < 2 )); then
        fail "Некорректный HAProxy backend-пул"
        return 1
    fi
    if [[ -z "$normalized_listen_ip" ]]; then
        fail "Для выходного IP $(haproxy_source_label "$normalized_source_ip") нет рабочего локального source-route"
        return 1
    fi
    if ! haproxy_route_file_has_endpoint "$routes_file" "$port" "$normalized_listen_ip"; then
        if haproxy_route_file_conflicts_endpoint "$routes_file" "$port" "$normalized_listen_ip"; then
            fail "Listener ${normalized_listen_ip}:${port} конфликтует с уже настроенным маршрутом"
            if [[ "$normalized_listen_ip" != "*" ]] && haproxy_route_file_has_endpoint "$routes_file" "$port" "*"; then
                warn "Сначала привяжи существующий *:${port} к конкретному входному IP."
            fi
            return 1
        fi
        if haproxy_tcp_port_listening "$port" "$normalized_listen_ip"; then
            fail "TCP listener ${normalized_listen_ip}:${port} уже занят другим процессом"
            return 1
        fi
    fi

    next_file="$(mktemp)"
    while IFS=$'\t' read -r current_port current_pool current_sni current_source current_maxconn current_listen current_send_proxy_v2; do
        [[ -n "$current_port" ]] || continue
        current_listen="$(haproxy_route_listen_ip "$current_listen")"
        if [[ "$current_port" == "$port" && "$current_listen" == "$normalized_listen_ip" ]]; then
            if (( replaced == 0 )); then
                print_haproxy_route "$port" "$normalized_pool" "$normalized_sni" \
                    "$normalized_source_ip" "$normalized_maxconn" "$normalized_listen_ip" "$normalized_send_proxy_v2" >> "$next_file"
            fi
            replaced=1
            continue
        fi
        print_haproxy_route "$current_port" "$current_pool" "$current_sni" \
            "${current_source:-default}" "${current_maxconn:-default}" "$current_listen" "${current_send_proxy_v2:-0}" >> "$next_file"
    done < "$routes_file"
    if (( replaced == 0 )); then
        print_haproxy_route "$port" "$normalized_pool" "$normalized_sni" \
            "$normalized_source_ip" "$normalized_maxconn" "$normalized_listen_ip" "$normalized_send_proxy_v2" >> "$next_file"
    fi
    sorted_file="$(mktemp)"
    sort -s -t $'\t' -k1,1n "$next_file" > "$sorted_file"
    mv "$sorted_file" "$next_file"

    if apply_haproxy_routes_config "$next_file"; then
        sync_haproxy_firewall "$next_file" "$routes_file"
        mv "$next_file" "$routes_file"
        ok "HAProxy пул ${normalized_listen_ip}:${port}/tcp: ${pool_count} backend"
        ok "Входной IP: ${normalized_listen_ip}"
        ok "SNI: $(haproxy_sni_label "$normalized_sni")"
        ok "Исходящий IP: $(haproxy_source_label "$normalized_source_ip")"
        ok "maxconn backend: $(haproxy_server_maxconn_label "$normalized_maxconn")"
        ok "send-proxy-v2: $(haproxy_send_proxy_v2_label "$normalized_send_proxy_v2")"
        return 0
    fi
    rm -f "$next_file"
    return 1
}

retarget_haproxy_wildcard_route() {
    local routes_file="$1" port="$2" listen_ip="$3"
    local current_port current_pool current_sni current_source current_maxconn current_listen current_send_proxy_v2
    local next_file moved=0

    listen_ip="$(normalize_haproxy_listen_ip "$listen_ip" 2>/dev/null || true)"
    [[ -n "$listen_ip" && "$listen_ip" != "*" ]] || {
        fail "Для переноса wildcard нужен конкретный входной IP"
        return 1
    }
    if haproxy_route_file_has_endpoint "$routes_file" "$port" "$listen_ip"; then
        fail "Маршрут ${listen_ip}:${port} уже существует"
        return 1
    fi

    next_file="$(mktemp)"
    while IFS=$'\t' read -r current_port current_pool current_sni current_source current_maxconn current_listen current_send_proxy_v2; do
        [[ -n "$current_port" ]] || continue
        current_listen="$(haproxy_route_listen_ip "$current_listen")"
        if [[ "$current_port" == "$port" && "$current_listen" == "*" ]]; then
            current_listen="$listen_ip"
            moved=1
        fi
        print_haproxy_route "$current_port" "$current_pool" "$current_sni" \
            "${current_source:-default}" "${current_maxconn:-default}" "$current_listen" "${current_send_proxy_v2:-0}" >> "$next_file"
    done < "$routes_file"

    if (( moved == 0 )); then
        rm -f "$next_file"
        return 0
    fi
    mv "$next_file" "$routes_file"
    stage "Переношу wildcard *:${port} на ${listen_ip}:${port}"
}

add_haproxy_pool_route() {
    local routes_file="$1" listen_ip default_port port source_ip allowed_sni server_maxconn send_proxy_v2 raw_targets target_pool

    source_ip="$(select_haproxy_route_source_ip "$routes_file")" || return 1
    listen_ip="$(haproxy_route_ip_for_source "$source_ip")" || return 1
    default_port="$(default_haproxy_extra_port "$routes_file" "$listen_ip")" || {
        fail "Нет свободного HAProxy-порта"
        return 1
    }
    port="$(ask_int "Входной HAProxy порт" "$default_port" 1 65535)"
    allowed_sni="$(ask_haproxy_sni_list "Разрешенный SNI")"
    send_proxy_v2="$(ask_haproxy_send_proxy_v2 0)"
    server_maxconn="$HAPROXY_BACKEND_MAXCONN"
    raw_targets="$(ask_text "Backend IP/домен[:порт] через пробел или запятую")"
    target_pool="$(normalize_haproxy_target_pool "$raw_targets" 2>/dev/null || true)"
    [[ -n "$target_pool" ]] || {
        fail "Не удалось прочитать список backend"
        return 1
    }
    set_haproxy_pool_route "$routes_file" "$port" "$source_ip" "$allowed_sni" "$server_maxconn" "$target_pool" "$listen_ip" "$send_proxy_v2"
}

set_haproxy_pool_route_cli() {
    header
    require_haproxy_mode
    need_root
    local port="${1:-}" source_ip="${2:-}" allowed_sni="${3:-}" server_maxconn="${4:-}"
    local routes_file target target_pool="" listen_ip="" normalized_listen_ip requested_listen_ip
    local listen_ip_explicit=0

    if (( $# < 4 )) || [[ -z "$port" || -z "$source_ip" || -z "$server_maxconn" ]]; then
        fail "Использование: haproxy-pool-set PORT SOURCE_IP SNI|any MAXCONN [--listen-ip IP] BACKEND1 BACKEND2 [...]"
        return 1
    fi
    shift 4
    case "${1:-}" in
        --listen-ip)
            (( $# >= 2 )) || {
                fail "После --listen-ip нужен конкретный локальный IPv4"
                return 1
            }
            listen_ip="$2"
            listen_ip_explicit=1
            shift 2
            ;;
        --listen-ip=*)
            listen_ip="${1#*=}"
            listen_ip_explicit=1
            shift
            ;;
    esac
    if (( $# < 2 )); then
        fail "Использование: haproxy-pool-set PORT SOURCE_IP SNI|any MAXCONN [--listen-ip IP] BACKEND1 BACKEND2 [...]"
        return 1
    fi
    source_ip="$(canonicalize_haproxy_runtime_source_ip "$source_ip" 2>/dev/null || true)"
    normalized_listen_ip="$(haproxy_route_ip_for_source "$source_ip" 2>/dev/null || true)"
    [[ -n "$normalized_listen_ip" ]] || {
        fail "Для исходящего IP ${source_ip:-пусто} нет рабочего локального source-route"
        return 1
    }
    if (( listen_ip_explicit == 1 )); then
        requested_listen_ip="$(normalize_haproxy_listen_ip "$listen_ip" 2>/dev/null || true)"
        if [[ "$requested_listen_ip" != "$normalized_listen_ip" ]]; then
            fail "Раздельные входной и выходной IP больше не поддерживаются: нужен ${normalized_listen_ip}"
            return 1
        fi
    fi
    listen_ip="$normalized_listen_ip"
    for target in "$@"; do
        target_pool+="${target_pool:+,}${target}"
    done
    if ! "${SUDO[@]}" test -s /etc/haproxy/haproxy.cfg 2>/dev/null; then
        fail "HAProxy ещё не настроен. Сначала запусти пункт HAProxy в меню."
        return 1
    fi

    routes_file="$(mktemp)"
    extract_haproxy_routes > "$routes_file"
    if [[ ! -s "$routes_file" ]]; then
        rm -f "$routes_file"
        fail "Текущий HAProxy config не распознан. Конфиг не изменён."
        return 1
    fi
    if [[ "$listen_ip" != "*" ]] &&
        haproxy_route_file_has_endpoint "$routes_file" "$port" "*"; then
        if ! retarget_haproxy_wildcard_route "$routes_file" "$port" "$listen_ip"; then
            rm -f "$routes_file"
            return 1
        fi
    fi
    if set_haproxy_pool_route "$routes_file" "$port" "$source_ip" "$allowed_sni" \
        "$server_maxconn" "$target_pool" "$listen_ip"; then
        rm -f "$routes_file"
        return 0
    fi
    rm -f "$routes_file"
    return 1
}

collapse_haproxy_routes_to_pool() {
    local routes_file="$1" start_port="$2" end_port="$3" source_ip="$4" allowed_sni="$5"
    local server_maxconn="$6" target_pool="$7" requested_listen_ip="${8:-}" filtered_file removed_count
    local normalized_source_ip listen_ip canonical_file

    normalized_source_ip="$(canonicalize_haproxy_runtime_source_ip "$source_ip" 2>/dev/null || true)"
    listen_ip="$(haproxy_route_ip_for_source "$normalized_source_ip" 2>/dev/null || true)"
    [[ -n "$normalized_source_ip" && -n "$listen_ip" ]] || {
        fail "Для выбранного IP нет рабочего локального source-route"
        return 1
    }
    if [[ -n "$requested_listen_ip" && "$requested_listen_ip" != "*" ]]; then
        requested_listen_ip="$(normalize_haproxy_listen_ip "$requested_listen_ip" 2>/dev/null || true)"
        if [[ "$requested_listen_ip" != "$listen_ip" ]]; then
            fail "Раздельные входной и выходной IP больше не поддерживаются: нужен ${listen_ip}"
            return 1
        fi
    fi

    [[ "$start_port" =~ ^[0-9]+$ && "$end_port" =~ ^[0-9]+$ ]] || {
        fail "Некорректный диапазон HAProxy-портов"
        return 1
    }
    start_port=$((10#$start_port))
    end_port=$((10#$end_port))
    (( start_port >= 1 && end_port >= start_port && end_port <= 65535 )) || {
        fail "Некорректный диапазон HAProxy-портов: ${start_port}-${end_port}"
        return 1
    }

    # Canonicalize first so legacy *:PORT + default/source routes cannot survive
    # a pool rewrite and recreate the old split input/output model.
    canonical_file="$(mktemp)"
    if ! build_haproxy_upgraded_routes "$routes_file" "$canonical_file"; then
        rm -f "$canonical_file"
        return 1
    fi
    cp "$canonical_file" "$routes_file"
    rm -f "$canonical_file"

    removed_count="$(awk -F '\t' -v start="$start_port" -v end="$end_port" -v listen_ip="$listen_ip" '
        {
            current_listen = ($6 == "" ? "*" : $6)
            if ($1 > start && $1 <= end && current_listen == listen_ip) count++
        }
        END { print count + 0 }
    ' "$routes_file")"
    filtered_file="$(mktemp)"
    awk -F '\t' -v start="$start_port" -v end="$end_port" -v listen_ip="$listen_ip" '
        {
            current_listen = ($6 == "" ? "*" : $6)
            if (!($1 > start && $1 <= end && current_listen == listen_ip)) print
        }
    ' "$routes_file" > "$filtered_file"

    if set_haproxy_pool_route "$filtered_file" "$start_port" "$normalized_source_ip" "$allowed_sni" "$server_maxconn" "$target_pool" "$listen_ip"; then
        sync_haproxy_firewall "$filtered_file" "$routes_file"
        mv "$filtered_file" "$routes_file"
        ok "Порты ${listen_ip}:${start_port}-${end_port} собраны в один пул на ${listen_ip}:${start_port}/tcp"
        ok "Удалено лишних listener-портов: ${removed_count}"
        return 0
    fi
    rm -f "$filtered_file"
    return 1
}

collapse_haproxy_pool_cli() {
    header
    require_haproxy_mode
    need_root
    local start_port="${1:-}" end_port="${2:-}" source_ip="${3:-}" allowed_sni="${4:-}" server_maxconn="${5:-}"
    local routes_file target target_pool=""
    shift $(( $# >= 5 ? 5 : $# ))

    if [[ -z "$start_port" || -z "$end_port" || -z "$source_ip" || -z "$server_maxconn" || $# -lt 2 ]]; then
        fail "Использование: haproxy-pool-collapse START_PORT END_PORT SOURCE_IP SNI|any MAXCONN BACKEND1 BACKEND2 [...]"
        return 1
    fi
    for target in "$@"; do
        target_pool+="${target_pool:+,}${target}"
    done
    if ! "${SUDO[@]}" test -s /etc/haproxy/haproxy.cfg 2>/dev/null; then
        fail "HAProxy ещё не настроен. Сначала запусти пункт HAProxy в меню."
        return 1
    fi

    routes_file="$(mktemp)"
    extract_haproxy_routes > "$routes_file"
    if [[ ! -s "$routes_file" ]]; then
        rm -f "$routes_file"
        fail "Текущий HAProxy config не распознан. Конфиг не изменён."
        return 1
    fi
    if collapse_haproxy_routes_to_pool "$routes_file" "$start_port" "$end_port" "$source_ip" \
        "$allowed_sni" "$server_maxconn" "$target_pool"; then
        rm -f "$routes_file"
        return 0
    fi
    rm -f "$routes_file"
    return 1
}

set_haproxy_sequential_routes() {
    local routes_file="$1" start_port="$2" source_ip="$3" allowed_sni="$4" server_maxconn="$5" target_pool="$6"
    local listen_ip="${7:-*}" send_proxy_v2="${8:-preserve}"
    local normalized_source_ip normalized_sni normalized_maxconn normalized_pool normalized_listen_ip normalized_send_proxy_v2
    local route_count end_port port target index next_file sorted_file route_send_proxy_v2
    local existing_port _existing_pool _existing_sni _existing_source _existing_maxconn existing_listen existing_send_proxy_v2 endpoint_key
    local -a targets=()
    local -A existing_proxy_v2_by_endpoint=() existing_endpoint=() existing_port_any=() existing_port_wildcard=()

    [[ "$start_port" =~ ^[0-9]+$ ]] || {
        fail "Некорректный первый HAProxy порт: ${start_port:-пусто}"
        return 1
    }
    start_port=$((10#$start_port))
    normalized_source_ip="$(canonicalize_haproxy_runtime_source_ip "$source_ip" 2>/dev/null || true)"
    normalized_sni="$(normalize_haproxy_sni_list "$allowed_sni" 2>/dev/null || true)"
    normalized_maxconn="$(normalize_haproxy_server_maxconn "$server_maxconn" 2>/dev/null || true)"
    normalized_pool="$(normalize_haproxy_target_pool "$target_pool" 2>/dev/null || true)"
    normalized_listen_ip="$(haproxy_route_ip_for_source "$normalized_source_ip" 2>/dev/null || true)"
    while IFS=$'\t' read -r existing_port _existing_pool _existing_sni _existing_source _existing_maxconn existing_listen existing_send_proxy_v2; do
        [[ "$existing_port" =~ ^[0-9]+$ ]] || continue
        existing_listen="${existing_listen:-*}"
        endpoint_key="${existing_listen}|${existing_port}"
        existing_endpoint[$endpoint_key]=1
        existing_port_any[$existing_port]=1
        [[ "$existing_listen" == "*" ]] && existing_port_wildcard[$existing_port]=1
        if [[ "${existing_send_proxy_v2:-0}" == "1" ]]; then
            existing_proxy_v2_by_endpoint[$endpoint_key]=1
        else
            existing_proxy_v2_by_endpoint[$endpoint_key]=0
        fi
    done < "$routes_file"
    if [[ "$send_proxy_v2" == "preserve" ]]; then
        normalized_send_proxy_v2="preserve"
    else
        normalized_send_proxy_v2="$(normalize_haproxy_send_proxy_v2 "$send_proxy_v2" 2>/dev/null || true)"
    fi
    [[ -n "$normalized_source_ip" && -n "$normalized_sni" && -n "$normalized_maxconn" && -n "$normalized_pool" && -n "$normalized_listen_ip" && -n "$normalized_send_proxy_v2" ]] || {
        fail "Некорректные параметры массовых HAProxy-маршрутов"
        return 1
    }
    IFS=',' read -r -a targets <<< "$normalized_pool"
    route_count="${#targets[@]}"
    (( route_count > 0 )) || {
        fail "Список backend пуст"
        return 1
    }
    end_port=$(( start_port + route_count - 1 ))
    (( start_port >= 1 && end_port <= 65535 )) || {
        fail "Диапазон HAProxy портов ${start_port}-${end_port} выходит за 1-65535"
        return 1
    }
    if [[ -z "$normalized_listen_ip" ]]; then
        fail "Для выходного IP $(haproxy_source_label "$normalized_source_ip") нет рабочего локального source-route"
        return 1
    fi
    for (( port = start_port; port <= end_port; port++ )); do
        endpoint_key="${normalized_listen_ip}|${port}"
        if [[ -z "${existing_endpoint[$endpoint_key]+x}" ]]; then
            if [[ "$normalized_listen_ip" == "*" && -n "${existing_port_any[$port]+x}" ]] ||
                [[ "$normalized_listen_ip" != "*" && -n "${existing_port_wildcard[$port]+x}" ]]; then
                fail "Listener ${normalized_listen_ip}:${port} конфликтует с уже настроенным маршрутом"
                if [[ "$normalized_listen_ip" != "*" && -n "${existing_port_wildcard[$port]+x}" ]]; then
                    warn "Сначала привяжи существующий *:${port} к конкретному входному IP."
                fi
                return 1
            fi
            if haproxy_tcp_port_listening "$port" "$normalized_listen_ip"; then
                fail "TCP listener ${normalized_listen_ip}:${port} уже занят другим процессом"
                return 1
            fi
        fi
    done

    next_file="$(mktemp)"
    awk -F '\t' -v start_port="$start_port" -v end_port="$end_port" -v listen_ip="$normalized_listen_ip" '
        {
            current_listen = ($6 == "" ? "*" : $6)
            if (!($1 >= start_port && $1 <= end_port && current_listen == listen_ip)) print
        }
    ' "$routes_file" > "$next_file"
    for index in "${!targets[@]}"; do
        port=$(( start_port + index ))
        target="${targets[$index]}"
        route_send_proxy_v2="$normalized_send_proxy_v2"
        if [[ "$route_send_proxy_v2" == "preserve" ]]; then
            endpoint_key="${normalized_listen_ip}|${port}"
            route_send_proxy_v2="${existing_proxy_v2_by_endpoint[$endpoint_key]:-0}"
        fi
        print_haproxy_route "$port" "$target" "$normalized_sni" \
            "$normalized_source_ip" "$normalized_maxconn" "$normalized_listen_ip" "$route_send_proxy_v2" >> "$next_file"
    done
    sorted_file="$(mktemp)"
    sort -t $'\t' -k1,1n "$next_file" > "$sorted_file"
    mv "$sorted_file" "$next_file"

    if apply_haproxy_routes_config "$next_file"; then
        sync_haproxy_firewall "$next_file" "$routes_file"
        mv "$next_file" "$routes_file"
        ok "HAProxy маршруты ${start_port}-${end_port}: ${route_count} backend"
        ok "Входной IP: ${normalized_listen_ip}"
        ok "SNI: $(haproxy_sni_label "$normalized_sni")"
        ok "Исходящий IP: $(haproxy_source_label "$normalized_source_ip")"
        ok "maxconn backend: $(haproxy_server_maxconn_label "$normalized_maxconn")"
        if [[ "$normalized_send_proxy_v2" == "preserve" ]]; then
            ok "send-proxy-v2: сохранено для каждого существующего маршрута; новые OFF"
        else
            ok "send-proxy-v2: $(haproxy_send_proxy_v2_label "$normalized_send_proxy_v2")"
        fi
        return 0
    fi
    rm -f "$next_file"
    return 1
}

add_haproxy_sequential_routes() {
    local routes_file="$1" listen_ip default_port start_port source_ip allowed_sni server_maxconn send_proxy_v2 raw_targets target_pool

    source_ip="$(select_haproxy_route_source_ip "$routes_file")" || return 1
    listen_ip="$(haproxy_route_ip_for_source "$source_ip")" || return 1
    default_port="$(default_haproxy_extra_port "$routes_file" "$listen_ip")" || {
        fail "Нет свободного HAProxy-порта"
        return 1
    }
    start_port="$(ask_int "Первый входной HAProxy порт" "$default_port" 1 65535)"
    allowed_sni="$(ask_haproxy_sni_list "Разрешенный SNI")"
    send_proxy_v2="$(ask_haproxy_send_proxy_v2 0)"
    server_maxconn="$HAPROXY_BACKEND_MAXCONN"
    raw_targets="$(ask_text "Backend IP/домен[:порт] по порядку через пробел или запятую")"
    target_pool="$(normalize_haproxy_target_pool "$raw_targets" 2>/dev/null || true)"
    [[ -n "$target_pool" ]] || {
        fail "Не удалось прочитать список backend"
        return 1
    }
    set_haproxy_sequential_routes "$routes_file" "$start_port" "$source_ip" "$allowed_sni" "$server_maxconn" "$target_pool" "$listen_ip" "$send_proxy_v2"
}

set_haproxy_sequential_routes_cli() {
    header
    require_haproxy_mode
    need_root
    local start_port="${1:-}" source_ip="${2:-}" allowed_sni="${3:-}" server_maxconn="${4:-}"
    local routes_file target target_pool="" listen_ip
    shift $(( $# >= 4 ? 4 : $# ))

    if [[ -z "$start_port" || -z "$source_ip" || -z "$server_maxconn" || $# -lt 1 ]]; then
        fail "Использование: haproxy-routes-set START_PORT SOURCE_IP SNI|any MAXCONN BACKEND [...]"
        return 1
    fi
    for target in "$@"; do
        target_pool+="${target_pool:+,}${target}"
    done
    if ! "${SUDO[@]}" test -s /etc/haproxy/haproxy.cfg 2>/dev/null; then
        fail "HAProxy ещё не настроен. Сначала запусти пункт HAProxy в меню."
        return 1
    fi

    routes_file="$(mktemp)"
    extract_haproxy_routes > "$routes_file"
    if [[ ! -s "$routes_file" ]]; then
        rm -f "$routes_file"
        fail "Текущий HAProxy config не распознан. Конфиг не изменён."
        return 1
    fi
    listen_ip="$(haproxy_default_listen_ip_for_source "$source_ip")"
    if set_haproxy_sequential_routes "$routes_file" "$start_port" "$source_ip" "$allowed_sni" "$server_maxconn" "$target_pool" "$listen_ip"; then
        rm -f "$routes_file"
        return 0
    fi
    rm -f "$routes_file"
    return 1
}

edit_haproxy_route() {
    local routes_file="$1" selection port current_listen current_line current_target_pool current_sni
    local current_source current_maxconn current_send_proxy_v2 source_ip listen_ip backend_target_pool allowed_sni send_proxy_v2 next_file filtered_file
    local row_port row_pool row_sni row_source row_maxconn row_listen row_send_proxy_v2 replaced=0

    selection="$(select_haproxy_route "$routes_file")" || return 1
    IFS=$'\t' read -r port current_listen <<< "$selection"
    current_line="$(awk -F '\t' -v port="$port" -v listen_ip="$current_listen" '
        {
            current_listen = ($6 == "" ? "*" : $6)
            if ($1 == port && current_listen == listen_ip) { print; exit }
        }
    ' "$routes_file")"
    IFS=$'\t' read -r _ current_target_pool current_sni current_source current_maxconn _ current_send_proxy_v2 <<< "$current_line"
    current_source="$(normalize_haproxy_source_ip "${current_source:-default}")"
    current_maxconn="$(normalize_haproxy_server_maxconn "${current_maxconn:-default}")"
    current_send_proxy_v2="$(normalize_haproxy_send_proxy_v2 "${current_send_proxy_v2:-0}")"

    source_ip="$(select_haproxy_route_source_ip "$routes_file" "$current_source")" || return 1
    listen_ip="$(haproxy_route_ip_for_source "$source_ip" 2>/dev/null || true)"
    [[ -n "$listen_ip" ]] || {
        fail "Для выбранного IP нет рабочего source-route"
        return 1
    }
    filtered_file="$(mktemp)"
    awk -F '\t' -v port="$port" -v listen_ip="$current_listen" '
        {
            current_listen = ($6 == "" ? "*" : $6)
            if (!($1 == port && current_listen == listen_ip)) print
        }
    ' "$routes_file" > "$filtered_file"
    if haproxy_route_file_conflicts_endpoint "$filtered_file" "$port" "$listen_ip"; then
        rm -f "$filtered_file"
        fail "Listener ${listen_ip}:${port} конфликтует с другим маршрутом"
        return 1
    fi
    rm -f "$filtered_file"

    backend_target_pool="$(ask_haproxy_target_pool_default "Backend IP/домен[:порт] или список через запятую" "$current_target_pool")"
    allowed_sni="$(ask_haproxy_sni_list "Разрешенный SNI" "$current_sni")"
    send_proxy_v2="$(ask_haproxy_send_proxy_v2 "$current_send_proxy_v2")"
    next_file="$(mktemp)"
    while IFS=$'\t' read -r row_port row_pool row_sni row_source row_maxconn row_listen row_send_proxy_v2; do
        [[ -n "$row_port" ]] || continue
        row_listen="$(haproxy_route_listen_ip "$row_listen")"
        if [[ "$row_port" == "$port" && "$row_listen" == "$current_listen" ]]; then
            print_haproxy_route "$port" "$backend_target_pool" "$allowed_sni" \
                "$source_ip" "$HAPROXY_BACKEND_MAXCONN" "$listen_ip" "$send_proxy_v2" >> "$next_file"
            replaced=1
        else
            print_haproxy_route "$row_port" "$row_pool" "$row_sni" \
                "${row_source:-default}" "${row_maxconn:-default}" "$row_listen" "${row_send_proxy_v2:-0}" >> "$next_file"
        fi
    done < "$routes_file"
    if (( replaced == 0 )); then
        rm -f "$next_file"
        fail "Выбранный HAProxy-маршрут больше не найден"
        return 1
    fi

    if apply_haproxy_routes_config "$next_file"; then
        sync_haproxy_firewall "$next_file" "$routes_file"
        mv "$next_file" "$routes_file"
        ok "Маршрут ${listen_ip}:${port}/tcp обновлён"
        ok "Входной и исходящий IP: ${listen_ip}"
        return 0
    fi
    rm -f "$next_file"
    return 1
}

replace_all_haproxy_sni() {
    local routes_file="$1" current_sni allowed_sni next_file route_count
    current_sni="$(awk -F '\t' 'NF >= 3 { print $3; exit }' "$routes_file")"
    allowed_sni="$(ask_haproxy_sni_list "Новый SNI для всех HAProxy-портов" "$current_sni")"
    next_file="$(mktemp)"
    awk -F '\t' -v OFS='\t' -v sni="$allowed_sni" '
        NF >= 3 {
            $3 = sni
            if (NF < 4) $4 = "default"
            print
            next
        }
        { print }
    ' "$routes_file" > "$next_file"

    if apply_haproxy_routes_config "$next_file"; then
        sync_haproxy_firewall "$next_file" "$routes_file"
        mv "$next_file" "$routes_file"
        route_count="$(haproxy_route_count "$routes_file")"
        ok "SNI заменён на всех HAProxy-маршрутах: ${route_count}"
        ok "Разрешенный SNI: $(haproxy_sni_label "$allowed_sni")"
        return 0
    fi
    rm -f "$next_file"
    return 1
}

haproxy_route_file_uses_input_ip() {
    local routes_file="$1" wanted_ip="$2"
    [[ "$wanted_ip" == "*" ]] && return 0
    awk -F '\t' -v wanted="$wanted_ip" '
        {
            listen_ip = ($6 == "" ? "*" : $6)
            if (listen_ip == "*" || listen_ip == wanted) found = 1
        }
        END { exit found ? 0 : 1 }
    ' "$routes_file"
}

reconcile_haproxy_bandwidth_after_route_change() {
    local routes_file="$1" previous_routes_file="$2"
    local previous_limits next_limits ip rate removed_count=0 ports_changed=0
    local removed_ips=""

    "${SUDO[@]}" test -s "$HAPROXY_BANDWIDTH_CONFIG" 2>/dev/null || return 0
    haproxy_route_port_sets_equal "$routes_file" "$previous_routes_file" || ports_changed=1

    previous_limits="$(mktemp)"
    next_limits="$(mktemp)"
    if ! load_haproxy_bandwidth_config "$previous_limits"; then
        rm -f "$previous_limits" "$next_limits"
        return 1
    fi

    while IFS=$'\t' read -r ip rate; do
        [[ -n "$ip" ]] || continue
        if haproxy_route_file_uses_input_ip "$routes_file" "$ip"; then
            printf '%s\t%s\n' "$ip" "$rate" >> "$next_limits"
        else
            removed_count=$(( removed_count + 1 ))
            removed_ips+="${removed_ips:+, }${ip}"
        fi
    done < "$previous_limits"

    if (( removed_count == 0 && ports_changed == 0 )); then
        rm -f "$previous_limits" "$next_limits"
        return 0
    fi
    require_local_haproxy_bandwidth_manager || {
        rm -f "$previous_limits" "$next_limits"
        return 1
    }

    if (( removed_count > 0 )); then
        if ! commit_haproxy_bandwidth_config "$previous_limits" "$next_limits" 1; then
            rm -f "$previous_limits" "$next_limits"
            warn "Маршруты применены, но лимиты HAProxy не синхронизировались. Запусти haproxy-limit-status."
            return 1
        fi
        ok "Удалены лимиты IP без маршрутов: ${removed_ips}"
    elif ! reapply_haproxy_bandwidth_limits; then
        rm -f "$previous_limits" "$next_limits"
        warn "Маршруты применены, но локальные tc-фильтры не синхронизировались. Запусти haproxy-limit-status."
        return 1
    fi

    rm -f "$previous_limits" "$next_limits"
}

restore_haproxy_after_deactivation_failure() {
    local config_copy="$1" marker_copy="$2" had_config="$3" had_marker="$4"
    local was_enabled="$5" was_active="$6"

    if (( had_config == 1 )); then
        "${SUDO[@]}" install -m 0644 "$config_copy" "$HAPROXY_CONFIG_FILE" >> "$LOG_FILE" 2>&1 || true
    else
        "${SUDO[@]}" rm -f "$HAPROXY_CONFIG_FILE" >> "$LOG_FILE" 2>&1 || true
    fi
    if (( had_marker == 1 )); then
        "${SUDO[@]}" install -m 0600 "$marker_copy" "$HAPROXY_ROUTES_DISABLED_FILE" >> "$LOG_FILE" 2>&1 || true
    else
        "${SUDO[@]}" rm -f "$HAPROXY_ROUTES_DISABLED_FILE" >> "$LOG_FILE" 2>&1 || true
    fi
    if (( was_enabled == 1 )); then
        run_systemctl_bounded 20 enable haproxy >> "$LOG_FILE" 2>&1 || true
    else
        run_systemctl_bounded 20 disable haproxy >> "$LOG_FILE" 2>&1 || true
    fi
    if (( was_active == 1 )); then
        run_systemctl_bounded 10 reset-failed haproxy >> "$LOG_FILE" 2>&1 || true
        run_systemctl_bounded 20 start haproxy >> "$LOG_FILE" 2>&1 || true
    fi
}

deactivate_all_haproxy_routes() {
    local previous_routes_file="$1"
    local config_copy marker_copy route_count backup_path="-" attempt
    local had_config=0 had_marker=0 was_enabled=0 was_active=0
    local cleanup_warnings=0

    HAPROXY_LAST_BACKUP=""
    config_copy="$(mktemp)"
    marker_copy="$(mktemp)"
    route_count="$(haproxy_route_count "$previous_routes_file")"
    if "${SUDO[@]}" test -s "$HAPROXY_CONFIG_FILE" 2>/dev/null; then
        had_config=1
        if ! "${SUDO[@]}" cat "$HAPROXY_CONFIG_FILE" > "$config_copy" || [[ ! -s "$config_copy" ]]; then
            rm -f "$config_copy" "$marker_copy"
            fail "Не удалось прочитать текущий HAProxy config; удаление отменено"
            return 1
        fi
        if ! create_haproxy_persistent_backup "before-disable-all" "$HAPROXY_CONFIG_FILE"; then
            rm -f "$config_copy" "$marker_copy"
            return 1
        fi
        backup_path="$HAPROXY_LAST_BACKUP"
    fi
    if "${SUDO[@]}" test -e "$HAPROXY_ROUTES_DISABLED_FILE" 2>/dev/null; then
        had_marker=1
        "${SUDO[@]}" cat "$HAPROXY_ROUTES_DISABLED_FILE" > "$marker_copy" 2>/dev/null || true
    fi
    run_systemctl_bounded 5 is-enabled --quiet haproxy >/dev/null 2>&1 && was_enabled=1
    run_systemctl_bounded 5 is-active --quiet haproxy >/dev/null 2>&1 && was_active=1

    stage "Останавливаю HAProxy перед удалением всех маршрутов"
    run_systemctl_bounded 10 --no-block stop haproxy >> "$LOG_FILE" 2>&1 || true
    for (( attempt = 0; attempt < 40; attempt++ )); do
        haproxy_service_is_stopped && break
        sleep 0.25
    done
    if ! haproxy_service_is_stopped; then
        warn "HAProxy не остановился штатно, завершаю оставшиеся worker-процессы."
        run_systemctl_bounded 10 kill --kill-who=all --signal=KILL haproxy.service >> "$LOG_FILE" 2>&1 || true
        sleep 1
    fi
    if ! haproxy_service_is_stopped; then
        restore_haproxy_after_deactivation_failure "$config_copy" "$marker_copy" \
            "$had_config" "$had_marker" "$was_enabled" "$was_active"
        rm -f "$config_copy" "$marker_copy"
        fail "HAProxy не остановился; config и маршруты оставлены без изменений"
        return 1
    fi

    run_systemctl_bounded 20 disable haproxy >> "$LOG_FILE" 2>&1 || true
    if run_systemctl_bounded 5 is-enabled --quiet haproxy >/dev/null 2>&1; then
        restore_haproxy_after_deactivation_failure "$config_copy" "$marker_copy" \
            "$had_config" "$had_marker" "$was_enabled" "$was_active"
        rm -f "$config_copy" "$marker_copy"
        fail "Не удалось отключить автозапуск HAProxy; удаление отменено"
        return 1
    fi

    if ! write_root_file_mode 0600 "$HAPROXY_ROUTES_DISABLED_FILE" <<EOF
state=disabled
disabled_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
routes=${route_count}
backup=${backup_path}
EOF
    then
        restore_haproxy_after_deactivation_failure "$config_copy" "$marker_copy" \
            "$had_config" "$had_marker" "$was_enabled" "$was_active"
        rm -f "$config_copy" "$marker_copy"
        fail "Не удалось сохранить состояние отключённых маршрутов; удаление отменено"
        return 1
    fi
    if ! "${SUDO[@]}" rm -f "$HAPROXY_CONFIG_FILE" >> "$LOG_FILE" 2>&1 ||
        "${SUDO[@]}" test -e "$HAPROXY_CONFIG_FILE" 2>/dev/null; then
        restore_haproxy_after_deactivation_failure "$config_copy" "$marker_copy" \
            "$had_config" "$had_marker" "$was_enabled" "$was_active"
        rm -f "$config_copy" "$marker_copy"
        fail "Не удалось убрать активный HAProxy config; предыдущее состояние возвращено"
        return 1
    fi

    sync_haproxy_firewall /dev/null "$previous_routes_file" || {
        cleanup_warnings=$(( cleanup_warnings + 1 ))
        warn "Маршруты удалены, но не все UFW-правила удалось синхронизировать."
    }
    if "${SUDO[@]}" test -x "$HAPROXY_BANDWIDTH_MANAGER" 2>/dev/null ||
        "${SUDO[@]}" test -e "$HAPROXY_BANDWIDTH_CONFIG" 2>/dev/null; then
        clear_all_haproxy_bandwidth_limits || {
            cleanup_warnings=$(( cleanup_warnings + 1 ))
            warn "Маршруты удалены, но kernel-лимиты скорости требуют ручной проверки."
        }
    fi
    run_systemctl_bounded 10 reset-failed haproxy >> "$LOG_FILE" 2>&1 || true
    : > "$previous_routes_file"
    rm -f "$config_copy" "$marker_copy"

    ok "Все HAProxy-маршруты удалены; сервис остановлен и выключен из автозапуска"
    [[ "$backup_path" == "-" ]] || ok "Восстановление доступно из backup: ${backup_path}"
    (( cleanup_warnings == 0 )) || warn "Основное отключение завершено, предупреждений очистки: ${cleanup_warnings}"
}

delete_all_haproxy_routes() {
    local routes_file="$1" answer route_count ports

    route_count="$(haproxy_route_count "$routes_file")"
    if (( route_count == 0 )); then
        warn "HAProxy-маршрутов уже нет"
        return 0
    fi
    ports="$(haproxy_route_ports "$routes_file" | paste -sd, -)"
    echo
    warn "Будут удалены ВСЕ HAProxy-маршруты: ${route_count} (порты: ${ports:-нет})."
    warn "Текущие соединения оборвутся, HAProxy остановится и будет отключён из автозапуска."
    warn "Перед изменением будет создан проверенный backup; UFW-правила и лимиты скорости будут очищены."
    echo -ne "${YELLOW}Для подтверждения введи DELETE:${NC} "
    read -r answer
    if [[ "$answer" != "DELETE" ]]; then
        warn "Удаление всех маршрутов отменено"
        return 0
    fi
    deactivate_all_haproxy_routes "$routes_file"
}

clear_haproxy_routes_cli() {
    local routes_file rc=0
    header
    require_haproxy_mode
    need_root
    routes_file="$(mktemp)"
    extract_haproxy_routes > "$routes_file"
    if "${SUDO[@]}" test -s "$HAPROXY_CONFIG_FILE" 2>/dev/null && [[ ! -s "$routes_file" ]]; then
        rm -f "$routes_file"
        fail "Текущий HAProxy config не распознан; массовое удаление заблокировано"
        return 1
    fi
    if delete_all_haproxy_routes "$routes_file"; then
        rc=0
    else
        rc=$?
    fi
    rm -f "$routes_file"
    return "$rc"
}

delete_haproxy_route() {
    local routes_file="$1" selection port listen_ip next_file answer before_count after_count
    local current_line target_pool sni source_ip server_maxconn _current_listen target_label pool_count

    before_count="$(haproxy_route_count "$routes_file")"
    if (( before_count <= 1 )); then
        fail "Нельзя удалить последний HAProxy-маршрут. Сначала добавь замену."
        return 1
    fi

    selection="$(select_haproxy_route_for_delete "$routes_file")" || return 1
    IFS=$'\t' read -r port listen_ip <<< "$selection"
    current_line="$(awk -F '\t' -v port="$port" -v listen_ip="$listen_ip" '
        {
            current_listen = ($6 == "" ? "*" : $6)
            if ($1 == port && current_listen == listen_ip) { print; exit }
        }
    ' "$routes_file")"
    if [[ -z "$current_line" ]]; then
        fail "Выбранный HAProxy-маршрут больше не найден"
        return 1
    fi
    IFS=$'\t' read -r _ target_pool sni source_ip server_maxconn _current_listen _send_proxy_v2 <<< "$current_line"
    pool_count="$(haproxy_target_pool_count "$target_pool" 2>/dev/null || printf '0')"
    if (( pool_count > 1 )); then
        target_label="пул ${pool_count} backend"
    else
        target_label="$target_pool"
    fi

    echo
    warn "Будет удалён маршрут ${listen_ip}:${port}/tcp -> ${target_label}"
    printf 'SNI: %s | Выход: %s\n' "$(haproxy_sni_label "$sni")" "$(haproxy_source_label "${source_ip:-default}")"
    echo -ne "${YELLOW}Удалить этот маршрут? [y/N]:${NC} "
    read -r answer
    if [[ "${answer,,}" != "y" && "${answer,,}" != "yes" && "${answer,,}" != "д" && "${answer,,}" != "да" ]]; then
        warn "Удаление отменено"
        return 0
    fi

    next_file="$(mktemp)"
    awk -F '\t' -v port="$port" -v listen_ip="$listen_ip" '
        {
            current_listen = ($6 == "" ? "*" : $6)
            if (!($1 == port && current_listen == listen_ip)) print
        }
    ' "$routes_file" > "$next_file"
    after_count="$(haproxy_route_count "$next_file")"
    if (( after_count != before_count - 1 )); then
        rm -f "$next_file"
        fail "Безопасная проверка удаления не прошла. HAProxy config не изменён."
        return 1
    fi

    # Defer tc reconciliation until the route and a possibly stale per-IP
    # limit have reached their final state. This prevents two full tc passes.
    if apply_haproxy_routes_config "$next_file" 1; then
        sync_haproxy_firewall "$next_file" "$routes_file"
        reconcile_haproxy_bandwidth_after_route_change "$next_file" "$routes_file" || true
        mv "$next_file" "$routes_file"
        ok "HAProxy listener ${listen_ip}:${port}/tcp удалён"
        ok "Осталось HAProxy-маршрутов: ${after_count}"
        return 0
    fi
    rm -f "$next_file"
    return 1
}

HAPROXY_UPGRADE_MOVED=0

build_haproxy_upgraded_routes() {
    local routes_file="$1" output_file="$2"
    local port target_pool sni source_ip server_maxconn listen_ip send_proxy_v2
    local desired_source desired_listen key sorted_file route_count=0
    local -A emitted=()

    HAPROXY_UPGRADE_MOVED=0
    : > "$output_file"
    while IFS=$'\t' read -r port target_pool sni source_ip server_maxconn listen_ip send_proxy_v2; do
        [[ "$port" =~ ^[0-9]+$ ]] || {
            fail "Некорректный HAProxy-порт в существующем config: ${port:-пусто}"
            return 1
        }
        port=$((10#$port))
        (( port >= 1 && port <= 65535 )) || return 1
        listen_ip="$(normalize_haproxy_listen_ip "${listen_ip:-*}" 2>/dev/null || true)"
        source_ip="$(canonicalize_haproxy_runtime_source_ip "${source_ip:-default}" 2>/dev/null || true)"
        [[ -n "$listen_ip" && -n "$source_ip" ]] || {
            fail "Некорректный IP у HAProxy-маршрута на порту ${port}"
            return 1
        }

        # An exact listener is the public endpoint clients already use, so keep
        # it and align egress to it. A legacy wildcard is pinned to its source.
        if [[ "$listen_ip" != "*" ]]; then
            desired_source="$(canonicalize_haproxy_runtime_source_ip "$listen_ip" 2>/dev/null || true)"
        else
            desired_source="$source_ip"
        fi
        desired_listen="$(haproxy_route_ip_for_source "$desired_source" 2>/dev/null || true)"
        if [[ -z "$desired_source" || -z "$desired_listen" ]]; then
            fail "Маршрут ${listen_ip}:${port}: для выбранного IP нет рабочего source-route"
            return 1
        fi
        key="${desired_listen}|${port}"
        if [[ -n "${emitted[$key]+x}" ]]; then
            fail "Миграция создаёт дубликат ${desired_listen}:${port}; текущий config не изменён"
            return 1
        fi
        emitted[$key]=1
        if [[ "$listen_ip" != "$desired_listen" || "$source_ip" != "$desired_source" ]]; then
            HAPROXY_UPGRADE_MOVED=$(( HAPROXY_UPGRADE_MOVED + 1 ))
        fi
        print_haproxy_route "$port" "$target_pool" "$sni" "$desired_source" \
            "$HAPROXY_BACKEND_MAXCONN" "$desired_listen" "${send_proxy_v2:-0}" >> "$output_file" || {
            fail "Не удалось канонизировать HAProxy-маршрут ${desired_listen}:${port}"
            return 1
        }
        route_count=$(( route_count + 1 ))
    done < "$routes_file"

    (( route_count > 0 )) || {
        fail "HAProxy-маршруты не найдены"
        return 1
    }
    sorted_file="$(mktemp)"
    LC_ALL=C sort -s -t $'\t' -k6,6V -k1,1n "$output_file" > "$sorted_file"
    mv "$sorted_file" "$output_file"
}

upgrade_haproxy_routes_transaction() {
    local routes_file="$1" candidate_file rendered_file parsed_file

    candidate_file="$(mktemp)"
    rendered_file="$(mktemp)"
    parsed_file="$(mktemp)"
    if ! build_haproxy_upgraded_routes "$routes_file" "$candidate_file" ||
        ! render_haproxy_routes_config "$candidate_file" "$rendered_file"; then
        rm -f "$candidate_file" "$rendered_file" "$parsed_file"
        return 1
    fi
    ensure_haproxy_package || {
        rm -f "$candidate_file" "$rendered_file" "$parsed_file"
        return 1
    }
    if ! "${SUDO[@]}" haproxy -c -f "$rendered_file" >> "$LOG_FILE" 2>&1; then
        rm -f "$candidate_file" "$rendered_file" "$parsed_file"
        fail "HAProxy upgrade candidate не прошёл haproxy -c; текущий config не изменён"
        return 1
    fi
    extract_haproxy_routes "$rendered_file" > "$parsed_file"
    if ! haproxy_routes_round_trip_equal "$candidate_file" "$parsed_file"; then
        rm -f "$candidate_file" "$rendered_file" "$parsed_file"
        fail "HAProxy upgrade candidate не прошёл round-trip; текущий config не изменён"
        return 1
    fi
    rm -f "$rendered_file" "$parsed_file"

    if apply_haproxy_routes_config "$candidate_file"; then
        sync_haproxy_firewall "$candidate_file" "$routes_file"
        ensure_haproxy_guard || warn "HAProxy обновлён, но автолечение не установилось"
        cp "$candidate_file" "$routes_file"
        rm -f "$candidate_file"
        ok "HAProxy обновлён: маршруты сохранены, input=output, backend maxconn=${HAPROXY_BACKEND_MAXCONN}"
        (( HAPROXY_UPGRADE_MOVED == 0 )) || ok "Приведено к единому IP маршрутов: ${HAPROXY_UPGRADE_MOVED}"
        return 0
    fi
    rm -f "$candidate_file"
    return 1
}

upgrade_haproxy_if_configured() {
    local routes_file rc

    haproxy_mode_supported || return 0
    "${SUDO[@]}" test -s "$HAPROXY_CONFIG_FILE" 2>/dev/null || return 0
    routes_file="$(mktemp)"
    extract_haproxy_routes > "$routes_file"
    if [[ ! -s "$routes_file" ]]; then
        rm -f "$routes_file"
        warn "HAProxy config существует, но маршруты не распознаны; автоматическая миграция пропущена"
        return 0
    fi
    if upgrade_haproxy_routes_transaction "$routes_file"; then
        rc=0
    else
        rc=$?
    fi
    rm -f "$routes_file"
    return "$rc"
}

update_haproxy_existing_config() {
    header
    require_haproxy_mode
    need_root
    local routes_file rc

    if ! "${SUDO[@]}" test -s "$HAPROXY_CONFIG_FILE" 2>/dev/null; then
        warn "HAProxy config ещё не создан. Открой меню HAProxy и выбери «Добавить маршрут»."
        return 0
    fi

    routes_file="$(mktemp)"
    extract_haproxy_routes > "$routes_file"
    if [[ ! -s "$routes_file" ]]; then
        rm -f "$routes_file"
        fail "Не смог распознать маршруты в текущем HAProxy config. Конфиг не изменён."
        return 1
    fi
    if upgrade_haproxy_routes_transaction "$routes_file"; then
        rc=0
    else
        rc=$?
    fi
    rm -f "$routes_file"
    return "$rc"
}

HAPROXY_PREPARE_IP_COUNT=0
HAPROXY_PREPARE_IP_LIST=""
HAPROXY_PREPARE_WILDCARDS=0
HAPROXY_PREPARE_ROUTES_BEFORE=0
HAPROXY_PREPARE_ROUTES_AFTER=0

build_haproxy_multi_ip_routes() {
    local routes_file="$1" output_file="$2" row ip interface
    local port target_pool sni source_ip server_maxconn listen_ip send_proxy_v2 key sorted_file
    local -a input_rows=() input_ips=()
    local -A emitted=()

    HAPROXY_PREPARE_IP_COUNT=0
    HAPROXY_PREPARE_IP_LIST=""
    HAPROXY_PREPARE_WILDCARDS=0
    HAPROXY_PREPARE_ROUTES_BEFORE=0
    HAPROXY_PREPARE_ROUTES_AFTER=0
    mapfile -t input_rows < <(list_haproxy_preparable_input_ips)
    for row in "${input_rows[@]}"; do
        IFS=$'\t' read -r ip interface <<< "$row"
        validate_ipv4 "$ip" || continue
        input_ips+=("$ip")
        HAPROXY_PREPARE_IP_LIST+="${HAPROXY_PREPARE_IP_LIST:+, }${ip} (${interface})"
    done
    HAPROXY_PREPARE_IP_COUNT="${#input_ips[@]}"
    (( HAPROXY_PREPARE_IP_COUNT > 0 )) || {
        fail "Не найдено рабочих IPv4 для адресных HAProxy listener"
        return 1
    }

    : > "$output_file"
    while IFS=$'\t' read -r port target_pool sni source_ip server_maxconn listen_ip send_proxy_v2; do
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        HAPROXY_PREPARE_ROUTES_BEFORE=$(( HAPROXY_PREPARE_ROUTES_BEFORE + 1 ))
        listen_ip="$(haproxy_route_listen_ip "$listen_ip")"
        if [[ "$listen_ip" == "*" ]]; then
            HAPROXY_PREPARE_WILDCARDS=$(( HAPROXY_PREPARE_WILDCARDS + 1 ))
            for ip in "${input_ips[@]}"; do
                key="${ip}|${port}"
                if [[ -n "${emitted[$key]+x}" ]]; then
                    fail "Нельзя безопасно разложить *:${port}: маршрут ${ip}:${port} уже существует"
                    return 1
                fi
                emitted[$key]=1
                print_haproxy_route "$port" "$target_pool" "$sni" \
                    "${source_ip:-default}" "${server_maxconn:-default}" "$ip" "${send_proxy_v2:-0}" >> "$output_file"
                HAPROXY_PREPARE_ROUTES_AFTER=$(( HAPROXY_PREPARE_ROUTES_AFTER + 1 ))
            done
        else
            key="${listen_ip}|${port}"
            if [[ -n "${emitted[$key]+x}" ]]; then
                fail "В конфиге повторяется HAProxy listener ${listen_ip}:${port}"
                return 1
            fi
            emitted[$key]=1
            print_haproxy_route "$port" "$target_pool" "$sni" \
                "${source_ip:-default}" "${server_maxconn:-default}" "$listen_ip" "${send_proxy_v2:-0}" >> "$output_file"
            HAPROXY_PREPARE_ROUTES_AFTER=$(( HAPROXY_PREPARE_ROUTES_AFTER + 1 ))
        fi
    done < "$routes_file"

    (( HAPROXY_PREPARE_ROUTES_BEFORE > 0 && HAPROXY_PREPARE_ROUTES_AFTER > 0 )) || {
        fail "HAProxy маршруты для подготовки не найдены"
        return 1
    }
    sorted_file="$(mktemp)"
    sort -s -t $'\t' -k1,1n "$output_file" > "$sorted_file"
    mv "$sorted_file" "$output_file"
}

prepare_haproxy_multi_ip_config() {
    local routes_file="$1" next_file preview_file parsed_file answer current_valid=1 runtime_valid=1 missing=""

    ensure_haproxy_package
    next_file="$(mktemp)"
    preview_file="$(mktemp)"
    parsed_file="$(mktemp)"
    if ! "${SUDO[@]}" haproxy -c -f "$HAPROXY_CONFIG_FILE" >> "$LOG_FILE" 2>&1; then
        current_valid=0
    fi
    if command_exists ss && command_exists systemctl; then
        missing="$(haproxy_missing_listener_ports "$routes_file")"
        if [[ -n "$missing" ]] || ! run_systemctl_bounded 3 is-active --quiet haproxy 2>/dev/null; then
            runtime_valid=0
        fi
    fi
    if ! build_haproxy_multi_ip_routes "$routes_file" "$next_file" ||
        ! render_haproxy_routes_config "$next_file" "$preview_file" ||
        ! "${SUDO[@]}" haproxy -c -f "$preview_file" >> "$LOG_FILE" 2>&1; then
        rm -f "$next_file" "$preview_file" "$parsed_file"
        fail "Подготовленный HAProxy config не прошёл проверку. Текущий config не изменён."
        return 1
    fi
    extract_haproxy_routes "$preview_file" > "$parsed_file"
    if ! haproxy_routes_round_trip_equal "$next_file" "$parsed_file"; then
        rm -f "$next_file" "$preview_file" "$parsed_file"
        fail "Round-trip проверка HAProxy config не прошла. Текущий config не изменён."
        return 1
    fi

    echo
    echo -e "${BOLD}${PURPLE}[ ПРОВЕРКА И ПОДГОТОВКА HAPROXY ]${NC}"
    if (( current_valid == 1 )); then
        ok "Текущий config: синтаксис OK"
    else
        warn "Текущий config: haproxy -c вернул ошибку; исправленный candidate валиден"
    fi
    if (( runtime_valid == 1 )); then
        ok "Runtime: service и listener в норме"
    else
        missing="${missing//$'\n'/, }"
        warn "Runtime: HAProxy не active или не слушает ${missing:-настроенные адреса}"
    fi
    ok "Рабочие входные IP: ${HAPROXY_PREPARE_IP_COUNT}"
    printf '  %s\n' "$HAPROXY_PREPARE_IP_LIST"
    ok "Маршрутов сейчас: ${HAPROXY_PREPARE_ROUTES_BEFORE}"
    ok "Wildcard listener: ${HAPROXY_PREPARE_WILDCARDS}"
    ok "Маршрутов после подготовки: ${HAPROXY_PREPARE_ROUTES_AFTER}"
    ok "Candidate: haproxy -c и round-trip OK"

    if (( HAPROXY_PREPARE_WILDCARDS == 0 && current_valid == 1 && runtime_valid == 1 )); then
        rm -f "$next_file" "$preview_file" "$parsed_file"
        ok "Config уже подготовлен для отдельных IP:порт. Изменения не нужны."
        return 0
    fi

    echo
    if (( HAPROXY_PREPARE_WILDCARDS > 0 )); then
        warn "Wildcard будет разложен на отдельный listener для каждого указанного IP."
    else
        warn "Валидный candidate будет применён для восстановления runtime HAProxy."
    fi
    echo -ne "${YELLOW}Создать backup и применить candidate? [y/N]:${NC} "
    read -r answer
    if [[ "${answer,,}" != "y" && "${answer,,}" != "yes" && "${answer,,}" != "д" && "${answer,,}" != "да" ]]; then
        rm -f "$next_file" "$preview_file" "$parsed_file"
        warn "Изменения отменены"
        return 0
    fi

    if apply_haproxy_routes_config "$next_file"; then
        sync_haproxy_firewall "$next_file" "$routes_file"
        mv "$next_file" "$routes_file"
        rm -f "$preview_file" "$parsed_file"
        ok "HAProxy подготовлен для независимых IP:порт"
        return 0
    fi
    rm -f "$next_file" "$preview_file" "$parsed_file"
    return 1
}

HAPROXY_PIN_WILDCARDS=0
HAPROXY_PIN_PREVIEW=""

build_haproxy_source_pinned_routes() {
    local routes_file="$1" output_file="$2"
    local port target_pool sni source_ip server_maxconn listen_ip send_proxy_v2 target_ip key default_ip
    local -A exact_endpoints=() emitted_endpoints=()

    HAPROXY_PIN_WILDCARDS=0
    HAPROXY_PIN_PREVIEW=""
    default_ip="$(haproxy_default_source_ip)"
    : > "$output_file"

    while IFS=$'\t' read -r port target_pool sni source_ip server_maxconn listen_ip send_proxy_v2; do
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        listen_ip="$(haproxy_route_listen_ip "$listen_ip")" || {
            rm -f "$output_file"
            fail "Некорректный входной IP у маршрута на порту ${port}"
            return 1
        }
        [[ "$listen_ip" != "*" ]] || continue
        key="${listen_ip}|${port}"
        if [[ -n "${exact_endpoints[$key]+x}" ]]; then
            rm -f "$output_file"
            fail "В конфиге повторяется HAProxy listener ${listen_ip}:${port}"
            return 1
        fi
        exact_endpoints[$key]=1
    done < "$routes_file"

    while IFS=$'\t' read -r port target_pool sni source_ip server_maxconn listen_ip send_proxy_v2; do
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        source_ip="$(normalize_haproxy_source_ip "${source_ip:-default}" 2>/dev/null || true)"
        server_maxconn="$(normalize_haproxy_server_maxconn "${server_maxconn:-default}" 2>/dev/null || true)"
        listen_ip="$(haproxy_route_listen_ip "$listen_ip" 2>/dev/null || true)"
        if [[ -z "$source_ip" || -z "$server_maxconn" || -z "$listen_ip" ]]; then
            rm -f "$output_file"
            fail "Некорректный HAProxy-маршрут на порту ${port}"
            return 1
        fi

        if [[ "$listen_ip" == "*" ]]; then
            target_ip="$source_ip"
            [[ "$target_ip" != "default" ]] || target_ip="$default_ip"
            if ! validate_ipv4 "$target_ip" || ! haproxy_input_ip_available "$target_ip"; then
                rm -f "$output_file"
                fail "Нельзя перенести *:${port}: выходной IP ${target_ip:-не определён} не найден на машине"
                return 1
            fi
            key="${target_ip}|${port}"
            if [[ -n "${exact_endpoints[$key]+x}" || -n "${emitted_endpoints[$key]+x}" ]]; then
                rm -f "$output_file"
                fail "Нельзя перенести *:${port}: точечный listener ${target_ip}:${port} уже существует"
                return 1
            fi
            listen_ip="$target_ip"
            HAPROXY_PIN_WILDCARDS=$(( HAPROXY_PIN_WILDCARDS + 1 ))
            HAPROXY_PIN_PREVIEW+="${HAPROXY_PIN_PREVIEW:+$'\n'}*:${port} -> ${listen_ip}:${port}"
        fi

        key="${listen_ip}|${port}"
        if [[ -n "${emitted_endpoints[$key]+x}" ]]; then
            rm -f "$output_file"
            fail "В candidate повторяется HAProxy listener ${listen_ip}:${port}"
            return 1
        fi
        emitted_endpoints[$key]=1
        print_haproxy_route "$port" "$target_pool" "$sni" \
            "$source_ip" "$server_maxconn" "$listen_ip" "${send_proxy_v2:-0}" >> "$output_file" || {
            rm -f "$output_file"
            fail "Не удалось собрать точечный маршрут ${listen_ip}:${port}"
            return 1
        }
    done < "$routes_file"

    [[ -s "$output_file" ]] || {
        fail "HAProxy маршруты не найдены"
        return 1
    }
}

pin_haproxy_wildcards_to_source_ips() {
    local routes_file="$1" next_file preview_file parsed_file answer

    ensure_haproxy_package || return 1
    next_file="$(mktemp)"
    preview_file="$(mktemp)"
    parsed_file="$(mktemp)"
    if ! build_haproxy_source_pinned_routes "$routes_file" "$next_file"; then
        rm -f "$next_file" "$preview_file" "$parsed_file"
        return 1
    fi
    if (( HAPROXY_PIN_WILDCARDS == 0 )); then
        rm -f "$next_file" "$preview_file" "$parsed_file"
        ok "FULL-биндов нет: все HAProxy listener уже точечные"
        return 0
    fi
    if ! render_haproxy_routes_config "$next_file" "$preview_file" ||
        ! "${SUDO[@]}" haproxy -c -f "$preview_file" >> "$LOG_FILE" 2>&1; then
        rm -f "$next_file" "$preview_file" "$parsed_file"
        fail "Точечный HAProxy candidate не прошёл проверку. Текущий config не изменён."
        return 1
    fi
    extract_haproxy_routes "$preview_file" > "$parsed_file"
    if ! haproxy_routes_round_trip_equal "$next_file" "$parsed_file"; then
        rm -f "$next_file" "$preview_file" "$parsed_file"
        fail "Round-trip проверка точечного HAProxy candidate не прошла."
        return 1
    fi

    echo
    echo -e "${BOLD}${PURPLE}[ FULL -> ТОЧЕЧНЫЕ БИНДЫ ]${NC}"
    printf ' %s\n' "${HAPROXY_PIN_PREVIEW//$'\n'/$'\n '}"
    echo
    warn "Каждый FULL listener будет закреплён за его настроенным выходным IP."
    warn "Перед применением создаётся backup; при ошибке запуска вернётся предыдущий config."
    echo -ne "${YELLOW}Перенести ${HAPROXY_PIN_WILDCARDS} FULL-биндов? [y/N]:${NC} "
    read -r answer
    if [[ "${answer,,}" != "y" && "${answer,,}" != "yes" && "${answer,,}" != "д" && "${answer,,}" != "да" ]]; then
        rm -f "$next_file" "$preview_file" "$parsed_file"
        warn "Изменения отменены"
        return 0
    fi

    if apply_haproxy_routes_config "$next_file"; then
        sync_haproxy_firewall "$next_file" "$routes_file"
        mv "$next_file" "$routes_file"
        rm -f "$preview_file" "$parsed_file"
        ok "FULL-бинды перенесены на точечные IP:порт"
        check_haproxy_bindings "$routes_file" || true
        return 0
    fi
    rm -f "$next_file" "$preview_file" "$parsed_file"
    return 1
}

restore_haproxy_backup() {
    local routes_file="$1" choice answer selected index status current_copy current_routes restored_routes
    local had_current=0 was_disabled=0
    local -a backups=()

    HAPROXY_LAST_BACKUP=""
    mapfile -t backups < <(list_haproxy_backups | head -n 10)
    if (( ${#backups[@]} == 0 )); then
        fail "Сохранённых HAProxy backup нет: ${HAPROXY_BACKUP_DIR}"
        return 1
    fi

    echo
    echo -e "${BOLD}${PURPLE}[ HAPROXY BACKUPS ]${NC}"
    for index in "${!backups[@]}"; do
        status="checksum FAIL"
        verify_haproxy_backup "${backups[$index]}" && status="checksum OK"
        printf ' %d) %s | %s\n' "$(( index + 1 ))" "$(basename "${backups[$index]}")" "$status"
    done
    echo " 0) Назад"
    while true; do
        echo -ne "${PURPLE}>${NC} ${BOLD}Выберите backup:${NC} "
        read -r choice
        [[ "$choice" == "0" ]] && return 0
        if [[ "$choice" =~ ^[0-9]+$ ]]; then
            choice=$((10#$choice))
            if (( choice >= 1 && choice <= ${#backups[@]} )); then
                selected="${backups[$(( choice - 1 ))]}"
                break
            fi
        fi
        fail "Неверный выбор"
    done

    if ! verify_haproxy_backup "$selected"; then
        fail "Checksum backup не совпадает. Восстановление отменено."
        return 1
    fi
    ensure_haproxy_package
    if ! "${SUDO[@]}" haproxy -c -f "$selected" >> "$LOG_FILE" 2>&1; then
        fail "Backup не прошёл haproxy -c. Восстановление отменено."
        return 1
    fi

    restored_routes="$(mktemp)"
    current_copy="$(mktemp)"
    current_routes="$(mktemp)"
    extract_haproxy_routes "$selected" > "$restored_routes"
    if [[ ! -s "$restored_routes" ]]; then
        rm -f "$restored_routes" "$current_copy" "$current_routes"
        fail "Маршруты в backup не распознаны. Восстановление отменено."
        return 1
    fi

    echo
    warn "Будет восстановлен точный config: ${selected}"
    echo -ne "${YELLOW}Восстановить этот config и запустить HAProxy? [y/N]:${NC} "
    read -r answer
    if [[ "${answer,,}" != "y" && "${answer,,}" != "yes" && "${answer,,}" != "д" && "${answer,,}" != "да" ]]; then
        rm -f "$restored_routes" "$current_copy" "$current_routes"
        warn "Восстановление отменено"
        return 0
    fi

    if "${SUDO[@]}" test -s "$HAPROXY_CONFIG_FILE" 2>/dev/null; then
        had_current=1
        if ! "${SUDO[@]}" cat "$HAPROXY_CONFIG_FILE" > "$current_copy" || [[ ! -s "$current_copy" ]]; then
            rm -f "$restored_routes" "$current_copy" "$current_routes"
            fail "Не удалось сохранить текущий config перед восстановлением"
            return 1
        fi
        extract_haproxy_routes "$current_copy" > "$current_routes"
        if ! create_haproxy_persistent_backup "before-restore" "$HAPROXY_CONFIG_FILE"; then
            rm -f "$restored_routes" "$current_copy" "$current_routes"
            return 1
        fi
    fi
    "${SUDO[@]}" test -e "$HAPROXY_ROUTES_DISABLED_FILE" 2>/dev/null && was_disabled=1
    if ! reserve_haproxy_route_ports "$restored_routes"; then
        rm -f "$restored_routes" "$current_copy" "$current_routes"
        return 1
    fi

    stage "Восстанавливаю HAProxy backup"
    if ! "${SUDO[@]}" install -m 0644 "$selected" "$HAPROXY_CONFIG_FILE" >> "$LOG_FILE" 2>&1 ||
        ! run_systemctl_bounded 20 enable haproxy >> "$LOG_FILE" 2>&1 ||
        ! reload_haproxy_gracefully "$restored_routes"; then
        "${SUDO[@]}" cp -a "$HAPROXY_CONFIG_FILE" "${HAPROXY_CONFIG_FILE}.kto.failed-restore" >> "$LOG_FILE" 2>&1 || true
        if (( had_current == 1 )); then
            warn "Backup не запустился, возвращаю config, который был до восстановления."
            "${SUDO[@]}" install -m 0644 "$current_copy" "$HAPROXY_CONFIG_FILE" >> "$LOG_FILE" 2>&1 || true
            if [[ -s "$current_routes" ]]; then
                start_haproxy_cleanly "$current_routes" || true
            else
                run_systemctl_bounded 15 restart haproxy >> "$LOG_FILE" 2>&1 || true
            fi
        else
            warn "Backup не запустился, возвращаю состояние без маршрутов."
            "${SUDO[@]}" rm -f "$HAPROXY_CONFIG_FILE" >> "$LOG_FILE" 2>&1 || true
            run_systemctl_bounded 10 --no-block stop haproxy >> "$LOG_FILE" 2>&1 || true
            run_systemctl_bounded 20 disable haproxy >> "$LOG_FILE" 2>&1 || true
            if (( was_disabled == 0 )); then
                "${SUDO[@]}" rm -f "$HAPROXY_ROUTES_DISABLED_FILE" >> "$LOG_FILE" 2>&1 || true
            fi
        fi
        rm -f "$restored_routes" "$current_copy" "$current_routes"
        fail "Восстановление не применено; предыдущий config возвращён"
        return 1
    fi

    "${SUDO[@]}" rm -f "$HAPROXY_ROUTES_DISABLED_FILE" >> "$LOG_FILE" 2>&1 || true
    sync_haproxy_firewall "$restored_routes" "$current_routes"
    ensure_haproxy_guard || warn "Backup восстановлен, но автолечение не установилось"
    cp "$restored_routes" "$routes_file"
    rm -f "$restored_routes" "$current_copy" "$current_routes"
    ok "HAProxy backup восстановлен"
    ok "Config: ${selected}"
    [[ -z "$HAPROXY_LAST_BACKUP" ]] || ok "Backup предыдущего config: ${HAPROXY_LAST_BACKUP}"
}

haproxy_routes_bulk_menu() {
    local routes_file="$1"
    local header_text="" cursor=0

    while true; do
        header_text="$(print_haproxy_routes "$routes_file")"$'\n'
        MENU_LABELS=(
            "Добавить или заменить backend-пул"
            "Массово добавить backend по следующим портам"
            "Заменить SNI у всех маршрутов"
            "Удалить ВСЕ маршруты и остановить HAProxy"
        )
        MENU_ACTIONS=("pool" "sequential" "replace-sni" "delete-all")
        menu_select "HAPROXY: ПУЛЫ И МАССОВЫЕ ОПЕРАЦИИ" "Назад" "$header_text" "$cursor"
        cursor="$MENU_SELECTED_INDEX"

        case "$MENU_SELECTED_ACTION" in
            pool) add_haproxy_pool_route "$routes_file" || true; menu_pause ;;
            sequential) add_haproxy_sequential_routes "$routes_file" || true; menu_pause ;;
            replace-sni) replace_all_haproxy_sni "$routes_file" || true; menu_pause ;;
            delete-all) delete_all_haproxy_routes "$routes_file" || true; menu_pause ;;
            __back__|__eof__) return 0 ;;
            *)
                fail "Неверный выбор"
                if ! menu_is_interactive; then
                    return 1
                fi
                ;;
        esac
    done
}

haproxy_maintenance_menu() {
    local routes_file="$1"
    local header_text="" cursor=0

    while true; do
        header_text="$(print_haproxy_routes "$routes_file")"$'\n'
        MENU_LABELS=(
            "Проверить бинды"
            "Полная диагностика HAProxy"
            "Обновить HAProxy, сохранив маршруты"
            "Восстановить HAProxy backup"
            "Аварийно стабилизировать HAProxy"
            "Автолечение HAProxy ›"
        )
        MENU_ACTIONS=("bindings" "diagnose" "upgrade" "restore" "stabilize" "guard")
        menu_select "HAPROXY: ДИАГНОСТИКА И ОБСЛУЖИВАНИЕ" "Назад" "$header_text" "$cursor"
        cursor="$MENU_SELECTED_INDEX"

        case "$MENU_SELECTED_ACTION" in
            bindings) check_haproxy_bindings "$routes_file" || true; menu_pause ;;
            diagnose) diagnose_haproxy || true; menu_pause ;;
            upgrade)
                if [[ -s "$routes_file" ]]; then
                    upgrade_haproxy_routes_transaction "$routes_file" || true
                else
                    warn "Сначала добавь хотя бы один маршрут"
                fi
                menu_pause
                ;;
            restore) restore_haproxy_backup "$routes_file" || true; menu_pause ;;
            stabilize) stabilize_haproxy_interactive || true; menu_pause ;;
            guard) haproxy_guard_menu || true ;;
            __back__|__eof__) return 0 ;;
            *)
                fail "Неверный выбор"
                if ! menu_is_interactive; then
                    return 1
                fi
                ;;
        esac
    done
}

haproxy_menu() {
    header
    require_haproxy_mode
    need_root
    local routes_file header_text="" cursor=0
    routes_file="$(mktemp)"

    if "${SUDO[@]}" test -s "$HAPROXY_CONFIG_FILE" 2>/dev/null; then
        extract_haproxy_routes > "$routes_file"
        if [[ ! -s "$routes_file" ]]; then
            rm -f "$routes_file"
            fail "Текущий HAProxy config не распознан. Автоматически перезаписывать его не буду."
            return 1
        fi
    fi

    while true; do
        header_text="$(print_haproxy_routes "$routes_file")"$'\n'
        MENU_LABELS=(
            "Изменить маршрут, backend, SNI или IP"
            "Добавить маршрут (входной IP = выходному IP)"
            "Удалить маршрут"
            "Пулы, SNI и массовые операции ›"
            "Ограничить скорость по входному IP ›"
            "Диагностика и обслуживание ›"
        )
        MENU_ACTIONS=("edit" "add" "delete" "bulk" "bandwidth" "maintenance")
        menu_select "HAPROXY" "Назад" "$header_text" "$cursor"
        cursor="$MENU_SELECTED_INDEX"

        case "$MENU_SELECTED_ACTION" in
            edit) edit_haproxy_route "$routes_file" || true; menu_pause ;;
            add) add_haproxy_route "$routes_file" || true; menu_pause ;;
            delete) delete_haproxy_route "$routes_file" || true; menu_pause ;;
            bulk) haproxy_routes_bulk_menu "$routes_file" || true ;;
            bandwidth) haproxy_bandwidth_menu || true ;;
            maintenance) haproxy_maintenance_menu "$routes_file" || true ;;
            __back__|__eof__)
                rm -f "$routes_file"
                return 0
                ;;
            *)
                fail "Неверный выбор"
                if ! menu_is_interactive; then
                    rm -f "$routes_file"
                    return 1
                fi
                ;;
        esac
    done
}

install_haproxy() {
    haproxy_menu
}

nginx_menu() {
    need_root
    stage "Готовлю мастер Nginx: WS + TLS"
    apt_install_with_update_if_missing python3 || return 1
    if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))'; then
        fail "Мастеру Nginx нужен Python 3.10+ (например, Ubuntu 22.04/24.04 или Debian 12+)"
        return 1
    fi
    if ! install_asset_file scripts/kto-nginx.py "$NGINX_MANAGER" 0755 bounded; then
        "${SUDO[@]}" test -s "$NGINX_MANAGER" || return 1
        warn "Не удалось обновить мастер; использую ранее установленный локальный Nginx manager"
    fi
    "${SUDO[@]}" python3 "$NGINX_MANAGER" "${1:-menu}"
}

torrent_guard_installed() {
    "${SUDO[@]}" test -x "$TORRENT_GUARD_CLI" &&
        "${SUDO[@]}" test -s "$TORRENT_GUARD_PREFIX/guard.py" &&
        "${SUDO[@]}" test -s "$TORRENT_GUARD_CONFIG" &&
        "${SUDO[@]}" grep -Fxq kto-torrent-guard-v1 "$TORRENT_GUARD_PREFIX/.owner" 2>/dev/null
}

torrent_guard_require_installed() {
    if ! torrent_guard_installed; then
        fail "Нет полной установки KTO Torrent Guard. Выбери установку; чужие файлы не удаляю."
        return 1
    fi
}

torrent_guard_confirm_enforce() {
    local answer
    warn "Блокируются BitTorrent handshake, трекеры (HTTP/UDP), DHT и пойманные peer:port (TCP RST + DROP)."
    warn "SSH, Xray, Hysteria2, WARP и локальные сети защищены; на портах 53/80/443/853 банятся только совпавшие пакеты/потоки."
    printf 'Включить блокировку с автозапуском после перезагрузки? [y/N]: '
    read -r answer || return 1
    [[ "$answer" == y || "$answer" == Y ]] || return 1
}

torrent_guard_observe() {
    torrent_guard_require_installed || return 1
    if run_systemctl_bounded 10 is-active --quiet kto-torrent-guard.service; then
        run_bounded_command 30 "${SUDO[@]}" "$TORRENT_GUARD_CLI" observe || return 1
    else
        # A stopped installation must not briefly enforce its previous mode on restart.
        "${SUDO[@]}" python3 - "$TORRENT_GUARD_CONFIG" <<'PY' || return 1
import json
import os
from pathlib import Path
import sys
import tempfile
path = Path(sys.argv[1])
settings = json.loads(path.read_text(encoding="utf-8"))
if settings.get("mode") not in ("observe", "enforce"):
    raise ValueError("invalid torrent guard mode")
settings["mode"] = "observe"
fd, temporary = tempfile.mkstemp(prefix=".kto-torrent-", dir=path.parent)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as output:
        json.dump(settings, output)
        output.write("\n")
    os.replace(temporary, path)
finally:
    if os.path.exists(temporary):
        os.unlink(temporary)
PY
    fi
    run_systemctl_bounded 40 enable --now kto-torrent-guard.service || return 1
    local file name attempt
    for file in "$TORRENT_GUARD_PREFIX"/capture/*.conf; do
        [[ -f "$file" ]] || continue
        name=${file##*/}; name=${name%.conf}
        [[ "$name" =~ ^[a-zA-Z0-9_.-]{1,15}$ && "$name" != lo ]] || return 1
        run_systemctl_bounded 40 enable --now "kto-torrent-capture@$name.service" || return 1
    done
    for (( attempt=0; attempt<20; attempt++ )); do
        if run_bounded_command 10 "${SUDO[@]}" "$TORRENT_GUARD_CLI" status >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    fail "Торрент-блокер не готов. Проверь статус и логи; блокировка не включена."
    return 1
}

torrent_guard_enable() {
    torrent_guard_require_installed || return 1
    torrent_guard_observe || return 1
    # Require v3 engine (kernel nftables + peer:port bans) before enabling via menu.
    if ! "${SUDO[@]}" python3 - "$TORRENT_GUARD_STATUS" <<'PY'
import json
from pathlib import Path
import sys
state = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
if state.get("version") != 3:
    raise ValueError("update the guard to v3 first")
PY
    then
        fail "Нужно обновить торрент-блокер до v3 (пункт 1)."
        return 1
    fi
    if ! run_bounded_command 30 "${SUDO[@]}" "$TORRENT_GUARD_CLI" enforce; then
        warn "Включение не подтверждено; возвращаю наблюдение."
        if ! run_bounded_command 30 "${SUDO[@]}" "$TORRENT_GUARD_CLI" observe; then
            run_bounded_command 90 "${SUDO[@]}" "$TORRENT_GUARD_CLI" stop || true
            fail "Не удалось подтвердить наблюдение; проверь статус остановки и логи."
        fi
        return 1
    fi
    ok "Блокировка включена; режим сохранён после перезагрузки."
}

torrent_guard_setup() (
    local target="${1:-observe}" engine="${2:-kernel}" asset file directory interfaces ports value
    local -a options=(--mode observe) values=() extra_py_args=()
    [[ "$target" == observe || "$target" == enforce ]] || return 1
    [[ "$engine" == kernel || "$engine" == hybrid ]] || return 1
    if [[ "$target" == enforce ]]; then
        torrent_guard_confirm_enforce || return 0
    fi
    warn "Ставь на конечную выходную ноду: внутри зашифрованного прокида торрент не виден."
    if torrent_guard_installed && [[ "$engine" == kernel ]]; then
        asset=scripts/tune-torrent-capture.py
        stage "Обновлю KTO Torrent Guard до v3 без пересборки; результат сначала в observe"
    elif torrent_guard_installed && [[ "$engine" == hybrid ]]; then
        asset=scripts/install-torrent-guard.sh
        options=(--add-ndpi)
        echo 'Усиленный режим (Kernel + nDPI): Ubuntu/Debian x86_64/arm64; сборка nDPId в 2 потока, нужно 1.5 GB на диске.'
        printf 'Интерфейсы выхода через пробел/запятую [Enter = default routes + warp]: '
        read -r interfaces || return 0
        IFS=$', \t' read -r -a values <<< "$interfaces"
        for value in "${values[@]+"${values[@]}"}"; do
            [[ -n "$value" ]] || continue
            if [[ ! "$value" =~ ^[a-zA-Z0-9_.-]{1,15}$ || "$value" == lo ]]; then
                fail "Некорректный интерфейс: $value"
                return 1
            fi
            options+=(--interface "$value")
        done
    else
        asset=scripts/install-torrent-guard.sh
        options+=(--engine "$engine")
        if [[ "$engine" == hybrid ]]; then
            echo 'Усиленный режим (Kernel + nDPI): Ubuntu/Debian x86_64/arm64; сборка nDPId в 2 потока, нужно 1.5 GB на диске.'
            printf 'Интерфейсы выхода через пробел/запятую [Enter = default routes + warp]: '
            read -r interfaces || return 0
            IFS=$', \t' read -r -a values <<< "$interfaces"
            for value in "${values[@]+"${values[@]}"}"; do
                [[ -n "$value" ]] || continue
                if [[ ! "$value" =~ ^[a-zA-Z0-9_.-]{1,15}$ || "$value" == lo ]]; then
                    fail "Некорректный интерфейс: $value"
                    return 1
                fi
                options+=(--interface "$value")
            done
        else
            echo 'Быстрый Kernel-режим (nftables, 0 RAM, установка за пару секунд; без компиляции).'
        fi
        printf 'Доп. входные UDP-порты (если автоопределение их не покроет) [Enter = авто]: '
        read -r ports || return 0
        IFS=$', \t' read -r -a values <<< "$ports"
        for value in "${values[@]+"${values[@]}"}"; do
            [[ -n "$value" ]] || continue
            if [[ ! "$value" =~ ^[0-9]{1,5}$ ]] || (( 10#$value < 1 || 10#$value > 65535 )); then
                fail "Некорректный UDP-порт: $value"
                return 1
            fi
            options+=(--protect-udp "$value")
        done
    fi
    umask 077
    directory="$(mktemp -d)" || return 1
    file="$directory/setup"
    trap 'rm -f -- "$file"; rmdir -- "$directory"' EXIT
    stage "Загружаю $asset (с ограничением времени)"
    install_asset_file "$asset" "$file" 0644 bounded || return 1
    if [[ -n "${SCRIPT_DIR:-}" && -f "${SCRIPT_DIR}/scripts/kto-torrent-guard.py" ]]; then
        extra_py_args+=(--local-guard "${SCRIPT_DIR}/scripts/kto-torrent-guard.py")
        options+=(--local-guard "${SCRIPT_DIR}/scripts/kto-torrent-guard.py")
    fi
    if [[ "$asset" == *.py ]]; then
        "${SUDO[@]}" python3 -c 'import ast,sys; ast.parse(open(sys.argv[1], encoding="utf-8").read())' "$file" || return 1
        stage "Отключаю блокировку на время обновления; Xray и SSH не перезапускаются"
        torrent_guard_observe || return 1
        if (( ${#SUDO[@]} > 0 )); then
            if ! "${SUDO[@]}" env "KTO_RAW_BASE=${KTO_RAW_BASE:-}" python3 "$file" "${extra_py_args[@]+"${extra_py_args[@]}"}"; then
                fail "Обновление не завершено. Автоматически блокировку не включаю; проверь статус и логи."
                return 1
            fi
        else
            if ! KTO_RAW_BASE="${KTO_RAW_BASE:-}" python3 "$file" "${extra_py_args[@]+"${extra_py_args[@]}"}"; then
                fail "Обновление не завершено. Автоматически блокировку не включаю; проверь статус и логи."
                return 1
            fi
        fi
    else
        "${SUDO[@]}" bash -n "$file" || return 1
        if [[ "$engine" == hybrid ]]; then
            stage "Проверяю изоляцию nftables и собираю nDPId"
        else
            stage "Проверяю изоляцию nftables и устанавливаю Kernel-блокер"
        fi
        "${SUDO[@]}" env "SSH_CONNECTION=${SSH_CONNECTION:-}" "KTO_RAW_BASE=${KTO_RAW_BASE:-}" bash "$file" "${options[@]}" || return 1
    fi
    if [[ "$target" == enforce ]]; then
        torrent_guard_enable || return 1
    else
        ok "Установлено в режиме наблюдения. Для включения блокировки выбери пункт 2."
    fi
    "${SUDO[@]}" "$TORRENT_GUARD_CLI" status
)

torrent_guard_summary_line() {
    if ! torrent_guard_installed; then
        echo "[Не установлен]"
        return 0
    fi
    "${SUDO[@]}" python3 - "$TORRENT_GUARD_CONFIG" "$TORRENT_GUARD_STATUS" <<'PY' 2>/dev/null || echo "[Установлен]"
import json
from pathlib import Path
import sys
cfg = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
engine = cfg.get("engine", "legacy")
mode = cfg.get("mode", "?")
extra = ""
status_path = Path(sys.argv[2])
if status_path.exists():
    st = json.loads(status_path.read_text(encoding="utf-8"))
    drops = st.get("kernel_drops", {}).get("total", 0)
    peers = st.get("active_kernel_peers", 0)
    extra = f" | v{st.get('version', '?')} | дропов: {drops} | peer-банов: {peers}"
print(f"[Установлен] движок: {engine} | режим: {mode}{extra}")
PY
}

torrent_guard_menu() {
    need_root
    local action="${1:-menu}" answer
    if [[ "$action" != menu ]]; then
        case "$action" in
            install|update) torrent_guard_setup observe kernel ;;
            setup) torrent_guard_setup enforce kernel ;;
            hybrid|add-ndpi) torrent_guard_setup enforce hybrid ;;
            hybrid-observe) torrent_guard_setup observe hybrid ;;
            kernel|remove-ndpi)
                torrent_guard_require_installed || return 1
                run_bounded_command 60 "${SUDO[@]}" "$TORRENT_GUARD_CLI" remove-ndpi
                ;;
            enforce) torrent_guard_confirm_enforce && torrent_guard_enable ;;
            observe) torrent_guard_observe ;;
            status) torrent_guard_require_installed && run_bounded_command 15 "${SUDO[@]}" "$TORRENT_GUARD_CLI" status ;;
            logs) torrent_guard_require_installed && run_bounded_command 15 "${SUDO[@]}" journalctl -u kto-torrent-guard -u 'kto-torrent-capture@*' -n 80 --no-pager ;;
            stop) torrent_guard_require_installed && run_bounded_command 90 "${SUDO[@]}" "$TORRENT_GUARD_CLI" stop ;;
            uninstall)
                torrent_guard_require_installed || return 1
                printf 'Удалить только KTO Torrent Guard, его правила и службы? [y/N]: '
                read -r answer || return 0
                [[ "$answer" == y || "$answer" == Y ]] || return 0
                run_bounded_command 90 "${SUDO[@]}" "$TORRENT_GUARD_CLI" uninstall
                ;;
            *) fail "Команды: torrent-guard [install|update|setup|hybrid|kernel|enforce|observe|status|logs|stop|uninstall]"; return 1 ;;
        esac
        return $?
    fi
    local header_text="" cursor=0
    while true; do
        header_text="На конечной выходной ноде; режет BitTorrent/DHT/трекеры в ядре (TCP RST + DROP)."
        header_text+=$'\n'"$(torrent_guard_summary_line)"$'\n'

        MENU_LABELS=(
            "Установить / обновить и включить (Kernel, 0 RAM)"
            "Включить блокировку (с автозапуском)"
            "Отключить блокировку (режим наблюдения)"
            "Усиленный режим: подключить nDPI (MSE / uTP)"
            "Отключить nDPI (оставить только Kernel)"
            "Статус и счётчики блокировок"
            "Последние логи"
            "Удалить торрент-блокер"
        )
        MENU_ACTIONS=("setup" "enforce" "observe" "hybrid" "kernel" "status" "logs" "uninstall")
        menu_select "ТОРРЕНТ-БЛОКЕР (KERNEL + nDPI)" "Назад" "$header_text" "$cursor"
        cursor="$MENU_SELECTED_INDEX"

        case "$MENU_SELECTED_ACTION" in
            setup) torrent_guard_menu setup || true; menu_pause ;;
            enforce) torrent_guard_menu enforce || true; menu_pause ;;
            observe) torrent_guard_menu observe || true; menu_pause ;;
            hybrid) torrent_guard_menu hybrid || true; menu_pause ;;
            kernel) torrent_guard_menu kernel || true; menu_pause ;;
            status) torrent_guard_menu status || true; menu_pause ;;
            logs) torrent_guard_menu logs || true; menu_pause ;;
            uninstall) torrent_guard_menu uninstall || true; menu_pause ;;
            __back__|__eof__) return 0 ;;
            *)
                warn "Неверный выбор"
                if ! menu_is_interactive; then
                    return 0
                fi
                ;;
        esac
    done
}

server_cleanup_menu() {
    need_root
    if ! command_exists python3 || ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))'; then
        fail "Для безопасной очистки нужен Python 3.10+. Пакеты автоматически не устанавливаю."
        return 1
    fi
    if [[ ! -f "${SCRIPT_DIR}/scripts/kto-server-cleanup.py" ]] && ! command_exists curl; then
        if "${SUDO[@]}" test -s "$CLEANUP_MANAGER"; then
            warn "curl не установлен; использую локальный мастер очистки"
        else
            fail "Нет curl и локального мастера очистки. Запусти из полного репозитория."
            return 1
        fi
    elif ! install_asset_file scripts/kto-server-cleanup.py "$CLEANUP_MANAGER" 0755 bounded; then
        "${SUDO[@]}" test -s "$CLEANUP_MANAGER" || return 1
        warn "Обновление не удалось; использую локальный мастер очистки"
    fi
    "${SUDO[@]}" python3 -c 'import ast,sys; ast.parse(open(sys.argv[1], encoding="utf-8").read())' "$CLEANUP_MANAGER" || return 1
    "${SUDO[@]}" python3 "$CLEANUP_MANAGER" "${1:-menu}"
}

enable_ssh_password() {
    need_root
    if ! command_exists python3 || ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))'; then
        fail "Для режима SSH-пароля нужен Python 3.10+. Автоматической установки пакетов нет."
        return 1
    fi
    if [[ ! -f "${SCRIPT_DIR}/scripts/kto-ssh-password.py" ]] && ! command_exists curl; then
        if ! "${SUDO[@]}" test -s "$SSH_PASSWORD_MANAGER"; then
            fail "Нет curl и локального мастера SSH-пароля. Запусти из полного репозитория."
            return 1
        fi
        warn "Использую локальный мастер SSH-пароля"
    elif ! install_asset_file scripts/kto-ssh-password.py "$SSH_PASSWORD_MANAGER" 0755 bounded; then
        "${SUDO[@]}" test -s "$SSH_PASSWORD_MANAGER" || return 1
        warn "Обновление не удалось; использую локальный мастер SSH-пароля"
    fi
    "${SUDO[@]}" python3 -c 'import ast,sys; ast.parse(open(sys.argv[1], encoding="utf-8").read())' "$SSH_PASSWORD_MANAGER" || return 1
    "${SUDO[@]}" python3 "$SSH_PASSWORD_MANAGER" --connection "${SSH_CONNECTION:-}"
}

return_root_access() {
    local caller_user
    need_root
    if ! command_exists python3 || ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))'; then
        fail "Для возвращения root нужен Python 3.8+."
        return 1
    fi
    if [[ ! -f "${SCRIPT_DIR}/scripts/kto-return-root.py" ]] && ! command_exists curl; then
        if ! "${SUDO[@]}" test -s "$RETURN_ROOT_MANAGER"; then
            fail "Нет curl и локального мастера возвращения root. Запусти из полного репозитория."
            return 1
        fi
        warn "Использую локальный мастер возвращения root"
    elif ! install_asset_file scripts/kto-return-root.py "$RETURN_ROOT_MANAGER" 0755 bounded; then
        "${SUDO[@]}" test -s "$RETURN_ROOT_MANAGER" || return 1
        warn "Обновление не удалось; использую локальный мастер возвращения root"
    fi
    "${SUDO[@]}" python3 -c 'import ast,sys; ast.parse(open(sys.argv[1], encoding="utf-8").read())' "$RETURN_ROOT_MANAGER" || return 1
    caller_user="${SUDO_USER:-$(id -un 2>/dev/null || true)}"
    "${SUDO[@]}" python3 "$RETURN_ROOT_MANAGER" \
        --connection "${SSH_CONNECTION:-}" \
        --caller-user "$caller_user" \
        --base-key "${KTO_ROOT_BASE_PUBLIC_KEY:-}" \
        "$@"
}

configure_ssh_port_and_key() {
    local caller_user
    need_root
    if ! command_exists python3 || ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))'; then
        fail "Для смены SSH-порта и настройки входа по ключу нужен Python 3.8+."
        return 1
    fi
    if [[ ! -f "${SCRIPT_DIR}/scripts/kto-ssh-port-key.py" ]] && ! command_exists curl; then
        if ! "${SUDO[@]}" test -s "$SSH_PORT_KEY_MANAGER"; then
            fail "Нет curl и локального мастера смены SSH-порта. Запусти из полного репозитория."
            return 1
        fi
        warn "Использую локальный мастер смены SSH-порта"
    elif ! install_asset_file scripts/kto-ssh-port-key.py "$SSH_PORT_KEY_MANAGER" 0755 bounded; then
        "${SUDO[@]}" test -s "$SSH_PORT_KEY_MANAGER" || return 1
        warn "Обновление не удалось; использую локальный мастер смены SSH-порта"
    fi
    "${SUDO[@]}" python3 -c 'import ast,sys; ast.parse(open(sys.argv[1], encoding="utf-8").read())' "$SSH_PORT_KEY_MANAGER" || return 1
    caller_user="${SUDO_USER:-$(id -un 2>/dev/null || true)}"
    "${SUDO[@]}" python3 "$SSH_PORT_KEY_MANAGER" \
        --base-key "${KTO_ROOT_BASE_PUBLIC_KEY:-}" \
        --connection "${SSH_CONNECTION:-}" \
        --caller-user "$caller_user" \
        --exclude-port "${NODE_PORT:-2222}" \
        "$@" || return 1
    install_ssh_firewall_guard || true
}

configure_ssh_key_only() {
    local has_port_arg=0 arg
    for arg in "$@"; do
        case "$arg" in
            --port|--port=*|--random|random|auto|[0-9]*)
                has_port_arg=1
                break
                ;;
        esac
    done
    if (( has_port_arg )); then
        configure_ssh_port_and_key --all-users "$@"
    else
        configure_ssh_port_and_key --keep-port --all-users "$@"
    fi
}

mobile443_lte_ports_from_routes() {
    local routes_file="$1"
    awk -F '\t' '$1 ~ /^[0-9]+$/ && $1 >= 1 && $1 <= 65535 { print $1 }' "$routes_file" 2>/dev/null |
        sort -n -u | paste -sd ' ' -
}

mobile443_lte_configured() {
    "${SUDO[@]}" test -s "$MOBILE443_CONFIG" 2>/dev/null &&
        "${SUDO[@]}" grep -Eq '^ENABLE_MOBILE_ALLOW=(true|"true")$' "$MOBILE443_CONFIG" 2>/dev/null
}

mobile443_lte_ports_include() {
    local ports="$1" wanted="$2"
    [[ " $ports " == *" $wanted "* ]]
}

install_mobile443_manager() {
    install_asset_file scripts/kto-mobile443.sh "$MOBILE443_MANAGER" 0755
}

ensure_mobile443_manager() {
    if "${SUDO[@]}" test -x "$MOBILE443_MANAGER" 2>/dev/null &&
        "${SUDO[@]}" grep -Fqx "MOBILE443_BUILD=\"${SCRIPT_BUILD}\"" "$MOBILE443_MANAGER" 2>/dev/null; then
        return 0
    fi
    install_mobile443_manager
}

enable_mobile443_lte() {
    header
    require_whitelist_mode
    need_root
    local routes_file ports ssh_port

    routes_file="$(mktemp)"
    extract_haproxy_routes > "$routes_file"
    ports="$(mobile443_lte_ports_from_routes "$routes_file" 2>/dev/null || true)"
    rm -f "$routes_file"
    if [[ -z "$ports" ]]; then
        fail "Сначала настрой хотя бы один HAProxy-порт"
        return 1
    fi

    ssh_port="$(detect_ssh_port)"
    if mobile443_lte_ports_include "$ports" "$ssh_port"; then
        fail "Порт ${ssh_port} занят SSH. LTE-фильтр не включён, чтобы не потерять доступ к серверу."
        return 1
    fi

    if ! whitelist_ipv6_disabled; then
        stage "Отключаю IPv6 для whitelist-режима"
        opt_ipv6_mode_guard
        if ! whitelist_ipv6_disabled; then
            fail "Не удалось отключить IPv6. LTE-фильтр не включён."
            return 1
        fi
    fi

    if "${SUDO[@]}" test -x "$HAPROXY_FASTPATH_SCRIPT" 2>/dev/null; then
        disable_haproxy_fastpath || true
    fi
    if ! install_mobile443_manager; then
        return 1
    fi
    if ! "${SUDO[@]}" "$MOBILE443_MANAGER" enable "$ports"; then
        return 1
    fi
}

disable_mobile443_lte() {
    header
    require_whitelist_mode
    need_root
    ensure_mobile443_manager || return 1
    "${SUDO[@]}" "$MOBILE443_MANAGER" disable
}

print_mobile443_lte_status() {
    ensure_mobile443_manager || return 1
    "${SUDO[@]}" "$MOBILE443_MANAGER" status
}

show_mobile443_lte_status() {
    header
    require_whitelist_mode
    need_root
    print_mobile443_lte_status
}

mobile443_lte_menu() {
    require_whitelist_mode
    need_root
    local answer="" header_text="" cursor=0
    if ! mobile443_lte_configured; then
        enable_mobile443_lte || true
        menu_pause
        return 0
    fi

    while true; do
        if ! header_text="$(print_mobile443_lte_status)"; then
            fail "Не удалось прочитать состояние LTE-фильтра"
            menu_pause
            return 0
        fi
        header_text+=$'\n'

        MENU_LABELS=(
            "Обновить списки и синхронизировать HAProxy-порты"
            "Выключить режим \"Только LTE\""
        )
        MENU_ACTIONS=("sync" "disable")
        menu_select "РЕЖИМ \"ТОЛЬКО LTE\"" "Назад" "$header_text" "$cursor"
        cursor="$MENU_SELECTED_INDEX"

        case "$MENU_SELECTED_ACTION" in
            sync)
                enable_mobile443_lte || true
                menu_pause
                return 0
                ;;
            disable)
                echo -ne "${YELLOW}Отключить LTE-фильтр? [y/N]:${NC} "
                read -r answer || answer=""
                if [[ "${answer,,}" == "y" || "${answer,,}" == "yes" ]]; then
                    disable_mobile443_lte || true
                    menu_pause
                    return 0
                fi
                ;;
            __back__|__eof__) return 0 ;;
            *)
                fail "Неверный выбор"
                if ! menu_is_interactive; then
                    return 1
                fi
                ;;
        esac
    done
}

write_stats_collector_script() {
    install_asset_file scripts/kto-stats-collector.py "$STATS_COLLECTOR_SCRIPT" 0755
}

write_stats_collector_service() {
    write_root_file "/etc/systemd/system/${STATS_COLLECTOR_SERVICE}" <<EOF
[Unit]
Description=kto stats collector
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${STATS_COLLECTOR_SCRIPT}
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
}

install_stats_collector() {
    header
    require_panel_mode
    need_root

    local listen_host listen_port secret bot_token chat_id allowed_user stale_sec wl_offline_confirm_sec bl_stale_sec bl_offline_confirm_sec bl_stale_fallback_sec bl_push_interval_sec push_miss_window_sec push_miss_threshold push_miss_alert_cooldown scan_alert_delta expected_nodes daily_report_time ssh_base_allowed_ips dashboard_enabled dashboard_token dashboard_effective_token dashboard_host existing_config=0
    local ip_limit_enabled ip_limit_source ip_limit_max_ips ip_limit_max_events ip_limit_window_sec ip_limit_alert_cooldown ip_limit_scan_sec ip_limit_alert_threshold ip_limit_alert_top ip_limit_enforce_enabled ip_limit_drop_enabled ip_limit_penalty_sec
    local remna_api_url remna_api_token remna_api_cache_sec remna_api_insecure remna_node_alert_enabled remna_node_poll_sec remna_offline_guard_enabled remna_offline_state_max_age_sec remna_offline_log_grace_sec asn_lookup_enabled asn_cache_sec asn_timeout_sec
    local proxy_monitor_enabled proxy_bot_token proxy_chat_id proxy_thread_id proxy_bot_polling proxy_poll_sec proxy_timeout_sec proxy_fail_confirm proxy_probe_host proxy_probe_port proxy_probe_path proxy_static_list
    local safe_host safe_port safe_secret safe_bot safe_chat safe_user safe_stale safe_wl_offline_confirm safe_bl_stale safe_bl_offline_confirm safe_bl_stale_fallback safe_bl_push_interval safe_push_miss_window safe_push_miss_threshold safe_push_miss_cooldown safe_scan_alert_delta safe_expected safe_tz safe_daily safe_ssh_base_allowed_ips safe_dashboard_enabled safe_dashboard_token
    local safe_ip_limit_enabled safe_ip_limit_source safe_ip_limit_max_ips safe_ip_limit_max_events safe_ip_limit_window safe_ip_limit_cooldown safe_ip_limit_scan_sec safe_ip_limit_alert_threshold safe_ip_limit_alert_top safe_ip_limit_enforce_enabled safe_ip_limit_drop_enabled safe_ip_limit_penalty_sec
    local safe_remna_api_url safe_remna_api_token safe_remna_api_cache_sec safe_remna_api_insecure safe_remna_node_alert_enabled safe_remna_node_poll_sec safe_remna_offline_guard_enabled safe_remna_offline_state_max_age_sec safe_remna_offline_log_grace_sec safe_asn_lookup_enabled safe_asn_cache_sec safe_asn_timeout_sec
    local safe_proxy_monitor_enabled safe_proxy_bot_token safe_proxy_chat_id safe_proxy_thread_id safe_proxy_bot_polling safe_proxy_poll_sec safe_proxy_timeout_sec safe_proxy_fail_confirm safe_proxy_probe_host safe_proxy_probe_port safe_proxy_probe_path safe_proxy_static_list

    if "${SUDO[@]}" test -s "$STATS_COLLECTOR_CONFIG" 2>/dev/null; then
        listen_host="$(config_get KTO_COLLECTOR_LISTEN_HOST "$STATS_COLLECTOR_CONFIG")"
        listen_port="$(config_get KTO_COLLECTOR_LISTEN_PORT "$STATS_COLLECTOR_CONFIG")"
        secret="$(config_get KTO_COLLECTOR_SECRET "$STATS_COLLECTOR_CONFIG")"
        bot_token="$(config_get KTO_COLLECTOR_BOT_TOKEN "$STATS_COLLECTOR_CONFIG")"
        chat_id="$(config_get KTO_COLLECTOR_CHAT_ID "$STATS_COLLECTOR_CONFIG")"
        allowed_user="$(config_get KTO_COLLECTOR_ALLOWED_USER_ID "$STATS_COLLECTOR_CONFIG")"
        stale_sec="$(config_get KTO_COLLECTOR_STALE_SEC "$STATS_COLLECTOR_CONFIG")"
        wl_offline_confirm_sec="$(config_get KTO_COLLECTOR_WL_OFFLINE_CONFIRM_SEC "$STATS_COLLECTOR_CONFIG")"
        bl_stale_sec="$(config_get KTO_COLLECTOR_BL_STALE_SEC "$STATS_COLLECTOR_CONFIG")"
        bl_offline_confirm_sec="$(config_get KTO_COLLECTOR_BL_OFFLINE_CONFIRM_SEC "$STATS_COLLECTOR_CONFIG")"
        bl_stale_fallback_sec="$(config_get KTO_COLLECTOR_BL_STALE_FALLBACK_SEC "$STATS_COLLECTOR_CONFIG")"
        bl_push_interval_sec="$(config_get KTO_COLLECTOR_BL_PUSH_INTERVAL_SEC "$STATS_COLLECTOR_CONFIG")"
        push_miss_window_sec="$(config_get KTO_COLLECTOR_PUSH_MISS_WINDOW_SEC "$STATS_COLLECTOR_CONFIG")"
        push_miss_threshold="$(config_get KTO_COLLECTOR_PUSH_MISS_THRESHOLD "$STATS_COLLECTOR_CONFIG")"
        push_miss_alert_cooldown="$(config_get KTO_COLLECTOR_PUSH_MISS_ALERT_COOLDOWN "$STATS_COLLECTOR_CONFIG")"
        scan_alert_delta="$(config_get KTO_COLLECTOR_SCAN_ALERT_DELTA "$STATS_COLLECTOR_CONFIG")"
        expected_nodes="$(config_get KTO_COLLECTOR_EXPECTED_NODES "$STATS_COLLECTOR_CONFIG")"
        daily_report_time="$(config_get KTO_COLLECTOR_DAILY_REPORT_TIME "$STATS_COLLECTOR_CONFIG")"
        ssh_base_allowed_ips="$(config_get KTO_COLLECTOR_SSH_BASE_ALLOWED_IPS "$STATS_COLLECTOR_CONFIG")"
        dashboard_enabled="$(config_get KTO_COLLECTOR_DASHBOARD_ENABLED "$STATS_COLLECTOR_CONFIG")"
        dashboard_token="$(config_get KTO_COLLECTOR_DASHBOARD_TOKEN "$STATS_COLLECTOR_CONFIG")"
        ip_limit_enabled="$(config_get KTO_COLLECTOR_IP_LIMIT_ENABLED "$STATS_COLLECTOR_CONFIG")"
        ip_limit_source="$(config_get KTO_COLLECTOR_IP_LIMIT_SOURCE "$STATS_COLLECTOR_CONFIG")"
        ip_limit_max_ips="$(config_get KTO_COLLECTOR_IP_LIMIT_MAX_IPS "$STATS_COLLECTOR_CONFIG")"
        ip_limit_max_events="$(config_get KTO_COLLECTOR_IP_LIMIT_MAX_EVENTS "$STATS_COLLECTOR_CONFIG")"
        ip_limit_window_sec="$(config_get KTO_COLLECTOR_IP_LIMIT_WINDOW_SEC "$STATS_COLLECTOR_CONFIG")"
        ip_limit_alert_cooldown="$(config_get KTO_COLLECTOR_IP_LIMIT_ALERT_COOLDOWN "$STATS_COLLECTOR_CONFIG")"
        ip_limit_scan_sec="$(config_get KTO_COLLECTOR_IP_LIMIT_SCAN_SEC "$STATS_COLLECTOR_CONFIG")"
        ip_limit_alert_threshold="$(config_get KTO_COLLECTOR_IP_LIMIT_ALERT_THRESHOLD "$STATS_COLLECTOR_CONFIG")"
        ip_limit_alert_top="$(config_get KTO_COLLECTOR_IP_LIMIT_ALERT_TOP "$STATS_COLLECTOR_CONFIG")"
        ip_limit_enforce_enabled="$(config_get KTO_COLLECTOR_IP_LIMIT_ENFORCE_ENABLED "$STATS_COLLECTOR_CONFIG")"
        ip_limit_drop_enabled="$(config_get KTO_COLLECTOR_IP_LIMIT_DROP_ENABLED "$STATS_COLLECTOR_CONFIG")"
        ip_limit_penalty_sec="$(config_get KTO_COLLECTOR_IP_LIMIT_PENALTY_SEC "$STATS_COLLECTOR_CONFIG")"
        remna_api_url="$(config_get KTO_COLLECTOR_REMNA_API_URL "$STATS_COLLECTOR_CONFIG")"
        remna_api_token="$(config_get KTO_COLLECTOR_REMNA_API_TOKEN "$STATS_COLLECTOR_CONFIG")"
        remna_api_cache_sec="$(config_get KTO_COLLECTOR_REMNA_API_CACHE_SEC "$STATS_COLLECTOR_CONFIG")"
        remna_api_insecure="$(config_get KTO_COLLECTOR_REMNA_API_INSECURE "$STATS_COLLECTOR_CONFIG")"
        remna_node_alert_enabled="$(config_get KTO_COLLECTOR_REMNA_NODE_ALERT_ENABLED "$STATS_COLLECTOR_CONFIG")"
        remna_node_poll_sec="$(config_get KTO_COLLECTOR_REMNA_NODE_POLL_SEC "$STATS_COLLECTOR_CONFIG")"
        remna_offline_guard_enabled="$(config_get KTO_COLLECTOR_REMNA_OFFLINE_GUARD_ENABLED "$STATS_COLLECTOR_CONFIG")"
        remna_offline_state_max_age_sec="$(config_get KTO_COLLECTOR_REMNA_OFFLINE_STATE_MAX_AGE_SEC "$STATS_COLLECTOR_CONFIG")"
        remna_offline_log_grace_sec="$(config_get KTO_COLLECTOR_REMNA_OFFLINE_LOG_GRACE_SEC "$STATS_COLLECTOR_CONFIG")"
        asn_lookup_enabled="$(config_get KTO_COLLECTOR_ASN_LOOKUP_ENABLED "$STATS_COLLECTOR_CONFIG")"
        asn_cache_sec="$(config_get KTO_COLLECTOR_ASN_CACHE_SEC "$STATS_COLLECTOR_CONFIG")"
        asn_timeout_sec="$(config_get KTO_COLLECTOR_ASN_TIMEOUT_SEC "$STATS_COLLECTOR_CONFIG")"
        proxy_monitor_enabled="$(config_get KTO_COLLECTOR_PROXY_MONITOR_ENABLED "$STATS_COLLECTOR_CONFIG")"
        proxy_bot_token="$(config_get KTO_COLLECTOR_PROXY_BOT_TOKEN "$STATS_COLLECTOR_CONFIG")"
        proxy_chat_id="$(config_get KTO_COLLECTOR_PROXY_CHAT_ID "$STATS_COLLECTOR_CONFIG")"
        proxy_thread_id="$(config_get KTO_COLLECTOR_PROXY_THREAD_ID "$STATS_COLLECTOR_CONFIG")"
        proxy_bot_polling="$(config_get KTO_COLLECTOR_PROXY_BOT_POLLING "$STATS_COLLECTOR_CONFIG")"
        proxy_poll_sec="$(config_get KTO_COLLECTOR_PROXY_POLL_SEC "$STATS_COLLECTOR_CONFIG")"
        proxy_timeout_sec="$(config_get KTO_COLLECTOR_PROXY_TIMEOUT_SEC "$STATS_COLLECTOR_CONFIG")"
        proxy_fail_confirm="$(config_get KTO_COLLECTOR_PROXY_FAIL_CONFIRM "$STATS_COLLECTOR_CONFIG")"
        proxy_probe_host="$(config_get KTO_COLLECTOR_PROXY_PROBE_HOST "$STATS_COLLECTOR_CONFIG")"
        proxy_probe_port="$(config_get KTO_COLLECTOR_PROXY_PROBE_PORT "$STATS_COLLECTOR_CONFIG")"
        proxy_probe_path="$(config_get KTO_COLLECTOR_PROXY_PROBE_PATH "$STATS_COLLECTOR_CONFIG")"
        proxy_static_list="$(config_get KTO_COLLECTOR_PROXY_STATIC_LIST "$STATS_COLLECTOR_CONFIG")"
        if [[ -n "$secret" && -n "$bot_token" && -n "$chat_id" ]]; then
            existing_config=1
        else
            warn "Конфиг коллектора неполный, пройду настройку заново."
        fi
    fi

    if (( existing_config == 1 )); then
        listen_host="${listen_host:-0.0.0.0}"
        listen_port="${listen_port:-$STATS_COLLECTOR_PORT_DEFAULT}"
        allowed_user="${allowed_user:-$STATS_ALLOWED_USER_ID_DEFAULT}"
        stale_sec="${stale_sec:-$STATS_COLLECTOR_STALE_SEC_DEFAULT}"
        wl_offline_confirm_sec="${wl_offline_confirm_sec:-$STATS_COLLECTOR_WL_OFFLINE_CONFIRM_SEC_DEFAULT}"
        bl_stale_sec="${bl_stale_sec:-$STATS_COLLECTOR_BL_STALE_SEC_DEFAULT}"
        bl_offline_confirm_sec="${bl_offline_confirm_sec:-$STATS_COLLECTOR_BL_OFFLINE_CONFIRM_SEC_DEFAULT}"
        bl_stale_fallback_sec="${bl_stale_fallback_sec:-$STATS_COLLECTOR_BL_STALE_FALLBACK_SEC_DEFAULT}"
        bl_push_interval_sec="${bl_push_interval_sec:-$STATS_COLLECTOR_BL_PUSH_INTERVAL_SEC_DEFAULT}"
        # Migrate only values that were hard-coded defaults in older builds.
        [[ "$bl_stale_sec" == "15" ]] && bl_stale_sec="$STATS_COLLECTOR_BL_STALE_SEC_DEFAULT"
        [[ "$bl_offline_confirm_sec" == "5" ]] && bl_offline_confirm_sec="$STATS_COLLECTOR_BL_OFFLINE_CONFIRM_SEC_DEFAULT"
        [[ "$bl_stale_fallback_sec" == "45" ]] && bl_stale_fallback_sec="$STATS_COLLECTOR_BL_STALE_FALLBACK_SEC_DEFAULT"
        if [[ "$bl_push_interval_sec" == "1" || "$bl_push_interval_sec" == "5" ]]; then
            bl_push_interval_sec="$STATS_COLLECTOR_BL_PUSH_INTERVAL_SEC_DEFAULT"
        fi
        push_miss_window_sec="${push_miss_window_sec:-$STATS_COLLECTOR_PUSH_MISS_WINDOW_SEC_DEFAULT}"
        push_miss_threshold="${push_miss_threshold:-$STATS_COLLECTOR_PUSH_MISS_THRESHOLD_DEFAULT}"
        [[ "$push_miss_threshold" == "30" ]] && push_miss_threshold="$STATS_COLLECTOR_PUSH_MISS_THRESHOLD_DEFAULT"
        push_miss_alert_cooldown="${push_miss_alert_cooldown:-$STATS_COLLECTOR_PUSH_MISS_ALERT_COOLDOWN_DEFAULT}"
        scan_alert_delta="${scan_alert_delta:-$STATS_COLLECTOR_SCAN_ALERT_DELTA_DEFAULT}"
        expected_nodes="${expected_nodes:-$STATS_EXPECTED_NODES_DEFAULT}"
        ssh_base_allowed_ips="${ssh_base_allowed_ips:-$WHITELIST_SSH_ALLOWED_IPS}"
        dashboard_enabled="${dashboard_enabled:-1}"
        ip_limit_enabled="${ip_limit_enabled:-$IP_LIMIT_ENABLED_DEFAULT}"
        ip_limit_source="${ip_limit_source:-$IP_LIMIT_SOURCE_DEFAULT}"
        ip_limit_max_ips="${ip_limit_max_ips:-$IP_LIMIT_MAX_IPS_DEFAULT}"
        ip_limit_max_events="${ip_limit_max_events:-$IP_LIMIT_MAX_EVENTS_DEFAULT}"
        ip_limit_window_sec="${ip_limit_window_sec:-$IP_LIMIT_WINDOW_SEC_DEFAULT}"
        if [[ "$ip_limit_window_sec" == "600" ]]; then
            ip_limit_window_sec="$IP_LIMIT_WINDOW_SEC_DEFAULT"
        fi
        ip_limit_alert_cooldown="${ip_limit_alert_cooldown:-$IP_LIMIT_ALERT_COOLDOWN_DEFAULT}"
        ip_limit_scan_sec="${ip_limit_scan_sec:-$IP_LIMIT_COLLECTOR_SCAN_SEC_DEFAULT}"
        ip_limit_alert_threshold="${ip_limit_alert_threshold:-$IP_LIMIT_ALERT_THRESHOLD_DEFAULT}"
        ip_limit_alert_top="${ip_limit_alert_top:-$IP_LIMIT_ALERT_TOP_DEFAULT}"
        ip_limit_enforce_enabled="${ip_limit_enforce_enabled:-$IP_LIMIT_ENFORCE_ENABLED_DEFAULT}"
        ip_limit_drop_enabled="${ip_limit_drop_enabled:-$IP_LIMIT_DROP_ENABLED_DEFAULT}"
        ip_limit_penalty_sec="${ip_limit_penalty_sec:-$IP_LIMIT_PENALTY_SEC_DEFAULT}"
        remna_api_url="${remna_api_url:-$REMNA_API_URL}"
        remna_api_token="${remna_api_token:-$REMNA_API_TOKEN}"
        remna_api_cache_sec="${remna_api_cache_sec:-$REMNA_API_CACHE_SEC_DEFAULT}"
        remna_api_insecure="${remna_api_insecure:-$REMNA_API_INSECURE_DEFAULT}"
        remna_node_alert_enabled="${remna_node_alert_enabled:-$REMNA_NODE_ALERT_ENABLED_DEFAULT}"
        remna_node_poll_sec="${remna_node_poll_sec:-$REMNA_NODE_POLL_SEC_DEFAULT}"
        remna_offline_guard_enabled="${remna_offline_guard_enabled:-$REMNA_OFFLINE_GUARD_ENABLED_DEFAULT}"
        remna_offline_state_max_age_sec="${remna_offline_state_max_age_sec:-$REMNA_OFFLINE_STATE_MAX_AGE_SEC_DEFAULT}"
        remna_offline_log_grace_sec="${remna_offline_log_grace_sec:-$REMNA_OFFLINE_LOG_GRACE_SEC_DEFAULT}"
        asn_lookup_enabled="${asn_lookup_enabled:-$ASN_LOOKUP_ENABLED_DEFAULT}"
        asn_cache_sec="${asn_cache_sec:-$ASN_CACHE_SEC_DEFAULT}"
        asn_timeout_sec="${asn_timeout_sec:-$ASN_TIMEOUT_SEC_DEFAULT}"
        proxy_monitor_enabled="${proxy_monitor_enabled:-$PROXY_MONITOR_ENABLED_DEFAULT}"
        proxy_bot_token="${proxy_bot_token:-}"
        proxy_chat_id="${proxy_chat_id:-}"
        proxy_thread_id="${proxy_thread_id:-}"
        proxy_bot_polling="${proxy_bot_polling:-$PROXY_BOT_POLLING_DEFAULT}"
        proxy_poll_sec="${proxy_poll_sec:-$PROXY_POLL_SEC_DEFAULT}"
        proxy_timeout_sec="${proxy_timeout_sec:-$PROXY_TIMEOUT_SEC_DEFAULT}"
        proxy_fail_confirm="${proxy_fail_confirm:-$PROXY_FAIL_CONFIRM_DEFAULT}"
        proxy_probe_host="${proxy_probe_host:-$PROXY_PROBE_HOST_DEFAULT}"
        proxy_probe_port="${proxy_probe_port:-$PROXY_PROBE_PORT_DEFAULT}"
        proxy_probe_path="${proxy_probe_path:-$PROXY_PROBE_PATH_DEFAULT}"
        proxy_static_list="${proxy_static_list:-}"
    else
        listen_host="$(ask_text "IP прослушивания коллектора" "0.0.0.0")"
        listen_port="$(ask_int "Порт коллектора" "$STATS_COLLECTOR_PORT_DEFAULT" 1 65535)"
        secret="$(ask_text "Секрет коллектора" "$(generate_secret)")"
        bot_token="$(ask_secret_value "Введите Telegram Bot Token")"
        chat_id="$(ask_text "Введите Telegram Chat ID")"
        allowed_user="$(ask_int "Разрешенный Telegram user id" "$STATS_ALLOWED_USER_ID_DEFAULT" 1 999999999999)"
        stale_sec="$(ask_int "Алерт offline после секунд" "$STATS_COLLECTOR_STALE_SEC_DEFAULT" 30 86400)"
        wl_offline_confirm_sec="$STATS_COLLECTOR_WL_OFFLINE_CONFIRM_SEC_DEFAULT"
        bl_stale_sec="$STATS_COLLECTOR_BL_STALE_SEC_DEFAULT"
        bl_offline_confirm_sec="$STATS_COLLECTOR_BL_OFFLINE_CONFIRM_SEC_DEFAULT"
        bl_stale_fallback_sec="$STATS_COLLECTOR_BL_STALE_FALLBACK_SEC_DEFAULT"
        bl_push_interval_sec="$STATS_COLLECTOR_BL_PUSH_INTERVAL_SEC_DEFAULT"
        push_miss_window_sec="$STATS_COLLECTOR_PUSH_MISS_WINDOW_SEC_DEFAULT"
        push_miss_threshold="$STATS_COLLECTOR_PUSH_MISS_THRESHOLD_DEFAULT"
        push_miss_alert_cooldown="$STATS_COLLECTOR_PUSH_MISS_ALERT_COOLDOWN_DEFAULT"
        scan_alert_delta="$STATS_COLLECTOR_SCAN_ALERT_DELTA_DEFAULT"
        expected_nodes="$(ask_int "Ожидаемое кол-во обходов" "$STATS_EXPECTED_NODES_DEFAULT" 1 9999)"
        daily_report_time="$(ask_optional_time_hm "Время ежедневного отчёта по МСК (пусто = выключено)")"
        ssh_base_allowed_ips="$WHITELIST_SSH_ALLOWED_IPS"
        dashboard_enabled="1"
        dashboard_token=""
        ip_limit_enabled="$IP_LIMIT_ENABLED_DEFAULT"
        ip_limit_source="$IP_LIMIT_SOURCE_DEFAULT"
        ip_limit_max_ips="$IP_LIMIT_MAX_IPS_DEFAULT"
        ip_limit_max_events="$IP_LIMIT_MAX_EVENTS_DEFAULT"
        ip_limit_window_sec="$IP_LIMIT_WINDOW_SEC_DEFAULT"
        ip_limit_alert_cooldown="$IP_LIMIT_ALERT_COOLDOWN_DEFAULT"
        ip_limit_scan_sec="$IP_LIMIT_COLLECTOR_SCAN_SEC_DEFAULT"
        ip_limit_alert_threshold="$IP_LIMIT_ALERT_THRESHOLD_DEFAULT"
        ip_limit_alert_top="$IP_LIMIT_ALERT_TOP_DEFAULT"
        ip_limit_enforce_enabled="$IP_LIMIT_ENFORCE_ENABLED_DEFAULT"
        ip_limit_drop_enabled="$IP_LIMIT_DROP_ENABLED_DEFAULT"
        ip_limit_penalty_sec="$IP_LIMIT_PENALTY_SEC_DEFAULT"
        remna_api_url="$REMNA_API_URL"
        remna_api_token="$REMNA_API_TOKEN"
        remna_api_cache_sec="$REMNA_API_CACHE_SEC_DEFAULT"
        remna_api_insecure="$REMNA_API_INSECURE_DEFAULT"
        remna_node_alert_enabled="$REMNA_NODE_ALERT_ENABLED_DEFAULT"
        remna_node_poll_sec="$REMNA_NODE_POLL_SEC_DEFAULT"
        remna_offline_guard_enabled="$REMNA_OFFLINE_GUARD_ENABLED_DEFAULT"
        remna_offline_state_max_age_sec="$REMNA_OFFLINE_STATE_MAX_AGE_SEC_DEFAULT"
        remna_offline_log_grace_sec="$REMNA_OFFLINE_LOG_GRACE_SEC_DEFAULT"
        asn_lookup_enabled="$ASN_LOOKUP_ENABLED_DEFAULT"
        asn_cache_sec="$ASN_CACHE_SEC_DEFAULT"
        asn_timeout_sec="$ASN_TIMEOUT_SEC_DEFAULT"
        proxy_monitor_enabled="$PROXY_MONITOR_ENABLED_DEFAULT"
        proxy_bot_token=""
        proxy_chat_id=""
        proxy_thread_id=""
        proxy_bot_polling="$PROXY_BOT_POLLING_DEFAULT"
        proxy_poll_sec="$PROXY_POLL_SEC_DEFAULT"
        proxy_timeout_sec="$PROXY_TIMEOUT_SEC_DEFAULT"
        proxy_fail_confirm="$PROXY_FAIL_CONFIRM_DEFAULT"
        proxy_probe_host="$PROXY_PROBE_HOST_DEFAULT"
        proxy_probe_port="$PROXY_PROBE_PORT_DEFAULT"
        proxy_probe_path="$PROXY_PROBE_PATH_DEFAULT"
        proxy_static_list=""
    fi
    if [[ -n "${KTO_COLLECTOR_REMNA_API_URL:-}" ]]; then
        remna_api_url="$KTO_COLLECTOR_REMNA_API_URL"
    fi
    if [[ -n "${KTO_COLLECTOR_SSH_BASE_ALLOWED_IPS:-}" ]]; then
        ssh_base_allowed_ips="$KTO_COLLECTOR_SSH_BASE_ALLOWED_IPS"
    fi
    if [[ -n "${KTO_COLLECTOR_DASHBOARD_ENABLED:-}" ]]; then
        dashboard_enabled="$KTO_COLLECTOR_DASHBOARD_ENABLED"
    fi
    if [[ -n "${KTO_COLLECTOR_DASHBOARD_TOKEN:-}" ]]; then
        dashboard_token="$KTO_COLLECTOR_DASHBOARD_TOKEN"
    fi
    if [[ -n "${KTO_COLLECTOR_REMNA_API_TOKEN:-}" ]]; then
        remna_api_token="$KTO_COLLECTOR_REMNA_API_TOKEN"
    fi
    if [[ -n "${KTO_COLLECTOR_REMNA_API_CACHE_SEC:-}" ]]; then
        remna_api_cache_sec="$KTO_COLLECTOR_REMNA_API_CACHE_SEC"
    fi
    if [[ -n "${KTO_COLLECTOR_REMNA_API_INSECURE:-}" ]]; then
        remna_api_insecure="$KTO_COLLECTOR_REMNA_API_INSECURE"
    fi
    if [[ -n "${KTO_COLLECTOR_REMNA_NODE_ALERT_ENABLED:-}" ]]; then
        remna_node_alert_enabled="$KTO_COLLECTOR_REMNA_NODE_ALERT_ENABLED"
    fi
    if [[ -n "${KTO_COLLECTOR_REMNA_NODE_POLL_SEC:-}" ]]; then
        remna_node_poll_sec="$KTO_COLLECTOR_REMNA_NODE_POLL_SEC"
    fi
    if [[ -n "${KTO_COLLECTOR_REMNA_OFFLINE_GUARD_ENABLED:-}" ]]; then
        remna_offline_guard_enabled="$KTO_COLLECTOR_REMNA_OFFLINE_GUARD_ENABLED"
    fi
    if [[ -n "${KTO_COLLECTOR_REMNA_OFFLINE_STATE_MAX_AGE_SEC:-}" ]]; then
        remna_offline_state_max_age_sec="$KTO_COLLECTOR_REMNA_OFFLINE_STATE_MAX_AGE_SEC"
    fi
    if [[ -n "${KTO_COLLECTOR_REMNA_OFFLINE_LOG_GRACE_SEC:-}" ]]; then
        remna_offline_log_grace_sec="$KTO_COLLECTOR_REMNA_OFFLINE_LOG_GRACE_SEC"
    fi
    if [[ -n "${KTO_COLLECTOR_BL_STALE_SEC:-}" ]]; then
        bl_stale_sec="$KTO_COLLECTOR_BL_STALE_SEC"
    fi
    if [[ -n "${KTO_COLLECTOR_WL_OFFLINE_CONFIRM_SEC:-}" ]]; then
        wl_offline_confirm_sec="$KTO_COLLECTOR_WL_OFFLINE_CONFIRM_SEC"
    fi
    if [[ -n "${KTO_COLLECTOR_BL_OFFLINE_CONFIRM_SEC:-}" ]]; then
        bl_offline_confirm_sec="$KTO_COLLECTOR_BL_OFFLINE_CONFIRM_SEC"
    fi
    if [[ -n "${KTO_COLLECTOR_BL_STALE_FALLBACK_SEC:-}" ]]; then
        bl_stale_fallback_sec="$KTO_COLLECTOR_BL_STALE_FALLBACK_SEC"
    fi
    if [[ -n "${KTO_COLLECTOR_BL_PUSH_INTERVAL_SEC:-}" ]]; then
        bl_push_interval_sec="$KTO_COLLECTOR_BL_PUSH_INTERVAL_SEC"
    fi
    if [[ -n "${KTO_COLLECTOR_PUSH_MISS_WINDOW_SEC:-}" ]]; then
        push_miss_window_sec="$KTO_COLLECTOR_PUSH_MISS_WINDOW_SEC"
    fi
    if [[ -n "${KTO_COLLECTOR_PUSH_MISS_THRESHOLD:-}" ]]; then
        push_miss_threshold="$KTO_COLLECTOR_PUSH_MISS_THRESHOLD"
    fi
    if [[ -n "${KTO_COLLECTOR_PUSH_MISS_ALERT_COOLDOWN:-}" ]]; then
        push_miss_alert_cooldown="$KTO_COLLECTOR_PUSH_MISS_ALERT_COOLDOWN"
    fi
    if [[ -n "${KTO_COLLECTOR_IP_LIMIT_ENABLED:-}" ]]; then
        ip_limit_enabled="$KTO_COLLECTOR_IP_LIMIT_ENABLED"
    fi
    if [[ -n "${KTO_COLLECTOR_IP_LIMIT_SOURCE:-}" ]]; then
        ip_limit_source="$KTO_COLLECTOR_IP_LIMIT_SOURCE"
    fi
    if [[ -n "${KTO_COLLECTOR_IP_LIMIT_MAX_IPS:-}" ]]; then
        ip_limit_max_ips="$KTO_COLLECTOR_IP_LIMIT_MAX_IPS"
    fi
    if [[ -n "${KTO_COLLECTOR_IP_LIMIT_MAX_EVENTS:-}" ]]; then
        ip_limit_max_events="$KTO_COLLECTOR_IP_LIMIT_MAX_EVENTS"
    fi
    if [[ -n "${KTO_COLLECTOR_IP_LIMIT_WINDOW_SEC:-}" ]]; then
        ip_limit_window_sec="$KTO_COLLECTOR_IP_LIMIT_WINDOW_SEC"
    fi
    if [[ -n "${KTO_COLLECTOR_IP_LIMIT_ALERT_COOLDOWN:-}" ]]; then
        ip_limit_alert_cooldown="$KTO_COLLECTOR_IP_LIMIT_ALERT_COOLDOWN"
    fi
    if [[ -n "${KTO_COLLECTOR_IP_LIMIT_SCAN_SEC:-}" ]]; then
        ip_limit_scan_sec="$KTO_COLLECTOR_IP_LIMIT_SCAN_SEC"
    fi
    if [[ -n "${KTO_COLLECTOR_IP_LIMIT_ALERT_THRESHOLD:-}" ]]; then
        ip_limit_alert_threshold="$KTO_COLLECTOR_IP_LIMIT_ALERT_THRESHOLD"
    fi
    if [[ -n "${KTO_COLLECTOR_IP_LIMIT_ALERT_TOP:-}" ]]; then
        ip_limit_alert_top="$KTO_COLLECTOR_IP_LIMIT_ALERT_TOP"
    fi
    if [[ -n "${KTO_COLLECTOR_IP_LIMIT_ENFORCE_ENABLED:-}" ]]; then
        ip_limit_enforce_enabled="$KTO_COLLECTOR_IP_LIMIT_ENFORCE_ENABLED"
    fi
    if [[ -n "${KTO_COLLECTOR_IP_LIMIT_DROP_ENABLED:-}" ]]; then
        ip_limit_drop_enabled="$KTO_COLLECTOR_IP_LIMIT_DROP_ENABLED"
    fi
    if [[ -n "${KTO_COLLECTOR_IP_LIMIT_PENALTY_SEC:-}" ]]; then
        ip_limit_penalty_sec="$KTO_COLLECTOR_IP_LIMIT_PENALTY_SEC"
    fi
    if [[ -n "${KTO_COLLECTOR_ASN_LOOKUP_ENABLED:-}" ]]; then
        asn_lookup_enabled="$KTO_COLLECTOR_ASN_LOOKUP_ENABLED"
    fi
    if [[ -n "${KTO_COLLECTOR_ASN_CACHE_SEC:-}" ]]; then
        asn_cache_sec="$KTO_COLLECTOR_ASN_CACHE_SEC"
    fi
    if [[ -n "${KTO_COLLECTOR_ASN_TIMEOUT_SEC:-}" ]]; then
        asn_timeout_sec="$KTO_COLLECTOR_ASN_TIMEOUT_SEC"
    fi
    if [[ -n "${KTO_COLLECTOR_PROXY_MONITOR_ENABLED+x}" ]]; then
        proxy_monitor_enabled="$KTO_COLLECTOR_PROXY_MONITOR_ENABLED"
    fi
    if [[ -n "${KTO_COLLECTOR_PROXY_BOT_TOKEN+x}" ]]; then
        proxy_bot_token="$KTO_COLLECTOR_PROXY_BOT_TOKEN"
    fi
    if [[ -n "${KTO_COLLECTOR_PROXY_CHAT_ID+x}" ]]; then
        proxy_chat_id="$KTO_COLLECTOR_PROXY_CHAT_ID"
    fi
    if [[ -n "${KTO_COLLECTOR_PROXY_THREAD_ID+x}" ]]; then
        proxy_thread_id="$KTO_COLLECTOR_PROXY_THREAD_ID"
    fi
    if [[ -n "${KTO_COLLECTOR_PROXY_BOT_POLLING+x}" ]]; then
        proxy_bot_polling="$KTO_COLLECTOR_PROXY_BOT_POLLING"
    fi
    if [[ -n "${KTO_COLLECTOR_PROXY_POLL_SEC:-}" ]]; then
        proxy_poll_sec="$KTO_COLLECTOR_PROXY_POLL_SEC"
    fi
    if [[ -n "${KTO_COLLECTOR_PROXY_TIMEOUT_SEC:-}" ]]; then
        proxy_timeout_sec="$KTO_COLLECTOR_PROXY_TIMEOUT_SEC"
    fi
    if [[ -n "${KTO_COLLECTOR_PROXY_FAIL_CONFIRM:-}" ]]; then
        proxy_fail_confirm="$KTO_COLLECTOR_PROXY_FAIL_CONFIRM"
    fi
    if [[ -n "${KTO_COLLECTOR_PROXY_PROBE_HOST:-}" ]]; then
        proxy_probe_host="$KTO_COLLECTOR_PROXY_PROBE_HOST"
    fi
    if [[ -n "${KTO_COLLECTOR_PROXY_PROBE_PORT:-}" ]]; then
        proxy_probe_port="$KTO_COLLECTOR_PROXY_PROBE_PORT"
    fi
    if [[ -n "${KTO_COLLECTOR_PROXY_PROBE_PATH:-}" ]]; then
        proxy_probe_path="$KTO_COLLECTOR_PROXY_PROBE_PATH"
    fi
    if [[ -n "${KTO_COLLECTOR_PROXY_STATIC_LIST+x}" ]]; then
        proxy_static_list="$KTO_COLLECTOR_PROXY_STATIC_LIST"
    fi

    # IP limit is monitoring-only in current builds. Clear legacy force settings.
    ip_limit_enforce_enabled="0"
    ip_limit_drop_enabled="0"

    safe_host="$(escape_config_value "$listen_host")"
    safe_port="$(escape_config_value "$listen_port")"
    safe_secret="$(escape_config_value "$secret")"
    safe_bot="$(escape_config_value "$bot_token")"
    safe_chat="$(escape_config_value "$chat_id")"
    safe_user="$(escape_config_value "$allowed_user")"
    safe_stale="$(escape_config_value "$stale_sec")"
    safe_wl_offline_confirm="$(escape_config_value "$wl_offline_confirm_sec")"
    safe_bl_stale="$(escape_config_value "$bl_stale_sec")"
    safe_bl_offline_confirm="$(escape_config_value "$bl_offline_confirm_sec")"
    safe_bl_stale_fallback="$(escape_config_value "$bl_stale_fallback_sec")"
    safe_bl_push_interval="$(escape_config_value "$bl_push_interval_sec")"
    safe_push_miss_window="$(escape_config_value "$push_miss_window_sec")"
    safe_push_miss_threshold="$(escape_config_value "$push_miss_threshold")"
    safe_push_miss_cooldown="$(escape_config_value "$push_miss_alert_cooldown")"
    safe_scan_alert_delta="$(escape_config_value "$scan_alert_delta")"
    safe_expected="$(escape_config_value "$expected_nodes")"
    safe_tz="$(escape_config_value "$STATS_COLLECTOR_TZ_DEFAULT")"
    safe_daily="$(escape_config_value "$daily_report_time")"
    safe_ssh_base_allowed_ips="$(escape_config_value "$ssh_base_allowed_ips")"
    safe_dashboard_enabled="$(escape_config_value "$dashboard_enabled")"
    safe_dashboard_token="$(escape_config_value "$dashboard_token")"
    safe_ip_limit_enabled="$(escape_config_value "$ip_limit_enabled")"
    safe_ip_limit_source="$(escape_config_value "$ip_limit_source")"
    safe_ip_limit_max_ips="$(escape_config_value "$ip_limit_max_ips")"
    safe_ip_limit_max_events="$(escape_config_value "$ip_limit_max_events")"
    safe_ip_limit_window="$(escape_config_value "$ip_limit_window_sec")"
    safe_ip_limit_cooldown="$(escape_config_value "$ip_limit_alert_cooldown")"
    safe_ip_limit_scan_sec="$(escape_config_value "$ip_limit_scan_sec")"
    safe_ip_limit_alert_threshold="$(escape_config_value "$ip_limit_alert_threshold")"
    safe_ip_limit_alert_top="$(escape_config_value "$ip_limit_alert_top")"
    safe_ip_limit_enforce_enabled="$(escape_config_value "$ip_limit_enforce_enabled")"
    safe_ip_limit_drop_enabled="$(escape_config_value "$ip_limit_drop_enabled")"
    safe_ip_limit_penalty_sec="$(escape_config_value "$ip_limit_penalty_sec")"
    safe_remna_api_url="$(escape_config_value "$remna_api_url")"
    safe_remna_api_token="$(escape_config_value "$remna_api_token")"
    safe_remna_api_cache_sec="$(escape_config_value "$remna_api_cache_sec")"
    safe_remna_api_insecure="$(escape_config_value "$remna_api_insecure")"
    safe_remna_node_alert_enabled="$(escape_config_value "$remna_node_alert_enabled")"
    safe_remna_node_poll_sec="$(escape_config_value "$remna_node_poll_sec")"
    safe_remna_offline_guard_enabled="$(escape_config_value "$remna_offline_guard_enabled")"
    safe_remna_offline_state_max_age_sec="$(escape_config_value "$remna_offline_state_max_age_sec")"
    safe_remna_offline_log_grace_sec="$(escape_config_value "$remna_offline_log_grace_sec")"
    safe_asn_lookup_enabled="$(escape_config_value "$asn_lookup_enabled")"
    safe_asn_cache_sec="$(escape_config_value "$asn_cache_sec")"
    safe_asn_timeout_sec="$(escape_config_value "$asn_timeout_sec")"
    safe_proxy_monitor_enabled="$(escape_config_value "$proxy_monitor_enabled")"
    safe_proxy_bot_token="$(escape_config_value "$proxy_bot_token")"
    safe_proxy_chat_id="$(escape_config_value "$proxy_chat_id")"
    safe_proxy_thread_id="$(escape_config_value "$proxy_thread_id")"
    safe_proxy_bot_polling="$(escape_config_value "$proxy_bot_polling")"
    safe_proxy_poll_sec="$(escape_config_value "$proxy_poll_sec")"
    safe_proxy_timeout_sec="$(escape_config_value "$proxy_timeout_sec")"
    safe_proxy_fail_confirm="$(escape_config_value "$proxy_fail_confirm")"
    safe_proxy_probe_host="$(escape_config_value "$proxy_probe_host")"
    safe_proxy_probe_port="$(escape_config_value "$proxy_probe_port")"
    safe_proxy_probe_path="$(escape_config_value "$proxy_probe_path")"
    safe_proxy_static_list="$(escape_config_value "$proxy_static_list")"

    if (( existing_config == 1 )); then
        stage "Обновляю коллектор статистики"
    else
        stage "Устанавливаю коллектор статистики"
    fi
    must "Установка Python" apt_install_with_update_if_missing python3
    cmd "${SUDO[@]}" mkdir -p "$STATS_COLLECTOR_STATE_DIR"
    write_root_file_mode 0600 "$STATS_COLLECTOR_CONFIG" <<EOF
KTO_COLLECTOR_LISTEN_HOST="$safe_host"
KTO_COLLECTOR_LISTEN_PORT="$safe_port"
KTO_COLLECTOR_SECRET="$safe_secret"
KTO_COLLECTOR_BOT_TOKEN="$safe_bot"
KTO_COLLECTOR_CHAT_ID="$safe_chat"
KTO_COLLECTOR_ALLOWED_USER_ID="$safe_user"
KTO_COLLECTOR_STATE_DIR="$STATS_COLLECTOR_STATE_DIR"
KTO_COLLECTOR_STALE_SEC="$safe_stale"
KTO_COLLECTOR_WL_OFFLINE_CONFIRM_SEC="$safe_wl_offline_confirm"
KTO_COLLECTOR_BL_STALE_SEC="$safe_bl_stale"
KTO_COLLECTOR_BL_OFFLINE_CONFIRM_SEC="$safe_bl_offline_confirm"
KTO_COLLECTOR_BL_STALE_FALLBACK_SEC="$safe_bl_stale_fallback"
KTO_COLLECTOR_BL_PUSH_INTERVAL_SEC="$safe_bl_push_interval"
KTO_COLLECTOR_PUSH_MISS_WINDOW_SEC="$safe_push_miss_window"
KTO_COLLECTOR_PUSH_MISS_THRESHOLD="$safe_push_miss_threshold"
KTO_COLLECTOR_PUSH_MISS_ALERT_COOLDOWN="$safe_push_miss_cooldown"
KTO_COLLECTOR_SCAN_ALERT_DELTA="$safe_scan_alert_delta"
KTO_COLLECTOR_EXPECTED_NODES="$safe_expected"
KTO_COLLECTOR_TZ="$safe_tz"
KTO_COLLECTOR_DAILY_REPORT_TIME="$safe_daily"
KTO_COLLECTOR_SSH_BASE_ALLOWED_IPS="$safe_ssh_base_allowed_ips"
KTO_COLLECTOR_DASHBOARD_ENABLED="$safe_dashboard_enabled"
KTO_COLLECTOR_DASHBOARD_TOKEN="$safe_dashboard_token"
KTO_COLLECTOR_IP_LIMIT_ENABLED="$safe_ip_limit_enabled"
KTO_COLLECTOR_IP_LIMIT_SOURCE="$safe_ip_limit_source"
KTO_COLLECTOR_IP_LIMIT_MAX_IPS="$safe_ip_limit_max_ips"
KTO_COLLECTOR_IP_LIMIT_MAX_EVENTS="$safe_ip_limit_max_events"
KTO_COLLECTOR_IP_LIMIT_WINDOW_SEC="$safe_ip_limit_window"
KTO_COLLECTOR_IP_LIMIT_ALERT_COOLDOWN="$safe_ip_limit_cooldown"
KTO_COLLECTOR_IP_LIMIT_SCAN_SEC="$safe_ip_limit_scan_sec"
KTO_COLLECTOR_IP_LIMIT_ALERT_THRESHOLD="$safe_ip_limit_alert_threshold"
KTO_COLLECTOR_IP_LIMIT_ALERT_TOP="$safe_ip_limit_alert_top"
KTO_COLLECTOR_IP_LIMIT_ENFORCE_ENABLED="$safe_ip_limit_enforce_enabled"
KTO_COLLECTOR_IP_LIMIT_DROP_ENABLED="$safe_ip_limit_drop_enabled"
KTO_COLLECTOR_IP_LIMIT_PENALTY_SEC="$safe_ip_limit_penalty_sec"
KTO_COLLECTOR_REMNA_API_URL="$safe_remna_api_url"
KTO_COLLECTOR_REMNA_API_TOKEN="$safe_remna_api_token"
KTO_COLLECTOR_REMNA_API_CACHE_SEC="$safe_remna_api_cache_sec"
KTO_COLLECTOR_REMNA_API_INSECURE="$safe_remna_api_insecure"
KTO_COLLECTOR_REMNA_NODE_ALERT_ENABLED="$safe_remna_node_alert_enabled"
KTO_COLLECTOR_REMNA_NODE_POLL_SEC="$safe_remna_node_poll_sec"
KTO_COLLECTOR_REMNA_OFFLINE_GUARD_ENABLED="$safe_remna_offline_guard_enabled"
KTO_COLLECTOR_REMNA_OFFLINE_STATE_MAX_AGE_SEC="$safe_remna_offline_state_max_age_sec"
KTO_COLLECTOR_REMNA_OFFLINE_LOG_GRACE_SEC="$safe_remna_offline_log_grace_sec"
KTO_COLLECTOR_ASN_LOOKUP_ENABLED="$safe_asn_lookup_enabled"
KTO_COLLECTOR_ASN_CACHE_SEC="$safe_asn_cache_sec"
KTO_COLLECTOR_ASN_TIMEOUT_SEC="$safe_asn_timeout_sec"
KTO_COLLECTOR_PROXY_MONITOR_ENABLED="$safe_proxy_monitor_enabled"
KTO_COLLECTOR_PROXY_BOT_TOKEN="$safe_proxy_bot_token"
KTO_COLLECTOR_PROXY_CHAT_ID="$safe_proxy_chat_id"
KTO_COLLECTOR_PROXY_THREAD_ID="$safe_proxy_thread_id"
KTO_COLLECTOR_PROXY_BOT_POLLING="$safe_proxy_bot_polling"
KTO_COLLECTOR_PROXY_POLL_SEC="$safe_proxy_poll_sec"
KTO_COLLECTOR_PROXY_TIMEOUT_SEC="$safe_proxy_timeout_sec"
KTO_COLLECTOR_PROXY_FAIL_CONFIRM="$safe_proxy_fail_confirm"
KTO_COLLECTOR_PROXY_PROBE_HOST="$safe_proxy_probe_host"
KTO_COLLECTOR_PROXY_PROBE_PORT="$safe_proxy_probe_port"
KTO_COLLECTOR_PROXY_PROBE_PATH="$safe_proxy_probe_path"
KTO_COLLECTOR_PROXY_STATIC_LIST="$safe_proxy_static_list"
EOF
    write_stats_collector_script
    write_stats_collector_service
    cmd "${SUDO[@]}" systemctl daemon-reload
    cmd "${SUDO[@]}" systemctl enable --now "$STATS_COLLECTOR_SERVICE"
    cmd "${SUDO[@]}" systemctl restart "$STATS_COLLECTOR_SERVICE" || true
    if ufw_active; then
        cmd "${SUDO[@]}" ufw allow "${listen_port}/tcp" || true
    fi

    if (( existing_config == 1 )); then
        ok "Коллектор обновлён (${SCRIPT_BUILD})"
    else
        ok "Коллектор установлен (${SCRIPT_BUILD})"
    fi
    ok "Адрес: ${listen_host}:${listen_port}"
    dashboard_effective_token="$("${SUDO[@]}" "$STATS_COLLECTOR_SCRIPT" --dashboard-token 2>/dev/null || true)"
    dashboard_host="$listen_host"
    if [[ "$dashboard_host" == "0.0.0.0" || "$dashboard_host" == "::" ]]; then
        dashboard_host="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
        dashboard_host="${dashboard_host:-<IP-коллектора>}"
    fi
    if [[ -n "$dashboard_effective_token" ]]; then
        ok "WL-панель: http://${dashboard_host}:${listen_port}/panel/"
        ok "Токен панели: ${dashboard_effective_token}"
        ok "Показать токен позже: sudo ${STATS_COLLECTOR_SCRIPT} --dashboard-token"
    else
        warn "WL-панель: выключена"
    fi
    ok "Ожидаемо обходов: ${expected_nodes}"
    if (( existing_config == 1 )); then
        ok "Секрет: сохранён"
    else
        ok "Секрет: ${secret}"
    fi
    ok "Telegram user id: ${allowed_user}"
    if [[ -n "$daily_report_time" ]]; then
        ok "Ежедневный отчёт: ${daily_report_time} МСК"
    else
        ok "Ежедневный отчёт: выключен"
    fi
    ok "WL offline alert: ${stale_sec:-$STATS_COLLECTOR_STALE_SEC_DEFAULT}s + confirm ${wl_offline_confirm_sec:-$STATS_COLLECTOR_WL_OFFLINE_CONFIRM_SEC_DEFAULT}s"
    ok "BL offline alert: ${bl_stale_sec:-$STATS_COLLECTOR_BL_STALE_SEC_DEFAULT}s + confirm ${bl_offline_confirm_sec:-$STATS_COLLECTOR_BL_OFFLINE_CONFIRM_SEC_DEFAULT}s"
    ok "BL push target: ${bl_push_interval_sec:-$STATS_COLLECTOR_BL_PUSH_INTERVAL_SEC_DEFAULT}s, miss >${push_miss_threshold:-$STATS_COLLECTOR_PUSH_MISS_THRESHOLD_DEFAULT}/${push_miss_window_sec:-$STATS_COLLECTOR_PUSH_MISS_WINDOW_SEC_DEFAULT}s"
    if [[ -n "$remna_api_token" ]]; then
        ok "Remnawave API enrichment: включён"
        ok "Remnawave node alerts: ${remna_node_alert_enabled:-$REMNA_NODE_ALERT_ENABLED_DEFAULT}, poll ${remna_node_poll_sec:-$REMNA_NODE_POLL_SEC_DEFAULT}s"
        ok "Remnawave offline guard: ${remna_offline_guard_enabled:-$REMNA_OFFLINE_GUARD_ENABLED_DEFAULT}, state ${remna_offline_state_max_age_sec:-$REMNA_OFFLINE_STATE_MAX_AGE_SEC_DEFAULT}s, logs ${remna_offline_log_grace_sec:-$REMNA_OFFLINE_LOG_GRACE_SEC_DEFAULT}s"
    else
        warn "Remnawave API enrichment: токен не задан"
    fi
    ok "IP limit source: ${ip_limit_source:-$IP_LIMIT_SOURCE_DEFAULT}, enabled=${ip_limit_enabled:-0}, alert >${ip_limit_alert_threshold:-$IP_LIMIT_ALERT_THRESHOLD_DEFAULT} IP"
    ok "IP limit mode: только сбор и алерты, без ограничений"
    if [[ "${asn_lookup_enabled:-1}" == "1" ]]; then
        ok "ASN/ISP lookup: включён"
    else
        warn "ASN/ISP lookup: выключен"
    fi
    if [[ "${proxy_monitor_enabled:-1}" == "1" ]]; then
        ok "Proxy monitor: включён, poll ${proxy_poll_sec:-$PROXY_POLL_SEC_DEFAULT}s, confirm ${proxy_fail_confirm:-$PROXY_FAIL_CONFIRM_DEFAULT}, chat ${proxy_chat_id:-collector}"
    else
        warn "Proxy monitor: выключен"
    fi
}

stats_collector_status() {
    header
    require_panel_mode
    need_root
    local state listen_host listen_port health_host health_log rc remna_api_url remna_api_token remna_api_insecure remna_node_alert_enabled remna_node_poll_sec remna_offline_guard_enabled remna_offline_state_max_age_sec remna_offline_log_grace_sec stale_sec wl_offline_confirm_sec bl_stale_sec bl_offline_confirm_sec bl_stale_fallback_sec bl_push_interval_sec push_miss_window_sec push_miss_threshold push_miss_alert_cooldown remna_test_id remna_test_log remna_code remna_probe dashboard_enabled dashboard_token
    local ip_limit_enabled ip_limit_source ip_limit_scan_sec ip_limit_alert_threshold ip_limit_alert_top ip_limit_max_events asn_lookup_enabled asn_cache_sec
    local proxy_monitor_enabled proxy_bot_token proxy_chat_id proxy_poll_sec proxy_fail_confirm proxy_probe_host proxy_probe_port proxy_probe_path
    local -a remna_curl_tls=()
    state="$(service_ok "$STATS_COLLECTOR_SERVICE")"
    listen_host="$(config_get KTO_COLLECTOR_LISTEN_HOST "$STATS_COLLECTOR_CONFIG")"
    listen_port="$(config_get KTO_COLLECTOR_LISTEN_PORT "$STATS_COLLECTOR_CONFIG")"
    dashboard_enabled="$(config_get KTO_COLLECTOR_DASHBOARD_ENABLED "$STATS_COLLECTOR_CONFIG")"
    dashboard_token="$("${SUDO[@]}" "$STATS_COLLECTOR_SCRIPT" --dashboard-token 2>/dev/null || true)"
    remna_api_url="$(config_get KTO_COLLECTOR_REMNA_API_URL "$STATS_COLLECTOR_CONFIG")"
    remna_api_token="$(config_get KTO_COLLECTOR_REMNA_API_TOKEN "$STATS_COLLECTOR_CONFIG")"
    remna_api_insecure="$(config_get KTO_COLLECTOR_REMNA_API_INSECURE "$STATS_COLLECTOR_CONFIG")"
    remna_node_alert_enabled="$(config_get KTO_COLLECTOR_REMNA_NODE_ALERT_ENABLED "$STATS_COLLECTOR_CONFIG")"
    remna_node_poll_sec="$(config_get KTO_COLLECTOR_REMNA_NODE_POLL_SEC "$STATS_COLLECTOR_CONFIG")"
    remna_offline_guard_enabled="$(config_get KTO_COLLECTOR_REMNA_OFFLINE_GUARD_ENABLED "$STATS_COLLECTOR_CONFIG")"
    remna_offline_state_max_age_sec="$(config_get KTO_COLLECTOR_REMNA_OFFLINE_STATE_MAX_AGE_SEC "$STATS_COLLECTOR_CONFIG")"
    remna_offline_log_grace_sec="$(config_get KTO_COLLECTOR_REMNA_OFFLINE_LOG_GRACE_SEC "$STATS_COLLECTOR_CONFIG")"
    stale_sec="$(config_get KTO_COLLECTOR_STALE_SEC "$STATS_COLLECTOR_CONFIG")"
    wl_offline_confirm_sec="$(config_get KTO_COLLECTOR_WL_OFFLINE_CONFIRM_SEC "$STATS_COLLECTOR_CONFIG")"
    bl_stale_sec="$(config_get KTO_COLLECTOR_BL_STALE_SEC "$STATS_COLLECTOR_CONFIG")"
    bl_offline_confirm_sec="$(config_get KTO_COLLECTOR_BL_OFFLINE_CONFIRM_SEC "$STATS_COLLECTOR_CONFIG")"
    bl_stale_fallback_sec="$(config_get KTO_COLLECTOR_BL_STALE_FALLBACK_SEC "$STATS_COLLECTOR_CONFIG")"
    bl_push_interval_sec="$(config_get KTO_COLLECTOR_BL_PUSH_INTERVAL_SEC "$STATS_COLLECTOR_CONFIG")"
    push_miss_window_sec="$(config_get KTO_COLLECTOR_PUSH_MISS_WINDOW_SEC "$STATS_COLLECTOR_CONFIG")"
    push_miss_threshold="$(config_get KTO_COLLECTOR_PUSH_MISS_THRESHOLD "$STATS_COLLECTOR_CONFIG")"
    push_miss_alert_cooldown="$(config_get KTO_COLLECTOR_PUSH_MISS_ALERT_COOLDOWN "$STATS_COLLECTOR_CONFIG")"
    ip_limit_enabled="$(config_get KTO_COLLECTOR_IP_LIMIT_ENABLED "$STATS_COLLECTOR_CONFIG")"
    ip_limit_source="$(config_get KTO_COLLECTOR_IP_LIMIT_SOURCE "$STATS_COLLECTOR_CONFIG")"
    ip_limit_scan_sec="$(config_get KTO_COLLECTOR_IP_LIMIT_SCAN_SEC "$STATS_COLLECTOR_CONFIG")"
    ip_limit_alert_threshold="$(config_get KTO_COLLECTOR_IP_LIMIT_ALERT_THRESHOLD "$STATS_COLLECTOR_CONFIG")"
    ip_limit_alert_top="$(config_get KTO_COLLECTOR_IP_LIMIT_ALERT_TOP "$STATS_COLLECTOR_CONFIG")"
    ip_limit_max_events="$(config_get KTO_COLLECTOR_IP_LIMIT_MAX_EVENTS "$STATS_COLLECTOR_CONFIG")"
    asn_lookup_enabled="$(config_get KTO_COLLECTOR_ASN_LOOKUP_ENABLED "$STATS_COLLECTOR_CONFIG")"
    asn_cache_sec="$(config_get KTO_COLLECTOR_ASN_CACHE_SEC "$STATS_COLLECTOR_CONFIG")"
    proxy_monitor_enabled="$(config_get KTO_COLLECTOR_PROXY_MONITOR_ENABLED "$STATS_COLLECTOR_CONFIG")"
    proxy_bot_token="$(config_get KTO_COLLECTOR_PROXY_BOT_TOKEN "$STATS_COLLECTOR_CONFIG")"
    proxy_chat_id="$(config_get KTO_COLLECTOR_PROXY_CHAT_ID "$STATS_COLLECTOR_CONFIG")"
    proxy_poll_sec="$(config_get KTO_COLLECTOR_PROXY_POLL_SEC "$STATS_COLLECTOR_CONFIG")"
    proxy_fail_confirm="$(config_get KTO_COLLECTOR_PROXY_FAIL_CONFIRM "$STATS_COLLECTOR_CONFIG")"
    proxy_probe_host="$(config_get KTO_COLLECTOR_PROXY_PROBE_HOST "$STATS_COLLECTOR_CONFIG")"
    proxy_probe_port="$(config_get KTO_COLLECTOR_PROXY_PROBE_PORT "$STATS_COLLECTOR_CONFIG")"
    proxy_probe_path="$(config_get KTO_COLLECTOR_PROXY_PROBE_PATH "$STATS_COLLECTOR_CONFIG")"
    listen_host="${listen_host:-0.0.0.0}"
    listen_port="${listen_port:-$STATS_COLLECTOR_PORT_DEFAULT}"
    if [[ "$listen_host" == "0.0.0.0" || "$listen_host" == "::" ]]; then
        health_host="127.0.0.1"
    else
        health_host="$listen_host"
    fi

    print_row "коллектор" "$STATS_COLLECTOR_SERVICE" "$state"
    print_row "конфиг" "$STATS_COLLECTOR_CONFIG" "$([[ -s "$STATS_COLLECTOR_CONFIG" ]] && echo 1 || echo 0)"
    print_row "данные" "$STATS_COLLECTOR_STATE_DIR" "$([[ -d "$STATS_COLLECTOR_STATE_DIR" ]] && echo 1 || echo 0)"
    print_row "адрес" "${listen_host}:${listen_port}" "$([[ -n "$listen_port" ]] && echo 1 || echo 0)"
    print_row "WL panel" "/panel/ / enabled ${dashboard_enabled:-1}" "$([[ "${dashboard_enabled:-1}" == "1" && -n "$dashboard_token" ]] && echo 1 || echo 0)"
    print_row "panel token" "${dashboard_token:-unavailable}" "$([[ -n "$dashboard_token" ]] && echo 1 || echo 0)"
    print_row "wl stale" "${stale_sec:-$STATS_COLLECTOR_STALE_SEC_DEFAULT}s + confirm ${wl_offline_confirm_sec:-$STATS_COLLECTOR_WL_OFFLINE_CONFIRM_SEC_DEFAULT}s" 1
    print_row "bl stale" "${bl_stale_sec:-$STATS_COLLECTOR_BL_STALE_SEC_DEFAULT}s + confirm ${bl_offline_confirm_sec:-$STATS_COLLECTOR_BL_OFFLINE_CONFIRM_SEC_DEFAULT}s" 1
    print_row "bl push" "target ${bl_push_interval_sec:-$STATS_COLLECTOR_BL_PUSH_INTERVAL_SEC_DEFAULT}s / fallback ${bl_stale_fallback_sec:-$STATS_COLLECTOR_BL_STALE_FALLBACK_SEC_DEFAULT}s" 1
    print_row "push miss" ">${push_miss_threshold:-$STATS_COLLECTOR_PUSH_MISS_THRESHOLD_DEFAULT}/${push_miss_window_sec:-$STATS_COLLECTOR_PUSH_MISS_WINDOW_SEC_DEFAULT}s cooldown ${push_miss_alert_cooldown:-$STATS_COLLECTOR_PUSH_MISS_ALERT_COOLDOWN_DEFAULT}s" 1
    print_row "Remnawave API" "${remna_api_url:-empty} / $([[ -n "$remna_api_token" ]] && echo token-set || echo no-token)" "$([[ -n "$remna_api_url" && -n "$remna_api_token" ]] && echo 1 || echo 0)"
    print_row "Remnawave node alert" "${remna_node_alert_enabled:-$REMNA_NODE_ALERT_ENABLED_DEFAULT} / poll ${remna_node_poll_sec:-$REMNA_NODE_POLL_SEC_DEFAULT}s" "$([[ "${remna_node_alert_enabled:-$REMNA_NODE_ALERT_ENABLED_DEFAULT}" == "1" && -n "$remna_api_url" && -n "$remna_api_token" ]] && echo 1 || echo 0)"
    print_row "Remnawave offline guard" "${remna_offline_guard_enabled:-$REMNA_OFFLINE_GUARD_ENABLED_DEFAULT} / state ${remna_offline_state_max_age_sec:-$REMNA_OFFLINE_STATE_MAX_AGE_SEC_DEFAULT}s / logs ${remna_offline_log_grace_sec:-$REMNA_OFFLINE_LOG_GRACE_SEC_DEFAULT}s" "$([[ "${remna_offline_guard_enabled:-$REMNA_OFFLINE_GUARD_ENABLED_DEFAULT}" == "1" ]] && echo 1 || echo 0)"
    print_row "ip source" "${ip_limit_source:-$IP_LIMIT_SOURCE_DEFAULT} / enabled ${ip_limit_enabled:-0}" 1
    print_row "ip alert" ">${ip_limit_alert_threshold:-$IP_LIMIT_ALERT_THRESHOLD_DEFAULT} IP / top ${ip_limit_alert_top:-$IP_LIMIT_ALERT_TOP_DEFAULT} / scan ${ip_limit_scan_sec:-$IP_LIMIT_COLLECTOR_SCAN_SEC_DEFAULT}s"
    print_row "ip mode" "alerts only / no restrictions" 1
    print_row "ip max events" "${ip_limit_max_events:-$IP_LIMIT_MAX_EVENTS_DEFAULT}"
    print_row "asn lookup" "${asn_lookup_enabled:-1} / cache ${asn_cache_sec:-$ASN_CACHE_SEC_DEFAULT}s" "$([[ "${asn_lookup_enabled:-1}" == "1" ]] && echo 1 || echo 0)"
    print_row "proxy monitor" "${proxy_monitor_enabled:-$PROXY_MONITOR_ENABLED_DEFAULT} / poll ${proxy_poll_sec:-$PROXY_POLL_SEC_DEFAULT}s / confirm ${proxy_fail_confirm:-$PROXY_FAIL_CONFIRM_DEFAULT} / chat ${proxy_chat_id:-collector} / $([[ -n "$proxy_bot_token" ]] && echo dedicated-bot || echo collector-bot)" "$([[ "${proxy_monitor_enabled:-$PROXY_MONITOR_ENABLED_DEFAULT}" == "1" ]] && echo 1 || echo 0)"
    print_row "ip db" "${STATS_COLLECTOR_STATE_DIR}/ip_limit.sqlite" "$("${SUDO[@]}" test -s "${STATS_COLLECTOR_STATE_DIR}/ip_limit.sqlite" 2>/dev/null && echo 1 || echo 0)"
    if "${SUDO[@]}" test -s "${STATS_COLLECTOR_STATE_DIR}/sni_allow.json" 2>/dev/null; then
        print_row "sni allow" "${STATS_COLLECTOR_STATE_DIR}/sni_allow.json" 1
    else
        print_row "sni allow" "empty" 1
    fi

    if command_exists curl; then
        health_log="$(mktemp)"
        if curl -4 -fsS --connect-timeout 3 --max-time 5 "http://${health_host}:${listen_port}/health" >"$health_log" 2>&1; then
            print_row "local health" "$(tr '\n' ' ' < "$health_log")" 1
        else
            rc=$?
            print_row "local health" "rc=${rc}: $(tr '\n' ' ' < "$health_log")" 0
        fi
        rm -f "$health_log"
        if [[ -n "$remna_api_url" && -n "$remna_api_token" ]]; then
            remna_test_id="$("${SUDO[@]}" python3 - "${STATS_COLLECTOR_STATE_DIR}/ip_limit.sqlite" <<'PY' 2>/dev/null || true
import sqlite3
import sys

path = sys.argv[1]
try:
    conn = sqlite3.connect(path)
    row = conn.execute(
        "SELECT user FROM ip_limit_events GROUP BY user ORDER BY max(last_seen) DESC LIMIT 1"
    ).fetchone()
    if row and str(row[0]).strip():
        print(str(row[0]).strip())
except Exception:
    pass
PY
)"
            if [[ -n "$remna_test_id" ]]; then
                remna_test_log="$(mktemp)"
                remna_curl_tls=()
                if [[ "${remna_api_insecure:-0}" == "1" ]]; then
                    remna_curl_tls=(-k)
                fi
                remna_code="$(curl -4 ${remna_curl_tls[@]+"${remna_curl_tls[@]}"} -sS --connect-timeout 3 --max-time 8 \
                    -H "Authorization: Bearer ${remna_api_token}" \
                    -H "Accept: application/json" \
                    -o "$remna_test_log" \
                    -w '%{http_code}' \
                    "${remna_api_url%/}/api/users/by-id/${remna_test_id}" 2>>"$remna_test_log" || true)"
                if [[ "$remna_code" =~ ^2[0-9][0-9]$ ]]; then
                    remna_probe="$(python3 - "$remna_test_log" <<'PY' 2>/dev/null || true
import json
import sys

def extract(payload):
    if not isinstance(payload, dict):
        return None
    candidates = [payload]
    for key in ("response", "user", "data"):
        value = payload.get(key)
        if isinstance(value, dict):
            candidates.append(value)
            for nested_key in ("user", "data"):
                nested = value.get(nested_key)
                if isinstance(nested, dict):
                    candidates.append(nested)
    user_keys = {"username", "email", "tag", "status", "expireAt", "trafficLimitBytes", "userTraffic"}
    for candidate in candidates:
        if any(key in candidate for key in user_keys):
            return candidate
    return None

try:
    with open(sys.argv[1], "r", encoding="utf-8") as fh:
        user = extract(json.load(fh))
except Exception:
    user = None

if not user:
    print("no-user")
else:
    name = ""
    for key in ("username", "email", "tag"):
        value = str(user.get(key) or "").strip()
        if value:
            name = value
            break
    status = str(user.get("status") or "").strip()
    parts = []
    if name:
        parts.append(f"user={name}")
    if status:
        parts.append(f"status={status}")
    print(" ".join(parts) if parts else "user-found")
PY
)"
                    if [[ -n "$remna_probe" && "$remna_probe" != "no-user" ]]; then
                        print_row "Remnawave lookup" "id=${remna_test_id} http=${remna_code} ${remna_probe}" 1
                    else
                        print_row "Remnawave lookup" "id=${remna_test_id} http=${remna_code} no-user: $(head -c 120 "$remna_test_log" | tr '\n' ' ')" 0
                    fi
                else
                    print_row "Remnawave lookup" "id=${remna_test_id} http=${remna_code:-curl}: $(head -c 120 "$remna_test_log" | tr '\n' ' ')" 0
                fi
                rm -f "$remna_test_log"
            else
                print_row "Remnawave lookup" "нет активных ID в ip_limit.sqlite"
            fi
        fi
    else
        print_row "local health" "curl не установлен" 0
    fi
}

stats_collector_alerts_menu() {
    header
    require_panel_mode
    need_root
    local list_file result_file query result_line result_action result_name rc was_active

    if ! "${SUDO[@]}" test -s "$STATS_COLLECTOR_CONFIG" 2>/dev/null; then
        fail "Коллектор ещё не настроен. Сначала установи его через пункт «Коллектор статистики»."
        return 1
    fi

    write_stats_collector_script
    while true; do
        header
        echo -e "${BOLD}${PURPLE}[ УВЕДОМЛЕНИЯ КОЛЛЕКТОРА ]${NC}"
        echo -e "${BOLD}Не получать push-уведомления:${NC}"
        list_file="$(mktemp)"
        if "${SUDO[@]}" env KTO_STATS_COLLECTOR_CONFIG="$STATS_COLLECTOR_CONFIG" \
            "$STATS_COLLECTOR_SCRIPT" --connection-alerts-list > "$list_file" 2>> "$LOG_FILE"; then
            if [[ -s "$list_file" ]]; then
                while IFS= read -r result_name; do
                    [[ -n "$result_name" ]] && printf '  - %s\n' "$result_name"
                done < "$list_file"
            else
                echo -e "  ${DIM}нет${NC}"
            fi
        else
            rm -f "$list_file"
            fail "Не удалось прочитать список отключённых уведомлений"
            return 1
        fi
        rm -f "$list_file"

        echo
        echo -e "${DIM}Статистика, SLA и downtime продолжат работать. Меняются только lost/restored уведомления.${NC}"
        echo -e "${DIM}Ввод обычной машины отключает уведомления, повторный ввод включает обратно.${NC}"
        echo -ne "${PURPLE}>${NC} ${BOLD}Название машины [0 - назад]:${NC} "
        read -r query
        query="$(trim_whitespace "$query")"
        if [[ -z "$query" || "$query" == "0" ]]; then
            return 0
        fi

        was_active=0
        if "${SUDO[@]}" systemctl is-active --quiet "$STATS_COLLECTOR_SERVICE" 2>/dev/null; then
            was_active=1
            if ! "${SUDO[@]}" systemctl stop "$STATS_COLLECTOR_SERVICE" >> "$LOG_FILE" 2>&1; then
                fail "Не удалось временно остановить коллектор"
                return 1
            fi
        fi

        result_file="$(mktemp)"
        if "${SUDO[@]}" env KTO_STATS_COLLECTOR_CONFIG="$STATS_COLLECTOR_CONFIG" \
            "$STATS_COLLECTOR_SCRIPT" --connection-alerts-toggle "$query" > "$result_file" 2>&1; then
            rc=0
        else
            rc=$?
        fi

        if (( was_active == 1 )); then
            if ! "${SUDO[@]}" systemctl start "$STATS_COLLECTOR_SERVICE" >> "$LOG_FILE" 2>&1; then
                cat "$result_file" >> "$LOG_FILE" 2>/dev/null || true
                rm -f "$result_file"
                fail "Состояние сохранено, но коллектор не запустился обратно"
                return 1
            fi
        fi

        result_line="$(tail -n 1 "$result_file" 2>/dev/null | tr -d '\r')"
        cat "$result_file" >> "$LOG_FILE" 2>/dev/null || true
        rm -f "$result_file"
        IFS=$'\t' read -r result_action result_name <<< "$result_line"
        if (( rc != 0 )); then
            fail "${result_name:-Не удалось изменить уведомления}"
        elif [[ "$result_action" == "disabled" ]]; then
            ok "Lost/restored уведомления отключены: ${result_name}"
        elif [[ "$result_action" == "enabled" ]]; then
            ok "Lost/restored уведомления включены: ${result_name}"
        else
            fail "Коллектор вернул непонятный ответ"
        fi

        echo
        echo -ne "${PURPLE}>${NC} Нажмите Enter, чтобы продолжить..."
        read -r _
    done
}

stats_collector_proxy_run_cli() {
    local flag="$1"
    header
    require_panel_mode
    need_root
    if ! "${SUDO[@]}" test -s "$STATS_COLLECTOR_CONFIG" 2>/dev/null; then
        fail "Коллектор ещё не настроен. Сначала установи его через пункт «Коллектор статистики»."
        return 1
    fi
    write_stats_collector_script
    "${SUDO[@]}" env KTO_STATS_COLLECTOR_CONFIG="$STATS_COLLECTOR_CONFIG" \
        "$STATS_COLLECTOR_SCRIPT" "$flag"
}

stats_collector_proxy_configure() {
    header
    require_panel_mode
    need_root
    if ! "${SUDO[@]}" test -s "$STATS_COLLECTOR_CONFIG" 2>/dev/null; then
        fail "Коллектор ещё не настроен. Сначала установи его через пункт «Коллектор статистики»."
        return 1
    fi
    local cur_bot cur_chat cur_thread cur_poll cur_confirm new_bot new_chat new_thread new_poll new_confirm
    cur_bot="$(config_get KTO_COLLECTOR_PROXY_BOT_TOKEN "$STATS_COLLECTOR_CONFIG")"
    cur_chat="$(config_get KTO_COLLECTOR_PROXY_CHAT_ID "$STATS_COLLECTOR_CONFIG")"
    cur_thread="$(config_get KTO_COLLECTOR_PROXY_THREAD_ID "$STATS_COLLECTOR_CONFIG")"
    cur_poll="$(config_get KTO_COLLECTOR_PROXY_POLL_SEC "$STATS_COLLECTOR_CONFIG")"
    cur_confirm="$(config_get KTO_COLLECTOR_PROXY_FAIL_CONFIRM "$STATS_COLLECTOR_CONFIG")"
    cur_poll="${cur_poll:-$PROXY_POLL_SEC_DEFAULT}"
    cur_confirm="${cur_confirm:-$PROXY_FAIL_CONFIRM_DEFAULT}"

    echo -e "${BOLD}${PURPLE}[ НАСТРОЙКА АЛЕРТОВ ПРОКСИ ]${NC}"
    echo -e "${DIM}Оставь пустым, чтобы сохранить текущее значение (или '-' чтобы сбросить на бота/чат коллектора).${NC}"
    echo
    printf 'Telegram Bot Token для прокси [%s]: ' "$([[ -n "$cur_bot" ]] && echo 'задан, Enter оставить' || echo 'бот коллектора')"
    read -r -s new_bot || { kto_tty_restore; return 1; }
    [[ -t 0 ]] && stty echo icanon 2>/dev/null || true
    new_bot="${new_bot%$'\r'}"
    printf '\n'
    if [[ "$new_bot" == "-" ]]; then
        new_bot=""
    elif [[ -z "$new_bot" ]]; then
        new_bot="$cur_bot"
    fi

    printf 'Telegram Chat ID для прокси [%s]: ' "${cur_chat:-чат коллектора}"
    read -r new_chat
    new_chat="${new_chat%$'\r'}"
    if [[ "$new_chat" == "-" ]]; then
        new_chat=""
    elif [[ -z "$new_chat" ]]; then
        new_chat="$cur_chat"
    fi

    printf 'Telegram Topic/Thread ID (опционально) [%s]: ' "${cur_thread:-нет}"
    read -r new_thread
    new_thread="${new_thread%$'\r'}"
    if [[ "$new_thread" == "-" ]]; then
        new_thread=""
    elif [[ -z "$new_thread" ]]; then
        new_thread="$cur_thread"
    fi

    new_poll="$(ask_int "Интервал проверки прокси (сек)" "$cur_poll" 15 3600)"
    new_confirm="$(ask_int "Подряд неудачных проверок до алерта" "$cur_confirm" 1 10)"

    KTO_COLLECTOR_PROXY_MONITOR_ENABLED="1" \
    KTO_COLLECTOR_PROXY_BOT_TOKEN="$new_bot" \
    KTO_COLLECTOR_PROXY_CHAT_ID="$new_chat" \
    KTO_COLLECTOR_PROXY_THREAD_ID="$new_thread" \
    KTO_COLLECTOR_PROXY_POLL_SEC="$new_poll" \
    KTO_COLLECTOR_PROXY_FAIL_CONFIRM="$new_confirm" \
        install_stats_collector
}

stats_collector_proxy_menu() {
    require_panel_mode
    need_root
    if ! "${SUDO[@]}" test -s "$STATS_COLLECTOR_CONFIG" 2>/dev/null; then
        header
        fail "Коллектор ещё не настроен. Сначала установи его через пункт «Коллектор статистики»."
        menu_pause
        return 1
    fi

    local cursor=0 enabled chat_id bot_token poll_sec confirm_cnt toggle_label next_enabled
    while true; do
        enabled="$(config_get KTO_COLLECTOR_PROXY_MONITOR_ENABLED "$STATS_COLLECTOR_CONFIG")"
        enabled="${enabled:-$PROXY_MONITOR_ENABLED_DEFAULT}"
        chat_id="$(config_get KTO_COLLECTOR_PROXY_CHAT_ID "$STATS_COLLECTOR_CONFIG")"
        bot_token="$(config_get KTO_COLLECTOR_PROXY_BOT_TOKEN "$STATS_COLLECTOR_CONFIG")"
        poll_sec="$(config_get KTO_COLLECTOR_PROXY_POLL_SEC "$STATS_COLLECTOR_CONFIG")"
        confirm_cnt="$(config_get KTO_COLLECTOR_PROXY_FAIL_CONFIRM "$STATS_COLLECTOR_CONFIG")"
        if [[ "$enabled" == "1" ]]; then
            toggle_label="Выключить мониторинг прокси"
            next_enabled="0"
        else
            toggle_label="Включить мониторинг прокси"
            next_enabled="1"
        fi
        MENU_LABELS=(
            "Настроить Telegram-бота, чат и интервал"
            "Проверить статус прокси сейчас"
            "Отправить тест-отчёт в Telegram"
            "$toggle_label"
        )
        MENU_ACTIONS=(
            "proxy-config"
            "proxy-status"
            "proxy-test"
            "proxy-toggle"
        )
        menu_select "МОНИТОРИНГ ПРОКСИ (${enabled}, poll ${poll_sec:-$PROXY_POLL_SEC_DEFAULT}s, confirm ${confirm_cnt:-$PROXY_FAIL_CONFIRM_DEFAULT}, chat ${chat_id:-collector}, $([[ -n "$bot_token" ]] && echo 'отдельный бот' || echo 'бот коллектора'))" "Назад" "" "$cursor"
        cursor="$MENU_SELECTED_INDEX"

        case "$MENU_SELECTED_ACTION" in
            proxy-config) stats_collector_proxy_configure || true; menu_pause ;;
            proxy-status) stats_collector_proxy_run_cli --proxy-status || true; menu_pause ;;
            proxy-test) stats_collector_proxy_run_cli --proxy-test || true; menu_pause ;;
            proxy-toggle)
                KTO_COLLECTOR_PROXY_MONITOR_ENABLED="$next_enabled" install_stats_collector || true
                menu_pause
                ;;
            __back__|__eof__) return 0 ;;
            *)
                fail "Неверный выбор"
                if ! menu_is_interactive; then
                    return 1
                fi
                sleep 1
                ;;
        esac
    done
}

write_stats_push_script() {
    install_asset_file scripts/kto-stats-push.sh "$STATS_PUSH_SCRIPT" 0755
    if ! "${SUDO[@]}" mkdir -p "$(dirname "$STATS_PUSH_HAPROXY_HELPER")" >> "$LOG_FILE" 2>&1; then
        fail "Не удалось создать каталог HAProxy helper"
        return 1
    fi
    install_asset_file kto.sh "$STATS_PUSH_HAPROXY_HELPER" 0755
}

write_stats_push_service() {
    local interval="$1"
    write_root_file "/etc/systemd/system/${STATS_PUSH_SERVICE}" <<EOF
[Unit]
Description=kto stats push
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=${STATS_PUSH_SCRIPT}
TimeoutStartSec=360
EOF

    write_root_file "/etc/systemd/system/${STATS_PUSH_TIMER}" <<EOF
[Unit]
Description=kto stats push timer

[Timer]
OnBootSec=20
OnActiveSec=10s
OnUnitActiveSec=${interval}s
OnUnitInactiveSec=${interval}s
AccuracySec=1s
Unit=${STATS_PUSH_SERVICE}

[Install]
WantedBy=timers.target
EOF
}

install_stats_push_client() {
    header
    require_push_mode
    need_root

    local default_iface default_name node_name node_id node_uuid node_kind require_signed_response iface collector_url secret interval existing_config=0
    local ip_limit_enabled ip_limit_log_file ip_limit_docker_container ip_limit_user_regex ip_limit_ip_regex ip_limit_scan_sec ip_limit_tail_lines ip_limit_max_events ip_limit_xray_logs
    local safe_name safe_id safe_uuid safe_kind safe_require_signed_response safe_iface safe_url safe_secret safe_interval
    local safe_ip_limit_enabled safe_ip_limit_log_file safe_ip_limit_docker safe_ip_limit_user_regex safe_ip_limit_ip_regex safe_ip_limit_scan_sec safe_ip_limit_tail_lines safe_ip_limit_max_events safe_ip_limit_xray_logs
    node_uuid=""
    node_kind=""
    require_signed_response=""

    default_iface="$(config_get KTO_PUSH_IFACE "$STATS_PUSH_CONFIG")"
    default_iface="${default_iface:-$(default_network_interface)}"
    default_name="$(config_get KTO_PUSH_NODE_NAME "$STATS_PUSH_CONFIG")"
    if text_has_bad_utf8 "$default_name"; then
        warn "В старом push-конфиге имя машины уже с битой кодировкой, попрошу ввести его заново."
        default_name=""
    fi
    default_name="${default_name:-$(hostname 2>/dev/null || echo whitelist)}"

    if "${SUDO[@]}" test -s "$STATS_PUSH_CONFIG" 2>/dev/null; then
        node_id="$(config_get KTO_PUSH_NODE_ID "$STATS_PUSH_CONFIG")"
        node_name="$(config_get KTO_PUSH_NODE_NAME "$STATS_PUSH_CONFIG")"
        node_uuid="$(config_get KTO_PUSH_NODE_UUID "$STATS_PUSH_CONFIG")"
        node_kind="$(config_get KTO_PUSH_NODE_KIND "$STATS_PUSH_CONFIG")"
        require_signed_response="$(config_get KTO_PUSH_REQUIRE_SIGNED_RESPONSE "$STATS_PUSH_CONFIG")"
        iface="$(config_get KTO_PUSH_IFACE "$STATS_PUSH_CONFIG")"
        collector_url="$(config_get KTO_PUSH_COLLECTOR_URL "$STATS_PUSH_CONFIG")"
        secret="$(config_get KTO_PUSH_SECRET "$STATS_PUSH_CONFIG")"
        interval="$(config_get KTO_PUSH_INTERVAL "$STATS_PUSH_CONFIG")"
        ip_limit_enabled="$(config_get KTO_IP_LIMIT_ENABLED "$STATS_PUSH_CONFIG")"
        ip_limit_log_file="$(config_get KTO_IP_LIMIT_LOG_FILE "$STATS_PUSH_CONFIG")"
        ip_limit_docker_container="$(config_get KTO_IP_LIMIT_DOCKER_CONTAINER "$STATS_PUSH_CONFIG")"
        ip_limit_user_regex="$(config_get KTO_IP_LIMIT_USER_REGEX "$STATS_PUSH_CONFIG")"
        ip_limit_ip_regex="$(config_get KTO_IP_LIMIT_IP_REGEX "$STATS_PUSH_CONFIG")"
        ip_limit_scan_sec="$(config_get KTO_IP_LIMIT_SCAN_SEC "$STATS_PUSH_CONFIG")"
        ip_limit_tail_lines="$(config_get KTO_IP_LIMIT_TAIL_LINES "$STATS_PUSH_CONFIG")"
        ip_limit_max_events="$(config_get KTO_IP_LIMIT_MAX_EVENTS "$STATS_PUSH_CONFIG")"
        ip_limit_xray_logs="$(config_get KTO_IP_LIMIT_XRAY_LOGS "$STATS_PUSH_CONFIG")"
        if text_has_bad_utf8 "$node_name" || text_has_bad_utf8 "$node_id"; then
            warn "В push-конфиге имя машины сохранено с битой кодировкой, пройду настройку заново."
            node_name=""
            node_id=""
        fi
        if [[ -n "$node_id" && -n "$node_name" && -n "$iface" && -n "$collector_url" && -n "$secret" ]]; then
            existing_config=1
        else
            warn "Конфиг push неполный, пройду настройку заново."
        fi
    fi

    if (( existing_config == 1 )); then
        interval="${interval:-$STATS_PUSH_INTERVAL_DEFAULT}"
        node_id="${node_id:-$node_name}"
        ip_limit_enabled="${ip_limit_enabled:-$IP_LIMIT_ENABLED_DEFAULT}"
        ip_limit_log_file="${ip_limit_log_file:-}"
        ip_limit_docker_container="${ip_limit_docker_container:-$REMNA_CONTAINER}"
        ip_limit_user_regex="${ip_limit_user_regex:-}"
        ip_limit_ip_regex="${ip_limit_ip_regex:-}"
        ip_limit_scan_sec="${ip_limit_scan_sec:-$IP_LIMIT_SCAN_SEC_DEFAULT}"
        ip_limit_tail_lines="${ip_limit_tail_lines:-$IP_LIMIT_TAIL_LINES_DEFAULT}"
        if [[ "$ip_limit_tail_lines" == "500" ]]; then
            ip_limit_tail_lines="$IP_LIMIT_TAIL_LINES_DEFAULT"
        fi
        ip_limit_max_events="${ip_limit_max_events:-$IP_LIMIT_MAX_EVENTS_DEFAULT}"
        ip_limit_xray_logs="${ip_limit_xray_logs:-$IP_LIMIT_XRAY_LOGS_DEFAULT}"
        require_signed_response="${require_signed_response:-0}"
        if ! network_interface_exists "$iface"; then
            fail "Интерфейс ${iface} из конфига не найден. Проверь: ip -br link"
            return 1
        fi
        if [[ ! "$collector_url" =~ ^https?:// ]]; then
            fail "URL коллектора в конфиге должен начинаться с http:// или https://"
            return 1
        fi
    else
        node_name="$(ask_text "Название машины" "$default_name")"
        if text_has_bad_utf8 "$node_name"; then
            fail "Название машины прочиталось невалидным UTF-8. Включил stty iutf8, повтори ввод без исправления кириллицы backspace."
            return 1
        fi
        node_id="$node_name"
        iface="$(ask_text "Интерфейс" "${iface:-${default_iface:-eth0}}")"
        if ! network_interface_exists "$iface"; then
            fail "Интерфейс ${iface} не найден. Проверь: ip -br link"
            return 1
        fi
        collector_url="$(ask_text "URL коллектора" "${collector_url:-$STATS_COLLECTOR_URL_DEFAULT}")"
        if [[ ! "$collector_url" =~ ^https?:// ]]; then
            fail "URL коллектора должен начинаться с http:// или https://"
            return 1
        fi
        secret="$(ask_secret_value "Секрет коллектора" "${secret:-}")"
        interval="$(ask_int "Интервал push, сек" "${interval:-$STATS_PUSH_INTERVAL_DEFAULT}" 1 3600)"
        ip_limit_enabled="$IP_LIMIT_ENABLED_DEFAULT"
        ip_limit_log_file=""
        ip_limit_docker_container="$REMNA_CONTAINER"
        ip_limit_user_regex=""
        ip_limit_ip_regex=""
        ip_limit_scan_sec="$IP_LIMIT_SCAN_SEC_DEFAULT"
        ip_limit_tail_lines="$IP_LIMIT_TAIL_LINES_DEFAULT"
        ip_limit_max_events="$IP_LIMIT_MAX_EVENTS_DEFAULT"
        ip_limit_xray_logs="$IP_LIMIT_XRAY_LOGS_DEFAULT"
        require_signed_response=0
    fi

    node_uuid="${node_uuid,,}"
    if [[ ! "$node_uuid" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$ ]]; then
        node_uuid="$(generate_node_uuid)"
    fi
    if [[ ! "$node_uuid" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$ ]]; then
        fail "Не удалось создать UUID машины."
        return 1
    fi
    if [[ "$MACHINE_MODE" == "whitelist" ]]; then
        node_kind="wl"
    else
        node_kind="bl"
    fi
    if [[ "$require_signed_response" != "1" ]]; then
        require_signed_response=0
    fi

    safe_name="$(escape_config_value "$node_name")"
    safe_id="$(escape_config_value "$node_id")"
    safe_uuid="$(escape_config_value "$node_uuid")"
    safe_kind="$(escape_config_value "$node_kind")"
    safe_require_signed_response="$(escape_config_value "$require_signed_response")"
    safe_iface="$(escape_config_value "$iface")"
    safe_url="$(escape_config_value "$collector_url")"
    safe_secret="$(escape_config_value "$secret")"
    safe_interval="$(escape_config_value "$interval")"
    safe_ip_limit_enabled="$(escape_config_value "$ip_limit_enabled")"
    safe_ip_limit_log_file="$(escape_config_value "$ip_limit_log_file")"
    safe_ip_limit_docker="$(escape_config_value "$ip_limit_docker_container")"
    safe_ip_limit_user_regex="$(escape_config_value "$ip_limit_user_regex")"
    safe_ip_limit_ip_regex="$(escape_config_value "$ip_limit_ip_regex")"
    safe_ip_limit_scan_sec="$(escape_config_value "$ip_limit_scan_sec")"
    safe_ip_limit_tail_lines="$(escape_config_value "$ip_limit_tail_lines")"
    safe_ip_limit_max_events="$(escape_config_value "$ip_limit_max_events")"
    safe_ip_limit_xray_logs="$(escape_config_value "$ip_limit_xray_logs")"

    if (( existing_config == 1 )); then
        stage "Обновляю push статистики"
    else
        stage "Устанавливаю push статистики"
    fi
    must "Установка пакетов push" apt_install_with_update_if_missing curl jq vnstat iptables conntrack socat openssl
    local monitor_iface
    while IFS= read -r monitor_iface; do
        [[ -n "$monitor_iface" ]] || continue
        if ! "${SUDO[@]}" vnstat --json -i "$monitor_iface" >/dev/null 2>&1; then
            cmd "${SUDO[@]}" vnstat -i "$monitor_iface" --add || true
        fi
    done < <(
        {
            printf '%s\n' "$iface"
            list_haproxy_additional_source_ips | awk -F '\t' '{print $2}'
        } | awk 'NF && !seen[$0]++'
    )
    cmd "${SUDO[@]}" systemctl enable --now vnstat || true
    cmd "${SUDO[@]}" systemctl restart vnstat || true
    local legacy_unit
    for legacy_unit in kto-traffic-stats-bot.service kto-traffic-report.timer kto-traffic-report.service; do
        if "${SUDO[@]}" systemctl cat "$legacy_unit" >/dev/null 2>&1; then
            cmd "${SUDO[@]}" systemctl disable --now "$legacy_unit" || true
        fi
    done
    cmd "${SUDO[@]}" rm -f /usr/local/bin/kto-traffic-stats-bot /usr/local/bin/kto-traffic-report \
        /etc/systemd/system/kto-traffic-stats-bot.service \
        /etc/systemd/system/kto-traffic-report.service \
        /etc/systemd/system/kto-traffic-report.timer \
        /etc/kto-traffic-report.conf || true

    write_root_file_mode 0600 "$STATS_PUSH_CONFIG" <<EOF
KTO_PUSH_NODE_ID="$safe_id"
KTO_PUSH_NODE_NAME="$safe_name"
KTO_PUSH_NODE_UUID="$safe_uuid"
KTO_PUSH_NODE_KIND="$safe_kind"
KTO_PUSH_IFACE="$safe_iface"
KTO_PUSH_COLLECTOR_URL="$safe_url"
KTO_PUSH_SECRET="$safe_secret"
KTO_PUSH_REQUIRE_SIGNED_RESPONSE="$safe_require_signed_response"
KTO_PUSH_INTERVAL="$safe_interval"
KTO_IP_LIMIT_ENABLED="$safe_ip_limit_enabled"
KTO_IP_LIMIT_LOG_FILE="$safe_ip_limit_log_file"
KTO_IP_LIMIT_DOCKER_CONTAINER="$safe_ip_limit_docker"
KTO_IP_LIMIT_USER_REGEX="$safe_ip_limit_user_regex"
KTO_IP_LIMIT_IP_REGEX="$safe_ip_limit_ip_regex"
KTO_IP_LIMIT_SCAN_SEC="$safe_ip_limit_scan_sec"
KTO_IP_LIMIT_TAIL_LINES="$safe_ip_limit_tail_lines"
KTO_IP_LIMIT_MAX_EVENTS="$safe_ip_limit_max_events"
KTO_IP_LIMIT_XRAY_LOGS="$safe_ip_limit_xray_logs"
EOF
    write_stats_push_script
    write_stats_push_service "$interval"
    cmd "${SUDO[@]}" systemctl daemon-reload
    cmd "${SUDO[@]}" systemctl enable --now "$STATS_PUSH_TIMER"

    if (( existing_config == 1 )); then
        ok "Пуш статистики обновлён (${SCRIPT_BUILD})"
    else
        ok "Пуш статистики установлен (${SCRIPT_BUILD})"
    fi
    ok "Машина: ${node_name}"
    ok "Коллектор: ${collector_url}"
    ok "Интервал: ${interval}s"
    ok "Старые прямые Telegram-задачи на whitelist удалены"

    stage "Тестовый push"
    local push_test_log
    push_test_log="$(mktemp)"
    if "${SUDO[@]}" "$STATS_PUSH_SCRIPT" >"$push_test_log" 2>&1; then
        cat "$push_test_log" >> "$LOG_FILE" 2>/dev/null || true
        ok "Push отправлен"
    else
        warn "Push не отправился. Ниже точная причина:"
        cat "$push_test_log" >> "$LOG_FILE" 2>/dev/null || true
        sed -n '1,80p' "$push_test_log" >&2 || true
    fi
    rm -f "$push_test_log"
}

send_stats_push_once() {
    header
    require_push_mode
    need_root
    if ! "${SUDO[@]}" test -f "$STATS_PUSH_CONFIG" 2>/dev/null; then
        fail "Push статистики не настроен."
        return 0
    fi
    write_stats_push_script
    stage "Отправляю push"
    if "${SUDO[@]}" "$STATS_PUSH_SCRIPT"; then
        ok "Push отправлен (${SCRIPT_BUILD})"
    else
        warn "Push не отправился."
    fi
}

stats_push_status() {
    header
    require_push_mode
    need_root
    local timer_state config_ok
    timer_state="$(service_ok "$STATS_PUSH_TIMER")"
    config_ok="$([[ -s "$STATS_PUSH_CONFIG" ]] && echo 1 || echo 0)"
    print_row "push конфиг" "$STATS_PUSH_CONFIG" "$config_ok"
    print_row "push timer" "$STATS_PUSH_TIMER" "$timer_state"
}

stats_push_delete_client() {
    local had_push=0
    if "${SUDO[@]}" test -e "$STATS_PUSH_CONFIG" 2>/dev/null \
        || "${SUDO[@]}" test -e "$STATS_PUSH_SCRIPT" 2>/dev/null \
        || "${SUDO[@]}" test -e "$STATS_PUSH_HAPROXY_HELPER" 2>/dev/null \
        || "${SUDO[@]}" systemctl cat "$STATS_PUSH_TIMER" >/dev/null 2>&1 \
        || "${SUDO[@]}" systemctl cat "$STATS_PUSH_SERVICE" >/dev/null 2>&1; then
        had_push=1
    fi

    stage "Удаляю push статистики"
    cmd "${SUDO[@]}" systemctl disable --now "$STATS_PUSH_TIMER" "$STATS_PUSH_SERVICE" || true
    cmd "${SUDO[@]}" rm -f \
        "$STATS_PUSH_CONFIG" \
        "$STATS_PUSH_SCRIPT" \
        "$STATS_PUSH_HAPROXY_HELPER" \
        "$STATS_PUSH_TIMEOUT_DROPIN" \
        "/etc/systemd/system/${STATS_PUSH_TIMER}" \
        "/etc/systemd/system/${STATS_PUSH_SERVICE}"
    cmd "${SUDO[@]}" rm -rf /var/lib/kto-stats-push
    cmd "${SUDO[@]}" systemctl daemon-reload || true
    cmd "${SUDO[@]}" systemctl reset-failed "$STATS_PUSH_TIMER" "$STATS_PUSH_SERVICE" || true
    if (( had_push == 1 )); then
        ok "Push статистики полностью удалён"
    else
        ok "Push статистики не был настроен"
    fi
}

stats_collector_clear_runtime_state() {
    local had_collector=0 unit_exists=0 backup_dir ts moved=0 file
    if "${SUDO[@]}" test -d "$STATS_COLLECTOR_STATE_DIR" 2>/dev/null \
        || "${SUDO[@]}" systemctl cat "$STATS_COLLECTOR_SERVICE" >/dev/null 2>&1; then
        had_collector=1
    fi
    if (( had_collector == 0 )); then
        ok "State коллектора не найден"
        return 0
    fi

    if "${SUDO[@]}" systemctl cat "$STATS_COLLECTOR_SERVICE" >/dev/null 2>&1; then
        unit_exists=1
        cmd "${SUDO[@]}" systemctl stop "$STATS_COLLECTOR_SERVICE" || true
    fi

    ts="$(date +%Y%m%d-%H%M%S)"
    backup_dir="${STATS_COLLECTOR_STATE_DIR}/backup-before-delete-${ts}"
    cmd "${SUDO[@]}" mkdir -p "$backup_dir"

    for file in \
        nodes.json \
        falls.json \
        daily_report_date \
        node_names.json \
        bl_groups.json \
        stats_off.json \
        connection_alerts_off.json \
        update_state.json \
        remna_nodes.json \
        ip_limit.sqlite \
        ip_limit.sqlite-shm \
        ip_limit.sqlite-wal; do
        if "${SUDO[@]}" test -e "${STATS_COLLECTOR_STATE_DIR}/${file}" 2>/dev/null; then
            cmd "${SUDO[@]}" mv "${STATS_COLLECTOR_STATE_DIR}/${file}" "${backup_dir}/${file}"
            moved=1
        fi
    done

    if (( unit_exists == 1 )); then
        cmd "${SUDO[@]}" systemctl start "$STATS_COLLECTOR_SERVICE" || true
    fi

    if (( moved == 1 )); then
        ok "State коллектора очищен"
        ok "Бэкап: ${backup_dir}"
    else
        ok "В state коллектора нечего чистить"
    fi
}

stats_push_delete_all() {
    header
    need_root
    stats_push_delete_client
    stats_collector_clear_runtime_state
    ok "Готово. Машины появятся заново только после новой настройки/запуска push."
}

run_stats_push_debug() {
    header
    require_push_mode
    need_root

    if ! "${SUDO[@]}" test -s "$STATS_PUSH_CONFIG" 2>/dev/null; then
        fail "Push статистики не настроен."
        return 0
    fi

    local node_id node_name iface collector_url secret interval health_url debug_log rc iface_ok interval_label
    local ip_limit_enabled ip_limit_log_file ip_limit_docker_container ip_limit_scan_sec ip_limit_tail_lines ip_limit_max_events ip_limit_xray_logs
    node_id="$(config_get KTO_PUSH_NODE_ID "$STATS_PUSH_CONFIG")"
    node_name="$(config_get KTO_PUSH_NODE_NAME "$STATS_PUSH_CONFIG")"
    iface="$(config_get KTO_PUSH_IFACE "$STATS_PUSH_CONFIG")"
    collector_url="$(config_get KTO_PUSH_COLLECTOR_URL "$STATS_PUSH_CONFIG")"
    secret="$(config_get KTO_PUSH_SECRET "$STATS_PUSH_CONFIG")"
    interval="$(config_get KTO_PUSH_INTERVAL "$STATS_PUSH_CONFIG")"
    ip_limit_enabled="$(config_get KTO_IP_LIMIT_ENABLED "$STATS_PUSH_CONFIG")"
    ip_limit_log_file="$(config_get KTO_IP_LIMIT_LOG_FILE "$STATS_PUSH_CONFIG")"
    ip_limit_docker_container="$(config_get KTO_IP_LIMIT_DOCKER_CONTAINER "$STATS_PUSH_CONFIG")"
    ip_limit_scan_sec="$(config_get KTO_IP_LIMIT_SCAN_SEC "$STATS_PUSH_CONFIG")"
    ip_limit_tail_lines="$(config_get KTO_IP_LIMIT_TAIL_LINES "$STATS_PUSH_CONFIG")"
    ip_limit_max_events="$(config_get KTO_IP_LIMIT_MAX_EVENTS "$STATS_PUSH_CONFIG")"
    ip_limit_xray_logs="$(config_get KTO_IP_LIMIT_XRAY_LOGS "$STATS_PUSH_CONFIG")"

    if network_interface_exists "$iface"; then
        iface_ok=1
    else
        iface_ok=0
    fi
    if [[ -n "$interval" ]]; then
        interval_label="${interval}s"
    else
        interval_label="empty"
    fi

    echo -e "${BOLD}${PURPLE}[ PUSH DEBUG ]${NC}"
    print_row "config" "$STATS_PUSH_CONFIG" "$([[ -s "$STATS_PUSH_CONFIG" ]] && echo 1 || echo 0)"
    print_row "node id" "${node_id:-empty}" "$([[ -n "$node_id" ]] && echo 1 || echo 0)"
    print_row "machine" "${node_name:-empty}" "$([[ -n "$node_name" ]] && echo 1 || echo 0)"
    print_row "iface" "${iface:-empty}" "$([[ -n "$iface" && "$iface_ok" == "1" ]] && echo 1 || echo 0)"
    print_row "collector" "${collector_url:-empty}" "$([[ "$collector_url" =~ ^https?:// ]] && echo 1 || echo 0)"
    print_row "interval" "$interval_label" "$([[ -n "$interval" ]] && echo 1 || echo 0)"
    print_row "secret" "$([[ -n "$secret" ]] && echo set || echo empty)" "$([[ -n "$secret" ]] && echo 1 || echo 0)"
    print_row "ip limit" "${ip_limit_enabled:-0}" "$([[ "${ip_limit_enabled:-0}" == "1" ]] && echo 1 || echo 0)"
    print_row "ip log file" "${ip_limit_log_file:-empty}"
    print_row "ip docker" "${ip_limit_docker_container:-empty}"
    print_row "ip scan" "${ip_limit_scan_sec:-$IP_LIMIT_SCAN_SEC_DEFAULT}s"
    print_row "ip tail" "${ip_limit_tail_lines:-$IP_LIMIT_TAIL_LINES_DEFAULT}"
    print_row "ip max events" "${ip_limit_max_events:-$IP_LIMIT_MAX_EVENTS_DEFAULT}"
    print_row "ip xray logs" "${ip_limit_xray_logs:-$IP_LIMIT_XRAY_LOGS_DEFAULT}"

    if [[ -z "$collector_url" || -z "$secret" ]]; then
        fail "В конфиге нет URL коллектора или секрета."
        return 1
    fi

    echo
    stage "Проверяю health коллектора"
    health_url="${collector_url%/}/health"
    debug_log="$(mktemp)"
    if curl -4 -fsS --connect-timeout 5 --max-time 10 "$health_url" >"$debug_log" 2>&1; then
        ok "Коллектор отвечает: $(tr '\n' ' ' < "$debug_log")"
    else
        rc=$?
        warn "Health коллектора не ответил rc=${rc}: $(tr '\n' ' ' < "$debug_log")"
        warn "Проверь на панели: systemctl status kto-stats-collector && ss -lntp | grep ':1337'"
    fi
    rm -f "$debug_log"

    write_stats_push_script
    echo
    stage "Запускаю push"
    debug_log="$(mktemp)"
    if "${SUDO[@]}" "$STATS_PUSH_SCRIPT" >"$debug_log" 2>&1; then
        ok "Push успешен"
        sed -n '1,120p' "$debug_log" || true
    else
        rc=$?
        warn "Push упал rc=${rc}"
        if [[ -s "$debug_log" ]]; then
            sed -n '1,120p' "$debug_log" || true
        else
            warn "Push не вывел текст ошибки. Запусти stats-push-update и повтори debug."
        fi
        echo
        warn "Последний статус systemd:"
        "${SUDO[@]}" systemctl status "$STATS_PUSH_SERVICE" --no-pager -l 2>&1 | sed -n '1,60p' || true
    fi
    cat "$debug_log" >> "$LOG_FILE" 2>/dev/null || true
    rm -f "$debug_log"
}

stats_push_menu() {
    local cursor=0

    while true; do
        MENU_LABELS=(
            "Настроить push на коллектор"
            "Отправить push сейчас"
            "Статус push"
            "Диагностика push"
            "Полностью удалить push / очистить collector state"
        )
        MENU_ACTIONS=("install" "send" "status" "debug" "delete")
        menu_select "PUSH СТАТИСТИКИ" "Назад" "" "$cursor"
        cursor="$MENU_SELECTED_INDEX"

        case "$MENU_SELECTED_ACTION" in
            install)
                install_stats_push_client || true
                menu_pause
                ;;
            send)
                send_stats_push_once || true
                menu_pause
                ;;
            status)
                stats_push_status || true
                menu_pause
                ;;
            debug)
                run_stats_push_debug || true
                menu_pause
                ;;
            delete)
                stats_push_delete_all || true
                menu_pause
                ;;
            __back__|__eof__)
                return 0
                ;;
            *)
                fail "Неверный выбор"
                if ! menu_is_interactive; then
                    return 1
                fi
                sleep 1
                ;;
        esac
    done
}
badge() {
    local ok_flag="$1"
    if [[ "$ok_flag" == "1" ]]; then
        echo -e "${GREEN}OK${NC}"
    else
        echo -e "${RED}FAIL${NC}"
    fi
}

service_ok() {
    local svc="$1"
    "${SUDO[@]}" systemctl is-active --quiet "$svc" 2>/dev/null && echo 1 || echo 0
}

file_ok() {
    local file="$1"
    [[ -s "$file" ]] && echo 1 || echo 0
}

antiscanner_rules_count() {
    local nft_count=0
    if command_exists nft && "${SUDO[@]}" nft list table inet kto_antiscanner >/dev/null 2>&1; then
        nft_count="$("${SUDO[@]}" nft list table inet kto_antiscanner 2>/dev/null | awk '
            /elements = \{/ { in_el = 1; sub(/.*elements = \{/, "") }
            in_el {
                done_line = sub(/\}.*/, "")
                n = split($0, parts, ",")
                for (i = 1; i <= n; i++) {
                    gsub(/^[[:space:]]+|[[:space:]]+$/, "", parts[i])
                    if (parts[i] != "") count++
                }
                if (done_line) in_el = 0
            }
            END { print count + 0 }
        ' || echo 0)"
        if [[ "$nft_count" =~ ^[0-9]+$ && "$nft_count" -gt 0 ]]; then
            echo "$nft_count"
            return 0
        fi
    fi
    if command_exists ufw; then
        "${SUDO[@]}" ufw status 2>/dev/null | grep -c 'AntiScanner-Block' || true
    else
        echo 0
    fi
}

ufw_allowed_ports() {
    local ports=""
    if command_exists ufw; then
        ports="$("${SUDO[@]}" ufw status 2>/dev/null \
            | awk '/ALLOW/ && $0 !~ /AntiScanner-Block/ {print $1}' \
            | sed 's/(v6)//g' \
            | sort -u \
            | xargs 2>/dev/null || true)"
    fi

    if [[ -n "$ports" ]]; then
        echo "$ports" | sed 's/ /, /g'
    else
        echo "-"
    fi
}

print_row() {
    local name="$1"
    local value="$2"
    local ok_flag="${3:-}"
    if [[ -n "$ok_flag" ]]; then
        printf " %-18s %b\n" "$name" "$value $(badge "$ok_flag")"
    else
        printf " %-18s %b\n" "$name" "$value"
    fi
}

print_kernel_status() {
    local kernel="$1"
    echo
    echo -e "${BOLD}${PURPLE}[ ЯДРО ]${NC}"
    if google_cloud_detected && [[ "$kernel" != *xanmod* ]]; then
        print_row "kernel" "$kernel (GCloud: сохраняется)" 1
    elif [[ "$kernel" == *xanmod* ]]; then
        print_row "kernel" "$kernel" 1
    else
        print_row "kernel" "$kernel" 0
    fi
}

show_status() {
    header
    local cc qdisc kernel node_status docker_status cert_days cert_expiry mem_total mem_available swap
    cc="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo "-")"
    qdisc="$(sysctl -n net.core.default_qdisc 2>/dev/null || echo "-")"
    kernel="$(uname -r)"
    mem_total="$(memory_total_mb)"
    mem_available="$(memory_available_mb)"
    swap="$(swap_total_mb)"

    echo -e "${BOLD}${PURPLE}[ СЕТЬ ]${NC}"
    print_row "mode" "$MACHINE_MODE"
    if [[ "$MACHINE_MODE" == "node" ]]; then
        print_row "profile" "$(node_profile_label)"
    fi
    print_row "BBR + FQ" "${cc} + ${qdisc}" "$([[ "$cc" == "bbr" && "$qdisc" == "fq" ]] && echo 1 || echo 0)"
    print_row "ports" "$(ufw_allowed_ports)"

    echo
    echo -e "${BOLD}${PURPLE}[ ПАМЯТЬ ]${NC}"
    print_row "RAM" "$(format_mb "$mem_available") / $(format_mb "$mem_total")"
    if zram_active; then
        print_row "zram" "$(zram_swap_summary)" 1
    elif (( swap > 0 )); then
        print_row "swap" "$(format_mb "$swap")" 1
    elif zram_recommended; then
        print_row "swap/zram" "none" 0
    else
        print_row "swap/zram" "none, optional"
    fi

    echo
    echo -e "${BOLD}${PURPLE}[ СЛУЖБЫ ]${NC}"
    print_row "ufw" "firewall" "$(service_ok ufw)"
    print_row "antiscanner" "$(antiscanner_rules_count) rules" "$(file_ok "$ANTISCANNER_SCRIPT")"
    if command_exists haproxy; then
        if [[ ! -s "$HAPROXY_CONFIG_FILE" ]] &&
            "${SUDO[@]}" test -e "$HAPROXY_ROUTES_DISABLED_FILE" 2>/dev/null; then
            print_row "haproxy" "disabled, no routes" 1
        else
            print_row "haproxy" "proxy" "$(service_ok haproxy)"
        fi
    fi
    print_row "fail2ban" "ssh guard" "$(service_ok fail2ban)"
    if [[ "$MACHINE_MODE" == "panel" ]]; then
        print_row "collector" "$STATS_COLLECTOR_SERVICE" "$(service_ok "$STATS_COLLECTOR_SERVICE")"
    fi

    if [[ "$MACHINE_MODE" != "node" ]]; then
        print_kernel_status "$kernel"
        return 0
    fi

    print_row "chrony" "time sync" "$(service_ok chrony)"
    if (( $(cpu_count) > 1 )); then
        print_row "irqbalance" "irq" "$(service_ok irqbalance)"
    else
        print_row "irqbalance" "single CPU, skip"
    fi

    echo
    echo -e "${BOLD}${PURPLE}[ REMNAWAVE ]${NC}"
    docker_status="not installed"
    if command_exists docker; then
        docker_status="$(service_ok docker)"
        print_row "docker" "engine" "$docker_status"
        node_status="$("${SUDO[@]}" docker inspect -f '{{.State.Status}}' "$REMNA_CONTAINER" 2>/dev/null || echo "not found")"
        if [[ "$node_status" == "running" ]]; then
            print_row "remnanode" "$node_status" 1
        else
            print_row "remnanode" "$node_status" 0
        fi
    else
        print_row "docker" "$docker_status" 0
        print_row "remnanode" "not found" 0
    fi

    if node_profile_includes_hysteria2; then
        echo
        echo -e "${BOLD}${PURPLE}[ SSL ]${NC}"
        print_row "privkey.key" "$CERT_DIR/privkey.key" "$(file_ok "$CERT_DIR/privkey.key")"
        print_row "fullchain.pem" "$CERT_DIR/fullchain.pem" "$(file_ok "$CERT_DIR/fullchain.pem")"
        if [[ -s "$CERT_DIR/fullchain.pem" ]]; then
            cert_expiry="$(openssl x509 -enddate -noout -in "$CERT_DIR/fullchain.pem" 2>/dev/null | sed 's/notAfter=//' || true)"
            cert_days="$(openssl x509 -checkend 1209600 -noout -in "$CERT_DIR/fullchain.pem" >/dev/null 2>&1 && echo 1 || echo 0)"
            print_row "expires" "${cert_expiry:-unknown}" "$cert_days"
        fi
    fi

    print_kernel_status "$kernel"
}

menu() {
    local labels=() actions=() header_text="" cursor=0

    while true; do
        labels=()
        actions=()
        header_text="$(printf '%bРежим: %s%b' "${DIM}" "$MACHINE_MODE" "${NC}")"
        if [[ "$MACHINE_MODE" == "node" ]]; then
            header_text+=$'\n'"$(printf '%bПрофиль: %s%b' "${DIM}" "$(node_profile_label)" "${NC}")"
        fi

        if [[ "$MACHINE_MODE" == "panel" ]]; then
            labels+=("Панель состояния")
            actions+=("status")
            labels+=("Коллектор статистики ›")
            actions+=("panel-collector-menu")
            labels+=("Тест сети")
            actions+=("network-test")
            labels+=("Система и SSH ›")
            actions+=("settings")
        elif [[ "$MACHINE_MODE" == "whitelist" ]]; then
            labels+=("Полная оптимизация")
            actions+=("optimize")
            labels+=("Панель состояния")
            actions+=("status")
            labels+=("HAProxy ›")
            actions+=("haproxy")
            labels+=("Прокси и фильтры ›")
            actions+=("proxy-menu")
            labels+=("Сеть и диагностика ›")
            actions+=("network-diag-menu")
            labels+=("Доп. IP и монитор ›")
            actions+=("additional-ip-menu")
            labels+=("Push статистики ›")
            actions+=("stats-push-menu")
            labels+=("Система и SSH ›")
            actions+=("settings")
        else
            labels+=("Полная оптимизация")
            actions+=("optimize")
            labels+=("Панель состояния")
            actions+=("status")
            labels+=("Стек ноды ›")
            actions+=("node-stack-menu")
            labels+=("Прокси и фильтры ›")
            actions+=("proxy-menu")
            labels+=("Сеть и диагностика ›")
            actions+=("network-diag-menu")
            labels+=("Дополнительные IP ›")
            actions+=("additional-ip-menu")
            labels+=("Push статистики ›")
            actions+=("stats-push-menu")
            labels+=("Система и SSH ›")
            actions+=("settings")
        fi

        MENU_LABELS=("${labels[@]}")
        MENU_ACTIONS=("${actions[@]}")
        menu_select "" "Выход" "$header_text" "$cursor"
        cursor="$MENU_SELECTED_INDEX"

        case "$MENU_SELECTED_ACTION" in
            optimize) optimize_system || true; menu_pause ;;
            status) show_status || true; menu_pause ;;
            network-test) network_test || true; menu_pause ;;
            node-stack-menu) node_stack_menu || true ;;
            proxy-menu) proxy_menu || true ;;
            network-diag-menu) network_diag_menu || true ;;
            additional-ip-menu) additional_ip_menu || true ;;
            panel-collector-menu) panel_collector_menu || true ;;
            haproxy) install_haproxy || true ;;
            stats-push-menu) stats_push_menu || true ;;
            settings) settings_menu || true ;;
            __back__|__eof__)
                echo -e "${PURPLE}Выход.${NC}"
                return 0
                ;;
            *)
                fail "Неверный выбор"
                if ! menu_is_interactive; then
                    return 1
                fi
                sleep 1
                ;;
        esac
    done
}

node_stack_menu() {
    local labels=() actions=() cursor=0

    while true; do
        labels=(
            "Общее поднятие"
            "Установка ноды Remnawave"
        )
        actions=(
            "common"
            "node"
        )
        if node_profile_includes_reality; then
            labels+=("Установка SelfSteal")
            actions+=("selfsteal")
        fi
        if node_profile_includes_hysteria2; then
            labels+=("Сгенерировать SSL-сертификат")
            actions+=("ssl")
        fi
        labels+=("Установка VPS-WARP")
        actions+=("warp")
        if node_profile_includes_reality; then
            labels+=("Исходящий IP Remnawave")
            actions+=("remnawave-egress")
        fi
        labels+=("Нода для обходов (Remnawave)")
        actions+=("bypass-node")

        MENU_LABELS=("${labels[@]}")
        MENU_ACTIONS=("${actions[@]}")
        menu_select "СТЕК НОДЫ" "Назад" "" "$cursor"
        cursor="$MENU_SELECTED_INDEX"

        case "$MENU_SELECTED_ACTION" in
            common) install_common_stack || true; menu_pause ;;
            node) install_remnawave_node || true; menu_pause ;;
            selfsteal) install_selfsteal || true; menu_pause ;;
            ssl) issue_ssl_certificate || true; menu_pause ;;
            warp) install_warp_native || true; menu_pause ;;
            remnawave-egress) configure_remnawave_egress || menu_pause ;;
            bypass-node) bypass_node_menu || true ;;
            __back__|__eof__) return 0 ;;
            *)
                fail "Неверный выбор"
                if ! menu_is_interactive; then
                    return 1
                fi
                sleep 1
                ;;
        esac
    done
}

proxy_menu() {
    local labels=() actions=() cursor=0

    while true; do
        labels=()
        actions=()
        if [[ "$MACHINE_MODE" == "whitelist" ]]; then
            labels+=("Nginx (WS + TLS)")
            actions+=("nginx")
            if mobile443_lte_configured; then
                labels+=("Режим \"Только LTE\" (включён)")
            else
                labels+=("Включение режима \"Только LTE\"")
            fi
            actions+=("mobile443-lte")
            labels+=("Статус режима \"Только LTE\"")
            actions+=("mobile443-lte-status")
        elif [[ "$MACHINE_MODE" == "node" ]] && node_profile_includes_reality; then
            labels+=("HAProxy (мост, 8443/tcp)")
            actions+=("haproxy")
            labels+=("Nginx (WS + TLS)")
            actions+=("nginx")
        fi

        labels+=("Торрент-блокер (Kernel + nDPI, выходная нода)")
        actions+=("torrent-guard")
        labels+=("Удалить HAProxy / Nginx / Docker")
        actions+=("server-cleanup")

        MENU_LABELS=("${labels[@]}")
        MENU_ACTIONS=("${actions[@]}")
        menu_select "ПРОКСИ И ФИЛЬТРЫ" "Назад" "" "$cursor"
        cursor="$MENU_SELECTED_INDEX"

        case "$MENU_SELECTED_ACTION" in
            haproxy) install_haproxy || true ;;
            nginx) nginx_menu || true ;;
            mobile443-lte) mobile443_lte_menu || true ;;
            mobile443-lte-status) show_mobile443_lte_status || true; menu_pause ;;
            torrent-guard) torrent_guard_menu || true ;;
            server-cleanup) server_cleanup_menu || true ;;
            __back__|__eof__) return 0 ;;
            *)
                fail "Неверный выбор"
                if ! menu_is_interactive; then
                    return 1
                fi
                sleep 1
                ;;
        esac
    done
}

network_diag_menu() {
    local cursor=0

    while true; do
        MENU_LABELS=(
            "Тест сети"
            "Проверка ТСПУ"
            "Проверка ТСПУ (IP)"
            "Пакетный TCP-MTR"
            "Speedtest"
            "Speedtest (RU)"
            "Проверка IP (IP.Check.Place)"
            "Проверка IP (Region Check)"
        )
        MENU_ACTIONS=(
            "network-test"
            "dpi-test"
            "dpi-ip-test"
            "mtr-batch"
            "speedtest"
            "speedtest-ru"
            "ipcheck-place"
            "ipcheck-region"
        )
        menu_select "СЕТЬ И ДИАГНОСТИКА" "Назад" "" "$cursor"
        cursor="$MENU_SELECTED_INDEX"

        case "$MENU_SELECTED_ACTION" in
            network-test) network_test || true; menu_pause ;;
            dpi-test) run_dpi_detector || true; menu_pause ;;
            dpi-ip-test) run_tspu_ip_test || true; menu_pause ;;
            mtr-batch) run_mtr_batch || true; menu_pause ;;
            speedtest) install_speedtest || true; menu_pause ;;
            speedtest-ru) speedtest_ru || true; menu_pause ;;
            ipcheck-place) ipcheck_place || true; menu_pause ;;
            ipcheck-region) ipcheck_region || true; menu_pause ;;
            __back__|__eof__) return 0 ;;
            *)
                fail "Неверный выбор"
                if ! menu_is_interactive; then
                    return 1
                fi
                sleep 1
                ;;
        esac
    done
}

additional_ip_menu() {
    local labels=() actions=() title="ДОПОЛНИТЕЛЬНЫЕ IP" cursor=0

    while true; do
        labels=(
            "Проверить и завести дополнительные IP"
            "Добавить статический доп. IP (/32)"
            "Оптимизировать сеть всех IP"
        )
        actions=(
            "additional-ips"
            "additional-ips-add"
            "additional-ips-optimize"
        )
        if "${SUDO[@]}" test -s /etc/kto-additional-ips-static.conf 2>/dev/null; then
            labels+=("Удалить статический доп. IP")
            actions+=("additional-ips-remove")
        fi
        if [[ "$MACHINE_MODE" == "whitelist" ]]; then
            title="ДОП. IP И МОНИТОР"
            labels+=("btop")
            actions+=("btop")
            labels+=("Монитор всех IP + CPU")
            actions+=("multi-ip-monitor")
        else
            title="ДОПОЛНИТЕЛЬНЫЕ IP"
        fi

        MENU_LABELS=("${labels[@]}")
        MENU_ACTIONS=("${actions[@]}")
        menu_select "$title" "Назад" "" "$cursor"
        cursor="$MENU_SELECTED_INDEX"

        case "$MENU_SELECTED_ACTION" in
            additional-ips) setup_additional_ips || true; menu_pause ;;
            additional-ips-add) add_static_additional_ips || true; menu_pause ;;
            additional-ips-remove) remove_static_additional_ips || true; menu_pause ;;
            additional-ips-optimize) optimize_additional_ip_networks || true; menu_pause ;;
            btop) run_btop_for_ip || menu_pause ;;
            multi-ip-monitor) run_multi_ip_cpu_monitor || menu_pause ;;
            __back__|__eof__) return 0 ;;
            *)
                fail "Неверный выбор"
                if ! menu_is_interactive; then
                    return 1
                fi
                sleep 1
                ;;
        esac
    done
}

panel_collector_menu() {
    local cursor=0

    while true; do
        MENU_LABELS=(
            "Коллектор статистики"
            "Статус коллектора"
            "Не получать push-уведомления"
            "Мониторинг прокси (Telegram)"
            "Очистить список статистики"
        )
        MENU_ACTIONS=(
            "stats-collector"
            "stats-collector-status"
            "stats-collector-alerts"
            "stats-collector-proxy"
            "stats-push-delete"
        )
        menu_select "КОЛЛЕКТОР СТАТИСТИКИ" "Назад" "" "$cursor"
        cursor="$MENU_SELECTED_INDEX"

        case "$MENU_SELECTED_ACTION" in
            stats-collector) install_stats_collector || true; menu_pause ;;
            stats-collector-status) stats_collector_status || true; menu_pause ;;
            stats-collector-alerts) stats_collector_alerts_menu || true ;;
            stats-collector-proxy) stats_collector_proxy_menu || true ;;
            stats-push-delete) stats_push_delete_all || true; menu_pause ;;
            __back__|__eof__) return 0 ;;
            *)
                fail "Неверный выбор"
                if ! menu_is_interactive; then
                    return 1
                fi
                sleep 1
                ;;
        esac
    done
}

main() {
    kto_tty_init
    # Explicit access/cleanup actions must not run storage repair or mode migrations first.
    case "${1:-}" in
        torrent-guard|torrent-blocker)
            init_log
            ensure_utf8_locale
            torrent_guard_menu "${2:-menu}"
            return
            ;;
        ssh-password|root-password)
            init_log
            ensure_utf8_locale
            enable_ssh_password
            return
            ;;
        return-root|restore-root|root-restore|fix-root|root)
            init_log
            ensure_utf8_locale
            shift
            return_root_access "$@"
            return
            ;;
        ssh-key-only|key-only|ssh-key|ssh-lock)
            init_log
            ensure_utf8_locale
            shift
            configure_ssh_key_only "$@"
            return
            ;;
        ssh-port-key|ssh-key-port|ssh-port|ssh-harden)
            init_log
            ensure_utf8_locale
            shift
            configure_ssh_port_and_key "$@"
            return
            ;;
        cleanup|server-cleanup|uninstall-proxies)
            init_log
            ensure_utf8_locale
            server_cleanup_menu
            return
            ;;
        cleanup-audit|server-cleanup-audit)
            init_log
            ensure_utf8_locale
            server_cleanup_menu audit
            return
            ;;
    esac
    prepare_runtime_tmpdir
    if [[ "${1:-}" == "haproxy-remote-report" ]]; then
        haproxy_remote_report_json
        return
    fi
    if [[ "${1:-}" == "haproxy-bandwidth-remote-report" ]]; then
        haproxy_bandwidth_remote_report_json
        return
    fi
    startup_storage_preflight "${1:-menu}" || return 1
    init_log
    ensure_utf8_locale
    case "${1:-}" in
        haproxy-remote-apply)
            load_machine_mode
            haproxy_remote_apply_json
            return
            ;;
        haproxy-bandwidth-remote-apply)
            load_machine_mode
            haproxy_bandwidth_remote_apply_json
            return
            ;;
    esac
    migrate_superseded_kto_state
    ensure_machine_mode

    case "${1:-menu}" in
        menu) menu ;;
        mode|config) reconfigure_machine_mode ;;
        settings) settings_menu ;;
        check|system-check) system_check ;;
        disk-clean|storage-clean|clean-disk) clean_disk_now ;;
        disk-audit|disk-usage|storage-audit) header; need_root; print_disk_usage_top ;;
        dns|dns-guard) need_root; opt_dns_guard ;;
        zram|memory-guard) opt_zram ;;
        optimize) optimize_system ;;
        common|install-all|up) install_common_stack ;;
        node|install-node) install_remnawave_node ;;
        selfsteal) install_selfsteal ;;
        selfsteal-harden|selfsteal-timeouts) harden_selfsteal_caddy_now ;;
        warp) install_warp_native ;;
        status) show_status ;;
        network-test|net-test|netcheck|network-check|diag-network|diagnose-network) shift; network_test "$@" || true ;;
        conntrack-fix|fix-conntrack|conntrack-optimize) fix_conntrack_capacity_cli ;;
        nic-tune|opt-nic) header; need_root; opt_nic_tune ;;
        service-priority|remna-priority|opt-priority) header; need_root; opt_service_priority ;;
        selfheal|self-heal|watchdog-heal) header; need_root; KTO_SELFHEAL_FORCE=1 opt_selfheal ;;
        selfheal-status|self-heal-status) need_root; if [[ -x "$KTO_SELFHEAL_SCRIPT" ]]; then "${SUDO[@]}" python3 "$KTO_SELFHEAL_SCRIPT" status; else warn "kto-selfheal не установлен"; fi ;;
        selfheal-run|self-heal-run) need_root; if [[ -x "$KTO_SELFHEAL_SCRIPT" ]]; then shift; "${SUDO[@]}" python3 "$KTO_SELFHEAL_SCRIPT" run "$@"; else warn "kto-selfheal не установлен"; fi ;;
        haproxy-fastpath|haproxy-notrack)
            header; require_whitelist_mode; need_root
            case "${2:-apply}" in
                off|disable|clear|stop) disable_haproxy_fastpath ;;
                *) opt_haproxy_fastpath ;;
            esac
            ;;
        dpi-test|dpi-detector|tspu-test|tspu) run_dpi_detector "${2:-}" ;;
        dpi-ip-test|dpi-ip|tspu-ip-test|tspu-ip) shift; run_tspu_ip_test "${1:-}" "${2:-}" ;;
        mtr-batch|batch-mtr|multi-mtr|tcp-mtr-batch) shift; run_mtr_batch "$@" ;;
        additional-ips|extra-ips|multi-ip|multiwan) setup_additional_ips ;;
        additional-ips-add|extra-ips-add|add-ip) shift; add_static_additional_ips "$@" ;;
        additional-ips-remove|extra-ips-remove|del-ip|remove-ip) shift; remove_static_additional_ips "$@" ;;
        additional-ips-optimize|extra-ips-optimize|multi-ip-optimize|multiwan-optimize|network-repair) optimize_additional_ip_networks ;;
        remnawave-egress|remna-egress|reality-egress|xray-egress) shift; configure_remnawave_egress "${1:-menu}" ;;
        bypass-node|remnanode-bypass|quota-node) shift; manage_bypass_node "$@" ;;
        speedtest) install_speedtest "${2:-}" "${3:-}" ;;
        speedtest-ru|speedtestru|bench-ru|benchru) speedtest_ru "${2:-}" ;;
        ipcheck-place) ipcheck_place "${2:-}" ;;
        ipcheck-region) ipcheck_region "${2:-}" ;;
        btop|btop-ip|monitor-ip) run_btop_for_ip "${2:-}" ;;
        btop-all|monitor-all|multi-ip-monitor) run_multi_ip_cpu_monitor ;;
        ssl) issue_ssl_certificate ;;
        haproxy|install-haproxy) install_haproxy ;;
        nginx|nginx-ws|install-nginx) nginx_menu ;;
        nginx-status|nginx-diagnose) nginx_menu diagnose ;;
        haproxy-update|update-haproxy|haproxy-refresh) update_haproxy_existing_config ;;
        haproxy-pool-set|haproxy-set-pool) shift; set_haproxy_pool_route_cli "$@" ;;
        haproxy-pool-collapse|haproxy-collapse-pool) shift; collapse_haproxy_pool_cli "$@" ;;
        haproxy-routes-set|haproxy-set-routes) shift; set_haproxy_sequential_routes_cli "$@" ;;
        haproxy-routes-clear|haproxy-clear-routes|haproxy-clear) clear_haproxy_routes_cli ;;
        haproxy-limit|haproxy-bandwidth-limit) shift; set_haproxy_input_bandwidth_limit_cli "$@" ;;
        haproxy-limit-off|haproxy-bandwidth-off) shift; remove_haproxy_input_bandwidth_limit_cli "$@" ;;
        haproxy-limit-clear|haproxy-bandwidth-clear) clear_all_haproxy_bandwidth_limits_cli ;;
        haproxy-limit-apply|haproxy-bandwidth-apply|haproxy-limit-reapply) apply_haproxy_bandwidth_limits_cli ;;
        haproxy-limit-status|haproxy-bandwidth-status) show_haproxy_bandwidth_status_cli ;;
        haproxy-diagnose|haproxy-diagnostic|haproxy-diag|haproxy-status) diagnose_haproxy || true ;;
        haproxy-guard-install|haproxy-heal-enable|haproxy-watchdog-enable) header; require_haproxy_mode; need_root; install_haproxy_guard ;;
        haproxy-guard-status|haproxy-heal-status|haproxy-watchdog-status) show_haproxy_guard_status || true ;;
        haproxy-guard-repair|haproxy-heal|haproxy-watchdog-repair) repair_haproxy_with_guard ;;
        haproxy-guard-disable|haproxy-heal-disable|haproxy-watchdog-disable) disable_haproxy_guard ;;
        haproxy-firewall-repair|haproxy-ufw-repair|repair-haproxy-firewall) repair_haproxy_firewall_cli ;;
        ssh-firewall-repair|ssh-ufw-repair|repair-ssh-firewall|ssh-guard) repair_ssh_firewall_cli ;;
        haproxy-stabilize|haproxy-recover) stabilize_haproxy ;;
        mobile443-lte|lte-only) mobile443_lte_menu ;;
        mobile443-lte-enable|lte-only-enable) enable_mobile443_lte ;;
        mobile443-lte-disable|lte-only-disable) disable_mobile443_lte ;;
        mobile443-lte-status|lte-only-status) show_mobile443_lte_status ;;
        collector|collector-install|collector-update|stats-collector|stats-collector-update) install_stats_collector ;;
        collector-status|stats-collector-status) stats_collector_status ;;
        collector-alerts|stats-collector-alerts|push-alerts) stats_collector_alerts_menu ;;
        collector-proxy|proxy-alerts|proxy-monitor) stats_collector_proxy_menu ;;
        proxy-status|collector-proxy-status) stats_collector_proxy_run_cli --proxy-status ;;
        proxy-test|collector-proxy-test) stats_collector_proxy_run_cli --proxy-test ;;
        push-menu|stats-push-menu) stats_push_menu ;;
        stats-push|stats-push-install|stats-push-update) install_stats_push_client ;;
        stats-push-send) send_stats_push_once ;;
        stats-push-status) stats_push_status ;;
        stats-push-debug|push-debug) run_stats_push_debug ;;
        stats-push-delete|push-delete|stats-delete|stats-clear) stats_push_delete_all ;;
        *) menu ;;
    esac
}

main "$@"
