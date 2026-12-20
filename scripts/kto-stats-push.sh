#!/usr/bin/env bash
set -Eeuo pipefail

PUSH_BUILD="v370"
KTO_SSH_PORT_FILE="${KTO_SSH_PORT_FILE:-/etc/kto-ssh-port}"
KTO_UFW_LOCK_FILE="${KTO_UFW_LOCK_FILE:-/run/lock/kto-ufw.lock}"
KTO_SYSCTL_LOCK_FILE="${KTO_SYSCTL_LOCK_FILE:-/run/lock/kto-sysctl.lock}"
CONFIG="${KTO_STATS_PUSH_CONFIG:-/etc/kto-stats-push.conf}"
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
KTO_FAIL2BAN_SSH_ALLOWLIST_CONF="${KTO_FAIL2BAN_SSH_ALLOWLIST_CONF:-/etc/fail2ban/jail.d/99-kto-ssh-allowlist.local}"

push_error_trap() {
    local rc="$?" line="${BASH_LINENO[0]:-?}" command="${BASH_COMMAND:-unknown}"
    echo "push ${PUSH_BUILD}: internal error rc=${rc} line=${line}: ${command}" >&2
    exit "$rc"
}
trap push_error_trap ERR

if [[ ! -r "$CONFIG" ]]; then
    echo "Config not found: $CONFIG" >&2
    exit 1
fi

# shellcheck source=/etc/kto-stats-push.conf
. "$CONFIG"

: "${KTO_PUSH_NODE_ID:?KTO_PUSH_NODE_ID is required}"
: "${KTO_PUSH_NODE_NAME:?KTO_PUSH_NODE_NAME is required}"
: "${KTO_PUSH_IFACE:?KTO_PUSH_IFACE is required}"
: "${KTO_PUSH_COLLECTOR_URL:?KTO_PUSH_COLLECTOR_URL is required}"
: "${KTO_PUSH_SECRET:?KTO_PUSH_SECRET is required}"

KTO_IP_LIMIT_ENABLED="${KTO_IP_LIMIT_ENABLED:-0}"
KTO_IP_LIMIT_LOG_FILE="${KTO_IP_LIMIT_LOG_FILE:-}"
KTO_IP_LIMIT_DOCKER_CONTAINER="${KTO_IP_LIMIT_DOCKER_CONTAINER:-}"
KTO_IP_LIMIT_USER_REGEX="${KTO_IP_LIMIT_USER_REGEX:-}"
KTO_IP_LIMIT_IP_REGEX="${KTO_IP_LIMIT_IP_REGEX:-}"
KTO_IP_LIMIT_SCAN_SEC="${KTO_IP_LIMIT_SCAN_SEC:-120}"
KTO_IP_LIMIT_TAIL_LINES="${KTO_IP_LIMIT_TAIL_LINES:-5000}"
KTO_IP_LIMIT_MAX_EVENTS="${KTO_IP_LIMIT_MAX_EVENTS:-5000}"
KTO_IP_LIMIT_XRAY_LOGS="${KTO_IP_LIMIT_XRAY_LOGS:-1}"
KTO_IP_LIMIT_BLOCK_STATE="${KTO_IP_LIMIT_BLOCK_STATE:-/run/kto-ip-limit-blocks.tsv}"
KTO_PUSH_INTERVAL="${KTO_PUSH_INTERVAL:-15}"
KTO_REMNA_LOG_ENABLED="${KTO_REMNA_LOG_ENABLED:-1}"
KTO_REMNA_DOCKER_CONTAINER="${KTO_REMNA_DOCKER_CONTAINER:-${KTO_IP_LIMIT_DOCKER_CONTAINER:-remnanode}}"
KTO_REMNA_LOG_SCAN_SEC="${KTO_REMNA_LOG_SCAN_SEC:-300}"
KTO_REMNA_DIAG_CACHE_SEC="${KTO_REMNA_DIAG_CACHE_SEC:-15}"
KTO_REMNA_DIAG_CACHE="${KTO_REMNA_DIAG_CACHE:-/run/kto-stats-push-remna.json}"
KTO_PUSH_UPDATE_STATE="${KTO_PUSH_UPDATE_STATE:-/var/lib/kto-stats-push/update_state.json}"
KTO_UPDATE_RAW_BASE="${KTO_UPDATE_RAW_BASE:-https://raw.githubusercontent.com/Alpha012/kto-optimize/main}"
KTO_PUSH_NODE_UUID="${KTO_PUSH_NODE_UUID:-}"
KTO_PUSH_NODE_KIND="${KTO_PUSH_NODE_KIND:-}"
KTO_PUSH_REQUIRE_SIGNED_RESPONSE="${KTO_PUSH_REQUIRE_SIGNED_RESPONSE:-0}"
KTO_ALLOW_INSECURE_UPDATE_URL="${KTO_ALLOW_INSECURE_UPDATE_URL:-0}"
KTO_PUSH_CPU_STATE="${KTO_PUSH_CPU_STATE:-/run/kto-stats-push-cpu.state}"
KTO_VNSTAT_DISCOVERY_STATE="${KTO_VNSTAT_DISCOVERY_STATE:-/var/lib/kto-stats-push/vnstat-interfaces}"
KTO_TUNING_SYSCTL_CONF="${KTO_TUNING_SYSCTL_CONF:-/etc/sysctl.d/99-kto-tuning.conf}"
KTO_LIMITS_CONF="${KTO_LIMITS_CONF:-/etc/security/limits.d/99-kto-limits.conf}"
KTO_SYSTEMD_LIMITS_CONF="${KTO_SYSTEMD_LIMITS_CONF:-/etc/systemd/system.conf.d/99-kto-limits.conf}"
KTO_USER_LIMITS_CONF="${KTO_USER_LIMITS_CONF:-/etc/systemd/user.conf.d/99-kto-limits.conf}"
KTO_HAPROXY_HELPER="${KTO_HAPROXY_HELPER:-/usr/local/lib/kto/kto.sh}"
KTO_HAPROXY_APPLY_STATE="${KTO_HAPROXY_APPLY_STATE:-/var/lib/kto-stats-push/haproxy_apply.json}"
KTO_HAPROXY_BANDWIDTH_APPLY_STATE="${KTO_HAPROXY_BANDWIDTH_APPLY_STATE:-/var/lib/kto-stats-push/haproxy_bandwidth_apply.json}"
KTO_PUSH_TIMEOUT_DROPIN="${KTO_PUSH_TIMEOUT_DROPIN:-/etc/systemd/system/kto-stats-push.service.d/99-kto-timeout.conf}"

if command -v flock >/dev/null 2>&1; then
    exec 9>/run/kto-stats-push.lock
    if ! flock -n 9; then
        echo "push ${PUSH_BUILD}: previous run is still active"
        exit 0
    fi
fi

collector_url="${KTO_PUSH_COLLECTOR_URL%/}/push"
hostname_value="$(hostname 2>/dev/null || echo unknown)"
updated_at="$(date +%s)"
error=""
ip_stats='[]'
day_rx=0
day_tx=0
yesterday_rx=0
yesterday_tx=0
month_rx=0
month_tx=0
ram_total=0
ram_used=0
ram_percent=0
cpu_percent=0
uptime_sec=0
metrics_ok=false
scan_wrong_sni_total=0
scan_wrong_sni_sources=0
scan_wrong_sni_top='[]'
scan_wrong_sni_names='[]'
haproxy_allowed_sni='[]'
haproxy_backend_target=''
haproxy_routes='[]'
haproxy_routes_supported=false
haproxy_routes_managed=false
haproxy_apply_result='{}'
haproxy_bandwidth_limits='[]'
haproxy_bandwidth_supported=false
haproxy_bandwidth_apply_result='{}'
haproxy_traffic_enabled=false
haproxy_traffic_counters='[]'
ip_limit_events='[]'
ip_limit_events_count=0
update_result='{}'
remna_status=''
remna_restarts=0
remna_error_count=0
remna_last_error=''
remna_compose_dir=''

int_or_zero() {
    local value="${1:-0}"
    if [[ "$value" =~ ^[0-9]+$ ]]; then
        echo "$value"
    else
        echo 0
    fi
}

number_or_zero() {
    local value="${1:-0}"
    if [[ "$value" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
        echo "$value"
    else
        echo 0
    fi
}

monotonic_milliseconds() {
    awk '{ printf "%.0f\n", $1 * 1000 }' /proc/uptime 2>/dev/null || echo 0
}

is_public_ipv4() {
    local ip="${1:-}" a b c d extra part
    IFS=. read -r a b c d extra <<< "$ip"
    [[ -z "$extra" && -n "$a" && -n "$b" && -n "$c" && -n "$d" ]] || return 1
    for part in "$a" "$b" "$c" "$d"; do
        [[ "$part" =~ ^[0-9]+$ ]] || return 1
        (( 10#$part >= 0 && 10#$part <= 255 )) || return 1
    done
    a=$((10#$a)); b=$((10#$b))
    (( a != 0 && a != 10 && a != 127 && a < 224 )) || return 1
    (( !(a == 100 && b >= 64 && b <= 127) )) || return 1
    (( !(a == 169 && b == 254) )) || return 1
    (( !(a == 172 && b >= 16 && b <= 31) )) || return 1
    (( !(a == 192 && b == 168) )) || return 1
    (( !(a == 198 && (b == 18 || b == 19)) )) || return 1
    return 0
}

list_public_ipv4_interfaces() {
    local raw_iface cidr iface ip priority found_primary=0
    {
        while read -r raw_iface cidr; do
            iface="${raw_iface%%@*}"
            ip="${cidr%%/*}"
            is_public_ipv4 "$ip" || continue
            priority=1
            if [[ "$iface" == "$KTO_PUSH_IFACE" ]]; then
                priority=0
                found_primary=1
            fi
            printf '%s\t%s\t%s\n' "$priority" "$iface" "$ip"
        done < <(ip -4 -o addr show scope global 2>/dev/null | awk '{print $2, $4}')
        if (( found_primary == 0 )); then
            # NAT nodes may only have a private address. The collector fills this IP from the request source.
            printf '0\t%s\t\n' "$KTO_PUSH_IFACE"
        fi
    } | sort -t $'\t' -k1,1n -k2,2V | awk -F '\t' '!seen[$2]++ {print $2 "\t" $3}'
}

ensure_vnstat_interfaces() {
    local interface_list stored_list="" iface _ip changed=0 ready=1 state_dir state_tmp
    (( EUID == 0 )) || return 0
    interface_list="$(list_public_ipv4_interfaces | cut -f1)"
    [[ -n "$interface_list" ]] || return 0
    if [[ -r "$KTO_VNSTAT_DISCOVERY_STATE" ]]; then
        stored_list="$(cat "$KTO_VNSTAT_DISCOVERY_STATE" 2>/dev/null || true)"
    fi
    [[ "$stored_list" == "$interface_list" ]] && return 0

    while IFS=$'\t' read -r iface _ip; do
        [[ -n "$iface" ]] || continue
        if vnstat -i "$iface" --json >/dev/null 2>&1; then
            continue
        fi
        if vnstat -i "$iface" --add >/dev/null 2>&1; then
            changed=1
        else
            ready=0
        fi
    done < <(list_public_ipv4_interfaces)
    if (( changed == 1 )); then
        systemctl try-restart vnstat >/dev/null 2>&1 || true
    fi
    (( ready == 1 )) || return 0

    state_dir="$(dirname "$KTO_VNSTAT_DISCOVERY_STATE")"
    mkdir -p "$state_dir" 2>/dev/null || return 0
    state_tmp="${KTO_VNSTAT_DISCOVERY_STATE}.$$"
    if printf '%s\n' "$interface_list" > "$state_tmp" 2>/dev/null; then
        mv -f "$state_tmp" "$KTO_VNSTAT_DISCOVERY_STATE" 2>/dev/null || rm -f "$state_tmp"
    fi
}

vnstat_entry_json() {
    local iface="$1" ip="$2" traffic_json stats entry_error=""
    local entry_day_rx=0 entry_day_tx=0 entry_yesterday_rx=0 entry_yesterday_tx=0 entry_month_rx=0 entry_month_tx=0
    local counter_rx_bytes=0 counter_tx_bytes=0 counter_sample_ms=0

    counter_rx_bytes="$(int_or_zero "$(cat "/sys/class/net/${iface}/statistics/rx_bytes" 2>/dev/null || echo 0)")"
    counter_tx_bytes="$(int_or_zero "$(cat "/sys/class/net/${iface}/statistics/tx_bytes" 2>/dev/null || echo 0)")"
    counter_sample_ms="$(int_or_zero "$(monotonic_milliseconds)")"

    if ! traffic_json="$(vnstat -i "$iface" --json 2>&1)"; then
        entry_error="vnstat: $(printf '%s' "$traffic_json" | tr '\r\n' ' ' | cut -c1-300)"
    elif [[ -z "$traffic_json" ]]; then
        entry_error="vnstat не вернул данные по интерфейсу ${iface}"
    else
        stats="$(printf '%s' "$traffic_json" | jq -r '
            def day_key: (.date.year * 10000 + .date.month * 100 + .date.day);
            def month_key: (.date.year * 100 + .date.month);
            (.interfaces[0].traffic.day // []) as $days |
            (.interfaces[0].traffic.month // []) as $months |
            ($days | sort_by(day_key)) as $sorted_days |
            ($sorted_days | length) as $days_len |
            (if $days_len > 0 then $sorted_days[$days_len - 1] else {rx:0, tx:0} end) as $day |
            (if $days_len > 1 then $sorted_days[$days_len - 2] else {rx:0, tx:0} end) as $yesterday |
            ($months | max_by(month_key) // {rx:0, tx:0}) as $month |
            "\($day.rx // 0) \($day.tx // 0) \($yesterday.rx // 0) \($yesterday.tx // 0) \($month.rx // 0) \($month.tx // 0)"
        ' 2>/dev/null || true)"
        if [[ -z "$stats" ]]; then
            entry_error="jq не смог разобрать vnstat json для ${iface}"
        else
            read -r entry_day_rx entry_day_tx entry_yesterday_rx entry_yesterday_tx entry_month_rx entry_month_tx <<< "$stats"
            entry_day_rx="$(int_or_zero "$entry_day_rx")"
            entry_day_tx="$(int_or_zero "$entry_day_tx")"
            entry_yesterday_rx="$(int_or_zero "$entry_yesterday_rx")"
            entry_yesterday_tx="$(int_or_zero "$entry_yesterday_tx")"
            entry_month_rx="$(int_or_zero "$entry_month_rx")"
            entry_month_tx="$(int_or_zero "$entry_month_tx")"
        fi
    fi

    jq -nc \
        --arg iface "$iface" \
        --arg ip "$ip" \
        --arg error "$entry_error" \
        --argjson day_rx "$entry_day_rx" \
        --argjson day_tx "$entry_day_tx" \
        --argjson yesterday_rx "$entry_yesterday_rx" \
        --argjson yesterday_tx "$entry_yesterday_tx" \
        --argjson month_rx "$entry_month_rx" \
        --argjson month_tx "$entry_month_tx" \
        --arg counter_rx_bytes "$counter_rx_bytes" \
        --arg counter_tx_bytes "$counter_tx_bytes" \
        --argjson counter_sample_ms "$counter_sample_ms" \
        '{
            iface: $iface,
            ip: $ip,
            rate_source: "interface",
            day_rx: $day_rx,
            day_tx: $day_tx,
            day_total: ($day_rx + $day_tx),
            yesterday_rx: $yesterday_rx,
            yesterday_tx: $yesterday_tx,
            yesterday_total: ($yesterday_rx + $yesterday_tx),
            month_rx: $month_rx,
            month_tx: $month_tx,
            month_total: ($month_rx + $month_tx),
            counter_rx_bytes: $counter_rx_bytes,
            counter_tx_bytes: $counter_tx_bytes,
            counter_sample_ms: $counter_sample_ms,
            error: $error
        }'
}

memory_stats() {
    awk '
        $1 == "MemTotal:" { total = $2 }
        $1 == "MemAvailable:" { available = $2 }
        END {
            if (total > 0) {
                used = total - available
                printf "%d %d %d\n", used * 1024, total * 1024, int((used * 100) / total)
            } else {
                printf "0 0 0\n"
            }
        }
    ' /proc/meminfo 2>/dev/null || echo "0 0 0"
}

read_cpu_totals() {
    awk '
        /^cpu / {
            idle = $5 + $6
            total = 0
            for (i = 2; i <= NF; i++) total += $i
            print total, idle
            exit
        }
    ' /proc/stat 2>/dev/null || echo "0 0"
}

cpu_usage_percent() {
    local previous_total=0 previous_idle=0 current_total=0 current_idle=0 total_delta idle_delta tmp
    read -r current_total current_idle < <(read_cpu_totals)
    if [[ -r "$KTO_PUSH_CPU_STATE" ]]; then
        read -r previous_total previous_idle < "$KTO_PUSH_CPU_STATE" || true
    fi
    [[ "$previous_total" =~ ^[0-9]+$ ]] || previous_total=0
    [[ "$previous_idle" =~ ^[0-9]+$ ]] || previous_idle=0
    [[ "$current_total" =~ ^[0-9]+$ ]] || current_total=0
    [[ "$current_idle" =~ ^[0-9]+$ ]] || current_idle=0
    tmp="${KTO_PUSH_CPU_STATE}.$$"
    if printf '%s %s\n' "$current_total" "$current_idle" > "$tmp" 2>/dev/null; then
        mv -f "$tmp" "$KTO_PUSH_CPU_STATE" 2>/dev/null || rm -f "$tmp"
    else
        rm -f "$tmp" 2>/dev/null || true
    fi
    total_delta=$(( ${current_total:-0} - ${previous_total:-0} ))
    idle_delta=$(( ${current_idle:-0} - ${previous_idle:-0} ))
    if (( total_delta <= 0 )); then
        echo 0
    else
        awk -v total="$total_delta" -v idle="$idle_delta" 'BEGIN {
            used = (100 * (total - idle)) / total
            if (used < 0) used = 0
            printf "%.1f\n", used
        }'
    fi
}

cpu_load_percent() {
    local cores
    cores="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)"
    if [[ ! "$cores" =~ ^[0-9]+$ ]] || (( cores < 1 )); then
        cores=1
    fi
    awk -v cores="$cores" '{ printf "%.1f\n", ($1 / cores) * 100 }' /proc/loadavg 2>/dev/null || echo 0
}

system_uptime_seconds() {
    awk '{ printf "%d\n", $1 }' /proc/uptime 2>/dev/null || echo 0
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
        [[ "$ip" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$ ]] || return 1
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

rewrite_haproxy_backend_target() {
    local config="$1" server_name="$2" target="$3" output="$4" dns_clause=""
    target="$(normalize_haproxy_target "$target")" || return 1
    if ! validate_ipv4 "${target%:*}"; then
        dns_clause=" resolvers kto_dns resolve-prefer ipv4 resolve-opts allow-dup-ip init-addr last,none"
    fi
    awk -v target="$target" -v server_name="$server_name" -v dns_clause="$dns_clause" '
        $1 == "server" && $2 == server_name && replaced == 0 {
            line = "    server " server_name " " target
            for (i = 4; i <= NF; i++) {
                if ($i ~ /^#/) break
                if (dns_clause != "" && ($i == "resolvers" || $i == "resolve-prefer" || $i == "resolve-opts" || $i == "init-addr")) {
                    i++
                    continue
                }
                line = line " " $i
            }
            print line dns_clause
            replaced = 1
            next
        }
        { print }
        END { if (replaced == 0) exit 2 }
    ' "$config" > "$output" || return 1
    if [[ -n "$dns_clause" ]] && ! grep -Eq '^[[:space:]]*resolvers[[:space:]]+kto_dns([[:space:]]|$)' "$output"; then
        render_haproxy_dns_resolvers >> "$output"
    fi
}

detect_ssh_port() {
    local port=""
    if [[ -r "$KTO_SSH_PORT_FILE" ]]; then
        port="$(awk 'NR == 1 {print $1; exit}' "$KTO_SSH_PORT_FILE" 2>/dev/null || true)"
    fi
    if [[ -z "$port" ]] && command -v sshd >/dev/null 2>&1; then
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

managed_ssh_port_enabled() {
    local port
    [[ -r "$KTO_SSH_PORT_FILE" ]] || return 1
    port="$(awk 'NR == 1 {print $1; exit}' "$KTO_SSH_PORT_FILE" 2>/dev/null || true)"
    [[ "$port" =~ ^[0-9]+$ ]] && (( 10#$port >= 1 && 10#$port <= 65535 ))
}

ufw_active() {
    command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"
}

ufw_add_rule_first() {
    if ufw prepend "$@" >/dev/null 2>&1; then
        return 0
    fi
    if ufw insert 1 "$@" >/dev/null 2>&1; then
        return 0
    fi
    ufw "$@" >/dev/null 2>&1
}

ufw_ssh_rule_exists() {
    local rule="$1"
    local ip="$2"
    ufw status 2>/dev/null | awk -v rule="$rule" -v ip="$ip" '$0 ~ /ALLOW/ && $1 == rule && $3 == ip {found=1} END{exit found ? 0 : 1}'
}

ufw_ssh_open_rule_numbers() {
    local ssh_port="$1"
    ufw status numbered 2>/dev/null | awk -v port="$ssh_port" -v tcp="${ssh_port}/tcp" '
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

ufw_ssh_open_rule_exists() {
    local ssh_port="$1"
    [[ -n "$(ufw_ssh_open_rule_numbers "$ssh_port" | head -n 1)" ]]
}

remove_ufw_ssh_open_rules() {
    local ssh_port="$1" number removed=0
    local numbers=()
    mapfile -t numbers < <(ufw_ssh_open_rule_numbers "$ssh_port")
    for number in "${numbers[@]}"; do
        [[ "$number" =~ ^[0-9]+$ ]] || continue
        if ufw --force delete "$number" >/dev/null 2>&1; then
            removed=$(( removed + 1 ))
        fi
    done
    printf '%s\n' "$removed"
}

UFW_SSH_OPEN_REPAIRED=0
ensure_ufw_ssh_open_rule_first() {
    local ssh_port="$1" number lock_fd=""
    local numbers=()
    UFW_SSH_OPEN_REPAIRED=0

    if command -v flock >/dev/null 2>&1 && mkdir -p "$(dirname "$KTO_UFW_LOCK_FILE")" 2>/dev/null; then
        if exec {lock_fd}>"$KTO_UFW_LOCK_FILE"; then
            if ! flock -w 2 "$lock_fd"; then
                exec {lock_fd}>&-
                return 0
            fi
        fi
    fi

    mapfile -t numbers < <(ufw_ssh_open_rule_numbers "$ssh_port")
    if printf '%s\n' "${numbers[@]}" | grep -qx '1'; then
        [[ -z "$lock_fd" ]] || exec {lock_fd}>&-
        return 0
    fi

    for number in "${numbers[@]}"; do
        [[ "$number" =~ ^[0-9]+$ ]] || continue
        ufw --force delete "$number" >/dev/null 2>&1 || true
    done
    if ufw_add_rule_first allow proto tcp to any port "$ssh_port" comment 'kto-ssh-open'; then
        mapfile -t numbers < <(ufw_ssh_open_rule_numbers "$ssh_port")
    fi
    if printf '%s\n' "${numbers[@]}" | grep -qx '1'; then
        UFW_SSH_OPEN_REPAIRED=1
        [[ -z "$lock_fd" ]] || exec {lock_fd}>&-
        return 0
    fi
    [[ -z "$lock_fd" ]] || exec {lock_fd}>&-
    return 1
}

collector_ssh_allowed_ips() {
    local response="$1" ip
    while read -r ip; do
        [[ -n "$ip" ]] || continue
        validate_ipv4 "$ip" && printf '%s\n' "$ip"
    done < <(printf '%s' "$response" | jq -r '.ssh_allowed_ips[]? // empty' 2>/dev/null || true)
}

ufw_kto_ssh_allowed_ips() {
    command -v ufw >/dev/null 2>&1 || return 0
    ufw status 2>/dev/null | awk '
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

sync_fail2ban_ssh_allowlist() {
    local response="$1" ips ignore_line tmp changed=0 ip
    [[ "$KTO_PUSH_NODE_KIND" == "wl" ]] || return 0
    command -v jq >/dev/null 2>&1 || return 0

    ips="$({ collector_ssh_allowed_ips "$response"; ufw_kto_ssh_allowed_ips; } | sort -u)"
    ignore_line="$(printf '%s\n' "$ips" | awk 'NF' | paste -sd' ' -)"
    tmp="$(mktemp 2>/dev/null || true)"
    [[ -n "$tmp" ]] || return 0
    {
        printf '[sshd]\n'
        printf 'ignoreip = 127.0.0.1/8 ::1'
        [[ -z "$ignore_line" ]] || printf ' %s' "$ignore_line"
        printf '\n'
    } > "$tmp"

    if ! cmp -s "$tmp" "$KTO_FAIL2BAN_SSH_ALLOWLIST_CONF" 2>/dev/null; then
        if mkdir -p "$(dirname "$KTO_FAIL2BAN_SSH_ALLOWLIST_CONF")" 2>/dev/null &&
            install -m 0644 "$tmp" "$KTO_FAIL2BAN_SSH_ALLOWLIST_CONF" 2>/dev/null; then
            changed=1
        fi
    fi
    rm -f "$tmp"

    if (( changed == 1 )) && command -v fail2ban-client >/dev/null 2>&1 &&
        systemctl is-active --quiet fail2ban 2>/dev/null; then
        fail2ban-client reload sshd >/dev/null 2>&1 || true
        while read -r ip; do
            [[ -n "$ip" ]] || continue
            fail2ban-client set sshd addignoreip "$ip" >/dev/null 2>&1 || true
            fail2ban-client set sshd unbanip "$ip" >/dev/null 2>&1 || true
        done <<< "$ips"
        echo "push ${PUSH_BUILD}: ssh allowlist synced with fail2ban"
    fi
    return 0
}

apply_collector_ssh_ips() {
    local response="$1"
    local ssh_port rule ip applied=0

    [[ "$KTO_PUSH_NODE_KIND" == "wl" ]] || return 0
    command -v jq >/dev/null 2>&1 || return 0
    managed_ssh_port_enabled && return 0

    ssh_port="$(detect_ssh_port)"
    rule="${ssh_port}/tcp"
    if ufw_active; then
        while read -r ip; do
            [[ -n "$ip" ]] || continue
            if ! ufw_ssh_rule_exists "$rule" "$ip"; then
                if ufw_add_rule_first allow proto tcp from "$ip" to any port "$ssh_port" comment 'kto-ssh'; then
                    applied=$(( applied + 1 ))
                fi
            fi
        done < <(collector_ssh_allowed_ips "$response")
    fi

    sync_fail2ban_ssh_allowlist "$response"

    if (( applied > 0 )); then
        echo "push ${PUSH_BUILD}: applied ssh ip rules=${applied}"
    fi
}

apply_collector_ssh_firewall_mode() {
    local response="$1" desired ssh_port removed=0

    if managed_ssh_port_enabled; then
        ufw_active || return 0
        ssh_port="$(detect_ssh_port)"
        if ensure_ufw_ssh_open_rule_first "$ssh_port"; then
            if (( UFW_SSH_OPEN_REPAIRED == 1 )); then
                echo "push ${PUSH_BUILD}: managed ssh firewall opened port=${ssh_port}"
            fi
        else
            echo "push ${PUSH_BUILD}: failed to open managed ssh port=${ssh_port}" >&2
        fi
        return 0
    fi
    [[ "$KTO_PUSH_NODE_KIND" == "wl" ]] || return 0
    command -v jq >/dev/null 2>&1 || return 0
    desired="$(printf '%s' "$response" | jq -r '
        if (.ssh_firewall_open | type) == "boolean" then
            if .ssh_firewall_open then "open" else "whitelist" end
        else
            "unchanged"
        end
    ' 2>/dev/null || echo unchanged)"
    [[ "$desired" != "unchanged" ]] || return 0
    if ! ufw_active; then
        echo "push ${PUSH_BUILD}: ssh firewall mode=${desired} skipped, ufw inactive" >&2
        return 0
    fi

    ssh_port="$(detect_ssh_port)"
    if [[ "$desired" == "open" ]]; then
        if ensure_ufw_ssh_open_rule_first "$ssh_port"; then
            if (( UFW_SSH_OPEN_REPAIRED == 1 )); then
                echo "push ${PUSH_BUILD}: ssh firewall opened port=${ssh_port}"
            fi
        else
            echo "push ${PUSH_BUILD}: failed to open ssh firewall port=${ssh_port}" >&2
        fi
        return 0
    fi

    if ufw_ssh_open_rule_exists "$ssh_port"; then
        removed="$(remove_ufw_ssh_open_rules "$ssh_port")"
        if ufw_ssh_open_rule_exists "$ssh_port"; then
            echo "push ${PUSH_BUILD}: failed to restore ssh whitelist port=${ssh_port}" >&2
        else
            echo "push ${PUSH_BUILD}: ssh whitelist restored port=${ssh_port} removed=${removed}"
        fi
    fi
}

normalize_sni_value() {
    local value="${1:-}" label
    local labels=()

    value="${value,,}"
    value="${value%.}"
    [[ -n "$value" && ${#value} -le 253 ]] || return 1
    if [[ "$value" == \*.* ]]; then
        value="${value#*.}"
        [[ -n "$value" ]] || return 1
        printf '*.'
    fi
    [[ "$value" == *.* ]] || return 1
    IFS=. read -r -a labels <<< "$value"
    for label in "${labels[@]}"; do
        [[ "$label" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || return 1
    done
    printf '%s\n' "$value"
}

haproxy_base_frontend_name() {
    local config="${1:-/etc/haproxy/haproxy.cfg}"
    awk '
        $1 == "frontend" && ($2 == "vless_in" || $2 ~ /^vless_in_[0-9]+$/) {
            print $2
            exit
        }
    ' "$config" 2>/dev/null || true
}

haproxy_base_server_name() {
    local config="${1:-/etc/haproxy/haproxy.cfg}"
    awk '
        $1 == "server" && ($2 == "xray1" || $2 ~ /^xray_[0-9]+$/) {
            print $2
            exit
        }
    ' "$config" 2>/dev/null || true
}

ensure_push_service_timeout() {
    local tmp
    if [[ -r "$KTO_PUSH_TIMEOUT_DROPIN" ]] && grep -Fqx 'TimeoutStartSec=360' "$KTO_PUSH_TIMEOUT_DROPIN" 2>/dev/null; then
        return 0
    fi
    tmp="$(mktemp)"
    printf '[Service]\nTimeoutStartSec=360\n' > "$tmp"
    if mkdir -p "$(dirname "$KTO_PUSH_TIMEOUT_DROPIN")" 2>/dev/null &&
        install -m 0644 "$tmp" "$KTO_PUSH_TIMEOUT_DROPIN" 2>/dev/null; then
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    rm -f "$tmp"
}

ensure_haproxy_helper() {
    local raw_base tmp helper_size helper_build

    if [[ -x "$KTO_HAPROXY_HELPER" ]] &&
        grep -Fqx "SCRIPT_BUILD=\"${PUSH_BUILD}\"" "$KTO_HAPROXY_HELPER" 2>/dev/null &&
        grep -Fq 'haproxy-remote-apply)' "$KTO_HAPROXY_HELPER" 2>/dev/null &&
        grep -Fq 'haproxy-bandwidth-remote-apply)' "$KTO_HAPROXY_HELPER" 2>/dev/null; then
        ensure_push_service_timeout
        return 0
    fi
    command -v curl >/dev/null 2>&1 || return 1
    command -v bash >/dev/null 2>&1 || return 1
    raw_base="${KTO_UPDATE_RAW_BASE%/}"
    if [[ ! "$raw_base" =~ ^https:// ]] && [[ "$KTO_ALLOW_INSECURE_UPDATE_URL" != "1" ]]; then
        echo "push ${PUSH_BUILD}: insecure HAProxy helper URL rejected" >&2
        return 1
    fi
    tmp="$(mktemp)"
    if ! curl -fsSL --connect-timeout 8 --max-time 30 "${raw_base}/kto.sh" -o "$tmp" 2>/dev/null; then
        rm -f "$tmp"
        echo "push ${PUSH_BUILD}: HAProxy helper download failed" >&2
        return 1
    fi
    helper_size="$(wc -c < "$tmp" 2>/dev/null || echo 0)"
    if [[ ! "$helper_size" =~ ^[0-9]+$ ]] || (( helper_size < 100000 || helper_size > 2097152 )) ||
        [[ "$(head -n 1 "$tmp" 2>/dev/null || true)" != "#!/usr/bin/env bash" ]] ||
        ! bash -n "$tmp" >/dev/null 2>&1; then
        rm -f "$tmp"
        echo "push ${PUSH_BUILD}: downloaded HAProxy helper is invalid" >&2
        return 1
    fi
    helper_build="$(awk -F= '$1 == "SCRIPT_BUILD" { gsub(/"/, "", $2); print $2; exit }' "$tmp" 2>/dev/null || true)"
    if [[ "$helper_build" != "$PUSH_BUILD" ]] ||
        ! grep -Fq 'haproxy-remote-apply)' "$tmp" 2>/dev/null ||
        ! grep -Fq 'haproxy-bandwidth-remote-apply)' "$tmp" 2>/dev/null; then
        rm -f "$tmp"
        echo "push ${PUSH_BUILD}: HAProxy helper build mismatch (${helper_build:-unknown})" >&2
        return 1
    fi
    if ! mkdir -p "$(dirname "$KTO_HAPROXY_HELPER")" 2>/dev/null ||
        ! install -m 0755 "$tmp" "$KTO_HAPROXY_HELPER" 2>/dev/null; then
        rm -f "$tmp"
        echo "push ${PUSH_BUILD}: HAProxy helper install failed" >&2
        return 1
    fi
    rm -f "$tmp"
    ensure_push_service_timeout
    echo "push ${PUSH_BUILD}: HAProxy helper installed"
}

read_haproxy_routes() {
    local reported

    haproxy_routes='[]'
    haproxy_routes_supported=false
    haproxy_routes_managed=false
    command -v jq >/dev/null 2>&1 || return 0
    ensure_haproxy_helper || return 0
    if ! reported="$(timeout 8 "$KTO_HAPROXY_HELPER" haproxy-remote-report 2>/dev/null)"; then
        echo "push ${PUSH_BUILD}: HAProxy route report failed" >&2
        return 0
    fi
    if ! printf '%s' "$reported" | jq -e 'type == "array" and length <= 128' >/dev/null 2>&1; then
        echo "push ${PUSH_BUILD}: HAProxy route report is invalid" >&2
        return 0
    fi
    haproxy_routes="$(printf '%s' "$reported" | jq -c '
        map(.sni = ((.sni // []) | sort) | .send_proxy_v2 = (.send_proxy_v2 == true))
        | sort_by(.listen_ip, .port)
    ' 2>/dev/null || echo '[]')"
    haproxy_routes_supported=true
    if [[ ! -s /etc/haproxy/haproxy.cfg ]] || grep -Fq '# Managed by kto. Edit routes through the HAProxy menu.' /etc/haproxy/haproxy.cfg 2>/dev/null; then
        haproxy_routes_managed=true
    fi
}

haproxy_frontend_bindings_tsv() {
    local config="${1:-/etc/haproxy/haproxy.cfg}"

    awk '
        $1 == "frontend" {
            current = $2
            next
        }
        $1 == "global" || $1 == "defaults" || $1 == "backend" || $1 == "listen" {
            current = ""
            next
        }
        current != "" && $1 == "bind" {
            spec = $2
            bind_count[current]++
            if (spec ~ /,/ || spec ~ /^\[/ || spec ~ /^::/ || !match(spec, /:[0-9]+$/)) {
                unsupported[current] = 1
                next
            }
            port = substr(spec, RSTART + 1)
            ip = substr(spec, 1, RSTART - 1)
            if (ip == "" || ip == "0.0.0.0" || ip == "::" || ip == "*") ip = "*"
            if (ip != "*" && ip !~ /^([0-9]{1,3}\.){3}[0-9]{1,3}$/) {
                unsupported[current] = 1
                next
            }
            names[current] = current
            ips[current] = ip
            ports[current] = port
        }
        END {
            for (name in names) {
                if (bind_count[name] == 1 && !unsupported[name]) {
                    print name "\t" ips[name] "\t" ports[name]
                }
            }
        }
    ' "$config" 2>/dev/null | sort -t $'\t' -k1,1
}

haproxy_frontend_counters_tsv() {
    awk -F ',' '
        NR == 1 && $0 ~ /^#/ {
            sub(/^#[[:space:]]*/, "", $1)
            for (i = 1; i <= NF; i++) column[$i] = i
            header = (column["pxname"] && column["svname"] && column["bin"] && column["bout"])
            next
        }
        header {
            proxy = $(column["pxname"])
            service = $(column["svname"])
            bytes_in = $(column["bin"])
            bytes_out = $(column["bout"])
            gsub(/\r/, "", proxy)
            gsub(/\r/, "", service)
            gsub(/\r/, "", bytes_in)
            gsub(/\r/, "", bytes_out)
            if (service != "FRONTEND" || proxy == "") next
            if (bytes_in !~ /^[0-9]+$/ || bytes_out !~ /^[0-9]+$/) next
            print proxy "\t" bytes_in "\t" bytes_out
        }
    ' | sort -t $'\t' -k1,1
}

build_haproxy_traffic_counters_json() {
    local bindings_file="$1" counters_file="$2" routes_json="$3" sample_ms="$4" wildcard_ip="${5:-}"
    local counter_generation="${6:-}" link_counters_json="${7:-[]}"
    local routes_file rows_file frontend listen_ip port bytes_in bytes_out endpoint
    local -A route_endpoints=() frontend_in=() frontend_out=() used_frontends=()

    routes_file="$(mktemp)"
    rows_file="$(mktemp)"
    if ! printf '%s' "$routes_json" | jq -r '
        .[]
        | select((.port | type) == "number")
        | [(.listen_ip // "*" | tostring), (.port | tostring)]
        | @tsv
    ' > "$routes_file" 2>/dev/null; then
        rm -f "$routes_file" "$rows_file"
        printf '[]\n'
        return 0
    fi

    while IFS=$'\t' read -r listen_ip port; do
        [[ -n "$listen_ip" && "$port" =~ ^[0-9]{1,5}$ ]] || continue
        route_endpoints["${listen_ip}|${port}"]=1
    done < "$routes_file"
    while IFS=$'\t' read -r frontend bytes_in bytes_out; do
        [[ -n "$frontend" && "$bytes_in" =~ ^[0-9]+$ && "$bytes_out" =~ ^[0-9]+$ ]] || continue
        frontend_in["$frontend"]="$bytes_in"
        frontend_out["$frontend"]="$bytes_out"
    done < "$counters_file"

    while IFS=$'\t' read -r frontend listen_ip port; do
        [[ -n "$frontend" && -n "$listen_ip" && "$port" =~ ^[0-9]{1,5}$ ]] || continue
        endpoint="${listen_ip}|${port}"
        [[ -n "${route_endpoints[$endpoint]+x}" ]] || continue
        [[ -n "${frontend_in[$frontend]+x}" && -z "${used_frontends[$frontend]+x}" ]] || continue
        used_frontends["$frontend"]=1
        if [[ "$listen_ip" == "*" ]]; then
            listen_ip="$wildcard_ip"
        fi
        [[ "$listen_ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || continue
        printf '%s\t%s\t%s\n' "$listen_ip" "${frontend_in[$frontend]}" "${frontend_out[$frontend]}" >> "$rows_file"
    done < "$bindings_file"

    if [[ -s "$rows_file" ]]; then
        jq -R -s -c \
            --argjson sample_ms "$sample_ms" \
            --arg counter_generation "$counter_generation" \
            --argjson link_counters "$link_counters_json" '
            [split("\n")[] | select(length > 0) | split("\t") |
                {ip: .[0], rx: (.[1] | tonumber), tx: (.[2] | tonumber)}]
            | sort_by(.ip)
            | group_by(.ip)
            | map(
                {
                    ip: .[0].ip,
                    rate_source: "haproxy",
                    counter_generation: $counter_generation,
                    counter_rx_bytes: (map(.rx) | add),
                    counter_tx_bytes: (map(.tx) | add),
                    counter_sample_ms: $sample_ms
                }
                | . as $counter
                | ($link_counters | map(select(.ip == $counter.ip)) | .[0]) as $link
                | .link_counter_rx_bytes = ($link.rx // 0)
                | .link_counter_tx_bytes = ($link.tx // 0)
                | .link_counter_sample_ms = ($link.sample_ms // 0)
              )
        ' "$rows_file" 2>/dev/null || printf '[]\n'
    else
        printf '[]\n'
    fi
    rm -f "$routes_file" "$rows_file"
}

read_haproxy_traffic_counters() {
    local socket="/run/haproxy/admin.sock" bindings_file counters_file link_counters_file
    local raw info_before info_after pid_before pid_after fallback_ip sample_ms route_count
    local boot_id config_hash generation generation_seed iface link_ip link_rx link_tx link_sample_ms
    local link_counters_json='[]'

    haproxy_traffic_enabled=false
    haproxy_traffic_counters='[]'
    route_count="$(printf '%s' "$haproxy_routes" | jq -r 'if type == "array" then length else 0 end' 2>/dev/null || echo 0)"
    [[ "$route_count" =~ ^[0-9]+$ ]] || route_count=0
    (( route_count > 0 )) || return 0
    haproxy_traffic_enabled=true

    command -v socat >/dev/null 2>&1 || return 0
    [[ -S "$socket" && -r /etc/haproxy/haproxy.cfg ]] || return 0
    bindings_file="$(mktemp)"
    counters_file="$(mktemp)"
    link_counters_file="$(mktemp)"
    haproxy_frontend_bindings_tsv /etc/haproxy/haproxy.cfg > "$bindings_file"
    info_before="$(printf 'show info\n' | socat -t 3 - UNIX-CONNECT:"$socket" 2>/dev/null || true)"
    raw="$(printf 'show stat\n' | socat -t 3 - UNIX-CONNECT:"$socket" 2>/dev/null || true)"
    info_after="$(printf 'show info\n' | socat -t 3 - UNIX-CONNECT:"$socket" 2>/dev/null || true)"
    pid_before="$(awk -F ':' '$1 == "Pid" { gsub(/[[:space:]\r]/, "", $2); print $2; exit }' <<< "$info_before")"
    pid_after="$(awk -F ':' '$1 == "Pid" { gsub(/[[:space:]\r]/, "", $2); print $2; exit }' <<< "$info_after")"
    if [[ ! "$pid_before" =~ ^[0-9]+$ || "$pid_before" != "$pid_after" ]]; then
        raw=""
    fi
    if [[ -n "$raw" ]]; then
        haproxy_frontend_counters_tsv <<< "$raw" > "$counters_file"
    fi
    fallback_ip="$(list_public_ipv4_interfaces | awk -F '\t' 'NR == 1 { print $2; exit }')"
    sample_ms="$(int_or_zero "$(monotonic_milliseconds)")"
    while IFS=$'\t' read -r iface link_ip; do
        [[ -n "$iface" && "$link_ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || continue
        link_rx="$(cat "/sys/class/net/${iface}/statistics/rx_bytes" 2>/dev/null || true)"
        link_tx="$(cat "/sys/class/net/${iface}/statistics/tx_bytes" 2>/dev/null || true)"
        [[ "$link_rx" =~ ^[0-9]+$ && "$link_tx" =~ ^[0-9]+$ ]] || continue
        link_sample_ms="$(int_or_zero "$(monotonic_milliseconds)")"
        printf '%s\t%s\t%s\t%s\n' "$link_ip" "$link_rx" "$link_tx" "$link_sample_ms" >> "$link_counters_file"
    done < <(list_public_ipv4_interfaces)
    if [[ -s "$link_counters_file" ]]; then
        link_counters_json="$(jq -R -s -c '
            [split("\n")[] | select(length > 0) | split("\t") |
                {ip: .[0], rx: (.[1] | tonumber), tx: (.[2] | tonumber), sample_ms: (.[3] | tonumber)}]
        ' "$link_counters_file" 2>/dev/null || echo '[]')"
    fi
    boot_id="$(tr -d '[:space:]' < /proc/sys/kernel/random/boot_id 2>/dev/null || true)"
    config_hash="$(sha256sum /etc/haproxy/haproxy.cfg 2>/dev/null | awk '{ print $1; exit }' || true)"
    generation_seed="${boot_id}|${pid_before}|${config_hash}"
    generation="$(printf '%s' "$generation_seed" | sha256sum 2>/dev/null | awk '{ print substr($1, 1, 32); exit }' || true)"
    if [[ -z "$generation" ]]; then
        generation="$(printf '%s' "$generation_seed" | cksum | awk '{ print $1 "-" $2; exit }')"
    fi
    haproxy_traffic_counters="$(build_haproxy_traffic_counters_json \
        "$bindings_file" "$counters_file" "$haproxy_routes" "$sample_ms" "$fallback_ip" \
        "$generation" "$link_counters_json")"
    if ! printf '%s' "$haproxy_traffic_counters" | jq -e 'type == "array" and length <= 64' >/dev/null 2>&1; then
        haproxy_traffic_counters='[]'
    fi
    rm -f "$bindings_file" "$counters_file" "$link_counters_file"
}

apply_haproxy_traffic_counters() {
    local entries_json="$1"

    if [[ "$haproxy_traffic_enabled" != true ]]; then
        printf '%s\n' "$entries_json"
        return 0
    fi
    jq -c --argjson counters "$haproxy_traffic_counters" '
        map(
            . as $entry
            | ($counters | map(select(.ip == ($entry.ip // ""))) | .[0]) as $counter
            | .rate_source = "haproxy"
            | .link_counter_rx_bytes = ($counter.link_counter_rx_bytes // $entry.counter_rx_bytes // 0)
            | .link_counter_tx_bytes = ($counter.link_counter_tx_bytes // $entry.counter_tx_bytes // 0)
            | .link_counter_sample_ms = ($counter.link_counter_sample_ms // $entry.counter_sample_ms // 0)
            | if $counter == null then
                .counter_generation = ""
                | .counter_rx_bytes = 0
                | .counter_tx_bytes = 0
                | .counter_sample_ms = 0
              else
                .counter_generation = ($counter.counter_generation // "")
                | .counter_rx_bytes = $counter.counter_rx_bytes
                | .counter_tx_bytes = $counter.counter_tx_bytes
                | .counter_sample_ms = $counter.counter_sample_ms
              end
        )
    ' <<< "$entries_json" 2>/dev/null || printf '%s\n' "$entries_json"
}

load_haproxy_apply_result() {
    haproxy_apply_result='{}'
    [[ -r "$KTO_HAPROXY_APPLY_STATE" ]] || return 0
    if jq -e 'type == "object"' "$KTO_HAPROXY_APPLY_STATE" >/dev/null 2>&1; then
        haproxy_apply_result="$(jq -c '.' "$KTO_HAPROXY_APPLY_STATE" 2>/dev/null || echo '{}')"
    fi
}

write_haproxy_apply_result() {
    local status="$1" message="${2:-}" route_count="${3:-0}" command_id="${4:-}" tmp

    message="${message//$'\n'/ }"
    message="${message:0:500}"
    [[ "$route_count" =~ ^[0-9]+$ ]] || route_count=0
    [[ "$command_id" =~ ^[0-9a-fA-F]{16,64}$ ]] || command_id=""
    command_id="${command_id,,}"
    mkdir -p "$(dirname "$KTO_HAPROXY_APPLY_STATE")" 2>/dev/null || true
    tmp="${KTO_HAPROXY_APPLY_STATE}.$$"
    if jq -n -c \
        --arg status "$status" \
        --arg message "$message" \
        --arg build "$PUSH_BUILD" \
        --arg command_id "$command_id" \
        --argjson routes "$route_count" \
        --argjson updated_at "$(date +%s)" \
        '{status: $status, message: $message, build: $build, routes: $routes, updated_at: $updated_at, command_id: $command_id}' > "$tmp" 2>/dev/null; then
        mv -f "$tmp" "$KTO_HAPROXY_APPLY_STATE" 2>/dev/null || rm -f "$tmp"
        load_haproxy_apply_result
    else
        rm -f "$tmp" 2>/dev/null || true
    fi
}

collector_has_haproxy_routes() {
    printf '%s' "$1" | jq -e 'has("haproxy_routes") and (.haproxy_routes | type == "array")' >/dev/null 2>&1
}

apply_collector_haproxy_routes() {
    local response="$1" desired current after route_count output_file message command_id previous_command_id previous_status

    collector_has_haproxy_routes "$response" || return 0
    command_id="$(printf '%s' "$response" | jq -r '.haproxy_routes_command_id // ""' 2>/dev/null || true)"
    [[ "$command_id" =~ ^[0-9a-fA-F]{16,64}$ ]] || command_id=""
    command_id="${command_id,,}"
    previous_command_id="$(printf '%s' "$haproxy_apply_result" | jq -r '.command_id // ""' 2>/dev/null || true)"
    previous_status="$(printf '%s' "$haproxy_apply_result" | jq -r '.status // ""' 2>/dev/null || true)"
    if [[ -n "$command_id" && ( "$previous_status" == "ok" || "$previous_status" == "error" ) && "${previous_command_id,,}" == "$command_id" ]]; then
        return 0
    fi
    desired="$(printf '%s' "$response" | jq -c '
        .haproxy_routes
        | map({
            port: .port,
            targets: .targets,
            sni: ((.sni // []) | sort),
            source_ip: (.source_ip // "default"),
            server_maxconn: (.server_maxconn // "auto"),
            listen_ip: (.listen_ip // "*"),
            send_proxy_v2: (.send_proxy_v2 == true)
          })
        | sort_by(.listen_ip, .port)
    ' 2>/dev/null || true)"
    if [[ -z "$desired" ]] || ! printf '%s' "$desired" | jq -e 'type == "array" and length <= 128' >/dev/null 2>&1; then
        write_haproxy_apply_result "error" "collector sent invalid route list" 0 "$command_id"
        echo "push ${PUSH_BUILD}: invalid HAProxy routes from collector" >&2
        return 0
    fi
    route_count="$(printf '%s' "$desired" | jq -r 'length' 2>/dev/null || echo 0)"
    if ! ensure_haproxy_helper; then
        write_haproxy_apply_result "error" "HAProxy helper unavailable" "$route_count" "$command_id"
        return 0
    fi
    current="$(timeout 8 "$KTO_HAPROXY_HELPER" haproxy-remote-report 2>/dev/null | jq -c '
        map(.sni = ((.sni // []) | sort) | .send_proxy_v2 = (.send_proxy_v2 == true))
        | sort_by(.listen_ip, .port)
    ' 2>/dev/null || echo '[]')"
    if [[ "$(printf '%s' "$current" | jq -cS '.' 2>/dev/null || true)" == "$(printf '%s' "$desired" | jq -cS '.' 2>/dev/null || true)" ]]; then
        return 0
    fi

    output_file="$(mktemp)"
    if printf '%s' "$desired" | timeout 300 "$KTO_HAPROXY_HELPER" haproxy-remote-apply > "$output_file" 2>&1; then
        after="$(timeout 8 "$KTO_HAPROXY_HELPER" haproxy-remote-report 2>/dev/null | jq -c '
            map(.sni = ((.sni // []) | sort) | .send_proxy_v2 = (.send_proxy_v2 == true))
            | sort_by(.listen_ip, .port)
        ' 2>/dev/null || echo '[]')"
        if [[ "$(printf '%s' "$after" | jq -cS '.' 2>/dev/null || true)" == "$(printf '%s' "$desired" | jq -cS '.' 2>/dev/null || true)" ]]; then
            write_haproxy_apply_result "ok" "routes applied" "$route_count" "$command_id"
            echo "push ${PUSH_BUILD}: HAProxy routes applied count=${route_count}"
            rm -f "$output_file"
            return 0
        fi
        message="route verification failed after apply"
    else
        message="$(tail -n 1 "$output_file" 2>/dev/null | tr -d '\r' || true)"
        message="${message:-HAProxy apply failed}"
    fi
    write_haproxy_apply_result "error" "$message" "$route_count" "$command_id"
    echo "push ${PUSH_BUILD}: HAProxy routes apply failed: ${message}" >&2
    rm -f "$output_file"
}

read_haproxy_bandwidth_limits() {
    local reported

    haproxy_bandwidth_limits='[]'
    haproxy_bandwidth_supported=false
    [[ "$haproxy_routes_supported" == "true" ]] || return 0
    command -v jq >/dev/null 2>&1 || return 0
    ensure_haproxy_helper || return 0
    if ! reported="$(timeout 8 "$KTO_HAPROXY_HELPER" haproxy-bandwidth-remote-report 2>/dev/null)"; then
        echo "push ${PUSH_BUILD}: HAProxy bandwidth report failed" >&2
        return 0
    fi
    if ! printf '%s' "$reported" | jq -e '
        type == "array" and length <= 64 and
        all(.[];
            type == "object" and
            ((.ip | type) == "string") and
            ((.rate_mbit | type) == "number") and
            (.rate_mbit == (.rate_mbit | floor)) and
            (.rate_mbit >= 1 and .rate_mbit <= 100000)
        )
    ' >/dev/null 2>&1; then
        echo "push ${PUSH_BUILD}: HAProxy bandwidth report is invalid" >&2
        return 0
    fi
    haproxy_bandwidth_limits="$(printf '%s' "$reported" | jq -c 'sort_by(.ip | split(".") | map(tonumber))' 2>/dev/null || echo '[]')"
    haproxy_bandwidth_supported=true
}

load_haproxy_bandwidth_apply_result() {
    haproxy_bandwidth_apply_result='{}'
    [[ -r "$KTO_HAPROXY_BANDWIDTH_APPLY_STATE" ]] || return 0
    if jq -e 'type == "object"' "$KTO_HAPROXY_BANDWIDTH_APPLY_STATE" >/dev/null 2>&1; then
        haproxy_bandwidth_apply_result="$(jq -c '.' "$KTO_HAPROXY_BANDWIDTH_APPLY_STATE" 2>/dev/null || echo '{}')"
    fi
}

write_haproxy_bandwidth_apply_result() {
    local status="$1" message="${2:-}" limit_count="${3:-0}" command_id="${4:-}" tmp

    message="${message//$'\n'/ }"
    message="${message:0:500}"
    [[ "$limit_count" =~ ^[0-9]+$ ]] || limit_count=0
    [[ "$command_id" =~ ^[0-9a-fA-F]{16,64}$ ]] || command_id=""
    command_id="${command_id,,}"
    mkdir -p "$(dirname "$KTO_HAPROXY_BANDWIDTH_APPLY_STATE")" 2>/dev/null || true
    tmp="${KTO_HAPROXY_BANDWIDTH_APPLY_STATE}.$$"
    if jq -n -c \
        --arg status "$status" \
        --arg message "$message" \
        --arg build "$PUSH_BUILD" \
        --arg command_id "$command_id" \
        --argjson limits "$limit_count" \
        --argjson updated_at "$(date +%s)" \
        '{status: $status, message: $message, build: $build, limits: $limits, updated_at: $updated_at, command_id: $command_id}' > "$tmp" 2>/dev/null; then
        mv -f "$tmp" "$KTO_HAPROXY_BANDWIDTH_APPLY_STATE" 2>/dev/null || rm -f "$tmp"
        load_haproxy_bandwidth_apply_result
    else
        rm -f "$tmp" 2>/dev/null || true
    fi
}

collector_has_haproxy_bandwidth_limits() {
    printf '%s' "$1" | jq -e 'has("haproxy_bandwidth_limits") and (.haproxy_bandwidth_limits | type == "array")' >/dev/null 2>&1
}

apply_collector_haproxy_bandwidth_limits() {
    local response="$1" desired current after limit_count output_file message command_id previous_command_id previous_status

    collector_has_haproxy_bandwidth_limits "$response" || return 0
    command_id="$(printf '%s' "$response" | jq -r '.haproxy_bandwidth_command_id // ""' 2>/dev/null || true)"
    [[ "$command_id" =~ ^[0-9a-fA-F]{16,64}$ ]] || command_id=""
    command_id="${command_id,,}"
    previous_command_id="$(printf '%s' "$haproxy_bandwidth_apply_result" | jq -r '.command_id // ""' 2>/dev/null || true)"
    previous_status="$(printf '%s' "$haproxy_bandwidth_apply_result" | jq -r '.status // ""' 2>/dev/null || true)"
    if [[ -n "$command_id" && ( "$previous_status" == "ok" || "$previous_status" == "error" ) && "${previous_command_id,,}" == "$command_id" ]]; then
        return 0
    fi
    desired="$(printf '%s' "$response" | jq -c '
        .haproxy_bandwidth_limits
        | map({ip: (.ip | tostring), rate_mbit: .rate_mbit})
        | sort_by(.ip | split(".") | map(tonumber))
    ' 2>/dev/null || true)"
    if [[ -z "$desired" ]] || ! printf '%s' "$desired" | jq -e '
        type == "array" and length <= 64 and
        all(.[];
            ((.ip | type) == "string") and
            ((.rate_mbit | type) == "number") and
            (.rate_mbit == (.rate_mbit | floor)) and
            (.rate_mbit >= 1 and .rate_mbit <= 100000)
        )
    ' >/dev/null 2>&1; then
        write_haproxy_bandwidth_apply_result "error" "collector sent invalid bandwidth limits" 0 "$command_id"
        echo "push ${PUSH_BUILD}: invalid HAProxy bandwidth limits from collector" >&2
        return 0
    fi
    limit_count="$(printf '%s' "$desired" | jq -r 'length' 2>/dev/null || echo 0)"
    if ! ensure_haproxy_helper; then
        write_haproxy_bandwidth_apply_result "error" "HAProxy helper unavailable" "$limit_count" "$command_id"
        return 0
    fi
    current="$(timeout 8 "$KTO_HAPROXY_HELPER" haproxy-bandwidth-remote-report 2>/dev/null | jq -c 'sort_by(.ip | split(".") | map(tonumber))' 2>/dev/null || echo '[]')"
    if [[ "$(printf '%s' "$current" | jq -cS '.' 2>/dev/null || true)" == "$(printf '%s' "$desired" | jq -cS '.' 2>/dev/null || true)" ]]; then
        return 0
    fi

    output_file="$(mktemp)"
    if printf '%s' "$desired" | timeout 300 "$KTO_HAPROXY_HELPER" haproxy-bandwidth-remote-apply > "$output_file" 2>&1; then
        after="$(timeout 8 "$KTO_HAPROXY_HELPER" haproxy-bandwidth-remote-report 2>/dev/null | jq -c 'sort_by(.ip | split(".") | map(tonumber))' 2>/dev/null || echo '[]')"
        if [[ "$(printf '%s' "$after" | jq -cS '.' 2>/dev/null || true)" == "$(printf '%s' "$desired" | jq -cS '.' 2>/dev/null || true)" ]]; then
            write_haproxy_bandwidth_apply_result "ok" "bandwidth limits applied" "$limit_count" "$command_id"
            echo "push ${PUSH_BUILD}: HAProxy bandwidth limits applied count=${limit_count}"
            rm -f "$output_file"
            return 0
        fi
        message="bandwidth verification failed after apply"
    else
        message="$(tail -n 1 "$output_file" 2>/dev/null | tr -d '\r' || true)"
        message="${message:-HAProxy bandwidth apply failed}"
    fi
    write_haproxy_bandwidth_apply_result "error" "$message" "$limit_count" "$command_id"
    echo "push ${PUSH_BUILD}: HAProxy bandwidth apply failed: ${message}" >&2
    rm -f "$output_file"
}

read_haproxy_allowed_sni() {
    local values base_frontend

    haproxy_allowed_sni='[]'
    command -v jq >/dev/null 2>&1 || return 0
    [[ -r /etc/haproxy/haproxy.cfg ]] || return 0
    base_frontend="$(haproxy_base_frontend_name)"
    [[ -n "$base_frontend" ]] || return 0

    values="$(awk -v wanted="$base_frontend" '
        $1 == "frontend" { in_base_frontend = ($2 == wanted); next }
        $1 == "backend" { in_base_frontend = 0; next }
        in_base_frontend && $1 == "acl" && $2 == "allowed_sni" && $3 == "req.ssl_sni" {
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
                        print value
                    }
                    break
                }
            }
        }
    ' /etc/haproxy/haproxy.cfg 2>/dev/null || true)"
    [[ -n "$values" ]] || return 0

    haproxy_allowed_sni="$(while read -r value; do
        [[ -n "$value" ]] || continue
        normalize_sni_value "$value" || true
    done <<< "$values" | awk '!seen[$0]++' | jq -R -s '[split("\n")[] | select(length > 0)]' 2>/dev/null || echo '[]')"
}

render_haproxy_sni_acl_block() {
    local values_file="$1" value
    local -a exact_values=() wildcard_suffixes=()

    while IFS= read -r value; do
        [[ -n "$value" ]] || continue
        if [[ "$value" == \*.* ]]; then
            wildcard_suffixes+=(".${value#*.}")
        else
            exact_values+=("$value")
        fi
    done < "$values_file"

    local IFS=' '
    if (( ${#exact_values[@]} > 0 )); then
        printf '    acl allowed_sni req.ssl_sni -i %s\n' "${exact_values[*]}"
    fi
    if (( ${#wildcard_suffixes[@]} > 0 )); then
        printf '    acl allowed_sni req.ssl_sni -m end -i %s\n' "${wildcard_suffixes[*]}"
    fi
}

read_haproxy_backend_target() {
    local target base_server

    haproxy_backend_target=''
    [[ -r /etc/haproxy/haproxy.cfg ]] || return 0
    base_server="$(haproxy_base_server_name)"
    [[ -n "$base_server" ]] || return 0

    target="$(awk -v wanted="$base_server" '
        $1 == "server" && $2 == wanted {
            print $3
            exit
        }
    ' /etc/haproxy/haproxy.cfg 2>/dev/null || true)"
    haproxy_backend_target="$(normalize_haproxy_target "$target" 2>/dev/null || true)"
}

config_enabled_value() {
    case "${1:-}" in
        1|yes|true|on|enabled) return 0 ;;
        *) return 1 ;;
    esac
}

remna_container_name() {
    if [[ -n "${KTO_REMNA_DOCKER_CONTAINER:-}" ]]; then
        printf '%s\n' "$KTO_REMNA_DOCKER_CONTAINER"
    elif [[ -n "${KTO_IP_LIMIT_DOCKER_CONTAINER:-}" ]]; then
        printf '%s\n' "$KTO_IP_LIMIT_DOCKER_CONTAINER"
    else
        printf '%s\n' remnanode
    fi
}

dir_has_compose_file() {
    local dir="$1"
    [[ -d "$dir" ]] || return 1
    [[ -f "$dir/docker-compose.yml" || -f "$dir/docker-compose.yaml" || -f "$dir/compose.yml" || -f "$dir/compose.yaml" ]]
}

detect_remna_compose_dir() {
    local container="$1" label_dir inspect_file candidate

    if [[ -n "$container" ]] && command -v docker >/dev/null 2>&1; then
        label_dir="$(docker inspect -f '{{ index .Config.Labels "com.docker.compose.project.working_dir" }}' "$container" 2>/dev/null || true)"
        if dir_has_compose_file "$label_dir"; then
            printf '%s\n' "$label_dir"
            return 0
        fi
        inspect_file="$(docker inspect -f '{{ index .Config.Labels "com.docker.compose.project.config_files" }}' "$container" 2>/dev/null || true)"
        if [[ -n "$inspect_file" ]]; then
            candidate="$(dirname "${inspect_file%%,*}" 2>/dev/null || true)"
            if dir_has_compose_file "$candidate"; then
                printf '%s\n' "$candidate"
                return 0
            fi
        fi
    fi

    for candidate in /opt/remnawave /opt/remnanode; do
        if dir_has_compose_file "$candidate"; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

read_remna_diagnostics() {
    local container logs scan_sec cache_sec cache_mtime cache_age tmp

    remna_status=''
    remna_restarts=0
    remna_error_count=0
    remna_last_error=''
    remna_compose_dir=''

    config_enabled_value "$KTO_REMNA_LOG_ENABLED" || return 0
    command -v docker >/dev/null 2>&1 || return 0
    cache_sec="$(int_or_zero "$KTO_REMNA_DIAG_CACHE_SEC")"
    if (( cache_sec > 0 )) && [[ -r "$KTO_REMNA_DIAG_CACHE" ]]; then
        cache_mtime="$(stat -c %Y "$KTO_REMNA_DIAG_CACHE" 2>/dev/null || echo 0)"
        cache_age=$(( $(date +%s) - ${cache_mtime:-0} ))
        if (( cache_age >= 0 && cache_age < cache_sec )); then
            if IFS=$'\t' read -r remna_status remna_restarts remna_error_count remna_last_error remna_compose_dir \
                < <(jq -r '[.status // "", .restarts // 0, .error_count // 0, .last_error // "", .compose_dir // ""] | @tsv' "$KTO_REMNA_DIAG_CACHE" 2>/dev/null); then
                remna_restarts="$(int_or_zero "$remna_restarts")"
                remna_error_count="$(int_or_zero "$remna_error_count")"
                return 0
            fi
            rm -f "$KTO_REMNA_DIAG_CACHE" 2>/dev/null || true
        fi
    fi

    container="$(remna_container_name)"
    [[ -n "$container" ]] || return 0
    if docker inspect "$container" >/dev/null 2>&1; then
        remna_status="$(docker inspect -f '{{.State.Status}}' "$container" 2>/dev/null || true)"
        remna_restarts="$(docker inspect -f '{{.RestartCount}}' "$container" 2>/dev/null || echo 0)"
        remna_restarts="$(int_or_zero "$remna_restarts")"
    fi
    remna_compose_dir="$(detect_remna_compose_dir "$container" 2>/dev/null || true)"
    if [[ -z "$remna_status" && -n "$remna_compose_dir" ]]; then
        remna_status='not found'
    fi
    [[ -n "$remna_status" || -n "$remna_compose_dir" ]] || return 0

    case "$KTO_REMNA_LOG_SCAN_SEC" in
        ""|*[!0-9]*) scan_sec=300 ;;
        *) scan_sec="$KTO_REMNA_LOG_SCAN_SEC" ;;
    esac
    logs="$(docker logs --since "${scan_sec}s" "$container" 2>&1 \
        | grep -Eai 'error|failed|panic|fatal|exception|traceback|timeout|refused|denied|invalid|warn' \
        | tail -n 20 || true)"
    if [[ -n "$logs" ]]; then
        remna_error_count="$(printf '%s\n' "$logs" | awk 'NF {count++} END {print count + 0}')"
        remna_last_error="$(printf '%s\n' "$logs" | tail -n 1 | tr -d '\r' | cut -c1-500)"
    fi
    tmp="${KTO_REMNA_DIAG_CACHE}.$$"
    if jq -n \
        --arg status "$remna_status" \
        --argjson restarts "$remna_restarts" \
        --argjson error_count "$remna_error_count" \
        --arg last_error "$remna_last_error" \
        --arg compose_dir "$remna_compose_dir" \
        '{status: $status, restarts: $restarts, error_count: $error_count, last_error: $last_error, compose_dir: $compose_dir}' > "$tmp" 2>/dev/null; then
        mv -f "$tmp" "$KTO_REMNA_DIAG_CACHE" 2>/dev/null || rm -f "$tmp"
    else
        rm -f "$tmp" 2>/dev/null || true
    fi
}

apply_collector_haproxy_config() {
    local response="$1"
    local desired_file tmp_cfg next_cfg desired_sni_block current_sni_block
    local desired_target current_target current_target_raw applied=0 changed=0 has_sni=0 has_target=0
    local base_frontend base_server

    command -v jq >/dev/null 2>&1 || return 0
    command -v haproxy >/dev/null 2>&1 || return 0
    [[ -r /etc/haproxy/haproxy.cfg && -w /etc/haproxy/haproxy.cfg ]] || return 0

    desired_file="$(mktemp)"
    tmp_cfg="$(mktemp)"
    next_cfg="$(mktemp)"

    if ! cp /etc/haproxy/haproxy.cfg "$tmp_cfg" 2>/dev/null; then
        rm -f "$desired_file" "$tmp_cfg" "$next_cfg"
        return 0
    fi
    base_frontend="$(haproxy_base_frontend_name "$tmp_cfg")"
    base_server="$(haproxy_base_server_name "$tmp_cfg")"

    desired_target="$(printf '%s' "$response" | jq -r '.haproxy_target // empty' 2>/dev/null || true)"
    if [[ -n "$desired_target" ]]; then
        if desired_target="$(normalize_haproxy_target "$desired_target" 2>/dev/null)"; then
            current_target_raw="$(awk -v wanted="$base_server" '
                $1 == "server" && $2 == wanted {
                    print $3
                    exit
                }
            ' "$tmp_cfg" 2>/dev/null || true)"
            current_target="$(normalize_haproxy_target "$current_target_raw" 2>/dev/null || true)"
            if [[ -n "$current_target_raw" && "$current_target" != "$desired_target" ]]; then
                if rewrite_haproxy_backend_target "$tmp_cfg" "$base_server" "$desired_target" "$next_cfg"; then
                    mv "$next_cfg" "$tmp_cfg"
                    changed=1
                    has_target=1
                else
                    rm -f "$desired_file" "$tmp_cfg" "$next_cfg"
                    return 0
                fi
            elif [[ -z "$current_target_raw" ]]; then
                echo "push ${PUSH_BUILD}: haproxy target skipped, managed backend not found" >&2
            fi
        else
            echo "push ${PUSH_BUILD}: haproxy target skipped, bad target from collector" >&2
            desired_target=""
        fi
    fi

    if printf '%s' "$response" | jq -e 'has("allowed_sni") and (.allowed_sni | type == "array")' >/dev/null 2>&1; then
        printf '%s' "$response" | jq -r '.allowed_sni[]? // empty' 2>/dev/null | while read -r value; do
            [[ -n "$value" ]] || continue
            normalize_sni_value "$value" || true
        done | awk '!seen[$0]++' > "$desired_file"

        if [[ -s "$desired_file" ]]; then
            has_sni=1
            desired_sni_block="$(render_haproxy_sni_acl_block "$desired_file")"
            current_sni_block="$(awk -v wanted="$base_frontend" '
                $1 == "frontend" { in_base_frontend = ($2 == wanted); next }
                $1 == "backend" { in_base_frontend = 0; next }
                in_base_frontend && $1 == "acl" && $2 == "allowed_sni" && $3 == "req.ssl_sni" {
                    print
                }
            ' "$tmp_cfg" 2>/dev/null || true)"
            if [[ "$current_sni_block" != "$desired_sni_block" ]]; then
                if awk -v replacement="$desired_sni_block" -v frontend_name="$base_frontend" '
                    $1 == "frontend" { in_base_frontend = ($2 == frontend_name) }
                    $1 == "backend" { in_base_frontend = 0 }
                    in_base_frontend && $1 == "acl" && $2 == "allowed_sni" && $3 == "req.ssl_sni" {
                        if (replaced == 0) {
                            print replacement
                            replaced = 1
                        }
                        next
                    }
                    { print }
                    END { if (replaced == 0) exit 2 }
                ' "$tmp_cfg" > "$next_cfg"; then
                    mv "$next_cfg" "$tmp_cfg"
                    changed=1
                else
                    rm -f "$desired_file" "$tmp_cfg" "$next_cfg"
                    return 0
                fi
            fi
        elif [[ -n "$desired_target" ]]; then
            :
        else
            rm -f "$desired_file" "$tmp_cfg" "$next_cfg"
            return 0
        fi
    fi

    if (( changed == 0 )); then
        rm -f "$desired_file" "$tmp_cfg" "$next_cfg"
        return 0
    fi

    if ! haproxy -c -f "$tmp_cfg" >/dev/null 2>&1; then
        echo "push ${PUSH_BUILD}: haproxy config skipped, config check failed" >&2
        rm -f "$desired_file" "$tmp_cfg" "$next_cfg"
        return 0
    fi
    if cp "$tmp_cfg" /etc/haproxy/haproxy.cfg 2>/dev/null; then
        if systemctl reload haproxy >/dev/null 2>&1 || systemctl restart haproxy >/dev/null 2>&1; then
            applied=1
        fi
    fi
    rm -f "$desired_file" "$tmp_cfg" "$next_cfg"

    if (( applied == 1 )); then
        if (( has_sni == 1 && has_target == 1 )); then
            echo "push ${PUSH_BUILD}: haproxy target+sni applied"
        elif (( has_target == 1 )); then
            echo "push ${PUSH_BUILD}: haproxy target applied"
        else
            echo "push ${PUSH_BUILD}: allowed_sni applied"
        fi
    fi
}

write_update_result() {
    local job_id="$1" status="$2" message="${3:-}" build="${4:-$PUSH_BUILD}" details="${5:-{}}" details_text="${6:-}" state_dir tmp
    state_dir="$(dirname "$KTO_PUSH_UPDATE_STATE")"
    mkdir -p "$state_dir" 2>/dev/null || true
    message="${message//$'\n'/ }"
    message="${message:0:240}"
    details_text="${details_text:0:4000}"
    if ! printf '%s' "$details" | jq -e 'type == "object"' >/dev/null 2>&1; then
        details='{}'
    fi
    tmp="$(mktemp)"
    if jq -n \
        --arg id "$job_id" \
        --arg status "$status" \
        --arg build "$build" \
        --arg message "$message" \
        --arg details_text "$details_text" \
        --argjson details "$details" \
        --argjson updated_at "$(date +%s)" \
        '{id: $id, status: $status, build: $build, message: $message, updated_at: $updated_at}
        + (if ($details | length) > 0 then {details: $details} else {} end)
        + (if ($details_text | length) > 0 then {details_text: $details_text} else {} end)' > "$tmp" 2>/dev/null; then
        mv "$tmp" "$KTO_PUSH_UPDATE_STATE" 2>/dev/null || rm -f "$tmp"
    else
        rm -f "$tmp"
    fi
}

read_update_result() {
    update_result='{}'
    command -v jq >/dev/null 2>&1 || return 0
    [[ -r "$KTO_PUSH_UPDATE_STATE" ]] || return 0
    update_result="$(jq -c '{
        id: (.id // ""),
        status: (.status // ""),
        build: (.build // ""),
        message: (.message // ""),
        updated_at: (.updated_at // 0),
        details_text: (.details_text // ""),
        details: (.details // {})
    }' "$KTO_PUSH_UPDATE_STATE" 2>/dev/null || echo '{}')"
}

escape_double_quoted_config_value() {
    local value="${1:-}"
    value="${value//$'\r'/}"
    value="${value//$'\n'/}"
    value="${value//\\/\\\\}"
    value="${value//\"/\\\"}"
    value="${value//\$/\\\$}"
    value="${value//\`/\\\`}"
    printf '%s' "$value"
}

set_push_config_value() {
    local key="$1" value="$2" escaped tmp line found=0
    [[ -n "$key" && -w "$CONFIG" ]] || return 1
    tmp="$(mktemp)" || return 1
    escaped="$(escape_double_quoted_config_value "$value")"
    while IFS= read -r line || [[ -n "$line" ]]; do
        if [[ "$line" == "${key}="* ]]; then
            if (( found == 0 )); then
                printf '%s="%s"\n' "$key" "$escaped" >> "$tmp"
                found=1
            fi
        else
            printf '%s\n' "$line" >> "$tmp"
        fi
    done < "$CONFIG"
    if (( found == 0 )); then
        printf '%s="%s"\n' "$key" "$escaped" >> "$tmp"
    fi
    if [[ -s "$tmp" ]]; then
        install -m 0600 "$tmp" "$CONFIG"
        rm -f "$tmp"
        return 0
    fi
    rm -f "$tmp"
    return 1
}

generate_node_uuid() {
    local value=""
    if [[ -r /proc/sys/kernel/random/uuid ]]; then
        read -r value < /proc/sys/kernel/random/uuid || true
    elif command -v uuidgen >/dev/null 2>&1; then
        value="$(uuidgen 2>/dev/null || true)"
    fi
    printf '%s' "${value,,}"
}

ensure_node_identity() {
    local inferred_kind lowered_name machine_mode=""
    KTO_PUSH_NODE_UUID="${KTO_PUSH_NODE_UUID,,}"
    if [[ ! "$KTO_PUSH_NODE_UUID" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$ ]]; then
        KTO_PUSH_NODE_UUID="$(generate_node_uuid)"
        if [[ ! "$KTO_PUSH_NODE_UUID" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$ ]]; then
            echo "push ${PUSH_BUILD}: failed to generate node UUID" >&2
            exit 1
        fi
        if ! set_push_config_value KTO_PUSH_NODE_UUID "$KTO_PUSH_NODE_UUID"; then
            echo "push ${PUSH_BUILD}: failed to persist node UUID" >&2
            exit 1
        fi
    fi
    if [[ "$KTO_PUSH_NODE_KIND" != "wl" && "$KTO_PUSH_NODE_KIND" != "bl" ]]; then
        lowered_name="${KTO_PUSH_NODE_NAME,,}"
        inferred_kind="bl"
        if [[ -r /etc/kto-cfg.conf ]]; then
            machine_mode="$(awk -F= '$1 == "MACHINE_MODE" {gsub(/^"|"$/, "", $2); print tolower($2); exit}' /etc/kto-cfg.conf 2>/dev/null || true)"
        fi
        if [[ "$machine_mode" == "whitelist" ]]; then
            inferred_kind="wl"
        elif [[ "$machine_mode" == "node" ]]; then
            inferred_kind="bl"
        elif [[ -r /etc/haproxy/haproxy.cfg ]]; then
            inferred_kind="wl"
        else
            case "$lowered_name" in
                *"обход"*|*whitelist*|*haproxy*) inferred_kind="wl" ;;
            esac
        fi
        KTO_PUSH_NODE_KIND="$inferred_kind"
        set_push_config_value KTO_PUSH_NODE_KIND "$KTO_PUSH_NODE_KIND" || true
    fi
}

sha256_text() {
    sha256sum | awk '{print tolower($1)}'
}

hmac_sha256_text() {
    local secret="$1"
    openssl dgst -sha256 -hmac "$secret" 2>/dev/null | awk '{print tolower($NF)}'
}

response_header_value() {
    local file="$1" key="$2"
    awk -F':' -v wanted="$key" '
        tolower($1) == tolower(wanted) {
            sub(/^[^:]*:[[:space:]]*/, "", $0)
            sub(/\r$/, "", $0)
            value = $0
        }
        END { print value }
    ' "$file" 2>/dev/null
}

ensure_node_identity

write_push_timer_interval() {
    local interval="$1" tmp
    [[ "$interval" =~ ^[0-9]+$ ]] || return 1
    tmp="$(mktemp)" || return 1
    cat >"$tmp" <<EOF
[Unit]
Description=kto stats push timer

[Timer]
OnBootSec=20
OnUnitActiveSec=${interval}s
AccuracySec=1s
Unit=kto-stats-push.service

[Install]
WantedBy=timers.target
EOF
    if install -m 0644 "$tmp" /etc/systemd/system/kto-stats-push.timer; then
        rm -f "$tmp"
        systemctl daemon-reload >/dev/null 2>&1 || true
        systemctl enable --now kto-stats-push.timer >/dev/null 2>&1 || true
        systemctl restart kto-stats-push.timer >/dev/null 2>&1 || true
        return 0
    fi
    rm -f "$tmp"
    return 1
}

apply_collector_push_interval() {
    local response="$1" desired current
    command -v jq >/dev/null 2>&1 || return 0
    desired="$(printf '%s' "$response" | jq -r '.push_interval_sec // empty' 2>/dev/null || true)"
    [[ "$desired" =~ ^[0-9]+$ ]] || return 0
    if (( desired < 1 || desired > 3600 )); then
        return 0
    fi
    current="$(int_or_zero "${KTO_PUSH_INTERVAL:-0}")"
    if [[ "$current" == "$desired" ]]; then
        return 0
    fi
    if set_push_config_value "KTO_PUSH_INTERVAL" "$desired" && write_push_timer_interval "$desired"; then
        KTO_PUSH_INTERVAL="$desired"
        echo "push ${PUSH_BUILD}: interval updated ${current}s -> ${desired}s"
    else
        echo "push ${PUSH_BUILD}: interval update failed ${current}s -> ${desired}s" >&2
    fi
}

update_task_already_finished() {
    local job_id="$1" current_id current_status
    command -v jq >/dev/null 2>&1 || return 1
    [[ -r "$KTO_PUSH_UPDATE_STATE" ]] || return 1
    current_id="$(jq -r '.id // empty' "$KTO_PUSH_UPDATE_STATE" 2>/dev/null || true)"
    current_status="$(jq -r '.status // empty' "$KTO_PUSH_UPDATE_STATE" 2>/dev/null || true)"
    [[ "$current_id" == "$job_id" && ( "$current_status" == "ok" || "$current_status" == "error" ) ]]
}

opt_field() {
    local value="${1:-}"
    value="${value//$'\t'/ }"
    value="${value//$'\r'/ }"
    value="${value//$'\n'/ }"
    printf '%s' "$value"
}

append_optimize_row() {
    local file="$1" id="$2" name="$3" status="$4" current="$5" desired="$6"
    printf '%s\t%s\t%s\t%s\t%s\n' \
        "$(opt_field "$id")" \
        "$(opt_field "$name")" \
        "$(opt_field "$status")" \
        "$(opt_field "$current")" \
        "$(opt_field "$desired")" >> "$file"
}

opt_root_file_has_line() {
    local file="$1" line="$2"
    [[ -r "$file" ]] && grep -Fqx -- "$line" "$file" 2>/dev/null
}

opt_service_active() {
    local service="$1"
    command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$service" >/dev/null 2>&1
}

opt_hostname_hosts_configured() {
    local host short
    [[ -r /etc/hosts ]] || return 1
    host="$(hostname -f 2>/dev/null || hostname 2>/dev/null || true)"
    short="$(hostname -s 2>/dev/null || hostname 2>/dev/null || true)"
    [[ -n "$host$short" ]] || return 1
    awk -v host="$host" -v short="$short" '
        $1 ~ /^#/ { next }
        {
            for (i = 2; i <= NF; i++) {
                if (($i == host && host != "") || ($i == short && short != "")) {
                    found = 1
                }
            }
        }
        END { exit found ? 0 : 1 }
    ' /etc/hosts
}

opt_join_comma() {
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

opt_memory_total_mb() {
    local meminfo="${KTO_MEMINFO_FILE:-/proc/meminfo}"
    awk '$1 == "MemTotal:" { printf "%d\n", $2 / 1024; found=1; exit } END { if (!found) print 0 }' "$meminfo" 2>/dev/null
}

opt_network_buffer_values() {
    local mem_mb sock_def sock_max tcp_rdef tcp_wdef tcp_max optmem_max
    mem_mb="$(opt_memory_total_mb)"
    [[ "$mem_mb" =~ ^[0-9]+$ ]] || mem_mb=0
    if (( mem_mb >= 8192 )); then
        sock_def=262144; sock_max=67108864; tcp_rdef=131072; tcp_wdef=65536; tcp_max=33554432; optmem_max=1048576
    elif (( mem_mb >= 3072 )); then
        sock_def=262144; sock_max=33554432; tcp_rdef=131072; tcp_wdef=65536; tcp_max=16777216; optmem_max=524288
    else
        sock_def=131072; sock_max=16777216; tcp_rdef=87380; tcp_wdef=65536; tcp_max=8388608; optmem_max=262144
    fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$sock_def" "$sock_max" "$tcp_rdef" "$tcp_wdef" "$tcp_max" "$optmem_max"
}

optimize_check_json() {
    local rows_file cc qdisc sysctl_file_ok limits_ok missing=() service_current host_value
    local _sock_def sock_max _tcp_rdef _tcp_wdef _tcp_max _optmem_max
    rows_file="$(mktemp)"

    host_value="$(hostname 2>/dev/null || echo "-")"
    if opt_hostname_hosts_configured; then
        append_optimize_row "$rows_file" "hostname" "hostname" "ok" "$host_value" "/etc/hosts entry"
    else
        append_optimize_row "$rows_file" "hostname" "hostname" "miss" "$host_value" "/etc/hosts entry"
    fi

    cc="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo "-")"
    qdisc="$(sysctl -n net.core.default_qdisc 2>/dev/null || echo "-")"
    if [[ "$cc" == "bbr" && "$qdisc" == "fq" ]]; then
        append_optimize_row "$rows_file" "bbr_fq" "BBR + FQ" "ok" "${cc} + ${qdisc}" "bbr + fq"
    else
        append_optimize_row "$rows_file" "bbr_fq" "BBR + FQ" "miss" "${cc} + ${qdisc}" "bbr + fq"
    fi

    sysctl_file_ok=1
    IFS=$'\t' read -r _sock_def sock_max _tcp_rdef _tcp_wdef _tcp_max _optmem_max < <(opt_network_buffer_values)
    opt_root_file_has_line "$KTO_TUNING_SYSCTL_CONF" "net.ipv4.tcp_congestion_control = bbr" || sysctl_file_ok=0
    opt_root_file_has_line "$KTO_TUNING_SYSCTL_CONF" "net.core.default_qdisc = fq" || sysctl_file_ok=0
    opt_root_file_has_line "$KTO_TUNING_SYSCTL_CONF" "fs.file-max = 2097152" || sysctl_file_ok=0
    opt_root_file_has_line "$KTO_TUNING_SYSCTL_CONF" "net.ipv4.ip_local_port_range = 10000 65535" || sysctl_file_ok=0
    opt_root_file_has_line "$KTO_TUNING_SYSCTL_CONF" "net.core.rmem_max = ${sock_max}" || sysctl_file_ok=0
    opt_root_file_has_line "$KTO_TUNING_SYSCTL_CONF" "net.ipv4.tcp_notsent_lowat = 131072" || sysctl_file_ok=0
    if [[ "$sysctl_file_ok" == "1" ]]; then
        append_optimize_row "$rows_file" "sysctl_file" "sysctl file" "ok" "$KTO_TUNING_SYSCTL_CONF" "kto tuning profile"
    else
        append_optimize_row "$rows_file" "sysctl_file" "sysctl file" "miss" "нет или неполный" "$KTO_TUNING_SYSCTL_CONF"
    fi

    limits_ok=1
    opt_root_file_has_line "$KTO_LIMITS_CONF" "* soft nofile 1048576" || limits_ok=0
    opt_root_file_has_line "$KTO_LIMITS_CONF" "* hard nofile 1048576" || limits_ok=0
    opt_root_file_has_line "$KTO_SYSTEMD_LIMITS_CONF" "DefaultLimitNOFILE=1048576" || limits_ok=0
    opt_root_file_has_line "$KTO_USER_LIMITS_CONF" "DefaultLimitNOFILE=1048576" || limits_ok=0
    if [[ "$limits_ok" == "1" ]]; then
        append_optimize_row "$rows_file" "limits" "limits" "ok" "nofile 1048576" "nofile 1048576"
    else
        append_optimize_row "$rows_file" "limits" "limits" "miss" "нет или неполный" "nofile/systemd limits"
    fi

    if command -v systemctl >/dev/null 2>&1; then
        missing=()
        opt_service_active chrony || missing+=("chrony")
        opt_root_file_has_line /etc/default/cpufrequtils 'GOVERNOR="performance"' || missing+=("performance")
        if (( ${#missing[@]} == 0 )); then
            append_optimize_row "$rows_file" "node_services" "node services" "ok" "chrony, performance" "chrony, performance"
        else
            service_current="$(opt_join_comma "${missing[@]}")"
            append_optimize_row "$rows_file" "node_services" "node services" "miss" "нет: ${service_current}" "chrony, performance"
        fi
    else
        append_optimize_row "$rows_file" "node_services" "node services" "skip" "systemctl нет" "chrony, performance"
    fi

    jq -R -s -c '
        split("\n")
        | map(select(length > 0) | split("\t") | {
            id: (.[0] // ""),
            name: (.[1] // ""),
            status: (.[2] // "miss"),
            current: (.[3] // "-"),
            desired: (.[4] // "-")
        })
    ' "$rows_file" 2>/dev/null || echo '[]'
    rm -f "$rows_file"
}

optimize_missing_count() {
    printf '%s' "${1:-[]}" | jq '[.[] | select(.status == "miss")] | length' 2>/dev/null || echo 0
}

optimize_status_label() {
    case "${1:-}" in
        ok) printf 'OK' ;;
        skip) printf 'SKIP' ;;
        error) printf 'ERROR' ;;
        *) printf 'NO' ;;
    esac
}

optimize_fit_cell() {
    local value="${1:-}" width="$2"
    value="$(opt_field "$value")"
    if (( ${#value} > width )); then
        value="${value:0:width-1}~"
    fi
    printf "%-${width}s" "$value"
}

optimize_table_text_json() {
    local rows="${1:-[]}" line name status current desired
    {
        printf '%s %s %s %s\n' \
            "$(optimize_fit_cell 'Check' 18)" \
            "$(optimize_fit_cell 'Status' 6)" \
            "$(optimize_fit_cell 'Current' 24)" \
            "Desired"
        printf '%s %s %s %s\n' \
            "------------------" \
            "------" \
            "------------------------" \
            "------------------------"
        printf '%s' "$rows" | jq -r '.[] | [.name, .status, .current, .desired] | @tsv' 2>/dev/null |
            while IFS=$'\t' read -r name status current desired; do
                status="$(optimize_status_label "$status")"
                printf '%s %s %s %s\n' \
                    "$(optimize_fit_cell "$name" 18)" \
                    "$(optimize_fit_cell "$status" 6)" \
                    "$(optimize_fit_cell "$current" 24)" \
                    "$(opt_field "$desired")"
            done
    } | sed '/^[[:space:]]*$/d'
}

status_bool() {
    if [[ "${1:-0}" == "1" || "${1:-}" == "active" || "${1:-}" == "running" ]]; then
        printf 'ok'
    else
        printf 'fail'
    fi
}

status_field() {
    opt_field "$1"
}

append_status_panel_row() {
    local file="$1" section="$2" name="$3" value="$4" status="${5:-info}"
    printf '%s\t%s\t%s\t%s\n' \
        "$(status_field "$section")" \
        "$(status_field "$name")" \
        "$(status_field "$value")" \
        "$(status_field "$status")" >> "$file"
}

kto_cfg_get() {
    local key="$1" file="${2:-/etc/kto-cfg.conf}"
    [[ -r "$file" ]] || return 0
    awk -v key="$key" -F= '
        $1 == key {
            value = $0
            sub(/^[^=]*=/, "", value)
            gsub(/^"/, "", value)
            gsub(/"$/, "", value)
            print value
            exit
        }
    ' "$file" 2>/dev/null || true
}

bytes_to_human() {
    local bytes="${1:-0}"
    [[ "$bytes" =~ ^[0-9]+$ ]] || bytes=0
    awk -v bytes="$bytes" 'BEGIN {
        split("B KB MB GB TB", units, " ")
        value = bytes + 0
        unit = 1
        while (value >= 1024 && unit < 5) {
            value /= 1024
            unit++
        }
        if (unit == 1) {
            printf "%d %s", value, units[unit]
        } else {
            printf "%.1f %s", value, units[unit]
        }
    }'
}

swap_total_bytes() {
    awk '$1 == "SwapTotal:" { print int($2 * 1024); found=1 } END { if (!found) print 0 }' /proc/meminfo 2>/dev/null || echo 0
}

zram_swap_active() {
    awk 'NR > 1 && $1 ~ /zram/ { found=1 } END { exit found ? 0 : 1 }' /proc/swaps 2>/dev/null
}

zram_swap_summary() {
    awk 'NR > 1 && $1 ~ /zram/ { size += $3; used += $4; found=1 } END {
        if (found) {
            printf "%.1f MB / %.1f MB", used / 1024, size / 1024
        }
    }' /proc/swaps 2>/dev/null || true
}

service_active_status() {
    local service="$1"
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$service" >/dev/null 2>&1; then
        printf 'ok'
    else
        printf 'fail'
    fi
}

ufw_allowed_ports_panel() {
    command -v ufw >/dev/null 2>&1 || { printf '-'; return 0; }
    ufw status 2>/dev/null |
        awk '$0 ~ /ALLOW/ && $1 !~ /\[/ { print $1 }' |
        sed 's#/tcp##; s#/udp##' |
        awk '!seen[$0]++' |
        paste -sd ', ' - 2>/dev/null |
        awk 'NF {print; found=1} END {if (!found) print "-"}'
}

antiscanner_rules_count_panel() {
    command -v ufw >/dev/null 2>&1 || { printf '0'; return 0; }
    ufw status 2>/dev/null | grep -c 'AntiScanner-Block' 2>/dev/null || echo 0
}

status_panel_rows_json() {
    local rows_file section cc qdisc mode profile profile_label ram_used_b ram_total_b ram_percent available_b swap_b zram_summary kernel cpus
    local docker_status container node_status antiscanner_count cert_dir cert_expiry cert_status
    rows_file="$(mktemp)"

    mode="$(kto_cfg_get MACHINE_MODE)"
    mode="${mode:-node}"
    profile="$(kto_cfg_get NODE_PROFILE)"
    profile="${profile:-reality}"
    case "$profile" in
        reality) profile_label="Reality" ;;
        hysteria2) profile_label="Hysteria2" ;;
        reality_hysteria2) profile_label="Reality + Hysteria2" ;;
        *) profile_label="$profile" ;;
    esac
    cc="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo "-")"
    qdisc="$(sysctl -n net.core.default_qdisc 2>/dev/null || echo "-")"

    section="СЕТЬ"
    append_status_panel_row "$rows_file" "$section" "mode" "$mode" "info"
    if [[ "$mode" == "node" ]]; then
        append_status_panel_row "$rows_file" "$section" "profile" "$profile_label" "info"
    fi
    append_status_panel_row "$rows_file" "$section" "BBR + FQ" "${cc} + ${qdisc}" "$([[ "$cc" == "bbr" && "$qdisc" == "fq" ]] && echo ok || echo fail)"
    append_status_panel_row "$rows_file" "$section" "ports" "$(ufw_allowed_ports_panel)" "info"

    read -r ram_used_b ram_total_b ram_percent < <(memory_stats)
    ram_used_b="$(int_or_zero "$ram_used_b")"
    ram_total_b="$(int_or_zero "$ram_total_b")"
    available_b=$(( ram_total_b > ram_used_b ? ram_total_b - ram_used_b : 0 ))
    swap_b="$(swap_total_bytes)"
    swap_b="$(int_or_zero "$swap_b")"
    section="ПАМЯТЬ"
    append_status_panel_row "$rows_file" "$section" "RAM" "$(bytes_to_human "$available_b") / $(bytes_to_human "$ram_total_b")" "info"
    if zram_swap_active; then
        zram_summary="$(zram_swap_summary)"
        append_status_panel_row "$rows_file" "$section" "zram" "${zram_summary:-active}" "ok"
    elif (( swap_b > 0 )); then
        append_status_panel_row "$rows_file" "$section" "swap" "$(bytes_to_human "$swap_b")" "ok"
    else
        append_status_panel_row "$rows_file" "$section" "swap/zram" "none" "fail"
    fi

    section="СЛУЖБЫ"
    append_status_panel_row "$rows_file" "$section" "ufw" "firewall" "$(service_active_status ufw)"
    antiscanner_count="$(antiscanner_rules_count_panel)"
    append_status_panel_row "$rows_file" "$section" "antiscanner" "${antiscanner_count} rules" "$([[ "$antiscanner_count" =~ ^[1-9][0-9]*$ ]] && echo ok || echo fail)"
    if command -v haproxy >/dev/null 2>&1; then
        append_status_panel_row "$rows_file" "$section" "haproxy" "proxy" "$(service_active_status haproxy)"
    fi
    append_status_panel_row "$rows_file" "$section" "fail2ban" "ssh guard" "$(service_active_status fail2ban)"
    append_status_panel_row "$rows_file" "$section" "chrony" "time sync" "$(service_active_status chrony)"
    cpus="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)"
    cpus="$(int_or_zero "$cpus")"
    if (( cpus > 1 )); then
        append_status_panel_row "$rows_file" "$section" "irqbalance" "irq" "$(service_active_status irqbalance)"
    else
        append_status_panel_row "$rows_file" "$section" "irqbalance" "single CPU, skip" "info"
    fi

    section="REMNAWAVE"
    if command -v docker >/dev/null 2>&1; then
        docker_status="$(service_active_status docker)"
        append_status_panel_row "$rows_file" "$section" "docker" "engine" "$docker_status"
        container="$(remna_container_name)"
        node_status="$(docker inspect -f '{{.State.Status}}' "$container" 2>/dev/null || echo "not found")"
        append_status_panel_row "$rows_file" "$section" "remnanode" "$node_status" "$([[ "$node_status" == "running" ]] && echo ok || echo fail)"
    else
        append_status_panel_row "$rows_file" "$section" "docker" "not installed" "fail"
        append_status_panel_row "$rows_file" "$section" "remnanode" "not found" "fail"
    fi

    if [[ "$mode" == "node" && ( "$profile" == "hysteria2" || "$profile" == "reality_hysteria2" ) ]]; then
        section="SSL"
        cert_dir="/opt/remnawave"
        append_status_panel_row "$rows_file" "$section" "privkey.key" "$cert_dir/privkey.key" "$([[ -s "$cert_dir/privkey.key" ]] && echo ok || echo fail)"
        append_status_panel_row "$rows_file" "$section" "fullchain.pem" "$cert_dir/fullchain.pem" "$([[ -s "$cert_dir/fullchain.pem" ]] && echo ok || echo fail)"
        if [[ -s "$cert_dir/fullchain.pem" ]] && command -v openssl >/dev/null 2>&1; then
            cert_expiry="$(openssl x509 -enddate -noout -in "$cert_dir/fullchain.pem" 2>/dev/null | sed 's/notAfter=//' || true)"
            if openssl x509 -checkend 1209600 -noout -in "$cert_dir/fullchain.pem" >/dev/null 2>&1; then
                cert_status="ok"
            else
                cert_status="fail"
            fi
            append_status_panel_row "$rows_file" "$section" "expires" "${cert_expiry:-unknown}" "$cert_status"
        fi
    fi

    section="ЯДРО"
    kernel="$(uname -r 2>/dev/null || echo "-")"
    append_status_panel_row "$rows_file" "$section" "kernel" "$kernel" "$([[ "$kernel" == *xanmod* ]] && echo ok || echo fail)"

    jq -R -s -c '
        split("\n")
        | map(select(length > 0) | split("\t") | {
            section: (.[0] // ""),
            name: (.[1] // ""),
            value: (.[2] // "-"),
            status: (.[3] // "info")
        })
    ' "$rows_file" 2>/dev/null || echo '[]'
    rm -f "$rows_file"
}

status_panel_fail_count() {
    printf '%s' "${1:-[]}" | jq '[.[] | select(.status == "fail")] | length' 2>/dev/null || echo 0
}

status_panel_table_text_json() {
    local rows="${1:-[]}" section name value status
    {
        printf '%s %s %s %s\n' \
            "$(optimize_fit_cell 'Section' 12)" \
            "$(optimize_fit_cell 'Check' 18)" \
            "$(optimize_fit_cell 'Status' 6)" \
            "Value"
        printf '%s %s %s %s\n' \
            "------------" \
            "------------------" \
            "------" \
            "------------------------"
        printf '%s' "$rows" | jq -r '.[] | [.section, .name, .value, .status] | @tsv' 2>/dev/null |
            while IFS=$'\t' read -r section name value status; do
                case "$status" in
                    ok) status="OK" ;;
                    fail) status="FAIL" ;;
                    warn) status="WARN" ;;
                    *) status="-" ;;
                esac
                printf '%s %s %s %s\n' \
                    "$(optimize_fit_cell "$section" 12)" \
                    "$(optimize_fit_cell "$name" 18)" \
                    "$(optimize_fit_cell "$status" 6)" \
                    "$(opt_field "$value")"
            done
    } | sed '/^[[:space:]]*$/d'
}

optimize_details_json() {
    local mode="$1" before="$2" after="$3"
    jq -n -c \
        --arg mode "$mode" \
        --argjson before "$before" \
        --argjson after "$after" \
        '($before | map(select(.status == "miss"))) as $missing_before |
        ($after | map(select(.status == "miss"))) as $missing_after |
        {
            kind: "optimize",
            mode: $mode,
            before: $before,
            after: $after,
            missing_before: ($missing_before | map(.name)),
            fixed_count: (($missing_before | length) - ($missing_after | length)),
            remaining_count: ($missing_after | length)
        }' 2>/dev/null || echo '{}'
}

optimize_details_fallback_json() {
    local mode="$1" before="$2" after="$3"
    jq -n -c \
        --arg mode "$mode" \
        --argjson before "${before:-[]}" \
        --argjson after "${after:-[]}" \
        '{
            kind: "optimize",
            mode: $mode,
            before: $before,
            after: $after,
            missing_before: ($before | map(select(.status == "miss")) | map(.name)),
            fixed_count: 0,
            remaining_count: ($after | map(select(.status == "miss")) | length)
        }' 2>/dev/null || echo '{}'
}

optimize_status_panel_details_json() {
    local mode="$1" rows="$2"
    jq -n -c \
        --arg mode "$mode" \
        --argjson rows "${rows:-[]}" \
        '{
            kind: "optimize",
            mode: $mode,
            source: "kto_status_panel",
            status_rows: $rows,
            status_fail_count: ($rows | map(select(.status == "fail")) | length)
        }' 2>/dev/null || echo '{}'
}

write_status_panel_result() {
    local job_id="$1" mode="$2" rows="$3" fails="$4" message="$5" details_text tmp state_dir
    details_text="$(status_panel_table_text_json "$rows")"
    state_dir="$(dirname "$KTO_PUSH_UPDATE_STATE")"
    mkdir -p "$state_dir" 2>/dev/null || true
    message="${message//$'\n'/ }"
    message="${message:0:240}"
    details_text="${details_text:0:4000}"
    tmp="$(mktemp)"
    if jq -n \
        --arg id "$job_id" \
        --arg status "ok" \
        --arg build "$PUSH_BUILD" \
        --arg message "$message" \
        --arg mode "$mode" \
        --arg details_text "$details_text" \
        --argjson rows "${rows:-[]}" \
        --argjson fails "$(int_or_zero "$fails")" \
        --argjson updated_at "$(date +%s)" \
        '{
            id: $id,
            status: $status,
            build: $build,
            message: $message,
            updated_at: $updated_at,
            details_text: $details_text,
            status_rows: $rows,
            details: {
                kind: "optimize",
                mode: $mode,
                source: "kto_status_panel",
                status_rows: $rows,
                status_fail_count: $fails
            }
        }' > "$tmp" 2>/dev/null; then
        mv "$tmp" "$KTO_PUSH_UPDATE_STATE" 2>/dev/null || rm -f "$tmp"
        return 0
    fi
    rm -f "$tmp"
    write_update_result "$job_id" "ok" "$message" "$PUSH_BUILD" "{}" "$details_text"
}

optimize_ensure_hostname_hosts() {
    local host short tmp
    opt_hostname_hosts_configured && return 0
    host="$(hostname -f 2>/dev/null || hostname 2>/dev/null || true)"
    short="$(hostname -s 2>/dev/null || hostname 2>/dev/null || true)"
    [[ -n "$host$short" ]] || return 0
    tmp="$(mktemp)"
    if [[ -r /etc/hosts ]]; then
        cat /etc/hosts > "$tmp" 2>/dev/null || true
    fi
    printf '127.0.1.1 %s %s\n' "${host:-$short}" "${short:-$host}" >> "$tmp"
    install -m 0644 "$tmp" /etc/hosts 2>/dev/null || true
    rm -f "$tmp"
}

optimize_apply_system() {
    local tmp sock_def sock_max tcp_rdef tcp_wdef tcp_max optmem_max mem_mb tcp_max_orphans rfs_entries gov_file
    local netdev_budget netdev_budget_usecs tcp_limit_output_bytes
    [[ "${EUID:-$(id -u)}" == "0" ]] || return 1

    optimize_ensure_hostname_hosts
    modprobe sch_fq >/dev/null 2>&1 || true
    modprobe tcp_bbr >/dev/null 2>&1 || true
    mkdir -p "$(dirname "$KTO_TUNING_SYSCTL_CONF")" "$(dirname "$KTO_LIMITS_CONF")" \
        "$(dirname "$KTO_SYSTEMD_LIMITS_CONF")" "$(dirname "$KTO_USER_LIMITS_CONF")" 2>/dev/null || true

    if [[ -f /etc/sysctl.d/999-kto-opt.conf ]] &&
        grep -qs 'KTO Fleet full optimization pack' /etc/sysctl.d/999-kto-opt.conf; then
        rm -f /etc/sysctl.d/999-kto-opt.conf 2>/dev/null || true
    fi

    IFS=$'\t' read -r sock_def sock_max tcp_rdef tcp_wdef tcp_max optmem_max < <(opt_network_buffer_values)
    mem_mb="$(opt_memory_total_mb)"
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

    tmp="$(mktemp)"
    cat >"$tmp" <<EOF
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
    install -m 0644 "$tmp" "$KTO_TUNING_SYSCTL_CONF" 2>/dev/null || true
    rm -f "$tmp"
    if command -v flock >/dev/null 2>&1 && mkdir -p "$(dirname "$KTO_SYSCTL_LOCK_FILE")" 2>/dev/null; then
        flock -w 30 "$KTO_SYSCTL_LOCK_FILE" sysctl --system >/dev/null 2>&1 || true
    else
        sysctl --system >/dev/null 2>&1 || true
    fi

    tmp="$(mktemp)"
    cat >"$tmp" <<'EOF'
* soft nofile 1048576
* hard nofile 1048576
root soft nofile 1048576
root hard nofile 1048576
EOF
    install -m 0644 "$tmp" "$KTO_LIMITS_CONF" 2>/dev/null || true
    rm -f "$tmp"

    tmp="$(mktemp)"
    cat >"$tmp" <<'EOF'
[Manager]
DefaultLimitNOFILE=1048576
EOF
    install -m 0644 "$tmp" "$KTO_SYSTEMD_LIMITS_CONF" 2>/dev/null || true
    install -m 0644 "$tmp" "$KTO_USER_LIMITS_CONF" 2>/dev/null || true
    rm -f "$tmp"

    if command -v apt-get >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 install -y chrony cpufrequtils >/dev/null 2>&1 || true
    fi
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload >/dev/null 2>&1 || true
        systemctl enable --now chrony >/dev/null 2>&1 || true
        tmp="$(mktemp)"
        printf '%s\n' 'GOVERNOR="performance"' > "$tmp"
        install -m 0644 "$tmp" /etc/default/cpufrequtils 2>/dev/null || true
        rm -f "$tmp"
        systemctl restart cpufrequtils >/dev/null 2>&1 || true
    fi
    for gov_file in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do
        [[ -w "$gov_file" ]] || continue
        printf 'performance\n' > "$gov_file" 2>/dev/null || true
    done
    return 0
}

apply_optimize_task() {
    local job_id="$1" mode="$2" before after before_missing remaining details details_text status message panel_rows panel_fails
    mode="${mode:-status}"
    write_update_result "$job_id" "running" "optimize ${mode} started"

    if [[ "$mode" == "status" ]]; then
        panel_rows="$(status_panel_rows_json)"
        panel_fails="$(status_panel_fail_count "$panel_rows")"
        message="status panel, fail=${panel_fails}"
        write_status_panel_result "$job_id" "$mode" "$panel_rows" "$panel_fails" "$message"
        echo "push ${PUSH_BUILD}: optimize ${mode} status=ok panel_fails=${panel_fails}"
        return 0
    fi

    before="$(optimize_check_json)"
    before_missing="$(optimize_missing_count "$before")"
    if [[ "$mode" == "apply" && "$before_missing" =~ ^[0-9]+$ && "$before_missing" -gt 0 ]]; then
        optimize_apply_system || true
    fi
    after="$(optimize_check_json)"
    remaining="$(optimize_missing_count "$after")"
    details="$(optimize_details_json "$mode" "$before" "$after")"
    if ! printf '%s' "$details" | jq -e '.kind == "optimize" and (.after | type == "array") and (.after | length > 0)' >/dev/null 2>&1; then
        details="$(optimize_details_fallback_json "$mode" "$before" "$after")"
    fi
    details_text="$(optimize_table_text_json "$after")"
    panel_rows="$(status_panel_rows_json)"
    if printf '%s' "$panel_rows" | jq -e 'type == "array" and length > 0' >/dev/null 2>&1; then
        details="$(jq -n -c --argjson details "$details" --argjson rows "$panel_rows" '$details + {source: "kto_status_panel", status_rows: $rows, status_fail_count: ($rows | map(select(.status == "fail")) | length)}' 2>/dev/null || printf '%s' "$details")"
    fi

    status="ok"
    if [[ "$mode" == "apply" ]]; then
        if [[ "$remaining" =~ ^[0-9]+$ && "$remaining" -gt 0 ]]; then
            status="error"
            message="optimize applied, remaining=${remaining}"
        elif [[ "$before_missing" =~ ^[0-9]+$ && "$before_missing" -gt 0 ]]; then
            message="optimize applied, fixed=${before_missing}"
        else
            message="already optimized"
        fi
    else
        if [[ "$remaining" =~ ^[0-9]+$ && "$remaining" -gt 0 ]]; then
            message="missing=${remaining}"
        else
            message="all ok"
        fi
    fi

    write_update_result "$job_id" "$status" "$message" "$PUSH_BUILD" "$details" "$details_text"
    echo "push ${PUSH_BUILD}: optimize ${mode} status=${status} before=${before_missing} remaining=${remaining}"
}

apply_collector_update_task() {
    local response="$1"
    local job_id action raw_base tmp err_file message new_build script_size backup

    command -v jq >/dev/null 2>&1 || return 0
    printf '%s' "$response" | jq -e 'has("update_task") and (.update_task | type == "object")' >/dev/null 2>&1 || return 0

    job_id="$(printf '%s' "$response" | jq -r '.update_task.id // empty' 2>/dev/null || true)"
    action="$(printf '%s' "$response" | jq -r '.update_task.action // empty' 2>/dev/null || true)"
    [[ -n "$job_id" ]] || return 0
    if update_task_already_finished "$job_id"; then
        return 0
    fi

    if [[ "$action" == "node_update" ]]; then
        apply_node_update_task "$job_id"
        return 0
    fi

    if [[ "$action" == "push_delete" ]]; then
        apply_push_delete_task "$job_id"
        return 0
    fi

    if [[ "$action" == "optimize" ]]; then
        apply_optimize_task "$job_id" "apply"
        return 0
    fi

    if [[ "$action" == "optimize_status" ]]; then
        apply_optimize_task "$job_id" "status"
        return 0
    fi

    [[ "$action" == "push_update" ]] || return 0
    command -v curl >/dev/null 2>&1 || return 0
    command -v bash >/dev/null 2>&1 || return 0
    # The collector may request an action, but the node chooses its trusted update source.
    raw_base="$KTO_UPDATE_RAW_BASE"
    raw_base="${raw_base%/}"
    if [[ ! "$raw_base" =~ ^https:// ]] && [[ "$KTO_ALLOW_INSECURE_UPDATE_URL" != "1" ]]; then
        write_update_result "$job_id" "error" "insecure update URL rejected"
        echo "push ${PUSH_BUILD}: insecure update URL rejected: ${raw_base}" >&2
        return 0
    fi

    write_update_result "$job_id" "running" "push update started"
    tmp="$(mktemp)"
    err_file="$(mktemp)"
    if ! curl -fsSL --connect-timeout 10 --max-time 60 --retry 2 --retry-delay 2 "${raw_base}/scripts/kto-stats-push.sh" -o "$tmp" 2>"$err_file"; then
        message="curl failed: $(tr '\n' ' ' <"$err_file" 2>/dev/null || true)"
        rm -f "$tmp" "$err_file"
        write_update_result "$job_id" "error" "$message"
        echo "push ${PUSH_BUILD}: update failed: ${message}" >&2
        return 0
    fi
    rm -f "$err_file"

    script_size="$(wc -c < "$tmp" 2>/dev/null || echo 0)"
    if [[ ! "$script_size" =~ ^[0-9]+$ ]] || (( script_size < 10000 || script_size > 1048576 )); then
        rm -f "$tmp"
        write_update_result "$job_id" "error" "downloaded push script has invalid size"
        echo "push ${PUSH_BUILD}: update failed: invalid script size ${script_size}" >&2
        return 0
    fi
    if [[ "$(head -n 1 "$tmp" 2>/dev/null || true)" != "#!/usr/bin/env bash" ]]; then
        rm -f "$tmp"
        write_update_result "$job_id" "error" "downloaded push script has invalid header"
        echo "push ${PUSH_BUILD}: update failed: invalid script header" >&2
        return 0
    fi
    if ! bash -n "$tmp" >/dev/null 2>&1; then
        rm -f "$tmp"
        write_update_result "$job_id" "error" "downloaded push script failed bash -n"
        echo "push ${PUSH_BUILD}: update failed: downloaded push script failed bash -n" >&2
        return 0
    fi
    new_build="$(awk -F= '$1 == "PUSH_BUILD" { gsub(/"/, "", $2); print $2; exit }' "$tmp" 2>/dev/null || true)"
    if [[ ! "$new_build" =~ ^v[0-9]+$ ]]; then
        rm -f "$tmp"
        write_update_result "$job_id" "error" "downloaded push script has invalid build"
        echo "push ${PUSH_BUILD}: update failed: invalid build marker" >&2
        return 0
    fi
    backup="/usr/local/bin/kto-stats-push.prev"
    if [[ -f /usr/local/bin/kto-stats-push ]]; then
        cp -f /usr/local/bin/kto-stats-push "$backup" 2>/dev/null || true
    fi
    if install -m 0755 "$tmp" /usr/local/bin/kto-stats-push 2>/dev/null; then
        rm -f "$tmp"
        write_update_result "$job_id" "ok" "push script updated" "$new_build"
        echo "push ${PUSH_BUILD}: push script updated job=${job_id}"
    else
        rm -f "$tmp"
        write_update_result "$job_id" "error" "install /usr/local/bin/kto-stats-push failed"
        echo "push ${PUSH_BUILD}: update failed: install /usr/local/bin/kto-stats-push failed" >&2
    fi
}

apply_push_delete_task() {
    local job_id="$1"
    write_update_result "$job_id" "ok" "push deleted" "$PUSH_BUILD"
    echo "push ${PUSH_BUILD}: deleting push service by collector request"
    systemctl disable --now kto-stats-push.timer >/dev/null 2>&1 || true
    systemctl disable kto-stats-push.service >/dev/null 2>&1 || true
    rm -f \
        /etc/kto-stats-push.conf \
        /etc/systemd/system/kto-stats-push.timer \
        /etc/systemd/system/kto-stats-push.service \
        /usr/local/bin/kto-stats-push \
        "$KTO_HAPROXY_HELPER" \
        "$KTO_PUSH_TIMEOUT_DROPIN"
    rm -rf /var/lib/kto-stats-push
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl reset-failed kto-stats-push.timer kto-stats-push.service >/dev/null 2>&1 || true
}

apply_node_update_task() {
    local job_id="$1" container compose_dir err_file message

    command -v docker >/dev/null 2>&1 || {
        write_update_result "$job_id" "error" "docker not found"
        return 0
    }
    if ! docker compose version >/dev/null 2>&1; then
        write_update_result "$job_id" "error" "docker compose not found"
        return 0
    fi

    container="$(remna_container_name)"
    compose_dir="$(detect_remna_compose_dir "$container" 2>/dev/null || true)"
    if [[ -z "$compose_dir" ]]; then
        write_update_result "$job_id" "error" "compose dir not found"
        return 0
    fi

    write_update_result "$job_id" "running" "node update started"
    err_file="$(mktemp)"
    if (
        cd "$compose_dir" &&
        docker compose pull &&
        docker compose up -d --remove-orphans &&
        docker inspect -f '{{.State.Running}}' "$container" 2>/dev/null | grep -qx true
    ) >"$err_file" 2>&1; then
        rm -f "$err_file"
        write_update_result "$job_id" "ok" "node updated"
        echo "push ${PUSH_BUILD}: node updated dir=${compose_dir}"
    else
        message="$(tail -n 20 "$err_file" 2>/dev/null | tr '\n' ' ' | cut -c1-220)"
        rm -f "$err_file"
        write_update_result "$job_id" "error" "${message:-node update failed}"
        echo "push ${PUSH_BUILD}: node update failed: ${message:-unknown}" >&2
    fi
}

ip_limit_block_chains() {
    command -v iptables >/dev/null 2>&1 || return 0
    printf '%s\n' INPUT FORWARD
    if iptables -S DOCKER-USER >/dev/null 2>&1; then
        printf '%s\n' DOCKER-USER
    fi
}

ip_limit_del_drop() {
    local chain="$1" ip="$2"
    local removed=0
    while iptables -D "$chain" -s "$ip" -m comment --comment "kto-ip-limit" -j DROP >/dev/null 2>&1; do
        removed=$(( removed + 1 ))
    done
    printf '%s\n' "$removed"
}

ip_limit_rule_sources() {
    local chain="$1"
    iptables -S "$chain" 2>/dev/null | awk '
        $1 == "-A" {
            source = ""
            tagged = 0
            drop = 0
            for (i = 2; i <= NF; i++) {
                if ($i == "-s" && i < NF) {
                    source = $(i + 1)
                } else if ($i == "--comment" && i < NF) {
                    comment = $(i + 1)
                    gsub(/"/, "", comment)
                    if (comment == "kto-ip-limit") {
                        tagged = 1
                    }
                } else if ($i == "-j" && i < NF && $(i + 1) == "DROP") {
                    drop = 1
                }
            }
            if (source != "" && tagged && drop) {
                print source
            }
        }
    '
}

ip_limit_clear_all_drops() {
    local chain source ip removed_here removed=0

    if [[ -r "$KTO_IP_LIMIT_BLOCK_STATE" ]]; then
        while IFS=$'\t' read -r ip _; do
            ip="${ip%/32}"
            validate_ipv4 "$ip" || continue
            while read -r chain; do
                [[ -n "$chain" ]] || continue
                removed_here="$(ip_limit_del_drop "$chain" "$ip")"
                removed=$(( removed + removed_here ))
            done < <(ip_limit_block_chains)
        done < "$KTO_IP_LIMIT_BLOCK_STATE"
    fi

    while read -r chain; do
        [[ -n "$chain" ]] || continue
        while read -r source; do
            ip="${source%/32}"
            validate_ipv4 "$ip" || continue
            removed_here="$(ip_limit_del_drop "$chain" "$ip")"
            removed=$(( removed + removed_here ))
        done < <(ip_limit_rule_sources "$chain")
    done < <(ip_limit_block_chains)
    printf '%s\n' "$removed"
}

apply_ip_limit_blocks() {
    local removed

    # IP limit is monitoring-only. Every push removes legacy KTO drop rules.
    command -v iptables >/dev/null 2>&1 || return 0
    removed="$(ip_limit_clear_all_drops)"
    rm -f "$KTO_IP_LIMIT_BLOCK_STATE" 2>/dev/null || true
    if (( removed > 0 )); then
        echo "push ${PUSH_BUILD}: legacy ip blocks removed=${removed}"
    fi
}

config_bool_value() {
    case "${1:-0}" in
        1|yes|true|on|enabled) echo 1 ;;
        *) echo 0 ;;
    esac
}

normalize_node_name_from_collector() {
    local value="${1:-}"
    value="${value//$'\r'/ }"
    value="${value//$'\n'/ }"
    value="$(printf '%s' "$value" | awk '{$1=$1; print}' 2>/dev/null || true)"
    [[ -n "$value" && ${#value} -le 120 ]] || return 1
    [[ "$value" != *\"* && "$value" != *\\* && "$value" != *'$'* && "$value" != *'`'* ]] || return 1
    printf '%s\n' "$value"
}

apply_collector_node_name_config() {
    local response="$1" desired changed=0
    command -v jq >/dev/null 2>&1 || return 0
    desired="$(printf '%s' "$response" | jq -r '.node_name // empty' 2>/dev/null || true)"
    [[ -n "$desired" ]] || return 0
    desired="$(normalize_node_name_from_collector "$desired" 2>/dev/null || true)"
    [[ -n "$desired" ]] || return 0
    [[ "$desired" != "$KTO_PUSH_NODE_NAME" ]] || return 0
    if [[ "$desired" != "$KTO_PUSH_NODE_NAME" ]]; then
        if set_push_config_value "KTO_PUSH_NODE_NAME" "$desired"; then
            changed=1
        else
            echo "push ${PUSH_BUILD}: node name config write failed" >&2
        fi
    fi
    if (( changed == 1 )); then
        echo "push ${PUSH_BUILD}: node name=${desired} (next run)"
    fi
}

apply_collector_ip_limit_config() {
    local response="$1" desired current
    command -v jq >/dev/null 2>&1 || return 0
    desired="$(printf '%s' "$response" | jq -r 'if has("ip_limit_enabled") then (if .ip_limit_enabled then "1" else "0" end) else "" end' 2>/dev/null || true)"
    [[ "$desired" == "0" || "$desired" == "1" ]] || return 0
    current="$(config_bool_value "$KTO_IP_LIMIT_ENABLED")"
    [[ "$current" != "$desired" ]] || return 0
    if set_push_config_value "KTO_IP_LIMIT_ENABLED" "$desired"; then
        echo "push ${PUSH_BUILD}: ip limit enabled=${desired} (next run)"
    else
        echo "push ${PUSH_BUILD}: ip limit config write failed" >&2
    fi
}

read_haproxy_scan_stats() {
    local socket="/run/haproxy/admin.sock"
    local raw raw_entries entries sni_raw sni_entries tables table table_raw

    scan_wrong_sni_total=0
    scan_wrong_sni_sources=0
    scan_wrong_sni_top='[]'
    scan_wrong_sni_names='[]'

    command -v socat >/dev/null 2>&1 || return 0
    command -v jq >/dev/null 2>&1 || return 0
    [[ -S "$socket" ]] || return 0

    tables="$(awk '
        $1 == "frontend" && ($2 == "vless_in" || $2 ~ /^vless_in_[0-9_]+$/) { print $2 }
    ' /etc/haproxy/haproxy.cfg 2>/dev/null | awk '!seen[$0]++' || true)"
    [[ -n "$tables" ]] || tables="vless_in"

    raw=""
    while read -r table; do
        [[ -n "$table" ]] || continue
        table_raw="$(printf 'show table %s\n' "$table" | socat -t 2 - UNIX-CONNECT:"$socket" 2>/dev/null || true)"
        [[ -n "$table_raw" ]] || continue
        raw+="${raw:+$'\n'}${table_raw}"
    done <<< "$tables"
    [[ -n "$raw" ]] || return 0

    raw_entries="$(awk '
        /key=/ {
            ip = ""
            gpc = 0
            rate = 0
            for (i = 1; i <= NF; i++) {
                if ($i ~ /^key=/) {
                    split($i, value, "=")
                    ip = value[2]
                } else if ($i ~ /^gpc0=/) {
                    split($i, value, "=")
                    gpc = value[2] + 0
                } else if ($i ~ /^conn_rate\([0-9]+\)=/) {
                    split($i, value, "=")
                    rate = value[2] + 0
                }
            }
            if (ip != "" && gpc > 0) {
                print ip, gpc, rate
            }
        }
    ' <<< "$raw" || true)"
    entries="$(awk '
        NF >= 3 {
            count[$1] += $2
            if ($3 > rate[$1]) rate[$1] = $3
        }
        END {
            for (ip in count) print ip, count[ip], rate[ip] + 0
        }
    ' <<< "$raw_entries" || true)"
    [[ -n "$entries" ]] || return 0

    scan_wrong_sni_total="$(awk '{sum += $2} END {print sum + 0}' <<< "$entries")"
    scan_wrong_sni_sources="$(awk 'END {print NR + 0}' <<< "$entries")"
    scan_wrong_sni_top="$(printf '%s\n' "$entries" \
        | sort -k2,2nr \
        | head -n 10 \
        | jq -R -s '[split("\n")[] | select(length > 0) | split(" ") | {ip: .[0], count: (.[1] | tonumber), rate: (.[2] | tonumber)}]' 2>/dev/null || echo '[]')"

    sni_raw="$(printf 'show table wrong_sni_names\n' | socat -t 2 - UNIX-CONNECT:"$socket" 2>/dev/null || true)"
    [[ -n "$sni_raw" ]] || return 0
    sni_entries="$(awk '
        /key=/ {
            sni = ""
            gpc = 0
            for (i = 1; i <= NF; i++) {
                if ($i ~ /^key=/) {
                    sub(/^key=/, "", $i)
                    sni = $i
                } else if ($i ~ /^gpc0=/) {
                    split($i, value, "=")
                    gpc = value[2] + 0
                }
            }
            if (sni != "" && gpc > 0) {
                print sni, gpc
            }
        }
    ' <<< "$sni_raw" || true)"
    [[ -n "$sni_entries" ]] || return 0
    scan_wrong_sni_names="$(printf '%s\n' "$sni_entries" \
        | sort -k2,2nr \
        | head -n 10 \
        | jq -R -s '[split("\n")[] | select(length > 0) | split(" ") | {sni: .[0], count: (.[1] | tonumber)}]' 2>/dev/null || echo '[]')"
}

ip_limit_enabled() {
    case "${KTO_IP_LIMIT_ENABLED}" in
        1|yes|true|on|enabled) return 0 ;;
        *) return 1 ;;
    esac
}

ip_limit_xray_logs_enabled() {
    case "${KTO_IP_LIMIT_XRAY_LOGS}" in
        1|yes|true|on|enabled) return 0 ;;
        *) return 1 ;;
    esac
}

ip_limit_user_from_line() {
    local line="$1" candidate
    local regex

    if [[ -n "$KTO_IP_LIMIT_USER_REGEX" && "$line" =~ $KTO_IP_LIMIT_USER_REGEX ]]; then
        [[ -n "${BASH_REMATCH[1]-}" ]] || return 1
        printf '%s\n' "${BASH_REMATCH[1]}"
        return 0
    fi

    for regex in \
        '"email"[[:space:]]*:[[:space:]]*"([^"]+)"' \
        'email:[[:space:]]*([^[:space:]]+)' \
        'user:[[:space:]]*([^[:space:]]+)' \
        'uuid:[[:space:]]*([0-9a-fA-F-]{32,36})' \
        'client:[[:space:]]*([^[:space:]]+)'; do
        if [[ "$line" =~ $regex ]]; then
            printf '%s\n' "${BASH_REMATCH[1]}"
            return 0
        fi
    done

    for regex in \
        '\[([^][]+)[[:space:]]*->[[:space:]]*[^][]+\]' \
        '\[([^][]+)[[:space:]]*>>[[:space:]]*[^][]+\]' \
        '\[([^][]+)[[:space:]]*<-[[:space:]]*[^][]+\]'; do
        if [[ "$line" =~ $regex ]]; then
            candidate="${BASH_REMATCH[1]}"
            candidate="${candidate#"${candidate%%[![:space:]]*}"}"
            candidate="${candidate%"${candidate##*[![:space:]]}"}"
            if [[ -n "$candidate" && "$candidate" != tcp:* && "$candidate" != udp:* ]]; then
                printf '%s\n' "$candidate"
                return 0
            fi
        fi
    done

    if [[ "$line" =~ ([A-Za-z0-9._%+-]+@[A-Za-z0-9._-]+) ]]; then
        printf '%s\n' "${BASH_REMATCH[1]}"
        return 0
    fi

    return 1
}

ip_limit_ip_from_line() {
    local line="$1"
    local regex

    if [[ -n "$KTO_IP_LIMIT_IP_REGEX" && "$line" =~ $KTO_IP_LIMIT_IP_REGEX ]]; then
        [[ -n "${BASH_REMATCH[1]-}" ]] || return 1
        printf '%s\n' "${BASH_REMATCH[1]}"
        return 0
    fi
    if [[ "$line" =~ from[[:space:]]+(tcp:|udp:)?(::ffff:)?([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}) ]]; then
        printf '%s\n' "${BASH_REMATCH[3]}"
        return 0
    fi
    if [[ "$line" =~ ([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}) ]]; then
        printf '%s\n' "${BASH_REMATCH[1]}"
        return 0
    fi

    return 1
}

ip_limit_seen_at_from_line() {
    local line="$1"
    local stamp

    if [[ "$line" =~ ^([0-9]{4})/([0-9]{2})/([0-9]{2})[[:space:]]+([0-9]{2}):([0-9]{2}):([0-9]{2}) ]]; then
        stamp="${BASH_REMATCH[1]}-${BASH_REMATCH[2]}-${BASH_REMATCH[3]} ${BASH_REMATCH[4]}:${BASH_REMATCH[5]}:${BASH_REMATCH[6]}"
        date -d "$stamp" +%s 2>/dev/null && return 0
    fi
    if [[ "$line" =~ ^([0-9]{4})-([0-9]{2})-([0-9]{2})[T[:space:]]([0-9]{2}):([0-9]{2}):([0-9]{2}) ]]; then
        stamp="${BASH_REMATCH[1]}-${BASH_REMATCH[2]}-${BASH_REMATCH[3]} ${BASH_REMATCH[4]}:${BASH_REMATCH[5]}:${BASH_REMATCH[6]}"
        date -d "$stamp" +%s 2>/dev/null && return 0
    fi
    return 1
}

read_ip_limit_source_lines() {
    local output_file="$1"
    local scan_sec="$KTO_IP_LIMIT_SCAN_SEC"
    local tail_lines="$KTO_IP_LIMIT_TAIL_LINES"

    if [[ -n "$KTO_IP_LIMIT_DOCKER_CONTAINER" ]] && command -v docker >/dev/null 2>&1; then
        docker logs --since "${scan_sec}s" "$KTO_IP_LIMIT_DOCKER_CONTAINER" 2>/dev/null | awk '{print "recent\t" $0}' >> "$output_file" || true
        if ip_limit_xray_logs_enabled; then
            docker exec "$KTO_IP_LIMIT_DOCKER_CONTAINER" sh -c '
                lines="$1"
                case "$lines" in
                    ""|*[!0-9]*) lines=500 ;;
                esac
                for path in \
                    /var/log/supervisor/xray.out.log \
                    /var/log/supervisor/xray.err.log \
                    /var/log/xray/access.log \
                    /usr/local/etc/xray/access.log; do
                    [ -r "$path" ] && tail -n "$lines" "$path"
                done
            ' sh "$tail_lines" 2>/dev/null | awk '{print "file\t" $0}' >> "$output_file" || true
        fi
    fi
    if [[ -n "$KTO_IP_LIMIT_LOG_FILE" && -r "$KTO_IP_LIMIT_LOG_FILE" ]]; then
        tail -n "$tail_lines" "$KTO_IP_LIMIT_LOG_FILE" 2>/dev/null | awk '{print "file\t" $0}' >> "$output_file" || true
    fi
}

read_ip_limit_events() {
    local lines_file events_file dedup_file source line user ip seen_at parsed_seen_at scan_sec cutoff max_events

    ip_limit_events='[]'
    ip_limit_enabled || return 0
    command -v jq >/dev/null 2>&1 || return 0

    lines_file="$(mktemp)"
    events_file="$(mktemp)"
    dedup_file="$(mktemp)"
    read_ip_limit_source_lines "$lines_file"
    case "$KTO_IP_LIMIT_SCAN_SEC" in
        ""|*[!0-9]*) scan_sec=120 ;;
        *) scan_sec="$KTO_IP_LIMIT_SCAN_SEC" ;;
    esac
    case "$KTO_IP_LIMIT_MAX_EVENTS" in
        ""|*[!0-9]*) max_events=5000 ;;
        *) max_events="$KTO_IP_LIMIT_MAX_EVENTS" ;;
    esac
    if (( max_events < 100 )); then
        max_events=100
    fi
    cutoff=$(( updated_at - scan_sec - 5 ))

    while IFS=$'\t' read -r source line; do
        if [[ "$source" != "recent" && "$source" != "file" ]]; then
            line="${source}${line:+ ${line}}"
            source="recent"
        fi
        [[ -n "$line" ]] || continue
        user="$(ip_limit_user_from_line "$line" || true)"
        [[ -n "$user" ]] || continue
        ip="$(ip_limit_ip_from_line "$line" || true)"
        validate_ipv4 "$ip" || continue
        seen_at="$updated_at"
        parsed_seen_at="$(ip_limit_seen_at_from_line "$line" || true)"
        if [[ -n "$parsed_seen_at" ]]; then
            seen_at="$parsed_seen_at"
        elif [[ "$source" == "file" ]]; then
            continue
        fi
        (( seen_at >= cutoff && seen_at <= updated_at + 300 )) || continue
        printf '%s\t%s\t%s\t%s\n' "$user" "$ip" "$KTO_PUSH_NODE_NAME" "$seen_at" >> "$events_file"
    done < "$lines_file"

    if [[ -s "$events_file" ]]; then
        awk -F '\t' 'NF >= 4 {
            key = $1 SUBSEP $2 SUBSEP $3
            user[key] = $1
            ip[key] = $2
            node[key] = $3
            seen[key] = $4
        }
        END {
            for (key in seen) {
                print user[key] "\t" ip[key] "\t" node[key] "\t" seen[key]
            }
        }' "$events_file" | sort -t "$(printf '\t')" -k4,4n | tail -n "$max_events" > "$dedup_file"
        ip_limit_events="$(jq -R -s '
            [split("\n")[] | select(length > 0) | split("\t") |
                {user: .[0], ip: .[1], node: .[2], seen_at: (.[3] | tonumber)}
            ]
        ' "$dedup_file" 2>/dev/null || echo '[]')"
    fi
    ip_limit_events_count="$(printf '%s' "$ip_limit_events" | jq -r 'length' 2>/dev/null || echo 0)"

    rm -f "$lines_file" "$events_file" "$dedup_file"
}

read -r ram_used ram_total ram_percent < <(memory_stats)
ram_used="$(int_or_zero "$ram_used")"
ram_total="$(int_or_zero "$ram_total")"
ram_percent="$(int_or_zero "$ram_percent")"
uptime_sec="$(int_or_zero "$(system_uptime_seconds)")"
cpu_sample_percent="$(number_or_zero "$(cpu_usage_percent)")"
cpu_load_percent_value="$(number_or_zero "$(cpu_load_percent)")"
cpu_percent="$(awk -v sample="$cpu_sample_percent" -v load_value="$cpu_load_percent_value" 'BEGIN {
    value = sample > load_value ? sample : load_value
    if (value < 0) value = 0
    printf "%.1f\n", value
}')"
if (( ram_total > 0 )); then
    metrics_ok=true
fi
read_haproxy_scan_stats
read_haproxy_allowed_sni
read_haproxy_backend_target
read_haproxy_routes
read_haproxy_traffic_counters
load_haproxy_apply_result
read_haproxy_bandwidth_limits
load_haproxy_bandwidth_apply_result
read_remna_diagnostics
read_ip_limit_events
read_update_result

if ! command -v jq >/dev/null 2>&1; then
    error="jq не установлен"
elif ! command -v vnstat >/dev/null 2>&1; then
    error="vnstat не установлен"
else
    ensure_vnstat_interfaces
    traffic_stats_file="$(mktemp)"
    interface_count=0
    while IFS=$'\t' read -r traffic_iface traffic_ip; do
        [[ -n "$traffic_iface" ]] || continue
        vnstat_entry_json "$traffic_iface" "$traffic_ip" >> "$traffic_stats_file"
        interface_count=$(( interface_count + 1 ))
        (( interface_count < 64 )) || break
    done < <(list_public_ipv4_interfaces)
    ip_stats="$(jq -s '.[0:64]' "$traffic_stats_file" 2>/dev/null || echo '[]')"
    rm -f "$traffic_stats_file"
    ip_stats="$(apply_haproxy_traffic_counters "$ip_stats")"

    successful_interfaces="$(printf '%s' "$ip_stats" | jq -r '[.[] | select((.error // "") == "")] | length' 2>/dev/null || echo 0)"
    successful_interfaces="$(int_or_zero "$successful_interfaces")"
    if (( successful_interfaces == 0 )); then
        first_traffic_error="$(printf '%s' "$ip_stats" | jq -r '.[0].error // "vnstat не вернул данные"' 2>/dev/null || echo 'vnstat не вернул данные')"
        error="${first_traffic_error}"
    else
        stats="$(printf '%s' "$ip_stats" | jq -r '
            [.[] | select((.error // "") == "")] as $ok |
            [
                ($ok | map(.day_rx // 0) | add // 0),
                ($ok | map(.day_tx // 0) | add // 0),
                ($ok | map(.yesterday_rx // 0) | add // 0),
                ($ok | map(.yesterday_tx // 0) | add // 0),
                ($ok | map(.month_rx // 0) | add // 0),
                ($ok | map(.month_tx // 0) | add // 0)
            ] | @tsv
        ' 2>/dev/null || true)"
        if [[ -z "$stats" ]]; then
            error="jq не смог собрать общую статистику vnstat"
        else
            read -r day_rx day_tx yesterday_rx yesterday_tx month_rx month_tx <<< "$stats"
            day_rx="$(int_or_zero "$day_rx")"
            day_tx="$(int_or_zero "$day_tx")"
            yesterday_rx="$(int_or_zero "$yesterday_rx")"
            yesterday_tx="$(int_or_zero "$yesterday_tx")"
            month_rx="$(int_or_zero "$month_rx")"
            month_tx="$(int_or_zero "$month_tx")"
        fi
    fi
fi

day_total=$(( day_rx + day_tx ))
yesterday_total=$(( yesterday_rx + yesterday_tx ))
month_total=$(( month_rx + month_tx ))

if ! payload="$(jq -n \
    --arg id "$KTO_PUSH_NODE_ID" \
    --arg name "$KTO_PUSH_NODE_NAME" \
    --arg node_uuid "$KTO_PUSH_NODE_UUID" \
    --arg node_kind "$KTO_PUSH_NODE_KIND" \
    --arg push_build "$PUSH_BUILD" \
    --arg iface "$KTO_PUSH_IFACE" \
    --arg hostname "$hostname_value" \
    --arg error "$error" \
    --argjson ip_stats "$ip_stats" \
    --argjson day_rx "$day_rx" \
    --argjson day_tx "$day_tx" \
    --argjson day_total "$day_total" \
    --argjson yesterday_rx "$yesterday_rx" \
    --argjson yesterday_tx "$yesterday_tx" \
    --argjson yesterday_total "$yesterday_total" \
    --argjson month_rx "$month_rx" \
    --argjson month_tx "$month_tx" \
    --argjson month_total "$month_total" \
    --argjson ram_used "$ram_used" \
    --argjson ram_total "$ram_total" \
    --argjson ram_percent "$ram_percent" \
    --argjson cpu_percent "$cpu_percent" \
    --argjson uptime_sec "$uptime_sec" \
    --argjson metrics_ok "$metrics_ok" \
    --argjson push_interval_sec "$(int_or_zero "$KTO_PUSH_INTERVAL")" \
    --argjson scan_wrong_sni_total "$scan_wrong_sni_total" \
    --argjson scan_wrong_sni_sources "$scan_wrong_sni_sources" \
    --argjson scan_wrong_sni_top "$scan_wrong_sni_top" \
    --argjson scan_wrong_sni_names "$scan_wrong_sni_names" \
    --argjson haproxy_allowed_sni "$haproxy_allowed_sni" \
    --arg haproxy_backend_target "$haproxy_backend_target" \
    --argjson haproxy_routes "$haproxy_routes" \
    --argjson haproxy_routes_supported "$haproxy_routes_supported" \
    --argjson haproxy_routes_managed "$haproxy_routes_managed" \
    --argjson haproxy_apply_result "$haproxy_apply_result" \
    --argjson haproxy_bandwidth_limits "$haproxy_bandwidth_limits" \
    --argjson haproxy_bandwidth_supported "$haproxy_bandwidth_supported" \
    --argjson haproxy_bandwidth_apply_result "$haproxy_bandwidth_apply_result" \
    --arg remna_status "$remna_status" \
    --argjson remna_restarts "$remna_restarts" \
    --argjson remna_error_count "$remna_error_count" \
    --arg remna_last_error "$remna_last_error" \
    --arg remna_compose_dir "$remna_compose_dir" \
    --argjson ip_limit_events "$ip_limit_events" \
    --argjson update_result "$update_result" \
    --argjson updated_at "$updated_at" \
    '{
        id: $id,
        name: $name,
        node_uuid: $node_uuid,
        node_kind: $node_kind,
        push_build: $push_build,
        iface: $iface,
        hostname: $hostname,
        ip_stats: $ip_stats,
        day_rx: $day_rx,
        day_tx: $day_tx,
        day_total: $day_total,
        yesterday_rx: $yesterday_rx,
        yesterday_tx: $yesterday_tx,
        yesterday_total: $yesterday_total,
        month_rx: $month_rx,
        month_tx: $month_tx,
        month_total: $month_total,
        ram_used: $ram_used,
        ram_total: $ram_total,
        ram_percent: $ram_percent,
        cpu_percent: $cpu_percent,
        uptime_sec: $uptime_sec,
        metrics_ok: $metrics_ok,
        push_interval_sec: $push_interval_sec,
        scan_wrong_sni_total: $scan_wrong_sni_total,
        scan_wrong_sni_sources: $scan_wrong_sni_sources,
        scan_wrong_sni_top: $scan_wrong_sni_top,
        scan_wrong_sni_names: $scan_wrong_sni_names,
        haproxy_allowed_sni: $haproxy_allowed_sni,
        haproxy_backend_target: $haproxy_backend_target,
        haproxy_routes: $haproxy_routes,
        haproxy_routes_supported: $haproxy_routes_supported,
        haproxy_routes_managed: $haproxy_routes_managed,
        haproxy_apply_result: $haproxy_apply_result,
        haproxy_bandwidth_limits: $haproxy_bandwidth_limits,
        haproxy_bandwidth_supported: $haproxy_bandwidth_supported,
        haproxy_bandwidth_apply_result: $haproxy_bandwidth_apply_result,
        remna: {
            status: $remna_status,
            restarts: $remna_restarts,
            error_count: $remna_error_count,
            last_error: $remna_last_error,
            compose_dir: $remna_compose_dir
        },
        ip_limit_events: $ip_limit_events,
        update_result: $update_result,
        error: $error,
        updated_at: $updated_at
    }' 2>&1)"; then
    echo "push ${PUSH_BUILD}: jq payload failed: ${payload}" >&2
    exit 1
fi

curl_errors="$(mktemp)"
response_headers="$(mktemp)"
request_timestamp="$(date +%s)"
request_nonce=""
request_signature=""
request_signed=0
curl_headers=(-H "Content-Type: application/json")
if command -v openssl >/dev/null 2>&1 && command -v sha256sum >/dev/null 2>&1; then
    request_nonce="$(tr -d '-' < /proc/sys/kernel/random/uuid 2>/dev/null || true)"
    if [[ "$request_nonce" =~ ^[0-9a-fA-F]{16,64}$ ]]; then
        payload_hash="$(printf '%s' "$payload" | sha256_text)"
        request_signature="$(printf 'kto-v2\n%s\n%s\n%s' "$request_timestamp" "$request_nonce" "$payload_hash" | hmac_sha256_text "$KTO_PUSH_SECRET" || true)"
        if [[ "$request_signature" =~ ^[0-9a-f]{64}$ ]]; then
            request_signed=1
            curl_headers+=(
                -H "X-KTO-Timestamp: ${request_timestamp}"
                -H "X-KTO-Nonce: ${request_nonce}"
                -H "X-KTO-Signature: ${request_signature}"
            )
        fi
    fi
fi
if (( request_signed == 0 )) && [[ "$KTO_PUSH_REQUIRE_SIGNED_RESPONSE" == "1" ]]; then
    echo "push ${PUSH_BUILD}: signed transport unavailable" >&2
    rm -f "$curl_errors" "$response_headers"
    exit 1
fi
if [[ "$KTO_PUSH_REQUIRE_SIGNED_RESPONSE" != "1" ]]; then
    curl_headers+=(-H "Authorization: Bearer ${KTO_PUSH_SECRET}")
fi

if response="$(curl -4 -fsS --connect-timeout 8 --max-time 20 \
    -X POST "$collector_url" \
    -D "$response_headers" \
    "${curl_headers[@]}" \
    --data-binary "$payload" 2>"$curl_errors")"; then
    :
else
    rc=$?
    echo "push ${PUSH_BUILD}: curl failed rc=${rc}: $(tr '\n' ' ' < "$curl_errors")" >&2
    rm -f "$curl_errors" "$response_headers"
    exit "$rc"
fi
rm -f "$curl_errors"

response_signature="$(response_header_value "$response_headers" X-KTO-Response-Signature)"
response_nonce="$(response_header_value "$response_headers" X-KTO-Nonce)"
if [[ -n "$response_signature" ]]; then
    response_hash="$(printf '%s' "$response" | sha256_text)"
    expected_response_signature="$(printf 'kto-v2\n%s\n%s' "$request_nonce" "$response_hash" | hmac_sha256_text "$KTO_PUSH_SECRET" || true)"
    if (( request_signed == 0 )) || [[ "$response_nonce" != "$request_nonce" ]] || [[ ! "$response_signature" =~ ^[0-9a-fA-F]{64}$ ]] || [[ "${response_signature,,}" != "$expected_response_signature" ]]; then
        echo "push ${PUSH_BUILD}: collector response signature is invalid" >&2
        rm -f "$response_headers"
        exit 1
    fi
    if [[ "$KTO_PUSH_REQUIRE_SIGNED_RESPONSE" != "1" ]]; then
        if set_push_config_value KTO_PUSH_REQUIRE_SIGNED_RESPONSE 1; then
            KTO_PUSH_REQUIRE_SIGNED_RESPONSE=1
        else
            echo "push ${PUSH_BUILD}: signed response verified, but pinning failed" >&2
        fi
    fi
elif [[ "$KTO_PUSH_REQUIRE_SIGNED_RESPONSE" == "1" ]]; then
    echo "push ${PUSH_BUILD}: collector returned an unsigned response" >&2
    rm -f "$response_headers"
    exit 1
fi
rm -f "$response_headers"

if printf '%s' "$response" | jq -e '.ok == true' >/dev/null 2>&1; then
    ip_limit_extra=""
    if ip_limit_enabled; then
        ip_limit_extra=" ip_events=${ip_limit_events_count}"
    fi
    apply_collector_ssh_ips "$response"
    apply_collector_ssh_firewall_mode "$response"
    if collector_has_haproxy_routes "$response"; then
        apply_collector_haproxy_routes "$response"
    else
        apply_collector_haproxy_config "$response"
    fi
    apply_collector_haproxy_bandwidth_limits "$response"
    apply_collector_node_name_config "$response"
    apply_collector_ip_limit_config "$response"
    apply_collector_push_interval "$response"
    apply_ip_limit_blocks
    apply_collector_update_task "$response"
    echo "push ${PUSH_BUILD}: ok node=${KTO_PUSH_NODE_NAME} ram=${ram_percent}% cpu=${cpu_percent}% uptime=${uptime_sec}s${ip_limit_extra}"
else
    echo "push ${PUSH_BUILD}: bad response: ${response}" >&2
    exit 1
fi
