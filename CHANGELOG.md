# Changelog

Версия скрипта закреплена на `1.4.8.8`; изменения отслеживаются по номеру сборки (`SCRIPT_BUILD`).

## `v371` (2026-12-21)
- **Автовосстанавливающий watchdog `kto-selfheal` (`scripts/kto-selfheal.py`, `opt_selfheal`, CLI `selfheal` / `selfheal-status` / `selfheal-run`):**
  - Лёгкий демон на чистом Python 3 stdlib, запускается каждые 2 минуты через `kto-selfheal.timer` с `flock`-защитой от перекрытий, grace-периодом (`60s`) после старта контейнеров и жёстким anti-flap лимитом (не более `2` рестартов одного сервиса за `15` минут, после чего рестарты блокируются и уходит `CRITICAL`-алерт).
  - **7 безопасных автопроверок и фиксов:**
    1. Дрейф системного времени (`chronyc tracking`, порог `>=10s`) → `chronyc burst 4/4` + `chronyc makestep` (и автозапуск `chrony.service`).
    2. Зависшие/остановленные контейнеры `remnanode` (`rw-core`, TCP `:NODE_PORT`, `:443` TCP/UDP или порт `rw-core` — корректно работает на Hysteria2-only нодах без Caddy) и `caddy-selfsteal` → перезапуск после 2 подряд провалов (или сразу при остановке) + немедленный возврат `rw-core nice -5`.
    3. Сетевые и защитные таблицы/юниты: восстановление `nft inet kto_lo_notrack` и `inet kto_antiscanner`, перезапуск `kto-torrent-guard.service`, возврат `qdisc fq` при сбросе в `fq_codel`/`pfifo_fast` (с сохранением активного `htb`-шейпера), удержание `nice -5` для `rw-core` и `haproxy`.
    4. Защита от переполнения диска `/` (`>=85%`): безопасная очистка (`journalctl --vacuum-size=128M`, `apt-get clean`, обрезка логов `>64 MB` с сохранением хвоста, `docker builder prune -af`), без удаления контейнеров/томов/`systemd-private-*`; при `>=90%` — `CRITICAL`-алерт.
    5. Снятие зависших процессов `update-antiscanner.sh` (`>15` мин) и перезапуск `antiscanner-update.service`.
    6. Защита HAProxy (как на `whitelist`-мостах, так и на `node` с активным `haproxy.service`): проверка активности и `bind`-портов, валидация `haproxy -c`, откат через `kto-haproxy-guard repair` при битом конфиге, а также автообнаружение дрейфа `KTO_RAW_OUT` (`kto-haproxy-fastpath.sh apply`, если в `NOTRACK` отсутствует актуальный backend IPv4 из `haproxy.cfg`).
    7. Контроль заполнения `nf_conntrack` (`>=85%` → безопасный live-подъём до RAM-потолка и алерт) и упавших `systemd`-юнитов (автомаскировка `fwupd-refresh.{timer,service}` при замаскированном `fwupd.service`, однократный перезапуск упавших `kto-*` oneshot-юнитов, алерт по остальным).
  - Опциональные Telegram-алерты (`TG_BOT_TOKEN` + `TG_CHAT_ID` в `/etc/kto-selfheal.conf`, с per-issue cooldown `30` мин) и ротация `/var/log/kto-selfheal.log` в `/etc/logrotate.d/kto`.
  - Железные инварианты безопасности: никогда не трогает SSH-конфиг/порт/ключи, никогда не перезагружает сервер и не удаляет пользовательские конфиги/тома.
- **Улучшения `opt_disable_bloat`:** добавлена маскировка `fwupd-refresh.timer` и `fwupd-refresh.service` рядом с `fwupd.service`, чтобы исключить `failed`-состояние таймера на Ubuntu.
- Добавлены юнит- и Bash-тесты (`tests/test_v371_selfheal.py`).

## `v370` (2026-12-20)
- **Сетевой low-latency тюнинг и NIC по умолчанию (`opt_network_limits` + `opt_nic_tune`):**
  - В базовый `sysctl` добавлены `kernel.sched_autogroup_enabled = 0`, `net.ipv4.tcp_autocorking = 0`, `net.ipv4.tcp_notsent_lowat = 32768`, `net.ipv4.udp_rmem_min = 65536`, `net.ipv4.udp_wmem_min = 65536`, а также RAM-масштабирование `netdev_budget` (`1200` / `16000` на `>=3 GB`) и `tcp_limit_output_bytes` (`1048576` на `>=3 GB`).
  - Для `node` с профилями `Hysteria2` (`hysteria2` / `reality_hysteria2`) буферы по умолчанию `rmem_default` / `wmem_default` автоматически поднимаются до `4 MB` (`>=4 GB RAM`) или `8 MB` (`>=8 GB RAM`).
  - В `configure_conntrack_capacity` добавлен `net.netfilter.nf_conntrack_tcp_be_liberal = 1` (убирает ложные сбросы TCP при асимметричных/мобильных путях).
  - В `opt_nic_tune` увеличены лимиты `fq` (`131072/4096/32768/2047` на `>=3 GB`, `flow_limit 8192` под Hysteria2, per-queue `mq` `65536/4096/16384/1023`), добавлены авто-NAPI batching для `r8169` с малым RX ring (`<=512`: `napi_defer_hard_irqs=1`, `gro_flush_timeout=10000`), отключение глубоких C-states (`latency>=100us`) на физических серверах (`systemd-detect-virt == none`, `>=4` CPU) и loopback `CT --notrack` (`table inet kto_lo_notrack` в `/etc/nftables.d/kto-lo-notrack.nft`).
- **Приоритет критичных сервисов (`opt_service_priority`, CLI `service-priority`):**
  - На `node` устанавливаются `kto-remna-priority.sh`, `.service` и `.timer` (раз в 5 минут), удерживающие `rw-core` на `nice -5` после любых hot-reload панели (с пропуском временных `/tmp/*`-процессов).
  - На `whitelist` добавлен `Nice=-5` в systemd drop-in HAProxy (`99-kto-capacity.conf`) и live `renice -5` в `opt_service_priority`.
- **Безопасность, Caddy и хранилище:**
  - В `opt_firewall` и `system_check_firewall` порт `NODE_PORT` (`1488/tcp`) по умолчанию закрывается на `PANEL_IP` (`comment 'kto-panel'`) с автоудалением старого world-open правила `1488/tcp` (отключается через `KTO_NODE_PORT_OPEN_ANY=1`).
  - `harden_selfsteal_caddy` обновлён до `v2` (`read_header 3s`, `idle 5s`, `max_header_size 64KB`) с автоматической миграцией существующих `v1`-конфигов без дублирования `timeouts {`.
  - В `opt_storage_guard` добавлены `opt_noatime_root` (live `remount,noatime /` + идемпотентное обновление `/etc/fstab` с бэкапом) и `opt_disable_bloat` (безопасное отключение/маскировка `ModemManager`, `udisks2`, `packagekit`, `fwupd`, `apport`, а также `multipathd`/`mdmonitor*` только при отсутствии активных multipath/mdraid, плюс `systemctl reset-failed`).
  - В `antiscanner-update.service` добавлены `Restart=on-failure`, `RestartSec=30s`, `StartLimitIntervalSec=300`, `StartLimitBurst=3`.
  - Синхронизирован `scripts/kto-stats-push.sh` (`optimize_apply_system`) с low-latency `sysctl`-настройками `v370` и добавлено 10 регрессионных тестов (`tests/test_v370_optimize.py`, всего 528 тестов).

## `v369` (2026-12-17)
- **Оптимизация флота в `kto.sh`:**
  - Расширенный `sysctl`-профиль (`fs.nr_open`, `fs.inotify.*`, `netdev_budget`, `netdev_budget_usecs`, `dev_weight`, `tcp_notsent_lowat`, `tcp_orphan_retries`, `tcp_retries2`, `tcp_syn*_retries`, `tcp_rfc1337`, RAM-масштабируемые `tcp_max_orphans` и `rps_sock_flow_entries`, `modprobe sch_fq`) + UDP conntrack таймауты (`30` / `120`).
  - Новый блок `opt_nic_tune` (`kto-nic-tune.service`, CLI `nic-tune`): `txqueuelen 4096`, IRQ-aware RPS/RFS (включая `>32` ядер), `mq` + per-queue `fq` (hex-индексация `>=10` очередей), `ethtool -G` ring buffers и защита активного `htb`-шейпера.
  - AntiScanner переведён на `O(1)` `nftables` interval sets (`kto-antiscanner-nft.service`, `KTO_ANTISCANNER_BACKEND=auto|nft|ufw`) с очисткой legacy UFW-правил (включая hex-комментарии) и откатом на UFW.
  - Исходящий блок SMTP (`25, 465, 587, 2525` TCP/UDP) + `ufw logging off` в `opt_firewall`.
  - Резервный `/swapfile` (`opt_swapfile_fallback`) при недоступности ZRAM.
  - Авто-харденинг SelfSteal Caddy в `opt_storage_guard` (отключение `encode gzip`, защита от дублирования `timeouts {`).
  - Stateless `CT --notrack` fastpath для `whitelist` HAProxy (`opt_haproxy_fastpath`, чанкинг `<=15` портов, автоотключение при `mobile443`) + `After=network-online.target`, `Restart=on-failure` и `ip_nonlocal_bind = 1` в drop-in HAProxy.
  - `chrony`, `cpufrequtils` + прямой `performance` governor распространены на `whitelist`; добавлена ротация `antiscanner_update.log` и уборка старых оверрайдов.
- **Исправления багов и аудит:**
  - Синхронизирован `scripts/kto-stats-push.sh` (`optimize_check_json` / `optimize_apply_system`): убран устаревший `vm.swappiness = 1` и жёсткие 1 MB буферы, добавлено RAM-масштабирование, `flock`, `DPkg::Lock::Timeout=600` и таймауты `curl`.
  - Защищены `systemd-private-*` / `ssh-*` в `emergency_storage_cleanup`.
  - Исправлены `recommended_gomemlimit` (добавлен порог `768MiB` для 1 GB VPS) и multi-service парсер `configure_remna_gomemlimit` с валидацией `docker compose config`.
  - Сериализация `opt_firewall` и `sysctl` через `flock` без дедлока; пропуск лишних пересборок `initramfs`/`grub` в `select_xanmod_grub_entry`; Bash 4.x safety и `DPkg::Lock::Timeout=600` во всех скриптах; исправлены `system_check_join`, `speedtest_live_status`, `write_root_file_mode`, `kto-haproxy-bandwidth.sh`.
  - Добавлено 18 регрессионных тестов (`tests/test_v369_optimize.py`, всего 518 тестов).

## `v368` (2026-12-01)
- Менеджер статических `/32` дополнительных IPv4 (`kto-additional-ips.sh`), игнорирование `warp*`, защита от коллизий таблиц маршрутизации.

## `v367` (2026-12-01)
- Автоматическая установка Torrent Guard v3 (`kernel` / `enforce`) на `node`, автонастройка `GOMEMLIMIT`, ZRAM до `16 GiB`, Python-fallback для ротации логов Docker.

## `v366` (2026-12-01)
- Исправлен парсер `saved_entry` в GRUB для Ubuntu 24.04 (`$menuentry_id_option`).

## `v365` (2026-12-01)
- Очистка зависших `sshd`-процессов и сброс `failed` состояния `ssh.socket` при миграции SSH.

## `v364` (2026-12-01)
- Единый режим key-only SSH (ed25519) для всех интерактивных пользователей.

## `v362` – `v363` (2026-11-30)
- Команда `/payments` в Telegram-боте с таблицей биллинга, интерактивным управлением серверами и живой конвертацией курсов (USD/RUB).

## `v361` (2026-11-30)
- Исправлено залипание TTY `-echo` после выхода из меню `kto` или по `Ctrl+C`.

## `v360` (2026-11-29)
- Установщик Remnawave Bypass Node в меню стека ноды (`scripts/kto-bypass-node.sh`).

## `v358` – `v359` (2026-11-29)
- Мониторинг прокси Remnawave, алерты в Telegram и команда `/stats_proxy` с SLA-таблицей.

## `v355` – `v357` (2026-11-28 – 2026-11-29)
- Мастер восстановления root-доступа (`kto-return-root.py`) и мастер смены SSH-порта / key-only (`kto-ssh-port-key.py`).

## `v353` – `v354` (2026-11-27)
- Переработан **Torrent Guard v3** (zero-RAM kernel `nftables` + опциональный `nDPId`); исправлены 6 багов оптимизации (безопасная очистка `/tmp`, RAM-буферы, идемпотентные reload).

## `v350` – `v352` (2026-11-27)
- Закреплена версия `1.4.8.8`, рефакторинг ветвистых меню с мгновенной навигацией с клавиатуры, фиксы `IP.Check.Place` и очистка кода.
