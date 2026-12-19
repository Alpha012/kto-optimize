# Changelog

Версия скрипта закреплена на `1.4.8.8`; изменения отслеживаются по номеру сборки (`SCRIPT_BUILD`).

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
