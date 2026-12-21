<div align="center">

# `kto-optimize`

**Единый production-инструмент оптимизации, развёртывания и эксплуатации VPN-инфраструктуры на Ubuntu / Debian**

Ноды Remnawave (`Reality` / `Hysteria2`) · Whitelist-мосты HAProxy · Nginx WS+TLS · AntiScanner `nftables` `O(1)` · Torrent Guard v3 · Telegram-мониторинг

<p>
  <a href="https://github.com/Alpha012/kto-optimize/actions/workflows/ci.yml">
    <img src="https://github.com/Alpha012/kto-optimize/actions/workflows/ci.yml/badge.svg" alt="CI Checks">
  </a>
  <a href="https://github.com/Alpha012/kto-optimize/actions/workflows/torrent-guard.yml">
    <img src="https://github.com/Alpha012/kto-optimize/actions/workflows/torrent-guard.yml/badge.svg" alt="Torrent Guard">
  </a>
  <img src="https://img.shields.io/badge/version-1.4.8.8-7c3aed?style=flat" alt="Version 1.4.8.8">
  <img src="https://img.shields.io/badge/build-v371-10b981?style=flat" alt="Build v371">
  <img src="https://img.shields.io/badge/OS-Ubuntu%20%7C%20Debian-E95420?style=flat&logo=ubuntu&logoColor=white" alt="Ubuntu / Debian">
  <img src="https://img.shields.io/badge/runtime-Bash%204%2B%20%7C%20Python%203-3776AB?style=flat&logo=gnubash&logoColor=white" alt="Bash + Python 3">
  <img src="https://img.shields.io/badge/tests-540%20passing-22c55e?style=flat" alt="540 unit tests">
</p>

<p>
  <a href="#-быстрый-старт">Быстрый старт</a> •
  <a href="#-режимы-работы">Режимы работы</a> •
  <a href="#-полная-оптимизация-v371">Оптимизация</a> •
  <a href="#-стек-мосты-и-диагностика">Стек и модули</a> •
  <a href="#-справочник-cli">CLI-команды</a> •
  <a href="#-архитектура">Архитектура</a> •
  <a href="#-документация">Документация</a> •
  <a href="#-тестирование">Тесты</a>
</p>

</div>

---

## ⚡ Быстрый старт

### Запуск интерактивного меню одной командой

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Alpha012/kto-optimize/main/kto.sh)
```

> [!TIP]
> Поддерживается также обратно совместимая точка входа `tune.sh` (скачивает `kto.sh`, проверяет размер, shebang и `bash -n` перед запуском).

### Неинтерактивный запуск конкретных команд

```bash
# Полная оптимизация сервера
bash <(curl -fsSL https://raw.githubusercontent.com/Alpha012/kto-optimize/main/kto.sh) optimize

# Аудит системы с точечным доприменением недостающих блоков
bash <(curl -fsSL https://raw.githubusercontent.com/Alpha012/kto-optimize/main/kto.sh) check

# Панель состояния (BBR+FQ, RAM/ZRAM, UFW, AntiScanner, Docker/Remnawave, SSL, ядро)
bash <(curl -fsSL https://raw.githubusercontent.com/Alpha012/kto-optimize/main/kto.sh) status
```

### Локальный запуск из репозитория

```bash
git clone https://github.com/Alpha012/kto-optimize.git
cd kto-optimize
sudo bash kto.sh
```

> [!IMPORTANT]
> **Безопасность доступа и облаков:**
> - В режиме **`node`** и на инстансах **Google Cloud** скрипт **не меняет** SSH-порт, ключи, Fail2ban и правила UFW по умолчанию.
> - На **Google Cloud** автоматически блокируется замена ядра на XanMod, изменения GRUB, подмена DNS и отключение IPv6 — см. [`docs/gcloud-optimization.md`](docs/gcloud-optimization.md).
> - Оптимизации спроектированы так, чтобы применяться идемпотентно и не обрывать живые соединения.

---

## 🧭 Режимы работы

При первом запуске `kto.sh` выбирается роль машины (сохраняется в конфиге и меняется через `kto.sh mode`):

| Режим | Назначение | Профили / Ключевые модули | Политика SSH и Firewall |
|---|---|---|---|
| **`node`** | Выходная VPN-нода | `Reality`, `Hysteria2`, `Reality + Hysteria2` · Remnawave Node · SelfSteal Caddy · SSL (`acme.sh`) · VPS-WARP · Egress IP · Bypass Node · Torrent Guard v3 · HAProxy (для `Reality`) · Nginx WS+TLS | SSH и статус UFW **сохраняются без изменений**; если UFW активен — добавляются нужные порты, блок SMTP и `ufw logging off` |
| **`whitelist`** | Входной / промежуточный мост | HAProxy (SNI-роутинг, пулы, DNS-бэкенды, per-IP шейпер, `kto-haproxy-guard`, stateless `NOTRACK` fastpath) · режим «Только LTE» (`mobile443`) · Nginx WS+TLS · Доп. IPv4 + `btop` · IPv6 disable | Управляемый SSH (рандомный порт `20000–29999`, key-only) + Fail2ban allowlist + `kto-ssh-firewall-guard` |
| **`panel`** | Сервер панели и мониторинга | `kto-stats-collector` (HTTP API + Telegram-бот, алерты, мониторинг прокси, биллинг `/payments`) · диагностика сети · SSH/система | Управляемый SSH (кроме GCloud) + Fail2ban + сервисы панели |

Навигация в меню работает мгновенно с клавиатуры (`↑/↓`, цифры, `Enter`, `Esc`) с корректным восстановлением состояния TTY при выходе или `Ctrl+C`.

---

## 🏗️ Архитектура

```mermaid
flowchart LR
    Client["Клиенты (VLESS / Hysteria2)"] --> Bridge["Whitelist-мост (HAProxy)"]
    Bridge -->|"SNI routing · NOTRACK fastpath · HTB shaper"| Node["Выходная нода (Remnawave)"]
    Client -.->|"Прямое подключение"| Node

    subgraph BridgeStack["Режим whitelist"]
        Bridge
        M443["mobile443 (Только LTE)"]
        HGuard["kto-haproxy-guard"]
        ExtraIP["Доп. IPv4 (/32 policy routing)"]
    end

    subgraph NodeStack["Режим node"]
        Node
        Caddy["SelfSteal Caddy (timeouts, no-gzip)"]
        TG["Torrent Guard v3 (nftables + nDPI)"]
        WARP["VPS-WARP"]
        Opt["XanMod · BBR+FQ · NIC RPS/RFS · nft AntiScanner"]
    end

    Node -->|"kto-stats-push"| Panel["Панель (kto-stats-collector)"]
    Bridge -->|"kto-stats-push"| Panel
    Panel <-->|"Команды и алерты"| TGBot["Telegram Bot"]
```

---

## 🚀 Полная оптимизация (`v371`)

Команда `kto.sh optimize` выполняет параллельный конвейер оптимизации с проверками безопасности и прогресс-баром:

### 1. Ядро и загрузчик
- **XanMod `x64v3`** на Ubuntu `amd64` с обязательными проверками: поддержка `x86-64-v3` (`avx2`, `bmi2`, `fma` и др.), отсутствие Secure Boot, минимум `300 MB` в `/boot` и `1500 MB` на `/`, проверка публикации релиза и подписи GPG-ключа.
- Идемпотентный выбор `GRUB_DEFAULT=saved` с парсингом и `--id`, и `$menuentry_id_option` (Ubuntu 24.04) — без лишних пересборок `initramfs` и `update-grub`, если ядро уже выбрано.
- На **Google Cloud** ядро и загрузчик провайдера не затрагиваются.

### 2. Сеть, TCP/UDP стек и NIC (`opt_network_limits` + `opt_nic_tune` + `opt_service_priority`)
- **BBR + `sch_fq`** с явной загрузкой `modprobe sch_fq` и `tcp_bbr`, сериализацией `sysctl` через `flock`.
- **Масштабирование буферов и лимитов по объёму RAM** (`1–2 GB`, `4 GB`, `8+ GB`): `rmem_*`, `wmem_*`, `tcp_rmem`, `tcp_wmem`, `optmem_max`, `tcp_max_orphans`, `rps_sock_flow_entries`, `netdev_budget` (`600`→`1200`), `netdev_budget_usecs` (`8000`→`16000`), `tcp_limit_output_bytes` (`256 KB`→`1 MB`), плюс автоподъём `rmem_default`/`wmem_default` до `4 MB`/`8 MB` на профилях `node` с `Hysteria2`.
- **Тюнинг низкой задержки и высокой конкурентности:** `fs.file-max = 2097152`, `fs.nr_open = 2097152`, `fs.inotify.*`, `kernel.sched_autogroup_enabled = 0`, `net.core.somaxconn = 65535`, `netdev_max_backlog = 65536`, `dev_weight = 128`, `tcp_autocorking = 0`, `tcp_notsent_lowat = 32768`, `udp_rmem_min = 65536`, `udp_wmem_min = 65536`, `tcp_fastopen = 3`, `tcp_mtu_probing = 1`, `tcp_slow_start_after_idle = 0`, `tcp_tw_reuse = 1`, `tcp_rfc1337 = 1`, ускоренная очистка `orphan`/`FIN`/`SYN`.
- **Conntrack** под объём RAM (`256K` → `4M` записей + `hashsize = max / 4` в `/etc/modprobe.d/`) с TCP/UDP таймаутами (`nf_conntrack_udp_timeout = 30`, `stream = 120`) и `nf_conntrack_tcp_be_liberal = 1` без сброса живых соединений.
- **Persistent NIC-тюнинг (`kto-nic-tune.service`):**
  - `txqueuelen 4096`, расширение RX/TX ring buffers через `ethtool -G` (до `4096`), авто-NAPI batching (`napi_defer_hard_irqs=1`, `gro_flush_timeout=10000`) на `r8169` с малым RX-буфером (`<=512`).
  - Для `RXQ = 1` и `>1` CPU — IRQ-aware маска RPS (исключает занятое IRQ-ядро по `/proc/interrupts`, поддерживает `>32` ядер) + RFS + `tc qdisc fq` (`limit 131072`, `flow_limit 4096` / `8192` для Hysteria2 на `>=3 GB`).
  - Для `RXQ > 1` — `mq` + per-queue `fq` (`65536/4096/16384/1023`, hex-индекс для `>=10` очередей) и отключение RPS ради аппаратного RSS.
  - **Loopback `CT --notrack`** (`/etc/nftables.d/kto-lo-notrack.nft`, `table inet kto_lo_notrack`) — снимает overhead conntrack с локального трафика Xray ↔ SelfSteal Caddy.
  - **Bare-metal C-states:** на физических серверах (`systemd-detect-virt == none`, `>=4` CPU) автоматически отключаются глубокие состояния сна CPU (`latency >= 100 us`).
  - **Автоматическая защита шейпера:** если на интерфейсе активен `htb` (`kto-haproxy-bandwidth`), root qdisc не перезаписывается.
- **Приоритет критичных сервисов (`opt_service_priority`, CLI `service-priority`):** `kto-remna-priority.timer` каждые 5 минут удерживает `rw-core` на `nice -5` после любых hot-reload панели (пропуская `/tmp/*`), а на `whitelist` HAProxy работает с `Nice=-5`.
- **`chrony`**, **`irqbalance`** (при `>1` CPU), **`cpufrequtils` + `performance` governor** (на `node` и `whitelist`).
- **DNS Guard** (с сохранением рабочего системного DNS и защитой GCloud) и контроль `IPv6` (отключение на `whitelist`).

### 3. Память и хранилище (`opt_memory_guard` + `opt_storage_guard`)
- **ZRAM** (`zstd`/`lz4`) для серверов `<= 16 GiB RAM` без swap (`swappiness = 100` при активном ZRAM, иначе `10`).
- **Резервный `/swapfile`** (`1G` при `<=1G` RAM, `2G` иначе, `pri=10`): создаётся автоматически, если ZRAM недоступен на ядре и на `/` свободно `>= 6 GiB` (пропускается на `btrfs`/`zfs`/`tmpfs`/`overlay`).
- **Автоподбор `GOMEMLIMIT`** для `remnanode` (`768MiB` → `14GiB` по RAM) с точным таргетингом сервиса `remnanode` и проверкой `docker compose config`.
- **Файловая система и чистка сервисов:** автоматический `noatime` на `/` (`opt_noatime_root`, live remount + `/etc/fstab` с бэкапом) и безопасная маскировка фонового bloat (`opt_disable_bloat`: `ModemManager`, `udisks2`, `packagekit`, `fwupd`, `fwupd-refresh.{timer,service}`, `apport`, плюс `multipathd`/`mdmonitor*` только при отсутствии активных multipath/RAID) с `systemctl reset-failed`.
- **Ограничение логов:** `journald` (`256M`, `SystemKeepFree=512M`, `7day`), `logrotate` для `kto-tune.log`, `antiscanner_update.log` и `kto-selfheal.log`, Docker `json-file` (`20m x 3`) для демона и существующего контейнера `remnanode`.
- **Автовосстанавливающий watchdog (`kto-selfheal`, `opt_selfheal`):** запускается каждые 2 минуты по `kto-selfheal.timer` (`flock`, grace-период `60s`, лимит `2` рестарта за `15` минут на сервис + опциональные Telegram-алерты). Автоматически чинит дрейф часов (`chronyc makestep`), зависшие/упавшие `remnanode` и `caddy-selfsteal` (с возвратом `rw-core nice -5`), слетевшие `nftables` (`kto_lo_notrack`, `kto_antiscanner`), `kto-torrent-guard`, сброшенный `qdisc` (без перезаписи `htb`), переполнение `/` (`>=85%`), зависший `update-antiscanner.sh`, упавший `haproxy` / дрейф `KTO_RAW_OUT` fastpath, переполнение `conntrack` и упавшие юниты `systemd` — никогда не трогая SSH и не перезагружая хост.
- **Авто-харденинг SelfSteal Caddy (`v2`):** таймауты (`read_header 3s`, `idle 5s`, `max_header_size 64KB`, автоапгрейд `v1`→`v2`), отключение CPU-затратного `encode gzip` и валидация `caddy validate` с откатом при ошибке.
- **Аварийная очистка диска** (`emergency_storage_cleanup` / `disk-clean`) с защитой живых сокетов `systemd-private-*` и `ssh-*`.

### 4. Безопасность и защита от абузов
- **AntiScanner `O(1)` на `nftables` (`kto-antiscanner-nft.service`):** схлопывает CIDR через Python `ipaddress.collapse_addresses`, отклоняет `/0` и битые фиды до взятия блокировок, применяет `table inet kto_antiscanner` (`flags interval`, priority `-10`) с гарантированным пропуском `lo`, `established,related`, доверенных IP и всех SSH-портов, плюс авто-рестарт при сетевых сбоях (`Restart=on-failure`, `StartLimitBurst=3`). Автоматически вычищает старые правила `AntiScanner-Block` из UFW (включая hex-комментарии) и умеет откатываться на UFW при отсутствии `nft`.
- **Изоляция порта ноды (`1488/tcp`):** по умолчанию `opt_firewall` и `system_check_firewall` разрешают `NODE_PORT` строго с `PANEL_IP` (`comment 'kto-panel'`) и удаляют старое открытое правило `1488/tcp Anywhere` (отключается через `KTO_NODE_PORT_OPEN_ANY=1`).
- **Анти-спам (защита от Spamhaus XBL/CSS и UCEPROTECT):** исходящая блокировка SMTP (`25, 465, 587, 2525` TCP/UDP, комментарий `kto-block-smtp`) и `ufw logging off` (защита от разрастания `/var/log/ufw.log`).
- **Torrent Guard v3:** автоустановка на не-GCloud `node` в режиме `--engine kernel --mode enforce --ttl 600` (нулевой расход RAM, опционально слой nDPId) — см. [`docs/torrent-guard.md`](docs/torrent-guard.md).
- **Fail2ban** с allowlist для `whitelist`-мостов и **SSH Firewall Guard** (приоритет правила SSH на позиции `[1]` в UFW под `flock`).

---

## 🧩 Стек, мосты и диагностика

| Направление | Возможности |
|---|---|
| **Стек ноды Remnawave** | Полное поднятие (`common`), установка `remnanode` (`Reality`, `Hysteria2`, `Reality + Hysteria2`), SelfSteal Caddy + таймауты, выпуск SSL (`acme.sh` с авто-паузой контейнеров и откатом), нативный **VPS-WARP** ([`docs/warp.md`](docs/warp.md)), выбор исходящего IP (`kto-remnawave-egress.sh`), **Bypass Node** (`kto-bypass-node.sh`). |
| **HAProxy (Whitelist / Мост)** | Транзакционный редактор маршрутов с бэкапами и `haproxy -c` перед reload, SNI allow-list или `any`, доменные бэкенды с резолверами ([`docs/haproxy-dns-backends.md`](docs/haproxy-dns-backends.md)), пулы и пакетное добавление портов, drop-in `After=network-online.target` + `Restart=on-failure` + `ip_nonlocal_bind = 1`, **stateless `CT --notrack` fastpath** (`kto-haproxy-fastpath.service` с чанкингом `<=15` портов), per-IP шейпер (`HTB + IFB + fq_codel`), watchdog **`kto-haproxy-guard.sh`**, режим **«Только LTE»** (`kto-mobile443.sh`). |
| **Nginx WS + TLS** | Интерактивный мастер проксирования WebSocket + TLS с проверкой конфига и безопасным откатом ([`docs/nginx-ws-manager.md`](docs/nginx-ws-manager.md)). |
| **Дополнительные IPv4** | Автообнаружение и заведение статических `/32` адресов (`kto-additional-ips.sh`) с отдельными таблицами policy routing (игнорирует `warp*`, предотвращает коллизии таблиц), сетевой тюнинг всех IP, `btop` по выбранному IP и мульти-монитор IP + CPU. |
| **SSH и аварийное восстановление** | Мастер смены порта + key-only для всех пользователей (`kto-ssh-port-key.py`), временный пароль root без поломки ключей (`kto-ssh-password.py`, [`docs/ssh-password.md`](docs/ssh-password.md)), полное восстановление root-доступа (`kto-return-root.py`), чистка прокси-пакетов без сброса хоста (`kto-server-cleanup.py`, [`docs/server-cleanup.md`](docs/server-cleanup.md)). |
| **Мониторинг и Telegram-бот** | Сервер сбора статистики (`kto-stats-collector.py`) + агент (`kto-stats-push.sh`): сводки `/stats`, `/stats_wl`, `/stats_bl`, мониторинг прокси `/stats_proxy` (SLA + алерты), биллинг серверов `/payments` с курсами валют, удалённое управление HAProxy и оптимизация нод, лимиты IP (`/ip_limit`). |
| **Сеть и диагностика** | Комплексный `network-test` (BBR/FQ, conntrack, DNS, маршруты), **DPI/ТСПУ-детектор** с префлайтом целей (`kto-dpi-preflight.py`), пакетный TCP-MTR, официальный Ookla Speedtest (с проверкой SHA-256) + Speedtest RU, IP.Check.Place и Region Check. |

---

## ⌨️ Справочник CLI

Любую команду можно передавать напрямую: `sudo bash kto.sh <команда> [аргументы]`.

<details>
<summary><b>Оптимизация, аудит и система</b></summary>

| Команда | Алиасы | Действие |
|---|---|---|
| `menu` | *(по умолчанию)* | Интерактивное меню |
| `optimize` | — | Полная оптимизация сервера под текущий режим |
| `check` | `system-check` | Аудит всех блоков с предложением доприменить недостающее |
| `status` | — | Панель текущего состояния системы |
| `mode` | `config` | Смена режима (`node` / `whitelist` / `panel`) и профиля ноды |
| `settings` | — | Меню системы и SSH |
| `nic-tune` | `opt-nic` | Настройка NIC: RPS/RFS, `mq`/`fq`, `txqueuelen`, ring buffers, `r8169` NAPI, bare-metal C-states и loopback `NOTRACK` |
| `service-priority` | `remna-priority`, `opt-priority` | Приоритет `nice -5` для `rw-core` (с таймером 5 мин) и HAProxy |
| `selfheal` | `self-heal`, `watchdog-heal` | Установка и включение watchdog-таймера `kto-selfheal` (каждые 2 мин) |
| `selfheal-status` / `selfheal-run` | `self-heal-status`, `self-heal-run` | Просмотр статуса / ручной прогон `kto-selfheal` (поддерживает `--dry-run`) |
| `conntrack-fix` | `fix-conntrack`, `conntrack-optimize` | Увеличение таблицы conntrack без сброса соединений |
| `zram` | `memory-guard` | Установка и активация ZRAM swap |
| `dns` | `dns-guard` | Проверка и настройка резервного DNS |
| `disk-clean` | `storage-clean`, `clean-disk` | Безопасная очистка диска, логов и кеша |
| `disk-audit` | `disk-usage`, `storage-audit` | Топ крупнейших директорий, логов и Docker-диска |
| `cleanup` | `server-cleanup`, `uninstall-proxies` | Точечное удаление HAProxy / Nginx / Docker |
| `cleanup-audit` | `server-cleanup-audit` | Аудит установленных прокси-компонентов без удаления |

</details>

<details>
<summary><b>Стек ноды Remnawave, SSL, WARP, Nginx, Torrent Guard</b></summary>

| Команда | Алиасы | Действие |
|---|---|---|
| `common` | `install-all`, `up` | Общее поднятие стека ноды под выбранный профиль |
| `node` | `install-node` | Установка контейнера Remnawave Node |
| `selfsteal` | — | Установка SelfSteal Caddy + таймауты |
| `selfsteal-harden` | `selfsteal-timeouts` | Применить таймауты и отключить `encode gzip` в Caddy |
| `ssl` | — | Выпуск/обновление SSL-сертификата (`acme.sh`) |
| `warp` | — | Установка нативного VPS-WARP |
| `remnawave-egress` | `remna-egress`, `xray-egress` | Управление исходящим IP Remnawave |
| `bypass-node` | `remnanode-bypass`, `quota-node` | Установка и управление нодой для обходов |
| `nginx` | `nginx-ws`, `install-nginx` | Меню Nginx (WebSocket + TLS) |
| `nginx-status` | `nginx-diagnose` | Диагностика Nginx |
| `torrent-guard` | `torrent-blocker` | Меню / управление Torrent Guard v3 |

</details>

<details>
<summary><b>HAProxy, Fastpath, Bandwidth-шейпер и «Только LTE»</b></summary>

| Команда | Алиасы | Действие |
|---|---|---|
| `haproxy` | `install-haproxy` | Меню HAProxy |
| `haproxy-update` | `update-haproxy`, `haproxy-refresh` | Транзакционная миграция существующего конфига HAProxy |
| `haproxy-fastpath [apply\|off]` | `haproxy-notrack` | Включить / выключить stateless `CT --notrack` fastpath |
| `haproxy-pool-set` / `haproxy-pool-collapse` | `haproxy-set-pool`, `haproxy-collapse-pool` | Настройка и схлопывание пулов бэкендов |
| `haproxy-routes-set` / `haproxy-routes-clear` | `haproxy-set-routes`, `haproxy-clear` | Пакетная установка / очистка маршрутов |
| `haproxy-limit` / `haproxy-limit-off` / `haproxy-limit-clear` | `haproxy-bandwidth-*` | Лимит скорости на входной IP (`HTB + IFB + fq_codel`) |
| `haproxy-limit-apply` / `haproxy-limit-status` | `haproxy-bandwidth-apply/status` | Применить / проверить активные лимиты |
| `haproxy-diagnose` | `haproxy-status`, `haproxy-diag` | Диагностика HAProxy, сокетов и лимитов |
| `haproxy-guard-install` / `status` / `repair` / `disable` | `haproxy-heal-*`, `haproxy-watchdog-*` | Управление self-healing watchdog HAProxy |
| `haproxy-firewall-repair` | `haproxy-ufw-repair` | Восстановление правил UFW для портов HAProxy |
| `haproxy-stabilize` | `haproxy-recover` | Стабилизация и чистый перезапуск HAProxy |
| `mobile443-lte` / `enable` / `disable` / `status` | `lte-only*` | Режим «Только LTE» (фильтрация по ASN мобильных операторов) |

</details>

<details>
<summary><b>SSH и восстановление доступа</b></summary>

| Команда | Алиасы | Действие |
|---|---|---|
| `ssh-port-key` | `ssh-key-port`, `ssh-port`, `ssh-harden` | Смена SSH-порта и перевод всех пользователей на key-only |
| `ssh-key-only` | `key-only`, `ssh-key`, `ssh-lock` | Включить key-only вход по встроенному ключу |
| `ssh-password` | `root-password` | Включить сгенерированный пароль root без замены ключей |
| `return-root` | `restore-root`, `fix-root`, `root` | Мастер полного восстановления root SSH-доступа |
| `ssh-firewall-repair` | `ssh-ufw-repair`, `ssh-guard` | Починить и поднять правило SSH на позицию `[1]` в UFW |

</details>

<details>
<summary><b>Дополнительные IP, сеть и диагностика</b></summary>

| Команда | Алиасы | Действие |
|---|---|---|
| `additional-ips` | `extra-ips`, `multi-ip`, `multiwan` | Поиск и настройка дополнительных IPv4 |
| `additional-ips-add` / `remove` | `add-ip` / `del-ip` | Добавить / удалить статический `/32` IPv4 |
| `additional-ips-optimize` | `multiwan-optimize`, `network-repair` | Оптимизировать сеть и маршрутизацию всех IP |
| `network-test` | `net-test`, `netcheck`, `diagnose-network` | Комплексная диагностика сети |
| `dpi-test` / `dpi-ip-test` | `tspu-test`, `tspu-ip` | Проверка ТСПУ / DPI (с префлайтом целей) |
| `mtr-batch` | `batch-mtr`, `tcp-mtr-batch` | Пакетный TCP-MTR |
| `speedtest` / `speedtest-ru` | `bench-ru` | Официальный Ookla Speedtest / RU-бенчмарк |
| `ipcheck-place` / `ipcheck-region` | — | Проверка репутации и региона IP |
| `btop` / `btop-all` | `monitor-ip`, `multi-ip-monitor` | Мониторинг трафика по IP и CPU |

</details>

<details>
<summary><b>Коллектор статистики и Push-агент</b></summary>

| Команда | Алиасы | Действие |
|---|---|---|
| `collector` | `stats-collector`, `collector-update` | Установка / обновление коллектора и Telegram-бота |
| `collector-status` | `stats-collector-status` | Статус сервиса коллектора |
| `collector-alerts` | `push-alerts` | Настройка уведомлений об офлайне нод |
| `collector-proxy` / `proxy-status` / `proxy-test` | `proxy-monitor` | Мониторинг прокси Remnawave и проверка доступности |
| `push-menu` | `stats-push-menu` | Меню push-агента на ноде / мосте |
| `stats-push` | `stats-push-install`, `stats-push-update` | Установка / обновление `kto-stats-push` |
| `stats-push-send` / `status` / `debug` / `delete` | `push-debug`, `stats-clear` | Отправка, статус, отладка и сброс статистики |

</details>

---

## ⚙️ Переменные окружения

Ключевые опции, которыми можно управлять без правки скрипта:

| Переменная | По умолчанию | Описание |
|---|---|---|
| `KTO_ANTISCANNER_BACKEND` | `auto` | Бэкенд AntiScanner: `auto` (`nftables` с fallback на `ufw`), `nft` или `ufw` |
| `KTO_BLOCK_SMTP` | `1` | Блокировать исходящие SMTP-порты `25, 465, 587, 2525` в UFW (`0` — отключить) |
| `KTO_NODE_PORT_OPEN_ANY` | `0` | `1` отключает привязку `NODE_PORT` (`1488/tcp`) к `PANEL_IP` и открывает порт для всех |
| `KTO_LO_NOTRACK` | `1` | Включать `CT --notrack` на интерфейсе `lo` через `nftables` (`0` — отключить) |
| `KTO_DISABLE_DEEP_CSTATES` | `1` | Отключать глубокие C-states (`>=100us`) на физических серверах (`0` — отключить) |
| `KTO_SERVICE_PRIORITY` | `1` | Удерживать `rw-core` / HAProxy на `nice -5` (`0` — отключить) |
| `KTO_SELFHEAL` | `1` | Автоматически устанавливать и включать `kto-selfheal.timer` в `optimize` (`0` — отключить) |
| `KTO_NOATIME_ROOT` / `KTO_DISABLE_BLOAT` | `1` / `1` | Включать `noatime` на `/` и маскировать лишние фоновые сервисы |
| `KTO_UFW_LOGGING` | `off` | Режим логирования UFW (`off` защищает `/var/log/ufw.log` от переполнения) |
| `KTO_SWAPFILE_FALLBACK` | `1` | Создавать резервный `/swapfile`, если ZRAM недоступен (`0` — отключить) |
| `KTO_HAPROXY_FASTPATH` | `1` | Включать stateless `CT --notrack` fastpath для HAProxy в режиме `whitelist` |
| `KTO_CONNTRACK_MAX` | *(авто по RAM)* | Ручное переопределение `nf_conntrack_max` (`65536`–`8388608`) |
| `KTO_HAPROXY_MAXCONN` | *(авто по CPU)* | Ручной `maxconn` для HAProxy |
| `KTO_FQ_LIMIT` / `KTO_FQ_FLOW_LIMIT` / `KTO_FQ_BUCKETS` | *(авто по RAM/профилю)* | Переопределение параметров `tc qdisc fq` в `kto-nic-tune.sh` |
| `KTO_ZRAM_PERCENT` / `KTO_ZRAM_MAX_MB` / `KTO_ZRAM_ALGO` | `50` / `2048` / `zstd` | Параметры ZRAM swap |
| `KTO_DESTRUCTIVE_CLEANUP` | `0` | `1` включает `autoremove --purge`, очистку `/tmp`, `/var/tmp` и обрезку логов `>256M` |
| `KTO_PURGE_SNAPD` | `0` | `1` разрешает удаление `snapd` при подготовке системы |
| `KTO_UFW_RESET` | `0` | `1` разрешает полный сброс UFW в управляемых режимах (по умолчанию правила сохраняются) |
| `KTO_FORCE_DNS_GUARD` | `0` | `1` принудительно перенастраивает DNS, даже если текущий резолвер работает |
| `KTO_FORCE_INITRAMFS` | `0` | `1` принудительно пересобирает `initramfs` для уже установленного XanMod |
| `KTO_RAW_BASE` | `https://raw.githubusercontent.com/Alpha012/kto-optimize/main` | Источник загрузки вспомогательных скриптов (только HTTPS) |

---

## 📂 Структура репозитория и документация

### Профильные руководства (`docs/`)
- [`docs/gcloud-optimization.md`](docs/gcloud-optimization.md) — безопасная оптимизация Ubuntu в Google Cloud
- [`docs/torrent-guard.md`](docs/torrent-guard.md) — Torrent Guard v3 (Kernel `nftables` + опциональный `nDPId`)
- [`docs/haproxy-dns-backends.md`](docs/haproxy-dns-backends.md) — доменные бэкенды HAProxy и резолверы
- [`docs/nginx-ws-manager.md`](docs/nginx-ws-manager.md) — мастер Nginx WebSocket + TLS
- [`docs/warp.md`](docs/warp.md) — установка и эксплуатация VPS-WARP
- [`docs/ssh-password.md`](docs/ssh-password.md) — включение пароля root и вход по ключу
- [`docs/server-cleanup.md`](docs/server-cleanup.md) — безопасное удаление HAProxy, Nginx и Docker
- [`CHANGELOG.md`](CHANGELOG.md) — история версий и сборок

### Основные файлы и модули (`scripts/`)
| Файл | Назначение |
|---|---|
| [`kto.sh`](kto.sh) | Главный оркестратор, TUI-меню, оптимизация, CLI |
| [`tune.sh`](tune.sh) | Обратно совместимый загрузчик-обёртка для `kto.sh` |
| [`scripts/check.sh`](scripts/check.sh) | Проверка синтаксиса всех `.sh`/`.py` и запуск всех unit-тестов |
| [`scripts/install-torrent-guard.sh`](scripts/install-torrent-guard.sh), [`scripts/kto-torrent-guard.py`](scripts/kto-torrent-guard.py), [`scripts/tune-torrent-capture.py`](scripts/tune-torrent-capture.py) | Двухслойный блокировщик торрентов (kernel `nftables` + `nDPId`) |
| [`scripts/kto-haproxy-bandwidth.sh`](scripts/kto-haproxy-bandwidth.sh), [`scripts/kto-haproxy-guard.sh`](scripts/kto-haproxy-guard.sh) | Per-IP шейпер HAProxy (`HTB + IFB + fq_codel`) и self-healing watchdog |
| [`scripts/kto-selfheal.py`](scripts/kto-selfheal.py) | Автовосстанавливающий watchdog флота (`kto-selfheal.timer`, 7 проверок, anti-flap, Telegram-алерты) |
| [`scripts/kto-mobile443.sh`](scripts/kto-mobile443.sh) | Режим «Только LTE» с проверкой SHA-256 и fail-open |
| [`scripts/kto-additional-ips.sh`](scripts/kto-additional-ips.sh), [`scripts/kto-remnawave-egress.sh`](scripts/kto-remnawave-egress.sh) | Управление дополнительными IPv4 (`/32`) и исходящим IP Remnawave |
| [`scripts/kto-bypass-node.sh`](scripts/kto-bypass-node.sh), [`scripts/kto-nginx.py`](scripts/kto-nginx.py) | Установщик ноды обходов и мастер Nginx WS+TLS |
| [`scripts/kto-stats-collector.py`](scripts/kto-stats-collector.py), [`scripts/kto-stats-push.sh`](scripts/kto-stats-push.sh) | Коллектор статистики, Telegram-бот, биллинг `/payments` и push-агент |
| [`scripts/kto-dpi-preflight.py`](scripts/kto-dpi-preflight.py) | Префлайт и фильтрация TCP-целей для DPI-детектора |
| [`scripts/kto-ssh-port-key.py`](scripts/kto-ssh-port-key.py), [`scripts/kto-ssh-password.py`](scripts/kto-ssh-password.py), [`scripts/kto-return-root.py`](scripts/kto-return-root.py), [`scripts/kto-server-cleanup.py`](scripts/kto-server-cleanup.py) | Утилиты управления SSH, восстановления root и точечной очистки сервисов |

---

## 🧪 Тестирование

В репозитории **24 тестовых модуля (540 unit-тестов)**, проверяющих профили, оптимизации, self-heal watchdog, GCloud-защиту, HAProxy, Nginx, Torrent Guard, SSH-мастера, коллектор, биллинг и мониторинг прокси.

```bash
bash scripts/check.sh
```

Что проверяет `scripts/check.sh` (и [CI workflow](.github/workflows/ci.yml)):
1. Синтаксис `bash -n` для `tune.sh`, `kto.sh` и всех `scripts/*.sh`.
2. Компиляцию AST всех `scripts/*.py`.
3. Полный прогон `unittest` по `tests/test_*.py`.

Отдельный workflow [Torrent Guard CI](.github/workflows/torrent-guard.yml) дополнительно запускает реальную проверку `nftables`-изоляции в отдельном network namespace (`unshare --net`).

---

## 🛡️ Соглашения и требования

- **Поддерживаемые ОС:** Ubuntu 20.04 / 22.04 / 24.04 и Debian 11 / 12 (Bash 4.x/5.x, Python 3).
- **Формат файлов:** строго `LF` (зафиксировано в [`.gitattributes`](.gitattributes)).
- **Целостность загрузок:** бинарники Ookla Speedtest, фильтры `mobile443` и движок `kto-torrent-guard.py` проверяются по SHA-256 перед выполнением; загрузки разрешены только по HTTPS.
