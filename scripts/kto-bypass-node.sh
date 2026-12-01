#!/usr/bin/env bash

set -euo pipefail
umask 077

BYPASS_NODE_BUILD="v367"

usage() {
    cat <<'EOF'
Использование
  kto-bypass-node                      Интерактивная установка
  kto-bypass-node install [параметры]
  kto-bypass-node start|stop|restart|status|logs [--project ИМЯ]
  kto-bypass-node remove [--project ИМЯ] [--yes|-y]

Параметры install
  --project ИМЯ             Имя проекта и контейнера, по умолчанию remnanode-bypass
  --node-port ПОРТ          Внешний API-порт ноды, по умолчанию 1337
  --vpn-port ПОРТ           Внешний TCP-порт обходов, по умолчанию 14443
  --node-image ОБРАЗ        Базовый образ, по умолчанию remnawave/node:2.8.0
  --patch ФАЙЛ              Внешний патч Xray 26.6.27 вместо встроенного
  --core-binary ФАЙЛ        Готовый патченный Linux-бинарник вместо сборки по патчу
  --stock                   Штатный Xray без патча
  --secret-file ФАЙЛ|-      Прочитать SECRET_KEY из файла или stdin
  --bridge                  Опубликовать порты из отдельного сетевого пространства
  --panel-bind IP           Адрес интерфейса сервера для API-порта при --bridge
  --relay-bind IP           Адрес интерфейса сервера для VPN-порта при --bridge
  --open-ufw                Открыть API-порт и VPN-порт в UFW при активном UFW
  --panel-ip IP             Ограничить правило UFW для --node-port этим IPv4 панели
  --relay-ip IP             Ограничить правило UFW для --vpn-port этим IPv4 релея
  --prepare-only            Собрать образ и конфигурацию без запуска контейнера

Скрипт создаёт отдельный проект в /opt/ИМЯ с использованием Docker и Compose
В режиме host inbound Xray слушает --vpn-port, в режиме bridge слушает TCP 443 внутри контейнера
Управление проектом требует прав root или доступа к Docker и каталогу /opt/ИМЯ
EOF
}

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

read_setting() {
    local prompt=$1 default=$2 answer
    if [[ -n $default ]]; then
        prompt+=" [$default]"
    fi

    IFS= read -r -p "$prompt: " answer || fail 'Настройка прервана'
    printf '%s\n' "${answer:-$default}"
}

ufw_is_active() {
    command -v ufw >/dev/null 2>&1 || return 1
    ufw status 2>/dev/null | grep -qi '^Status: active'
}

read_install_settings() {
    local answer

    project=$(read_setting 'Имя нового проекта' "$project")
    node_port=$(read_setting 'API-порт для панели' "$node_port")
    vpn_port=$(read_setting 'TCP-порт для трафика с релея' "$vpn_port")
    network=$(read_setting 'Сеть Docker (host или bridge)' "$network")

    case "$network" in
        host) ;;
        bridge)
            panel_bind=$(read_setting 'IPv4 интерфейса сервера для API-порта' '')
            relay_bind=$(read_setting 'IPv4 интерфейса сервера для TCP-порта релея' "$panel_bind")
            ;;
        *) fail 'Режим сети должен быть host или bridge' ;;
    esac

    if ufw_is_active; then
        answer=$(read_setting 'Открыть порты в UFW? [y/N]' 'N')
        case "$answer" in
            y|Y|yes|YES|да|ДА)
                open_ufw=yes
                panel_ip=$(read_setting 'IPv4 панели для UFW (пусто - разрешить всем)' '')
                relay_ip=$(read_setting 'IPv4 релея для UFW (пусто - разрешить всем)' '')
                ;;
        esac
    fi

    # Если рядом со скриптом уже лежит собранный бинарник для amd64, используем его без пересборки
    if [[ -z $patch_path && -z $core_binary && -r $script_dir/xray-patched-linux-amd64 && $(uname -m) == x86_64 ]]; then
        core_binary="$script_dir/xray-patched-linux-amd64"
    fi
}

validate_port() {
    local port=$1
    [[ $port =~ ^[1-9][0-9]{0,4}$ ]] && (( port <= 65535 )) || fail "Некорректный TCP-порт: $port"
}

validate_ipv4() {
    local address=$1 label=$2 octet
    local -a octets
    [[ $address =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || fail "Некорректный IPv4 для $label: $address"
    IFS=. read -r -a octets <<< "$address"
    for octet in "${octets[@]}"; do
        (( 10#$octet <= 255 )) || fail "Некорректный IPv4 для $label: $address"
    done
    [[ $address != 0.0.0.0 ]] || fail "Для $label укажи конкретный IPv4 адрес"
}

normalize_secret() {
    local value=$1

    value=${value//$'\r'/}
    value=${value#"${value%%[![:space:]]*}"}
    value=${value%"${value##*[![:space:]]}"}
    if [[ $value == SECRET_KEY=* ]]; then
        value=${value#SECRET_KEY=}
        value=${value#"${value%%[![:space:]]*}"}
        value=${value%"${value##*[![:space:]]}"}
    fi
    if [[ ($value == \'*\' && ${#value} -ge 2) || ($value == \"*\" && ${#value} -ge 2) ]]; then
        value=${value:1:${#value}-2}
    fi
    printf '%s\n' "$value"
}

compose() {
    env -u KTO_NODE_IMAGE -u KTO_NODE_PORT -u KTO_NODE_SECRET_KEY -u KTO_PATCH_ENABLED \
        docker compose --project-name "$project" --project-directory "$project_dir" \
        --env-file "$project_dir/.env" --file "$project_dir/compose.yml" "$@"
}

write_embedded_patch() {
    cat <<'PATCH'
diff --git a/proxy/vless/inbound/inbound.go b/proxy/vless/inbound/inbound.go
--- a/proxy/vless/inbound/inbound.go
+++ b/proxy/vless/inbound/inbound.go
@@ -84,6 +84,7 @@
 	defaultDispatcher      routing.Dispatcher
 	ctx                    context.Context
 	fallbacks              map[string]map[string]map[string]*Fallback // or nil
+	quotaSessions          vlessQuotaSessions
 	// regexps               map[string]*regexp.Regexp       // or nil
 }
 
@@ -238,11 +239,18 @@
 
 // AddUser implements proxy.UserManager.AddUser().
 func (h *Handler) AddUser(ctx context.Context, u *protocol.MemoryUser) error {
+	if disconnectVlessOnRemove {
+		h.quotaSessions.mu.Lock()
+		defer h.quotaSessions.mu.Unlock()
+	}
 	return h.validator.Add(u)
 }
 
 // RemoveUser implements proxy.UserManager.RemoveUser().
 func (h *Handler) RemoveUser(ctx context.Context, e string) error {
+	if disconnectVlessOnRemove {
+		return h.removeQuotaUser(e)
+	}
 	h.RemoveReverse(h.validator.GetByEmail(e))
 	return h.validator.Del(e)
 }
@@ -597,6 +605,15 @@
 		return errors.New("unknown request flow " + requestAddons.Flow).AtWarning()
 	}
 
+	if disconnectVlessOnRemove && request.User.Email != "" {
+		var finish func()
+		ctx, finish, err = h.trackQuotaSession(ctx, request.User, connection)
+		if err != nil {
+			return err
+		}
+		defer finish()
+	}
+
 	if request.Command != protocol.RequestCommandMux {
 		ctx = log.ContextWithAccessMessage(ctx, &log.AccessMessage{
 			From:   connection.RemoteAddr(),
diff --git a/proxy/vless/inbound/quota_sessions.go b/proxy/vless/inbound/quota_sessions.go
new file mode 100644
--- /dev/null
+++ b/proxy/vless/inbound/quota_sessions.go
@@ -0,0 +1,82 @@
+package inbound
+
+import (
+	"context"
+	"os"
+	"sync"
+	"time"
+
+	"github.com/xtls/xray-core/common/errors"
+	"github.com/xtls/xray-core/common/protocol"
+	"github.com/xtls/xray-core/proxy/vless"
+	"github.com/xtls/xray-core/transport/internet/stat"
+)
+
+var disconnectVlessOnRemove = os.Getenv("KTO_VLESS_DISCONNECT_ON_REMOVE") == "1"
+
+type vlessQuotaSession struct {
+	cancel     context.CancelFunc
+	connection stat.Connection
+}
+
+type vlessQuotaSessions struct {
+	mu     sync.Mutex
+	byUser map[*protocol.MemoryUser]map[*vlessQuotaSession]struct{}
+}
+
+func (h *Handler) trackQuotaSession(ctx context.Context, user *protocol.MemoryUser, connection stat.Connection) (context.Context, func(), error) {
+	h.quotaSessions.mu.Lock()
+	defer h.quotaSessions.mu.Unlock()
+
+	// UUID мог пройти проверку до удаления или повторного добавления пользователя
+	if current := h.validator.Get(user.Account.(*vless.MemoryAccount).ID.UUID()); current != user {
+		return ctx, nil, errors.New("VLESS user changed during authentication").AtInfo()
+	}
+
+	ctx, cancel := context.WithCancel(ctx)
+	session := &vlessQuotaSession{cancel: cancel, connection: connection}
+	if h.quotaSessions.byUser == nil {
+		h.quotaSessions.byUser = make(map[*protocol.MemoryUser]map[*vlessQuotaSession]struct{})
+	}
+	sessions := h.quotaSessions.byUser[user]
+	if sessions == nil {
+		sessions = make(map[*vlessQuotaSession]struct{})
+		h.quotaSessions.byUser[user] = sessions
+	}
+	sessions[session] = struct{}{}
+
+	return ctx, func() {
+		cancel()
+		h.quotaSessions.mu.Lock()
+		defer h.quotaSessions.mu.Unlock()
+
+		current := h.quotaSessions.byUser[user]
+		delete(current, session)
+		if len(current) == 0 {
+			delete(h.quotaSessions.byUser, user)
+		}
+	}, nil
+}
+
+func (h *Handler) removeQuotaUser(email string) error {
+	h.quotaSessions.mu.Lock()
+	user := h.validator.GetByEmail(email)
+	h.RemoveReverse(user)
+	if err := h.validator.Del(email); err != nil {
+		h.quotaSessions.mu.Unlock()
+		return err
+	}
+
+	// Отделяем старое поколение, чтобы закрытие не затронуло повторно добавленную запись
+	sessions := h.quotaSessions.byUser[user]
+	delete(h.quotaSessions.byUser, user)
+	h.quotaSessions.mu.Unlock()
+
+	for session := range sessions {
+		session.cancel()
+		// Истёкший deadline прерывает чтение и запись даже при блокировке транспорта
+		_ = session.connection.SetDeadline(time.Now())
+		_ = session.connection.Close()
+	}
+	return nil
+}
PATCH
}

write_compose() {
    cat <<'YAML'
services:
  node:
    image: "${KTO_NODE_IMAGE:?KTO_NODE_IMAGE}"
    pull_policy: never
    restart: unless-stopped
    # Без NET_ADMIN штатный обработчик Node не рвёт сокеты других пользователей с общим IP релея
    cap_drop:
      - NET_ADMIN
    environment:
      NODE_PORT: "${KTO_NODE_PORT:?KTO_NODE_PORT}"
      SECRET_KEY: "${KTO_NODE_SECRET_KEY:?KTO_NODE_SECRET_KEY}"
      KTO_VLESS_DISCONNECT_ON_REMOVE: "${KTO_PATCH_ENABLED:?KTO_PATCH_ENABLED}"
      CUSTOM_CORE_URL: ""
    ulimits:
      nofile:
        soft: 1048576
        hard: 1048576
    logging:
      driver: json-file
      options:
        max-size: "20m"
        max-file: "3"
YAML

    printf '    container_name: "%s"\n' "$project"
    if [[ $network == bridge ]]; then
        printf '    ports:\n      - "%s:%s:2222/tcp"\n      - "%s:%s:443/tcp"\n' \
            "$panel_bind" "$node_port" "$relay_bind" "$vpn_port"
    else
        printf '    network_mode: host\n'
    fi
    if [[ -n $core_binary ]]; then
        cat <<'YAML'
    volumes:
      - type: bind
        source: ./xray-patched
        target: /usr/local/bin/xray
        read_only: true
        bind:
          create_host_path: false
YAML
    fi
}

build_patched_image() {
    local build_context=$1
    local build_marker image_marker

    if [[ -n $patch_path ]]; then
        [[ -f $patch_path && -r $patch_path ]] || fail "Патч не найден: $patch_path"
        cp -- "$patch_path" "$build_context/vless-disconnect.patch"
    else
        write_embedded_patch > "$build_context/vless-disconnect.patch"
    fi

    cat > "$build_context/Dockerfile" <<'DOCKERFILE'
ARG NODE_IMAGE
ARG CORE_BUILD
FROM golang:1.26.11-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52 AS xray
ARG CORE_BUILD
RUN apt-get update && apt-get install -y --no-install-recommends unzip && rm -rf /var/lib/apt/lists/*
RUN curl -fLsS https://codeload.github.com/XTLS/Xray-core/zip/refs/tags/v26.6.27 -o /tmp/xray.zip \
    && echo '9c424767bf926c935cea7eb255a8636babc57284516cbcd4956849228b31b471  /tmp/xray.zip' | sha256sum -c - \
    && unzip -q /tmp/xray.zip -d /src
WORKDIR /src/Xray-core-26.6.27
COPY vless-disconnect.patch /tmp/vless-disconnect.patch
RUN git apply --check /tmp/vless-disconnect.patch && git apply /tmp/vless-disconnect.patch
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -gcflags='all=-l=4' \
    -ldflags="-X github.com/xtls/xray-core/core.build=${CORE_BUILD} -s -w -buildid=" -o /xray ./main
FROM ${NODE_IMAGE}
COPY --from=xray /xray /usr/local/bin/xray
DOCKERFILE

    build_marker=$(sha256sum "$build_context/vless-disconnect.patch")
    # Отдельный локальный образ заменяет только бинарник Xray, штатный s6 продолжает запускать rw-core
    image_marker=$(printf '%s\n%s\n' "${build_marker%% *}" "$base_image" | sha256sum)
    run_image="${project}-local:xray-${image_marker:0:16}"
    docker build --build-arg "NODE_IMAGE=$base_image" \
        --build-arg "CORE_BUILD=kto-${build_marker:0:12}" --tag "$run_image" "$build_context"
}

apply_ufw_rules() {
    [[ $open_ufw == yes ]] || return 0
    if ! ufw_is_active; then
        printf 'UFW не активен, открытие портов пропущено\n'
        return 0
    fi

    if [[ -n $panel_ip ]]; then
        ufw allow from "$panel_ip" to any port "$node_port" proto tcp
    else
        ufw allow "${node_port}/tcp"
    fi

    if [[ -n $relay_ip ]]; then
        ufw allow from "$relay_ip" to any port "$vpn_port" proto tcp
    else
        ufw allow "${vpn_port}/tcp"
    fi
}

run_install() {
    local port image_version secret project_containers listeners node_internal_port inbound_port patch_enabled=0
    local -a core_mount=()

    validate_port "$node_port"
    validate_port "$vpn_port"
    [[ $node_port != "$vpn_port" ]] || fail 'API-порт должен отличаться от порта обходов'
    [[ $base_image =~ ^[a-zA-Z0-9][a-zA-Z0-9/._:@-]*$ ]] || fail 'Некорректное имя образа'
    [[ ! -e $project_dir && ! -L $project_dir ]] || fail "Каталог уже существует: $project_dir. Используй start, status, logs или remove"

    if [[ $network == bridge ]]; then
        validate_ipv4 "$panel_bind" 'panel-bind'
        validate_ipv4 "$relay_bind" 'relay-bind'
    elif [[ -n $panel_bind || -n $relay_bind ]]; then
        fail 'Параметры --panel-bind и --relay-bind используются только с --bridge'
    fi

    if [[ -n $panel_ip ]]; then
        [[ $open_ufw == yes ]] || fail 'Параметр --panel-ip используется только вместе с --open-ufw'
        validate_ipv4 "$panel_ip" 'panel-ip'
    fi
    if [[ -n $relay_ip ]]; then
        [[ $open_ufw == yes ]] || fail 'Параметр --relay-ip используется только вместе с --open-ufw'
        validate_ipv4 "$relay_ip" 'relay-ip'
    fi

    project_containers=$(docker ps -aq --filter "label=com.docker.compose.project=$project")
    if docker container inspect "$project" >/dev/null 2>&1 || [[ -n $project_containers ]]; then
        fail "Контейнеры проекта $project уже существуют"
    fi

    command -v ss >/dev/null || fail 'Нужна команда ss для проверки свободных портов'
    for port in "$node_port" "$vpn_port"; do
        listeners=$(ss -H -ltn "sport = :$port")
        [[ -z $listeners ]] || fail "TCP-порт $port уже занят"
    done

    case "$secret_file" in
        '')
            [[ -t 0 ]] || fail 'Для неинтерактивного запуска передай --secret-file'
            IFS= read -r -p 'SECRET_KEY из панели: ' secret || fail 'Ввод SECRET_KEY прерван'
            ;;
        -) secret=$(cat) ;;
        *) secret=$(cat -- "$secret_file") ;;
    esac
    secret=$(normalize_secret "$secret")
    [[ $secret =~ ^[A-Za-z0-9+/]+={0,2}$ ]] || fail 'Ожидается одна строка SECRET_KEY из панели в Base64'

    if ! docker image inspect "$base_image" >/dev/null 2>&1; then
        docker pull "$base_image"
    fi
    run_image=$(docker image inspect --format '{{.Id}}' "$base_image")

    if [[ $mode != stock ]]; then
        installer_work_dir=$(mktemp -d '/opt/.kto-node-build.XXXXXXXX')
        trap 'rm -rf -- "$installer_work_dir"' EXIT
        if [[ -n $core_binary ]]; then
            [[ -f $core_binary && -r $core_binary ]] || fail 'Готовый Linux-бинарник Xray недоступен'
            install -m 0555 -- "$core_binary" "$installer_work_dir/xray"
            core_mount=(--mount "type=bind,src=$installer_work_dir/xray,dst=/usr/local/bin/xray,readonly")
        else
            build_patched_image "$installer_work_dir"
        fi
        patch_enabled=1
    fi

    image_version=$(docker run --rm --network none "${core_mount[@]}" \
        --entrypoint /usr/local/bin/rw-core "$run_image" version)
    [[ $image_version == Xray\ * ]] || fail 'Образ не запустил rw-core version'
    if [[ $patch_enabled == 1 ]]; then
        [[ $image_version == 'Xray 26.6.27 '* ]] || fail 'Для патченной ноды ожидается Xray 26.6.27'
    fi
    printf '%s\n' "${image_version%%$'\n'*}"

    node_internal_port=$node_port
    inbound_port=$vpn_port
    if [[ $network == bridge ]]; then
        node_internal_port=2222
        inbound_port=443
    fi

    apply_ufw_rules

    mkdir -m 0700 -- "$project_dir"
    if [[ -n $core_binary ]]; then
        install -m 0555 -- "$installer_work_dir/xray" "$project_dir/xray-patched"
    fi
    write_compose > "$project_dir/compose.yml"
    printf 'KTO_NODE_IMAGE=%s\nKTO_NODE_PORT=%s\nKTO_NODE_SECRET_KEY=%s\nKTO_PATCH_ENABLED=%s\n' \
        "$run_image" "$node_internal_port" "$secret" "$patch_enabled" > "$project_dir/.env"
    unset secret
    compose config --quiet
    printf 'kto-quota-node %s\n' "$project" > "$project_dir/.kto-quota-node"
    printf 'Проект %s подготовлен в %s\n' "$project" "$project_dir"

    if [[ $prepare_only == no ]]; then
        compose up -d
        compose ps
    fi

    printf 'В панели укажи Node Port %s, во входящем подключении Xray TCP-порт %s\n' "$node_port" "$inbound_port"
    printf 'На релейном сервере направь трафик на TCP-порт %s этой ноды\n' "$vpn_port"
}

run_remove() {
    local confirm configured_image=''

    if [[ $remove_confirmed != yes ]]; then
        [[ -t 0 ]] || fail 'Для неинтерактивного удаления передай --yes'
        confirm=$(read_setting "Удалить проект $project и каталог $project_dir? [y/N]" 'N')
        case "$confirm" in
            y|Y|yes|YES|да|ДА) ;;
            *) fail 'Удаление отменено' ;;
        esac
    fi

    configured_image=$(sed -n 's/^KTO_NODE_IMAGE=//p' "$project_dir/.env" | head -n 1)
    compose down --remove-orphans
    if [[ $configured_image == "${project}-local:xray-"* ]]; then
        docker image rm "$configured_image" >/dev/null 2>&1 || true
    fi
    rm -rf -- "$project_dir"
    printf 'Проект %s удалён\n' "$project"
}

if (( $# == 0 )); then
    if [[ ! -t 0 ]]; then
        usage
        exit 0
    fi
    set -- install
fi

action=$1
case "$action" in
    help|--help|-h) usage; exit 0 ;;
    install|start|stop|restart|status|logs|remove) shift ;;
    *) fail "Неизвестная команда: $action" ;;
esac

interactive_setup=no
if [[ $action == install && -t 0 ]] && (( $# == 0 )); then
    interactive_setup=yes
fi

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
project=remnanode-bypass
node_port=1337
vpn_port=14443
base_image=remnawave/node:2.8.0
patch_path=''
core_binary=''
secret_file=''
panel_bind=''
relay_bind=''
panel_ip=''
relay_ip=''
network=host
mode=patch
open_ufw=no
prepare_only=no
remove_confirmed=no

while (( $# > 0 )); do
    case "$1" in
        --stock|--bridge|--open-ufw|--prepare-only)
            [[ $action == install ]] || fail "Параметр $1 доступен только для install"
            case "$1" in
                --stock) mode=stock ;;
                --bridge) network=bridge ;;
                --open-ufw) open_ufw=yes ;;
                --prepare-only) prepare_only=yes ;;
            esac
            shift
            ;;
        --yes|-y)
            [[ $action == remove ]] || fail "Параметр $1 доступен только для remove"
            remove_confirmed=yes
            shift
            ;;
        --project|--node-port|--vpn-port|--node-image|--patch|--core-binary|--secret-file|--panel-bind|--relay-bind|--panel-ip|--relay-ip)
            [[ $# -ge 2 && -n $2 && $2 != --* ]] || fail "Отсутствует значение для $1"
            [[ $action == install || $1 == --project ]] || fail "Параметр $1 доступен только для install"
            case "$1" in
                --project) project=$2 ;;
                --node-port) node_port=$2 ;;
                --vpn-port) vpn_port=$2 ;;
                --node-image) base_image=$2 ;;
                --patch) patch_path=$2 ;;
                --core-binary) core_binary=$2 ;;
                --secret-file) secret_file=$2 ;;
                --panel-bind) panel_bind=$2 ;;
                --relay-bind) relay_bind=$2 ;;
                --panel-ip) panel_ip=$2 ;;
                --relay-ip) relay_ip=$2 ;;
            esac
            shift 2
            ;;
        *) fail "Неизвестный параметр: $1" ;;
    esac
done

command -v docker >/dev/null || fail 'Нужен Docker с Compose'
docker compose version >/dev/null

if [[ $interactive_setup == yes ]]; then
    read_install_settings
fi

[[ $project =~ ^[a-z][a-z0-9-]{2,47}$ && $project != remnanode && $project != remnawave ]] || fail 'Укажи отдельное имя проекта, например remnanode-bypass'
project_dir="/opt/$project"

if [[ $action == install ]]; then
    [[ $mode != stock || (-z $core_binary && -z $patch_path) ]] || fail 'Параметр --stock несовместим с --core-binary и --patch'
    [[ -z $core_binary || -z $patch_path ]] || fail 'Укажи либо --core-binary, либо --patch'
    run_install
else
    [[ -f $project_dir/compose.yml && -f $project_dir/.env && -f $project_dir/.kto-quota-node ]] || fail "Проект не найден: $project_dir"
    [[ $(cat -- "$project_dir/.kto-quota-node") == "kto-quota-node $project" ]] || fail "Проект не принадлежит установщику: $project_dir"
    case "$action" in
        start) compose up -d ;;
        stop) compose stop ;;
        restart) compose restart ;;
        status) compose ps ;;
        logs) compose logs --tail=100 node ;;
        remove) run_remove ;;
    esac
fi
