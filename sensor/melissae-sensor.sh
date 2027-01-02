#!/bin/bash

set -uo pipefail

WORKING_DIRECTORY=$(cd "$(dirname "$0")" && pwd)
cd "$WORKING_DIRECTORY" || exit 1
compose_cmd=()
COMPOSE_FILE="docker-compose.yml"
VERSION="2.18"
CONFIG_DIR="$WORKING_DIRECTORY/config"
CONFIG_FILE="$CONFIG_DIR/config.yml"
LEGACY_CONFIG_FILE="$WORKING_DIRECTORY/daemon/config.yml"
CERTS_DIR="$WORKING_DIRECTORY/certs"
LOGS_DIR="$WORKING_DIRECTORY/logs"
DATA_DIR="$WORKING_DIRECTORY/data"
PID_FILE="$WORKING_DIRECTORY/daemon/sensor.pid"
DAEMON_LOG="$WORKING_DIRECTORY/daemon/sensor.log"
VENV_PYTHON="$WORKING_DIRECTORY/daemon/.venv/bin/python"
FIREWALL_SCRIPT="$WORKING_DIRECTORY/melissae-firewall.sh"
SENSOR_UNIT="melissae-sensor.service"
EGRESS_UNIT="melissae-egress.service"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
WHITE='\033[1;37m'
GRAY='\033[0;90m'
BOLD='\033[1m'
DIM='\033[2m'
RESET='\033[0m'

info()    { echo -e "${BLUE}[*]${RESET} $1"; }
success() { echo -e "${GREEN}[✓]${RESET} $1"; }
warn()    { echo -e "${YELLOW}[!]${RESET} $1"; }
error()   { echo -e "${RED}[✗]${RESET} $1"; }
debug()   { echo -e "${GRAY}[~]${RESET} $1"; }

print_banner() {
    clear
    echo -e "${CYAN}"
    cat << 'EOF'
    ╔═══════════════════════════════════════════════════════════════════════════╗
    ║                                                                           ║
    ║  █▀▄▀█ ▄███▄   █    ▄█    ▄▄▄▄▄    ▄▄▄▄▄   ██   ▄███▄                     ║
    ║  █ █ █ █▀   ▀  █    ██   █     ▀▄ █     ▀▄ █ █  █▀   ▀                    ║
    ║  █ ▄ █ ██▄▄    █    ██ ▄  ▀▀▀▀▄ ▄  ▀▀▀▀▄   █▄▄█ ██▄▄                      ║
    ║  █   █ █▄   ▄▀ ███▄ ▐█  ▀▄▄▄▄▀   ▀▄▄▄▄▀    █  █ █▄   ▄▀                   ║
    ║     █  ▀███▀       ▀ ▐                        █ ▀███▀                     ║
    ║    ▀                                         █                            ║
    ║                                             ▀                             ║
    ║                                                                           ║
    ╚═══════════════════════════════════════════════════════════════════════════╝
EOF
    echo -e "${RESET}"
    echo -e "       ${CYAN}Melissae Sensor${RESET}         ${DIM}v${VERSION}${RESET}"
    echo -e "       ${DIM}Type 'help' for available commands${RESET}"
    echo
}

_migrate_config() {
    [ -f "$CONFIG_FILE" ] && return 0
    [ -f "$LEGACY_CONFIG_FILE" ] || return 0
    local modified=0
    if git -C "$WORKING_DIRECTORY" ls-files --error-unmatch daemon/config.yml >/dev/null 2>&1; then
        git -C "$WORKING_DIRECTORY" diff --quiet -- daemon/config.yml 2>/dev/null || modified=1
    elif grep -qF "$CERTS_DIR/" "$LEGACY_CONFIG_FILE" 2>/dev/null; then
        modified=1
    fi
    [ "$modified" = 1 ] || return 0
    mkdir -p "$CONFIG_DIR" || return 1
    (umask 077; cp "$LEGACY_CONFIG_FILE" "$CONFIG_FILE") || return 1
    git -C "$WORKING_DIRECTORY" checkout -- daemon/config.yml >/dev/null 2>&1 || true
    info "Configuration moved to config/config.yml"
}

_systemd_available() {
    command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]
}

_sensor_unit_installed() {
    _systemd_available && [ -f "/etc/systemd/system/$SENSOR_UNIT" ]
}

_docker_distro() {
    local id="" id_like=""
    if [ -r /etc/os-release ]; then
        id=$(. /etc/os-release && echo "${ID:-}")
        id_like=$(. /etc/os-release && echo "${ID_LIKE:-}")
    fi
    case "$id" in
        debian|ubuntu) echo "$id"; return 0 ;;
    esac
    case " $id_like " in
        *" ubuntu "*) echo "ubuntu"; return 0 ;;
        *" debian "*) echo "debian"; return 0 ;;
    esac
    error "Unsupported distribution '${id:-unknown}': install Docker manually, then re-run install"
    return 1
}

apply_firewall() {
    if [ ! -f "$FIREWALL_SCRIPT" ]; then
        error "Firewall script missing: $FIREWALL_SCRIPT"
        return 1
    fi
    if ! sudo bash "$FIREWALL_SCRIPT" apply; then
        error "Could not apply the egress firewall (iptables)"
        return 1
    fi
}

install_systemd_units() {
    if ! _systemd_available; then
        warn "systemd not available: the daemon will run with nohup and the firewall must be re-applied after a reboot (start does it)"
        return 0
    fi
    if [[ "$WORKING_DIRECTORY" =~ [[:space:]] ]]; then
        warn "Install path contains spaces: systemd units skipped (nohup fallback)"
        return 0
    fi
    local user group
    user=$(id -un)
    group=$(id -gn)

    sudo tee "/etc/systemd/system/$EGRESS_UNIT" > /dev/null << UNITEOF
[Unit]
Description=Melissae - egress firewall of the shell honeypots
DefaultDependencies=no
Wants=network-pre.target
Before=network-pre.target docker.service
After=local-fs.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/bash $FIREWALL_SCRIPT apply

[Install]
WantedBy=multi-user.target
UNITEOF

    sudo tee "/etc/systemd/system/$SENSOR_UNIT" > /dev/null << UNITEOF
[Unit]
Description=Melissae sensor daemon
Wants=network-online.target
After=network-online.target docker.service $EGRESS_UNIT

[Service]
Type=simple
User=$user
Group=$group
SupplementaryGroups=docker
WorkingDirectory=$WORKING_DIRECTORY/daemon
ExecStart=$VENV_PYTHON $WORKING_DIRECTORY/daemon/sensor_daemon.py --config $CONFIG_FILE
Restart=on-failure
RestartSec=5
StandardOutput=append:$DAEMON_LOG
StandardError=append:$DAEMON_LOG
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
UNITEOF

    sudo systemctl daemon-reload \
        && sudo systemctl enable "$EGRESS_UNIT" > /dev/null 2>&1 \
        && sudo systemctl enable "$SENSOR_UNIT" > /dev/null 2>&1 \
        && success "systemd units installed ($SENSOR_UNIT, $EGRESS_UNIT)" \
        || warn "Could not enable the systemd units"
}

ensure_persona() {
    local py
    py=$(command -v python3) || { error "python3 is required to draw the sensor persona"; return 1; }
    "$py" "$WORKING_DIRECTORY/persona.py" ensure \
        --env "$WORKING_DIRECTORY/.env" --web "$WORKING_DIRECTORY/persona/web" --log-gid "$(id -g)"
}

ensure_compose_cmd() {
    if [ ${#compose_cmd[@]} -gt 0 ]; then return 0; fi
    if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
        compose_cmd=(docker compose -f "$COMPOSE_FILE")
    elif command -v docker-compose >/dev/null 2>&1; then
        compose_cmd=(docker-compose -f "$COMPOSE_FILE")
    else
        error "Docker Compose not found. Run 'install' first."
        return 1
    fi
    if ! ensure_persona; then
        compose_cmd=()
        error "Sensor persona invalid: fix .env, then retry"
        return 1
    fi
}

_env_value() {
    local v
    v=$(grep -E "^$1=" "$WORKING_DIRECTORY/.env" 2>/dev/null | tail -1 | cut -d= -f2-)
    v="${v%\"}"; v="${v#\"}"
    printf '%s' "$v"
}

LEGACY_LOG_DIRS=("cve/CVE-2026-24061:telnetd" "cve/CVE-2021-41773:httpd")

_rekey_parser_state() {
    local state="$DATA_DIR/parser_state.json" moves=() out
    [ -f "$state" ] || return 0
    while [ $# -gt 0 ]; do moves+=(--move "$1"); shift; done
    if ! out=$(python3 "$WORKING_DIRECTORY/daemon/rekey_state.py" "$state" "${moves[@]}" 2>&1); then
        warn "Parser offsets not carried over ($out): moved logs will be read again, the manager drops the duplicates"
    fi
}

rename_legacy_log_dirs() {
    local pair old new moved=0 rekey=()
    for pair in "${LEGACY_LOG_DIRS[@]}"; do
        old="${pair%%:*}"; new="${pair##*:}"
        [ -d "$LOGS_DIR/$old" ] || continue
        if [ -e "$LOGS_DIR/$new" ]; then
            warn "Both logs/$old and logs/$new exist: merge them by hand"
            continue
        fi
        if [ "$moved" -eq 0 ]; then
            if ensure_compose_cmd 2>/dev/null && [ "$(get_running_count)" -gt 0 ]; then
                info "Stopping the modules while the CVE decoy logs are renamed..."
                "${compose_cmd[@]}" stop 2>/dev/null
            fi
            daemon_running && stop_daemon
        fi
        sudo mv "$LOGS_DIR/$old" "$LOGS_DIR/$new" || return 1
        rekey+=("$LOGS_DIR/$old:$LOGS_DIR/$new")
        moved=1
    done
    [ "$moved" -eq 1 ] && _rekey_parser_state "${rekey[@]}"
    [ -d "$LOGS_DIR/cve" ] && rmdir "$LOGS_DIR/cve" 2>/dev/null
    if [ -f "$CONFIG_FILE" ]; then
        sed -i.bak -e 's#"cve/CVE-2026-24061/auth.log"#"telnetd/auth.log"#' \
                   -e 's#"cve/CVE-2021-41773/access.log"#"httpd/access.log"#' "$CONFIG_FILE" \
            && rm -f "$CONFIG_FILE.bak"
    fi
    [ "$moved" -eq 1 ] && success "CVE decoy logs renamed (logs/telnetd, logs/httpd)"
    return 0
}

IMAGES_STAMP="$DATA_DIR/.images-rev"

_code_rev() {
    git -C "$WORKING_DIRECTORY" rev-parse HEAD 2>/dev/null
}

mark_images_current() {
    local rev
    rev=$(_code_rev) || return 0
    mkdir -p "$DATA_DIR" && printf '%s\n' "$rev" > "$IMAGES_STAMP"
}

ensure_images_current() {
    local rev
    rev=$(_code_rev) || return 0
    [ -n "$rev" ] || return 0
    [ "$(cat "$IMAGES_STAMP" 2>/dev/null)" = "$rev" ] && return 0
    info "Code changed since the decoy images were built: rebuilding them..."
    if ! "${compose_cmd[@]}" build; then
        error "Build failed: the modules were left as they are"
        return 1
    fi
    mark_images_current
}

ensure_logs_location() {
    local root
    root=$(_env_value LOGS_ROOT)
    if [ -z "$root" ]; then
        error "LOGS_ROOT missing from .env"
        return 1
    fi
    if [ -L "$LOGS_DIR" ]; then
        local target
        target=$(readlink "$LOGS_DIR")
        if [ "$target" != "$root" ]; then
            warn "logs links to $target, not LOGS_ROOT ($root): keeping $target"
        fi
        [ -d "$target" ] || sudo install -d -m 755 -o "$(id -u)" -g "$(id -g)" "$target" || return 1
        rename_legacy_log_dirs
        return
    fi
    info "Moving the decoy logs out of the repository path ($root)..."
    sudo install -d -m 755 -o "$(id -u)" -g "$(id -g)" "$root" || return 1
    if [ -d "$LOGS_DIR" ]; then
        if [ -n "$(ls -A "$LOGS_DIR" 2>/dev/null)" ]; then
            if ensure_compose_cmd 2>/dev/null && [ "$(get_running_count)" -gt 0 ]; then
                info "Stopping the modules while their logs move..."
                "${compose_cmd[@]}" stop 2>/dev/null
            fi
            if daemon_running; then
                stop_daemon
            fi
            local entry
            for entry in "$LOGS_DIR"/* "$LOGS_DIR"/.[!.]*; do
                [ -e "$entry" ] || continue
                if [ -e "$root/$(basename "$entry")" ]; then
                    error "$root/$(basename "$entry") already exists: move the logs by hand"
                    return 1
                fi
                sudo mv "$entry" "$root/" || return 1
            done
        fi
        rmdir "$LOGS_DIR" || { error "Could not replace $LOGS_DIR with a link"; return 1; }
    fi
    ln -s "$root" "$LOGS_DIR" || return 1
    _rekey_parser_state
    success "Decoy logs now in $root (sensor/logs links there)"
    rename_legacy_log_dirs
}

cmd_persona() {
    local action="${1:-show}"
    case "$action" in
        show)
            ensure_persona >/dev/null || return 1
            echo
            echo -e "${BOLD}${WHITE}   DECOY PERSONA${RESET}  ${DIM}(.env, unique to this sensor)${RESET}"
            echo -e "${DIM}   ─────────────────────────────────────────────────${RESET}"
            python3 "$WORKING_DIRECTORY/persona.py" show --env "$WORKING_DIRECTORY/.env" \
                --web "$WORKING_DIRECTORY/persona/web" | sed 's/^/   /'
            echo
            echo -e "${DIM}   FTP passive ports must be reachable from the internet (cloud firewall / security group).${RESET}"
            echo -e "${DIM}   Edit .env to pin a value, then 'restart'.${RESET}"
            echo
            ;;
        rotate)
            warn "This draws new accounts, hostname, web page and FTP ports for every decoy. The bait account is kept."
            local confirm
            read -r -p "Rotate the persona? (yes/no): " confirm
            [ "$confirm" = "yes" ] || { info "Cancelled"; return 0; }
            python3 "$WORKING_DIRECTORY/persona.py" rotate --env "$WORKING_DIRECTORY/.env" \
                --web "$WORKING_DIRECTORY/persona/web" --log-gid "$(id -g)" || return 1
            success "New persona drawn: run 'restart' to apply it"
            ;;
        *)
            warn "Usage: persona [show|rotate]"
            return 1
            ;;
    esac
}

get_running_count() {
    ensure_compose_cmd 2>/dev/null || { echo "0"; return; }
    local count
    count=$("${compose_cmd[@]}" ps --format '{{.Service}}' 2>/dev/null | grep -v '^melissae_guard$' | grep -c "melissae_" 2>/dev/null || true)
    echo "${count:-0}" | tr -d '[:space:]'
}

get_sensor_id() {
    if [ -f "$CONFIG_FILE" ]; then
        grep "^sensor_id:" "$CONFIG_FILE" 2>/dev/null | awk '{print $2}' | tr -d '"' || echo "?"
    else
        echo "?"
    fi
}

get_prompt() {
    local running_count sensor_id
    running_count=$(get_running_count 2>/dev/null || echo "?")
    sensor_id=$(get_sensor_id)
    # \x01 and \x02 keep the colors out of the line width: without them long commands are drawn over each other
    echo -e "\x01${BOLD}${CYAN}\x02sensor:${sensor_id}\x01${RESET}\x02 \x01${DIM}\x02[${running_count} active]\x01${RESET}\x02 \x01${CYAN}\x02>\x01${RESET}\x02 "
}

MODULE_REGISTRY=(
    "ssh|melissae_ssh|22|SSH Honeypot (OpenSSH)"
    "ftp|melissae_ftp|21|FTP Honeypot (vsftpd)"
    "http|melissae_proxy|80|HTTP Honeypot (nginx site)"
    "modbus|melissae_modbus|502|Modbus/TCP ICS Honeypot"
    "mqtt|melissae_mqtt|1883|MQTT Broker Honeypot"
    "telnet|melissae_telnet|23|Telnet Honeypot"
    "cve-2026-24061|melissae_cve_2026_24061|23|CVE-2026-24061 Telnet Auth Bypass"
    "cve-2021-41773|melissae_cve_2021_41773|8080|CVE-2021-41773/42013 Apache Path Traversal + RCE"
    "cve-2025-55182|melissae_cve_2025_55182|80|CVE-2025-55182 React2Shell (Next.js RCE)"
    "mcp|melissae_mcp|8000|MCP Server Honeypot (AI agent tools)"
    "mysql|melissae_mysql|3306|MySQL Database Honeypot"
    "redis|melissae_redis|6379|Redis Honeypot (open, no password)"
)

_mod_field() {
    local name="$1" idx="$2"
    for entry in "${MODULE_REGISTRY[@]}"; do
        IFS='|' read -r n s p d <<< "$entry"
        if [ "$n" = "$name" ]; then
            case "$idx" in
                0) echo "$n" ;; 1) echo "$s" ;; 2) echo "$p" ;; 3) echo "$d" ;;
            esac
            return 0
        fi
    done
    return 1
}

# The containers of a module: some need two
_mod_services() {
    case "$1" in
        http)         echo "melissae_web melissae_proxy" ;;
        mysql|redis)  echo "melissae_$1 melissae_$1_relay" ;;
        *)            _mod_field "$1" 1 ;;
    esac
}

_mod_log_file() {
    case "$1" in
        ssh)              echo "ssh/sshd.log" ;;
        ftp)              echo "ftp/vsftpd.log" ;;
        http)             echo "web/access.log" ;;
        modbus)           echo "modbus/modbus.log" ;;
        mqtt)             echo "mqtt/mosquitto.log" ;;
        telnet)           echo "telnet/auth.log" ;;
        cve-2026-24061)   echo "telnetd/auth.log" ;;
        cve-2021-41773)   echo "httpd/access.log" ;;
        cve-2025-55182)   echo "nextjs/access.log" ;;
        mcp)              echo "mcp/access.log" ;;
        mysql)            echo "mysql/access.log" ;;
        redis)            echo "redis/access.log" ;;
        *)                return 1 ;;
    esac
}

_mod_enabled() {
    local name="$1"
    if [ ! -f "$CONFIG_FILE" ]; then return 1; fi
    grep -qi "true" < <(awk -v mod="$name" '
        /^  [a-zA-Z]/ { current = $1; gsub(/:/, "", current) }
        current == mod && /enabled:/ { print $2; exit }
    ' "$CONFIG_FILE")
}

_mod_running() {
    local service="$1"
    ensure_compose_cmd 2>/dev/null || return 1
    grep -qx "$service" < <("${compose_cmd[@]}" ps --format '{{.Service}}' 2>/dev/null)
}

_detect_leftovers() {
    local -A wanted
    local name service port desc found=0
    while IFS='|' read -r name service port desc; do
        _mod_enabled "$name" && wanted[$port]="$name"
    done < <(printf '%s\n' "${MODULE_REGISTRY[@]}")
    while IFS='|' read -r name service port desc; do
        if [ -n "${wanted[$port]:-}" ] && ! _mod_enabled "$name" && _mod_running "$service"; then
            error "'$name' is disabled but still holds port $port, which '${wanted[$port]}' needs: run 'stop $name'"
            found=1
        fi
    done < <(printf '%s\n' "${MODULE_REGISTRY[@]}")
    return "$found"
}

_detect_conflicts() {
    local -A port_map
    local conflicts=()
    for entry in "${MODULE_REGISTRY[@]}"; do
        IFS='|' read -r name service port desc <<< "$entry"
        if _mod_enabled "$name"; then
            if [ -n "${port_map[$port]:-}" ]; then
                conflicts+=("Port $port: ${port_map[$port]} ↔ $name")
            else
                port_map[$port]="$name"
            fi
        fi
    done
    if [ ${#conflicts[@]} -gt 0 ]; then
        echo
        error "Port conflicts detected:"
        for c in "${conflicts[@]}"; do
            echo -e "   ${RED}⚠${RESET}  $c"
        done
        echo -e "${DIM}   Disable one of the conflicting modules with: disable <module>${RESET}"
        echo
        return 1
    fi
    return 0
}

cmd_help() {
    echo
    echo -e "${BOLD}${WHITE}CORE COMMANDS${RESET}"
    echo -e "  ${CYAN}status${RESET}                       Show all containers + daemon status"
    echo -e "  ${CYAN}start${RESET} [module|all]            Start honeypots + sensor daemon"
    echo -e "  ${CYAN}stop${RESET} [module|all]             Stop modules"
    echo -e "  ${CYAN}restart${RESET} [module|all]          Restart modules"
    echo -e "  ${CYAN}build${RESET}                        Rebuild containers"
    echo -e "  ${CYAN}update${RESET}                       Git pull, rebuild, prompt to restart"
    echo
    echo -e "${BOLD}${WHITE}MODULES${RESET}"
    echo -e "  ${CYAN}list${RESET}                         List available modules with status"
    echo -e "  ${CYAN}enable${RESET} <module>...           Enable modules in configuration"
    echo -e "  ${CYAN}disable${RESET} <module>...          Disable modules in configuration"
    echo
    echo -e "${BOLD}${WHITE}MONITORING${RESET}"
    echo -e "  ${CYAN}buffer${RESET}                       Show SQLite buffer status"
    echo -e "  ${CYAN}test-connection${RESET}              Test mTLS connectivity to manager"
    echo -e "  ${CYAN}logs${RESET} <module> [count]         Show local raw logs for a module"
    echo -e "  ${CYAN}daemon-log${RESET} [count]            Show sensor daemon log"
    echo
    echo -e "${BOLD}${WHITE}MANAGEMENT${RESET}"
    echo -e "  ${CYAN}install${RESET} <url> <token> <pin>   Install sensor and enroll with manager"
    echo -e "  ${CYAN}firewall${RESET} [status|apply]       Egress firewall of the shell honeypots"
    echo -e "  ${CYAN}persona${RESET} [show|rotate]         Decoy accounts, hostname, web page, database and FTP ports"
    echo
    echo -e "${BOLD}${WHITE}SHELL${RESET}"
    echo -e "  ${CYAN}clear${RESET}                        Clear screen"
    echo -e "  ${CYAN}banner${RESET}                       Show banner"
    echo -e "  ${CYAN}version${RESET}                      Show version"
    echo -e "  ${CYAN}exit${RESET}                         Exit console"
    echo
}

cmd_install() {
    if [ $# -lt 3 ]; then
        warn "Usage: install <manager-url> <enrollment-token> <manager-pin>"
        echo -e "${DIM}  Copy the exact command printed by 'enroll' on the manager, e.g.:"
        echo -e "  install https://192.168.1.10:8443 a1b2c3d4e5... sha256//AbCd...=${RESET}"
        return 1
    fi
    local manager_url="${1%/}"
    local token="$2"
    local manager_pin="$3"

    if [[ ! "$manager_url" =~ ^https://[A-Za-z0-9.:_-]+(:[0-9]{1,5})?$ ]] && [[ ! "$manager_url" =~ ^https://\[[0-9A-Fa-f:.]+\](:[0-9]{1,5})?$ ]]; then
        error "Invalid manager URL (expected https://<host>:8443)"
        return 1
    fi
    if [[ ! "$token" =~ ^[a-f0-9]{64}$ ]]; then
        error "Invalid enrollment token (64 hex characters expected)"
        return 1
    fi
    if [[ ! "$manager_pin" =~ ^sha256//[A-Za-z0-9+/]{43}=$ ]]; then
        error "Invalid manager pin (expected sha256//<base64>, as printed by 'enroll')"
        return 1
    fi

    echo
    info "Starting Melissae Sensor installation..."
    echo

    info "Installing prerequisites..."
    sudo apt-get update > /dev/null 2>&1
    sudo apt-get install -y ca-certificates curl jq openssl python3 iptables > /dev/null 2>&1

    if ! command -v uv >/dev/null 2>&1; then
        info "Installing uv..."
        curl -LsSf https://astral.sh/uv/install.sh | sh > /dev/null 2>&1
        export PATH="$HOME/.local/bin:$PATH"
    fi

    info "Setting up Python environment..."
    uv venv "$WORKING_DIRECTORY/daemon/.venv" --quiet 2>/dev/null
    uv pip install --quiet -r "$WORKING_DIRECTORY/daemon/requirements.txt" -p "$WORKING_DIRECTORY/daemon/.venv/bin/python" 2>/dev/null
    success "Prerequisites installed"

    if command -v docker >/dev/null 2>&1 && docker --version >/dev/null 2>&1; then
        info "Docker already installed"
    else
        info "Installing Docker..."
        local docker_distro
        docker_distro=$(_docker_distro) || return 1
        sudo install -m 0755 -d /etc/apt/keyrings > /dev/null 2>&1
        sudo curl -fsSL "https://download.docker.com/linux/${docker_distro}/gpg" -o /etc/apt/keyrings/docker.asc > /dev/null 2>&1
        sudo chmod a+r /etc/apt/keyrings/docker.asc > /dev/null 2>&1
        echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/${docker_distro} $(. /etc/os-release && echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}") stable" | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null 2>&1
        sudo apt-get update > /dev/null 2>&1
        sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin > /dev/null 2>&1
        sudo systemctl enable --now docker > /dev/null 2>&1
        success "Docker installed"
    fi

    info "Enrolling with manager..."
    mkdir -p "$CERTS_DIR"

    local enroll_url="${manager_url}/api/enroll"
    local curl_err
    curl_err=$(mktemp)
    local response
    response=$(curl -sS -k --pinnedpubkey "$manager_pin" --proto '=https' \
        --connect-timeout 15 --max-time 60 \
        -X POST "$enroll_url" \
        -H "Content-Type: application/json" \
        -d "{\"token\": \"$token\"}" \
        -w "\n%{http_code}" 2>"$curl_err")
    local curl_rc=$?

    local http_code body
    http_code=$(echo "$response" | tail -1)
    body=$(echo "$response" | sed '$d')

    if [ "$curl_rc" = "90" ]; then
        error "Manager public key does not match the pin: enrollment aborted (possible interception, or wrong pin)"
        rm -f "$curl_err"
        return 1
    fi
    if [ "$http_code" != "200" ]; then
        error "Enrollment failed (HTTP $http_code)"
        [ -s "$curl_err" ] && echo -e "${DIM}$(cat "$curl_err")${RESET}"
        echo "$body" | head -5
        rm -f "$curl_err"
        return 1
    fi
    rm -f "$curl_err"

    local sensor_id manager_cn
    sensor_id=$(echo "$body" | jq -r '.sensor_id' 2>/dev/null)
    if [[ ! "$sensor_id" =~ ^[A-Za-z0-9_-]{1,64}$ ]]; then
        error "Invalid enrollment response"
        return 1
    fi
    manager_cn=$(echo "$body" | jq -r '.manager_cn // empty' 2>/dev/null)
    if [[ ! "$manager_cn" =~ ^[A-Za-z0-9._:-]{1,253}$ ]]; then
        manager_cn=""
    fi

    (umask 077; echo "$body" | jq -r '.sensor_key' 2>/dev/null | base64 -d > "$CERTS_DIR/sensor.key")
    echo "$body" | jq -r '.ca_crt' 2>/dev/null | base64 -d > "$CERTS_DIR/ca.crt"
    echo "$body" | jq -r '.sensor_crt' 2>/dev/null | base64 -d > "$CERTS_DIR/sensor.crt"
    chmod 600 "$CERTS_DIR/sensor.key"

    if ! openssl x509 -in "$CERTS_DIR/sensor.crt" -noout 2>/dev/null; then
        error "Invalid sensor certificate received"
        return 1
    fi
    if ! openssl x509 -in "$CERTS_DIR/ca.crt" -noout 2>/dev/null; then
        error "Invalid CA certificate received"
        return 1
    fi
    if ! openssl verify -CAfile "$CERTS_DIR/ca.crt" "$CERTS_DIR/sensor.crt" >/dev/null 2>&1; then
        error "Sensor certificate is not signed by the received CA"
        return 1
    fi
    local crt_pub key_pub
    crt_pub=$(openssl x509 -in "$CERTS_DIR/sensor.crt" -noout -pubkey 2>/dev/null)
    key_pub=$(openssl pkey -in "$CERTS_DIR/sensor.key" -pubout 2>/dev/null)
    if [ -z "$crt_pub" ] || [ "$crt_pub" != "$key_pub" ]; then
        error "Sensor private key does not match its certificate"
        return 1
    fi

    success "Enrolled as '$sensor_id' — certificates saved"

    info "Generating configuration..."
    mkdir -p "$DATA_DIR" "$LOGS_DIR" "$CONFIG_DIR"
    local expected_cn_line=""
    [ -n "$manager_cn" ] && expected_cn_line="  expected_cn: \"$manager_cn\""
    local entry name kept_modules=()
    for entry in "${MODULE_REGISTRY[@]}"; do
        name="${entry%%|*}"
        _mod_enabled "$name" && kept_modules+=("$name")
    done
    (umask 077; cat > "$CONFIG_FILE") << CFGEOF
sensor_id: "$sensor_id"

manager:
  url: "$manager_url"
  ca_cert: "$CERTS_DIR/ca.crt"
$expected_cn_line

sensor:
  cert: "$CERTS_DIR/sensor.crt"
  key: "$CERTS_DIR/sensor.key"
  health_port: 8444

push:
  interval_seconds: 10
  batch_size: 500
  retry_max_seconds: 300

buffer:
  db_path: "$DATA_DIR/buffer.db"
  max_size_mb: 512

logs_dir: "$LOGS_DIR"
state_path: "$DATA_DIR/parser_state.json"

modules:
  ssh:
    enabled: false
    log_path: "ssh/sshd.log"
  ftp:
    enabled: false
    log_path: "ftp/vsftpd.log"
  http:
    enabled: false
    log_path: "web/access.log"
  modbus:
    enabled: false
    log_path: "modbus/modbus.log"
  mqtt:
    enabled: false
    log_path: "mqtt/mosquitto.log"
  telnet:
    enabled: false
    log_path: "telnet/auth.log"
  cve-2026-24061:
    enabled: false
    log_path: "telnetd/auth.log"
  cve-2021-41773:
    enabled: false
    log_path: "httpd/access.log"
  cve-2025-55182:
    enabled: false
    log_path: "nextjs/access.log"
  mcp:
    enabled: false
    log_path: "mcp/access.log"
  mysql:
    enabled: false
    log_path: "mysql/access.log"
  redis:
    enabled: false
    log_path: "redis/access.log"
CFGEOF
    success "Config written: $CONFIG_FILE"
    if [ ${#kept_modules[@]} -gt 0 ]; then
        cmd_enable "${kept_modules[@]}" >/dev/null || warn "Some modules could not be enabled again: check 'list'"
        info "Modules still enabled: ${kept_modules[*]}"
    fi

    info "Testing mTLS connection to manager..."
    local test_result
    test_result=$(curl -s -o /dev/null -w "%{http_code}" --max-time 15 \
        --cert "$CERTS_DIR/sensor.crt" \
        --key "$CERTS_DIR/sensor.key" \
        --cacert "$CERTS_DIR/ca.crt" \
        "${manager_url}/api/ingest" 2>/dev/null)

    if [ "$test_result" = "405" ] || [ "$test_result" = "200" ]; then
        success "mTLS connection verified (HTTP $test_result)"
    else
        warn "mTLS test returned HTTP $test_result — connection may not be ready yet"
    fi

    echo
    info "Installing the egress firewall of the shell honeypots..."
    if apply_firewall; then
        success "Egress firewall active (shell honeypots cannot open outbound connections)"
    fi
    install_systemd_units

    echo
    info "Drawing the decoy persona (accounts, hostname, web page, FTP passive ports)..."
    if ensure_persona; then
        success "Persona saved to .env (chmod 600): see it with 'persona'"
    else
        warn "Persona not drawn: fix .env, then run 'persona'"
    fi

    echo
    configure_admin_ssh_port

    if daemon_running; then
        echo
        info "Restarting the sensor daemon with its new certificate..."
        stop_daemon && start_daemon
    fi

    echo
    success "Sensor installation complete!"
    echo
    echo -e "${CYAN}Next steps:${RESET}"
    echo -e "  1. ${WHITE}sudo usermod -aG docker $(id -un)${RESET} then re-login"
    echo -e "  2. See the modules with ${WHITE}list${RESET}"
    echo -e "  3. ${WHITE}enable <module>...${RESET} with the decoys you want: a new sensor has none enabled"
    echo -e "  4. ${WHITE}start${RESET} to launch honeypots + sensor daemon"
    echo
}

configure_admin_ssh_port() {
    local sshd_config=/etc/ssh/sshd_config marker="# Melissae: admin SSH port"
    local current_port
    current_port=$(sudo awk '$1 == "Port" && $2 ~ /^[0-9]+$/ {print $2; exit}' "$sshd_config" 2>/dev/null)
    if sudo grep -qxF "$marker" "$sshd_config" 2>/dev/null || { [ -n "$current_port" ] && [ "$current_port" != "22" ]; }; then
        info "Admin SSH port already configured (${current_port:-custom}) — unchanged"
        return 0
    fi

    info "Configuring admin SSH port..."
    local random_port=$((RANDOM % 10000 + 20000))
    sudo sed -i '/^Port /s/^/#/' "$sshd_config" > /dev/null 2>&1
    printf '%s\nPort %s\n' "$marker" "$random_port" | sudo tee -a "$sshd_config" > /dev/null 2>&1
    success "SSH admin port: $random_port"

    local answer=""
    read -r -p "Restart SSH now? (yes/no): " answer
    if [ "$answer" = "yes" ]; then
        sudo systemctl disable --now ssh.socket > /dev/null 2>&1
        { sudo systemctl restart ssh || sudo systemctl restart sshd; } > /dev/null 2>&1
        success "SSH restarted"
    fi
}

# After a reboot the PID may belong to another program
_nohup_daemon_running() {
    local pid
    [ -f "$PID_FILE" ] && pid=$(cat "$PID_FILE") && [[ "$pid" =~ ^[0-9]+$ ]] \
        && kill -0 "$pid" 2>/dev/null && grep -qa sensor_daemon.py "/proc/$pid/cmdline" 2>/dev/null
}

_unit_daemon_running() {
    _sensor_unit_installed && systemctl is-active --quiet "$SENSOR_UNIT"
}

daemon_running() {
    _unit_daemon_running || _nohup_daemon_running
}

daemon_pid() {
    if _unit_daemon_running; then
        systemctl show -p MainPID --value "$SENSOR_UNIT" 2>/dev/null
    else
        cat "$PID_FILE" 2>/dev/null
    fi
}

DAEMON_STAMP="$DATA_DIR/.daemon-code"

_daemon_code() {
    cat "$WORKING_DIRECTORY"/daemon/*.py | cksum
}

start_daemon() {
    if daemon_running; then
        if [ "$(cat "$DAEMON_STAMP" 2>/dev/null)" = "$(_daemon_code)" ]; then
            info "Sensor daemon already running (PID $(daemon_pid))"
            return 0
        fi
        info "Code changed since the sensor daemon was started: restarting it..."
        stop_daemon
    fi
    if [ ! -f "$CONFIG_FILE" ]; then
        error "Sensor not configured. Run 'install' first."
        return 1
    fi
    mkdir -p "$DATA_DIR" "$LOGS_DIR"
    info "Starting sensor daemon on host..."
    if [ ! -f "$VENV_PYTHON" ]; then
        error "Python venv not found. Run 'install' first."
        return 1
    fi
    if _systemd_available && ! _sensor_unit_installed; then
        install_systemd_units
    fi
    if _sensor_unit_installed; then
        if _nohup_daemon_running; then
            kill "$(cat "$PID_FILE")" 2>/dev/null
            sleep 2
        fi
        rm -f "$PID_FILE"
        if sudo systemctl start "$SENSOR_UNIT" && sleep 1 && systemctl is-active --quiet "$SENSOR_UNIT"; then
            _daemon_code > "$DAEMON_STAMP"
            success "Sensor daemon started ($SENSOR_UNIT, PID $(daemon_pid)) — log: daemon/sensor.log"
            return 0
        fi
        error "Sensor daemon failed to start — check daemon/sensor.log and 'journalctl -u $SENSOR_UNIT'"
        return 1
    fi
    nohup "$VENV_PYTHON" "$WORKING_DIRECTORY/daemon/sensor_daemon.py" \
        --config "$CONFIG_FILE" \
        >> "$DAEMON_LOG" 2>&1 &
    local pid=$!
    echo "$pid" > "$PID_FILE"
    sleep 1
    if kill -0 "$pid" 2>/dev/null; then
        _daemon_code > "$DAEMON_STAMP"
        success "Sensor daemon started (PID $pid) — log: daemon/sensor.log"
    else
        error "Sensor daemon failed to start — check daemon/sensor.log"
        rm -f "$PID_FILE"
        return 1
    fi
}

stop_daemon() {
    if ! daemon_running; then
        info "Sensor daemon not running"
        return 0
    fi
    if _unit_daemon_running; then
        info "Stopping sensor daemon ($SENSOR_UNIT)..."
        sudo systemctl stop "$SENSOR_UNIT"
        _nohup_daemon_running || { success "Sensor daemon stopped"; return 0; }
    fi
    local pid
    pid=$(cat "$PID_FILE")
    info "Stopping sensor daemon (PID $pid)..."
    kill "$pid" 2>/dev/null
    local i=0
    while kill -0 "$pid" 2>/dev/null && [ $i -lt 10 ]; do
        sleep 1
        i=$((i + 1))
    done
    if kill -0 "$pid" 2>/dev/null; then
        kill -9 "$pid" 2>/dev/null
    fi
    rm -f "$PID_FILE"
    success "Sensor daemon stopped"
}

cmd_status() {
    if ! ensure_compose_cmd; then return 1; fi
    echo
    echo -e "${BOLD}${WHITE}   SENSOR DAEMON${RESET}"
    echo -e "${DIM}   ─────────────────────────────────────────────────${RESET}"
    if daemon_running; then
        echo -e "   ${GREEN}●${RESET}  daemon                    ${DIM}PID $(daemon_pid)${RESET}"
    else
        echo -e "   ${RED}○${RESET}  daemon                    ${DIM}not running${RESET}"
    fi
    if sudo -n bash "$FIREWALL_SCRIPT" status >/dev/null 2>&1; then
        echo -e "   ${GREEN}●${RESET}  egress firewall           ${DIM}shell honeypots isolated${RESET}"
    elif sudo -n true 2>/dev/null; then
        echo -e "   ${RED}○${RESET}  egress firewall           ${DIM}INACTIVE — 'start' applies it${RESET}"
    fi
    echo
    echo -e "${BOLD}${WHITE}   HONEYPOT SERVICES${RESET}"
    echo -e "${DIM}   ─────────────────────────────────────────────────${RESET}"

    local entries disabled=" " entry name service
    for entry in "${MODULE_REGISTRY[@]}"; do
        IFS='|' read -r name service _ <<< "$entry"
        _mod_enabled "$name" || disabled+="$service "
    done
    _mod_enabled http || disabled+="melissae_web "
    entries=$("${compose_cmd[@]}" ps --all --format '{{.Service}}|{{.State}}|{{.Health}}' 2>/dev/null)
    if [ -z "$entries" ]; then
        warn "   No services running."
        echo
        return 0
    fi

    while IFS='|' read -r svc state health; do
        [ -z "$svc" ] && continue
        local icon color
        if grep -Eqi "up|running" <<< "$state"; then
            icon="●"; color="${GREEN}"
        else
            [[ "$disabled" != *" $svc "* ]] || continue
            icon="○"; color="${RED}"
        fi
        printf "   ${color}%s${RESET}  %-24s  ${DIM}%s${RESET}\n" "$icon" "$svc" "${health:-$state}"
    done <<< "$entries"
    echo
}

cmd_list() {
    echo
    echo -e "${BOLD}${WHITE}   AVAILABLE MODULES${RESET}"
    echo -e "${DIM}   ─────────────────────────────────────────────────${RESET}"
    printf "   ${DIM}%-18s %-8s %-10s %-10s %s${RESET}\n" "MODULE" "PORT" "CONFIG" "STATUS" "DESCRIPTION"
    echo -e "${DIM}   ─────────────────────────────────────────────────${RESET}"

    for entry in "${MODULE_REGISTRY[@]}"; do
        IFS='|' read -r name service port desc <<< "$entry"

        local cfg_icon cfg_text
        if [ ! -f "$CONFIG_FILE" ]; then
            cfg_icon="${GRAY}?${RESET}"; cfg_text="no config"
        elif _mod_enabled "$name"; then
            cfg_icon="${GREEN}✓${RESET}"; cfg_text="enabled"
        else
            cfg_icon="${GRAY}○${RESET}"; cfg_text="disabled"
        fi

        local run_icon run_text
        if _mod_running "$service" 2>/dev/null; then
            run_icon="${GREEN}●${RESET}"; run_text="running"
        else
            run_icon="${RED}○${RESET}"; run_text="stopped"
        fi

        printf "   %-18s %-8s ${cfg_icon} %-10s ${run_icon} %-10s ${DIM}%s${RESET}\n" \
            "$name" ":$port" "$cfg_text" "$run_text" "$desc"
    done

    echo
    _detect_conflicts 2>/dev/null || true
}

_check_module_names() {
    local name unknown=()
    for name in "$@"; do
        _mod_field "$name" 0 >/dev/null 2>&1 || unknown+=("$name")
    done
    if [ ${#unknown[@]} -gt 0 ]; then
        error "Unknown module: ${unknown[*]}"
        echo -e "${DIM}  Nothing was changed. Use 'list' to see available modules${RESET}"
        return 1
    fi
    if [ ! -f "$CONFIG_FILE" ]; then
        error "Config file not found. Run 'install' first."
        return 1
    fi
}

cmd_enable() {
    if [ $# -eq 0 ]; then
        warn "Usage: enable <module> [module...]"
        return 1
    fi
    _check_module_names "$@" || return 1
    local name rc=0
    for name in "$@"; do
        if grep -q "^  $name:" "$CONFIG_FILE"; then
            sed -i "/^  $name:/,/enabled:/{s/enabled: false/enabled: true/}" "$CONFIG_FILE"
        else
            sed -i "/^modules:/a\\  $name:\\n    enabled: true\\n    log_path: \"$(_mod_log_file "$name")\"" "$CONFIG_FILE"
        fi
        if _mod_enabled "$name"; then
            success "Module '$name' enabled"
        else
            error "Module '$name' could not be enabled: check the modules section of $CONFIG_FILE"
            rc=1
        fi
    done

    _detect_conflicts 2>/dev/null || true
    if { _mod_enabled mcp || _mod_enabled http; } && ! _mod_enabled ssh && ! _mod_enabled telnet \
        && ! _mod_enabled mysql && ! _mod_enabled redis; then
        warn "The http and mcp decoys give away an account that only the ssh, telnet, mysql and redis decoys accept"
        echo -e "${DIM}  Enable one of them to see what attackers do with it${RESET}"
    fi
    return "$rc"
}

cmd_disable() {
    if [ $# -eq 0 ]; then
        warn "Usage: disable <module> [module...]"
        return 1
    fi
    _check_module_names "$@" || return 1
    local name
    for name in "$@"; do
        sed -i "/^  $name:/,/enabled:/{s/enabled: true/enabled: false/}" "$CONFIG_FILE"
        success "Module '$name' disabled"
        if _mod_running "$(_mod_field "$name" 1)" 2>/dev/null; then
            warn "It is still running and its events are no longer collected: run 'stop $name'"
        fi
    done
}

cmd_start() {
    if ! ensure_compose_cmd; then return 1; fi
    local target="${1:-all}" up_rc=0 daemon_rc=0

    if [ "$target" = "all" ]; then
        if ! _detect_conflicts; then
            error "Resolve port conflicts before starting. Use 'disable <module>' to fix."
            return 1
        fi
        _detect_leftovers || return 1

        local services=() containers
        for entry in "${MODULE_REGISTRY[@]}"; do
            IFS='|' read -r name service port desc <<< "$entry"
            if _mod_enabled "$name"; then
                read -r -a containers <<< "$(_mod_services "$name")"
                services+=("${containers[@]}")
            fi
        done

        if [ ${#services[@]} -eq 0 ]; then
            warn "No modules enabled. Use 'enable <module>...' or 'list' to see available modules."
            return 1
        fi

        ensure_logs_location || return 1
        ensure_images_current || return 1
        mkdir -p "$LOGS_DIR"/{ssh,ftp,web,modbus,mqtt,telnet,telnetd,httpd,nextjs,mcp,mysql,redis,files}

        _ensure_shell_isolation "${services[@]}" || return 1
        info "Starting ${#services[@]} enabled services..."
        "${compose_cmd[@]}" up --detach --quiet-pull "${services[@]}" 2>&1 || up_rc=$?
        docker network rm sensor_cve_isolated >/dev/null 2>&1 || true
        docker rm -f melissae_apache1 melissae_apache2 >/dev/null 2>&1 || true
        start_daemon || daemon_rc=1
    else
        local service
        service=$(_mod_field "$target" 1 2>/dev/null)
        if [ -z "$service" ]; then
            error "Unknown module: $target"
            echo -e "${DIM}  Use 'list' to see available modules${RESET}"
            return 1
        fi

        if ! _mod_enabled "$target"; then
            warn "Module '$target' is not enabled: it will run but its logs will not be collected."
            echo -e "${DIM}  Run 'enable $target' to collect them${RESET}"
        fi

        _ensure_shell_isolation "$service" || return 1
        ensure_logs_location || return 1
        ensure_images_current || return 1
        mkdir -p "$LOGS_DIR"/{ssh,ftp,web,modbus,mqtt,telnet,telnetd,httpd,nextjs,mcp,mysql,redis,files}
        info "Starting $target..."
        local services name
        read -r -a services <<< "$(_mod_services "$target")"
        services+=("${RENEWED_SERVICES[@]}")
        if [ "$target" = "mcp" ]; then
            for name in ssh telnet; do
                _mod_running "$(_mod_field "$name" 1)" && services+=("$(_mod_field "$name" 1)")
            done
        fi
        "${compose_cmd[@]}" up --detach --quiet-pull "${services[@]}" 2>&1 || up_rc=$?
    fi
    if [ "$up_rc" != 0 ]; then
        error "Some services failed to start: check the error above and 'status'"
        return 1
    fi
    if [ "$daemon_rc" != 0 ]; then
        error "The honeypots run, but no event is sent to the manager until the daemon starts"
        return 1
    fi
    success "Services started"
}

_ensure_shell_isolation() {
    local svc needs=0
    for svc in "$@"; do
        case "$svc" in
            melissae_ssh|melissae_telnet|melissae_mcp|melissae_mysql|melissae_redis|melissae_cve_*) needs=1 ;;
        esac
    done
    [ "$needs" = 1 ] || return 0
    if ! apply_firewall; then
        error "Shell honeypots not started: they must not run without the egress firewall"
        return 1
    fi
    _renew_shell_network
}

SHELL_SERVICES=(melissae_ssh melissae_telnet melissae_mcp melissae_mysql melissae_mysql_relay melissae_redis
                melissae_redis_relay melissae_cve_2026_24061 melissae_cve_2021_41773 melissae_cve_2025_55182)

# Docker cannot change the addresses of a network: it is made again, with the decoys on it.
# RENEWED_SERVICES tells which ones were running
RENEWED_SERVICES=()
_renew_shell_network() {
    local wanted id current
    RENEWED_SERVICES=()
    wanted=$(_env_value SHELL_SUBNET)
    for id in $(docker network ls -q --filter label=com.docker.compose.network=melissae_shells 2>/dev/null); do
        [ "$(docker network inspect -f '{{index .Options "com.docker.network.bridge.name"}}' "$id" 2>/dev/null)" = melissae-sh0 ] || continue
        current=$(docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}}{{end}}' "$id" 2>/dev/null)
        [ "$current" != "$wanted" ] || continue
        info "New addresses for the shell honeypots ($wanted): their network is made again..."
        mapfile -t RENEWED_SERVICES < <("${compose_cmd[@]}" ps --services --status running 2>/dev/null \
            | grep -xF "$(printf '%s\n' "${SHELL_SERVICES[@]}")")
        "${compose_cmd[@]}" rm --stop --force "${SHELL_SERVICES[@]}" >/dev/null 2>&1
        if ! docker network rm "$id" >/dev/null 2>&1; then
            error "Could not remove the network of the shell honeypots: 'docker network inspect $id' tells what still uses it"
            return 1
        fi
    done
}

cmd_stop() {
    if ! ensure_compose_cmd; then return 1; fi
    local target="${1:-all}" rc=0

    if [ "$target" = "all" ]; then
        stop_daemon
        info "Stopping honeypot containers..."
        "${compose_cmd[@]}" stop || rc=$?
    else
        local service services
        service=$(_mod_field "$target" 1 2>/dev/null)
        if [ -z "$service" ]; then
            error "Unknown module: $target"
            echo -e "${DIM}  Use 'list' to see available modules${RESET}"
            return 1
        fi
        info "Stopping $target..."
        read -r -a services <<< "$(_mod_services "$target")"
        "${compose_cmd[@]}" stop "${services[@]}" || rc=$?
    fi
    if [ "$rc" != 0 ]; then
        error "Some services could not be stopped: check the error above and 'status'"
        return 1
    fi
    success "Services stopped"
}

# The images first: a build that fails must not leave the sensor stopped
cmd_restart() {
    ensure_compose_cmd && ensure_images_current && cmd_stop "$@" && cmd_start "$@"
}

cmd_build() {
    if ! ensure_compose_cmd; then return 1; fi
    info "Rebuilding honeypot containers..."
    if ! "${compose_cmd[@]}" build --no-cache; then
        error "Build failed."
        return 1
    fi
    mark_images_current
    success "Containers rebuilt"
}

cmd_update() {
    if ! ensure_compose_cmd; then return 1; fi

    local repo_root
    repo_root=$(git -C "$WORKING_DIRECTORY" rev-parse --show-toplevel 2>/dev/null)
    if [ -z "$repo_root" ]; then
        error "Not inside a git repository. Cannot update."
        return 1
    fi

    echo
    info "Step 1/3: Pulling latest changes (git pull)..."
    _migrate_config
    if ! git -C "$repo_root" pull --ff-only; then
        error "git pull failed: the modules still run the previous version. Resolve conflicts manually then re-run 'update'."
        return 1
    fi
    success "Repository updated"
    compose_cmd=()
    ensure_compose_cmd || return 1

    # The modules run until their new images are ready: the packages that these are made
    # from change upstream, and a build that fails must not leave the sensor stopped
    echo
    info "Step 2/3: Rebuilding honeypot containers..."
    if ! "${compose_cmd[@]}" build --no-cache; then
        error "Build failed: the modules still run the previous version. Re-run 'update' once it is fixed."
        return 1
    fi
    mark_images_current
    success "Containers rebuilt"

    echo
    info "Step 3/3: Restarting enabled modules and daemon..."
    local answer=""
    read -r -p "$(echo -e "${YELLOW}[?]${RESET} Restart enabled modules now? [Y/n] ")" answer
    case "${answer,,}" in
        ""|y|yes)
            cmd_stop all
            cmd_start all
            ;;
        *)
            warn "The modules still run the previous version. Run 'restart' when ready."
            ;;
    esac
}

cmd_buffer() {
    local db_path="$WORKING_DIRECTORY/data/buffer.db"
    echo
    echo -e "${BOLD}${WHITE}   BUFFER STATUS${RESET}"
    echo -e "${DIM}   ─────────────────────────────────────────────────${RESET}"

    if [ ! -f "$db_path" ]; then
        info "   Buffer database not found (daemon not started yet?)"
        echo
        return
    fi

    local py stats pending oldest size
    py="$VENV_PYTHON"
    [ -x "$py" ] || py=python3
    stats=$("$py" - "$db_path" 2>/dev/null <<'PY'
import sqlite3, sys
conn = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True, timeout=5)
count, oldest = conn.execute("SELECT COUNT(*), MIN(created_at) FROM pending_logs").fetchone()
print(f"{count}|{oldest or 'none'}")
PY
)
    pending=$(printf '%s' "$stats" | cut -d'|' -f1)
    oldest=$(printf '%s' "$stats" | cut -d'|' -f2)
    size=$(du -sh "$db_path" 2>/dev/null | awk '{print $1}')

    echo -e "   ${WHITE}Pending logs:${RESET}     ${pending:-?}"
    echo -e "   ${WHITE}Oldest pending:${RESET}   ${oldest:-?}"
    echo -e "   ${WHITE}DB size:${RESET}          ${size:-?}"
    echo
}

cmd_test_connection() {
    if [ ! -f "$CONFIG_FILE" ]; then
        error "Sensor not configured. Run 'install' first."
        return 1
    fi

    local manager_url
    manager_url=$(grep "^  url:" "$CONFIG_FILE" | head -1 | awk '{print $2}' | tr -d '"')

    if [ -z "$manager_url" ]; then
        error "Manager URL not found in config"
        return 1
    fi

    info "Testing mTLS connection to $manager_url..."

    local http_code
    http_code=$(curl -s -o /dev/null -w "%{http_code}" --max-time 15 \
        --cert "$CERTS_DIR/sensor.crt" \
        --key "$CERTS_DIR/sensor.key" \
        --cacert "$CERTS_DIR/ca.crt" \
        "${manager_url}/api/ingest" 2>/dev/null)

    case "$http_code" in
        200|405)
            success "Connection OK (HTTP $http_code)"
            ;;
        400|403)
            error "Certificate refused by the manager (expired or revoked): run 'certs renew' there ('enroll' if it was revoked), then 'install' here"
            return 1
            ;;
        000)
            error "Connection failed — manager unreachable"
            return 1
            ;;
        *)
            warn "Unexpected response: HTTP $http_code"
            ;;
    esac

    info "Testing health endpoint locally..."
    local health_code
    health_code=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 10 \
        --cert "$CERTS_DIR/sensor.crt" \
        --key "$CERTS_DIR/sensor.key" \
        --cacert "$CERTS_DIR/ca.crt" \
        "https://127.0.0.1:8444/health" 2>/dev/null)

    case "$health_code" in
        200|403) success "Health endpoint OK (reserved to the manager)" ;;
        000)     warn "Health endpoint not responding (daemon not started?)" ;;
        *)       warn "Health endpoint: HTTP $health_code" ;;
    esac
}

# The lines hold text sent by attackers: control codes must not reach the terminal
_print_log() {
    tail -n "$1" "$2" | LC_ALL=C sed -e 's/\xc2[\x80-\x9f]//g' | tr -d '\000-\011\013-\037\177' \
        | while IFS= read -r line; do printf '   %b%s%b\n' "$DIM" "$line" "$RESET"; done
}

cmd_logs() {
    if [ $# -eq 0 ]; then
        warn "Usage: logs <module> [count]"
        echo -e "${DIM}  Modules: ssh, ftp, http, modbus, mqtt, telnet, cve-2026-24061, cve-2021-41773, cve-2025-55182, mcp, mysql, redis${RESET}"
        return 1
    fi
    local module="$1"
    local count="${2:-30}"
    if [[ ! "$count" =~ ^[0-9]+$ ]]; then
        error "Count must be a number."
        return 1
    fi

    local log_file
    if ! log_file=$(_mod_log_file "$module"); then
        error "Unknown module: $module"
        echo -e "${DIM}  Use 'list' to see available modules${RESET}"
        return 1
    fi

    local full_path="$LOGS_DIR/$log_file"
    if [ ! -f "$full_path" ]; then
        warn "Log file not found: $full_path"
        return 1
    fi

    echo
    echo -e "${BOLD}${WHITE}   LOGS: $module${RESET} ${DIM}(last $count lines)${RESET}"
    echo -e "${DIM}   ─────────────────────────────────────────────────${RESET}"
    _print_log "$count" "$full_path"
    echo
}

cmd_daemon_log() {
    local count="${1:-50}"
    if [[ ! "$count" =~ ^[0-9]+$ ]]; then
        error "Count must be a number."
        return 1
    fi
    if [ ! -f "$DAEMON_LOG" ]; then
        warn "Daemon log not found (daemon not started yet?)"
        return 1
    fi
    echo
    echo -e "${BOLD}${WHITE}   DAEMON LOG${RESET} ${DIM}(last $count lines)${RESET}"
    echo -e "${DIM}   ─────────────────────────────────────────────────${RESET}"
    _print_log "$count" "$DAEMON_LOG"
    echo
}

cmd_firewall() {
    case "${1:-status}" in
        status)
            if sudo bash "$FIREWALL_SCRIPT" status; then
                success "Shell honeypots cannot open outbound connections"
            else
                warn "Egress firewall inactive — run 'firewall apply' (or 'start')"
            fi
            ;;
        apply)
            apply_firewall && success "Egress firewall applied"
            ;;
        *)
            warn "Usage: firewall [status|apply]"
            return 1
            ;;
    esac
}

main_loop() {
    [ $# -eq 0 ] && print_banner

    if [ -t 0 ]; then
        bind 'set show-all-if-ambiguous on' 2>/dev/null
        bind 'set completion-ignore-case on' 2>/dev/null
    fi

    while true; do
        local args
        if [ $# -gt 0 ]; then
            args=("$@")
        else
            local prompt
            prompt=$(get_prompt)

            if ! read -r -e -p "$prompt" input; then
                echo
                break
            fi

            [ -n "$input" ] && history -s "$input"

            read -ra args <<< "$input"
        fi
        local cmd=${args[0]:-}
        local params=("${args[@]:1}")

        case "$cmd" in
            ""|"#"*)         [ $# -gt 0 ] && return 0; continue ;;
            help|h|\?)       cmd_help ;;
            status|st)       cmd_status ;;
            start)           cmd_start "${params[@]}" ;;
            stop)            cmd_stop "${params[@]}" ;;
            restart)         cmd_restart "${params[@]}" ;;
            build)           cmd_build ;;
            update)          cmd_update ;;
            list|ls)         cmd_list ;;
            enable)          cmd_enable "${params[@]}" ;;
            disable)         cmd_disable "${params[@]}" ;;
            buffer|buf)      cmd_buffer ;;
            test-connection) cmd_test_connection ;;
            logs)            cmd_logs "${params[@]}" ;;
            daemon-log)      cmd_daemon_log "${params[@]}" ;;
            install)         cmd_install "${params[@]}" ;;
            firewall)        cmd_firewall "${params[@]}" ;;
            persona)         cmd_persona "${params[@]}" ;;
            clear|cls)       clear ;;
            banner)          print_banner ;;
            version|ver)     echo -e "${DIM}Melissae Sensor v${VERSION}${RESET}" ;;
            exit|quit|q)     echo -e "${DIM}Goodbye.${RESET}"; break ;;
            *)               error "Unknown command: $cmd"; echo -e "${DIM}Type 'help' for available commands${RESET}"; (exit 127) ;;
        esac
        local status=$?
        [ $# -gt 0 ] && return "$status"
    done
}
_migrate_config

main_loop "$@"

