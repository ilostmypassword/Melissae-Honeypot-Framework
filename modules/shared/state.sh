# shellcheck shell=bash
# What the start scripts of the databases share. The relay, in another container,
# leaves here what the server needs, and tells when its data must be made again
STATE="/run/${STATE_NAME:-state}"
unset STATE_NAME
IDLE_MINUTES=30
LONGEST_MINUTES=360
MAX_DATA_MB=1024
KEEP_RUNNING=1
server=

wait_for() {
    local name
    for name in "$@"; do
        until [ -e "$STATE/$name" ]; do sleep 0.2 & wait $!; done
    done
}

older_than() {
    [ -n "$(find "$STATE/$1" -maxdepth 0 -mmin "+$2" 2>/dev/null)" ]
}

# Once a visitor changed something, and when nobody is there any more. A busy
# server never is: a short pause is enough after some hours
data_expired() {
    [ -e "$STATE/renew" ] && return 0
    [ "$(du -sm "$1" 2>/dev/null | cut -f1)" -gt "$MAX_DATA_MB" ] && return 0
    [ -e "$STATE/changed" ] || return 1
    older_than visit "$IDLE_MINUTES" && return 0
    older_than changed "$LONGEST_MINUTES" && older_than visit 1
}

stop_server() {
    [ -n "$server" ] || return 0
    kill -TERM "$server" 2>/dev/null
    for _ in $(seq 100); do
        kill -0 "$server" 2>/dev/null || break
        sleep 0.1
    done
    kill -KILL "$server" 2>/dev/null
    wait "$server" 2>/dev/null
    server=
}

empty_folders() {
    local folder
    for folder in "$@"; do
        find "$folder" -xdev -mindepth 1 -delete 2>/dev/null
    done
}

# Runs 'make_data' then 'start_server', and starts the server again when a visitor
# stops it. A server that no longer starts gets new data
keep_server() {
    local data="$1" since quick_ends=0
    trap 'KEEP_RUNNING=0; stop_server; exit 0' TERM INT
    make_data
    while [ "$KEEP_RUNNING" = 1 ]; do
        since=$SECONDS
        start_server
        while kill -0 "$server" 2>/dev/null; do
            sleep 5 & wait $!
            if data_expired "$data"; then
                stop_server
                make_data
                continue 2
            fi
        done
        wait "$server" 2>/dev/null
        server=
        quick_ends=$((SECONDS - since < 20 ? quick_ends + 1 : 0))
        if [ "$quick_ends" -ge 3 ]; then
            echo "the server does not start, its data is made again" >&2
            make_data
            quick_ends=0
        fi
        sleep 1 & wait $!
    done
}
