#!/bin/bash

# shellcheck source=../shared/state.sh
. /usr/local/lib/state.sh

DATA=/var/lib/redis
ulimit -f $((256 * 1024))

run_server() {
    env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME="$DATA" \
        setpriv --reuid=redis --regid=redis --init-groups /usr/bin/redis-server "$@" >/dev/null 2>&1 &
    server=$!
}

start_server() {
    run_server /etc/redis/redis.conf
}

make_data() {
    local socket=/run/redis/load.sock
    wait_for given
    rm -f "$STATE/renew" "$STATE/changed"
    empty_folders "$DATA" /tmp /var/tmp /root/.ssh /var/spool/cron/crontabs /etc/cron.d /var/www/html
    find /var/spool/cron -mindepth 1 -maxdepth 1 ! -name crontabs -delete 2>/dev/null
    { cat /var/cache/private/redis.conf; echo; cat "$STATE/settings.conf"; } > /etc/redis/redis.conf
    install -d -o redis -g redis -m 2755 /run/redis
    # Loaded apart: the counters of the server that visitors reach start from zero
    run_server --port 0 --unixsocket "$socket" --dir "$DATA" --save ""
    for _ in $(seq 100); do
        [ "$(redis-cli -s "$socket" ping 2>/dev/null)" = PONG ] && break
        sleep 0.1
    done
    redis-cli -s "$socket" --pipe < "$STATE/data" >/dev/null || echo "the data could not be loaded" >&2
    redis-cli -s "$socket" shutdown save 2>/dev/null
    wait "$server"
    server=
    rm -f "$socket"
    rm -f /var/log/redis/*
}

keep_server "$DATA"
