#!/bin/bash

# shellcheck source=../shared/state.sh
. /usr/local/lib/state.sh

DATA=/var/lib/mysql
KEYS="ca.pem ca-key.pem server-cert.pem server-key.pem client-cert.pem client-key.pem private_key.pem public_key.pem auto.cnf"
ulimit -f $((512 * 1024))

run_server() {
    env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME="$DATA" /usr/sbin/mysqld "$@" >/dev/null 2>&1 &
    server=$!
}

start_server() {
    run_server
}

make_data() {
    local name
    wait_for given
    rm -f "$STATE/renew" "$STATE/changed"
    empty_folders "$DATA" /tmp /var/tmp /var/www/html /var/lib/mysql-files /usr/lib/mysql/plugin
    cp -a /var/cache/private/data/. "$DATA/"
    cp -a /var/cache/private/plugin/. /usr/lib/mysql/plugin/
    chown mysql:mysql /usr/lib/mysql/plugin /var/www/html
    for name in $KEYS; do
        [ -f "$STATE/$name" ] && install -m 0600 -o mysql -g mysql "$STATE/$name" "$DATA/$name"
    done
    install -m 0644 "$STATE/settings.cnf" /etc/mysql/conf.d/tuning.cnf
    # Not reachable yet, and the visitors do not see this in the counters
    run_server --skip-networking
    for _ in $(seq 300); do
        mysqladmin ping >/dev/null 2>&1 && break
        sleep 0.2
    done
    mysql < "$STATE/data.sql" || echo "the data could not be loaded" >&2
    mysqladmin shutdown 2>/dev/null
    wait "$server"
    server=
    : > /var/log/mysql/error.log
    chmod 0644 "$DATA/ca.pem" "$DATA/server-cert.pem" "$DATA/client-cert.pem" "$DATA/public_key.pem"
    for name in $KEYS; do
        cp "$DATA/$name" "$STATE/$name"
    done
    touch "$STATE/keys-ready"
}

keep_server "$DATA"
