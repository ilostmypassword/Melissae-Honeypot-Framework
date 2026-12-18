#!/bin/bash

set -uo pipefail

CHAIN="MELISSAE-EGRESS"
IFACE="melissae-sh0"
LOG_PREFIX="melissae-egress-drop: "

die() { echo "[melissae-firewall] $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "must run as root"

TOOLS=()
command -v iptables >/dev/null 2>&1 && TOOLS+=(iptables)
command -v ip6tables >/dev/null 2>&1 && TOOLS+=(ip6tables)
[ ${#TOOLS[@]} -gt 0 ] || die "iptables not found"

_apply() {
    local ipt="$1"
    "$ipt" -w -N "$CHAIN" 2>/dev/null || "$ipt" -w -F "$CHAIN" || return 1
    "$ipt" -w -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN || return 1
    "$ipt" -w -A "$CHAIN" -m limit --limit 6/min --limit-burst 20 \
        -j LOG --log-prefix "$LOG_PREFIX" --log-level 4 || return 1
    "$ipt" -w -A "$CHAIN" -j DROP || return 1

    "$ipt" -w -N DOCKER-USER 2>/dev/null || true
    "$ipt" -w -C DOCKER-USER -i "$IFACE" -j "$CHAIN" 2>/dev/null \
        || "$ipt" -w -I DOCKER-USER 1 -i "$IFACE" -j "$CHAIN" || return 1
    "$ipt" -w -C INPUT -i "$IFACE" -j "$CHAIN" 2>/dev/null \
        || "$ipt" -w -I INPUT 1 -i "$IFACE" -j "$CHAIN" || return 1
}

_remove() {
    local ipt="$1"
    while "$ipt" -w -D DOCKER-USER -i "$IFACE" -j "$CHAIN" 2>/dev/null; do :; done
    while "$ipt" -w -D INPUT -i "$IFACE" -j "$CHAIN" 2>/dev/null; do :; done
    "$ipt" -w -F "$CHAIN" 2>/dev/null || true
    "$ipt" -w -X "$CHAIN" 2>/dev/null || true
}

_status() {
    local ipt="$1" ok=0
    "$ipt" -w -C DOCKER-USER -i "$IFACE" -j "$CHAIN" 2>/dev/null || ok=1
    "$ipt" -w -C INPUT -i "$IFACE" -j "$CHAIN" 2>/dev/null || ok=1
    "$ipt" -w -C "$CHAIN" -j DROP 2>/dev/null || ok=1
    if [ $ok -eq 0 ]; then
        echo "$ipt: active"
    else
        echo "$ipt: INACTIVE"
    fi
    return $ok
}

case "${1:-}" in
    apply)
        rc=0
        for t in "${TOOLS[@]}"; do
            if ! _apply "$t"; then
                [ "$t" = iptables ] && rc=1
                echo "[melissae-firewall] $t: could not apply the rules" >&2
            fi
        done
        exit $rc
        ;;
    remove)
        for t in "${TOOLS[@]}"; do _remove "$t"; done
        ;;
    status)
        _status iptables
        ;;
    *)
        echo "Usage: $0 apply|remove|status" >&2
        exit 2
        ;;
esac
