#!/bin/bash
set -u
auth_log="${1:?auth log name}"
log_gid="${LOG_GID:-}"
[[ "$log_gid" =~ ^[0-9]+$ ]] || log_gid=0

if [ "$log_gid" -gt 0 ] && [ -w /etc/group ]; then
    if [ "$(getent group adm | cut -d: -f3)" != "$log_gid" ]; then
        groupmod -o -g "$log_gid" adm
    fi
fi

# These folders are in memory but outlive the container: start from empty ones
for folder in ${WIPED_FOLDERS:-}; do
    find "$folder" -xdev -mindepth 1 -delete 2>/dev/null
done

add_account() {
    local account="$1" secret="$2" uid home
    [ -n "$account" ] && [ -n "$secret" ] && [ -w /etc/passwd ] || return 0
    uid=$(id -u "$account" 2>/dev/null || echo 0)
    if [ "$uid" -gt 0 ] && [ "$uid" -lt 1000 ]; then
        userdel "$account"
    fi
    if ! id "$account" >/dev/null 2>&1; then
        getent group "$account" >/dev/null && groupdel "$account"
        useradd -m -s /bin/bash "$account"
    fi
    printf '%s:%s\n' "$account" "$secret" | chpasswd \
        || echo "prepare-host: account $account has no password, logins will fail" >&2
    home=$(getent passwd "$account" | cut -d: -f6)
    if [ -n "$home" ] && [ ! -d "$home" ]; then
        cp -a /etc/skel "$home" && chown -R "$account:$account" "$home" && chmod 0750 "$home"
    fi
}

add_account "${ACCOUNT_NAME:-}" "${ACCOUNT_SECRET:-}"
add_account "${SECOND_NAME:-}" "${SECOND_SECRET:-}"

group=adm
[ "$log_gid" -gt 0 ] && group="$log_gid"
chown root:syslog /var/log && chmod 0775 /var/log
for f in "$auth_log" commands.log transfers.log; do
    touch "/var/log/$f"
    chown "syslog:$group" "/var/log/$f"
    chmod 0640 "/var/log/$f"
done
touch /var/log/wtmp /var/log/lastlog /var/log/btmp
chown root:utmp /var/log/wtmp /var/log/lastlog /var/log/btmp 2>/dev/null
chmod 0664 /var/log/wtmp /var/log/lastlog
chmod 0660 /var/log/btmp
rm -f /run/rsyslogd.pid
