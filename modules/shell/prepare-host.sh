# shellcheck shell=bash
# Put in the start scripts of the shell decoys, which say what they need: AUTH_LOG,
# WIPED_FOLDERS
set -u
log_gid="${LOG_GID:-}"
[[ "$log_gid" =~ ^[0-9]+$ ]] || log_gid=0
[[ "${LOG_NAME:-}" =~ ^[a-z0-9-]+$ ]] || LOG_NAME=queue
export LOG_NAME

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
        || echo "account $account has no password, logins will fail" >&2
    home=$(getent passwd "$account" | cut -d: -f6)
    if [ -n "$home" ] && [ ! -d "$home" ]; then
        cp -a /etc/skel "$home" && chown -R "$account:$account" "$home" && chmod 0750 "$home"
    fi
}

add_account "${ACCOUNT_NAME:-}" "${ACCOUNT_SECRET:-}"
add_account "${SECOND_NAME:-}" "${SECOND_SECRET:-}"

# The records of the visits, in a folder that only the system log can enter: a visitor
# may have the group that reads them on the sensor
records="/var/spool/rsyslog/$LOG_NAME"
chown "syslog:$log_gid" "$records" && chmod 0750 "$records"
for f in "$AUTH_LOG" commands.log transfers.log; do
    touch "$records/$f"
    chown "syslog:$log_gid" "$records/$f"
    chmod 0640 "$records/$f"
done

# What a visitor expects to find
find /var/log -xdev -mindepth 1 -delete 2>/dev/null
cp -a /var/cache/private/log/. /var/log/
chown root:syslog /var/log && chmod 0775 /var/log
touch /var/log/wtmp /var/log/lastlog /var/log/btmp
chown root:utmp /var/log/wtmp /var/log/lastlog /var/log/btmp 2>/dev/null
chmod 0664 /var/log/wtmp /var/log/lastlog
chmod 0660 /var/log/btmp
rm -f /run/rsyslogd.pid
