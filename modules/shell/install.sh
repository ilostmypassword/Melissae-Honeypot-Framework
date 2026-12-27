#!/bin/bash
# Installs what the shell decoys share, while their image is built. Each sensor builds
# its own images: the names drawn here, which a visitor can read, are its own too
set -eu
auth_log="$1"
start_script="$2"
sources=$(dirname "$0")

draw() { shuf -n 1 -e -- "$@"; }

# The shell that records what is typed, and the log channel that it was given
facility=$(cat "$sources/channel")
install -m 0755 "$sources/bash" /usr/bin/bash
ln -sf bash /bin/sh
touch -h -r /usr/bin/rbash /bin/sh

rules="/etc/rsyslog.d/$(draw 05 10 12 15 20 25 30 40)-$(draw local shell site remote auth hosts custom base extra server).conf"
sed -e '/^ *#/d' -e "s/__AUTH_LOG__/$auth_log/" -e "s/local6/$facility/" \
    -e "s/ShellAudit/$(draw Line Short Plain Entry Local Raw Compact Site)$(draw Format Template Line Out Text)/" \
    "$sources/rsyslog-audit.conf" > "$rules"
chmod 0600 "$rules"
! grep -n "__[A-Z_]*__\|ShellAudit" "$rules"
grep -q "^$facility\\." "$rules"
LOG_NAME=queue rsyslogd -N1 -f /etc/rsyslog.conf
install -d -m 0700 -o syslog -g adm /var/spool/rsyslog

# /var/log is empty and in memory when the container starts
install -d -m 0700 /var/cache/private
cp -a /var/log /var/cache/private/log

bash "$sources/entrypoint.sh" "$start_script" "$sources/prepare-host.sh"

# The module that records the names tried on Telnet
if [ -f "$sources/pam_audit.so" ]; then
    folder=$(dirname "$(find /usr/lib -name pam_unix.so)")
    module=pam_$(draw host site net tty local remote source peer term line)$(draw info check note stat log acct id)
    [ ! -e "$folder/$module.so" ]
    install -m 0644 "$sources/pam_audit.so" "$folder/$module.so"
    head -c "$(shuf -i 1-5000 -n 1)" /dev/urandom >> "$folder/$module.so"
    touch -r "$folder/pam_unix.so" "$folder/$module.so"
    sed -i "1i auth optional $module.so" /etc/pam.d/login
    sed -i "s/pam_audit/$module/g" /usr/local/bin/docker-entrypoint.sh
fi

# It tells how the sources of the messages are checked
chmod 0640 /etc/rsyslog.conf
