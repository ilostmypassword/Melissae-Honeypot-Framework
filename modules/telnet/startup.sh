#!/bin/bash

touch /var/log/wtmp /var/log/lastlog /var/log/btmp /run/utmp
chmod 664 /var/log/wtmp /var/log/lastlog /run/utmp
chmod 600 /var/log/btmp

mkdir -p /run/rsyslogd
rm -f /run/rsyslogd.pid

chown root:root /host-logs/telnet
chmod 755 /host-logs/telnet
touch /host-logs/telnet/auth.log /host-logs/telnet/commands.log
chown syslog:syslog /host-logs/telnet/auth.log
chmod 644 /host-logs/telnet/auth.log
chown root:root /host-logs/telnet/commands.log
chmod 622 /host-logs/telnet/commands.log

rsyslogd
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -S /dev/log ] && break; sleep 0.2; done
chmod 600 /dev/log

exec inetutils-inetd --debug
