#!/bin/bash

rm -f /run/rsyslogd.pid

chown root:root /host-logs/ssh
chmod 755 /host-logs/ssh
touch /host-logs/ssh/sshd.log /host-logs/ssh/commands.log
chown syslog:syslog /host-logs/ssh/sshd.log
chmod 644 /host-logs/ssh/sshd.log
chown root:root /host-logs/ssh/commands.log
chmod 666 /host-logs/ssh/commands.log

rsyslogd
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -S /dev/log ] && break; sleep 0.2; done
chmod 600 /dev/log

exec /usr/sbin/sshd -D
