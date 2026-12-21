#!/bin/bash

/usr/local/sbin/prepare-host auth.log || exit 1
unset ACCOUNT_NAME ACCOUNT_SECRET LOG_GID

mkdir -p /run/rsyslogd
touch /run/utmp && chmod 664 /run/utmp

rsyslogd
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -S /dev/log ] && break; sleep 0.2; done

exec inetutils-inetd --debug
