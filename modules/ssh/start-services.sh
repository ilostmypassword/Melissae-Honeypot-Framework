#!/bin/bash

/usr/local/sbin/prepare-host sshd.log || exit 1
trace="${LOGIN_TRACE:-}"
unset ACCOUNT_NAME ACCOUNT_SECRET BAIT_NAME BAIT_SECRET LOG_GID LOGIN_TRACE

rsyslogd
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -S /dev/log ] && break; sleep 0.2; done

case "${trace,,}" in
    yes|true|on|1) export LOGIN_TRACE=1 ;;
esac
exec /usr/sbin/sshd -D
