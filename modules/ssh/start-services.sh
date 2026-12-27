# shellcheck shell=bash
# shellcheck disable=SC2034
AUTH_LOG=sshd.log
WIPED_FOLDERS="/home /tmp /var/tmp /dev/shm"
# shellcheck source=../shell/prepare-host.sh
. /usr/local/sbin/prepare-host.sh
trace="${LOGIN_TRACE:-}"
unset ACCOUNT_NAME ACCOUNT_SECRET SECOND_NAME SECOND_SECRET LOG_GID LOGIN_TRACE

rsyslogd
unset LOG_NAME
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -S /dev/log ] && break; sleep 0.2; done

case "${trace,,}" in
    yes|true|on|1) export LOGIN_TRACE=1 ;;
esac
exec /usr/sbin/sshd -D
