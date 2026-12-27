# shellcheck shell=bash
# shellcheck disable=SC2034
AUTH_LOG=auth.log
WIPED_FOLDERS="/home /tmp /var/tmp /dev/shm"
# shellcheck source=../shell/prepare-host.sh
. /usr/local/sbin/prepare-host.sh
trace=""
case "${LOGIN_TRACE,,}" in
    yes|true|on|1) trace=" debug" ;;
esac
sed -i -e "s/^\(auth optional pam_audit.so\).*/\1$trace/" /etc/pam.d/login
unset ACCOUNT_NAME ACCOUNT_SECRET SECOND_NAME SECOND_SECRET LOG_GID LOGIN_TRACE

mkdir -p /run/rsyslogd
touch /run/utmp && chmod 664 /run/utmp

rsyslogd
unset LOG_NAME
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -S /dev/log ] && break; sleep 0.2; done

exec inetutils-inetd --debug
