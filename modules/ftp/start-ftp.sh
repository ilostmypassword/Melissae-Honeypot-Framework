#!/bin/bash
set -u
account="${ACCOUNT_NAME:-}"
secret="${ACCOUNT_SECRET:-}"
pasv_min="${PASV_MIN:-}"
pasv_max="${PASV_MAX:-}"
pasv_address="${PASV_ADDRESS:-}"
unset ACCOUNT_NAME ACCOUNT_SECRET PASV_MIN PASV_MAX PASV_ADDRESS

if [[ ! "$account" =~ ^[a-z][a-z0-9_-]{0,31}$ ]] || [ -z "$secret" ]; then
    echo "start-ftp: ACCOUNT_NAME/ACCOUNT_SECRET missing or invalid" >&2
    exit 1
fi
id "$account" >/dev/null 2>&1 || useradd -M -d "/home/vsftpd/$account" -s /bin/false "$account"
printf '%s:%s\n' "$account" "$secret" | chpasswd
mkdir -p "/home/vsftpd/$account"
chown "$account:$account" "/home/vsftpd/$account"

touch /var/log/vsftpd.log
chmod 644 /var/log/vsftpd.log

options=()
if [[ "$pasv_min" =~ ^[0-9]+$ && "$pasv_max" =~ ^[0-9]+$ ]] && [ "$pasv_min" -le "$pasv_max" ]; then
    options+=("-opasv_enable=YES" "-opasv_min_port=$pasv_min" "-opasv_max_port=$pasv_max")
    if [[ "$pasv_address" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
        options+=("-opasv_address=$pasv_address")
    fi
else
    options+=("-opasv_enable=NO")
fi

/usr/sbin/vsftpd /etc/vsftpd.conf "${options[@]}" &
server=$!
/usr/local/sbin/ftp-guard "$server" &
guard=$!
trap 'kill -CONT "$server" 2>/dev/null; kill "$server" "$guard" 2>/dev/null; exit 0' TERM INT

wait -n
echo "start-ftp: a service stopped, leaving" >&2
kill "$server" "$guard" 2>/dev/null
exit 1
