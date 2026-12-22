#!/bin/bash
set -u
server="${1:?server pid}"
root="${2:-/home/vsftpd}"
interval=1
max_entries=5000

megabytes() {
    local name="$1" value="$2" default="$3"
    if [[ "$value" =~ ^[0-9]{1,6}$ ]] && [ "$((10#$value))" -ge 1 ]; then
        echo "$((10#$value))"
        return
    fi
    [ -z "$value" ] || echo "ftp-guard: $name must be a number of MB, using $default" >&2
    echo "$default"
}

quota_mb=$(megabytes FTP_UPLOADS_MAX_MB "${UPLOADS_MAX_MB:-}" 512)
file_mb=$(megabytes FTP_FILE_MAX_MB "${UPLOAD_FILE_MAX_MB:-}" 100)
[ "$file_mb" -le "$quota_mb" ] || file_mb="$quota_mb"
quota=$((quota_mb * 2048))
uploads=("$root" -mindepth 2 ! -name .gitkeep)

usage() {
    find "${uploads[@]}" -printf '%b\n' 2>/dev/null | awk '{ s += $1 } END { printf "%d %d\n", s, NR }'
}

close_sessions() {
    local comm pid name
    for comm in /proc/[0-9]*/comm; do
        pid=${comm#/proc/}; pid=${pid%/comm}
        [ "$pid" != "$server" ] || continue
        read -r name 2>/dev/null < "$comm" || continue
        [ "$name" = vsftpd ] && kill -KILL "$pid" 2>/dev/null
    done
}

enforce() {
    local used entries oversized record blocks victims=()
    read -r used entries < <(usage)
    oversized=$(find "${uploads[@]}" -type f -size "+${file_mb}M" -printf x -quit 2>/dev/null)
    if [ -z "$oversized" ] && [ "$used" -le "$quota" ] && [ "$entries" -le "$max_entries" ]; then
        return
    fi
    echo "ftp-guard: limit reached ($((used / 2048)) MB, $entries entries), closing the sessions"
    kill -STOP "$server" 2>/dev/null
    close_sessions
    sleep 0.1
    close_sessions
    find "${uploads[@]}" -type f -size "+${file_mb}M" -delete 2>/dev/null

    read -r used entries < <(usage)
    if [ "$used" -gt "$quota" ] || [ "$entries" -gt "$max_entries" ]; then
        find "${uploads[@]}" -type d -empty -delete 2>/dev/null
        read -r used entries < <(usage)
    fi
    if [ "$used" -gt "$quota" ] || [ "$entries" -gt "$max_entries" ]; then
        while IFS= read -r -d '' record; do
            [ "$used" -le $((quota * 8 / 10)) ] && [ "$entries" -le $((max_entries * 8 / 10)) ] && break
            record=${record#* }
            blocks=${record%% *}
            victims+=("${record#* }")
            used=$((used - blocks))
            entries=$((entries - 1))
        done < <(find "${uploads[@]}" -type f -printf '%C@ %b %p\0' 2>/dev/null | sort -z -n)
        [ ${#victims[@]} -eq 0 ] || printf '%s\0' "${victims[@]}" | xargs -0 rm -f --
        if [ "$used" -gt "$quota" ] || [ "$entries" -gt "$max_entries" ]; then
            find "${uploads[@]}" -delete 2>/dev/null
        fi
    fi
    read -r used entries < <(usage)
    kill -CONT "$server" 2>/dev/null
    echo "ftp-guard: $((used / 2048)) MB, $entries entries left"
}

echo "ftp-guard: uploads limited to $quota_mb MB, $file_mb MB per file"
while sleep "$interval"; do
    enforce
done
