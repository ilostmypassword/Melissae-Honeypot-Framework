#!/bin/bash
# Usage: settle.sh <file>... : the packages of these files are told of what was changed in
# them, or 'dpkg -V' would point at them, and so would a date that is not the one of the package
set -eu
for path in "$@"; do
    list=$(grep -lxF -- "$path" /var/lib/dpkg/info/*.list | head -1)
    [ -n "$list" ] || { echo "$path belongs to no package" >&2; exit 1; }
    sum=$(md5sum < "$path" | cut -c1-32)
    sed -i "s#^[0-9a-f]\\{32\\}\\(  ${path#/}\\)\$#$sum\\1#" "${list%.list}.md5sums"
    grep -qxF "$sum  ${path#/}" "${list%.list}.md5sums"
    dated=
    while read -r other; do
        case "$other" in "$path"|/etc/*) continue ;; esac
        [ -f "$other" ] && [ ! -L "$other" ] && dated="$other" && break
    done < "$list"
    [ -n "$dated" ] || { echo "no other file in the package of $path" >&2; exit 1; }
    touch -r "$dated" "$path"
done
