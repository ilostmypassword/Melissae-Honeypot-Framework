#!/bin/bash
# Usage: finish.sh <compiled program> <result>. Leaves in the program the same parts as the
# package of the distribution does
set -eu
debug=$(readelf -n "$1" | sed -n 's/.*Build ID: ..//p').debug
[ "$debug" != .debug ]
work=$(mktemp -d)
objcopy --only-keep-debug "$1" "$work/$debug"
mkdir -p "$(dirname "$2")"
strip --remove-section=.comment --remove-section=.note -o "$2" "$1"
objcopy --add-gnu-debuglink="$work/$debug" "$2"
chmod 0755 "$2"
rm -r "$work"
