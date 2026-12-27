#!/bin/bash
# Usage: entrypoint.sh <start script> <file to put in the place of the line that names it>
set -eu
name=$(basename "$2" .sh)
target=/usr/local/bin/docker-entrypoint.sh
{
    echo '#!/bin/bash'
    sed -e "/^\\(\\. .*\\/\\)\\{0,1\\}$name\\(\\.sh\\)\\{0,1\\}\$/{r $2" -e 'd' -e '}' "$1" | sed '/^ *#/d'
    # Not the same size on each sensor
    head -c "$(shuf -i 1-1500 -n 1)" /dev/zero | tr '\0' '\n'
} > "$target"
chmod 0700 "$target"
bash -n "$target"
! grep -q "^$name\$" "$target"
