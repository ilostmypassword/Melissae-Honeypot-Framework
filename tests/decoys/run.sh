#!/bin/bash
# Builds the decoys, visits them as an attacker would, and checks what the sensor makes of it.
# Usage: run.sh [module...]   all the modules by default
#        NO_CACHE=1 run.sh    builds from nothing, with the packages of today

set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
project="melissae-decoys-$$"
image=melissae-decoys-visitor
# Paths are the same in the containers and on the host: Docker Compose mounts them
work=$(mktemp -d)
build=(build)
[ -z "${NO_CACHE:-}" ] || build+=(--no-cache --pull)

compose() {
    docker compose --progress quiet -p "$project" -f "$work/decoys.json" "$@"
}

visitor() {
    docker run --rm --network none --user "$(id -u):$(id -g)" -v "$work:$work" -w "$work/sensor" "$image" "$@"
}

clean() {
    local rc=$?
    if [ -f "$work/decoys.json" ]; then
        if [ "$rc" != 0 ]; then
            compose logs --tail 40 2>&1 || true
        fi
        compose down -v --remove-orphans --rmi local >/dev/null 2>&1 || true
    fi
    # The decoys write their logs as other users
    docker run --rm --network none -v "$work:/work" "$image" find /work -mindepth 1 -delete 2>/dev/null || true
    rmdir "$work" 2>/dev/null || echo "Left behind: $work" >&2
    exit "$rc"
}
trap clean EXIT

docker build -q -t "$image" -f "$repo/tests/decoys/Dockerfile" "$repo" >/dev/null

# The decoys run from a copy, with a persona of their own: an installed sensor is left alone
git -C "$repo" ls-files -z --cached --others --exclude-standard \
    | (cd "$repo" && xargs -0 sh -c 'for f; do [ ! -e "$f" ] || printf "%s\0" "$f"; done' sh) \
    | tar -C "$repo" --null -T - -cf - | tar -C "$work" -xf -
visitor python persona.py ensure --log-gid "$(id -g)"
docker compose --project-directory "$work/sensor" -f "$work/sensor/docker-compose.yml" config --format json \
    > "$work/sensor.json"
visitor python ../tests/decoys/prepare.py "$work" "$image" "$@"

compose "${build[@]}"
compose up --detach --quiet-pull
# The SSH server draws its keys while its image is built
if grep -q '"melissae_ssh":' "$work/decoys.json"; then
    compose exec -T melissae_ssh sh -c 'cat /etc/ssh/ssh_host_*_key.pub' | sed 's/^/melissae_ssh /' > "$work/known_hosts"
fi
compose run --rm visitor
