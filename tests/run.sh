#!/bin/bash

set -euo pipefail

cd "$(dirname "$0")"

compose() {
    docker compose --progress quiet -p melissae-tests "$@"
}

trap 'compose down -v --remove-orphans >/dev/null 2>&1' EXIT

docker build -q -t melissae-tests-api -f ../manager/api/Dockerfile ../manager
compose build -q tests
docker run --rm -v "$PWD/..:/repo:ro" -w /repo node:lts-alpine node --test --test-reporter=dot tests/stix.test.mjs
compose run --rm tests "$@"
