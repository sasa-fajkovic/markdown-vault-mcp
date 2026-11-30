#!/usr/bin/env bash
set -euo pipefail

project=${COMPOSE_PROJECT_NAME:-vault}-provision-test
compose=(docker compose -p "$project" --profile setup)
if [[ -n "$("${compose[@]}" ps -a -q)" ]]; then
    echo "The Compose project $project already exists. Remove it, or set COMPOSE_PROJECT_NAME to choose another name." >&2
    exit 1
fi
PAIRING_DIR=$(mktemp -d)
COUCHDB_PASSWORD=$(openssl rand -hex 32)
export PAIRING_DIR COUCHDB_PASSWORD COUCHDB_USER=provision-test SYNC_BIND_PORT=0
export DEVICE_URL=https://sync.example.test MCP_PUBLIC_URL=https://notes.example.test

cleanup() {
    local status=$?
    if [[ "$status" != 0 ]]; then
        "${compose[@]}" logs --no-color --tail 100 couchdb || true
    fi
    "${compose[@]}" run --rm --no-deps -T --entrypoint find provision /pairing /data -mindepth 1 -delete || status=1
    "${compose[@]}" down --volumes --remove-orphans --timeout 5 || status=1
    rmdir "$PAIRING_DIR" || status=1
    exit "$status"
}
trap cleanup EXIT

"${compose[@]}" run --rm -T -v "$PWD/tests/provision.cjs:/test.cjs:ro" --entrypoint node provision /test.cjs
