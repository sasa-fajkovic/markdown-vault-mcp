#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "$0")/.." && pwd)
project=${COMPOSE_PROJECT_NAME:-vault}-provision-test
compose=(docker compose --project-directory "$root" -f "$root/compose.yaml" -f "$root/tests/no_host_ports.yaml"
    -f "$root/tests/provision_test.yaml" -p "$project" --profile setup)
if [[ -n "$("${compose[@]}" ps -a -q)" ]]; then
    echo "The Compose project $project already exists. Remove it, or set COMPOSE_PROJECT_NAME to choose another name." >&2
    exit 1
fi
COUCHDB_PASSWORD=$(openssl rand -hex 32)
export COUCHDB_PASSWORD COUCHDB_USER=provision-test
export DEVICE_URL=https://sync.example.test MCP_PUBLIC_URL=https://notes.example.test

cleanup() {
    local status=$?
    if [[ "$status" != 0 ]]; then
        "${compose[@]}" logs --no-color --tail 100 couchdb || true
    fi
    "${compose[@]}" down --volumes --remove-orphans --timeout 5 || status=1
    exit "$status"
}
trap cleanup EXIT

"${compose[@]}" run --rm -T -v "$root/tests/provision.cjs:/test.cjs:ro" --entrypoint node provision /test.cjs
