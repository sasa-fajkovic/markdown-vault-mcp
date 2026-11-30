#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "$0")/.." && pwd)
project=${COMPOSE_PROJECT_NAME:-vault}-provision-test
label=com.docker.compose.project=$project
runner=$project-run
compose=(docker compose --project-directory "$root" -f "$root/compose.yaml" -f "$root/tests/no_host_ports.yaml"
    -f "$root/tests/provision_test.yaml" -p "$project" --profile setup)
if [[ -n "$(docker ps -a -q --filter "label=$label")$(docker volume ls -q --filter "label=$label")$(docker network ls -q --filter "label=$label")" ]]; then
    echo "The Compose project $project already has containers, volumes or networks. Remove them with" \
        "docker compose -p $project down --volumes --remove-orphans, or set COMPOSE_PROJECT_NAME to choose another name." >&2
    exit 1
fi
COUCHDB_PASSWORD=$(openssl rand -hex 32)
export COUCHDB_PASSWORD COUCHDB_USER=provision-test
export DEVICE_URL=https://sync.example.test MCP_PUBLIC_URL=https://notes.example.test

cleanup() {
    local status=$? running
    trap '' INT TERM
    running=$(docker ps -a -q --filter "label=$label" --filter "name=^$runner\$")
    if [[ -n "$running" ]]; then
        docker rm -f "$running" > /dev/null || status=1
    fi
    if [[ "$status" != 0 ]]; then
        "${compose[@]}" logs --no-color --tail 100 couchdb || true
    fi
    if ! "${compose[@]}" down --volumes --remove-orphans --timeout 5; then
        echo "Cleanup did not finish. Remove what is left with docker compose -p $project down --volumes --remove-orphans." >&2
        status=1
    fi
    exit "$status"
}
trap cleanup EXIT

"${compose[@]}" run --rm -T --name "$runner" -v "$root/tests/provision.cjs:/test.cjs:ro" --entrypoint node provision /test.cjs
