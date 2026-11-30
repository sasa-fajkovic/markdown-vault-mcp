#!/usr/bin/env bash
set -euo pipefail

scan='GET /vault/_changes?style=all_docs&limit=10000&seq_interval=10000&since=0 '
COUCHDB_USER=${COUCHDB_USER:-$(docker compose exec -T couchdb printenv COUCHDB_USER)}
COUCHDB_PASSWORD=${COUCHDB_PASSWORD:-$(docker compose exec -T couchdb printenv COUCHDB_PASSWORD)}
export COUCHDB_USER COUCHDB_PASSWORD

gateway() {
    docker compose exec -T -e COUCHDB_USER -e COUCHDB_PASSWORD gateway python - "$@" < tests/conflict_listing.py
}

scans() {
    docker compose logs --no-color couchdb | grep -c -F "$scan" || true
}

state=
conflict=
cleanup() {
    local status=$?
    if [[ -n "$state" ]] && ! gateway clean "$state" "$conflict"; then
        status=1
    fi
    exit "$status"
}
trap cleanup EXIT

state=$(gateway fill)
conflict=$(docker compose run --rm --no-deps -T -v /tmp -v "$PWD/tests/conflict_writers.cjs:/conflict.cjs:ro" \
    --entrypoint node observer /conflict.cjs)
gateway page "$state" "$conflict"
before=$(scans)
gateway shared
for _ in {1..20}; do
    (( $(scans) > before )) && break
    sleep 0.5
done
sleep 1
ran=$(( $(scans) - before ))
if (( ran != 1 )); then
    echo "The concurrent list_conflicts calls ran $ran scans of the CouchDB changes feed instead of sharing one." >&2
    exit 1
fi
echo "The concurrent list_conflicts calls shared one scan of the CouchDB changes feed."
