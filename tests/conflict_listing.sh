#!/usr/bin/env bash
set -euo pipefail

scan='GET /vault/_changes?style=all_docs&limit=10000&seq_interval=10000&since=0 '
COUCHDB_USER=${COUCHDB_USER:-$(docker compose exec -T couchdb printenv COUCHDB_USER)}
COUCHDB_PASSWORD=${COUCHDB_PASSWORD:-$(docker compose exec -T couchdb printenv COUCHDB_PASSWORD)}
export COUCHDB_USER COUCHDB_PASSWORD

gateway() {
    docker compose exec -T -e COUCHDB_USER -e COUCHDB_PASSWORD gateway python -u - "$@" < tests/conflict_listing.py
}

if [[ "${1:-}" == clean ]]; then
    gateway "$@"
    exit
elif (( $# )); then
    echo "Run tests/conflict_listing.sh without arguments, or with clean SEED NOTE to remove what an interrupted run left." >&2
    exit 2
fi

scans() {
    docker compose logs --no-color couchdb | grep -c -F "$scan" || true
}

random() {
    od -An -N16 -tx1 /dev/urandom | tr -d ' \n'
}

seed=$(random)
note="Examples/Conflict-$(random)/Note.md"
writers="conflict-listing-$seed"
again="tests/conflict_listing.sh clean $seed $note"
echo "This run writes CouchDB documents with seed $seed and the note $note. If it stops before cleaning up, run: $again" >&2

cleanup() {
    local status=$?
    trap '' INT TERM
    echo "Cleaning up." >&2
    docker rm -f -v "$writers" > /dev/null 2>&1 || true
    if ! gateway clean "$seed" "$note"; then
        echo "Cleanup did not finish. Run: $again" >&2
        status=1
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo "Writing the synthetic documents." >&2
baseline=$(gateway fill "$seed")
echo "Writing two conflicting versions of the note." >&2
docker compose run --rm --no-deps -T --name "$writers" -v /tmp -v "$PWD/tests/conflict_writers.cjs:/conflict.cjs:ro" \
    --entrypoint node observer /conflict.cjs "$note" > /dev/null
echo "Listing the conflicts." >&2
gateway page "$seed" "$baseline" "$note"
before=$(scans)
gateway shared "$seed"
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
