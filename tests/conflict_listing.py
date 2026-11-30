import base64
import hashlib
import json
import os
import re
import secrets
import sys
import threading
import time
import uuid
from unittest.mock import patch
from urllib.parse import quote
from urllib.request import Request, urlopen

import files
import policy
import server

BATCH = 10000
CHUNK_CONFLICTS = 60
CHANGES = "_changes?style=all_docs&limit=10000&seq_interval=10000&since="


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def couch(method, path, body=None):
    login = base64.b64encode(f"{os.environ['COUCHDB_USER']}:{os.environ['COUCHDB_PASSWORD']}".encode()).decode()
    request = Request("http://couchdb:5984/vault/" + path, method=method,
                      data=None if body is None else json.dumps(body).encode(),
                      headers={"Authorization": "Basic " + login, "Content-Type": "application/json"})
    with urlopen(request, timeout=120) as response:
        return json.loads(response.read())


def generated(seed, kind, count):
    return ["h:+" + hashlib.sha256(f"{seed}/{kind}/{number}".encode()).hexdigest() for number in range(count)]


def branch(seed, chunk, side):
    return "1-" + hashlib.sha256(f"{seed}/{chunk}/{side}".encode()).hexdigest()[:32]


def synthetic(seed):
    fillers = generated(seed, "filler", couch("GET", "")["cluster"]["q"] * (BATCH + 500) + 500)
    chunks = generated(seed, "conflict", CHUNK_CONFLICTS)
    return ({id: [branch(seed, id, "deleted")] for id in fillers},
            {id: [branch(seed, id, "left"), branch(seed, id, "right")] for id in chunks})


def pages():
    found, cursor = [], None
    while True:
        page = server.list_conflicts(cursor)
        found.append(page)
        if page["next"] is None:
            return found
        cursor = page["next"]


def changes():
    batches, since = [], "0"
    while True:
        batch = couch("GET", CHANGES + quote(since))
        batches.append(batch["results"])
        if len(batch["results"]) < BATCH:
            return batches
        since = batch["last_seq"]


def fill():
    seed = secrets.token_hex(16)
    baseline = sum(page["unclassified"] for page in pages())
    sample = couch("GET", "_all_docs?include_docs=true&limit=1&startkey=" + quote('"h:"') + "&endkey=" + quote('"h;"'))
    check(sample["rows"], "Run tests/smoke.py first, so the vault database holds an encrypted chunk to copy")
    body = {key: value for key, value in sample["rows"][0]["doc"].items() if not key.startswith("_")}
    deleted, branched = synthetic(seed)
    docs = ([{"_id": id, "_rev": rev, "_deleted": True} for id, (rev,) in deleted.items()]
            + [{**body, "_id": id, "_rev": rev} for id, revs in branched.items() for rev in revs])
    for start in range(0, len(docs), 5000):
        check(couch("POST", "_bulk_docs", {"docs": docs[start:start + 5000], "new_edits": False}) == [],
              "CouchDB stored every synthetic document")
    print(f"{seed} {baseline}")


def page_through(baseline, note):
    status = server.sync_status(note)
    deadline = time.monotonic() + 60
    while status["state"] != "conflict":
        check(time.monotonic() < deadline, "The two writers did not leave a conflict within 60 seconds")
        time.sleep(1)
        status = server.sync_status(note)
    batches = changes()
    revisions = {row["id"]: {change["rev"] for change in row["changes"]} for batch in batches for row in batch}
    ids = [id for id, revs in revisions.items() if status["remote_revision"] in revs]
    check(len(ids) == 1 and len(revisions[ids[0]]) == 2, "One changes row holds both branches of the note")
    check(len(batches) > 1 and ids[0] not in {row["id"] for row in batches[0]},
          f"The note's changes row comes after the first {BATCH} rows")
    found = pages()
    listed = [entry for page in found for entry in page["items"]]
    check(len(found) > 1 and all(len(page["items"]) + page["unclassified"] == 50 for page in found[:-1]),
          "The conflicts fill more than one page of 50")
    check(len({entry["path"] for entry in listed}) == len(listed), "No conflict is listed twice")
    check([entry for entry in listed if entry["path"] == note] == [{"path": note, "branches": 2}],
          "The conflict in the second batch is listed once, with both branches")
    unclassified = sum(page["unclassified"] for page in found)
    check(unclassified - baseline == CHUNK_CONFLICTS, f"Every chunk conflict is counted once: {unclassified - baseline}")
    print(f"Listed the conflict after {sum(map(len, batches))} changes rows in {len(batches)} batches, "
          f"across {len(found)} pages.")


def shared(calls=3):
    barrier = threading.Barrier(calls)
    results = [None] * calls

    def call(slot):
        barrier.wait()
        started = time.monotonic()
        results[slot] = (started, server.list_conflicts(), time.monotonic())

    threads = [threading.Thread(target=call, args=(slot,)) for slot in range(calls)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    check(max(started for started, _, _ in results) < min(ended for _, _, ended in results),
          "The concurrent calls overlapped")
    check(all(page == results[0][1] for _, page, _ in results), "Concurrent calls return the same page")
    print(f"{calls} concurrent list_conflicts calls overlapped and returned the same page.")


def merged(note):
    versions = server.read_conflict_versions(note)
    text = versions["items"][0]["content"]
    server.merge_conflict(note, versions["revisions"], text)
    deadline = time.monotonic() + 60
    while True:
        current = server.read_file(note)
        if current["content"] == text and not current["sync_status"]["state"] == "conflict":
            try:
                return server.delete_file(note, current["revision"])
            except ValueError as error:
                if getattr(error, "refusal_code", None) not in ("sync_pending", "stale_revision"):
                    raise
        check(time.monotonic() < deadline, "The merged note was not deleted within 60 seconds")
        time.sleep(1)


def clean(seed, note):
    if note and server.sync_status(note)["state"] == "conflict":
        merged(note)
        with files.directory(["Examples"]) as examples:
            os.rmdir(note.split("/")[1], dir_fd=examples)
    deleted, branched = synthetic(seed)
    pending = list((deleted | branched).items())
    for start in range(0, len(pending), 100):
        couch("POST", "_purge", dict(pending[start:start + 100]))
    print(f"Purged {len(pending)} synthetic documents.")


def main():
    phase, *args = sys.argv[1:] or [""]
    state = args[0].split(" ") if args else []
    note = args[1].partition("\n")[0] if len(args) > 1 else ""
    valid_state = len(state) == 2 and re.fullmatch("[0-9a-f]{32}", state[0]) and state[1].isdigit()
    valid_note = re.fullmatch(r"Examples/Conflict-[0-9a-f]{32}/Note\.md", note)
    if not (phase in ("fill", "shared") and not args or phase == "page" and valid_state and valid_note
            or phase == "clean" and valid_state and (valid_note or not note)):
        raise SystemExit("Run tests/conflict_listing.sh, which passes each phase its arguments")
    client = "listing-" + uuid.uuid4().hex
    with patch.object(server, "identity", return_value=(policy.OWNER, client)):
        try:
            with policy.database() as db:
                db.executemany("INSERT INTO rules VALUES (?,?,?,?)",
                               [(policy.OWNER, client, op, "allow") for op in policy.OPERATIONS])
            if phase == "fill":
                fill()
            elif phase == "page":
                page_through(int(state[1]), note)
            elif phase == "shared":
                shared()
            else:
                clean(state[0], note)
        finally:
            with policy.database() as db:
                for table in ("rules", "clients", "requests"):
                    db.execute(f"DELETE FROM {table} WHERE person=? AND client=?", (policy.OWNER, client))


if __name__ == "__main__":
    main()
