import base64
import contextlib
import hashlib
import json
import os
import re
import signal
import sys
import threading
import time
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


def fill(seed):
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
    print(baseline)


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
    check(any(entry["path"] == note for entry in listed),
          f"The conflicted note, whose changes row comes after the first {BATCH} rows, is listed")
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


def running(pid):
    try:
        with open(f"/proc/{pid}/stat") as handle:
            return handle.read().rpartition(")")[2].split()[0] != "Z"
    except OSError:
        return False


def started(pid):
    with open(f"/proc/{pid}/stat") as handle:
        return int(handle.read().rpartition(")")[2].split()[19]), int(pid)


def gone(pids, seconds):
    deadline = time.monotonic() + seconds
    while any(running(pid) for pid in pids) and time.monotonic() < deadline:
        time.sleep(0.2)
    return [pid for pid in pids if running(pid)]


def stop_runs(seed):
    me, runs = started(os.getpid()), []
    for entry in filter(str.isdigit, os.listdir("/proc")):
        try:
            with open(f"/proc/{entry}/cmdline", "rb") as handle:
                args = handle.read().split(b"\0")
            if (args[1:3] + args[4:5] == [b"-u", b"-", seed.encode()] and args[3] in (b"fill", b"page", b"shared", b"clean")
                    and started(entry) < me):
                runs.append(int(entry))
        except (OSError, IndexError):
            continue
    left = runs
    for stop in (signal.SIGTERM, signal.SIGKILL):
        for pid in left:
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, stop)
        left = gone(left, 10)
    check(not left, "An earlier run with this seed did not stop within 20 seconds")
    if runs:
        print(f"Stopped {len(runs)} earlier run(s) with seed {seed}.")
        time.sleep(3)


def present(ids):
    found = []
    for start in range(0, len(ids), 5000):
        rows = couch("POST", "_all_docs", {"keys": ids[start:start + 5000]})["rows"]
        found += [row["key"] for row in rows if "error" not in row]
    return found


def written(revisions):
    return [row for batch in changes() for row in batch if row["id"] in revisions]


def purge(seed):
    deleted, branched = synthetic(seed)
    revisions = deleted | branched
    before, rows = couch("GET", ""), written(revisions)
    remaining = present(list(revisions))
    for _ in range(3):
        if not remaining:
            break
        for start in range(0, len(remaining), 100):
            couch("POST", "_purge", {id: revisions[id] for id in remaining[start:start + 100]})
        remaining = present(list(revisions))
    after, left = couch("GET", ""), written(revisions)
    check(not remaining and not left,
          f"{max(len(remaining), len(left))} synthetic documents with seed {seed} remain after purging")
    expected = [sum(not row.get("deleted") for row in rows), sum(bool(row.get("deleted")) for row in rows)]
    fell = [before["doc_count"] - after["doc_count"], before["doc_del_count"] - after["doc_del_count"]]
    check(fell == expected, f"The live and deleted document counts fell by {fell}, not by the {expected} synthetic "
                            "documents the changes feed listed before purging")
    print(f"No synthetic documents with seed {seed} remain.")


def delete_note(note, text=None):
    deadline = time.monotonic() + 60
    while True:
        try:
            current = server.read_file(note)
        except FileNotFoundError:
            return False
        if (text is None or current["content"] == text) and current["sync_status"]["state"] != "conflict":
            try:
                server.delete_file(note, current["revision"])
                return True
            except ValueError as error:
                if getattr(error, "refusal_code", None) not in ("sync_pending", "stale_revision"):
                    raise
        check(time.monotonic() < deadline, f"{note} was not deleted within 60 seconds")
        time.sleep(1)


def remove_note(note):
    if server.sync_status(note)["state"] == "conflict":
        versions = server.read_conflict_versions(note)
        text = "# Conflict test\n\nstatus: merged for cleanup\n"
        server.merge_conflict(note, versions["revisions"], text)
        removed = delete_note(note, text)
    else:
        removed = delete_note(note)
    status = server.sync_status(note)
    check(not status.get("remote_document") or status.get("remote_deleted"),
          f"{note} is in CouchDB but the mirror has not written it yet")
    deadline = time.monotonic() + 60
    while True:
        try:
            server.read_file(note)
        except FileNotFoundError:
            break
        check(time.monotonic() < deadline, f"The mirror did not remove {note} within 60 seconds")
        time.sleep(1)
    try:
        with files.directory(["Examples"]) as examples:
            os.rmdir(note.split("/")[1], dir_fd=examples)
    except FileNotFoundError:
        pass
    print(f"Removed {note} and its folder." if removed else f"Found no {note} to remove.")


def clean(seed, note):
    try:
        purge(seed)
    except Exception:
        if note:
            remove_note(note)
        raise
    if note:
        remove_note(note)


def forget(client):
    with policy.database() as db:
        for table in ("rules", "clients", "requests"):
            db.execute(f"DELETE FROM {table} WHERE person=? AND client=?", (policy.OWNER, client))


def terminated(number, frame):
    raise SystemExit("Stopped by SIGTERM")


def main():
    signal.signal(signal.SIGTERM, terminated)
    phase, *args = sys.argv[1:] or [""]
    seed = "[0-9a-f]{32}"
    note = r"Examples/Listing-[0-9a-f]{32}/Note\.md"
    if not (args and re.fullmatch(seed, args[0])
            and (phase in ("fill", "shared") and len(args) == 1
                 or phase == "page" and len(args) == 3 and args[1].isdigit() and re.fullmatch(note, args[2])
                 or phase == "clean" and (len(args) == 1 or len(args) == 2 and re.fullmatch(note, args[1])))):
        raise SystemExit("Run tests/conflict_listing.sh, or tests/conflict_listing.sh clean SEED NOTE "
                         "with the values an interrupted run printed")
    client = "listing-" + args[0]
    if phase == "clean":
        stop_runs(args[0])
    with patch.object(server, "identity", return_value=(policy.OWNER, client)):
        try:
            forget(client)
            with policy.database() as db:
                db.executemany("INSERT INTO rules VALUES (?,?,?,?)",
                               [(policy.OWNER, client, op, "allow") for op in policy.OPERATIONS])
            if phase == "fill":
                fill(args[0])
            elif phase == "page":
                page_through(int(args[1]), args[2])
            elif phase == "shared":
                shared()
            else:
                clean(args[0], args[1] if len(args) > 1 else "")
        finally:
            forget(client)


if __name__ == "__main__":
    main()
