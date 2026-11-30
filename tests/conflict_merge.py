import hashlib
import re
import sys
import time
import uuid
from unittest.mock import patch

import policy
import server

BRANCHES = {"# Conflict test\n\nstatus: first writer\n", "# Conflict test\n\nstatus: second writer\n"}
MERGED = "# Conflict test\n\nstatus: first writer, then second writer\n"
REFUSED = "Unresolved LiveSync conflict"


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def expect(error_type, text, call, *args):
    try:
        call(*args)
    except error_type as error:
        check(text in str(error), f"{call.__name__}: {error}")
        return
    raise AssertionError(f"{call.__name__} should raise {error_type.__name__}")


def wait(read, accept, message):
    deadline = time.monotonic() + 60
    while True:
        try:
            result = read()
        except FileNotFoundError:
            result = None
        if result is not None and accept(result):
            return result
        if time.monotonic() >= deadline:
            raise AssertionError(message + " within 60 seconds")
        time.sleep(1)


def listed(note):
    cursor = None
    while True:
        page = server.list_conflicts(cursor)
        for entry in page["items"]:
            if entry["path"] == note:
                return entry
        if not page["next"]:
            return None
        cursor = page["next"]


def all_versions(note):
    page = server.read_conflict_versions(note)
    items = page["items"]
    while page["next"]:
        page = server.read_conflict_versions(note, page["next"])
        items += page["items"]
    return page["revisions"], items


def remote_matches(note, text):
    digest = hashlib.sha256(text.encode()).hexdigest()
    return server.conflicts.request("/delete-base", path=note, digest=digest)


def edit_merged(note, text):
    current = server.read_file(note)
    check(current["content"] == MERGED, "The mirror kept the merged text until the next edit")
    try:
        return server.edit_file(note, current["revision"], text)
    except ValueError as error:
        if "file changed" not in str(error):
            raise
        return None


def run(note, base):
    status = wait(lambda: server.sync_status(note), lambda s: s["state"] == "conflict",
                  "The two writers did not leave a conflict on the sync server")
    check(status["branches"] == 2 and not status["remote_deleted"], "Two live branches")
    check(listed(note) == {"path": note, "branches": 2}, "List conflicts")
    mirrored = wait(lambda: server.read_file(note), lambda r: True, "The mirror did not write the conflicted note")
    check(mirrored["content"] in BRANCHES and mirrored["sync_status"]["state"] == "conflict", "Read reports the conflict")
    revision = mirrored["revision"]
    expect(ValueError, REFUSED, server.edit_file, note, revision, "Ordinary edit")
    expect(ValueError, REFUSED, server.create_file, note, "Ordinary create")
    expect(ValueError, REFUSED, server.move_file, note, note.replace("Note.md", "Moved.md"), revision)
    expect(ValueError, REFUSED, server.delete_file, note, revision)
    check(server.read_file(note)["content"] == mirrored["content"], "Refused writes leave the mirror file alone")

    revisions, versions = all_versions(note)
    check(len(revisions) == 2, "Both revisions")
    check({item["content"] for item in versions} == BRANCHES, "Both branch texts")
    check(not any(item["deleted"] for item in versions), "No deleted branch")
    merged = server.merge_conflict(note, revisions, MERGED)
    check(merged["branches"] == 1 and merged["sha256"] == hashlib.sha256(MERGED.encode()).hexdigest(), "Merge result")

    status = server.sync_status(note)
    check(status["state"] == "no_known_conflict" and status["branches"] == 1, "Single surviving revision")
    check(status["remote_revision"] == merged["remote_revision"] and not status["remote_deleted"], "Merged revision is current")
    check(listed(note) is None, "Conflict list cleared")
    expect(RuntimeError, "no current conflict", server.read_conflict_versions, note)
    check(remote_matches(note, MERGED) == {"ready": True, "revision": merged["remote_revision"]},
          "Decrypted remote content equals the merged text")
    check(server.conflicts.request("/delete-base", path=note, digest=hashlib.sha256(MERGED.encode()).hexdigest(),
                                   base=base) == {"ready": False},
          "Refuse a deletion base that the retired branch also descends from")
    wait(lambda: server.read_file(note), lambda r: r["content"] == MERGED, "The mirror did not apply the merged text")

    followup = MERGED + "\nEdited after the merge.\n"
    wait(lambda: edit_merged(note, followup), lambda r: True, "The edit after the merge was not accepted")
    status = wait(lambda: server.sync_status(note), lambda s: s["remote_revision"] != merged["remote_revision"],
                  "The edit after the merge did not replicate")
    check(status["state"] == "no_known_conflict" and status["branches"] == 1, "The next edit extends the merged revision")
    check(remote_matches(note, followup)["ready"], "Remote content matches the edit after the merge")


def main():
    note, _, base = (sys.argv[1] if len(sys.argv) > 1 else "").partition("\n")
    if not re.fullmatch(r"Examples/Conflict-[0-9a-f]{32}/Note\.md", note) or not re.fullmatch(r"1-[0-9a-f]{32}", base):
        raise SystemExit("Pass the note path and base revision printed by tests/conflict_writers.cjs")
    client = "conflict-" + uuid.uuid4().hex
    with patch.object(server, "identity", return_value=(policy.OWNER, client)):
        try:
            with policy.database() as db:
                db.executemany("INSERT INTO rules VALUES (?,?,?,?)",
                               [(policy.OWNER, client, op, "allow") for op in policy.OPERATIONS])
            run(note, base)
        finally:
            with policy.database() as db:
                for table in ("rules", "clients", "requests"):
                    db.execute(f"DELETE FROM {table} WHERE person=? AND client=?", (policy.OWNER, client))
    print("Passed conflict detection, refused writes, branch reads, merge, single surviving revision, remote content, "
          "the deletion base check and mirror match.")
    print("Synthetic files are in " + note.rsplit("/", 1)[0])


if __name__ == "__main__":
    main()
