import hashlib
import os
import re
import sys
import time
import uuid
from unittest.mock import patch

import files
import policy
import server

ORIGINAL = "# Delete retry\n\nkeep these bytes\n"
EDITED = "# Delete retry\n\nedited before the delete\n"
CHANGED = "The branches changed. Read the current versions again."


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def refused(code, text, call, *args):
    try:
        call(*args)
    except Exception as error:
        check(getattr(error, "refusal_code", None) == code and str(error) == text,
              f"{call.__name__} should be refused with [{code}] {text}, got {type(error).__name__} "
              f"[{getattr(error, 'refusal_code', None)}] {error}")
        return
    raise AssertionError(f"{call.__name__} should be refused with [{code}]")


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


def deletion_base(path, text):
    return server.conflicts.request("/delete-base", path=path, digest=hashlib.sha256(text.encode()).hexdigest())


def delete_when_synced(path, revision):
    deadline = time.monotonic() + 60
    while True:
        try:
            return server.delete_file(path, revision)
        except ValueError as error:
            if getattr(error, "refusal_code", None) != "sync_pending" or time.monotonic() >= deadline:
                raise
        time.sleep(1)


def missing(path):
    try:
        server.read_file(path)
    except FileNotFoundError:
        return True
    return False


def restore_id(path, revision):
    with files.directory([".brain-mcp-trash"]) as archive:
        return files.delete_ticket(archive, path, revision)


def start():
    note = f"Examples/Retry-{uuid.uuid4().hex}/Note.md"
    revision = server.create_file(note, ORIGINAL)["revision"]
    base = wait(lambda: deletion_base(note, ORIGINAL), lambda r: r["ready"], "The note did not replicate")["revision"]
    request = server.conflicts.request

    def drop_delete(endpoint, **kwargs):
        if endpoint == "/delete":
            raise RuntimeError("Dropped the delete before it reached the observer")
        return request(endpoint, **kwargs)

    with patch.object(server.conflicts, "request", side_effect=drop_delete):
        try:
            server.delete_file(note, revision)
        except RuntimeError as error:
            check(str(error) == "Dropped the delete before it reached the observer", f"Interrupted delete: {error}")
        else:
            raise AssertionError("The interrupted delete should not finish")
    check(server.read_file(note)["revision"] == revision, "The interrupted delete left the note in place")
    check(server.sync_status(note)["remote_revision"] == base, "The interrupted delete did not reach CouchDB")
    print(note + "\n" + revision + "\n" + base)


def finish(note, revision, base):
    synced = note.replace("Note.md", "Synced.md")
    status = wait(lambda: server.sync_status(note), lambda s: s["remote_revision"].startswith("3-"),
                  "The device's change and change back did not reach CouchDB")
    check(status["state"] == "no_known_conflict" and not status["remote_deleted"], "One live branch after the device sync")
    wait(lambda: server.read_file(synced), lambda r: True, "The mirror did not write the file the device saved last")
    check(server.read_file(note)["revision"] == revision, "The mirror left the unchanged note file alone")
    check(deletion_base(note, ORIGINAL) == {"ready": True, "revision": status["remote_revision"]},
          "CouchDB holds the original bytes at the newer revision")
    refused("sync_changed", CHANGED, server.delete_file, note, revision)
    reread = server.read_file(note)["revision"]
    check(reread == revision, "Reading the note again returns the revision the refused retry used")
    refused("delete_unconfirmed", "Deletion has not been confirmed. Retry the original delete first.",
            server.restore_file, restore_id(note, revision))
    edited = server.edit_file(note, reread, EDITED)["revision"]
    receipt = delete_when_synced(note, edited)
    check(receipt["sync_status"] in ("confirmed", "remote_confirmed_check_mirror"), f"Delete after the edit: {receipt}")
    check(server.sync_status(note)["remote_deleted"], "CouchDB recorded the deletion of the edited note")
    wait(lambda: missing(note), bool, "The mirror did not remove the deleted note")
    delete_when_synced(synced, server.read_file(synced)["revision"])
    try:
        with files.directory(["Examples"]) as examples:
            os.rmdir(note.split("/")[1], dir_fd=examples)
    except FileNotFoundError:
        pass


def main():
    phase = sys.argv[1] if len(sys.argv) > 1 else ""
    lines = (sys.argv[2] if len(sys.argv) > 2 else "").split("\n")
    if phase == "finish" and not (len(lines) == 3 and re.fullmatch(r"Examples/Retry-[0-9a-f]{32}/Note\.md", lines[0])
                                  and re.fullmatch(r"1-[0-9a-f]{32}", lines[2])):
        raise SystemExit("Pass the lines printed by the start phase")
    if phase not in ("start", "finish"):
        raise SystemExit("Pass start, or finish and the lines printed by the start phase")
    client = "retry-" + uuid.uuid4().hex
    with patch.object(server, "identity", return_value=(policy.OWNER, client)):
        try:
            with policy.database() as db:
                db.executemany("INSERT INTO rules VALUES (?,?,?,?)",
                               [(policy.OWNER, client, op, "allow") for op in policy.OPERATIONS])
            if phase == "start":
                start()
            else:
                finish(*lines)
        finally:
            with policy.database() as db:
                for table in ("rules", "clients", "requests"):
                    db.execute(f"DELETE FROM {table} WHERE person=? AND client=?", (policy.OWNER, client))
    if phase == "finish":
        print("Passed the delete retry after a device changed the note and changed it back: the retry is refused, "
              "reading the note again returns the same revision, the interrupted restore ID stays unconfirmed, "
              "and an edit then deletes.")


if __name__ == "__main__":
    main()
