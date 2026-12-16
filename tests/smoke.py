import asyncio
import base64
import hashlib
import os
import time
import uuid
from unittest.mock import patch

import policy
import server
import vaults


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def expect(error_type, call, *args):
    try:
        call(*args)
    except error_type:
        return
    raise AssertionError(f"{call.__name__} should raise {error_type.__name__}")


def eventually(read, accept, message):
    deadline = time.monotonic() + 60
    while not accept(result := read()):
        if time.monotonic() >= deadline:
            raise AssertionError(message + " within 60 seconds")
        time.sleep(1)
    return result


def check_deletion_bases(folder, request):
    note = folder + "/Resaved.md"
    digest = hashlib.sha256(b"same bytes\n").hexdigest()
    first = server.create_file(note, "same bytes\n")["revision"]
    base = eventually(lambda: request("/delete-base", path=note, digest=digest), lambda r: r["ready"],
                      "The note did not replicate")["revision"]
    changed = server.edit_file(note, first, "other bytes\n")["revision"]
    eventually(lambda: request("/delete-base", path=note, digest=hashlib.sha256(b"other bytes\n").hexdigest()),
               lambda r: r["ready"], "The edit did not replicate")
    check(request("/delete-base", path=note, digest=digest, base=base) == {"ready": False},
          "Refuse a later revision whose bytes differ from the archived file")
    server.edit_file(note, changed, "same bytes\n")
    later = eventually(lambda: request("/delete-base", path=note, digest=digest, base=base), lambda r: r["ready"],
                       "A later revision with the same bytes was not accepted as a deletion base")
    check(later["revision"] != base and later["base"] == base, "Refresh a deletion base to identical bytes")
    check(request("/delete-base", path=note, digest=digest, base="1-" + "0" * 32) == {"ready": False},
          "Refuse a deletion base outside the note history")


def run(folder):
    note = folder + "/Plan.md"
    original = "# Garden\n\n## Schedule\nSow in spring.\n\n## Budget\nTen pots.\n"
    written = server.create_file(note, original)
    check(server.read_file(note)["content"] == original, "Read after create")
    check(server.search("Sow in spring.") == {"items": [note], "next": None}, "Search")
    check(any(e["path"] == note for e in server.list_files(folder=folder, recursive=True)["items"]), "Folder tree")
    check(isinstance(server.get_folder_instructions(note)["items"], list), "Instruction discovery")
    preamble = folder + "/Decision.md"
    long_line = "📗" * 12001
    text = "Decision adopted.\r\n" + long_line + "\r## Details\n" + "detail\n" * 10000
    version = server.create_file(preamble, text)["revision"]
    first = server.read_lines(preamble, limit=1)
    check(first["content"] == "Decision adopted.\r\n" and isinstance(first["next"], str), "Read preamble")
    second = server.read_lines(preamble, cursor=first["next"])
    check(second["content"] == long_line[:12000] and second["start_line"] == 2, "Bound huge line")
    third = server.read_lines(preamble, limit=1, cursor=second["next"])
    check(second["content"] + third["content"] == long_line + "\r", "Recover split Unicode line")
    last = server.read_lines(preamble, start_line=10003)
    check(last["content"] == "detail\n" and last["next"] is None, "End of file")
    expect(ValueError, server.read_lines, preamble, 10004)
    server.edit_file(preamble, version, "Updated\n")
    expect(ValueError, server.read_lines, preamble, 1, 1, 1, version)
    expect(ValueError, server.read_lines, preamble, None, 50, None, None, third["next"])
    outline = server.list_sections(note)
    section = outline["items"][1]["section_id"]
    check("spring" in server.read_section(note, section, outline["revision"])["content"], "Section read")
    server.replace_section(note, section, outline["revision"], "## Schedule\nSow in April.\n\n")
    expect(ValueError, server.edit_file, note, written["revision"], "Old revision")
    updated = server.read_file(note)
    check("Ten pots." in updated["content"] and "April" in updated["content"], "Section edit")
    server.edit_file(note, updated["revision"], updated["content"] + "\nOne spare pot.\n")
    deadline = time.monotonic() + 60
    while not server.sync_status(note).get("remote_document"):
        if time.monotonic() >= deadline:
            raise AssertionError("The mirror did not replicate the note to CouchDB within 60 seconds")
        time.sleep(1)
    check(isinstance(server.list_conflicts()["items"], list), "List conflicts")
    cursors = [(cursor, RuntimeError, server.paging.INVALID) for cursor in (
        "g1AAAAA2eJzLYWBgYMpgSmHgKy5JLCrJTq2MT8lPzkzJBYozp1kZgqQ4YFIwwSwAhLwOXQ", "YQ==", "a*b")]
    for cursor, error_type, sentence in [*cursors, (server.list_files(limit=1)["next"], ValueError, server.paging.FOREIGN)]:
        try:
            server.list_conflicts(cursor)
        except error_type as error:
            check(error.refusal_code == "invalid_argument" and str(error) == sentence, "Invalid cursor: " + str(error))
        else:
            raise AssertionError("list_conflicts accepted the cursor " + cursor)
    asset = folder + "/Design/plot.bin"
    data = base64.b64encode(bytes(range(256))).decode()
    server.create_file(asset, data, "base64")
    check(server.read_file(asset, "base64")["content"] == data, "Attachment round trip")
    asset_path = vaults.root() / asset
    os.utime(asset_path, (946684800, 946684800))
    deleted_mtime = asset_path.stat().st_mtime_ns
    moved = server.move_file(asset, folder + "/Design/layout.bin", server.read_file(asset, "base64")["revision"])
    receipt = server.delete_file(moved["path"], moved["revision"])
    check(server.delete_file(moved["path"], moved["revision"]) == receipt, "Retry delete")
    server.restore_file(receipt["restore_id"])
    moved_path = vaults.root() / moved["path"]
    restored_mtime = moved_path.stat().st_mtime_ns
    check(restored_mtime > deleted_mtime, "Restore refreshes the file mtime")
    check(server.restore_file(receipt["restore_id"])["status"] == "already_restored", "Retry restore")
    check(moved_path.stat().st_mtime_ns == restored_mtime, "Retry restore preserves the file mtime")
    check(server.read_file(moved["path"], "base64")["content"] == data, "Restored bytes")
    interrupted = folder + "/Interrupted.md"
    version = server.create_file(interrupted, "keep this")["revision"]
    request = server.conflicts.request

    def lose_reply(endpoint, **kwargs):
        result = request(endpoint, **kwargs)
        if endpoint == "/delete":
            raise RuntimeError("Dropped reply after remote commit")
        return result

    deadline = time.monotonic() + 20
    while True:
        version = server.read_file(interrupted)["revision"]
        with patch.object(server.conflicts, "request", side_effect=lose_reply):
            try:
                server.delete_file(interrupted, version)
            except ValueError as error:
                if str(error) != "The file changed. Read the latest revision first." or time.monotonic() >= deadline:
                    raise
                continue
            except RuntimeError as error:
                check(str(error) == "Dropped reply after remote commit", "Reached the intended retry boundary")
                break
            raise AssertionError("Expected reply to be lost")
    retried = server.delete_file(interrupted, version)
    check(retried["sync_status"] == "confirmed", "Recover committed delete after lost reply")
    deleted_base = (vaults.root() / ".brain-mcp-trash" / (retried["restore_id"] + ".base")).read_text()
    server.restore_file(retried["restore_id"])
    check(server.read_file(interrupted)["content"] == "keep this", "Restore after interrupted delete")
    kept = hashlib.sha256(b"keep this").hexdigest()
    eventually(lambda: request("/delete-base", path=interrupted, digest=kept), lambda r: r["ready"],
               "The restored note did not replicate")
    check(request("/delete-base", path=interrupted, digest=kept, base=deleted_base) == {"ready": False},
          "Refuse a deletion base that was already deleted")
    check_deletion_bases(folder, request)
    entry_id = str(uuid.uuid4())
    entry = server.create_log_entry(folder, entry_id, "# Garden visit\n")
    check(server.create_log_entry(folder, entry_id, "# Garden visit\n")["path"] == entry["path"], "Retry log entry")
    check_hidden_files(folder)


def hidden(call, *args):
    try:
        call(*args)
    except PermissionError as error:
        return getattr(error, "refusal_code", None) == "hidden"
    return False


def check_hidden_files(folder):
    private = folder + "/Private"
    server.create_file(private + "/Shown.md", "shown note\n")
    (vaults.root() / private / "Secret.md").write_text("smoke secret note\n")
    (vaults.root() / private / "IGNORE.md").write_text("*\n!Shown.md\n")
    check(hidden(server.read_file, private + "/Secret.md"), "Hide a file")
    check(hidden(server.read_file, private + "/IGNORE.md"), "Hide IGNORE.md")
    check(hidden(server.create_file, private + "/New.md", "x"), "Refuse a create in a hidden folder")
    check(server.read_file(private + "/Shown.md")["content"] == "shown note\n", "Read an exception")
    check([item["path"] for item in server.list_files(folder=private, recursive=True)["items"]] == [private + "/Shown.md"],
          "List only visible files")
    check(server.search("smoke secret note") == {"items": [], "next": None}, "Leave hidden files out of search")


def main():
    run_id = uuid.uuid4().hex
    folder = "Examples/Smoke-" + run_id
    client = "smoke-" + run_id
    with patch.object(server, "identity", return_value=(policy.OWNER, client)):
        try:
            with policy.database() as db:
                check(policy.mode_for(db, policy.OWNER, client, "read") == "deny",
                      "Run this check on a new test deployment with default-deny rules")
            expect(PermissionError, server.search, "Garden")
            with policy.database() as db:
                db.executemany("INSERT INTO rules VALUES (?,?,?,?)",
                               [(policy.OWNER, client, op, "allow") for op in policy.OPERATIONS])
            check(len(asyncio.run(server.mcp.list_tools())) == 18, "Tool registration")
            run(folder)
        finally:
            with policy.database() as db:
                for table in ("rules", "clients", "requests"):
                    db.execute(f"DELETE FROM {table} WHERE person=? AND client=?", (policy.OWNER, client))
    print("Passed tool registration, default deny, note and attachment operations, retries, deletion bases, hidden files "
          "and CouchDB replication.")
    print("Synthetic files are in " + folder)


if __name__ == "__main__":
    main()
