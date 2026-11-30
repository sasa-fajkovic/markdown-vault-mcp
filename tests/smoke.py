import asyncio
import base64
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
    server.restore_file(retried["restore_id"])
    check(server.read_file(interrupted)["content"] == "keep this", "Restore after interrupted delete")
    entry_id = str(uuid.uuid4())
    entry = server.create_log_entry(folder, entry_id, "# Garden visit\n")
    check(server.create_log_entry(folder, entry_id, "# Garden visit\n")["path"] == entry["path"], "Retry log entry")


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
    print("Passed tool registration, default deny, note and attachment operations, retries and CouchDB replication.")
    print("Synthetic files are in " + folder)


if __name__ == "__main__":
    main()
