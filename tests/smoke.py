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
    check(note in server.search("Sow in spring."), "Search")
    check(any(e["path"] == note for e in server.list_files(folder=folder, recursive=True)), "Folder tree")
    check(isinstance(server.get_folder_instructions(note), list), "Instruction discovery")
    outline = server.list_sections(note)
    section = outline["sections"][1]["section_id"]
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
    check(isinstance(server.list_conflicts()["conflicts"], list), "List conflicts")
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
            check(len(asyncio.run(server.mcp.list_tools())) == 17, "Tool registration")
            run(folder)
        finally:
            with policy.database() as db:
                for table in ("rules", "clients", "requests"):
                    db.execute(f"DELETE FROM {table} WHERE person=? AND client=?", (policy.OWNER, client))
    print("Passed tool registration, default deny, note and attachment operations, retries and CouchDB replication.")
    print("Synthetic files are in " + folder)


if __name__ == "__main__":
    main()
