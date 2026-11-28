import hashlib
import json
import os
import sqlite3
import sys
import tempfile
import time
import zipfile
from pathlib import Path
from unittest.mock import patch

from fastmcp.server.auth.providers.jwt import StaticTokenVerifier

os.environ.update(OIDC_ID="fixture", OIDC_SECRET="fixture", OIDC_SUBJECT="fixture",
                  MCP_PUBLIC_URL="https://gateway.example.test", OIDC_ISSUER="https://oidc.example.test")

with patch("fastmcp.server.auth.oidc_proxy.OIDCProxy", return_value=StaticTokenVerifier({})):
    import server

import files
import policy
import vaults


HOUSEHOLD = hasattr(policy, "USERS")
OWNER = policy.USERS[0] if HOUSEHOLD else policy.OWNER
CLIENT = "chatgpt"


def rejected(error, text, call, *args):
    try:
        call(*args)
    except error as caught:
        assert text in str(caught), str(caught)
        return
    raise AssertionError(f"{call.__name__} did not raise {error.__name__}")


def rule(operation, mode):
    arguments = [OWNER, CLIENT] if HOUSEHOLD else [CLIENT]
    with patch.object(sys, "argv", ["policy.py", "set", *arguments, operation, mode]):
        policy.main()


def archived(root):
    result = {}
    for archive in (root / files.EDIT_ARCHIVE).glob("*.zip"):
        with zipfile.ZipFile(archive) as bundle:
            metadata = json.loads(bundle.read("metadata.json"))
            result[metadata["revision"]] = (metadata["path"], bundle.read("content"))
    return result


def receipt(root, ticket, path, *, confirmed=True):
    trash = root / ".brain-mcp-trash"
    trash.mkdir(exist_ok=True)
    (trash / ticket).write_bytes(b"archived bytes")
    (trash / (ticket + ".json")).write_text(json.dumps(path))
    (trash / (ticket + ".base")).write_text("sync-revision")
    if confirmed:
        confirmation = trash / (ticket + ".confirmed")
        confirmation.write_text("deletion-revision")
        old = time.time() - 3 * 86400
        os.utime(confirmation, (old, old))
    return trash


def check_instructions(root):
    for operation in policy.OPERATIONS:
        rule(operation, "allow")
    guidance = "Projects/AGENTS.md"
    ordinary = "Projects/Meeting.md"
    original = server.create_file(ordinary, "### Example\nOrdinary content.\n")["revision"]
    (root / guidance).write_text("### Conventions\nUse dates.\n")
    version = server.read_file(guidance)["revision"]
    sections = server.list_sections(guidance)["sections"]
    rejected(PermissionError, "Denied", server.create_file, "AGENTS.md", "New rules.")
    rejected(PermissionError, "Denied", server.edit_file, guidance, version, "Replacement rules.")
    rejected(PermissionError, "Denied", server.replace_section, guidance, sections[0]["section_id"], version, "")
    rejected(PermissionError, "Denied", server.merge_conflict, guidance, ["one", "two"], "Merged rules.")
    rejected(PermissionError, "Denied", server.move_file, ordinary, guidance, original)
    rejected(PermissionError, "Denied", server.move_file, guidance, "Projects/Other.md", version)
    rejected(PermissionError, "Denied", server.delete_file, guidance, version)
    retired = "3" * 32
    receipt(root, retired, "Retired/AGENTS.md")
    rejected(PermissionError, "Denied", server.restore_file, retired)

    rule("edit", "ask")
    rule("instructions", "ask")
    private_body = "fixture note body 1357"
    rejected(PermissionError, "Owner approval required", server.edit_file, guidance, version, private_body)
    with policy.database() as db:
        pending, = db.execute("SELECT id,arguments FROM requests").fetchall()
        summary = json.loads(pending["arguments"])
        assert summary["path"] == guidance and summary["instructions"] is True
        assert summary["content_bytes"] == len(private_body.encode())
        assert summary["content_sha256"] == hashlib.sha256(private_body.encode()).hexdigest()
        assert private_body not in pending["arguments"]
        db.execute("UPDATE requests SET status='approved' WHERE id=?", (pending["id"],))
    rejected(PermissionError, "Owner approval required", server.edit_file, guidance, version, "Different content.")
    server.edit_file(guidance, version, private_body)
    assert (root / guidance).read_text() == private_body
    rejected(PermissionError, "Owner approval required", server.edit_file, guidance, version, private_body)
    rule("instructions", "deny")
    with policy.database() as db:
        assert not db.execute("SELECT id FROM requests").fetchall()
    rule("edit", "allow")
    rule("instructions", "allow")
    assert server.restore_file(retired)["status"] == "restored"
    assert server.restore_file(retired)["status"] == "already_restored"


def check_archives(root):
    rule("delete", "ask")
    path = "Planning.md"
    original = b"# Planning\r\n\r\n## Details\r\nRecover this.\r\n"
    version = server.create_file(path, original.decode())["revision"]
    outline = server.list_sections(path)
    section = outline["sections"][1]["section_id"]
    revised = server.replace_section(path, section, version, "")["revision"]
    revised_bytes = (root / path).read_bytes()
    assert b"Recover this." not in revised_bytes
    server.edit_file(path, revised, "")
    assert (root / path).read_bytes() == b""
    entries = archived(root)
    assert entries[version] == (path, original)
    assert entries[revised] == (path, revised_bytes)
    rejected(ValueError, "file changed", server.edit_file, path, version, "stale")
    assert archived(root) == entries
    current = server.read_file(path)["revision"]
    with patch.object(files, "archive_edit", side_effect=OSError("fixture archive failure")):
        rejected(OSError, "fixture archive failure", server.edit_file, path, current, "failed")
    assert (root / path).read_bytes() == b""

    with patch.object(files, "EDIT_ARCHIVE_LIMIT", 2):
        newest = server.edit_file(path, current, "newest")["revision"]
        server.edit_file(path, newest, "next")
    assert archived(root) == {current: (path, b""), newest: (path, b"newest")}


def check_trash(root):
    expired = "7" * 32
    unconfirmed = "8" * 32
    restoring = "9" * 32
    trash = receipt(root, expired, "Old.md")
    receipt(root, unconfirmed, "Unconfirmed.md", confirmed=False)
    receipt(root, restoring, "Restoring.md")
    (trash / (restoring + ".restoring")).write_bytes(b"interrupted witness")
    assert files.purge_trash(1) == 1 and (trash / expired).exists()
    assert files.purge_trash(1, apply=True) == 1
    assert files.purge_trash(1, apply=True) == 0
    assert not (trash / expired).exists() and (trash / (expired + ".json")).is_file()
    assert (trash / unconfirmed).is_file() and (trash / restoring).is_file()
    rejected(ValueError, "Archived bytes are unavailable", server.restore_file, expired)


def check_migration():
    with policy.database() as db:
        record = json.dumps({"path": "old.md", "content": "previously persisted body"})
        db.execute("INSERT INTO requests VALUES (?,?,?,?,?,?,?,?)",
                   ("old", OWNER, CLIENT, "edit", record, "old-fingerprint", "approved", int(time.time()) + 600))
        db.execute("PRAGMA user_version=0")
    with policy.database() as db:
        row = db.execute("SELECT arguments,fingerprint,status FROM requests WHERE id='old'").fetchone()
        assert json.loads(row["arguments"]) == {"path": "old.md"}
        assert row["fingerprint"] == "old-fingerprint" and row["status"] == "approved"
        db.execute("DELETE FROM requests WHERE id='old'")


def main():
    connect = sqlite3.connect
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        state = root / "policy.sqlite"
        vault = root / "vault"
        vault.mkdir()
        with (
            patch.object(policy.sqlite3, "connect", side_effect=lambda _, **kwargs: connect(state, **kwargs)),
            patch.object(vaults, "root", return_value=vault),
            patch.object(server, "identity", return_value=(OWNER, CLIENT)),
            patch.object(server.conflicts, "guard", return_value={"remote_deleted": True}),
            patch.object(server.conflicts, "status", return_value={"state": "no_known_conflict"}),
        ):
            check_migration()
            check_instructions(vault)
            check_archives(vault)
            check_trash(vault)
    print("Instruction policy, approval redaction and migration, exact edit archives, retention and trash purge passed.")


if __name__ == "__main__":
    main()
