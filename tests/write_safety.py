import hashlib
import io
import json
import os
import sqlite3
import sys
import tempfile
import time
import uuid
import zipfile
from contextlib import closing, redirect_stderr, redirect_stdout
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
        if not files.EDIT_ARCHIVE_NAME.fullmatch(archive.name):
            continue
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

    bulk = {}
    for index in range(40):
        bulk_path = f"Bulk/Note {index}.md"
        previous = f"Original note {index}.\n"
        version = server.create_file(bulk_path, previous)["revision"]
        server.edit_file(bulk_path, version, f"Edited note {index}.\n")
        bulk[version] = (bulk_path, previous.encode())
    entries.update(bulk)
    assert archived(root) == entries

    directory = root / files.EDIT_ARCHIVE
    bundles = sorted(directory.glob("*.zip"))
    with patch.object(files, "EDIT_ARCHIVE_MAX_FILES", len(bundles)):
        rejected(ValueError, "Edit recovery storage is full", server.edit_file, path, current, "next")
        assert archived(root) == entries and (root / path).read_bytes() == b""
        oldest = bundles[0]
        with zipfile.ZipFile(oldest) as bundle:
            aged_revision = json.loads(bundle.read("metadata.json"))["revision"]
        aged = time.time() - files.EDIT_ARCHIVE_MIN_AGE - 60
        os.utime(oldest, (aged, aged))
        with patch.object(files, "EDIT_ARCHIVE_MAX_BYTES", sum(item.stat().st_size for item in bundles[1:])):
            rejected(ValueError, "Edit recovery storage is full", server.edit_file, path, current, "next")
        assert archived(root) == entries and (root / path).read_bytes() == b""
        server.edit_file(path, current, "next")
    del entries[aged_revision]
    entries[current] = (path, b"")
    assert archived(root) == entries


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


def check_name_collisions(root):
    taken = "already exists with a name that differs only by letter case or Unicode form"
    renamed = "changes only letter case or Unicode form does not sync reliably"
    server.create_file("Projects/Straße.md", "Street\n")
    rejected(ValueError, "Projects/Straße.md " + taken, server.create_file, "Projects/Strasse.md", "Other\n")
    plan = server.create_file("Projects/Plan.md", "Plan\n")["revision"]
    rejected(ValueError, "Projects/Plan.md " + taken, server.create_file, "Projects/plan.md", "Other\n")
    rejected(ValueError, "Projects " + taken, server.create_file, "projects/Other.md", "Other\n")
    rejected(ValueError, "Projects " + taken, server.create_log_entry, "PROJECTS", str(uuid.uuid4()), "Visit\n")
    cafe = server.create_file("Projects/Caf\u00e9.md", "Composed\n")["revision"]
    rejected(ValueError, "Projects/Caf\u00e9.md " + taken, server.create_file, "Projects/Cafe\u0301.md", "Decomposed\n")
    rejected(ValueError, renamed, server.move_file, "Projects/Caf\u00e9.md", "Projects/Cafe\u0301.md", cafe)
    rejected(ValueError, renamed, server.move_file, "Projects/Plan.md", "Projects/PLAN.md", plan)
    rejected(ValueError, renamed, server.move_file, "Projects/Plan.md", "projects/Plan.md", plan)
    rejected(ValueError, "Projects " + taken, server.move_file, "Projects/Plan.md", "projects/Other.md", plan)
    assert not (root / "projects").exists() and not (root / "PROJECTS").exists()
    interim = server.move_file("Projects/Plan.md", "Projects/Plan draft.md", plan)
    final = server.move_file(interim["path"], "Projects/PLAN.md", interim["revision"])
    assert (root / final["path"]).read_text() == "Plan\n"
    receipt(root, "5" * 32, "Projects/Plan.md")
    rejected(ValueError, "Projects/PLAN.md " + taken, server.restore_file, "5" * 32)
    assert sorted(p.name for p in (root / "Projects").iterdir() if p.suffix == ".md") == sorted(
        ["AGENTS.md", "Caf\u00e9.md", "Meeting.md", "PLAN.md", "Stra\u00dfe.md"])


def check_name_retries(root):
    ticket = "6" * 32
    receipt(root, ticket, "Restored/Plan.md")
    assert server.restore_file(ticket)["status"] == "restored"
    interim = server.move_file("Restored/Plan.md", "Restored/Plan draft.md", server.read_file("Restored/Plan.md")["revision"])
    server.move_file(interim["path"], "Restored/PLAN.md", interim["revision"])
    assert server.restore_file(ticket)["status"] == "already_restored"
    entry = str(uuid.uuid4())
    server.create_log_entry("Logs", entry, "# Visit\n")
    os.rename(root / "Logs", root / "LOGS")
    assert server.create_log_entry("Logs", entry, "# Visit\n")["status"] == "already_recorded"


def check_folder_names(root):
    renamed = "changes only letter case or Unicode form does not sync reliably"
    both = "exist with names that differ only by letter case or Unicode form, so edits"
    taken = "already exists with a name that differs only by letter case or Unicode form"
    trailing = "drop a trailing dot or space"
    stale = server.create_file("Folders/Stale.md", "Stale\n")["revision"]
    first = server.create_file("Folders/Sub/A.md", "A\n")["revision"]
    rejected(ValueError, renamed, server.move_file, "Folders/Sub/A.md", "Folders/SUB/A.md", first)
    interim = server.move_file("Folders/Sub/A.md", "Folders/Tmp/A.md", first)
    assert (root / "Folders/Sub").is_dir()
    server.move_file(interim["path"], "Folders/SUB/A.md", interim["revision"])
    assert sorted(p.name for p in (root / "Folders").iterdir() if p.is_dir()) == ["SUB", "Tmp"]
    rejected(ValueError, "file changed", server.move_file, "Folders/Stale.md", "Folders/Newdir/Stale.md", "v2-stale")
    assert not (root / "Folders/Newdir").exists()
    server.create_file("Folders/NEWDIR/y.md", "y\n")

    for folder, name in (("Sib", "a.md"), ("sib", "b.md")):
        (root / "Folders" / folder).mkdir()
        (root / "Folders" / folder / name).write_text(name)
    receipt(root, "4" * 32, "Folders/Sib/c.md")
    assert server.restore_file("4" * 32)["status"] == "restored"
    rejected(ValueError, "Folders/sib/b.md " + taken, server.move_file, "Folders/Sib/c.md", "Folders/Sib/b.md",
             server.read_file("Folders/Sib/c.md")["revision"])
    rejected(ValueError, "Folders/Sib and Folders/sib " + both, server.create_file, "Folders/Sib/new.md", "New\n")
    rejected(ValueError, "Folders/sib and Folders/Sib " + both, server.create_file, "Folders/sib/new.md", "New\n")
    rejected(ValueError, "Folders/Sib and Folders/sib " + both, server.move_file, "Folders/Stale.md", "Folders/Sib/Stale.md", stale)
    server.move_file("Folders/Sib/a.md", "Folders/Sib/a2.md", server.read_file("Folders/Sib/a.md")["revision"])
    server.move_file("Folders/sib/b.md", "Folders/Sib/b2.md", server.read_file("Folders/sib/b.md")["revision"])
    server.create_file("Folders/Sib/new.md", "New\n")
    assert sorted(p.name for p in (root / "Folders").iterdir() if p.is_dir()) == ["NEWDIR", "SUB", "Sib", "Tmp"]
    (root / "Folders/Kind").mkdir()
    (root / "Folders/kind").write_text("kind\n")
    rejected(ValueError, "Folders/Kind and Folders/kind " + both, server.create_file, "Folders/Kind/new.md", "New\n")

    for name in ("Folders/Plan.md.", "Folders/Plan.md ", "Folders/Notes /x.md", "Folders/Notes./x.md"):
        rejected(ValueError, trailing, server.create_file, name, "x\n")
    rejected(ValueError, trailing, server.move_file, "Folders/Stale.md", "Folders/Stale.md.", stale)
    (root / "Folders/Legacy.").mkdir()
    (root / "Folders/Old.md.").write_text("Old\n")
    server.create_file("Folders/Legacy./x.md", "x\n")
    server.move_file("Folders/Old.md.", "Folders/Old.md", server.read_file("Folders/Old.md.")["revision"])
    receipt(root, "2" * 32, "Folders/Kept./Old.md ")
    assert server.restore_file("2" * 32)["status"] == "restored"
    rejected(ValueError, trailing, server.create_file, "Folders/Kept./New.md.", "x\n")
    assert not (root / "Folders/Notes ").exists() and not (root / "Folders/Notes.").exists()


def check_syncing_names(root):
    syncing = "still has a live file at this name or a letter-case variant"
    live = {"state": "no_known_conflict", "remote_document": True, "remote_deleted": False}
    source = server.create_file("Remote/Source.md", "Source\n")["revision"]
    with patch.object(server.conflicts, "guard", return_value=live):
        rejected(ValueError, syncing, server.create_file, "Remote/PLAN.md", "x\n")
        rejected(ValueError, syncing, server.move_file, "Remote/Source.md", "Remote/PLAN.md", source)
        rejected(ValueError, syncing, server.create_log_entry, "Remote", str(uuid.uuid4()), "# Remote\n")
        rejected(FileExistsError, "File exists", server.create_file, "Remote/Source.md", "x\n")
    assert sorted(p.name for p in (root / "Remote").iterdir()) == ["Source.md"]
    server.create_file("Remote/PLAN.md", "x\n")


def run_edit_purge(days, *flags):
    scope = ["--vault", OWNER] if HOUSEHOLD else []
    output = io.StringIO()
    with patch.object(sys, "argv", ["policy.py", "purge-edits", *scope, "--older-than-days", str(days), *flags]):
        with redirect_stdout(output):
            policy.main()
    return json.loads(output.getvalue())


def check_edit_purge(root):
    directory = root / files.EDIT_ARCHIVE
    assert run_edit_purge(7, "--apply") == {"purged": 0}
    assert not directory.exists()
    for path in ("Old.md", "Recent.md", "Boundary.md"):
        revision = server.create_file(path, f"Original bytes for {path}")["revision"]
        server.edit_file(path, revision, "Revised bytes")
    bundles = {}
    for archive in directory.glob("*.zip"):
        with zipfile.ZipFile(archive) as bundle:
            bundles[json.loads(bundle.read("metadata.json"))["path"]] = archive
    old = bundles["Old.md"]
    outside = root / "Outside"
    outside.write_bytes(b"keep this")
    unrelated = directory / "operator-recovery.zip"
    unrelated.write_bytes(b"keep this too")
    now = time.time_ns()
    boundary = now - files.EDIT_ARCHIVE_MIN_AGE * 1_000_000_000
    os.utime(old, ns=(boundary - 1_000_000_000,) * 2)
    os.utime(bundles["Boundary.md"], ns=(boundary,) * 2)
    initial = archived(root)
    with patch.object(files.time, "time_ns", return_value=now):
        assert run_edit_purge(8, "--apply") == {"purged": 0}
        assert run_edit_purge(7) == {"eligible": 1}
        errors = io.StringIO()
        with redirect_stderr(errors):
            rejected(SystemExit, "2", run_edit_purge, 6, "--apply")
        assert "at least 7 whole days" in errors.getvalue()
        assert archived(root) == initial
        renamed = root / "SavedArchives"
        directory.rename(renamed)
        directory.symlink_to(renamed, target_is_directory=True)
        with redirect_stderr(io.StringIO()):
            rejected(SystemExit, "2", run_edit_purge, 7, "--apply")
        assert archived(root) == initial
        directory.unlink()
        renamed.rename(directory)
        foreign = directory / ("a" * 64 + ".zip")
        foreign.symlink_to(outside)
        with redirect_stderr(io.StringIO()):
            rejected(SystemExit, "2", run_edit_purge, 7, "--apply")
        assert foreign.is_symlink() and old.exists()
        foreign.unlink()
        os.link(outside, foreign)
        with redirect_stderr(io.StringIO()):
            rejected(SystemExit, "2", run_edit_purge, 7, "--apply")
        assert os.path.samefile(outside, foreign) and old.exists()
        foreign.unlink()
        assert run_edit_purge(7, "--apply") == {"purged": 1}
        assert run_edit_purge(7, "--apply") == {"purged": 0}
    assert not old.exists()
    assert {path for path, _ in archived(root).values()} == {"Recent.md", "Boundary.md"}
    assert outside.read_bytes() == b"keep this" and unrelated.read_bytes() == b"keep this too"


def check_migration(state):
    class InterruptedVacuum(sqlite3.Connection):
        def execute(self, sql, *args):
            if sql == "VACUUM":
                raise sqlite3.OperationalError("fixture vacuum interrupted")
            return super().execute(sql, *args)

    connect = sqlite3.connect
    for version in (0, 1):
        with policy.database():
            pass
        saved_arguments = {"path": "old.md"}
        old_body = f"Previously persisted note body for schema {version}."
        deleted_body = f"Deleted approval body for schema {version}. "
        expires = int(time.time()) + 600
        with closing(connect(state)) as db, db:
            db.execute("PRAGMA secure_delete=OFF")
            db.execute(f"PRAGMA user_version={version}")
            db.execute("INSERT INTO requests VALUES (?,?,?,?,?,?,?,?)",
                       ("deleted", OWNER, CLIENT, "edit", json.dumps({"content": deleted_body * 4096}),
                        "discarded-fingerprint", "pending", expires))
            db.execute("DELETE FROM requests WHERE id='deleted'")
            old_arguments = {**saved_arguments, "content": old_body} if version == 0 else saved_arguments
            db.execute("INSERT INTO requests VALUES (?,?,?,?,?,?,?,?)",
                       ("old", OWNER, CLIENT, "edit", json.dumps(old_arguments),
                        "old-fingerprint", "approved", expires))
        assert deleted_body.encode() in state.read_bytes()
        if version == 0:
            assert old_body.encode() in state.read_bytes()
        with patch.object(policy.sqlite3, "connect",
                          side_effect=lambda *args, **kw: connect(*args, factory=InterruptedVacuum, **kw)):
            rejected(sqlite3.OperationalError, "fixture vacuum interrupted", policy.database().__enter__)
        with closing(connect(state)) as db:
            assert db.execute("PRAGMA user_version").fetchone()[0] == version
        with policy.database() as db:
            assert db.execute("PRAGMA user_version").fetchone()[0] == 2
            assert db.execute("PRAGMA freelist_count").fetchone()[0] == 0
            row = db.execute("SELECT arguments,fingerprint,status FROM requests WHERE id='old'").fetchone()
            assert json.loads(row["arguments"]) == saved_arguments
            assert row["fingerprint"] == "old-fingerprint" and row["status"] == "approved"
            db.execute("DELETE FROM requests WHERE id='old'")
        assert deleted_body.encode() not in state.read_bytes() and old_body.encode() not in state.read_bytes()
        with patch.object(policy.sqlite3, "connect",
                          side_effect=lambda *args, **kw: connect(*args, factory=InterruptedVacuum, **kw)):
            with policy.database():
                pass


def main():
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        state = root / "policy.sqlite"
        vault = root / "vault"
        vault.mkdir()
        with (
            patch.object(policy, "DATABASE_PATH", state),
            patch.object(vaults, "root", return_value=vault),
            patch.object(server, "identity", return_value=(OWNER, CLIENT)),
            patch.object(server.conflicts, "guard", return_value={"remote_deleted": True}),
            patch.object(server.conflicts, "status", return_value={"state": "no_known_conflict"}),
        ):
            check_migration(state)
            check_instructions(vault)
            check_archives(vault)
            check_trash(vault)
            check_name_collisions(vault)
            check_name_retries(vault)
            check_folder_names(vault)
            check_syncing_names(vault)
            purge_vault = root / "purge-vault"
            purge_vault.mkdir()
            with patch.object(vaults, "root", return_value=purge_vault):
                check_edit_purge(purge_vault)
    print("Instruction policy, approval migration, exact edit archives, edit retention, both archive purges and new-name checks passed.")


if __name__ == "__main__":
    main()
