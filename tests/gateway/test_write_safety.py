import asyncio
import base64
import ctypes
import errno
import fcntl
import hashlib
import importlib.util
import io
import json
import os
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import uuid
import zipfile
from contextlib import ExitStack, closing, redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastmcp.server.auth import AccessToken
from fastmcp.server.auth.oidc_proxy import OIDCConfiguration, OIDCProxy

pytestmark = pytest.mark.own_process

ISSUER = "https://oidc.example.test"
os.environ.update(OIDC_ID="fixture", OIDC_SECRET="fixture", OIDC_SUBJECT="fixture",
                  MCP_PUBLIC_URL="https://gateway.example.test", OIDC_ISSUER=ISSUER)


def discovered(config_url, *, strict, timeout_seconds):
    return OIDCConfiguration(
        issuer=ISSUER, authorization_endpoint=ISSUER + "/authorize", token_endpoint=ISSUER + "/token",
        jwks_uri=ISSUER + "/jwks", response_types_supported=["code"], subject_types_supported=["public"],
        id_token_signing_alg_values_supported=["RS256"])


def offline_discovery():
    return patch.object(OIDCConfiguration, "get_oidc_configuration", side_effect=discovered)


with offline_discovery():
    import server

import config
import files
import policy
import vaults


OWNER = policy.OWNER
CLIENT = "chatgpt"


def rejected(error, text, call, *args):
    try:
        call(*args)
    except error as caught:
        assert text in str(caught), str(caught)
        return str(caught)
    raise AssertionError(f"{call.__name__} did not raise {error.__name__}")


def rule(operation, mode):
    with patch.object(sys, "argv", ["policy.py", "set", CLIENT, operation, mode]):
        policy.main()


def decide(action, request):
    with patch.object(sys, "argv", ["policy.py", action, request]):
        policy.main()


def pending_request(operation):
    with policy.database() as db:
        row, = db.execute("SELECT id FROM requests WHERE operation=? AND status='pending'", (operation,)).fetchall()
    return row["id"]


def archived(root):
    result = {}
    for archive in (root / files.EDIT_ARCHIVE).glob("*.zip"):
        if not files.EDIT_ARCHIVE_NAME.fullmatch(archive.name):
            continue
        with zipfile.ZipFile(archive) as bundle:
            metadata = json.loads(bundle.read("metadata.json"))
            result[metadata["revision"]] = (metadata["path"], bundle.read("content"))
    return result


def archive_path(root, path, revision):
    return root / files.EDIT_ARCHIVE / (hashlib.sha256((path + "\0" + revision).encode()).hexdigest() + ".zip")


def counted_listings():
    return patch.object(files.os, "listdir", wraps=os.listdir)


def start_gateway():
    spec = importlib.util.spec_from_file_location("gateway_variant", server.__file__)
    variant = importlib.util.module_from_spec(spec)
    with offline_discovery():
        spec.loader.exec_module(variant)
    return variant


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
    with patch.object(server, "identity", return_value=(OWNER, "claude")):
        rejected(PermissionError, "The owner has not granted the read operation to this agent", server.read_file, ordinary)
    (root / guidance).write_text("### Conventions\nUse dates.\n")
    version = server.read_file(guidance)["revision"]
    sections = server.list_sections(guidance)["items"]
    ungranted = "The owner has not granted the instructions operation to this agent"
    rejected(PermissionError, ungranted, server.create_file, "AGENTS.md", "New rules.")
    rejected(PermissionError, ungranted, server.edit_file, guidance, version, "Replacement rules.")
    rejected(PermissionError, ungranted, server.replace_section, guidance, sections[0]["section_id"], version, "")
    rejected(PermissionError, ungranted, server.merge_conflict, guidance, ["one", "two"], "Merged rules.")
    rejected(PermissionError, ungranted, server.move_file, ordinary, guidance, original)
    rejected(PermissionError, ungranted, server.move_file, guidance, "Projects/Other.md", version)
    rejected(PermissionError, ungranted, server.delete_file, guidance, version)
    retired = "3" * 32
    receipt(root, retired, "Retired/AGENTS.md")
    rejected(PermissionError, ungranted, server.restore_file, retired)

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
    rejected(PermissionError, "Denied by your rule for this operation", server.edit_file, guidance, version, private_body)
    with policy.database() as db:
        db.execute("DELETE FROM rules WHERE operation='edit'")
    rejected(PermissionError, "Denied by your rule for this operation", server.edit_file, guidance, version, private_body)
    rule("edit", "allow")
    rule("instructions", "allow")
    assert server.restore_file(retired)["status"] == "restored"
    assert server.restore_file(retired)["status"] == "already_restored"


def check_approval_window(root):
    rule("edit", "ask")
    path = "Approval.md"
    version = server.create_file(path, "Draft.\n")["revision"]
    asked = time.time()
    rejected(PermissionError, "Owner approval required", server.edit_file, path, version, "Approved.\n")
    first = pending_request("edit")
    with patch.object(policy.time, "time", return_value=asked + 540):
        decide("approve", first)
    with patch.object(policy.time, "time", return_value=asked + 1100):
        server.edit_file(path, version, "Approved.\n")
        rejected(PermissionError, "Owner approval required", server.edit_file, path, version, "Approved.\n")
    assert (root / path).read_text() == "Approved.\n"
    second = pending_request("edit")
    assert second != first
    decide("approve", second)
    with patch.object(policy.time, "time", return_value=time.time() + policy.APPROVAL_SECONDS + 1):
        rejected(PermissionError, "Owner approval required", server.edit_file, path, version, "Approved.\n")
    with policy.database() as db:
        assert not db.execute("SELECT id FROM requests WHERE id IN (?,?)", (first, second)).fetchall()
    assert pending_request("edit") not in (first, second)
    rule("edit", "ask")
    asked = time.time()
    rejected(PermissionError, "Owner approval required", server.edit_file, path, version, "Declined.\n")
    with patch.object(policy.time, "time", return_value=asked + 540):
        decide("decline", pending_request("edit"))
    with patch.object(policy.time, "time", return_value=asked + 1100):
        rejected(PermissionError, "The owner declined this request", server.edit_file, path, version, "Declined.\n")
    rule("edit", "allow")


def check_archives(root):
    rule("delete", "ask")
    path = "Planning.md"
    original = b"# Planning\r\n\r\n## Details\r\nRecover this.\r\n"
    version = server.create_file(path, original.decode())["revision"]
    outline = server.list_sections(path)
    section = outline["items"][1]["section_id"]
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
    oldest = bundles[0]
    with zipfile.ZipFile(oldest) as bundle:
        aged_revision = json.loads(bundle.read("metadata.json"))["revision"]
    aged = time.time() - config.EDIT_RETENTION_DAYS * 86400 - 60
    os.utime(oldest, (aged, aged))
    unexpired = sum(item.stat().st_size for item in bundles[1:])
    with patch.object(files, "BYTES_PER_GB", 1):
        for retention in ("", "0", "45"):
            with patch.dict(os.environ, MCP_EDIT_RETENTION_DAYS=retention, MCP_EDIT_ARCHIVE_MAX_GB=str(unexpired)):
                message = rejected(ValueError, "Edit recovery storage is full", server.edit_file, path, current, "next")
            for text in (f"MCP_EDIT_RETENTION_DAYS={retention or config.EDIT_RETENTION_DAYS} keeps",
                         f"MCP_EDIT_ARCHIVE_MAX_GB={unexpired}", "docker compose up -d gateway",
                         "python policy.py purge-edits --older-than-days DAYS --allow-recent"):
                assert text in message, message
            assert archived(root) == entries and (root / path).read_bytes() == b""
            assert oldest.exists()
        with patch.dict(os.environ, MCP_EDIT_RETENTION_DAYS="0", MCP_EDIT_ARCHIVE_MAX_GB="0"):
            kept = server.edit_file(path, current, "kept")["revision"]
    entries[current] = (path, b"")
    assert archived(root) == entries
    server.edit_file(path, kept, "next")
    del entries[aged_revision]
    entries[kept] = (path, b"kept")
    assert archived(root) == entries


def check_archive_retention(root):
    notes = [(f"Many/Note {index}.md", f"v2-{index:064x}") for index in range(300)]
    for path, revision in notes:
        files.archive_edit(path, revision, f"Previous {path}\n".encode())
    assert len(archived(root)) == len(notes)
    now = time.time()
    young, old, retried, nearly_expired = (archive_path(root, *note) for note in notes[:4])
    os.utime(young, (now - 86400,) * 2)
    os.utime(nearly_expired, (now - 2 * 86400 + 600,) * 2)
    os.utime(old, (now - 3 * 86400,) * 2)
    os.utime(retried, (now - 3 * 86400,) * 2)
    files.archive_edit(*notes[2], b"Retried bytes are not stored again.\n")
    assert retried.stat().st_mtime > now - 60
    large = archive_path(root, "Many/Large.bin", "v2-" + "e" * 64)
    files.archive_edit("Many/Large.bin", "v2-" + "e" * 64, os.urandom(50_000))
    os.utime(large, (now - 3 * 86400,) * 2)
    unexpired = sum(item.stat().st_size for item in large.parent.glob("*.zip") if item not in (old, large))
    with (patch.object(files, "BYTES_PER_GB", 1),
          patch.dict(os.environ, MCP_EDIT_RETENTION_DAYS="2", MCP_EDIT_ARCHIVE_MAX_GB=str(unexpired + 10_000))):
        files.archive_edit("Many/Fits.md", "v2-" + "f" * 64, b"Fits.\n")
    assert young.exists() and retried.exists() and nearly_expired.exists() and not old.exists() and not large.exists()
    entries = archived(root)
    assert len(entries) == len(notes)
    assert entries[notes[2][1]] == (notes[2][0], f"Previous {notes[2][0]}\n".encode())


def check_archive_scans(root):
    directory = root / files.EDIT_ARCHIVE
    hour = files.EDIT_ARCHIVE_SCAN_SECONDS
    assert hour == 3600
    expired = time.time() - (config.EDIT_RETENTION_DAYS + 1) * 86400
    leftover = directory / (".brain-write-" + "a" * 32)

    def archive(name):
        files.archive_edit(f"Scans/{name}.md", "v2-" + hashlib.sha256(name.encode()).hexdigest(), f"{name}\n".encode())
        return archive_path(root, f"Scans/{name}.md", "v2-" + hashlib.sha256(name.encode()).hexdigest())

    with patch.object(files.time, "monotonic", return_value=5000.0) as clock:
        with counted_listings() as listing:
            first = archive("First")
        assert listing.call_count == 1
        os.utime(first, (expired, expired))
        leftover.write_bytes(b"interrupted write")
        clock.return_value = 5000.0 + hour - 1
        with counted_listings() as listing:
            second = archive("Second")
            archive("Second")
        assert listing.call_count == 0 and first.exists() and leftover.exists() and second.exists()
        clock.return_value = 5000.0 + hour
        with counted_listings() as listing:
            archive("Third")
            archive("Fourth")
        assert listing.call_count == 1 and not first.exists() and not leftover.exists()

        other = root / "Other vault"
        stale = other / files.EDIT_ARCHIVE / (hashlib.sha256(b"stale").hexdigest() + ".zip")
        stale.parent.mkdir(parents=True, mode=0o700)
        stale.write_bytes(b"stale archive")
        os.utime(stale, (expired, expired))
        with counted_listings() as listing, patch.object(vaults, "root", return_value=other):
            archive("Elsewhere")
        assert listing.call_count == 1 and not stale.exists()
        with counted_listings() as listing:
            archive("Returned")
        assert listing.call_count == 1

        with patch.dict(os.environ, MCP_EDIT_RETENTION_DAYS="0", MCP_EDIT_ARCHIVE_MAX_GB="0"):
            with counted_listings() as listing:
                kept = archive("Forever")
            assert listing.call_count == 1
            os.utime(kept, (expired, expired))
            leftover.write_bytes(b"interrupted write")
            with counted_listings() as listing:
                archive("Uncapped")
            assert listing.call_count == 0 and leftover.exists()
            clock.return_value = 5000.0 + 2 * hour
            with counted_listings() as listing:
                archive("Hourly")
            assert listing.call_count == 1 and not leftover.exists() and kept.exists()


def check_archive_cap(root):
    directory = root / files.EDIT_ARCHIVE
    full = "Edit recovery storage is full"

    def revision(name):
        return "v2-" + hashlib.sha256(name.encode()).hexdigest()

    def archive(name, data):
        files.archive_edit(f"Cap/{name}.md", revision(name), data)

    def bundle(name):
        return archive_path(root, f"Cap/{name}.md", revision(name))

    def unexpired():
        cutoff = time.time() - config.EDIT_RETENTION_DAYS * 86400
        return sum(item.stat().st_size for item in directory.glob("*.zip") if item.stat().st_mtime >= cutoff)

    with patch.object(files.time, "monotonic", return_value=9000.0):
        archive("Large1", os.urandom(50_000))
        archive("Large2", os.urandom(50_000))
        cap = unexpired() + 2_000
        with patch.object(files, "BYTES_PER_GB", 1), patch.dict(os.environ, MCP_EDIT_ARCHIVE_MAX_GB=str(cap)):
            with counted_listings() as listing:
                archive("Small1", b"small")
                archive("Small2", b"small")
            assert listing.call_count == 1
            purged = time.time() - 8 * 86400
            os.utime(bundle("Large1"), (purged, purged))
            assert files.purge_edits(7, apply=True) == 1
            with counted_listings() as listing:
                archive("Large3", os.urandom(50_000))
            assert listing.call_count == 1 and bundle("Large3").exists() and unexpired() <= cap
            expired = time.time() - (config.EDIT_RETENTION_DAYS + 1) * 86400
            os.utime(bundle("Small1"), (expired, expired))
            before = sorted(directory.iterdir())
            for _ in range(2):
                with counted_listings() as listing:
                    rejected(ValueError, full, archive, "Large4", os.urandom(50_000))
                assert listing.call_count == 1 and sorted(directory.iterdir()) == before
            refused = None
            for index in range(40):
                try:
                    archive(f"Fill{index:02}", b"small")
                except ValueError as error:
                    assert full in str(error), str(error)
                    refused = index
                    break
                assert unexpired() <= cap
            assert refused is not None and not bundle("Small1").exists() and not bundle(f"Fill{refused:02}").exists()


def check_archived_lookup(root):
    path, revision = "Lookup/Note.md", "v2-" + "7" * 64
    existing = archive_path(root, path, revision)
    existing.parent.mkdir(mode=0o700)
    with zipfile.ZipFile(existing, "w") as bundle:
        bundle.writestr("metadata.json", json.dumps({"path": path, "revision": revision}))
        bundle.writestr("content", b"Archived before a restart.\n")
    earlier = time.time() - 86400
    os.utime(existing, (earlier, earlier))
    with counted_listings() as listing:
        files.archive_edit(path, revision, b"Not stored again.\n")
    assert listing.call_count == 0 and existing.stat().st_mtime > earlier + 3600
    assert archived(root) == {revision: (path, b"Archived before a restart.\n")}
    blocked = archive_path(root, "Lookup/Blocked.md", revision)
    blocked.mkdir()
    with counted_listings() as listing:
        rejected(ValueError, "Expected a regular edit archive", files.archive_edit, "Lookup/Blocked.md", revision, b"x")
    assert listing.call_count == 0
    blocked.rmdir()


def check_archive_settings():
    names = ("MCP_EDIT_RETENTION_DAYS", "MCP_EDIT_ARCHIVE_MAX_GB")
    defaults = (config.EDIT_RETENTION_DAYS, config.EDIT_ARCHIVE_MAX_GB)
    assert defaults == (30, 10) and files.BYTES_PER_GB == 10 ** 9
    with patch.dict(os.environ):
        for name in names:
            os.environ.pop(name, None)
        assert config.edit_archive_limits() == defaults
    for days, gigabytes, expected in (("", "", defaults), (" ", "\t", defaults), (" 0 ", "0", (0, 0)),
                                      ("365", "250", (365, 250)), ("007", "1", (7, 1))):
        with patch.dict(os.environ, MCP_EDIT_RETENTION_DAYS=days, MCP_EDIT_ARCHIVE_MAX_GB=gigabytes):
            assert config.edit_archive_limits() == expected
    with patch.dict(os.environ, MCP_EDIT_RETENTION_DAYS="0", MCP_EDIT_ARCHIVE_MAX_GB="0"):
        start_gateway()
    for name in names:
        for value in ("-1", "-0", "+7", "1.5", "0.5", "1e3", "0x10", "1_000", "7 days", "ten", "٣", "²"):
            with patch.dict(os.environ, {name: value}):
                rejected(ValueError, f"Set {name} to a whole number", config.edit_archive_limits)
        with patch.dict(os.environ, {name: "-1"}):
            rejected(ValueError, f"Set {name} to a whole number", start_gateway)


def check_unchanged_edits(root):
    path = "Unchanged.md"
    original = "# Unchanged\n\n## Keep\nSame bytes.\n"
    version = server.create_file(path, original)["revision"]
    before = (root / path).stat()
    unchanged = {"path": path, "revision": version}
    assert server.edit_file(path, version, original) == unchanged
    assert server.edit_file(path, version, base64.b64encode(original.encode()).decode(), "base64") == unchanged
    section = server.list_sections(path)["items"][1]
    body = server.read_section(path, section["section_id"], version)["content"]
    assert server.replace_section(path, section["section_id"], version, body) == unchanged
    after = (root / path).stat()
    assert (after.st_ino, after.st_mtime_ns, after.st_ctime_ns) == (before.st_ino, before.st_mtime_ns, before.st_ctime_ns)
    assert not (root / files.EDIT_ARCHIVE).exists()
    rejected(ValueError, "file changed", server.edit_file, path, "v2-" + "0" * 64, original)
    changed = server.edit_file(path, version, original + "More.\n")["revision"]
    assert changed != version and archived(root) == {version: (path, original.encode())}


def check_archive_format(root):
    path = "Large.md"
    previous = "Repeated planning line.\n" * 40000
    version = server.create_file(path, previous)["revision"]
    server.edit_file(path, version, "Short.\n")
    bundle_path, = (root / files.EDIT_ARCHIVE).glob("*.zip")
    with zipfile.ZipFile(bundle_path) as bundle:
        assert bundle.namelist() == ["metadata.json", "content"]
        assert {item.compress_type for item in bundle.infolist()} == {zipfile.ZIP_DEFLATED}
        assert json.loads(bundle.read("metadata.json")) == {"path": path, "revision": version}
        assert bundle.read("content") == previous.encode()
    assert bundle_path.stat().st_size < len(previous) // 100
    legacy = "Legacy.md"
    stored = b"Archived by an earlier gateway.\n"
    revision = server.create_file(legacy, stored.decode())["revision"]
    legacy_path = root / files.EDIT_ARCHIVE / (hashlib.sha256((legacy + "\0" + revision).encode()).hexdigest() + ".zip")
    with zipfile.ZipFile(legacy_path, "w") as bundle:
        bundle.writestr("metadata.json", json.dumps({"path": legacy, "revision": revision}))
        bundle.writestr("content", stored)
    server.edit_file(legacy, revision, "Rewritten.\n")
    with zipfile.ZipFile(legacy_path) as bundle:
        assert {item.compress_type for item in bundle.infolist()} == {zipfile.ZIP_STORED}
    assert archived(root) == {version: (path, previous.encode()), revision: (legacy, stored)}


def check_directory_sync(root):
    synced = []
    sync = os.fsync

    def record(fd):
        info = os.fstat(fd)
        if stat.S_ISDIR(info.st_mode):
            synced.append((info.st_ino, set(os.listdir(fd))))
        sync(fd)

    def durable(folder, name, present=True):
        identity = folder if isinstance(folder, int) else (root / folder).stat().st_ino
        return any(inode == identity and (name in names) == present
                   and not any(entry.startswith(".brain-write-") for entry in names) for inode, names in synced)

    with patch.object(files.os, "fsync", side_effect=record):
        created = server.create_file("Durable/New/Note.md", "first\n")
    assert durable("", "Durable") and durable("Durable", "New") and durable("Durable/New", "Note.md")
    synced.clear()
    with patch.object(files.os, "fsync", side_effect=record):
        edited = server.edit_file("Durable/New/Note.md", created["revision"], "second\n")
    assert durable("Durable/New", "Note.md")
    synced.clear()
    source = (root / "Durable/New").stat().st_ino
    with patch.object(files.os, "fsync", side_effect=record):
        server.move_file("Durable/New/Note.md", "Durable/Other/Moved.md", edited["revision"])
    assert durable("Durable/Other", "Moved.md") and durable(source, "Note.md", present=False)
    assert durable("Durable", "New", present=False) and not (root / "Durable/New").exists()

    def failing(folder):
        identity = (root / folder).stat().st_ino

        def fail(fd):
            info = os.fstat(fd)
            if stat.S_ISDIR(info.st_mode) and info.st_ino == identity:
                raise OSError(errno.EIO, "fixture directory sync failure")
            sync(fd)
        return fail

    server.create_file("Failing/Target/Seed.md", "seed\n")
    with patch.object(files.os, "fsync", side_effect=failing("Failing")):
        rejected(OSError, "fixture directory sync failure", server.create_file, "Failing/Created.md", "created\n")
    assert (root / "Failing/Created.md").read_text() == "created\n"
    created = server.read_file("Failing/Created.md")["revision"]
    with patch.object(files.os, "fsync", side_effect=failing("Failing")):
        rejected(OSError, "fixture directory sync failure", server.edit_file, "Failing/Created.md", created, "edited\n")
    assert (root / "Failing/Created.md").read_text() == "edited\n"
    edited = server.read_file("Failing/Created.md")["revision"]
    with patch.object(files.os, "fsync", side_effect=failing("Failing/Target")):
        rejected(OSError, "fixture directory sync failure", server.move_file, "Failing/Created.md",
                 "Failing/Target/Moved.md", edited)
    assert (root / "Failing/Target/Moved.md").read_text() == "edited\n" and not (root / "Failing/Created.md").exists()
    assert not [item for item in root.rglob(".brain-write-*")]


def check_folder_sweep(root):
    scans, held, naps = [], [], []
    (root / "Emptied/Sub").mkdir(parents=True)
    (root / "Kept").mkdir()
    (root / "Kept/Note.md").write_text("kept\n")
    discover, prune = files.settled_folders, files.prune_settled_folders

    def discovering():
        scans.append(server.write_lock.locked())
        if len(scans) == 1:
            raise OSError("fixture sweep failure")
        return discover(settle=0)

    def pruning(found):
        held.append(server.write_lock.locked())
        prune(found)

    def nap(seconds):
        naps.append(seconds)
        if len(naps) == 2:
            raise KeyboardInterrupt

    with (patch.object(files, "settled_folders", discovering), patch.object(files, "prune_settled_folders", pruning),
          patch.object(server.time, "sleep", nap), patch.object(files.folder_log, "exception") as failed):
        rejected(KeyboardInterrupt, "", server.sweep_folders)
    assert scans == [False, False] and held == [True] and failed.call_count == 1
    assert naps == [files.FOLDER_SETTLE_SECONDS] * 2 and not server.write_lock.locked()
    assert sorted(item.name for item in root.iterdir()) == ["Kept"] and (root / "Kept/Note.md").read_text() == "kept\n"


def check_write_support(root):
    def listing():
        return sorted(path.relative_to(root).as_posix() for path in root.rglob("*"))

    link, flock = os.link, fcntl.flock
    probed = []

    def recorded_link(source, target, **options):
        probed.append(os.fstat(options["src_dir_fd"]).st_ino)
        link(source, target, **options)

    def recorded_flock(fd, operation):
        probed.append((os.fstat(fd).st_ino, operation))
        flock(fd, operation)

    (root / "Note.md").write_text("kept\n")
    for hidden in ("", ".brain-mcp-trash", files.EDIT_ARCHIVE):
        if hidden:
            (root / hidden).mkdir()
        before = listing()
        with (patch.object(files.os, "link", side_effect=recorded_link),
              patch.object(files.fcntl, "flock", side_effect=recorded_flock)):
            files.check_write_support()
        inode = (root / hidden).stat().st_ino
        assert listing() == before and probed == [(inode, fcntl.LOCK_EX), inode], probed
        probed.clear()


def probe_failure(vault, *patches):
    with patch.object(vaults, "root", return_value=vault), ExitStack() as stack:
        for change in patches:
            stack.enter_context(change)
        return rejected(ValueError, "The gateway cannot ", files.check_write_support)


def check_write_support_errors(root):
    real_open = os.open

    def failing_create(code):
        def create(path, flags, *args, **kwargs):
            if flags & os.O_CREAT:
                raise OSError(code, os.strerror(code))
            return real_open(path, flags, *args, **kwargs)
        return patch.object(files.os, "open", side_effect=create)

    def failing_rename(code):
        def rename(*args):
            ctypes.set_errno(code)
            return -1
        return patch.object(files, "renameat2", side_effect=rename)

    def failing_link(code):
        return patch.object(files.os, "link", side_effect=OSError(code, os.strerror(code)))

    def failing_lock(code):
        return patch.object(files.fcntl, "flock", side_effect=OSError(code, os.strerror(code)))

    vault = root / "vault"
    vault.mkdir()
    lock = f"The gateway cannot lock {vault}: "
    create = f"The gateway cannot create a file in {vault}: "
    rename = f"The gateway cannot rename a file without replacing another (renameat2 RENAME_NOREPLACE) in {vault}: "
    hard_link = f"The gateway cannot create a hard link in {vault}: "
    owner = "Make VAULT_DIR owned and writable by UID 16842"
    space = "Free disk space and inodes on the filesystem that holds VAULT_DIR"
    filesystem = ("Put VAULT_DIR on a filesystem that supports this, such as ext4, XFS or Btrfs, and on Unraid point it at "
                  "the pool or disk path (/mnt/<pool>/<share>/...), not the user share path (/mnt/user/<share>/...)")
    for failure, code, prefix, advice in (
            (failing_lock, errno.ENOLCK, lock, filesystem), (failing_lock, errno.EOPNOTSUPP, lock, filesystem),
            (failing_create, errno.EROFS, create, "Mount VAULT_DIR read-write"),
            (failing_create, errno.ENOSPC, create, space), (failing_create, errno.EDQUOT, create, space),
            (failing_create, errno.EACCES, create, owner), (failing_create, errno.EPERM, create, owner),
            (failing_rename, errno.EINVAL, rename, filesystem), (failing_rename, errno.ENOSYS, rename, filesystem),
            (failing_rename, errno.EXDEV, rename, filesystem), (failing_rename, errno.ENOSPC, rename, space),
            (failing_link, errno.EPERM, hard_link, filesystem), (failing_link, errno.EOPNOTSUPP, hard_link, filesystem),
            (failing_link, errno.EMLINK, hard_link, filesystem), (failing_link, errno.EACCES, hard_link, owner)):
        message = probe_failure(vault, failure(code))
        assert message == f"{prefix}{os.strerror(code)}. {advice}, then run `docker compose up -d gateway`.", message
        assert not any(vault.iterdir())

    def removed_by_scan(source, target, **options):
        os.unlink(source, dir_fd=options["src_dir_fd"])
        raise OSError(errno.EPERM, os.strerror(errno.EPERM))

    message = probe_failure(vault, patch.object(files.os, "link", side_effect=removed_by_scan))
    assert message.startswith(hard_link + "Operation not permitted. " + filesystem) and not any(vault.iterdir()), message

    missing = root / "missing"
    assert probe_failure(missing) == (f"The gateway cannot open {missing}: No such file or directory. "
                                      f"Mount VAULT_DIR at {missing}, then run `docker compose up -d gateway`.")
    unreadable = root / "unreadable" / files.EDIT_ARCHIVE
    unreadable.mkdir(parents=True)
    unreadable.chmod(0o000)
    try:
        message = probe_failure(unreadable.parent)
    finally:
        unreadable.chmod(0o700)
    assert message == (f"The gateway cannot open {unreadable}: Permission denied. Make VAULT_DIR/{files.EDIT_ARCHIVE} "
                       "owned and writable by UID 16842, then run `docker compose up -d gateway`."), message
    outside = root / "outside"
    outside.mkdir()
    symlinked = root / "symlinked" / files.EDIT_ARCHIVE
    symlinked.parent.mkdir()
    symlinked.symlink_to(outside)
    message = probe_failure(symlinked.parent)
    assert message.startswith(f"The gateway cannot open {symlinked}: ") and message.endswith(
        f". Replace VAULT_DIR/{files.EDIT_ARCHIVE} with a real directory, not a symlink, then run "
        "`docker compose up -d gateway`."), message
    assert not any(outside.iterdir())


def check_write_support_collisions(root):
    for position in range(3):
        vault = root / f"collision {position}"
        vault.mkdir()
        names = [uuid.UUID(int=position * 3 + offset + 1) for offset in range(3)]
        taken = vault / (".brain-write-" + names[position].hex)
        taken.write_bytes(b"not created by the probe")
        message = probe_failure(vault, patch.object(files.uuid, "uuid4", side_effect=names))
        assert ": File exists. " in message, message
        assert taken.read_bytes() == b"not created by the probe" and list(vault.iterdir()) == [taken]


def check_startup_probe(root):
    missing = root / "Missing vault"
    unwritable = root / "Unwritable vault"
    unwritable.mkdir(mode=0o500)
    (root / "auth").mkdir()
    environment = {**os.environ, "MCP_AUTH_MODE": "local", "VAULT_OWNER": OWNER, "FASTMCP_HOME": str(root / "auth")}
    launch = ("import runpy, sys, vaults; from pathlib import Path; vaults.root = lambda: Path(sys.argv[1]); "
              "runpy.run_path('server.py', run_name='__main__')")
    for vault, expected in (
            (missing, f"ValueError: The gateway cannot open {missing}: No such file or directory. Mount VAULT_DIR"),
            (unwritable, f"ValueError: The gateway cannot create a file in {unwritable}: Permission denied. Make")):
        try:
            result = subprocess.run([sys.executable, "-c", launch, str(vault)], cwd=Path(server.__file__).parent,
                                    env=environment, capture_output=True, text=True, timeout=60)
        except subprocess.TimeoutExpired:
            raise AssertionError(f"server.py kept serving with an unusable vault at {vault}") from None
        assert result.returncode == 1 and result.stderr.splitlines()[-1].startswith(expected), result.stderr[-800:]


def check_outlines(root):
    marked = "Marked.md"
    server.create_file(marked, "\ufeff# Title\r\n\r\n## Part\r\nBody.\r\n")
    outline = server.list_sections(marked)
    assert [(item["section_id"], item["heading"], item["level"], item["end_line"]) for item in outline["items"]] == [
        (1, "Title", 1, 4), (3, "Part", 2, 4)]
    assert server.read_section(marked, 1, outline["revision"])["content"] == "# Title\r\n\r\n## Part\r\nBody.\r\n"
    server.replace_section(marked, 3, outline["revision"], "## Part\r\nChanged.\r\n")
    assert (root / marked).read_bytes() == "\ufeff# Title\r\n\r\n## Part\r\nChanged.\r\n".encode()
    copied = server.read_file(marked)
    server.replace_section(marked, 1, copied["revision"], copied["content"].replace("Changed.", "Again."))
    assert (root / marked).read_bytes() == "\ufeff# Title\r\n\r\n## Part\r\nAgain.\r\n".encode()
    assert [item["heading"] for item in server.list_sections(marked)["items"]] == ["Title", "Part"]
    wrapped = "Wrapped.md"
    server.create_file(wrapped, "Line one\n  Line two\n===\nBody.\n")
    assert [item["heading"] for item in server.list_sections(wrapped)["items"]] == ["Line one Line two"]
    setext = "Setext.md"
    server.create_file(setext, "---\ntitle: x\n---\n# Intro\n\nText.\n\nUnderlined\n==========\n\nKept.\n\nPart\n----\nAlso kept.\n"
                               "\n```\n# fenced\nNot a title\n===\n```\n")
    outline = server.list_sections(setext)
    assert [(item["section_id"], item["heading"], item["level"], item["end_line"]) for item in outline["items"]] == [
        (4, "Intro", 1, 7), (8, "Underlined", 1, 21), (13, "Part", 2, 21)]
    server.replace_section(setext, 4, outline["revision"], "# Intro\n\nRevised.\n\n")
    assert (root / setext).read_text() == ("---\ntitle: x\n---\n# Intro\n\nRevised.\n\nUnderlined\n==========\n\nKept.\n\n"
                                           "Part\n----\nAlso kept.\n\n```\n# fenced\nNot a title\n===\n```\n")


def headings(path):
    return [(item["heading"], item["level"]) for item in server.list_sections(path)["items"]]


def check_section_boundaries(root):
    setext = "Setext.md"
    revision = server.create_file(setext, "# Intro\n\nText.\n\nUnderlined\n==========\n\nKept.\n")["revision"]
    server.replace_section(setext, 1, revision, "# Intro\n\nRevised.\n")
    assert (root / setext).read_text() == "# Intro\n\nRevised.\n\nUnderlined\n==========\n\nKept.\n"
    assert headings(setext) == [("Intro", 1), ("Underlined", 1)]
    daily = "Daily.md"
    revision = server.create_file(daily, "# Daily\n\n## Tasks\n- [ ] one\n- [ ] two\n\nSummary of the day\n---\n"
                                         "## Notes\nWrite more.\n")["revision"]
    server.replace_section(daily, 3, revision, "## Tasks\n- [x] one\n- [x] two\n")
    assert (root / daily).read_text() == ("# Daily\n\n## Tasks\n- [x] one\n- [x] two\n\nSummary of the day\n---\n"
                                          "## Notes\nWrite more.\n")
    assert headings(daily) == [("Daily", 1), ("Tasks", 2), ("Summary of the day", 2), ("Notes", 2)]
    pruned = "Pruned.md"
    revision = server.create_file(pruned, "## One\npara one\n## Two\nbody\n\nThree\n-----")["revision"]
    server.replace_section(pruned, 3, revision, "")
    assert (root / pruned).read_text() == "## One\npara one\n\nThree\n-----"
    assert headings(pruned) == [("One", 2), ("Three", 2)]
    windows = "Windows.md"
    revision = server.create_file(windows, "# A\r\nx\r\n## B\r\nbody\r\n\r\nC\r\n=\r\n")["revision"]
    server.replace_section(windows, 3, revision, "## B\r\nnew")
    assert (root / windows).read_bytes() == b"# A\r\nx\r\n## B\r\nnew\r\n\r\nC\r\n=\r\n"
    adjacent = "Adjacent.md"
    revision = server.create_file(adjacent, "# A\nx\n## B\nSub\n---\nmore\n")["revision"]
    assert server.replace_section(adjacent, 3, revision, "## B\n") == {"path": adjacent, "revision": revision}
    guarded = "Guarded.md"
    original = "Opening line.\n# B\n```\ncode\n```\n\nC\n=\n"
    revision = server.create_file(guarded, original)["revision"]
    outside = "would change headings outside the selected section, even with blank lines around it"
    rejected(ValueError, outside, server.replace_section, guarded, 2, revision, "# B\n```\nunclosed\n")
    assert (root / guarded).read_text() == original and headings(guarded) == [("B", 1), ("C", 1)]
    server.replace_section(guarded, 2, revision, "---\nNo heading.\n")
    assert (root / guarded).read_text() == "Opening line.\n\n---\nNo heading.\n\nC\n=\n"
    assert headings(guarded) == [("C", 1)]
    underlined = "Underlined.md"
    revision = server.create_file(underlined, "# A\nbody without blank\n## B\ny\n# C\n")["revision"]
    server.replace_section(underlined, 3, revision, "B as setext\n-----------\ny\n")
    assert (root / underlined).read_text() == "# A\nbody without blank\n\nB as setext\n-----------\ny\n# C\n"
    assert headings(underlined) == [("A", 1), ("B as setext", 2), ("C", 1)]
    boxed = "Boxed.md"
    revision = server.create_file(boxed, "# A\nx\n## B\ny\n# C\nz\n")["revision"]
    server.replace_section(boxed, 3, revision, "## B\n<div>\nboxed\n</div>\n")
    assert (root / boxed).read_text() == "# A\nx\n## B\n<div>\nboxed\n</div>\n\n# C\nz\n"
    assert headings(boxed) == [("A", 1), ("B", 2), ("C", 1)]
    listed = "Listed.md"
    original = "# A\nintro\n\n  # B\ntext\n"
    revision = server.create_file(listed, original)["revision"]
    rejected(ValueError, "end any list before an indented heading", server.replace_section, listed, 1, revision,
             "# A\n- item\n")
    assert (root / listed).read_text() == original
    server.replace_section(listed, 1, revision, "# A\n- item\n\nDone.\n")
    assert (root / listed).read_text() == "# A\n- item\n\nDone.\n  # B\ntext\n"
    assert headings(listed) == [("A", 1), ("B", 1)]


def check_tables(root):
    path = "Tables.md"
    server.create_file(path, "# Data\n\n| a | b |\n|---|---|\n| 1 | 2 |\n---\nAfter the rule.\n\n| c | d |\n|---|---|\n"
                             "| 3 | 4 |\n## Totals\nSum.\n\nOption a | option b\n---\nChosen.\n")
    assert [(item["section_id"], item["heading"], item["level"]) for item in server.list_sections(path)["items"]] == [
        (1, "Data", 1), (12, "Totals", 2), (15, "Option a | option b", 2)]
    for path, text, expected in (
            ("Piped.md", "# A\n## Q1 | Q2\n|---|---|\n| 1 | 2 |\n# B\n",
             [(1, "A", 1, 4), (2, "Q1 | Q2", 2, 4), (5, "B", 1, 5)]),
            ("Trailing.md", "## Totals |\n|---|\n| 3 |\n# B\n", [(1, "Totals |", 2, 3), (4, "B", 1, 4)])):
        server.create_file(path, text)
        assert [(item["section_id"], item["heading"], item["level"], item["end_line"])
                for item in server.list_sections(path)["items"]] == expected, path


def check_stale_revisions(root):
    rule("delete", "allow")
    calls = []

    def observer(endpoint, *, payload=None, **params):
        calls.append(endpoint)
        if endpoint == "/delete-base":
            return {"ready": True, "revision": "remote-base"}
        if endpoint == "/status":
            return {"remote_deleted": False}
        raise OSError("fixture sync server unavailable")

    path = "Stale.md"
    stale = server.create_file(path, "first\n")["revision"]
    current = server.edit_file(path, stale, "second\n")["revision"]
    rejected(ValueError, "file changed", server.move_file, path, "Moved.md", stale)
    assert (root / path).read_text() == "second\n" and not (root / "Moved.md").exists()
    with patch.object(server.conflicts, "request", side_effect=observer):
        rejected(ValueError, "file changed", server.delete_file, path, stale)
        assert calls == [] and (root / path).read_text() == "second\n"
        rejected(OSError, "fixture sync server unavailable", server.delete_file, path, current)
        assert calls == ["/delete-base", "/delete"] and (root / path).read_text() == "second\n"
        (root / path).write_text("third\n")
        calls.clear()
        rejected(ValueError, "file changed", server.delete_file, path, current)
        assert calls == ["/status"] and (root / path).read_text() == "third\n"
    revision = server.read_file(path)["revision"]
    recovered = archived(root)
    write = files.write_bytes

    def racing(fd, name, *args, **kwargs):
        if name == path:
            (root / path).write_text("changed meanwhile\n")
        return write(fd, name, *args, **kwargs)

    with patch.object(files, "write_bytes", side_effect=racing):
        rejected(ValueError, "file changed", server.edit_file, path, revision, "fourth\n")
    assert (root / path).read_text() == "changed meanwhile\n" and archived(root) == recovered


def check_delete_retries(root):
    rule("delete", "allow")
    remote = {}
    calls = []

    def observer(endpoint, *, payload=None, **params):
        calls.append((endpoint, params.get("base")))
        if endpoint == "/status":
            return {"remote_deleted": remote["deleted"], "remote_revision": remote["revision"]}
        if endpoint == "/delete-base":
            matches = not remote["deleted"] and params["digest"] == remote["digest"]
            if matches and params.get("base", remote["revision"]) in (remote["revision"], *remote["extends"]):
                echo = {"base": params["base"]} if "base" in params and remote.get("echo", True) else {}
                return {"ready": True, "revision": remote["revision"], **echo}
            return {"ready": False}
        if remote.pop("unreachable", False):
            raise OSError("fixture connection lost")
        calls[-1] = (endpoint, payload["revision"])
        if remote["deleted"]:
            if payload["revision"] == remote["parent"]:
                return {"remote_revision": remote["revision"]}
            raise RuntimeError("The remote deletion belongs to another revision.")
        if payload["revision"] != remote["revision"]:
            raise RuntimeError("The branches changed. Read the current versions again.")
        generation = int(remote["revision"].split("-")[0]) + 1
        remote.update(parent=remote["revision"], revision=f"{generation}-deleted", deleted=True)
        (root / payload["path"]).unlink()
        if remote.pop("lose_reply", False):
            raise TimeoutError("fixture reply lost")
        return {"remote_revision": remote["revision"]}

    def interrupted(path, text):
        version = server.create_file(path, text)["revision"]
        remote.clear()
        remote.update(revision="1-first", digest=hashlib.sha256(text.encode()).hexdigest(), deleted=False, extends=(),
                      unreachable=True)
        rejected(OSError, "fixture connection lost", server.delete_file, path, version)
        base, = [item for item in (root / ".brain-mcp-trash").glob("*.base")
                 if json.loads(item.with_suffix(".json").read_text()) == path]
        assert base.read_text() == "1-first"
        calls.clear()
        return version, base

    with patch.object(server.conflicts, "request", side_effect=observer):
        path = "Retry/Resaved.md"
        version, base = interrupted(path, "same bytes\n")
        remote.update(revision="2-resaved", extends=("1-first",))
        assert server.read_file(path)["revision"] == version
        receipt = server.delete_file(path, version)
        assert receipt == {"restore_id": base.stem, "path": path, "sync_status": "confirmed", "remote_revision": "3-deleted"}
        assert ("/delete-base", "1-first") in calls and calls[-1] == ("/delete", "2-resaved")
        assert base.read_text() == "2-resaved"
        calls.clear()
        assert server.delete_file(path, version) == receipt and calls == []
        assert server.restore_file(receipt["restore_id"])["status"] == "restored"
        assert (root / path).read_text() == "same bytes\n"

        path = "Retry/Edited.md"
        version, base = interrupted(path, "seen bytes\n")
        remote.update(revision="2-edited", digest=hashlib.sha256(b"edited elsewhere\n").hexdigest(), extends=("1-first",))
        for _ in range(2):
            rejected(RuntimeError, "The branches changed", server.delete_file, path, version)
        assert calls[-1] == ("/delete", "1-first") and base.read_text() == "1-first"
        assert (root / path).read_text() == "seen bytes\n" and not remote["deleted"]

        path = "Retry/Unchecked.md"
        version, base = interrupted(path, "unchecked base\n")
        remote.update(revision="2-resaved", extends=("1-first",), echo=False)
        rejected(RuntimeError, "The branches changed", server.delete_file, path, version)
        assert calls[-1] == ("/delete", "1-first") and base.read_text() == "1-first" and not remote["deleted"]

        path = "Retry/Lost.md"
        version, base = interrupted(path, "lost reply\n")
        remote.update(revision="2-resaved", extends=("1-first",), lose_reply=True)
        rejected(OSError, "fixture reply lost", server.delete_file, path, version)
        assert base.read_text() == "2-resaved" and remote["parent"] == "2-resaved"
        receipt = server.delete_file(path, version)
        assert receipt == {"restore_id": base.stem, "path": path, "sync_status": "confirmed", "remote_revision": "3-deleted"}
        assert [call for call in calls if call[0] == "/delete"] == [("/delete", "2-resaved")] * 2

        path = "Retry/Crashed.md"
        version = server.create_file(path, "crash before metadata\n")["revision"]
        remote.clear()
        remote.update(revision="1-first", digest=hashlib.sha256(b"crash before metadata\n").hexdigest(), deleted=False,
                      extends=())
        write = files.write_bytes

        def crash(fd, name, *args, **kwargs):
            if name.endswith(".json"):
                raise OSError("fixture crash before metadata")
            return write(fd, name, *args, **kwargs)

        with patch.object(files, "write_bytes", side_effect=crash):
            rejected(OSError, "fixture crash before metadata", server.delete_file, path, version)
        base, = [item for item in (root / ".brain-mcp-trash").glob("*.base") if not item.with_suffix(".json").exists()]
        assert base.read_text() == "1-first" and not remote["deleted"]
        remote.update(revision="2-resaved", extends=("1-first",))
        calls.clear()
        receipt = server.delete_file(path, version)
        assert receipt == {"restore_id": base.stem, "path": path, "sync_status": "confirmed", "remote_revision": "3-deleted"}
        assert base.read_text() == "2-resaved" and calls == [("/delete-base", None), ("/delete", "2-resaved")]


def check_instruction_race(root):
    note = "Topic/Note.md"
    server.create_file(note, "# Note\nBody.\n")
    rules = root / "AGENTS.md"
    rules.write_text("Root rules.\n")
    identity = rules.stat().st_ino
    fstat = os.fstat
    raced = []

    def racing(fd):
        info = fstat(fd)
        if info.st_ino == identity and not raced:
            raced.append(fd)
            rules.write_text("Root rules, revised meanwhile.\n")
        return info

    for call in (server.read_file, server.get_folder_instructions):
        raced.clear()
        with patch.object(files.os, "fstat", side_effect=racing):
            rejected(ValueError, "The file changed. Read the latest revision first.", call, note)
        assert raced
    assert server.get_folder_instructions(note)["items"][0]["content"] == "Root rules, revised meanwhile.\n"


def check_unreadable_entries(root):
    assert os.geteuid(), "Run this check as the unprivileged gateway user"
    note = "Shared/Topic/Note.md"
    server.create_file(note, "# Note\nneedle in a readable note\n")
    (root / "AGENTS.md").write_text("Root rules.\n")
    rules = root / "Shared/AGENTS.md"
    variants = {
        "non-UTF-8": lambda: rules.write_bytes(b"\xff\xfe rules"),
        "oversized": lambda: rules.write_bytes(b"x" * (files.LIMIT + 1)),
        "symlink": lambda: rules.symlink_to(root / "AGENTS.md"),
        "directory": lambda: rules.mkdir(),
        "unreadable": lambda: (rules.write_text("Hidden rules.\n"), rules.chmod(0)),
    }
    for variant, create in variants.items():
        create()
        expected = [{"path": "AGENTS.md", "content": "Root rules.\n"},
                    {"path": "Shared/AGENTS.md", "content": None, "revision": None}]
        for found in (server.read_file(note)["folder_instructions"], server.get_folder_instructions(note)["items"],
                      server.read_section(note, 1, server.list_sections(note)["revision"])["folder_instructions"]):
            assert [{key: entry[key] for key in item} for entry, item in zip(found, expected)] == expected, variant
            assert len(found) == 2 and "Could not read" in found[1]["error"], variant
        if rules.is_dir() and not rules.is_symlink():
            rules.rmdir()
        else:
            rules.unlink()
    locked = root / "Shared/Locked.md"
    locked.write_text("needle in a locked note\n")
    (root / "Shared/Back\\slash.md").write_text("needle in an unaddressable name\n")
    (root / "Shared/Control\x01.md").write_text("needle in an unaddressable name\n")
    (root / "Shared/Odd\\folder").mkdir()
    (root / "Shared/Odd\\folder/Inside.md").write_text("needle in an unaddressable folder\n")
    private = root / "Shared/Private"
    private.mkdir()
    (private / "Inside.md").write_text("needle inside a locked folder\n")
    locked.chmod(0)
    private.chmod(0)
    assert server.search("needle") == {"items": [note], "next": None}
    assert server.search("no such text") == {"items": [], "next": None}
    assert server.search("slash") == {"items": [], "next": None}
    unaddressable = ("slash", "\x01", "Odd")
    listed = server.list_files()["items"]
    assert note in listed and "Shared/Locked.md" in listed and not any(odd in path for odd in unaddressable for path in listed)
    children = server.list_files(folder="Shared")
    assert children == {"items": ["Shared/Locked.md", "Shared/Private/", "Shared/Topic/"], "next": None}
    tree = {item["path"]: item for item in server.list_files(folder="Shared", recursive=True)["items"]}
    assert note in tree and "Shared/Private/Inside.md" not in tree
    assert not any(odd in path for odd in unaddressable for path in tree)
    assert tree["Shared/Private"] == {"path": "Shared/Private", "type": "folder", "error": "Could not read this folder."}
    assert tree["Shared/Topic"] == {"path": "Shared/Topic", "type": "folder"}
    shallow = server.list_files(folder="Shared", recursive=False)["items"]
    assert [item for item in shallow if item["path"] == "Shared/Private"] == [tree["Shared/Private"]]
    assert not any(odd in item["path"] for odd in unaddressable for item in shallow)
    private.chmod(0o700)
    locked.chmod(0o600)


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
    assert not (root / "Folders/Sub").exists()
    (root / "Folders/Sub").mkdir()
    server.move_file(interim["path"], "Folders/SUB/A.md", interim["revision"])
    assert sorted(p.name for p in (root / "Folders").iterdir() if p.is_dir()) == ["SUB"]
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
    assert sorted(p.name for p in (root / "Folders").iterdir() if p.is_dir()) == ["NEWDIR", "SUB", "Sib"]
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
        rejected(FileExistsError, files.EXISTS, server.create_file, "Remote/Source.md", "x\n")
    assert sorted(p.name for p in (root / "Remote").iterdir()) == ["Source.md"]
    server.create_file("Remote/PLAN.md", "x\n")


def run_edit_purge(days, *flags):
    output = io.StringIO()
    with patch.object(sys, "argv", ["policy.py", "purge-edits", "--older-than-days", str(days), *flags]):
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
            rejected(SystemExit, "2", run_edit_purge, -1, "--allow-recent", "--apply")
        assert "Set --older-than-days to at least 7 whole days" in errors.getvalue()
        assert "--allow-recent" in errors.getvalue()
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
        assert run_edit_purge(6, "--allow-recent") == {"eligible": 1}
        assert {path for path, _ in archived(root).values()} == {"Recent.md", "Boundary.md"}
        assert run_edit_purge(6, "--allow-recent", "--apply") == {"purged": 1}
        assert {path for path, _ in archived(root).values()} == {"Recent.md"}
        assert run_edit_purge(0, "--allow-recent") == {"eligible": 1}
        assert run_edit_purge(0, "--allow-recent", "--apply") == {"purged": 1}
    assert archived(root) == {}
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


@pytest.fixture(scope="module", autouse=True)
def scratch():
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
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
            yield SimpleNamespace(root=root, state=state, vault=vault)


def signed_in_as(subject, *callbacks):
    async def upstream(self, token):
        return AccessToken(token=token, client_id="upstream-client", scopes=[],
                           claims={"sub": subject, "notes_grant": "fixture-grant"})

    with (
        patch.object(OIDCProxy, "load_access_token", upstream),
        patch.object(server.VaultAuth, "jwt_issuer", SimpleNamespace(
            verify_token=lambda token: {"client_id": "fixture-client"})),
        patch.object(server.auth, "get_client", AsyncMock(return_value=SimpleNamespace(redirect_uris=list(callbacks)))),
    ):
        return asyncio.run(server.auth.load_access_token("fixture-token"))


def test_external_auth():
    assert type(server.auth) is server.VaultAuth and server.mode == "oidc"
    assert server.mcp.auth is server.auth and server.HTTP_MIDDLEWARE[0].kwargs["provider"] is server.auth
    assert asyncio.run(server.auth.load_access_token("not-a-token")) is None


def test_external_auth_owner_only():
    callback, agent = next(iter(server.CALLBACK_AGENTS.items()))
    assert signed_in_as("intruder", callback) is None
    accepted = signed_in_as(OWNER, callback)
    assert accepted.client_id == "fixture-client"
    assert accepted.claims == {"sub": OWNER, "notes_client": agent}
    assert signed_in_as(OWNER, "https://callback.example.test/other") is None
    assert signed_in_as(OWNER, *server.CALLBACK_AGENTS) is None and signed_in_as(OWNER) is None


@pytest.mark.incremental
class TestSharedVault:
    def test_migration(self, scratch):
        check_migration(scratch.state)

    def test_archive_settings(self):
        check_archive_settings()

    def test_instructions(self, scratch):
        check_instructions(scratch.vault)

    def test_approval_window(self, scratch):
        check_approval_window(scratch.vault)

    def test_archives(self, scratch):
        check_archives(scratch.vault)

    def test_trash(self, scratch):
        check_trash(scratch.vault)

    def test_name_collisions(self, scratch):
        check_name_collisions(scratch.vault)

    def test_name_retries(self, scratch):
        check_name_retries(scratch.vault)

    def test_folder_names(self, scratch):
        check_folder_names(scratch.vault)

    def test_syncing_names(self, scratch):
        check_syncing_names(scratch.vault)


@pytest.mark.parametrize("check", (
    check_archive_retention, check_archive_scans, check_archive_cap, check_archived_lookup, check_unchanged_edits,
    check_archive_format, check_directory_sync, check_write_support, check_write_support_errors,
    check_write_support_collisions, check_startup_probe, check_outlines, check_section_boundaries, check_tables,
    check_stale_revisions, check_delete_retries, check_instruction_race, check_unreadable_entries, check_edit_purge,
    check_folder_sweep,
), ids=lambda check: check.__name__.removeprefix("check_"))
def test_isolated_vault(check, scratch):
    for operation in policy.OPERATIONS:
        rule(operation, "allow")
    isolated = scratch.root / check.__name__
    isolated.mkdir()
    with patch.object(vaults, "root", return_value=isolated):
        check(isolated)
