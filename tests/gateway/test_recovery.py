import hashlib
import itertools
import json
import os
import time
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch

import pytest

os.environ.update(VAULT_OWNER="owner", MCP_PUBLIC_URL="https://notes.example.test")

import files
import log_entries
import vaults

PATH = "Notes/Plan.md"
TEXT = "plan\n"
FOLDER = "Garden"
EVENT = "00000000-0000-4000-8000-000000000001"
ENTRY = f"{FOLDER}/Visit - {EVENT}.md"
INTERRUPTED = "Restore was interrupted. Check the original path and vault history."


class Crash(Exception):
    pass


class Remote:
    def __init__(self, vault, data, mirror=True, fail=None):
        self.vault, self.mirror, self.fail = vault, mirror, fail
        self.digest = hashlib.sha256(data).hexdigest()
        self.revision, self.deleted, self.calls = "1-first", False, []

    def __call__(self, endpoint, *, payload=None, **params):
        self.calls.append(endpoint)
        if endpoint == "/status":
            return {"remote_deleted": self.deleted}
        if endpoint == "/delete-base":
            if self.deleted or params["digest"] != self.digest:
                return {"ready": False}
            return {"ready": True, "revision": self.revision, **({"base": params["base"]} if "base" in params else {})}
        assert endpoint == "/delete"
        if self.fail == "request":
            self.fail = None
            raise OSError("fixture connection lost")
        if not self.deleted:
            assert payload == {"path": PATH, "revision": self.revision}
            self.deleted, self.revision = True, "9-deleted"
            if self.mirror:
                (self.vault / PATH).unlink()
        if self.fail == "reply":
            self.fail = None
            raise TimeoutError("fixture reply lost")
        return {"remote_revision": self.revision}


@pytest.fixture
def vault(tmp_path):
    with patch.object(vaults, "root", return_value=tmp_path):
        yield tmp_path


@contextmanager
def crash(owner, name, when=lambda *args, **kwargs: True, after=False):
    real = getattr(owner, name)
    fired = []

    def stop(*args, **kwargs):
        if fired or not when(*args, **kwargs):
            return real(*args, **kwargs)
        fired.append(name)
        if after:
            real(*args, **kwargs)
        raise Crash(name)

    with patch.object(owner, name, stop), pytest.raises(Crash):
        yield
    assert fired == [name]


def naming(suffix):
    return lambda fd, name, *args, **kwargs: name.endswith(suffix)


def fast_clock():
    return patch.object(files, "time", SimpleNamespace(monotonic=itertools.count(0, 10).__next__,
                                                       sleep=lambda seconds: None, time=time.time))


def saved(vault, path, text):
    (vault / path).parent.mkdir(parents=True, exist_ok=True)
    (vault / path).write_text(text)
    with files.parent(path) as (fd, name):
        return files.snapshot(fd, name, agent=True)[1]


def ticket_for(vault, revision):
    with files.directory([".brain-mcp-trash"]) as fd:
        return files.delete_ticket(fd, PATH, revision)


def kept(vault, ticket):
    return sorted(item.name.removeprefix(ticket) for item in (vault / ".brain-mcp-trash").iterdir()
                  if item.name.startswith(ticket))


def confirmed(ticket, remote_revision="9-deleted", status="confirmed"):
    return {"restore_id": ticket, "path": PATH, "sync_status": status, "remote_revision": remote_revision}


def refused(code, message, call, *args, kind=ValueError):
    with pytest.raises(kind) as error:
        call(*args)
    assert (getattr(error.value, "refusal_code", None), str(error.value)) == (code, message)


def test_trash_resumes_after_a_crash_between_the_archived_bytes_and_the_base(vault):
    revision = saved(vault, PATH, TEXT)
    remote = Remote(vault, TEXT.encode())
    with crash(files, "write_bytes", naming(".base")):
        files.trash(PATH, revision, remote)
    ticket = ticket_for(vault, revision)
    assert kept(vault, ticket) == [""] and not remote.deleted
    assert files.trash(PATH, revision, remote) == confirmed(ticket)
    assert kept(vault, ticket) == ["", ".base", ".confirmed", ".json"]
    assert (vault / ".brain-mcp-trash" / ticket).read_text() == TEXT
    assert remote.calls == ["/delete-base", "/delete-base", "/delete"]


def test_trash_refuses_archived_bytes_that_differ_after_a_crash(vault):
    revision = saved(vault, PATH, TEXT)
    remote = Remote(vault, TEXT.encode())
    with crash(files, "write_bytes", naming(".base")):
        files.trash(PATH, revision, remote)
    ticket = ticket_for(vault, revision)
    (vault / ".brain-mcp-trash" / ticket).write_text("tampered\n")
    refused(None, "Archived bytes differ from the current file", files.trash, PATH, revision, remote)
    assert kept(vault, ticket) == [""] and (vault / PATH).read_text() == TEXT and not remote.deleted


def test_trash_rewrites_the_base_after_a_crash_before_the_receipt(vault):
    revision = saved(vault, PATH, TEXT)
    remote = Remote(vault, TEXT.encode())
    with crash(files, "write_bytes", naming(".json")):
        files.trash(PATH, revision, remote)
    ticket = ticket_for(vault, revision)
    assert kept(vault, ticket) == ["", ".base"]
    remote.revision = "2-resaved"
    assert files.trash(PATH, revision, remote) == confirmed(ticket)
    assert (vault / ".brain-mcp-trash" / (ticket + ".base")).read_text() == "2-resaved"


def test_trash_retries_a_delete_request_that_never_arrived(vault):
    revision = saved(vault, PATH, TEXT)
    remote = Remote(vault, TEXT.encode(), fail="request")
    refused(None, "fixture connection lost", files.trash, PATH, revision, remote, kind=OSError)
    ticket = ticket_for(vault, revision)
    assert kept(vault, ticket) == ["", ".base", ".json"] and not remote.deleted
    assert files.trash(PATH, revision, remote) == confirmed(ticket)
    assert remote.calls == ["/delete-base", "/delete", "/delete-base", "/delete"]


def test_trash_refuses_a_retry_after_a_local_edit_when_the_remote_still_exists(vault):
    revision = saved(vault, PATH, TEXT)
    remote = Remote(vault, TEXT.encode(), fail="request")
    refused(None, "fixture connection lost", files.trash, PATH, revision, remote, kind=OSError)
    (vault / PATH).write_text("edited\n")
    remote.calls.clear()
    refused("stale_revision", "The file changed. Read the latest revision first.", files.trash, PATH, revision, remote)
    assert remote.calls == ["/status"] and not remote.deleted and (vault / PATH).read_text() == "edited\n"


def test_trash_confirms_a_lost_reply_once_the_mirror_removed_the_file(vault):
    revision = saved(vault, PATH, TEXT)
    remote = Remote(vault, TEXT.encode(), fail="reply")
    refused(None, "fixture reply lost", files.trash, PATH, revision, remote, kind=TimeoutError)
    ticket = ticket_for(vault, revision)
    assert kept(vault, ticket) == ["", ".base", ".json"] and remote.deleted and not (vault / PATH).exists()
    remote.calls.clear()
    assert files.trash(PATH, revision, remote) == confirmed(ticket)
    assert remote.calls == ["/delete-base", "/delete"] and kept(vault, ticket) == ["", ".base", ".confirmed", ".json"]


def test_trash_reports_a_lost_reply_when_the_local_file_changed_after_the_remote_deletion(vault):
    revision = saved(vault, PATH, TEXT)
    remote = Remote(vault, TEXT.encode(), mirror=False, fail="reply")
    refused(None, "fixture reply lost", files.trash, PATH, revision, remote, kind=TimeoutError)
    (vault / PATH).write_text("edited before the mirror caught up\n")
    remote.calls.clear()
    ticket = ticket_for(vault, revision)
    assert files.trash(PATH, revision, remote) == confirmed(ticket, status="remote_confirmed_check_mirror")
    assert remote.calls == ["/status", "/delete-base", "/delete"]
    assert (vault / PATH).read_text() == "edited before the mirror caught up\n"


def test_trash_resumes_after_a_crash_before_recording_the_confirmation(vault):
    revision = saved(vault, PATH, TEXT)
    remote = Remote(vault, TEXT.encode())
    with crash(files, "write_bytes", naming(".confirmed")):
        files.trash(PATH, revision, remote)
    ticket = ticket_for(vault, revision)
    assert kept(vault, ticket) == ["", ".base", ".json"] and remote.deleted
    assert files.trash(PATH, revision, remote) == confirmed(ticket)
    assert kept(vault, ticket) == ["", ".base", ".confirmed", ".json"]


def test_trash_waits_for_the_mirror_then_confirms_on_retry(vault):
    revision = saved(vault, PATH, TEXT)
    remote = Remote(vault, TEXT.encode(), mirror=False)
    with fast_clock():
        assert files.trash(PATH, revision, remote) == confirmed(ticket_for(vault, revision),
                                                                status="remote_confirmed_check_mirror")
    (vault / PATH).unlink()
    remote.calls.clear()
    assert files.trash(PATH, revision, remote) == confirmed(ticket_for(vault, revision))
    assert remote.calls == []


def test_trash_gives_up_when_the_sync_server_never_matches(vault):
    revision = saved(vault, PATH, TEXT)
    remote = Remote(vault, b"other bytes\n")
    with fast_clock():
        refused("sync_pending", "The sync server does not yet match this file. Retry after sync.",
                files.trash, PATH, revision, remote)
    assert kept(vault, ticket_for(vault, revision)) == [] and remote.calls == ["/delete-base"]


def test_trash_accepts_a_legacy_receipt_without_a_base(vault):
    revision = saved(vault, PATH, TEXT)
    (vault / ".brain-mcp-trash").mkdir(mode=0o700)
    ticket = ticket_for(vault, revision)
    (vault / ".brain-mcp-trash" / ticket).write_text(TEXT)
    (vault / ".brain-mcp-trash" / (ticket + ".json")).write_text(json.dumps(PATH))
    remote = Remote(vault, TEXT.encode())
    assert files.trash(PATH, revision, remote) == {"restore_id": ticket, "path": PATH, "sync_status": "legacy_unverified"}
    assert remote.calls == []


def test_trash_refuses_a_receipt_for_another_path(vault):
    revision = saved(vault, PATH, TEXT)
    (vault / ".brain-mcp-trash").mkdir(mode=0o700)
    ticket = ticket_for(vault, revision)
    (vault / ".brain-mcp-trash" / (ticket + ".json")).write_text(json.dumps("Notes/Other.md"))
    refused(None, "Trash receipt does not match this path", files.trash, PATH, revision, Remote(vault, TEXT.encode()))


def test_trash_uses_the_receipt_key_another_request_wrote_first(vault):
    (vault / ".brain-mcp-trash").mkdir(mode=0o700)
    theirs = bytes(range(32))
    real = files.write_bytes

    def racing(fd, name, data, *args, **kwargs):
        if name == ".receipt-key":
            real(fd, name, theirs)
        return real(fd, name, data, *args, **kwargs)

    with patch.object(files, "write_bytes", racing):
        ticket = ticket_for(vault, "1-first")
    assert (vault / ".brain-mcp-trash" / ".receipt-key").read_bytes() == theirs
    assert ticket == ticket_for(vault, "1-first")


def test_trash_refuses_a_receipt_key_of_the_wrong_length(vault):
    revision = saved(vault, PATH, TEXT)
    (vault / ".brain-mcp-trash").mkdir(mode=0o700)
    (vault / ".brain-mcp-trash" / ".receipt-key").write_bytes(bytes(31))
    refused(None, "Invalid trash receipt key", files.trash, PATH, revision, Remote(vault, TEXT.encode()))
    assert (vault / PATH).read_text() == TEXT


def deleted(vault):
    revision = saved(vault, PATH, TEXT)
    receipt = files.trash(PATH, revision, Remote(vault, TEXT.encode()))
    assert receipt["sync_status"] == "confirmed"
    return receipt["restore_id"]


def restore(ticket, expected_path=PATH, remote_deleted=True):
    return files.restore(ticket, lambda path: {"remote_deleted": remote_deleted}, expected_path, lambda path: None)


def moving(source, after=False):
    return crash(files, "move_exclusive", lambda source_fd, name, *args: name.endswith(source), after=after)


def test_restore_resumes_after_a_crash_between_the_witness_and_the_move(vault):
    ticket = deleted(vault)
    with crash(files.os, "utime"):
        restore(ticket)
    assert kept(vault, ticket) == ["", ".base", ".confirmed", ".json", ".restoring"] and not (vault / PATH).exists()
    assert restore(ticket) == {"path": PATH, "status": "restored"}
    assert (vault / PATH).read_text() == TEXT and kept(vault, ticket) == [".restored"]


def test_restore_resumes_after_a_crash_before_the_move(vault):
    ticket = deleted(vault)
    with moving(ticket):
        restore(ticket)
    assert kept(vault, ticket) == ["", ".base", ".confirmed", ".json", ".restoring"]
    assert restore(ticket) == {"path": PATH, "status": "restored"}
    assert (vault / PATH).read_text() == TEXT and kept(vault, ticket) == [".restored"]


def test_restore_refuses_a_witness_for_other_bytes(vault):
    ticket = deleted(vault)
    with crash(files.os, "utime"):
        restore(ticket)
    witness = vault / ".brain-mcp-trash" / (ticket + ".restoring")
    witness.unlink()
    witness.write_text(TEXT)
    refused(None, "Restore witness does not match the deleted file", restore, ticket)
    assert not (vault / PATH).exists() and kept(vault, ticket) == ["", ".base", ".confirmed", ".json", ".restoring"]


def test_restore_completes_after_a_crash_between_the_move_and_the_receipt(vault):
    ticket = deleted(vault)
    with moving(ticket, after=True):
        restore(ticket)
    assert kept(vault, ticket) == [".base", ".confirmed", ".json", ".restoring"] and (vault / PATH).read_text() == TEXT
    assert restore(ticket) == {"path": PATH, "status": "already_restored"}
    assert kept(vault, ticket) == [".restored"] and (vault / PATH).read_text() == TEXT


def replaced(vault):
    (vault / PATH).unlink()
    (vault / PATH).write_text("written after the crash\n")


def removed(vault):
    (vault / PATH).unlink()


def folder_became_a_file(vault):
    (vault / PATH).unlink()
    (vault / PATH).parent.rmdir()
    (vault / PATH).parent.write_text("now a file\n")


def witness_became_a_folder(vault):
    witness = next((vault / ".brain-mcp-trash").glob("*.restoring"))
    witness.unlink()
    witness.mkdir()


@pytest.mark.parametrize("change", [replaced, removed, folder_became_a_file, witness_became_a_folder],
                         ids=lambda change: change.__name__)
def test_restore_refuses_an_interrupted_restore_whose_file_changed(vault, change):
    ticket = deleted(vault)
    with moving(ticket, after=True):
        restore(ticket)
    change(vault)
    refused("restore_unavailable", INTERRUPTED, restore, ticket)
    assert kept(vault, ticket) == [".base", ".confirmed", ".json", ".restoring"]


def test_restore_clears_markers_after_a_crash_following_the_receipt(vault):
    ticket = deleted(vault)
    with crash(files, "remove_restore_markers"):
        restore(ticket)
    assert kept(vault, ticket) == [".base", ".confirmed", ".restored", ".restoring"]
    (vault / PATH).write_text("edited after the restore\n")
    assert restore(ticket) == {"path": PATH, "status": "already_restored"}
    assert kept(vault, ticket) == [".restored"] and (vault / PATH).read_text() == "edited after the restore\n"


@pytest.mark.parametrize("marker, left", [(".base", [".base", ".confirmed", ".restored"]),
                                          (".confirmed", [".confirmed", ".restored"])], ids=["base", "confirmed"])
def test_restore_clears_the_remaining_markers_after_a_crash_between_them(vault, marker, left):
    ticket = deleted(vault)
    with crash(files.os, "unlink", lambda name, *args, **kwargs: name == ticket + marker):
        restore(ticket)
    assert kept(vault, ticket) == left
    assert restore(ticket) == {"path": PATH, "status": "already_restored"}
    assert kept(vault, ticket) == [".restored"] and (vault / PATH).read_text() == TEXT


@pytest.mark.parametrize("ticket", ["", "a" * 31, "a" * 33, "A" * 32, "g" * 32, "a" * 32 + "\n", "a" * 32 + ".json",
                                    "../" + "a" * 29],
                         ids=["empty", "short", "long", "upper_case", "not_hex", "newline", "suffix", "parent"])
def test_restore_refuses_an_invalid_restore_id(vault, ticket):
    deleted(vault)
    refused("invalid_argument", "Invalid restore ID", files.restore_path, ticket)
    refused("invalid_argument", "Invalid restore ID", restore, ticket)


def test_restore_path_reads_the_receipt_before_and_after_the_restore(vault):
    unknown = "a" * 32
    refused("not_found", files.UNKNOWN_RESTORE, files.restore_path, unknown, kind=FileNotFoundError)
    ticket = deleted(vault)
    refused("not_found", files.UNKNOWN_RESTORE, files.restore_path, unknown, kind=FileNotFoundError)
    assert files.restore_path(ticket) == PATH
    restore(ticket)
    assert files.restore_path(ticket) == PATH


def test_restore_of_a_legacy_receipt_skips_the_sync_check(vault):
    (vault / ".brain-mcp-trash").mkdir(mode=0o700)
    ticket = "c" * 32
    (vault / ".brain-mcp-trash" / ticket).write_text(TEXT)
    (vault / ".brain-mcp-trash" / (ticket + ".json")).write_text(json.dumps(PATH))
    assert restore(ticket, remote_deleted=False) == {"path": PATH, "status": "restored"}
    assert (vault / PATH).read_text() == TEXT and kept(vault, ticket) == [".restored"]


def test_restore_refuses_when_the_remote_path_came_back(vault):
    ticket = deleted(vault)
    refused("sync_changed", "The remote path changed after deletion. Inspect its current version before restoring.",
            restore, ticket, PATH, False)
    assert kept(vault, ticket) == ["", ".base", ".confirmed", ".json"] and not (vault / PATH).exists()


@pytest.mark.parametrize("completed", [False, True], ids=["receipt", "completed"])
def test_restore_refuses_a_path_that_changed_since_it_was_looked_up(vault, completed):
    ticket = deleted(vault)
    if completed:
        restore(ticket)
    refused("stale_revision", "The restore path changed. Retry the restore.", restore, ticket, "Notes/Other.md")


def test_restore_refuses_an_archive_that_is_not_a_file(vault):
    ticket = deleted(vault)
    archived = vault / ".brain-mcp-trash" / ticket
    archived.unlink()
    archived.mkdir()
    refused(None, "Expected a regular file in the trash", restore, ticket)


def create(content, event=EVENT):
    return log_entries.create(FOLDER, event, content, lambda path: {}, lambda *args: None)


def store(vault, suffix=""):
    return vault / log_entries.STORE / (log_entries.key_for(FOLDER, EVENT) + suffix)


def written(vault):
    with files.parent(ENTRY) as (fd, name):
        return {"path": ENTRY, "revision": files.snapshot(fd, name, agent=True)[1]}


def in_use(message=log_entries.IN_USE):
    return pytest.raises(ValueError, match=f"^{message}$")


def test_log_entry_resumes_after_a_crash_between_staging_and_the_record(vault):
    with crash(log_entries, "remember"):
        create("# Visit\n")
    assert store(vault, ".pending").read_text() == "# Visit\n" and not store(vault).exists()
    with in_use():
        create("# Other visit\n")
    assert create("# Visit\n") == written(vault)
    assert (vault / ENTRY).read_text() == "# Visit\n" and not store(vault, ".pending").exists()


def test_log_entry_resumes_after_a_crash_between_the_record_and_the_move(vault):
    with moving(".pending"):
        create("# Visit\n")
    assert json.loads(store(vault).read_text())["path"] == ENTRY and store(vault, ".pending").exists()
    with in_use():
        create("# Other visit\n")
    assert create("# Visit\n") == written(vault)
    assert not store(vault, ".pending").exists()


@pytest.mark.parametrize("synced, accepted", [("# Visit\n", True), ("# Visit, edited elsewhere\n", False)],
                         ids=["same_bytes", "other_bytes"])
def test_log_entry_meets_a_file_that_synced_in_before_the_move(vault, synced, accepted):
    with moving(".pending"):
        create("# Visit\n")
    (vault / ENTRY).write_text(synced)
    if accepted:
        assert create("# Visit\n") == written(vault) and not store(vault, ".pending").exists()
    else:
        with in_use():
            create("# Visit\n")
        assert store(vault, ".pending").exists()
    assert (vault / ENTRY).read_text() == synced


def test_log_entry_refuses_staged_bytes_that_differ_from_a_file_that_synced_in(vault):
    with crash(log_entries, "remember"):
        create("# Visit\n")
    (vault / ENTRY).write_text("# Visit, written elsewhere\n")
    for _ in range(2):
        with in_use():
            create("# Visit, written elsewhere\n")
    assert (vault / ENTRY).read_text() == "# Visit, written elsewhere\n"
    assert store(vault, ".pending").read_text() == "# Visit\n"


def test_log_entry_returns_the_revision_after_a_crash_following_the_move(vault):
    with moving(".pending", after=True):
        create("# Visit\n")
    assert not store(vault, ".pending").exists() and (vault / ENTRY).read_text() == "# Visit\n"
    assert create("# Visit\n") == written(vault)


@pytest.mark.parametrize("change", ["edited", "folder"])
def test_log_entry_retry_reports_an_entry_changed_since(vault, change):
    create("# Visit\n")
    if change == "edited":
        (vault / ENTRY).write_text("# Visit\nMore notes.\n")
    else:
        (vault / ENTRY).unlink()
        (vault / ENTRY).mkdir()
    assert create("# Visit\n") == {"path": ENTRY, "status": "already_recorded"}


def test_log_entry_import_resumes_after_a_crash_before_its_marker(vault):
    (vault / FOLDER).mkdir()
    old = f"{FOLDER}/Old visit - {EVENT}.md"
    (vault / old).write_text("# Old visit\n")
    with crash(files, "write_bytes", lambda fd, name, *args, **kwargs: name == "imported"):
        create("# Old visit\n")
    record = store(vault).read_bytes()
    assert not (vault / log_entries.STORE / "imported").exists()
    with files.parent(old) as (fd, name):
        assert create("# Old visit\n") == {"path": old, "revision": files.snapshot(fd, name, agent=True)[1]}
    assert store(vault).read_bytes() == record and (vault / log_entries.STORE / "imported").exists()


def test_log_entry_import_resumes_after_a_crash_between_two_records(vault):
    second = "00000000-0000-4000-8000-000000000002"
    old = {EVENT: f"{FOLDER}/First - {EVENT}.md", second: f"{FOLDER}/Second - {second}.md"}
    (vault / FOLDER).mkdir()
    for event, path in old.items():
        (vault / path).write_text(f"# {event}\n")
    records = itertools.count()
    with crash(log_entries, "remember", lambda *args: next(records) == 1):
        create(f"# {EVENT}\n")
    first, = (vault / log_entries.STORE).iterdir()
    recorded = first.read_bytes()
    with files.parent(old[EVENT]) as (fd, name):
        assert create(f"# {EVENT}\n") == {"path": old[EVENT], "revision": files.snapshot(fd, name, agent=True)[1]}
    assert first.read_bytes() == recorded and (vault / log_entries.STORE / "imported").exists()
    for event, path in old.items():
        record = json.loads((vault / log_entries.STORE / log_entries.key_for(FOLDER, event)).read_text())
        assert record == {"path": path, "sha256": hashlib.sha256(f"# {event}\n".encode()).hexdigest()}


def trashed(vault, ticket, suffix, data=None):
    trash = vault / ".brain-mcp-trash"
    trash.mkdir(mode=0o700, exist_ok=True)
    if data is not None:
        (trash / ticket).write_bytes(data)
    (trash / (ticket + suffix)).write_text(json.dumps(ENTRY))


def test_log_entry_import_keeps_the_id_of_an_entry_in_the_trash(vault):
    trashed(vault, "a" * 32, ".restored")
    trashed(vault, "b" * 32, ".json", b"# Visit\n")
    with in_use():
        create("# Other visit\n")
    assert json.loads(store(vault).read_text()) == {"path": ENTRY, "sha256": hashlib.sha256(b"# Visit\n").hexdigest()}
    assert create("# Visit\n") == {"path": ENTRY, "status": "already_recorded"}


def test_log_entry_import_cannot_verify_a_restored_entry_that_is_gone(vault):
    trashed(vault, "a" * 32, ".restored")
    with in_use("This historical log ID has no verifiable original content. Inspect vault history before retrying."):
        create("# Visit\n")
    assert json.loads(store(vault).read_text()) == {"path": ENTRY, "sha256": None}


def test_log_entry_refuses_an_ambiguous_historical_id(vault):
    (vault / FOLDER).mkdir()
    for title in ("First", "Second"):
        (vault / f"{FOLDER}/{title} - {EVENT}.md").write_text(f"# {title}\n")
    with in_use("This historical log ID has no verifiable original content. Inspect vault history before retrying."):
        create("# First\n")
    assert json.loads(store(vault).read_text())["sha256"] is None


def test_log_entry_refuses_a_record_with_an_unaddressable_path(vault):
    create("# Visit\n")
    store(vault).write_text(json.dumps({"path": "../Outside.md", "sha256": "0" * 64}))
    with pytest.raises(ValueError, match="^Expected a vault path in the log entry record$"):
        create("# Visit\n")
