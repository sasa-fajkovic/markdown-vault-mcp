import errno
import hashlib
import itertools
import logging
import os
import time
from types import SimpleNamespace
from unittest.mock import patch

import pytest

os.environ.update(VAULT_OWNER="owner", MCP_PUBLIC_URL="https://notes.example.test")

import files
import vaults

TEXT = "plan\n"


class Remote:
    def __init__(self, vault, path, mirror=True, lose_reply=False):
        self.vault, self.path, self.mirror, self.deleted, self.lose_reply = vault, path, mirror, False, lose_reply

    def __call__(self, endpoint, *, payload=None, **params):
        if endpoint == "/status":
            return {"remote_deleted": self.deleted}
        if endpoint == "/delete-base":
            return {"ready": True, "revision": "1-first"}
        assert endpoint == "/delete" and payload == {"path": self.path, "revision": "1-first"}
        if self.mirror and not self.deleted:
            (self.vault / self.path).unlink()
        self.deleted = True
        if self.lose_reply:
            self.lose_reply = False
            raise TimeoutError("fixture reply lost")
        return {"remote_revision": "2-deleted"}


@pytest.fixture
def vault(tmp_path):
    with patch.object(vaults, "root", return_value=tmp_path), patch.object(files, "reported_folders", set()):
        yield tmp_path


def saved(vault, path, text=TEXT):
    (vault / path).parent.mkdir(parents=True, exist_ok=True)
    (vault / path).write_text(text)
    with files.parent(path) as (fd, name):
        return files.snapshot(fd, name, agent=True)[1]


def deleted(vault, path, mirror=True):
    return files.trash(path, saved(vault, path), Remote(vault, path, mirror))


def visible(vault):
    return sorted(str(item.relative_to(vault)) + ("/" if item.is_dir() else "") for item in vault.rglob("*")
                  if not any(part.startswith(".") for part in item.relative_to(vault).parts))


def kept_folders(caplog):
    return [record.getMessage() for record in caplog.records
            if record.name == "notes.folders" and record.levelno == logging.WARNING]


def fast_clock():
    return patch.object(files, "time", SimpleNamespace(monotonic=itertools.count(0, 10).__next__,
                                                       sleep=lambda seconds: None, time=time.time))


def test_delete_prunes_nested_empty_parents(vault):
    saved(vault, "Area/Keep.md")
    receipt = deleted(vault, "Area/Topic/Deep/Note.md")
    assert receipt["sync_status"] == "confirmed"
    assert visible(vault) == ["Area/", "Area/Keep.md"]


def test_delete_of_the_last_file_keeps_the_vault_root(vault):
    assert deleted(vault, "Area/Topic/Note.md")["sync_status"] == "confirmed"
    assert visible(vault) == [] and vault.is_dir()
    assert deleted(vault, "Note.md")["sync_status"] == "confirmed"
    files.prune_empty_folders([])
    files.sweep_empty_folders(settle=0)
    assert visible(vault) == [] and vault.is_dir()


def test_delete_retry_after_the_prune_confirms_again(vault):
    path = "Area/Topic/Note.md"
    revision = saved(vault, path)
    remote = Remote(vault, path)
    receipt = files.trash(path, revision, remote)
    assert files.trash(path, revision, remote) == receipt and visible(vault) == []


def test_delete_retry_keeps_a_folder_created_after_the_prune(vault):
    path = "Area/Sub/Note.md"
    revision = saved(vault, path)
    remote = Remote(vault, path)
    receipt = files.trash(path, revision, remote)
    (vault / "Area").mkdir()
    assert files.trash(path, revision, remote) == receipt and visible(vault) == ["Area/"]
    (vault / "Area/Sub").mkdir()
    assert files.trash(path, revision, remote) == receipt and visible(vault) == ["Area/", "Area/Sub/"]


def test_delete_retry_after_a_lost_reply_leaves_the_folders_to_the_sweep(vault):
    path = "Area/Sub/Note.md"
    revision = saved(vault, path)
    remote = Remote(vault, path, lose_reply=True)
    with pytest.raises(TimeoutError):
        files.trash(path, revision, remote)
    (vault / "Area/Sub").rmdir()
    (vault / "Area/Sub").mkdir()
    assert files.trash(path, revision, remote)["sync_status"] == "confirmed"
    assert visible(vault) == ["Area/", "Area/Sub/"]
    files.sweep_empty_folders(settle=0)
    assert visible(vault) == []


def test_move_prunes_the_source_tree_and_keeps_the_destination(vault):
    revision = saved(vault, "Old/Sub/Deep/Note.md")
    moved = files.move("Old/Sub/Deep/Note.md", "New/Sub/Note.md", revision)
    assert moved["path"] == "New/Sub/Note.md"
    assert visible(vault) == ["New/", "New/Sub/", "New/Sub/Note.md"]
    assert (vault / "New/Sub/Note.md").read_text() == TEXT


def test_move_keeps_source_folders_that_still_hold_something(vault):
    saved(vault, "Box/Other.md")
    files.move("Box/Sub/Note.md", "Box/Sub/Inner/Note.md", saved(vault, "Box/Sub/Note.md"))
    assert visible(vault) == ["Box/", "Box/Other.md", "Box/Sub/", "Box/Sub/Inner/", "Box/Sub/Inner/Note.md"]
    files.move("Box/Sub/Inner/Note.md", "Box/Note.md", saved(vault, "Box/Sub/Inner/Note.md"))
    assert visible(vault) == ["Box/", "Box/Note.md", "Box/Other.md"]


def test_a_folder_that_gets_a_file_during_the_prune_survives(vault, caplog):
    revision = saved(vault, "Busy/Sub/Note.md")
    remove = os.rmdir

    def arriving(name, *, dir_fd):
        folder = os.open(name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=dir_fd)
        try:
            os.close(os.open("Arrived.md", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=folder))
        finally:
            os.close(folder)
        remove(name, dir_fd=dir_fd)

    with patch.object(files.os, "rmdir", arriving), caplog.at_level(logging.INFO, "notes.folders"):
        files.move("Busy/Sub/Note.md", "Elsewhere/Note.md", revision)
    assert visible(vault) == ["Busy/", "Busy/Sub/", "Busy/Sub/Arrived.md", "Elsewhere/", "Elsewhere/Note.md"]
    assert not [record for record in caplog.records if record.name == "notes.folders"]


def test_folders_that_hold_only_hidden_files_are_kept_and_logged(vault, caplog):
    revision = saved(vault, "Desk/Tray/Note.md")
    (vault / "Desk/Tray/.keep").write_text("hidden\n")
    with caplog.at_level(logging.WARNING, "notes.folders"):
        files.move("Desk/Tray/Note.md", "Shelf/Note.md", revision)
        assert kept_folders(caplog) == ['event=folder_prune_stopped path="Desk/Tray" reason=hidden_entries']
        files.sweep_empty_folders(settle=0)
        files.sweep_empty_folders(settle=0)
    assert kept_folders(caplog) == ['event=folder_prune_stopped path="Desk/Tray" reason=hidden_entries']
    assert (vault / "Desk/Tray/.keep").read_text() == "hidden\n"
    assert visible(vault) == ["Desk/", "Desk/Tray/", "Shelf/", "Shelf/Note.md"]


def test_sweep_logs_a_folder_that_holds_only_hidden_files_once(vault, caplog):
    (vault / "Quiet/Sub").mkdir(parents=True)
    (vault / "Quiet/Sub/.keep").write_text("hidden\n")
    with caplog.at_level(logging.WARNING, "notes.folders"):
        files.sweep_empty_folders(settle=0)
        files.sweep_empty_folders(settle=0)
    assert kept_folders(caplog) == ['event=folder_prune_stopped path="Quiet/Sub" reason=hidden_entries']
    assert (vault / "Quiet/Sub/.keep").exists()


def test_a_restored_file_recreates_its_folders(vault):
    path = "Area/Topic/Deep/Note.md"
    receipt = deleted(vault, path)
    assert visible(vault) == []
    restored = files.restore(receipt["restore_id"], lambda target: {"remote_deleted": True}, path, lambda target: None)
    assert restored == {"path": path, "status": "restored"}
    assert (vault / path).read_text() == TEXT
    assert visible(vault) == ["Area/", "Area/Topic/", "Area/Topic/Deep/", path]


def test_sweep_prunes_folders_the_mirror_emptied(vault, caplog):
    saved(vault, "Kept/Note.md")
    for path in ("Moved/On/A/Device/Note.md", "Moved/On/Another.md"):
        saved(vault, path)
        (vault / path).unlink()
    with caplog.at_level(logging.INFO, "notes.folders"):
        files.sweep_empty_folders()
        assert visible(vault) == ["Kept/", "Kept/Note.md", "Moved/", "Moved/On/", "Moved/On/A/", "Moved/On/A/Device/"]
        files.sweep_empty_folders(settle=0)
    assert visible(vault) == ["Kept/", "Kept/Note.md"]
    assert [record.getMessage() for record in caplog.records if record.levelno == logging.INFO] == [
        f"event=folder_pruned path=\"{path}\"" for path in ("Moved/On/A/Device", "Moved/On/A", "Moved/On", "Moved")]


def test_sweep_prunes_after_a_delete_the_mirror_applied_late(vault):
    path = "Late/Sub/Note.md"
    with fast_clock():
        receipt = deleted(vault, path, mirror=False)
    assert receipt["sync_status"] == "remote_confirmed_check_mirror" and (vault / path).exists()
    files.sweep_empty_folders(settle=0)
    assert visible(vault) == ["Late/", "Late/Sub/", path]
    (vault / path).unlink()
    files.sweep_empty_folders(settle=0)
    assert visible(vault) == []


def test_pruning_leaves_dot_folders_and_their_contents_alone(vault):
    for folder in (".brain-mcp-trash", ".obsidian/plugins/empty", "Notes/.hidden"):
        (vault / folder).mkdir(parents=True)
    files.prune_empty_folders([".obsidian", "plugins", "empty"])
    files.prune_empty_folders(["Notes", ".hidden"])
    files.sweep_empty_folders(settle=0)
    assert sorted(str(item.relative_to(vault)) for item in vault.rglob("*")) == [
        ".brain-mcp-trash", ".obsidian", ".obsidian/plugins", ".obsidian/plugins/empty", "Notes", "Notes/.hidden"]


def test_pruning_never_removes_a_file_or_a_symbolic_link(vault):
    (vault / "Real").mkdir()
    (vault / "Link").symlink_to("Real", target_is_directory=True)
    (vault / "Plain").write_text("a file\n")
    digest = hashlib.sha256((vault / "Plain").read_bytes()).hexdigest()
    files.prune_empty_folders(["Link"])
    files.prune_empty_folders(["Plain"])
    files.prune_empty_folders(["Plain", "Below"])
    assert (vault / "Link").is_symlink() and (vault / "Real").is_dir()
    assert hashlib.sha256((vault / "Plain").read_bytes()).hexdigest() == digest


def test_listings_hide_folders_with_no_files_below_them(vault):
    saved(vault, "Shown/Deep/Down/Note.md")
    saved(vault, "Shown/Attachments/plot.bin")
    for folder in ("Leftover", "Shown/Leftover/Nested", "Shown/Deep/Leftover"):
        (vault / folder).mkdir(parents=True)
    (vault / "Shown/Hidden only").mkdir()
    (vault / "Shown/Hidden only/.keep").write_text("hidden\n")
    assert list(files.list_folder("")) == ["Shown/"]
    assert list(files.list_folder("Shown")) == ["Shown/Attachments/", "Shown/Deep/"]
    assert [item["path"] for item in files.folder_tree("", False)] == ["Shown"]
    assert [item["path"] for item in files.folder_tree("", True)] == [
        "Shown", "Shown/Attachments", "Shown/Attachments/plot.bin", "Shown/Deep", "Shown/Deep/Down",
        "Shown/Deep/Down/Note.md"]
    assert list(files.folder_tree("Leftover", True)) == [] and list(files.list_folder("Leftover")) == []


def changed(folder):
    info = folder.stat()
    return max(info.st_mtime, info.st_ctime)


def test_sweep_stops_at_a_parent_that_changed_within_the_settle_time(vault):
    (vault / "Parent/Old/Deep").mkdir(parents=True)
    settled = changed(vault / "Parent/Old")
    while changed(vault / "Parent") <= settled:
        (vault / "Parent/Note.md").write_text(TEXT)
        (vault / "Parent/Note.md").unlink()
    cutoff = (settled + changed(vault / "Parent")) / 2
    with patch.object(files, "time", SimpleNamespace(time=lambda: cutoff)):
        files.sweep_empty_folders(settle=0)
    assert visible(vault) == ["Parent/"]
    files.sweep_empty_folders(settle=0)
    assert visible(vault) == []


def test_sweep_forgets_reports_for_folders_that_are_gone(vault, caplog):
    (vault / "Quiet").mkdir()
    (vault / "Quiet/.keep").write_text("hidden\n")
    with caplog.at_level(logging.WARNING, "notes.folders"):
        files.sweep_empty_folders(settle=0)
        (vault / "Quiet/.keep").unlink()
        files.sweep_empty_folders(settle=0)
        assert visible(vault) == [] and files.reported_folders == {("Quiet", "hidden_entries")}
        files.sweep_empty_folders(settle=0)
        assert files.reported_folders == set()
        (vault / "Quiet").mkdir()
        (vault / "Quiet/.keep").write_text("hidden\n")
        files.sweep_empty_folders(settle=0)
    assert kept_folders(caplog) == ['event=folder_prune_stopped path="Quiet" reason=hidden_entries'] * 2


def nested(vault, names, file_name):
    fd = os.open(vault, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for name in names:
            os.mkdir(name, dir_fd=fd)
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
        os.close(os.open(file_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd))
    finally:
        os.close(fd)


def test_listings_hide_a_folder_whose_only_file_is_past_the_path_limit(vault):
    nested(vault, ["Long", *["d" * 250] * 16], "n" * 100 + ".md")
    saved(vault, "Short/Note.md")
    assert list(files.list_folder("")) == ["Short/"]
    assert [item["path"] for item in files.folder_tree("", True)] == ["Short", "Short/Note.md"]


def test_a_recursive_listing_reads_each_folder_once_to_look_for_files(vault):
    depth = 60
    nested(vault, ["d"] * depth, "Note.md")
    with patch.object(files.os, "scandir", wraps=os.scandir) as scans:
        listed = [item["path"] for item in files.folder_tree("", True)]
    assert listed == ["/".join(["d"] * count) for count in range(1, depth + 1)] + ["/".join(["d"] * depth + ["Note.md"])]
    assert scans.call_count <= 2 * depth + 2
    with patch.object(files.os, "open", wraps=os.open) as opens:
        assert list(files.list_folder("")) == ["d/"]
    assert opens.call_count <= depth + 4


def test_listings_look_for_files_only_in_folders_the_page_can_return(vault):
    for index in range(20):
        saved(vault, f"Many/Folder {index:02}/Note.md")
    with patch.object(files, "finds_file", wraps=files.finds_file) as probes:
        assert list(files.list_folder("Many", after="Many/Folder 18/")) == ["Many/Folder 19/"]
        assert probes.call_count == 1
        assert [item["path"] for item in files.folder_tree("Many", False, after="Many/Folder 18")] == ["Many/Folder 19"]
        assert probes.call_count == 2
        first = next(iter(files.folder_tree("Many", True)))
        assert first["path"] == "Many/Folder 00" and probes.call_count == 3
        assert list(files.folder_tree("", True, after="Many/Folder 19/Note.md")) == [] and probes.call_count == 3


def touch(folder):
    before = folder.stat().st_mtime_ns
    while folder.stat().st_mtime_ns == before:
        (folder / "Note.md").write_text(TEXT)
        (folder / "Note.md").unlink()


def test_sweep_leaves_a_folder_replaced_after_the_scan(vault):
    (vault / "Swapped/Sub").mkdir(parents=True)
    (vault / "Touched").mkdir()
    found = files.settled_folders(settle=0)
    (vault / "Swapped/Sub").rmdir()
    (vault / "Swapped/Sub").mkdir()
    touch(vault / "Touched")
    files.prune_settled_folders(found)
    assert visible(vault) == ["Swapped/", "Swapped/Sub/", "Touched/"]
    files.sweep_empty_folders(settle=0)
    assert visible(vault) == []


def test_sweep_does_not_try_a_parent_that_held_something_else(vault):
    for index in range(30):
        (vault / f"Shared/Empty {index:02}").mkdir(parents=True)
    saved(vault, "Shared/Note.md")
    with patch.object(files, "remove_folder", wraps=files.remove_folder) as tried:
        files.sweep_empty_folders(settle=0)
    assert visible(vault) == ["Shared/", "Shared/Note.md"] and tried.call_count == 30


def test_sweep_waits_a_minute_for_a_parent_the_mirror_emptied_meanwhile(vault):
    (vault / "Parent/Empty").mkdir(parents=True)
    saved(vault, "Parent/Note.md")
    found = files.settled_folders(settle=0)

    def emptying(name, *, dir_fd, rmdir=os.rmdir):
        rmdir(name, dir_fd=dir_fd)
        (vault / "Parent/Note.md").unlink()

    with patch.object(files.os, "rmdir", emptying):
        files.prune_settled_folders(found)
    assert visible(vault) == ["Parent/"]
    files.sweep_empty_folders()
    assert visible(vault) == ["Parent/"]
    files.sweep_empty_folders(settle=0)
    assert visible(vault) == []


def test_pruning_does_a_bounded_amount_of_work_at_once(vault):
    path = "A/B/C/D/E/Note.md"
    revision = saved(vault, path)
    with patch.object(files, "FOLDER_PRUNE_BUDGET", 9):
        files.trash(path, revision, Remote(vault, path))
    assert visible(vault) == ["A/", "A/B/", "A/B/C/"]
    with patch.object(files, "FOLDER_SWEEP_BUDGET", 5):
        files.sweep_empty_folders(settle=0)
    assert visible(vault) == ["A/"]
    files.sweep_empty_folders(settle=0)
    assert visible(vault) == []


def test_delete_keeps_a_folder_that_replaced_the_one_the_note_was_in(vault):
    path = "Area/Sub/Note.md"
    revision = saved(vault, path)
    remote = Remote(vault, path)

    def replacing(endpoint, **arguments):
        reply = remote(endpoint, **arguments)
        if endpoint == "/delete":
            os.rename(vault / "Area/Sub", vault / ".old")
            (vault / "Area/Sub").mkdir()
        return reply

    assert files.trash(path, revision, replacing)["sync_status"] == "confirmed"
    assert visible(vault) == ["Area/", "Area/Sub/"]


def test_prune_stops_at_a_parent_replaced_after_its_child_was_removed(vault):
    path = "Old/Sub/Note.md"
    revision = saved(vault, path)

    def replacing(name, *, dir_fd, rmdir=os.rmdir):
        rmdir(name, dir_fd=dir_fd)
        if name == "Sub":
            os.rename(vault / "Old", vault / ".old")
            (vault / "Old").mkdir()

    with patch.object(files.os, "rmdir", replacing):
        assert files.trash(path, revision, Remote(vault, path))["sync_status"] == "confirmed"
    assert visible(vault) == ["Old/"]


def test_sweep_reports_hidden_only_folders_without_reading_them_again(vault, caplog):
    (vault / "Quiet").mkdir()
    (vault / "Quiet/.keep").write_text("hidden\n")
    found = files.settled_folders(settle=0)
    with caplog.at_level(logging.WARNING, "notes.folders"), patch.object(files.os, "open", wraps=os.open) as opens:
        files.prune_settled_folders(found)
    assert kept_folders(caplog) == ['event=folder_prune_stopped path="Quiet" reason=hidden_entries']
    assert opens.call_count == 0


def test_listings_do_not_open_a_folder_link_to_look_for_files(vault, tmp_path_factory):
    (vault / "Linked").mkdir()
    (vault / "Linked/Link").symlink_to(tmp_path_factory.mktemp("target"), target_is_directory=True)
    opened = []

    def recording(path, *args, open_folder=os.open, **kwargs):
        opened.append(path)
        return open_folder(path, *args, **kwargs)

    with patch.object(files.os, "open", recording):
        assert list(files.list_folder("")) == []
    assert "Link" not in opened and "Linked" in opened


def test_sweep_leaves_a_parent_replaced_while_its_child_was_removed(vault):
    (vault / "Parent/Child").mkdir(parents=True)
    found = files.settled_folders(settle=0)

    def replacing(name, *, dir_fd, rmdir=os.rmdir):
        rmdir(name, dir_fd=dir_fd)
        if name == "Child":
            os.rename(vault / "Parent", vault / ".old")
            (vault / "Parent").mkdir()

    with patch.object(files.os, "rmdir", replacing):
        files.prune_settled_folders(found)
    assert visible(vault) == ["Parent/"]


def test_sweep_goes_on_after_a_parent_changes_between_its_children(vault):
    for folder in ("Other/Deep", "Parent/First", "Parent/Second"):
        (vault / folder).mkdir(parents=True)
    found = files.settled_folders(settle=0)

    def removing(parts, expected=None, remove=files.remove_folder):
        removed = remove(parts, expected)
        if parts == ["Parent", "First"]:
            touch(vault / "Parent")
        return removed

    with patch.object(files, "remove_folder", removing):
        files.prune_settled_folders(found)
    assert visible(vault) == ["Parent/"]


def test_a_listing_fails_when_descriptors_run_out_below_a_folder(vault):
    (vault / "Outer/Inner").mkdir(parents=True)

    def exhausted(path, *args, opened=os.open, **kwargs):
        if path == "Inner":
            raise OSError(errno.EMFILE, "fixture")
        return opened(path, *args, **kwargs)

    with patch.object(files.os, "open", exhausted), pytest.raises(OSError) as refused:
        list(files.list_folder(""))
    assert refused.value.errno == errno.EMFILE
