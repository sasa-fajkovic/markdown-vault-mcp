import fcntl
import hashlib
import json
import os
import re
import stat

import files
import vaults
from refusals import refuse


EVENT_NAME = re.compile(r"(?:.* - )?([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\.md", re.I)
IN_USE = "This log entry ID is already in use with different content."
STORE = ".brain-mcp-log"


def key_for(folder, event):
    return hashlib.sha256(f"{folder}\0{event}".encode()).hexdigest()


def remember(fd, key, path, digest):
    record = json.dumps({"path": path, "sha256": digest}).encode()
    try:
        files.write_bytes(fd, key, record)
    except FileExistsError:
        return
    os.fsync(fd)


def import_existing(fd):
    try:
        os.stat("imported", dir_fd=fd, follow_symlinks=False)
        return
    except FileNotFoundError:
        pass

    def historical_key(path):
        folder, _, name = path.rpartition("/")
        match = EVENT_NAME.fullmatch(name)
        return key_for(folder, match[1].lower()) if folder and match else None

    def archived_digest(parent, name):
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if stat.S_ISREG(info.st_mode) and info.st_size <= files.LIMIT:
            return hashlib.sha256(files.read_bytes(parent, name)).hexdigest()
        return None

    for folder, dirs, names, parent in os.fwalk(vaults.root(), follow_symlinks=False):
        dirs[:] = [name for name in dirs if not name.startswith(".")]
        candidates = {}
        for name in names:
            if name.startswith(".") or not EVENT_NAME.fullmatch(name):
                continue
            path = os.path.relpath(os.path.join(folder, name), vaults.root())
            key = historical_key(path)
            if key:
                candidates.setdefault(key, []).append((name, path))
        for key, entries in candidates.items():
            name, path = min(entries)
            try:
                digest = archived_digest(parent, name) if len(entries) == 1 else None
            except FileNotFoundError:
                continue
            remember(fd, key, path, digest)
    trash = vaults.root() / ".brain-mcp-trash"
    if trash.exists():
        with files.directory([trash.name]) as trash_fd:
            for name in sorted(os.listdir(trash_fd), key=lambda item: item.endswith(".restored")):
                match = re.fullmatch(r"([0-9a-f]{32})\.(json|restored)", name)
                if not match:
                    continue
                path = json.loads(files.read_bytes(trash_fd, name))
                key = historical_key(path)
                if key:
                    try:
                        digest = archived_digest(trash_fd, match[1]) if match[2] == "json" else None
                    except FileNotFoundError:
                        continue
                    remember(fd, key, path, digest)
    files.write_bytes(fd, "imported", b"1")
    os.fsync(fd)


def planned_paths(folder, event, content):
    return f"{folder}/{event}.md", f"{folder}/{files.log_entry_title(content)} - {event}.md"


def create(folder, event, content, guard, claim):
    legacy_path, titled_path = planned_paths(folder, event, content)
    files.check_placement(legacy_path)
    files.check_visible(legacy_path)
    data = content.encode()
    if len(data) > files.LIMIT:
        raise refuse("too_large", "File exceeds 4 MiB")
    guard(legacy_path)
    key = key_for(folder, event)
    pending = key + ".pending"
    digest = hashlib.sha256(data).hexdigest()
    with files.directory([]) as root_fd:
        try:
            os.mkdir(STORE, mode=0o700, dir_fd=root_fd)
            os.fsync(root_fd)
        except FileExistsError:
            pass
    with files.directory([STORE]) as fd:
        fcntl.flock(fd, fcntl.LOCK_EX)
        import_existing(fd)
        try:
            record = json.loads(files.read_bytes(fd, key))
        except FileNotFoundError:
            existing = files.find_log_entry(legacy_path)
            path = f"{folder}/{existing}" if existing else titled_path
            files.check_visible(path)
            state = guard(path)
            if not existing:
                claim(path, state)
            with files.parent(path, create=True) as (parent, name):
                if existing:
                    if files.snapshot(parent, name, agent=True)[0] != data:
                        raise refuse("entry_id_in_use", IN_USE)
                else:
                    try:
                        files.write_bytes(fd, pending, data, mode=0o660)
                    except FileExistsError:
                        if files.read_bytes(fd, pending) != data:
                            raise refuse("entry_id_in_use", IN_USE)
                remember(fd, key, path, digest)
        else:
            path = record["path"]
            if not isinstance(path, str) or not files.addressable(path):
                raise ValueError("Expected a vault path in the log entry record")
            files.check_visible(path)
            if record["sha256"] is None:
                raise refuse("entry_id_in_use", "This historical log ID has no verifiable original content. Inspect vault "
                             "history before retrying.")
            if record["sha256"] != digest:
                raise refuse("entry_id_in_use", IN_USE)
            guard(path)

        try:
            staged = files.read_bytes(fd, pending)
        except FileNotFoundError:
            pass
        else:
            if staged != data:
                raise refuse("entry_id_in_use", IN_USE)
            claim(path)
            with files.parent(path, create=True) as (parent, name):
                try:
                    files.move_exclusive(fd, pending, parent, name)
                except FileExistsError:
                    if files.snapshot(parent, name, agent=True)[0] != data:
                        raise refuse("entry_id_in_use", IN_USE)
                    os.unlink(pending, dir_fd=fd)
                os.fsync(parent)
                os.fsync(fd)
        try:
            with files.parent(path) as (parent, name):
                try:
                    current, revision = files.snapshot(parent, name, agent=True)
                except ValueError:
                    current = None
                if current == data:
                    return {"path": path, "revision": revision}
        except (FileNotFoundError, NotADirectoryError, IsADirectoryError):
            pass
        return {"path": path, "status": "already_recorded"}
