import base64
import binascii
import ctypes
import errno
import fcntl
import hashlib
import hmac
import io
import json
import logging
import os
import re
import stat
import time
import unicodedata
import uuid
import zipfile
from contextlib import ExitStack, closing, contextmanager
from contextvars import ContextVar

import config
import ignore
import vaults
from refusals import refuse

LIMIT = 4 * 1024 * 1024
MAX_PATH_BYTES = 4088
MAX_NAME_BYTES = 255
EDIT_ARCHIVE = ".brain-mcp-edits"
EDIT_ARCHIVE_NAME = re.compile(r"[a-f0-9]{64}\.zip")
EDIT_ARCHIVE_MIN_AGE = 7 * 86400
BYTES_PER_GB = 1_000_000_000
EDIT_ARCHIVE_SCAN_SECONDS = 3600
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
shared_root = ContextVar("shared_root", default=None)
renameat2 = ctypes.CDLL(None, use_errno=True).renameat2
edit_archive_ledger = {"scope": None, "scanned": 0.0, "total": 0}
WRITE_PROBE_STEPS = {
    "open": "open",
    "lock": "lock",
    "create": "create a file in",
    "rename": "rename a file without replacing another (renameat2 RENAME_NOREPLACE) in",
    "link": "create a hard link in",
}
DESCRIPTORS_EXHAUSTED = {errno.EMFILE, errno.ENFILE}
UNSUPPORTED_ERRORS = {errno.EINVAL, errno.ENOSYS, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EXDEV, errno.EMLINK,
                      errno.ENOLCK}
EXISTS = "A file or folder already exists at the target path."
AGENT_PATH_REFUSALS = (
    (FileNotFoundError, "not_found", "Nothing exists at this path. Check the name with list_files or search."),
    (NotADirectoryError, "not_found", "A folder in this path is a file or a symbolic link."),
    (FileExistsError, "already_exists", EXISTS),
    (IsADirectoryError, "not_a_file", "This path is a folder, not a file."),
)
SYMBOLIC_LINK = "This path is a symbolic link, which the gateway does not follow."
NAME_TOO_LONG = f"Use file and folder names of at most {MAX_NAME_BYTES} bytes in UTF-8"
IRREGULAR = "Expected a regular file of at most 4 MiB"
TOO_LARGE = "File exceeds 4 MiB"
UNKNOWN_RESTORE = "No deleted file has this restore ID."
FOLDER_SETTLE_SECONDS = 60
FOLDER_PRUNE_BUDGET = 4096
FOLDER_SWEEP_BUDGET = 65536
FOLDER_IN_USE = {errno.ENOTEMPTY, errno.EEXIST}
NOT_A_FOLDER = {errno.ENOTDIR, errno.ELOOP}
folder_log = logging.getLogger("notes.folders")
reported_folders = set()
ignore_log = logging.getLogger("notes.ignore")
reported_rules = set()
HIDDEN = "The vault owner has hidden this path from agents. Tell the user instead of looking for it another way."
MISSING_FOLDER = {errno.ENOENT, errno.ENOTDIR, errno.ELOOP, errno.ENAMETOOLONG}


class FileChanged(ValueError):
    refusal_code = "stale_revision"

    def __init__(self):
        super().__init__("The file changed. Read the latest revision first.")


@contextmanager
def agent_path(active=True):
    try:
        yield
    except OSError as error:
        if not active or getattr(error, "refusal_code", None):
            raise
        for kind, code, sentence in AGENT_PATH_REFUSALS:
            if isinstance(error, kind):
                raise refuse(code, sentence, kind) from error
        if error.errno == errno.ELOOP:
            raise refuse("not_a_file", SYMBOLIC_LINK, OSError) from error
        if error.errno == errno.ENAMETOOLONG:
            raise refuse("invalid_path", NAME_TOO_LONG, OSError) from error
        raise


def move_exclusive(source_fd, source, destination_fd, destination):
    if renameat2(source_fd, os.fsencode(source), destination_fd, os.fsencode(destination), 1):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def path_bytes(path):
    return len(path.encode(errors="surrogatepass"))


def path_parts(path):
    parts = path.split("/")
    if any(not p or p.startswith(".") or "\\" in p or any(ord(c) < 32 for c in p) for p in parts):
        raise refuse("invalid_path", "Use a relative vault path with visible file and folder names")
    if path_bytes(path) > MAX_PATH_BYTES:
        raise refuse("invalid_path", f"Use a vault path of at most {MAX_PATH_BYTES} bytes in UTF-8")
    return parts


folder_key = ignore.key


def write_support_advice(step, host_folder, code):
    if code == errno.EROFS:
        return "Mount VAULT_DIR read-write"
    if code in (errno.ENOSPC, errno.EDQUOT):
        return "Free disk space and inodes on the filesystem that holds VAULT_DIR"
    if step == "open" and code == errno.ENOENT:
        return f"Mount VAULT_DIR at {vaults.root()}"
    if code in (errno.ENOTDIR, errno.ELOOP):
        return f"Replace {host_folder} with a real directory, not a symlink"
    if step in ("lock", "rename", "link") and (code in UNSUPPORTED_ERRORS or step == "link" and code == errno.EPERM):
        return ("Put VAULT_DIR on a filesystem that supports this, such as ext4, XFS or Btrfs, and on Unraid point it at "
                "the pool or disk path (/mnt/<pool>/<share>/...), not the user share path (/mnt/user/<share>/...)")
    if code in (errno.EACCES, errno.EPERM):
        return f"Make {host_folder} owned and writable by UID 16842"
    return f"Check {host_folder}"


def check_write_support():
    hidden = [name for name in (EDIT_ARCHIVE, ".brain-mcp-trash") if (vaults.root() / name).is_dir()][:1]
    folder = vaults.root().joinpath(*hidden)
    created, moved, linked = (".brain-write-" + uuid.uuid4().hex for _ in range(3))
    step = "open"
    try:
        with directory(hidden) as fd:
            present = []
            try:
                step = "lock"
                fcntl.flock(fd, fcntl.LOCK_EX)
                step = "create"
                os.close(os.open(created, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd))
                present = [created]
                step = "rename"
                move_exclusive(fd, created, fd, moved)
                present = [moved]
                step = "link"
                os.link(moved, linked, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
                present.append(linked)
            finally:
                for name in present:
                    try:
                        os.unlink(name, dir_fd=fd)
                    except FileNotFoundError:
                        pass
    except OSError as error:
        advice = write_support_advice(step, "/".join(["VAULT_DIR", *hidden]), error.errno)
        raise ValueError(f"The gateway cannot {WRITE_PROBE_STEPS[step]} {folder}: {error.strerror or error}. "
                         f"{advice}, then run `docker compose up -d gateway`.") from None


def check_placement(path):
    rejected = {folder_key(name): name for name in config.rejected_folders()}
    for folder in path_parts(path)[:-1]:
        name = rejected.get(folder_key(folder))
        if name:
            raise refuse("rejected_folder", f"Use a descriptive project or topic folder instead of a generic {name} folder.")


def changes_instructions(*paths):
    return any(part.casefold() == "agents.md" for path in paths for part in path_parts(path))


def open_root():
    shared = shared_root.get()
    return os.open(vaults.root(), DIRECTORY) if shared is None else os.dup(shared[0])


def shared_parts():
    shared = shared_root.get()
    return () if shared is None else shared[1]


@contextmanager
def shared_folder(parts):
    with directory(parts, agent=True) as fd:
        token = shared_root.set((fd, tuple(parts)))
        try:
            yield
        finally:
            shared_root.reset(token)


@contextmanager
def directory(parts, create=False, agent=False):
    fd = open_root()
    try:
        with agent_path(agent):
            for folder in parts:
                if create:
                    try:
                        os.mkdir(folder, dir_fd=fd)
                    except FileExistsError:
                        pass
                    else:
                        os.fsync(fd)
                child = os.open(folder, DIRECTORY, dir_fd=fd)
                os.close(fd)
                fd = child
        yield fd
    finally:
        os.close(fd)


@contextmanager
def parent(path, create=False):
    parts = path_parts(path)
    with directory(parts[:-1], create, agent=True) as fd:
        yield fd, parts[-1]


def addressable(name):
    try:
        path_parts(name)
        name.encode()
    except ValueError:
        return False
    return True


def unusable_rules(source, reason, line=None):
    record = (source, reason, line)
    if record not in reported_rules:
        reported_rules.add(record)
        ignore_log.warning("event=ignore_file_unusable path=%s reason=%s%s", json.dumps(source), reason,
                           f" line={line}" if line else "")


def read_rules(place, fd, named):
    if not named:
        return []
    source = "/".join([*place, named[0]])
    if len(named) > 1:
        unusable_rules(source, "several_files")
        return None
    try:
        data = snapshot(fd, named[0])[0]
    except FileNotFoundError:
        return []
    except OSError as error:
        if error.errno in DESCRIPTORS_EXHAUSTED:
            raise
        unusable_rules(source, "unreadable")
        return None
    except ValueError:
        unusable_rules(source, "unreadable")
        return None
    if len(data) > ignore.MAX_BYTES:
        unusable_rules(source, "too_large")
        return None
    try:
        rules = ignore.parse(data.decode())
    except UnicodeDecodeError:
        unusable_rules(source, "not_utf8")
        return None
    except ignore.Unsupported as error:
        unusable_rules(source, "unsupported_line", error.line)
        return None
    reported_rules.difference_update({record for record in reported_rules if record[0] == source})
    return rules


class Visibility:
    def __init__(self):
        self.base = shared_parts()
        self.rules = {}
        self.folders = {}

    def place(self, parts):
        return self.base + tuple(parts)

    def settle(self, parts, rules):
        for depth in range(len(parts) + 1):
            self.rules.setdefault(tuple(parts[:depth]), rules)
            self.folders.setdefault(tuple(parts[:depth]), {})

    def block(self, parts):
        self.rules.setdefault(self.place(parts), None)
        self.folders.setdefault(self.place(parts), {})

    def enter(self, parts, fd, entries=None):
        self.record(self.place(parts), fd, entries)

    def record(self, place, fd, entries=None):
        if place in self.rules:
            return
        if entries is None:
            with os.scandir(fd) as found:
                entries = [(entry.name, entry.is_dir(follow_symlinks=False)) for entry in found]
        entries = list(entries)
        folders = {}
        for name, folder in entries:
            if folder:
                folders.setdefault(ignore.key(name), []).append(name)
        self.folders[place] = folders
        self.rules[place] = read_rules(place, fd, [name for name, _ in entries if ignore.key(name) == ignore.NAME_KEY])

    def folders_in(self, parts):
        self.ensure(parts)
        return self.folders[self.place(parts)]

    def ensure(self, parts):
        parts = list(self.place(parts))
        if all(tuple(parts[:depth]) in self.rules for depth in range(len(parts) + 1)):
            return
        try:
            fd = os.open(vaults.root(), DIRECTORY)
        except OSError as error:
            if error.errno not in MISSING_FOLDER:
                raise
            self.settle(parts, [])
            return
        try:
            for depth in range(len(parts) + 1):
                if depth:
                    child = self.open_folder(tuple(parts[:depth - 1]), parts[depth - 1], fd)
                    if child is None:
                        self.settle(parts, [])
                        return
                    os.close(fd)
                    fd = child
                self.record(tuple(parts[:depth]), fd)
                if self.rules[tuple(parts[:depth])] is None:
                    self.settle(parts, None)
                    return
        finally:
            os.close(fd)

    def open_folder(self, place, name, fd):
        try:
            return os.open(name, DIRECTORY, dir_fd=fd)
        except OSError as error:
            if error.errno not in MISSING_FOLDER:
                raise
        variants = self.folders[place].get(ignore.key(name), [])
        if len(variants) != 1:
            return None
        try:
            return os.open(variants[0], DIRECTORY, dir_fd=fd)
        except OSError as error:
            if error.errno not in MISSING_FOLDER:
                raise
        return None

    def hidden(self, parts, folder=None):
        parts = list(parts)
        if not parts:
            return False
        full = self.place(parts)
        names = [ignore.key(part) for part in full]
        if ignore.NAME_KEY in names:
            return True
        self.ensure(parts[:-1])
        if folder is None:
            folder = names[-1] in self.folders[full[:-1]]
        return ignore.hides([(depth, self.rules[full[:depth]]) for depth in range(len(full))], names, folder)


def shows_files(parts, view):
    try:
        with directory(parts):
            pass
    except OSError as error:
        if error.errno in DESCRIPTORS_EXHAUSTED:
            raise
        return False
    return holds_file(parts, {}, view)


def hidden_path(path, view, folder=False):
    trimmed = path.removesuffix("/") if isinstance(path, str) else ""
    try:
        parts = path_parts(trimmed)
    except ValueError:
        return False
    folder = folder or path.endswith("/")
    if not view.hidden(parts, folder=True if folder else None):
        return False
    if not folder:
        folder = ignore.key(parts[-1]) in view.folders_in(parts[:-1])
    return not folder or not shows_files(parts, view)


def check_visible(*paths, folders=()):
    view = Visibility()
    if (any(hidden_path(path, view) for path in paths)
            or any(hidden_path(folder, view, folder=True) for folder in folders)):
        raise refuse("hidden", HIDDEN, PermissionError)


def holds_file(parts, known, view=None):
    start = tuple(parts)
    if start not in known:
        known[start] = finds_file(start, known, view or Visibility())
    return known[start]


def finds_file(start, known, view):
    visited, unreadable = [], []

    def skipped(error):
        if error.errno in DESCRIPTORS_EXHAUSTED:
            raise error
        unreadable.append(error)

    try:
        with directory(list(start)) as top:
            for folder, dirs, names, fd in os.fwalk(".", onerror=skipped, follow_symlinks=False, dir_fd=top):
                current = start + tuple(folder.split("/")[1:])
                view.enter(current, fd, [(name, False) for name in names] + [(name, True) for name in dirs])
                prefix = "".join(part + "/" for part in current)
                found = False
                kept = []
                for name in names:
                    if (addressable(name) and path_bytes(prefix + name) <= MAX_PATH_BYTES
                            and stat.S_ISREG(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode)
                            and not view.hidden([*current, name], folder=False)):
                        found = True
                        break
                for name in () if found else dirs:
                    if (not addressable(name) or path_bytes(prefix + name) > MAX_PATH_BYTES
                            or not stat.S_ISDIR(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode)):
                        continue
                    below = known.get(current + (name,))
                    if below:
                        found = True
                        break
                    if below is None:
                        kept.append(name)
                if found:
                    known.update((current[:depth], True) for depth in range(len(start), len(current) + 1))
                    return True
                dirs[:] = kept
                visited.append(current)
    except OSError as error:
        if error.errno in DESCRIPTORS_EXHAUSTED:
            raise
        return True
    if unreadable:
        return True
    known.update(dict.fromkeys(visited, False))
    return False


def list_folder(folder, after=None):
    parts = path_parts(folder.removesuffix("/")) if folder else []
    prefix = "/".join(parts) + "/" if parts else ""
    entries = []
    listed = []
    known = {}
    view = Visibility()
    with directory(parts, agent=True) as fd:
        with os.scandir(fd) as children:
            for child in children:
                kind = child.is_dir(follow_symlinks=False)
                listed.append((child.name, kind))
                if not addressable(child.name) or path_bytes(prefix + child.name) > MAX_PATH_BYTES:
                    continue
                if kind:
                    entries.append((prefix + child.name + "/", child.name, True))
                elif child.is_file(follow_symlinks=False):
                    entries.append((prefix + child.name, child.name, False))
        view.enter(parts, fd, listed)
    return (entry for entry, name, kind in sorted(entries)
            if (after is None or entry > after)
            and (holds_file(parts + [name], known, view) if kind else not view.hidden(parts + [name], folder=False)))


def folder_tree(folder, recursive, after=None):
    parts = path_parts(folder.removesuffix("/")) if folder else []
    cursor = after.split("/") if after is not None else None
    known = {}
    view = Visibility()

    def children(parts):
        prefix = "".join(part + "/" for part in parts)
        listed = []
        with directory(parts, agent=True) as fd:
            with os.scandir(fd) as entries:
                result = []
                for entry in entries:
                    kind = entry.is_dir(follow_symlinks=False)
                    listed.append((entry.name, kind))
                    if not addressable(entry.name) or path_bytes(prefix + entry.name) > MAX_PATH_BYTES:
                        continue
                    if kind:
                        result.append((entry.name, "folder"))
                    elif entry.is_file(follow_symlinks=False):
                        result.append((entry.name, "file"))
            view.enter(parts, fd, listed)
        return sorted(((name, kind) for name, kind in result
                       if kind == "folder" or not view.hidden(parts + [name], folder=False)), reverse=True)

    def walk():
        pending = [(parts + [name], kind) for name, kind in children(parts)]
        while pending:
            current, kind = pending.pop()
            shown = cursor is None or current > cursor
            holds_cursor = recursive and kind == "folder" and cursor is not None and cursor[:len(current)] == current
            if not shown and not holds_cursor:
                continue
            if kind == "folder" and not holds_cursor and not holds_file(current, known, view):
                continue
            path = "/".join(current)
            item = {"path": path, "type": kind}
            nested = []
            if kind == "folder":
                try:
                    if recursive:
                        nested = children(current)
                    if shown:
                        with directory(current) as fd:
                            readme = os.stat("README.md", dir_fd=fd, follow_symlinks=False)
                        if stat.S_ISREG(readme.st_mode) and not view.hidden(current + ["README.md"], folder=False):
                            item["readme_path"] = path + "/README.md"
                except FileNotFoundError:
                    pass
                except OSError:
                    item["error"] = "Could not read this folder."
            if shown:
                yield item
            pending.extend((current + [name], child_kind) for name, child_kind in nested)

    return walk()


def folder_instructions(path):
    parts = path_parts(path.removesuffix("/")) if path else []
    rules = []
    view = Visibility()
    for depth in range(len(parts) + 1):
        source = "/".join([*parts[:depth], "AGENTS.md"])
        try:
            with directory(parts[:depth], agent=True) as fd:
                view.enter(parts[:depth], fd)
                if view.hidden([*parts[:depth], "AGENTS.md"], folder=False):
                    continue
                try:
                    data, version = snapshot(fd, "AGENTS.md", agent=True)
                    rules.append({"path": source, "content": data.decode(), "revision": version})
                except FileNotFoundError:
                    continue
                except FileChanged:
                    raise
                except (OSError, ValueError):
                    rules.append({"path": source, "content": None, "revision": None,
                                  "error": "Could not read these folder instructions as a regular UTF-8 file of at most 4 MiB."})
        except FileNotFoundError:
            break
        except NotADirectoryError:
            if depth == len(parts) and not path.endswith("/"):
                break
            raise
    return rules


def oversized_rule(rule, cap):
    return {"path": rule["path"], "content": None, "revision": rule["revision"],
            "error": f"These folder instructions have {len(rule['content']):,} characters, more than the {cap:,} one "
                     "read returns. Read them in pages with read_lines on this path before acting."}


def capped_rules(rules, cap):
    if not cap:
        return rules
    return [oversized_rule(rule, cap) if rule["content"] is not None and len(rule["content"]) > cap else rule
            for rule in rules]


def rule_size(rule):
    return len(json.dumps(rule, ensure_ascii=False))


def bounded_rules(rules, cap, used):
    rules = capped_rules(rules, cap)
    if not cap:
        return rules
    kept = []
    for index in range(len(rules) - 1, -1, -1):
        rule = rules[index]
        if used + rule_size(rule) > cap and rule["content"] is not None:
            rule = {"path": rule["path"], "content": None, "revision": rule["revision"],
                    "error": "These folder instructions did not fit in this response. Read them with "
                             "get_folder_instructions for the same path before acting."}
        if used + rule_size(rule) > cap and index:
            kept.append({"path": rules[0]["path"], "content": None, "revision": None,
                         "error": f"These folder instructions and the {index:,} after them did not fit in this "
                                  "response. Read all of them with get_folder_instructions for the same path before "
                                  "acting."})
            break
        kept.append(rule)
        used += rule_size(rule)
    return kept[::-1]


def revision(info, data):
    identity = f"{info.st_dev}/{info.st_ino}/{info.st_ctime_ns}/{info.st_mtime_ns}/".encode()
    digest = hashlib.sha256(identity)
    digest.update(data)
    return "v2-" + digest.hexdigest()


def snapshot(fd, name, agent=False):
    with agent_path(agent):
        stream = reader(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd))
    with stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > LIMIT:
            if not agent:
                raise ValueError(IRREGULAR)
            if not stat.S_ISREG(info.st_mode):
                raise refuse("not_a_file", "This path is not a regular file.")
            raise refuse("too_large", TOO_LARGE)
        data = stream.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise refuse("too_large", TOO_LARGE) if agent else ValueError(TOO_LARGE)
        after = os.fstat(stream.fileno())
        if (info.st_mtime_ns, info.st_size) != (after.st_mtime_ns, after.st_size):
            raise FileChanged() if agent else ValueError("The record changed while it was read")
        return data, revision(after, data)


def reader(descriptor):
    try:
        return os.fdopen(descriptor, "rb")
    except BaseException:
        os.close(descriptor)
        raise


def read_bytes(fd, name):
    return snapshot(fd, name)[0]


def receipt_path(fd, name):
    path = json.loads(read_bytes(fd, name))
    if isinstance(path, str) and not addressable(path) and all(map(addressable, path.split("/"))):
        raise refuse("invalid_path", f"The original path of this deleted file is longer than {MAX_PATH_BYTES} bytes in "
                     "UTF-8, too long to restore")
    if not isinstance(path, str) or not addressable(path):
        raise ValueError("Expected a vault path in the trash receipt")
    return path


def utf8_text(data):
    try:
        return data.decode()
    except UnicodeDecodeError:
        raise refuse("not_utf8", "The file is not UTF-8 text. Call read_file with encoding base64 to read its "
                     "bytes.") from None


def log_entry_title(content):
    for line in content.splitlines():
        title = " ".join(re.findall(r"[^\W_]+", unicodedata.normalize("NFC", line)))
        if title:
            return title.encode()[:96].decode(errors="ignore").rstrip()
    return "Log entry"


def find_log_entry(legacy_path):
    entries = []
    try:
        with parent(legacy_path) as (fd, legacy_name), os.scandir(fd) as children:
            for child in children:
                name = child.name.casefold()
                if not name.startswith(".") and (name == legacy_name or name.endswith(" - " + legacy_name)):
                    entries.append(child.name)
    except FileNotFoundError:
        return None
    if len(entries) > 1:
        raise refuse("entry_id_in_use", "This log entry ID is already in use by multiple files.")
    return entries[0] if entries else None


def check(fd, name, expected, agent=False):
    if snapshot(fd, name, agent)[1] != expected:
        raise FileChanged()


def decoded(content, encoding):
    if encoding == "text":
        return content.encode()
    try:
        return base64.b64decode(content, validate=True)
    except binascii.Error:
        raise refuse("invalid_base64", "The content is not valid base64.", binascii.Error) from None


def save(path, content, encoding, expected=None):
    data = decoded(content, encoding)
    if len(data) > LIMIT:
        raise refuse("too_large", "File exceeds 4 MiB")
    with parent(path, create=expected is None) as (fd, name):
        if expected is not None:
            current, version = snapshot(fd, name, agent=True)
            if version != expected:
                raise FileChanged()
            if current == data:
                return {"path": path, "revision": version}
        saved = write_bytes(fd, name, data, expected, 0o660,
                            before_replace=lambda previous: archive_edit(path, expected, previous), agent=True)
        os.fsync(fd)
    return {"path": path, "revision": saved}


def archive_edit(path, expected, data):
    retention_days, max_gb = config.edit_archive_limits()
    with directory([]) as root:
        try:
            os.mkdir(EDIT_ARCHIVE, mode=0o700, dir_fd=root)
        except FileExistsError:
            pass
        else:
            os.fsync(root)
    name = hashlib.sha256((path + "\0" + expected).encode()).hexdigest() + ".zip"
    with directory([EDIT_ARCHIVE]) as fd:
        fcntl.flock(fd, fcntl.LOCK_EX)
        if refresh_edit_archive(fd, name):
            return
        payload = io.BytesIO()
        with zipfile.ZipFile(payload, "w", zipfile.ZIP_DEFLATED) as bundle:
            bundle.writestr("metadata.json", json.dumps({"path": path, "revision": expected}))
            bundle.writestr("content", data)
        size = payload.tell()
        cap = max_gb * BYTES_PER_GB
        folder = os.fstat(fd)
        scope = (folder.st_dev, folder.st_ino, retention_days, max_gb)
        ledger = edit_archive_ledger
        now = time.monotonic()
        if (ledger["scope"] != scope or now - ledger["scanned"] >= EDIT_ARCHIVE_SCAN_SECONDS
                or (cap and ledger["total"] + size > cap)):
            expired, total = scan_edit_archives(fd, retention_days)
            if cap and total + size > cap:
                raise refuse("archive_full", f"Edit recovery storage is full. Archiving this edit would take the archives that "
                                 f"MCP_EDIT_RETENTION_DAYS={retention_days} keeps past MCP_EDIT_ARCHIVE_MAX_GB={max_gb}. "
                                 "The owner can raise MCP_EDIT_ARCHIVE_MAX_GB or shorten MCP_EDIT_RETENTION_DAYS in .env and run "
                                 f"`docker compose up -d gateway`, or back up the vault's {EDIT_ARCHIVE} directory, preview removal with "
                                 "`docker compose exec -T gateway python policy.py purge-edits --older-than-days DAYS --allow-recent`, "
                                 "then rerun it with --apply.")
            for entry in expired:
                os.unlink(entry, dir_fd=fd)
            ledger.update(scope=scope, scanned=now, total=total)
        ledger["total"] += size
        write_bytes(fd, name, payload.getvalue())
        os.fsync(fd)


def refresh_edit_archive(fd, name):
    try:
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("Expected a regular edit archive")
    archive = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
    try:
        os.utime(archive, None)
        os.fsync(archive)
    finally:
        os.close(archive)
    os.fsync(fd)
    return True


def scan_edit_archives(fd, retention_days):
    entries = []
    for entry in os.listdir(fd):
        if re.fullmatch(r"\.brain-write-[a-f0-9]{32}", entry):
            os.unlink(entry, dir_fd=fd)
        elif EDIT_ARCHIVE_NAME.fullmatch(entry):
            info = os.stat(entry, dir_fd=fd, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("Expected a regular edit archive")
            entries.append((info.st_mtime_ns, entry, info.st_size))
    expired = set()
    if retention_days:
        cutoff = time.time_ns() - retention_days * 86400 * 1_000_000_000
        expired = {entry for modified, entry, _ in entries if modified < cutoff}
    return expired, sum(length for _, entry, length in entries if entry not in expired)


def purge_edits(days, apply=False, allow_recent=False):
    if type(days) is not int or days < 0 or (not allow_recent and days * 86400 < EDIT_ARCHIVE_MIN_AGE):
        raise ValueError(f"Set --older-than-days to at least {EDIT_ARCHIVE_MIN_AGE // 86400} whole days, "
                         "or to zero or more with --allow-recent")
    cutoff = time.time_ns() - days * 86400 * 1_000_000_000
    with directory([]) as root:
        try:
            fd = os.open(EDIT_ARCHIVE, DIRECTORY, dir_fd=root)
        except FileNotFoundError:
            return 0
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            expired = []
            for entry in os.listdir(fd):
                if not EDIT_ARCHIVE_NAME.fullmatch(entry):
                    continue
                info = os.stat(entry, dir_fd=fd, follow_symlinks=False)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise ValueError("Expected a regular edit archive without links")
                if info.st_mtime_ns < cutoff:
                    expired.append(entry)
            if apply and expired:
                for entry in expired:
                    os.unlink(entry, dir_fd=fd)
                os.fsync(fd)
            return len(expired)
        finally:
            os.close(fd)


def write_bytes(fd, name, data, expected=None, mode=0o600, before_replace=None, agent=False):
    temp = ".brain-write-" + uuid.uuid4().hex
    with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode, dir_fd=fd), "wb") as stream:
        try:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            if expected is None:
                with agent_path(agent):
                    move_exclusive(fd, temp, fd, name)
            else:
                if before_replace is not None:
                    previous, current = snapshot(fd, name, agent)
                    if current != expected:
                        raise FileChanged()
                    before_replace(previous)
                check(fd, name, expected, agent)
                with agent_path(agent):
                    os.replace(temp, name, src_dir_fd=fd, dst_dir_fd=fd)
            return revision(os.fstat(stream.fileno()), data)
        finally:
            try:
                os.unlink(temp, dir_fd=fd)
            except FileNotFoundError:
                pass


def sorted_children(fd):
    children, listed = [], []
    try:
        with os.scandir(fd) as entries:
            for entry in entries:
                try:
                    folder = entry.is_dir(follow_symlinks=False)
                except OSError:
                    listed.append((entry.name, False))
                    continue
                listed.append((entry.name, folder))
                if not addressable(entry.name):
                    continue
                try:
                    if folder:
                        children.append((entry.name + "/", entry.name, True))
                    elif entry.is_file(follow_symlinks=False):
                        children.append((entry.name, entry.name, False))
                except OSError:
                    continue
    except OSError as error:
        if error.errno in DESCRIPTORS_EXHAUSTED:
            raise
        return None, None
    return sorted(children), listed


def visible_children(view, parts, fd):
    listing, listed = sorted_children(fd)
    if listing is None:
        view.block(parts)
        return iter(())
    view.enter(parts, fd, listed)
    return iter([child for child in listing if child[2] or not view.hidden([*parts, child[1]], folder=False)])


def vault_files(root, after):
    view = Visibility()
    stack = [(root, "", visible_children(view, [], root))]
    try:
        while stack:
            fd, prefix, pending = stack[-1]
            child = next(pending, None)
            if child is None:
                stack.pop()
                if stack:
                    os.close(fd)
                continue
            key, name, folder = child
            path = prefix + key
            if path_bytes(path) > MAX_PATH_BYTES:
                continue
            if not folder:
                if after is None or path > after:
                    yield path, fd, name
                continue
            if after is not None and after > path and not after.startswith(path):
                continue
            try:
                opened = os.open(name, DIRECTORY, dir_fd=fd)
            except OSError as error:
                if error.errno in DESCRIPTORS_EXHAUSTED:
                    raise
                continue
            try:
                listing = visible_children(view, path.removesuffix("/").split("/"), opened)
            except BaseException:
                os.close(opened)
                raise
            stack.append((opened, path, listing))
    finally:
        for fd, _, _ in stack[1:]:
            os.close(fd)


def note_contains(fd, name, folded):
    if not name.lower().endswith(".md"):
        return False
    try:
        data = read_bytes(fd, name)
    except OSError as error:
        if error.errno in DESCRIPTORS_EXHAUSTED:
            raise
        return False
    except ValueError:
        return False
    return folded in data.decode(errors="replace").casefold()


def scan(query=None, after=None):
    folded = query.casefold() if query else None
    try:
        root = open_root()
    except OSError as error:
        if error.errno in DESCRIPTORS_EXHAUSTED:
            raise
        return
    try:
        with closing(vault_files(root, after)) as found:
            for path, fd, name in found:
                if folded is None or folded in path.casefold() or note_contains(fd, name, folded):
                    yield path
    finally:
        os.close(root)


def report_kept_folder(parts, reason):
    path = "/".join(parts)
    if (path, reason) not in reported_folders:
        reported_folders.add((path, reason))
        folder_log.warning("event=folder_prune_stopped path=%s reason=%s", json.dumps(path), reason)


def hidden_only(names):
    return bool(names) and all(name.startswith(".") for name in names)


def report_hidden_entries(parts):
    try:
        with directory(parts) as fd:
            names = os.listdir(fd)
    except OSError:
        return
    if hidden_only(names):
        report_kept_folder(parts, "hidden_entries")


def folder_stamp(info):
    return info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns


def remove_folder(parts, expected=None):
    try:
        with directory(parts[:-1]) as fd:
            before = folder_stamp(os.fstat(fd))
            if expected is not None:
                found = folder_stamp(os.stat(parts[-1], dir_fd=fd, follow_symlinks=False))
                if found[:len(expected)] != expected:
                    return None
            os.rmdir(parts[-1], dir_fd=fd)
            os.fsync(fd)
            after = folder_stamp(os.fstat(fd))
    except OSError as error:
        if error.errno in FOLDER_IN_USE:
            report_hidden_entries(parts)
        elif error.errno != errno.ENOENT and error.errno not in NOT_A_FOLDER:
            report_kept_folder(parts, errno.errorcode.get(error.errno, "unknown"))
        return None
    folder_log.info("event=folder_pruned path=%s", json.dumps("/".join(parts)))
    return before, after


def folder_identity(fd):
    return folder_stamp(os.fstat(fd))[:2]


def prune_empty_folders(parts, expected=None):
    if any(part.startswith(".") for part in parts):
        return
    budget = FOLDER_PRUNE_BUDGET
    for depth in range(len(parts), 0, -1):
        budget -= depth
        removed = budget >= 0 and remove_folder(parts[:depth], expected)
        if not removed:
            return
        expected = removed[1]


def settled_folders(settle=FOLDER_SETTLE_SECONDS):
    cutoff = time.time() - settle
    found = {"seen": set(), "settled": {}, "entries": {}, "empty": [], "hidden": []}
    with directory([]) as root:
        for folder, dirs, names, fd in os.fwalk(".", follow_symlinks=False, dir_fd=root):
            parts = folder.split("/")[1:]
            children = dirs + names
            dirs[:] = [name for name in dirs if not name.startswith(".")]
            if not parts:
                continue
            found["seen"].add("/".join(parts))
            changed = os.fstat(fd)
            if max(changed.st_mtime, changed.st_ctime) <= cutoff:
                found["settled"][tuple(parts)] = folder_stamp(changed)
                found["entries"][tuple(parts)] = len(children)
                if not children:
                    found["empty"].append(tuple(parts))
            if hidden_only(children):
                found["hidden"].append(parts)
    return found


def prune_settled_folders(found):
    reported_folders.intersection_update({record for record in reported_folders if record[0] in found["seen"]})
    for parts in found["hidden"]:
        report_kept_folder(parts, "hidden_entries")
    settled, entries = found["settled"], found["entries"]
    queued = set(found["empty"])
    budget = FOLDER_SWEEP_BUDGET
    for depth in range(max(map(len, queued), default=0), 0, -1):
        for folder in sorted(item for item in queued if len(item) == depth and item in settled):
            budget -= depth
            if budget < 0:
                return
            removed = remove_folder(list(folder), settled[folder])
            parent = folder[:-1]
            if not removed or parent not in settled:
                continue
            if removed[0] != settled[parent]:
                del settled[parent]
                continue
            settled[parent] = removed[1]
            entries[parent] -= 1
            if not entries[parent]:
                queued.add(parent)


def sweep_empty_folders(settle=FOLDER_SETTLE_SECONDS):
    prune_settled_folders(settled_folders(settle))


def move(path, destination, expected):
    with parent(path) as (source_fd, name):
        check(source_fd, name, expected, agent=True)
        with parent(destination, create=True) as (dest_fd, dest):
            with agent_path():
                move_exclusive(source_fd, name, dest_fd, dest)
            os.fsync(dest_fd)
            os.fsync(source_fd)
            _, moved = snapshot(dest_fd, dest, agent=True)
        prune_empty_folders(path_parts(path)[:-1], folder_identity(source_fd))
    return {"path": destination, "revision": moved}


def delete_ticket(trash_fd, path, expected):
    key_name = ".receipt-key"
    try:
        key = read_bytes(trash_fd, key_name)
    except FileNotFoundError:
        key = os.urandom(32)
        try:
            write_bytes(trash_fd, key_name, key)
        except FileExistsError:
            key = read_bytes(trash_fd, key_name)
    if len(key) != 32:
        raise ValueError("Invalid trash receipt key")
    return hmac.digest(key, path.encode() + b"\x00" + expected.encode(), "sha256").hex()[:32]


def refreshed_base(archive, ticket, path, base_revision, observer):
    digest = hashlib.sha256(read_bytes(archive, ticket)).hexdigest()
    base = observer("/delete-base", path=path, digest=digest, base=base_revision)
    if not base["ready"] or base.get("base") != base_revision or base["revision"] == base_revision:
        return base_revision
    name = ticket + ".base"
    write_bytes(archive, name, base["revision"].encode(), snapshot(archive, name)[1])
    os.fsync(archive)
    return base["revision"]


def trash(path, expected, observer):
    path_parts(path)
    (vaults.root() / ".brain-mcp-trash").mkdir(mode=0o700, exist_ok=True)
    with directory([".brain-mcp-trash"]) as archive, ExitStack() as held:
        fcntl.flock(archive, fcntl.LOCK_EX)
        ticket = delete_ticket(archive, path, expected)
        metadata = ticket + ".json"
        receipt = {"restore_id": ticket, "path": path}
        try:
            record = json.loads(read_bytes(archive, metadata))
        except FileNotFoundError:
            record = None
        if record is not None and record != path:
            raise ValueError("Trash receipt does not match this path")
        if record is not None:
            try:
                base_revision = read_bytes(archive, ticket + ".base").decode()
            except FileNotFoundError:
                read_bytes(archive, ticket)
                return {**receipt, "sync_status": "legacy_unverified"}
        if record is None:
            with parent(path) as (fd, name):
                data, current = snapshot(fd, name, agent=True)
                if current != expected:
                    raise FileChanged()
                digest = hashlib.sha256(data).hexdigest()
                deadline = time.monotonic() + 5
                while True:
                    base = observer("/delete-base", path=path, digest=digest)
                    if base["ready"]:
                        break
                    if time.monotonic() >= deadline:
                        raise refuse("sync_pending", "The sync server does not yet match this file. Retry after sync.")
                    time.sleep(0.1)
                check(fd, name, expected, agent=True)
                base_revision = base["revision"]
                try:
                    write_bytes(archive, ticket, data)
                except FileExistsError:
                    if read_bytes(archive, ticket) != data:
                        raise ValueError("Archived bytes differ from the current file")
                try:
                    write_bytes(archive, ticket + ".base", base_revision.encode())
                except FileExistsError:
                    write_bytes(archive, ticket + ".base", base_revision.encode(), snapshot(archive, ticket + ".base")[1])
                os.fsync(archive)
                write_bytes(archive, metadata, json.dumps(path).encode())
                os.fsync(archive)
        try:
            remote = read_bytes(archive, ticket + ".confirmed").decode()
            left = None
        except FileNotFoundError:
            try:
                with parent(path) as (fd, name):
                    changed = snapshot(fd, name, agent=True)[1] != expected
                    if changed and not observer("/status", path=path).get("remote_deleted"):
                        raise FileChanged()
                    left = os.dup(fd)
                    held.callback(os.close, left)
            except FileNotFoundError:
                left = None
            if record is not None:
                base_revision = refreshed_base(archive, ticket, path, base_revision, observer)
            remote = observer("/delete", payload={"path": path, "revision": base_revision})["remote_revision"]
            write_bytes(archive, ticket + ".confirmed", remote.encode())
            os.fsync(archive)
        deadline = time.monotonic() + 4
        while True:
            try:
                with parent(path) as (fd, name):
                    _, current = snapshot(fd, name, agent=True)
            except FileNotFoundError:
                if left is not None:
                    prune_empty_folders(path_parts(path)[:-1], folder_identity(left))
                return {**receipt, "sync_status": "confirmed", "remote_revision": remote}
            if current != expected or time.monotonic() >= deadline:
                return {**receipt, "sync_status": "remote_confirmed_check_mirror", "remote_revision": remote}
            time.sleep(0.05)


def restore_path(ticket):
    if not re.fullmatch("[a-f0-9]{32}", ticket):
        raise refuse("invalid_argument", "Invalid restore ID")
    with directory([]) as root:
        try:
            os.stat(".brain-mcp-trash", dir_fd=root, follow_symlinks=False)
        except FileNotFoundError:
            raise refuse("not_found", UNKNOWN_RESTORE, FileNotFoundError) from None
    with directory([".brain-mcp-trash"]) as fd:
        for name in (ticket + ".restored", ticket + ".json"):
            try:
                return receipt_path(fd, name)
            except FileNotFoundError:
                pass
    raise refuse("not_found", UNKNOWN_RESTORE, FileNotFoundError)


def restore(ticket, guard, expected_path, claim):
    if not re.fullmatch("[a-f0-9]{32}", ticket):
        raise refuse("invalid_argument", "Invalid restore ID")
    metadata = ticket + ".json"
    completed = ticket + ".restored"
    witness = ticket + ".restoring"
    with directory([".brain-mcp-trash"]) as fd:
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            path = receipt_path(fd, completed)
        except FileNotFoundError:
            pass
        else:
            path_parts(path)
            if expected_path is not None and expected_path != path:
                raise refuse("stale_revision", "The restore path changed. Retry the restore.")
            guard(path)
            remove_restore_markers(fd, ticket)
            return {"path": path, "status": "already_restored"}
        path = receipt_path(fd, metadata)
        if expected_path is not None and expected_path != path:
            raise refuse("stale_revision", "The restore path changed. Retry the restore.")
        try:
            read_bytes(fd, ticket + ".base")
        except FileNotFoundError:
            deletion = None
        else:
            try:
                deletion = read_bytes(fd, ticket + ".confirmed").decode()
            except FileNotFoundError:
                raise refuse("delete_unconfirmed", "Deletion has not been confirmed. Retry the original delete first.") from None
        path_parts(path)
        state = guard(path)
        try:
            stored = os.stat(ticket, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            try:
                original = os.stat(witness, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                raise refuse("restore_unavailable", "Archived bytes are unavailable. Check vault history or a backup.") from None
            uncertain = "Restore was interrupted. Check the original path and vault history."
            try:
                with parent(path) as (dest_fd, name):
                    current = os.stat(name, dir_fd=dest_fd, follow_symlinks=False)
                    if not stat.S_ISREG(original.st_mode) or not os.path.samestat(original, current):
                        raise refuse("restore_unavailable", uncertain)
                    os.fsync(dest_fd)
            except (FileNotFoundError, NotADirectoryError):
                raise refuse("restore_unavailable", uncertain) from None
            status = "already_restored"
        else:
            if not stat.S_ISREG(stored.st_mode):
                raise ValueError("Expected a regular file in the trash")
            claim(path)
            with parent(path, create=True) as (dest_fd, name):
                try:
                    os.stat(name, dir_fd=dest_fd, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    raise refuse("already_exists", EXISTS, FileExistsError)
                if deletion and not state.get("remote_deleted"):
                    raise refuse("sync_changed", "The remote path changed after deletion. Inspect its current version "
                                 "before restoring.")
                try:
                    os.link(ticket, witness, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
                except FileExistsError:
                    if not os.path.samestat(stored, os.stat(witness, dir_fd=fd, follow_symlinks=False)):
                        raise ValueError("Restore witness does not match the deleted file")
                os.fsync(fd)
                os.utime(ticket, dir_fd=fd, follow_symlinks=False)
                try:
                    move_exclusive(fd, ticket, dest_fd, name)
                except FileExistsError:
                    raise refuse("already_exists", EXISTS, FileExistsError) from None
                os.fsync(dest_fd)
            status = "restored"
        os.fsync(fd)
        move_exclusive(fd, metadata, fd, completed)
        os.fsync(fd)
        remove_restore_markers(fd, ticket)
        return {"path": path, "status": status}


def remove_restore_markers(fd, ticket):
    for suffix in (".restoring", ".base", ".confirmed"):
        try:
            os.unlink(ticket + suffix, dir_fd=fd)
        except FileNotFoundError:
            pass
    os.fsync(fd)


def purge_trash(days, apply=False):
    if days < 1:
        raise ValueError("Trash retention must be at least one day")
    cutoff = time.time() - days * 86400
    try:
        with directory([".brain-mcp-trash"]) as fd:
            fcntl.flock(fd, fcntl.LOCK_EX)
            names = set(os.listdir(fd))
            expired = []
            for name in sorted(names):
                if not re.fullmatch(r"[a-f0-9]{32}\.confirmed", name):
                    continue
                ticket = name.removesuffix(".confirmed")
                required = (ticket, ticket + ".base", ticket + ".json", name)
                if not names.issuperset(required) or ticket + ".restoring" in names:
                    continue
                records = [os.stat(entry, dir_fd=fd, follow_symlinks=False) for entry in required]
                if all(stat.S_ISREG(info.st_mode) for info in records) and records[-1].st_mtime < cutoff:
                    expired.append(ticket)
            if apply:
                for ticket in expired:
                    os.unlink(ticket, dir_fd=fd)
                os.fsync(fd)
            return len(expired)
    except FileNotFoundError:
        if (vaults.root() / ".brain-mcp-trash").exists():
            raise
        return 0
