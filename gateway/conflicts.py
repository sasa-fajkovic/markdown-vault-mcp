import http.client
import json
import logging
import os
import re
import socket
import unicodedata
from urllib.parse import urlencode

import files
import paging
import vaults
from refusals import refuse


TIMEOUTS = {"/delete": 20, "/delete-base": 65, "/merge": 65, "/versions": 65}
OPERATOR_REASONS = {"couchdb_auth", "couchdb_forbidden", "couchdb_locked", "database_missing", "decrypt_failed"}
TIMEOUT_REASONS = {"couchdb_timeout", "deadline_exceeded", "observer_timeout"}
OBSERVER_REFUSALS = {409: "sync_changed", 413: "too_large", 422: "sync_refused"}


class ObserverConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(vaults.socket_path())


class ObserverUnavailable(RuntimeError):
    def __init__(self, reason, endpoint=None):
        self.reason = reason
        self.refusal_code = "sync_needs_owner" if reason in OPERATOR_REASONS else "sync_unavailable"
        super().__init__(
            f"Sync conflict status unavailable: the sync setup needs the owner's attention ({reason}). "
            "Retrying will not help until the owner fixes it." if reason in OPERATOR_REASONS else
            "Sync conflict status unavailable: listing conflicts did not finish in time. Retry later. "
            "If it keeps failing, the vault database may be too large to list, so check single paths with sync_status."
            if endpoint == "/conflicts" and reason in TIMEOUT_REASONS else
            "Sync conflict status unavailable. Retry after the mirror and CouchDB reconnect.")


class ObserverRefused(RuntimeError):
    def __init__(self, status, message, endpoint=None):
        cursor = (endpoint, status) == ("/conflicts", 422)
        self.refusal_code = "invalid_argument" if cursor else OBSERVER_REFUSALS[status]
        super().__init__(paging.INVALID if cursor else message)


def failure_reason(response):
    try:
        reason = json.loads(response.read(512)).get("reason")
    except (ValueError, AttributeError):
        reason = None
    return reason if isinstance(reason, str) and re.fullmatch("[a-z_]{1,40}", reason) else f"observer_http_{response.status}"


def request(endpoint, *, payload=None, **params):
    conn = ObserverConnection("localhost", timeout=TIMEOUTS.get(endpoint, 8))
    error = None
    try:
        if payload is None:
            conn.request("GET", endpoint + "?" + urlencode(params))
        else:
            conn.request("POST", endpoint, json.dumps(payload, ensure_ascii=False).encode(),
                         {"Content-Type": "application/json"})

        response = conn.getresponse()
        if response.status in OBSERVER_REFUSALS:
            raise ObserverRefused(response.status, response.read(512).decode(), endpoint)
        if response.status == 200:
            return json.loads(response.read())
        reason = failure_reason(response)
    except TimeoutError as caught:
        reason, error = "observer_timeout", caught
    except OSError as caught:
        reason, error = "observer_unreachable", caught
    except (http.client.HTTPException, ValueError) as caught:
        reason, error = "observer_response", caught
    finally:
        conn.close()
    logging.getLogger("notes.observer").warning(
        "observer endpoint=%s reason=%s%s", endpoint, reason, f" error={type(error).__name__}" if error else "")
    raise ObserverUnavailable(reason, endpoint) from error


def status(path):
    files.path_parts(path)
    if files.shared_root_fd.get() is not None:
        return {"state": "unknown", "reason": "shared_folder"}
    try:
        result = request("/status", path=path)
    except ObserverUnavailable as error:
        return {"state": "unknown", "reason": error.reason}
    except RuntimeError:
        return {"state": "unknown"}
    if result.get("state") not in ("conflict", "no_known_conflict"):
        return {"state": "unknown"}
    return result


def guard(path):
    result = status(path)
    state = result["state"]
    if state == "conflict":
        raise refuse("sync_conflict", "Unresolved sync conflict. Resolve the competing versions before changing "
                     "this path.")
    if state == "unknown":
        raise ObserverUnavailable(result.get("reason", "observer_response"))
    return result


def folded(name):
    return unicodedata.normalize("NFD", unicodedata.normalize("NFD", name).casefold())


def empty_folder(parts):
    try:
        with files.directory(parts) as fd:
            return not os.listdir(fd)
    except OSError:
        return False


def matching(folder, part):
    try:
        with files.directory(folder, agent=True) as fd, os.scandir(fd) as entries:
            return [folder + [entry.name] for entry in entries if folded(entry.name) == folded(part)]
    except (FileNotFoundError, NotADirectoryError):
        return []


def taken(existing):
    return refuse("name_collision", f"{existing} already exists with a name that differs only by letter case or Unicode "
                  "form, and synced copies cannot keep both apart. Use that exact name or choose a different one.")


def claim_name(path, state=None, source=None):
    parts = files.path_parts(path)
    if source is not None and source != path and folded(source) == folded(path):
        raise refuse("case_only_rename", "A rename that changes only letter case or Unicode form does not sync reliably. "
                     "Move the file to a different name or folder, wait until sync_status on the old path reports "
                     "remote_deleted, then move it to the final name.")
    origin = files.path_parts(source) if source is not None else []
    stray = []
    variants = []
    for depth, part in enumerate(parts):
        found = matching(parts[:depth], part)
        exists = parts[:depth + 1] in found
        if exists and depth == len(parts) - 1:
            return
        found += [item for variant in variants for item in matching(variant, part)]
        clashes = []
        for item in found:
            if item != parts[:depth + 1]:
                (stray if empty_folder(item) else clashes).append(item)
        variants = clashes
        if exists:
            if clashes and folded("/".join(origin[:depth + 1])) != folded("/".join(parts[:depth + 1])):
                names = " and ".join("/".join(item) for item in [parts[:depth + 1], *clashes])
                raise refuse("name_collision", f"{names} exist with names that differ only by letter case or Unicode "
                             "form, so edits from some devices will not sync. Keep only one of these names before adding "
                             "files: move each file at or inside the others to a distinct name, wait until sync_status "
                             "reports the old paths deleted, then move the files to their final place.")
            continue
        if part.endswith((".", " ")) and source != path:
            raise refuse("unsyncable_name", "Windows devices drop a trailing dot or space from file and folder names, so "
                         "this name would sync onto a different file there. Choose a name without one.")
        if clashes:
            raise taken("/".join(clashes[0]))
    if state and state.get("remote_document") and not state.get("remote_deleted"):
        raise refuse("sync_pending", "The sync server still has a live file at this name or a letter-case variant of it, "
                     "usually a rename or deletion that has not finished syncing. Retry shortly.")
    for item in stray:
        with files.directory(item[:-1], agent=True) as fd:
            try:
                os.rmdir(item[-1], dir_fd=fd)
            except FileNotFoundError:
                pass
            except OSError:
                raise taken("/".join(item)) from None
