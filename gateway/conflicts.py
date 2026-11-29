import http.client
import json
import os
import socket
import unicodedata
from urllib.parse import urlencode

import files
import vaults


class ObserverConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(vaults.socket_path())


def request(endpoint, *, payload=None, **params):
    conn = ObserverConnection("localhost", timeout=65 if endpoint in ("/versions", "/merge", "/delete-base") else 8)
    try:
        if payload is None:
            conn.request("GET", endpoint + "?" + urlencode(params))
        else:
            conn.request("POST", endpoint, json.dumps(payload, ensure_ascii=False).encode(),
                         {"Content-Type": "application/json"})

        response = conn.getresponse()
        if response.status in (409, 413, 422):
            raise RuntimeError(response.read(512).decode())
        if response.status != 200:
            raise ValueError("Observer unavailable")
        return json.loads(response.read())
    except (OSError, http.client.HTTPException, ValueError) as error:
        raise RuntimeError("LiveSync conflict status unavailable. Retry after the mirror and CouchDB reconnect.") from error
    finally:
        conn.close()


def status(path):
    files.path_parts(path)
    try:
        result = request("/status", path=path)
    except RuntimeError:
        return {"state": "unknown"}
    if result.get("state") not in ("conflict", "no_known_conflict"):
        return {"state": "unknown"}
    return result


def guard(path):
    result = status(path)
    state = result["state"]
    if state == "conflict":
        raise ValueError("Unresolved LiveSync conflict. Resolve the competing versions before changing this path.")
    if state == "unknown":
        raise RuntimeError("LiveSync conflict status unavailable. Retry after the mirror and CouchDB reconnect.")
    return result


def folded(name):
    return unicodedata.normalize("NFD", unicodedata.normalize("NFD", name).casefold())


def check_distinct_name(path, source=None):
    parts = files.path_parts(path)
    for depth, part in enumerate(parts):
        key = folded(part)
        try:
            with files.directory(parts[:depth]) as fd, os.scandir(fd) as entries:
                clash = next((entry.name for entry in entries if entry.name != part and folded(entry.name) == key), None)
        except (FileNotFoundError, NotADirectoryError):
            return
        if clash is None:
            continue
        existing = "/".join([*parts[:depth], clash])
        if existing == source:
            raise ValueError("A rename that changes only letter case or Unicode form does not sync reliably. "
                             "Move the file to an intermediate name, wait for sync, then move it to the final name.")
        raise ValueError(f"{existing} already exists with a name that differs only by letter case or Unicode form, "
                         "and synced copies cannot keep both apart. Use that exact name or choose a different one.")
