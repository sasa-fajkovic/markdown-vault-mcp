import http.client
import json
import logging
import re
import socket
from urllib.parse import urlencode

import files
import vaults


TIMEOUTS = {"/delete": 20, "/delete-base": 65, "/merge": 65, "/versions": 65}
OPERATOR_REASONS = {"couchdb_auth", "couchdb_forbidden", "couchdb_locked", "database_missing", "decrypt_failed"}


class ObserverConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(vaults.socket_path())


class ObserverUnavailable(RuntimeError):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(
            f"LiveSync conflict status unavailable: the sync setup needs the owner's attention ({reason}). "
            "Retrying will not help until the owner fixes it." if reason in OPERATOR_REASONS else
            "LiveSync conflict status unavailable. Retry after the mirror and CouchDB reconnect.")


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
        if response.status in (409, 413, 422):
            raise RuntimeError(response.read(512).decode())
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
    raise ObserverUnavailable(reason) from error


def status(path):
    files.path_parts(path)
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
        raise ValueError("Unresolved LiveSync conflict. Resolve the competing versions before changing this path.")
    if state == "unknown":
        raise RuntimeError("LiveSync conflict status unavailable. Retry after the mirror and CouchDB reconnect.")
    return result
