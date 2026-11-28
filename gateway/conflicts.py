import http.client
import json
import socket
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
