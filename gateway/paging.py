import base64
import binascii
import hashlib
import json
import re

from refusals import refuse

MAX_CURSOR_CHARS = 16384
CURSOR = re.compile(r"[A-Za-z0-9_-]+")
INVALID = ("Invalid cursor. Pass the next value from the previous page unchanged, or omit cursor to start from the "
           "beginning.")
FOREIGN = ("This cursor belongs to a different call. Repeat the call that returned it with the same arguments, or omit "
           "cursor to start from the beginning.")


def digest(*values):
    return hashlib.sha256(json.dumps(values).encode()).hexdigest()[:24]


def encode(scope, **state):
    data = json.dumps({"v": 1, "scope": scope, **state}, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def position(cursor):
    if len(cursor) > MAX_CURSOR_CHARS:
        return cursor
    try:
        state = json.loads(base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)))
    except (ValueError, binascii.Error, RecursionError):
        return cursor
    if not isinstance(state, dict) or state.get("v") != 1 or "scope" not in state:
        return cursor
    return {name: value for name, value in state.items() if name not in ("v", "scope")}


def invalid():
    return refuse("invalid_argument", INVALID)


def decode(cursor, scope, **fields):
    if not cursor:
        return None
    try:
        if not (len(cursor) <= MAX_CURSOR_CHARS and CURSOR.fullmatch(cursor)):
            raise ValueError
        state = json.loads(base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)))
    except (ValueError, binascii.Error, RecursionError):
        raise invalid() from None
    if not isinstance(state, dict) or state.pop("v", None) != 1:
        raise invalid()
    if state.pop("scope", None) != scope:
        raise refuse("invalid_argument", FOREIGN)
    if set(state) != set(fields) or any(type(state[name]) is not kind for name, kind in fields.items()):
        raise invalid()
    return state


def fill(found, limit, budget, cost):
    iterator = iter(found)
    items, used = [], 0
    try:
        for item in iterator:
            size = cost(item)
            if (limit is not None and len(items) == limit) or (items and budget and used + size > budget):
                return items, True
            items.append(item)
            used += size
        return items, False
    finally:
        getattr(iterator, "close", lambda: None)()
