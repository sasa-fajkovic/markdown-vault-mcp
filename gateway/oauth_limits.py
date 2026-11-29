import asyncio
import base64
import binascii
import math
import os
import time
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlencode

from starlette.datastructures import Headers
from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse


REGISTRATION_TTL_SECONDS = 30 * 24 * 60 * 60
MAX_BODY_BYTES = 16 * 1024
MAX_QUERY_BYTES = 8 * 1024
BODY_TIMEOUT_SECONDS = 10

ROUTES = {
    "/register": ({"POST"}, 12, 300),
    "/authorize": ({"GET", "HEAD", "POST"}, 30, 5),
    "/consent": ({"GET", "HEAD", "POST"}, 30, 5),
    "/local-login": ({"GET", "POST"}, 16, 5),
    "/connections/login": ({"POST"}, 8, 10),
    "/connections/manage": ({"POST"}, 40, 2),
    "/revoke": ({"POST"}, 30, 2),
    "/token": ({"POST"}, 60, 1),
}


class OAuthLimits:
    def __init__(self, app, state_dir, cull, resource=None, hide_owner=False):
        self.hide_owner = hide_owner
        self.resource = resource
        self.app = app
        self.state_dir = state_dir
        self.cull = cull
        self.min_free_bytes = int(os.getenv("OAUTH_MIN_FREE_BYTES", 128 * 1024 * 1024))
        self.min_free_inodes = int(os.getenv("OAUTH_MIN_FREE_INODES", 1024))
        if min(self.min_free_bytes, self.min_free_inodes) < 0:
            raise ValueError("OAuth free space thresholds must be nonnegative")
        now = time.monotonic()
        self.buckets = {path: (burst, now) for path, (_, burst, _) in ROUTES.items()}

    def retry_after(self, path, burst, refill_seconds):
        tokens, last_refill = self.buckets[path]
        now = time.monotonic()
        available = min(burst, tokens + (now - last_refill) / refill_seconds)
        if available < 1:
            return math.ceil((1 - available) * refill_seconds)
        self.buckets[path] = available - 1, now
        return 0

    def has_space(self):
        if not (self.min_free_bytes or self.min_free_inodes):
            return True
        try:
            state_dir = Path(self.state_dir).resolve()
            for candidate in (state_dir, *state_dir.parents):
                try:
                    usage = os.statvfs(candidate)
                    break
                except FileNotFoundError:
                    continue
            else:
                return False
        except (OSError, RuntimeError):
            return False
        return (
            (not self.min_free_bytes or usage.f_bavail * usage.f_frsize >= self.min_free_bytes)
            and (not self.min_free_inodes or not usage.f_files or usage.f_favail >= self.min_free_inodes)
        )

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        path = scope["path"]
        if self.hide_owner and path.rstrip("/") in {"", "/local-login", "/connections/login", "/connections/manage"}:
            return await reject(scope, receive, send, 404, "Not found")
        methods, burst, refill_seconds = ROUTES.get(path, ((), 0, 0))
        if scope["method"] not in methods:
            return await self.app(scope, receive, send)

        if len(scope["query_string"]) > MAX_QUERY_BYTES:
            return await reject(scope, receive, send, 414, "OAuth query is too large")
        length = Headers(scope=scope).get("content-length")
        if length is not None:
            try:
                length = int(length)
            except ValueError:
                return await reject(scope, receive, send, 400, "Invalid content length")
            if length > MAX_BODY_BYTES:
                return await reject(scope, receive, send, 413, "OAuth body is too large")

        retry = self.retry_after(path, burst, refill_seconds)
        if retry:
            return await reject(scope, receive, send, 429, "Too many OAuth requests", retry)
        if path not in {"/token", "/connections/login", "/connections/manage"}:
            self.cull()
            if not self.has_space():
                return await reject(scope, receive, send, 503, "OAuth storage is unavailable", 60)

        body = bytearray()
        try:
            async with asyncio.timeout(BODY_TIMEOUT_SECONDS):
                async for chunk in Request(scope, receive).stream():
                    if len(body) + len(chunk) > MAX_BODY_BYTES:
                        return await reject(scope, receive, send, 413, "OAuth body is too large")
                    body.extend(chunk)
        except ClientDisconnect:
            return
        except TimeoutError:
            return await reject(scope, receive, send, 408, "OAuth body timed out")

        if self.resource and scope["method"] == "POST" and path in {
                "/token", "/revoke", "/local-login", "/connections/login", "/connections/manage"}:
            media_type = Headers(scope=scope).get("content-type", "").split(";", 1)[0].strip().lower()
            if media_type != "application/x-www-form-urlencoded":
                return await reject(scope, receive, send, 415, "Use application/x-www-form-urlencoded")
        if self.resource and path in {"/token", "/revoke"}:
            form = parse_qs(bytes(body).decode("latin1"), keep_blank_values=True)
            if "resource" in form and form["resource"] != [self.resource]:
                return await reject(scope, receive, send, 400, "invalid_target")
            authorization = Headers(scope=scope).get("authorization", "")
            if authorization.startswith("Basic "):
                if "client_secret" in form:
                    return await reject(scope, receive, send, 400, "Multiple client authentication methods")
                if "client_id" not in form:
                    try:
                        decoded = base64.b64decode(authorization[6:], validate=True).decode()
                        client_id, _ = decoded.split(":", 1)
                    except (ValueError, UnicodeDecodeError, binascii.Error):
                        return await reject(scope, receive, send, 401, "Invalid client authentication")
                    body.extend(b"&" + urlencode({"client_id": unquote(client_id)}).encode())
            if path == "/revoke" and "client_secret" not in form:
                body.extend(b"&client_secret=")
        replay = {"type": "http.request", "body": bytes(body)}

        async def receive_body():
            nonlocal replay
            if replay is None:
                return await receive()
            message, replay = replay, None
            return message

        return await self.app(scope, receive_body, send)


async def reject(scope, receive, send, status, message, retry_after=0):
    headers = {"Cache-Control": "no-store"}
    if retry_after:
        headers["Retry-After"] = str(retry_after)
    response = JSONResponse({"error": message}, status_code=status, headers=headers)
    await response(scope, receive, send)
