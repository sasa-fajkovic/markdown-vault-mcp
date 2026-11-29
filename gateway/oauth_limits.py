import asyncio
import base64
import binascii
import ipaddress
import json
import logging
import math
import os
import re
import threading
import time
from collections import OrderedDict
from functools import partial
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlencode

from joserfc.errors import JoseError
from mcp.server.auth.middleware.client_auth import AuthenticationError, ClientAuthenticator
from starlette.datastructures import Headers
from starlette.exceptions import HTTPException
from starlette.formparsers import MultiPartException
from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse


REGISTRATION_TTL_SECONDS = 30 * 24 * 60 * 60
MAX_BODY_BYTES = 16 * 1024
MAX_QUERY_BYTES = 8 * 1024
BODY_TIMEOUT_SECONDS = 10
MAX_TRACKED_BUDGETS = 4096
SHARED_CEILING_FACTOR = 4
MAX_CLIENT_ID_CHARS = 255
MAX_CODE_CHARS = 128
MAX_ADDRESS_CHARS = 45
REJECTION_LOG_SECONDS = 60
MAX_SIGN_IN_FAILURES = 5
FREE_SIGN_IN_FAILURES = 3
FREE_SHARED_SIGN_IN_FAILURES = 10
MAX_SIGN_IN_DELAY_SECONDS = 60
SIGN_IN_MEMORY_SECONDS = 15 * 60
SIGN_IN_ROUTES = {"/local-login", "/connections/login"}
UNIDENTIFIED = "unidentified"
GRANT_FIELDS = {"authorization_code": "code", "refresh_token": "refresh_token"}
MCP_PATH = "/mcp"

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

audit_log = logging.getLogger("notes.auth")
audit_handler = logging.StreamHandler()
audit_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
audit_log.addHandler(audit_handler)
audit_log.setLevel(logging.INFO)
audit_log.propagate = False
logging.getLogger("fastmcp.server.auth.middleware").setLevel(logging.WARNING)


def event_line(event, fields):
    return " ".join([f"event={event}", *(f"{name}={json.dumps(value)}" for name, value in fields.items())])


def audit(event, level=logging.INFO, **fields):
    audit_log.log(level, event_line(event, fields))


def address_header():
    header = os.getenv("OAUTH_CLIENT_IP_HEADER", "").strip()
    if header and not re.fullmatch(r"[A-Za-z0-9-]+", header):
        raise ValueError("Set OAUTH_CLIENT_IP_HEADER to the name of one HTTP header")
    return header


def client_address(headers, header):
    values = [value.strip() for value in headers.getlist(header)] if header else []
    if len(values) != 1 or len(values[0]) > MAX_ADDRESS_CHARS:
        return None
    try:
        address = ipaddress.ip_address(values[0])
    except ValueError:
        return None
    if getattr(address, "scope_id", None) is not None:
        return None
    return getattr(address, "ipv4_mapped", None) or address


def address_key(address):
    if address is None:
        return UNIDENTIFIED
    return (6, int(address) >> 64) if address.version == 6 else (4, int(address))


def remember(table, key, value):
    table[key] = value
    table.move_to_end(key)
    while len(table) > MAX_TRACKED_BUDGETS:
        table.popitem(last=False)


async def proxy_holds_grant(provider, client_id, grant_type, secret):
    if grant_type == "refresh_token":
        try:
            return provider.jwt_issuer.verify_token(secret, expected_token_use="refresh").get("client_id") == client_id
        except JoseError:
            return False
    if len(secret) > MAX_CODE_CHARS:
        return False
    client = await provider.get_client(client_id)
    code = client and await provider.load_authorization_code(client, secret)
    return bool(code) and code.client_id == client_id


def sign_in_delay(count, free):
    return min(MAX_SIGN_IN_DELAY_SECONDS, 2 ** min(count - free, MAX_SIGN_IN_DELAY_SECONDS.bit_length()))


class SignInBackoff:
    def __init__(self):
        self.devices, self.addresses, self.everyone = OrderedDict(), OrderedDict(), OrderedDict()
        self.lock = threading.Lock()

    def counters(self, device, address, by_address):
        if device:
            return [(self.devices, device, FREE_SIGN_IN_FAILURES)]
        if by_address:
            return [(self.addresses, address_key(address), FREE_SIGN_IN_FAILURES),
                    (self.everyone, None, FREE_SHARED_SIGN_IN_FAILURES)]
        return [(self.everyone, None, FREE_SIGN_IN_FAILURES)]

    def recent(self, table, key, now):
        count, last = table.get(key, (0, now))
        return (count, last) if now - last < SIGN_IN_MEMORY_SECONDS else (0, now)

    def retry_after(self, counters):
        now = time.monotonic()
        with self.lock:
            levels = [(*self.recent(table, key, now), free) for table, key, free in counters]
        return max([0, *(math.ceil(last + sign_in_delay(count, free) - now) for count, last, free in levels if count >= free)])

    def failed(self, counters):
        now = time.monotonic()
        with self.lock:
            for table, key, _ in counters:
                count, _ = self.recent(table, key, now)
                remember(table, key, (count + 1, now))

    def succeeded(self, counters):
        with self.lock:
            for table, key, _ in counters:
                if table is not self.everyone:
                    table.pop(key, None)


class OAuthLimits:
    def __init__(self, app, state_dir, cull, resource=None, hide_owner=False, provider=None):
        self.hide_owner = hide_owner
        self.resource = resource
        self.app = app
        self.state_dir = state_dir
        self.cull = cull
        self.min_free_bytes = int(os.getenv("OAUTH_MIN_FREE_BYTES", 128 * 1024 * 1024))
        self.min_free_inodes = int(os.getenv("OAUTH_MIN_FREE_INODES", 1024))
        if min(self.min_free_bytes, self.min_free_inodes) < 0:
            raise ValueError("OAuth free space thresholds must be nonnegative")
        self.address_header = address_header()
        self.holds_grant = None if provider is None else getattr(
            provider, "holds_grant", partial(proxy_holds_grant, provider))
        self.authenticator = None if provider is None else ClientAuthenticator(provider)
        self.known_device = getattr(provider, "known_device", None)
        self.shared, self.addresses, self.clients, self.devices = OrderedDict(), OrderedDict(), OrderedDict(), OrderedDict()
        self.rejections, self.logged = {}, {}

    def retry_after(self, charges):
        now = time.monotonic()
        levels = []
        for table, key, burst, refill_seconds in charges:
            tokens, last_refill = table.get(key, (burst, now))
            levels.append((table, key, min(burst, tokens + (now - last_refill) / refill_seconds), refill_seconds))
        waits = [math.ceil((1 - available) * refill_seconds) for _, _, available, refill_seconds in levels if available < 1]
        if waits:
            return max(waits)
        for table, key, available, _ in levels:
            remember(table, key, (available - 1, now))
        return 0

    def anonymous(self, path, address, burst, refill_seconds):
        if not self.address_header:
            return [(self.shared, path, burst, refill_seconds)]
        factor = 1 if path in SIGN_IN_ROUTES else SHARED_CEILING_FACTOR
        return [(self.addresses, (path, address_key(address)), burst, refill_seconds),
                (self.shared, path, burst * factor, refill_seconds / factor)]

    def device(self, scope, path, burst, refill_seconds):
        device = path in SIGN_IN_ROUTES and self.known_device and self.known_device(Request(scope).cookies)
        return [(self.devices, (path, device), burst, refill_seconds)] if device else None

    async def token_client(self, scope, form, body):
        client_id, grant_type = (form.get(name, [""])[-1] for name in ("client_id", "grant_type"))
        secret = form.get(GRANT_FIELDS.get(grant_type), [""])[-1]
        if not (self.holds_grant and client_id and secret) or len(client_id) > MAX_CLIENT_ID_CHARS:
            return None
        if not await self.holds_grant(client_id, grant_type, secret):
            return None

        async def replay():
            return {"type": "http.request", "body": body}

        request = Request(scope, replay)
        try:
            parsed = await request.form()
            fields = [parsed.get(name) for name in ("client_id", "grant_type", GRANT_FIELDS[grant_type])]
            if fields != [client_id, grant_type, secret]:
                return None
            await self.authenticator.authenticate_request(request)
        except (AuthenticationError, HTTPException, MultiPartException):
            return None
        return client_id

    def rejected_since_last_line(self, path):
        now = time.monotonic()
        self.rejections[path] = self.rejections.get(path, 0) + 1
        if path in self.logged and now - self.logged[path] < REJECTION_LOG_SECONDS:
            return None
        self.logged[path] = now
        return self.rejections.pop(path)

    async def limited(self, scope, receive, send, path, address, retry):
        rejected = self.rejected_since_last_line(path)
        if rejected:
            audit("oauth_rate_limited", logging.WARNING, route=path, address=address and str(address),
                  rejected=rejected, retry_after=retry)
        return await reject(scope, receive, send, 429, "Too many OAuth requests", retry)

    def watch_token(self, scope, send):
        async def observed(message):
            if message["type"] == "http.response.start" and message["status"] == 401:
                rejected = self.rejected_since_last_line(MCP_PATH)
                if rejected:
                    address = client_address(Headers(scope=scope), self.address_header)
                    audit("mcp_token_rejected", address=address and str(address), rejected=rejected)
            await send(message)
        return observed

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
        if path == MCP_PATH and Headers(scope=scope).get("authorization", "")[:7].lower() == "bearer ":
            return await self.app(scope, receive, self.watch_token(scope, send))
        methods, burst, refill_seconds = ROUTES.get(path, ((), 0, 0))
        if scope["method"] not in methods:
            return await self.app(scope, receive, send)

        headers = Headers(scope=scope)
        if len(scope["query_string"]) > MAX_QUERY_BYTES:
            return await reject(scope, receive, send, 414, "OAuth query is too large")
        length = headers.get("content-length")
        if length is not None:
            try:
                length = int(length)
            except ValueError:
                return await reject(scope, receive, send, 400, "Invalid content length")
            if length > MAX_BODY_BYTES:
                return await reject(scope, receive, send, 413, "OAuth body is too large")

        address = client_address(headers, self.address_header)
        if path != "/token":
            retry = self.retry_after(self.device(scope, path, burst, refill_seconds)
                                     or self.anonymous(path, address, burst, refill_seconds))
            if retry:
                return await self.limited(scope, receive, send, path, address, retry)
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
            media_type = headers.get("content-type", "").split(";", 1)[0].strip().lower()
            if media_type != "application/x-www-form-urlencoded":
                return await reject(scope, receive, send, 415, "Use application/x-www-form-urlencoded")
        form = parse_qs(bytes(body).decode("latin1"), keep_blank_values=True) if path in {"/token", "/revoke"} else {}
        if self.resource and path in {"/token", "/revoke"}:
            if "resource" in form and form["resource"] != [self.resource]:
                return await reject(scope, receive, send, 400, "invalid_target")
            authorization = headers.get("authorization", "")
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
                    form["client_id"] = [unquote(client_id)]
            if path == "/revoke" and "client_secret" not in form:
                body.extend(b"&client_secret=")
        if path == "/token":
            client = await self.token_client(scope, form, bytes(body))
            charges = [(self.clients, client, burst, refill_seconds)] if client else self.anonymous(
                path, address, burst, refill_seconds)
            retry = self.retry_after(charges)
            if retry:
                return await self.limited(scope, receive, send, path, address, retry)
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
