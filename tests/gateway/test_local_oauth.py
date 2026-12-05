import asyncio
import base64
import errno
import hashlib
import json
import logging
import os
import re
import secrets
import socket
import sqlite3
import stat
import tempfile
import threading
import time
import unicodedata
from argparse import Namespace
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from httpx2 import ASGITransport, AsyncClient

pytestmark = pytest.mark.own_process

UNVERSIONED_SCHEMA = """
    CREATE TABLE clients(id TEXT PRIMARY KEY, record TEXT NOT NULL, expires INTEGER);
    CREATE TABLE owners(id TEXT PRIMARY KEY, salt BLOB, verifier BLOB);
    CREATE TABLE pending(id TEXT PRIMARY KEY, client TEXT, params TEXT, expires INTEGER, browser TEXT);
    CREATE TABLE grants(id TEXT PRIMARY KEY, client TEXT, subject TEXT, agent TEXT, scopes TEXT, created INTEGER);
    CREATE TABLE tokens(hash TEXT PRIMARY KEY, kind TEXT, grant_id TEXT
        REFERENCES grants(id) ON DELETE CASCADE, expires INTEGER, details TEXT);
    CREATE TABLE owner_sessions(hash TEXT PRIMARY KEY, subject TEXT NOT NULL
        REFERENCES owners(id) ON DELETE CASCADE, expires INTEGER NOT NULL);
    CREATE TABLE grant_activity(grant_id TEXT PRIMARY KEY
        REFERENCES grants(id) ON DELETE CASCADE, label TEXT, last_used INTEGER);
    CREATE INDEX tokens_by_grant ON tokens(grant_id);
    CREATE INDEX clients_by_expiry ON clients(expires);
"""


class AuditLines(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())

    def events(self, event):
        return [line for line in self.lines if line.split(" ", 1)[0] == f"event={event}"]


STATE = tempfile.TemporaryDirectory()
directory = Path(STATE.name)
os.environ.update(MCP_AUTH_MODE="local", FASTMCP_HOME=str(directory), MCP_PUBLIC_URL="https://notes.invalid",
                  VAULT_OWNER="test-owner")

import policy
import server
from local_auth import SCHEMA, LocalAuth
from mcp.server.auth.provider import TokenError
from owner_portal import OwnerPortal, digest
from oauth_limits import (
    FREE_SHARED_SIGN_IN_FAILURES, FREE_SIGN_IN_FAILURES, MAX_SIGN_IN_FAILURES, OAuthLimits, ROUTES, SignInBackoff,
)

audit = AuditLines()
logging.getLogger("notes.auth").addHandler(audit)
auth = server.auth
owner = auth.private_subject or sorted(auth.subjects)[0]
credentials = {}
origin = auth.origin
app = server.mcp.http_app(stateless_http=True, middleware=server.HTTP_MIDDLEWARE)
browser = AsyncClient(transport=ASGITransport(app), base_url=origin)
if auth.owner_origin:
    from private_owner import owner_app
    private_app = owner_app(auth, server.oauth_middleware())
    owner_browser = AsyncClient(transport=ASGITransport(private_app), base_url=auth.owner_origin + auth.cookie_path,
                                headers={"Tailscale-User-Login": auth.owner_login})
else:
    private_app = app
    owner_browser = browser
first_uri, second_uri = sorted(auth.callbacks, key=auth.callbacks.get)
verifier = secrets.token_urlsafe(48)
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
password = secrets.token_urlsafe(30)
flow = SimpleNamespace()


def set_password():
    with patch("getpass.getpass", return_value=password):
        auth.manage(Namespace(action="set-password", owner=owner))


async def register(uri, method="none", **metadata):
    return await browser.post("/register", json={"redirect_uris": [uri], "application_type": "web",
                              "token_endpoint_auth_method": method, "grant_types": ["authorization_code", "refresh_token"],
                              **metadata})


def registration_time(client):
    with auth.db(write=False) as db:
        issued = json.loads(db.execute("SELECT record FROM clients WHERE id=?", (client,)).fetchone()[0])["client_id_issued_at"]
    return datetime.fromtimestamp(issued, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def identity_text(client, shown_name):
    return (f"Self-reported client name (not verified): {shown_name}<br>"
            f"Client registered: {registration_time(client)}, ")


async def connect(client, uri, action="approve", replay=False, headers=None, exchange=True, shown_name="not provided"):
    state = secrets.token_urlsafe(32)
    start = await owner_browser.get("authorize", params={
        "client_id": client, "redirect_uri": uri, "response_type": "code", "scope": "openid offline_access",
        "resource": auth.resource, "state": state, "code_challenge": challenge, "code_challenge_method": "S256"})
    assert start.is_redirect, start.text
    login = start.headers["location"]
    assert login.startswith((auth.owner_origin or origin) + auth.cookie_path + "local-login?")
    page = await owner_browser.get(login)
    assert page.status_code == 200, page.text
    assert page.headers["referrer-policy"] == "same-origin"
    assert "Path=" + auth.cookie_path in page.headers["set-cookie"]
    assert "<p>Approve only a request you started yourself just now.</p>" in page.text
    assert re.search(re.escape("<p>" + identity_text(client, shown_name)) + r"\d+ (second|minute|hour|day)s? ago</p>",
                     page.text), page.text
    csrf = re.search("name=csrf value='([^']+)'", page.text)[1]
    form = {"action": action, "csrf": csrf}
    async with AsyncClient(transport=ASGITransport(private_app), headers=owner_browser.headers, base_url=origin) as other:
        assert (await other.post(login, data=form)).status_code == 403
    assert (await owner_browser.post(login, data={**form, "action":"approve","owner":owner,"password":"incorrect"})).status_code == 403
    form.update(owner=owner, password=password)
    response = await owner_browser.post(login, data=form, headers={"Origin": auth.owner_origin or origin})
    assert response.status_code == 303, response.text
    result = parse_qs(urlsplit(response.headers["location"]).query)
    assert result["state"] == [state] and result["iss"] == [flow.issuer]
    assert (await owner_browser.post(login, data=form)).status_code == 400
    if action == "deny":
        assert result["error"] == ["access_denied"]
        return
    data = {"grant_type": "authorization_code", "client_id": client, "code": result["code"][0],
            "redirect_uri": uri, "code_verifier": verifier, "resource": auth.resource, **credentials.get(client, {})}
    if headers:
        data.pop("client_id")
    if not exchange:
        return data
    assert (await browser.post("/token", headers=headers, data={**data, "resource": "https://elsewhere.invalid/mcp"})).status_code == 400
    rejected = await browser.post("/token", headers=headers, data={**data, "code_verifier": "x"*43})
    assert rejected.status_code in (400, 401) and rejected.json()["error"] == "invalid_grant"
    response = await browser.post("/token", headers=headers, data=data)
    assert response.status_code == 200, response.text
    if replay:
        assert (await browser.post("/token", headers=headers, data=data)).json()["error"] == "invalid_grant"
    return response.json()


async def renew(client, pair):
    return await browser.post("/token", data={"grant_type": "refresh_token","client_id": client,
                              "refresh_token": pair["refresh_token"], "resource": auth.resource, **credentials.get(client, {})})


async def tools(pair, status):
    response = await browser.post("/mcp", headers={"Accept":"application/json, text/event-stream",
                                  "Authorization":"Bearer "+pair["access_token"]}, json={
                                  "jsonrpc":"2.0","id":1,"method":"tools/list","params":{}})
    assert response.status_code == status, (response.status_code,response.text[:150])
    if status == 200:
        assert '"read_file"' in response.text


async def check_portal(client, uri, other, other_uri):
    from owner_portal import digest

    browser = owner_browser

    def hidden(page, name):
        return re.search(f'name="{name}" value="([^"]+)"', page.text)[1]

    async def sign_in(browser):
        login = await browser.get("/")
        assert login.status_code == 200 and "Sign in to manage connections" in login.text
        assert login.headers["referrer-policy"] == "same-origin"
        fields = {"owner": owner, "password": password, "csrf": hidden(login, "csrf")}
        response = await browser.post("/connections/login", data=fields)
        assert response.status_code == 303, response.text
        assert all(value in response.headers.get_list("set-cookie")[0].lower()
                   for value in ["httponly", "secure", "samesite=strict"])
        return await browser.get("/")

    async def manage(action, **fields):
        return await browser.post("/connections/manage", data={"action": action, "csrf": csrf, **fields})

    pairs = [await connect(client, uri), await connect(client, uri), await connect(other, other_uri)]
    with auth.db(write=False) as db:
        ids = [auth.lookup(db, pair["access_token"], "access")["id"] for pair in pairs]
    panel = await sign_in(browser)
    csrf = hidden(panel, "csrf")
    assert panel.text.count("<article>") == 3 and panel.text.count("No request recorded yet") == 3
    assert panel.text.count("<br>Self-reported client name (not verified): not provided<br>Client registered: ") == 3
    assert identity_text(client, "not provided") in panel.text and identity_text(other, "not provided") in panel.text
    assert all(gid in panel.text for gid in ids) and "no-store" in panel.headers["cache-control"]
    await tools(pairs[2], 200)
    assert (await browser.get("/")).text.count("No request recorded yet") == 2
    fields = {"grant":ids[0], "label":"Personal & family"}
    assert (await manage("rename", **fields)).status_code == 303
    assert "Personal &amp; family" in (await browser.get("/")).text
    with auth.db() as db:
        db.execute("UPDATE grants SET subject=? WHERE id=?", ("different-owner", ids[1]))
    assert ids[1] not in (await browser.get("/")).text
    assert (await manage("review", grant=ids[1])).status_code == 404
    assert (await manage("rename", grant=ids[1], label="wrong")).status_code == 404
    assert (await manage("rename", **fields, csrf="invalid")).status_code == 403
    assert (await manage("revoke", grant=ids[0])).status_code == 409
    review = await manage("review", grant=ids[2])
    assert review.status_code == 200
    assert (await manage("revoke", grant=ids[2], confirmation=hidden(review,"confirmation"))).status_code == 303
    await tools(pairs[2],401)
    assert (await renew(other,pairs[2])).json()["error"] == "invalid_grant"
    await tools(pairs[0],200)
    review = await manage("review-all")
    replacement = await connect(other, other_uri)
    assert (await manage("revoke-all", confirmation=hidden(review,"confirmation"))).status_code == 409
    await tools(replacement,200)
    review = await manage("review-all")
    assert "all 2 connections" in review.text
    assert (await manage("revoke-all", confirmation=hidden(review,"confirmation"))).status_code == 303
    await tools(replacement,401)
    await tools(pairs[0],401)
    assert (await renew(client,pairs[0])).json()["error"] == "invalid_grant"
    assert "No active connections" in (await browser.get("/")).text
    with auth.db() as db:
        db.execute("UPDATE grants SET subject=? WHERE id=?", (owner, ids[1]))
    await tools(pairs[1],200)
    cookie = browser.cookies.get(auth.cookie_prefix + "notes-owner")
    assert (await manage("logout")).status_code == 303
    with auth.db(write=False) as db:
        assert not db.execute("SELECT 1 FROM owner_sessions WHERE hash=?", (digest(cookie),)).fetchone()
    await sign_in(browser)
    with auth.db() as db:
        db.execute("UPDATE owner_sessions SET expires=0")
    assert (await manage("review-all")).status_code == 401
    await sign_in(browser)
    set_password()
    assert "Sign in to manage connections" in (await browser.get("/")).text
    await tools(pairs[1],401)


async def check_client_identity(uri):
    unknown = "<p>Self-reported client name (not verified): not provided<br>Client registered: not provided</p>"
    blank = {chr(code) for code in (0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, *range(0x180B, 0x1810), 0x2800, 0x3164,
                                    *range(0xFE00, 0xFE10), 0xFFA0, *range(0xE0100, 0xE01F0))}

    def quoted(shown):
        return f'<code>"<bdi>{shown}</bdi>"</code>'

    async def approval_page(client, before_open=lambda: None):
        start = await owner_browser.get("authorize", params={
            "client_id": client, "redirect_uri": uri, "response_type": "code", "scope": "openid offline_access",
            "resource": auth.resource, "state": "identity", "code_challenge": challenge, "code_challenge_method": "S256"})
        before_open()
        page = await owner_browser.get(start.headers["location"])
        assert page.status_code == 200, page.text
        assert "<button name=action value=approve>Connect</button>" in page.text
        assert not [char for char in page.text if char in blank or unicodedata.category(char) in {
            "Cc", "Cf", "Cn", "Co", "Cs", "Zl", "Zp"}], ascii(page.text)
        return page

    markup = "<b>Verified by the gateway</b><script>alert(1)</script>"
    escaped_markup = "&lt;b&gt;Verified by the gateway&lt;/b&gt;&lt;script&gt;alert(1)&lt;/script&gt;"
    gateway_line = "Client registered: 2026-11-29 12:00:00 UTC, 5 seconds ago"
    filler, stroke, ellipsis = "\N{HANGUL FILLER}", "\N{COMBINING LONG STROKE OVERLAY}", "\N{HORIZONTAL ELLIPSIS}"
    named = {
        "Claude": "Claude",
        markup: escaped_markup,
        "Claude\" title='x' onclick=\"y": "Claude&#x27; title=&#x27;x&#x27; onclick=&#x27;y",
        "not provided": "not provided",
        gateway_line: gateway_line,
        "ChatGPT\r\n\nVerified by the gateway\N{LINE SEPARATOR}\tApprove": "ChatGPT Verified by the gateway Approve",
        ("Claude \N{RIGHT-TO-LEFT OVERRIDE}yfirev\N{POP DIRECTIONAL FORMATTING}\N{LEFT-TO-RIGHT ISOLATE}"
         "\N{RIGHT-TO-LEFT MARK}\N{ZERO WIDTH SPACE}\x00\x1b[0m"): "Claude yfirev [0m",
        "A" * 5000: "A" * 63 + ellipsis,
        "\N{FORKING}" * 100: "\N{NONFORKING}\N{COMBINING LONG SOLIDUS OVERLAY}" * 31 + "\N{NONFORKING}" + ellipsis,
        "Z" + (stroke + "\N{ZERO WIDTH SPACE}") * 40 + "ed": "Z" + stroke * 2 + "ed",
        "Z" + (filler + stroke) * 40 + "ed": "Z" + stroke * 2 + "ed",
        "Claude" + filler * 40 + "evil": "Claudeevil",
        ("Cl\U00002065\U000e0002aude\N{VARIATION SELECTOR-16}\N{VARIATION SELECTOR-17}\N{COMBINING GRAPHEME JOINER}"
         "\N{BRAILLE PATTERN BLANK}\N{KHMER VOWEL INHERENT AQ}\N{MONGOLIAN FREE VARIATION SELECTOR ONE}"): "Claude",
        "Cafe\N{COMBINING ACUTE ACCENT}": "Caf\N{LATIN SMALL LETTER E WITH ACUTE}",
    }
    for name, shown in named.items():
        client = (await register(uri, client_name=name)).json()["client_id"]
        page = await approval_page(client)
        assert re.search(re.escape("<p>" + identity_text(client, quoted(shown))) + r"\d+ seconds? ago</p>",
                         page.text), ascii(page.text)
        assert page.text.count("<code>") == 1 and "<b>" not in page.text and "<script" not in page.text, page.text
        assert "(not verified): not provided" not in page.text, page.text
    invisible = ("", "\N{RIGHT-TO-LEFT OVERRIDE}\n\t \N{ZERO WIDTH SPACE}", None, filler * 5, "\U000e0080" * 30,
                 "\N{BRAILLE PATTERN BLANK}" * 10,
                 "\N{HANGUL CHOSEONG FILLER}\N{HANGUL JUNGSEONG FILLER}\N{HALFWIDTH HANGUL FILLER}",
                 "".join(sorted(blank)) + "\U0000f8ff")
    for name in invisible:
        client = (await register(uri, client_name=name)).json()["client_id"]
        page = await approval_page(client)
        assert identity_text(client, "not provided") in page.text and "<code>" not in page.text, ascii(page.text)

    undated = (await register(uri, client_name="Claude")).json()["client_id"]
    with auth.db() as db:
        record = json.loads(db.execute("SELECT record FROM clients WHERE id=?", (undated,)).fetchone()[0])
        del record["client_id_issued_at"], record["client_name"]
        db.execute("UPDATE clients SET record=? WHERE id=?", (json.dumps(record), undated))
    assert unknown in (await approval_page(undated)).text

    vanished = (await register(uri, client_name="Claude")).json()["client_id"]

    def forget_client():
        with auth.db() as db:
            db.execute("DELETE FROM clients WHERE id=?", (vanished,))

    assert unknown in (await approval_page(vanished, forget_client)).text

    hostile = (await register(uri, client_name=markup)).json()["client_id"]
    auth.backoff = SignInBackoff()
    await connect(hostile, uri, shown_name=quoted(escaped_markup))
    assert (await dashboard_sign_in(owner_browser, password)).status_code == 303
    panel = await owner_browser.get("/")
    assert identity_text(hostile, quoted(escaped_markup)) in panel.text, panel.text
    assert "<b>" not in panel.text and "<script" not in panel.text
    for issued in (-10**12, 253402300800, 10**20, int(time.time()) + 3600):
        with auth.db() as db:
            record = json.loads(db.execute("SELECT record FROM clients WHERE id=?", (hostile,)).fetchone()[0])
            record["client_id_issued_at"] = issued
            db.execute("UPDATE clients SET record=? WHERE id=?", (json.dumps(record), hostile))
        line = f"{quoted(escaped_markup)}<br>Client registered: not provided</p>"
        assert line in (await approval_page(hostile)).text, issued
        panel = await owner_browser.get("/")
        assert panel.status_code == 200 and line in panel.text, (issued, panel.text)
    set_password()


def hidden(page, name):
    return re.search(f'name="{name}" value="([^"]+)"', page.text)[1]


async def check_tool_audit(pair, client, uri):
    calls = AuditLines()
    logging.getLogger("notes.audit").addHandler(calls)
    with auth.db(write=False) as db:
        grant = auth.lookup(db, pair["access_token"], "access")["id"]
    with patch.object(policy, "DATABASE_PATH", directory / "policy.sqlite"):
        response = await browser.post("/mcp", headers={"Accept": "application/json, text/event-stream",
                                                       "Authorization": "Bearer " + pair["access_token"]}, json={
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "list_files", "arguments": {"folder": "Projects"}}})
    logging.getLogger("notes.audit").removeHandler(calls)
    assert response.status_code == 200 and '"isError":true' in response.text, response.text
    assert json.dumps("[no_rule] The owner has not granted the list operation to this agent. No rule is configured "
                      "for this operation, so ask the owner to add one.") in response.text, response.text
    line, = calls.lines
    expected = (f'event=tool_call tool="list_files" operation="list" agent="{auth.callbacks[uri]}" grant="{grant}" '
                f'client="{client}" folder="Projects" decision="no_rule" outcome="denied" error="PermissionError" '
                'code="no_rule" ')
    assert line.startswith(expected) and re.fullmatch(r"elapsed_ms=\d+", line.removeprefix(expected)), line
    assert pair["access_token"] not in line and pair["refresh_token"] not in line


async def check_token_rejections():
    now = [900_000]
    probe = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    accept = {"Accept": "application/json, text/event-stream"}
    forged = {**accept, "Authorization": "Bearer notes_forged-probe"}
    start = len(audit.events("mcp_token_rejected"))
    per_request = AuditLines()
    logging.getLogger("fastmcp.server.auth.middleware").addHandler(per_request)
    with patch("oauth_limits.time", SimpleNamespace(monotonic=lambda: now[0])):
        assert (await browser.post("/mcp", headers=accept, json=probe)).status_code == 401
        assert len(audit.events("mcp_token_rejected")) == start
        for _ in range(2):
            assert (await browser.post("/mcp", headers=forged, json=probe)).status_code == 401
        first, = audit.events("mcp_token_rejected")[start:]
        assert re.fullmatch(r"event=mcp_token_rejected address=null rejected=[1-9]\d*", first), first
        now[0] += 59
        assert (await browser.post("/mcp", headers=forged, json=probe)).status_code == 401
        now[0] += 1
        assert (await browser.post("/mcp", headers=forged, json=probe)).status_code == 401
        assert audit.events("mcp_token_rejected")[start:] == [first, "event=mcp_token_rejected address=null rejected=3"]
    logging.getLogger("fastmcp.server.auth.middleware").removeHandler(per_request)
    assert per_request.lines == [], per_request.lines


def stranger(target=None, headers=None):
    return AsyncClient(transport=ASGITransport(target or private_app), base_url=owner_browser.base_url,
                       headers={**owner_browser.headers, **(headers or {})})


async def open_sign_in(client, uri, headers=None, visitor=None):
    start = await owner_browser.get("authorize", params={
        "client_id": client, "redirect_uri": uri, "response_type": "code", "scope": "openid offline_access",
        "resource": auth.resource, "state": "limits", "code_challenge": challenge, "code_challenge_method": "S256"})
    login = start.headers["location"]
    page = await (visitor or owner_browser).get(login, headers=headers)
    return login, {"action": "approve", "owner": owner, "csrf": re.search("name=csrf value='([^']+)'", page.text)[1]}


async def dashboard_sign_in(visitor, secret, headers=None):
    page = await visitor.get("/", headers=headers)
    return await visitor.post("/connections/login", headers=headers,
                              data={"owner": owner, "password": secret, "csrf": hidden(page, "csrf")})


def failed_checks():
    return len(audit.events("sign_in_failed"))


async def check_sign_in_limits(client, uri):
    now = [10_000]
    auth.backoff = SignInBackoff()
    with patch("oauth_limits.time", SimpleNamespace(monotonic=lambda: now[0])):
        async with stranger() as visitor:
            login, form = await open_sign_in(client, uri, visitor=visitor)
            for attempt in range(1, MAX_SIGN_IN_FAILURES):
                assert (await visitor.post(login, data={**form, "password": "incorrect"})).status_code == 403
                now[0] += 120
            ended = await visitor.post(login, data={**form, "password": "incorrect"})
            assert ended.status_code == 403 and "Connect again" in ended.text
            assert (await visitor.post(login, data={**form, "password": password})).status_code == 400
            with auth.db(write=False) as db:
                txn = parse_qs(urlsplit(login).query)["request"][0]
                assert not db.execute("SELECT 1 FROM pending WHERE id=?", (hashlib.sha256(txn.encode()).hexdigest(),)).fetchone()
            login, form = await open_sign_in(client, uri, visitor=visitor)
            throttled = await visitor.post(login, data={**form, "password": password})
            assert throttled.status_code == 429 and throttled.headers["retry-after"] == "4", throttled.text
            now[0] += 4
            approved = await visitor.post(login, data={**form, "password": password})
            assert approved.status_code == 303
            device = [line for line in approved.headers.get_list("set-cookie") if line.startswith(auth.device_cookie + "=")]
            assert len(device) == 1 and all(value in device[0].lower() for value in (
                "httponly", "secure", "samesite=lax", "path=" + auth.cookie_path, "max-age=31536000"))
            assert auth.known_device(visitor.cookies)

            mistyped = "password-typed-into-owner-field"
            login, form = await open_sign_in(client, uri, visitor=visitor)
            assert (await visitor.post(login, data={**form, "owner": mistyped, "password": "x"})).status_code == 403
            assert (await visitor.post(login, data={**form, "password": password})).status_code == 303

            page = await visitor.get("/")
            nonce = hidden(page, "csrf")
            wrong = {"owner": owner, "password": "incorrect", "csrf": nonce}
            for _ in range(1, MAX_SIGN_IN_FAILURES):
                failed = await visitor.post("/connections/login", data=wrong)
                assert failed.status_code == 403 and hidden(failed, "csrf") == nonce
                now[0] += 120
            retired = await visitor.post("/connections/login", data=wrong)
            assert retired.status_code == 403 and "Start again" in retired.text and 'name="csrf"' not in retired.text
            async with stranger(headers={"Cookie": f"{auth.cookie_prefix}notes-signin={nonce}"}) as replay:
                reused = await replay.post("/connections/login", data={**wrong, "password": password})
                assert reused.status_code == 403 and "Start again" in reused.text
            async with stranger(headers={"Cookie": f"{auth.cookie_prefix}notes-signin=forged"}) as forger:
                forged = await forger.post("/connections/login", data={**wrong, "password": password, "csrf": "forged"})
                assert forged.status_code == 403 and "Sign-in expired" in forged.text
            throttled = await dashboard_sign_in(visitor, password)
            assert throttled.status_code == 429 and throttled.headers["retry-after"] == "4"
            now[0] += 4
            assert (await dashboard_sign_in(visitor, password)).status_code == 303

            auth.backoff = SignInBackoff()
            with patch.object(auth, "address_header", "CF-Connecting-IP"):
                guesser, owner_address = {"CF-Connecting-IP": "203.0.113.7"}, {"CF-Connecting-IP": "2001:db8::7"}
                async with stranger() as guessing, stranger() as newcomer:
                    login, form = await open_sign_in(client, uri, guesser, guessing)
                    for _ in range(3):
                        assert (await guessing.post(login, headers=guesser, data={**form, "password": "incorrect"})).status_code == 403
                    assert (await guessing.post(login, headers=guesser, data={**form, "password": password})).status_code == 429
                    login, form = await open_sign_in(client, uri, owner_address, newcomer)
                    assert (await newcomer.post(login, headers=owner_address, data={**form, "password": password})).status_code == 303
            set_password()
            assert not auth.known_device(visitor.cookies)


async def check_known_device_under_attack():
    now = [100_000]
    auth.backoff = SignInBackoff()
    session = auth.cookie_prefix + "notes-owner"
    with patch("oauth_limits.time", SimpleNamespace(monotonic=lambda: now[0])):
        async with stranger() as known, stranger() as attacker:
            assert (await dashboard_sign_in(known, password)).status_code == 303
            known.cookies.delete(session)
            ready, newcomers, start = now[0], [], failed_checks()
            for tick in range(180):
                for _ in range(FREE_SIGN_IN_FAILURES + 2):
                    if now[0] < ready:
                        break
                    guess = await dashboard_sign_in(attacker, "incorrect")
                    ready = now[0] + int(guess.headers.get("retry-after", 0))
                async with stranger() as newcomer:
                    newcomers.append((await dashboard_sign_in(newcomer, password)).status_code)
                if tick % 30 == 29:
                    signed = await dashboard_sign_in(known, password)
                    assert signed.status_code == 303, signed.text
                    known.cookies.delete(session)
                now[0] += 10
            guesses = failed_checks() - start
    assert guesses <= 40, guesses
    assert set(newcomers) == {429}, newcomers


async def count_guesses(client, uri, header, start):
    now = [start]
    auth.backoff = SignInBackoff()
    end, ready, index, checked = now[0] + 1200, now[0], 0, failed_checks()
    with patch.object(auth, "address_header", header), patch("oauth_limits.time", SimpleNamespace(monotonic=lambda: now[0])):
        while now[0] < end and failed_checks() - checked <= 120:
            if now[0] >= ready:
                index += 1
                address = {"CF-Connecting-IP": f"2001:db8:0:ab{index % 256:02x}::1"}
                async with stranger(headers=address) as guesser:
                    if index % 2:
                        login, form = await open_sign_in(client, uri, visitor=guesser)
                        guess = await guesser.post(login, data={**form, "password": "incorrect"})
                    else:
                        guess = await dashboard_sign_in(guesser, "incorrect")
                ready = now[0] + int(guess.headers.get("retry-after", 0))
            now[0] += 1
    return failed_checks() - checked


async def check_guessing_rates(client, uri):
    shared = await count_guesses(client, uri, "", 300_000)
    by_address = await count_guesses(client, uri, "CF-Connecting-IP", 302_000)
    assert shared <= 30 and by_address <= shared + FREE_SHARED_SIGN_IN_FAILURES - FREE_SIGN_IN_FAILURES, (shared, by_address)


async def check_parallel_page_cap():
    auth.backoff = SignInBackoff()
    with patch.object(auth, "address_header", "CF-Connecting-IP"):
        async with stranger() as visitor:
            nonce = hidden(await visitor.get("/"), "csrf")
            start = failed_checks()

            async def guess(index):
                return (await visitor.post("/connections/login", headers={"CF-Connecting-IP": f"198.51.100.{index}"},
                                           data={"owner": owner, "password": "incorrect", "csrf": nonce})).status_code

            statuses = await asyncio.gather(*(guess(index) for index in range(1, 21)))
            assert set(statuses) == {403} and failed_checks() - start == MAX_SIGN_IN_FAILURES, (statuses, failed_checks() - start)


async def check_known_device_route_budget(client, uri):
    from private_owner import owner_app

    auth.backoff = SignInBackoff()
    now = [400_000]
    header = "CF-Connecting-IP"
    with (patch.dict(os.environ, OAUTH_CLIENT_IP_HEADER=header), patch.object(auth, "address_header", header),
          patch("oauth_limits.time", SimpleNamespace(monotonic=lambda: now[0]))):
        public = server.mcp.http_app(stateless_http=True, middleware=server.HTTP_MIDDLEWARE)
        owner_side = owner_app(auth, server.oauth_middleware()) if auth.owner_origin else public
        async with (stranger(owner_side) as known, stranger(owner_side) as newcomer, stranger(owner_side) as attacker):
            signed = await dashboard_sign_in(known, password, {header: "192.0.2.50"})
            assert signed.status_code == 303
            device = [line for line in signed.headers.get_list("set-cookie") if line.startswith(auth.device_cookie + "=")]
            assert len(device) == 1 and all(value in device[0].lower() for value in (
                "httponly", "secure", "samesite=lax", "path=" + auth.cookie_path, "max-age=31536000"))

            async def login_page():
                start = await known.get("authorize", params={
                    "client_id": client, "redirect_uri": uri, "response_type": "code", "scope": "openid offline_access",
                    "resource": auth.resource, "state": "route", "code_challenge": challenge, "code_challenge_method": "S256"})
                return start.headers["location"]

            junk = (await login_page()).split("?")[0] + "?request=junk"
            flood = [(await attacker.post(junk, headers={header: f"2001:db8:0:{block}::1"})).status_code
                     for block in range(1, 5) for _ in range(16)]
            assert flood.count(429) >= 48, flood
            assert (await newcomer.get(await login_page(), headers={header: "192.0.2.60"})).status_code == 429
            login = await login_page()
            sent = "; ".join(f"{cookie.name}={cookie.value}" for cookie in known.cookies.jar
                             if (cookie.get_nonstandard_attr("SameSite") or "").lower() != "strict")
            async with stranger(owner_side, {"Cookie": sent}) as navigation:
                page = await navigation.get(login, headers={header: "192.0.2.50"})
                known.cookies.update(navigation.cookies)
            assert page.status_code == 200, page.text
            csrf = re.search("name=csrf value='([^']+)'", page.text)[1]
            approved = await known.post(login, headers={header: "192.0.2.50"},
                                        data={"action": "approve", "owner": owner, "password": password, "csrf": csrf})
            assert approved.status_code == 303, approved.text


async def check_token_budgets(client, other, pair, other_pair, victim):
    previous_events = len(audit.events("oauth_rate_limited"))
    now = [50_000]
    routes = {path: (methods, 2, interval) for path, (methods, _, interval) in ROUTES.items()}
    with patch.dict(ROUTES, routes), patch("oauth_limits.time", SimpleNamespace(monotonic=lambda: now[0])):
        for _ in range(2):
            assert (await browser.post("/token", data={"grant_type": "refresh_token"})).status_code == 401
        assert (await browser.post("/token", data={"grant_type": "refresh_token"})).status_code == 429
        for forged in ("notes_forged", other_pair["refresh_token"]):
            junk = {"grant_type": "refresh_token", "client_id": client, "refresh_token": forged}
            assert (await browser.post("/token", data=junk)).status_code == 429
        for _ in range(2):
            rotated = await renew(client, pair)
            assert rotated.status_code == 200, rotated.text
            pair = rotated.json()
        assert (await renew(client, pair)).status_code == 429
        assert (await renew(other, other_pair)).status_code == 200
    limited = audit.events("oauth_rate_limited")[previous_events:]
    assert len(limited) == 1 and 'route="/token"' in limited[0] and "rejected=1" in limited[0]
    with patch.dict(ROUTES, routes), patch("oauth_limits.time", SimpleNamespace(monotonic=lambda: now[0])):
        now[0] += 600
        thief = await renew(client, victim)
        assert thief.status_code == 200, thief.text
        thief = thief.json()
        assert await auth.load_access_token(thief["access_token"])
        flood = [(await browser.post("/token", data={"grant_type": "refresh_token", "client_id": client,
                                                     "refresh_token": f"notes_junk{index}"})).status_code for index in range(4)]
        assert flood[-1] == 429, flood
        replayed = await renew(client, victim)
        assert replayed.status_code in (400, 401) and replayed.json()["error"] == "invalid_grant", replayed.text
        assert not await auth.load_access_token(thief["access_token"])
        await tools(thief, 401)


async def check_client_authentication(public, confidential, pair, code, basic, basic_pair, basic_headers):
    now = [70_000]
    routes = {path: (methods, 2, interval) for path, (methods, _, interval) in ROUTES.items()}
    wrong_basic = {"Authorization": "Basic " + base64.b64encode(f"{basic}:wrong".encode()).decode()}

    async def refresh(client, token, headers=None, **fields):
        return await browser.post("/token", headers=headers, data={
            "grant_type": "refresh_token", "client_id": client, "refresh_token": token, "resource": auth.resource, **fields})

    async def drain():
        now[0] += 10
        for _ in range(3):
            await browser.post("/token", data={"grant_type": "refresh_token"})

    with patch.dict(ROUTES, routes), patch("oauth_limits.time", SimpleNamespace(monotonic=lambda: now[0])):
        rotated = await renew(confidential, pair)
        assert rotated.status_code == 200, rotated.text
        spent, live = pair["refresh_token"], rotated.json()
        attacker, renewals = [], []
        for tick in range(120):
            attacker.append((await refresh(confidential, spent)).status_code)
            if tick % 20 == 19:
                renewed = await renew(confidential, live)
                renewals.append(renewed.status_code)
                live = renewed.json() if renewed.status_code == 200 else live
            now[0] += 0.5
        assert renewals == [200] * 6 and set(attacker) == {401, 429}, (renewals, attacker)

        await drain()
        smuggled = urlencode({"client_id": confidential, "grant_type": "refresh_token", "refresh_token": spent,
                              "resource": auth.resource}) + "&split=;client_id=" + public
        copies = [await refresh(confidential, spent), await refresh(confidential, spent, client_secret="wrong"),
                  await refresh(confidential, live["refresh_token"]),
                  await browser.post("/token", data={name: value for name, value in code.items() if name != "client_secret"}),
                  await browser.post("/token", data={**code, "client_secret": "wrong"}),
                  await refresh(basic, basic_pair["refresh_token"]),
                  await refresh(basic, basic_pair["refresh_token"], wrong_basic),
                  await browser.post("/token", content=smuggled, headers={"Content-Type": "application/x-www-form-urlencoded"})]
        assert [copy.status_code for copy in copies] == [429] * 8, [(copy.status_code, copy.text) for copy in copies]
        redeemed = await browser.post("/token", data=code)
        assert redeemed.status_code == 200, redeemed.text
        basic_live = await browser.post("/token", headers=basic_headers, data={
            "grant_type": "refresh_token", "refresh_token": basic_pair["refresh_token"], "resource": auth.resource})
        assert basic_live.status_code == 200, basic_live.text

        await drain()
        replayed = await refresh(confidential, spent, **credentials[confidential])
        assert replayed.status_code in (400, 401) and replayed.json()["error"] == "invalid_grant", replayed.text
        assert not await auth.load_access_token(live["access_token"])
        await tools(live, 401)
        replayed = await browser.post("/token", headers=basic_headers, data={
            "grant_type": "refresh_token", "refresh_token": basic_pair["refresh_token"], "resource": auth.resource})
        assert replayed.status_code in (400, 401) and replayed.json()["error"] == "invalid_grant", replayed.text
        await tools(basic_live.json(), 401)
        assert await auth.load_access_token(redeemed.json()["access_token"])


def check_reader_threads():
    with tempfile.TemporaryDirectory() as state:
        isolated = LocalAuth(origin, state, auth.subjects, auth.callbacks, auth.claim_key)
        with isolated.db() as db:
            value = isolated.new_device(db)
        cookies = {isolated.device_cookie: value}
        assert isolated.known_device(cookies) == value.split(".")[0]
        seen = [[], []]

        def look(results):
            for _ in range(20_000):
                try:
                    results.append(isolated.known_device(cookies))
                except Exception as error:
                    results.append(type(error).__name__)
            results.append(isolated.reader())

        threads = [threading.Thread(target=look, args=(results,)) for results in seen]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert len({id(seen[0][-1]), id(seen[1][-1]), id(isolated.reader())}) == 3
        outcomes = {result for results in seen for result in results[:-1]}
        assert outcomes == {value.split(".")[0]}, outcomes
        replacement = Path(state) / "replacement.sqlite"
        with closing(sqlite3.connect(isolated.path)) as source, closing(sqlite3.connect(replacement)) as target:
            source.backup(target)
            with target:
                target.execute("UPDATE signing_keys SET value=? WHERE name='device'", (secrets.token_bytes(32),))
        os.replace(replacement, isolated.path)
        assert isolated.known_device(cookies) is None


def check_schema_adoption():
    with tempfile.TemporaryDirectory() as old_state:
        with closing(sqlite3.connect(Path(old_state) / "local-oauth.sqlite")) as db, db:
            db.executescript(UNVERSIONED_SCHEMA)
            db.execute("INSERT INTO grants VALUES ('kept','fixture-client',?,'claude','openid',1)", (owner,))
            db.execute("INSERT INTO pending(id,client,params,expires) VALUES ('waiting','fixture-client','{}',?)", (2**40,))
        for _ in range(2):
            adopted = LocalAuth(origin, old_state, auth.subjects, auth.callbacks, auth.claim_key)
            with adopted.db(write=False) as db:
                assert db.execute("PRAGMA user_version").fetchone()[0] == len(SCHEMA)
                assert db.execute("SELECT subject FROM grants WHERE id='kept'").fetchone()[0] == owner
                assert db.execute("SELECT failures FROM pending WHERE id='waiting'").fetchone()[0] == 0
                assert len(db.execute("SELECT value FROM signing_keys WHERE name='device'").fetchone()[0]) == 32
        with closing(sqlite3.connect(Path(old_state) / "local-oauth.sqlite")) as db:
            db.execute(f"PRAGMA user_version={len(SCHEMA) + 1}")
        try:
            LocalAuth(origin, old_state, auth.subjects, auth.callbacks, auth.claim_key)
        except RuntimeError as error:
            assert "schema version" in str(error)
        else:
            raise AssertionError("A newer authorization database was opened")


def check_legacy_cleanup():
    LocalAuth(origin, directory, auth.subjects, auth.callbacks, auth.claim_key, legacy=SimpleNamespace()).cull()
    assert audit.events("legacy_cleanup_unavailable")
    failing = Mock(side_effect=RuntimeError("store failure"))
    try:
        LocalAuth(origin, directory, auth.subjects, auth.callbacks, auth.claim_key,
                  legacy=SimpleNamespace(_maybe_cull_expired_state=failing)).cull()
    except RuntimeError:
        failing.assert_called_once()
    else:
        raise AssertionError("A legacy cleanup failure was hidden")


def check_owner_socket():
    import private_owner

    def servers():
        return sum(thread.name == "private-owner" for thread in threading.enumerate())

    def start(path, expected):
        running = servers()
        with patch.object(private_owner, "OWNER_SOCKET", path or private_owner.OWNER_SOCKET):
            try:
                private_owner.start_owner_server(private, server.oauth_middleware())
            except expected as error:
                assert servers() == running, path
                return error
        raise AssertionError(f"The owner server started at {path}")

    def status(path, headers):
        deadline = time.monotonic() + 10
        while True:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(10)
                try:
                    client.connect(str(path))
                except ConnectionRefusedError:
                    assert time.monotonic() < deadline, "The owner socket never accepted a connection"
                    time.sleep(0.05)
                    continue
                fields = "".join(f"{name}: {value}\r\n" for name, value in headers.items())
                client.sendall(f"GET {private.cookie_path} HTTP/1.1\r\n{fields}Connection: close\r\n\r\n".encode())
                with client.makefile("rb") as reply:
                    return int(reply.readline().split()[1])

    def stale_socket(path):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stale:
            stale.bind(str(path))
        return os.lstat(path).st_ino

    with tempfile.TemporaryDirectory() as scratch:
        scratch = Path(scratch)
        settings = {"MCP_OWNER_URL": "https://owner.example.test/notes-owner",
                    "MCP_OWNER_TAILSCALE_LOGIN": "fixture@example.test", "MCP_OWNER_SUBJECT": owner}
        with patch.dict(os.environ, settings):
            private = LocalAuth(origin, scratch / "auth", auth.subjects, auth.callbacks, auth.claim_key)

        state = os.lstat("/state")
        assert stat.S_ISDIR(state.st_mode) and stat.S_IMODE(state.st_mode) == 0o700 and state.st_uid == os.getuid()
        listener = Mock(**{"bind.side_effect": OSError(errno.EROFS, "fixture read-only state")})
        sockets = Mock(AF_UNIX=socket.AF_UNIX, SOCK_STREAM=socket.SOCK_STREAM, socket=Mock(return_value=listener))
        with patch.object(private_owner, "socket", sockets):
            assert start(None, OSError).errno == errno.EROFS
        listener.bind.assert_called_once_with("/state/owner.sock")

        elsewhere = scratch / "elsewhere"
        elsewhere.mkdir()
        kept_file = elsewhere / "kept.txt"
        kept_file.write_text("kept\n")
        kept_socket = elsewhere / "kept.sock"
        kept_inode = stale_socket(kept_socket)
        missing_target = elsewhere / "missing.sock"
        occupied = scratch / "occupied"
        occupied.mkdir()
        (occupied / "file").write_text("kept\n")
        (occupied / "folder").mkdir()
        (occupied / "to-socket").symlink_to(kept_socket)
        (occupied / "to-file").symlink_to(kept_file)
        (occupied / "dangling").symlink_to(missing_target)
        (occupied / "loop").symlink_to(occupied / "loop")
        before = {path.name: (os.lstat(path).st_mode, os.lstat(path).st_ino) for path in occupied.iterdir()}
        for name in ("file", "folder", "to-socket", "to-file", "dangling", "loop"):
            assert str(start(occupied / name, ValueError)) == "Owner socket path is already in use", name
        assert {path.name: (os.lstat(path).st_mode, os.lstat(path).st_ino) for path in occupied.iterdir()} == before
        assert kept_file.read_text() == "kept\n" and (occupied / "file").read_text() == "kept\n"
        assert os.lstat(kept_socket).st_ino == kept_inode and stat.S_ISSOCK(os.lstat(kept_socket).st_mode)
        assert not os.path.lexists(missing_target) and not any((occupied / "folder").iterdir())

        missing = scratch / "missing"
        assert start(missing / "owner.sock", OSError).errno == errno.ENOENT and not os.path.lexists(missing)
        unwritable = scratch / "unwritable"
        unwritable.mkdir(mode=0o500)
        assert start(unwritable / "owner.sock", OSError).errno == errno.EACCES
        assert not any(unwritable.iterdir()) and stat.S_IMODE(unwritable.stat().st_mode) == 0o500

        home = scratch / "state"
        home.mkdir(mode=0o700)
        path = home / "owner.sock"
        stale_socket(path)
        running = servers()
        with patch.object(private_owner, "OWNER_SOCKET", path):
            private_owner.start_owner_server(private, server.oauth_middleware())
        replaced = os.lstat(path)
        assert servers() == running + 1 and stat.S_ISSOCK(replaced.st_mode)
        assert stat.S_IMODE(replaced.st_mode) == 0o660 and stat.S_IMODE(home.stat().st_mode) == 0o700
        assert sorted(home.iterdir()) == [path]
        owner_headers = {"Host": "owner.example.test", "Tailscale-User-Login": "fixture@example.test"}
        assert status(path, owner_headers) == 200
        assert status(path, {"Host": "owner.example.test"}) == 403
        assert status(path, {**owner_headers, "Tailscale-User-Login": "other-user"}) == 403


@contextmanager
def lifespan(runner):
    started, stop = asyncio.Event(), asyncio.Event()

    async def hold():
        async with app.router.lifespan_context(app):
            started.set()
            await stop.wait()

    async def start():
        task = asyncio.create_task(hold())
        ready = asyncio.create_task(started.wait())
        await asyncio.wait((task, ready), return_when=asyncio.FIRST_COMPLETED)
        if task.done():
            ready.cancel()
            task.result()
        return task

    async def finish(task):
        stop.set()
        await task

    task = runner.run(start())
    try:
        yield
    finally:
        runner.run(finish(task))


@pytest.fixture(scope="module", autouse=True)
def gateway(loop):
    yield
    loop.run(browser.aclose())
    if owner_browser is not browser:
        loop.run(owner_browser.aclose())
    STATE.cleanup()


def test_local_mode():
    assert isinstance(auth, LocalAuth) and auth.legacy is None


async def test_owner_origin():
    if not auth.owner_origin:
        pytest.skip("Runs only when MCP_OWNER_URL is set")
    for path in ("/", "/authorize", "/authorize/", auth.cookie_path + "authorize", "/local-login", "/connections/login", "/connections/manage", auth.cookie_path):
        assert (await browser.get(path)).status_code == 404
        assert (await browser.post(path, data={"owner": owner, "password": "fixture"})).status_code == 404
    for headers in ({}, {"Tailscale-User-Login": "other-user"}, {"Tailscale-User-Login": auth.owner_login, "Host": "wrong.invalid"}):
        async with AsyncClient(transport=ASGITransport(private_app), headers=headers) as outsider:
            assert (await outsider.get(auth.owner_origin + auth.cookie_path)).status_code == 403
            assert (await outsider.get(auth.owner_origin + auth.cookie_path + "authorize")).status_code == 403
    methods, _, refill = ROUTES["/authorize"]
    with patch.dict(ROUTES, {"/authorize": (methods, 1, refill)}):
        async with stranger(owner_app(auth, server.oauth_middleware())) as tester:
            assert (await tester.get("authorize")).status_code != 429
            limited = await tester.get("authorize")
            assert limited.status_code == 429 and "retry-after" in limited.headers
    forwarded = {"Host": "localhost", "X-Forwarded-Host": urlsplit(auth.owner_origin).netloc}
    assert (await owner_browser.get("", headers=forwarded)).status_code == 200
    assert (await owner_browser.get("", headers={"Host": "localhost"})).status_code == 403
    assert (await owner_browser.get("", headers={"X-Forwarded-Host": "wrong.invalid"})).status_code == 403
    assert (await browser.get(auth.cookie_path, headers={**forwarded, "Tailscale-User-Login": auth.owner_login})).status_code == 404
    with patch.dict(os.environ, MCP_OWNER_URL=origin + ":8445"):
        try:
            LocalAuth(origin, directory, auth.subjects, auth.callbacks, auth.claim_key)
        except ValueError as error:
            assert "distinct private HTTPS" in str(error)
        else:
            raise AssertionError("The public hostname was accepted for the private approval service")
    assert (await owner_browser.post("connections/login", headers={"Origin": origin}, data={})).status_code == 403
    assert (await owner_browser.get("mcp")).status_code == 404


def test_private_subject():
    if not auth.owner_origin:
        pytest.skip("Runs only when MCP_OWNER_URL is set")
    second = "second-owner"
    with tempfile.TemporaryDirectory() as home:
        shared = LocalAuth(origin, home, [owner, second], auth.callbacks, auth.claim_key)
        assert shared.private_subject == owner
        with patch("getpass.getpass", return_value=password):
            for subject in (owner, second):
                shared.manage(Namespace(action="set-password", owner=subject))
        portal = OwnerPortal(shared)
        sessions = {subject: secrets.token_urlsafe(32) for subject in (owner, second)}
        with shared.db() as db:
            for subject, token in sessions.items():
                db.execute("INSERT INTO owner_sessions VALUES (?,?,?)", (digest(token), subject, int(time.time()) + 600))
            assert shared.verify_owner(db, owner, password)
            assert not shared.verify_owner(db, second, password)
            assert portal.session_owner(db, sessions[owner]) == owner
            assert portal.session_owner(db, sessions[second]) is None


def pending_requests():
    with auth.db(write=False) as db:
        return db.execute("SELECT count(*) FROM pending").fetchone()[0]


def grant_count():
    with auth.db(write=False) as db:
        return db.execute("SELECT count(*) FROM grants").fetchone()[0]


def test_schema_adoption():
    check_schema_adoption()


def test_legacy_cleanup():
    check_legacy_cleanup()


def test_reader_threads():
    check_reader_threads()


def test_owner_socket():
    check_owner_socket()


@pytest.fixture(scope="class")
def serving(loop):
    set_password()
    with patch.object(OAuthLimits, "retry_after", return_value=0), lifespan(loop):
        yield


@pytest.mark.incremental
@pytest.mark.usefixtures("serving")
class TestServing:
    async def test_discovery(self):
        discovery = (await browser.get("/.well-known/oauth-authorization-server")).json()
        assert discovery["authorization_response_iss_parameter_supported"] is True
        assert discovery["authorization_endpoint"] == (auth.owner_origin or origin) + auth.cookie_path + "authorize"
        for field, path in (("token_endpoint", "/token"), ("registration_endpoint", "/register"), ("revocation_endpoint", "/revoke")):
            assert discovery[field] == origin + path
        issuer = discovery["issuer"]
        assert issuer.rstrip("/") == origin
        protected = (await browser.get("/.well-known/oauth-protected-resource/mcp")).json()
        assert protected["resource"] == auth.resource and protected["authorization_servers"] == [issuer]
        flow.issuer = issuer

    async def test_registration(self):
        assert (await register("https://unconfigured.invalid/callback")).status_code == 400
        client, other = [(await register(uri)).json()["client_id"] for uri in [first_uri, second_uri]]
        flow.client, flow.other = client, other

    async def test_invalid_scope(self):
        client, issuer = flow.client, flow.issuer
        rejected = await owner_browser.get("authorize", params={
            "client_id": client, "redirect_uri": first_uri, "response_type": "code", "scope": "unavailable",
            "state": "check", "code_challenge": challenge, "code_challenge_method": "S256"})
        location = urlsplit(rejected.headers["location"])
        error = parse_qs(location.query)
        assert rejected.is_redirect and location._replace(query="").geturl() == first_uri
        assert error["iss"] == [issuer] and error["error"] == ["invalid_scope"] and error["state"] == ["check"]

    async def test_confidential_client(self):
        confidential = (await register(first_uri, "client_secret_post")).json()
        credentials[confidential["client_id"]] = {"client_secret": confidential["client_secret"]}
        protected_pair = await connect(confidential["client_id"], first_uri)
        await tools(protected_pair, 200)
        flow.confidential = confidential

    async def test_basic_client(self):
        basic = (await register(first_uri, "client_secret_basic")).json()
        encoded = base64.b64encode((basic["client_id"] + ":" + basic["client_secret"]).encode()).decode()
        basic_headers = {"Authorization": "Basic " + encoded}
        basic_pair = await connect(basic["client_id"], first_uri, headers=basic_headers)
        await tools(basic_pair, 200)
        assert (await browser.post("/revoke", headers=basic_headers, data={"token": basic_pair["access_token"]})).status_code == 200
        await tools(basic_pair, 401)
        flow.basic, flow.basic_headers = basic, basic_headers

    async def test_code_replay(self):
        client = flow.client
        await tools(await connect(client, first_uri, replay=True), 401)

    async def test_denial(self):
        client = flow.client
        await connect(client, first_uri, action="deny")

    async def test_pkce_required(self):
        waiting = pending_requests()
        rejected = await owner_browser.get("authorize", params={
            "client_id": flow.client, "redirect_uri": first_uri, "response_type": "code", "scope": "openid offline_access",
            "resource": auth.resource, "state": "pkce", "code_challenge": "", "code_challenge_method": "S256"})
        location = urlsplit(rejected.headers.get("location", ""))
        error = parse_qs(location.query)
        assert rejected.is_redirect and location._replace(query="").geturl() == first_uri, rejected.text
        assert error["error"] == ["invalid_request"] and error["state"] == ["pkce"]
        assert pending_requests() == waiting

    async def test_consent_browser(self):
        login, form = await open_sign_in(flow.client, first_uri)
        async with stranger() as other:
            refused = await other.get(login)
        assert refused.status_code == 403 and refused.text == "Open the original browser session."
        signed = {**form, "password": password}
        cookie = auth.cookie_prefix + "notes-" + digest(parse_qs(urlsplit(login).query)["request"][0])[:16]
        async with stranger(headers={"Cookie": f"{cookie}={form['csrf']}x"}) as other:
            response = await other.post(login, data=signed)
        assert response.status_code == 403 and response.text == "Browser verification failed."
        for csrf in (None, "", form["csrf"] + "x"):
            fields = {name: value for name, value in signed.items() if name != "csrf"}
            if csrf is not None:
                fields["csrf"] = csrf
            response = await owner_browser.post(login, data=fields)
            assert response.status_code == 403 and response.text == "Browser verification failed.", csrf
        assert (await owner_browser.post(login, data=signed)).status_code == 303

    async def test_connection_label(self):
        login, form = await open_sign_in(flow.client, first_uri)
        grants = grant_count()
        for label in ("Work\x00laptop", "Work\nlaptop", "\N{RIGHT-TO-LEFT OVERRIDE}Work", "x" * 81):
            response = await owner_browser.post(login, data={**form, "password": password, "label": label})
            assert response.status_code == 400, ascii(label)
            assert response.text == "Use up to 80 printable characters for the label."
        assert grant_count() == grants
        response = await owner_browser.post(login, data={**form, "password": password, "label": "  Work laptop  "})
        assert response.status_code == 303, response.text
        code = parse_qs(urlsplit(response.headers["location"]).query)["code"][0]
        with auth.db(write=False) as db:
            grant = auth.lookup(db, code, "code")["id"]
            assert db.execute("SELECT label FROM grant_activity WHERE grant_id=?", (grant,)).fetchone()[0] == "Work laptop"

    async def test_code_exchange(self):
        client, other = await auth.get_client(flow.client), await auth.get_client(flow.other)
        data = await connect(client.client_id, first_uri, exchange=False)
        code = await auth.load_authorization_code(client, data["code"])
        with pytest.raises(TokenError):
            await auth.exchange_authorization_code(other, code)
        pair = (await auth.exchange_authorization_code(client, code)).model_dump()
        await tools(pair, 200)
        with pytest.raises(TokenError):
            await auth.exchange_authorization_code(client, code)
        await tools(pair, 401)

    async def test_three_grants(self):
        client, other = flow.client, flow.other
        pairs = [await connect(client, first_uri), await connect(client, first_uri),
                 await connect(other, second_uri)]
        for pair in pairs:
            await tools(pair, 200)
        flow.pairs = pairs

    async def test_tool_audit(self):
        other, pairs = flow.other, flow.pairs
        await check_tool_audit(pairs[2], other, second_uri)

    async def test_token_rejections(self):
        await check_token_rejections()

    async def test_restart_persistence(self):
        other, pairs = flow.other, flow.pairs
        reopened = LocalAuth(origin, directory, auth.subjects, auth.callbacks, auth.claim_key)
        assert await reopened.load_access_token(pairs[0]["access_token"])
        assert (await renew(other, pairs[0])).json()["error"] == "invalid_grant"
        flow.reopened = reopened

    async def test_revocation(self):
        client, pairs = flow.client, flow.pairs
        result = await browser.post("/revoke", data={"client_id":client, "token":pairs[0]["refresh_token"]})
        assert result.status_code == 200, result.text
        await tools(pairs[0],401)
        assert (await renew(client,pairs[0])).json()["error"] == "invalid_grant"
        for pair in pairs[1:]:
            await tools(pair,200)

    async def test_rotation(self):
        client, pairs, reopened = flow.client, flow.pairs, flow.reopened
        replacement = await connect(client,first_uri)
        rotated = await renew(client,replacement)
        assert rotated.status_code == 200, rotated.text
        await tools(rotated.json(),200)
        assert (await renew(client,replacement)).json()["error"] == "invalid_grant"
        await tools(rotated.json(),401)
        await tools(pairs[1],200)
        assert not await reopened.load_access_token(pairs[0]["access_token"])

    async def test_password_reset(self):
        pairs = flow.pairs
        set_password()
        for pair in pairs[1:]:
            await tools(pair,401)

    async def test_cli_revoke(self):
        other = flow.other
        new_pair = await connect(other,second_uri)
        await tools(new_pair,200)
        with auth.db() as db:
            gid = db.execute("SELECT id FROM grants").fetchone()[0]
        auth.manage(Namespace(action="revoke",value=gid))
        await tools(new_pair,401)

    async def test_portal(self):
        client, other = flow.client, flow.other
        await check_portal(client, first_uri, other, second_uri)

    async def test_client_identity(self):
        await check_client_identity(first_uri)

    async def test_sign_in_limits(self):
        client = flow.client
        await check_sign_in_limits(client, first_uri)

    async def test_known_device_under_attack(self):
        await check_known_device_under_attack()

    async def test_guessing_rates(self):
        client = flow.client
        await check_guessing_rates(client, first_uri)

    async def test_parallel_page_cap(self):
        await check_parallel_page_cap()

    async def test_budget_grants(self):
        client, other, confidential = flow.client, flow.other, flow.confidential
        basic, basic_headers = flow.basic, flow.basic_headers
        auth.backoff = SignInBackoff()
        budget_pairs = [await connect(client, first_uri), await connect(other, second_uri), await connect(client, first_uri)]
        authenticated = [client, confidential["client_id"], await connect(confidential["client_id"], first_uri),
                         await connect(confidential["client_id"], first_uri, exchange=False),
                         basic["client_id"], await connect(basic["client_id"], first_uri, headers=basic_headers), basic_headers]
        flow.budget_pairs, flow.authenticated = budget_pairs, authenticated


@pytest.mark.incremental
class TestAfterServing:
    async def test_token_budgets(self):
        await check_token_budgets(flow.client, flow.other, *flow.budget_pairs)

    async def test_client_authentication(self):
        await check_client_authentication(*flow.authenticated)

    async def test_known_device_route_budget(self):
        await check_known_device_route_budget(flow.client, first_uri)

    def test_audit_lines(self):
        joined = "\n".join(audit.lines)
        for event in ("sign_in", "sign_in_failed", "sign_in_throttled", "grant_created", "grant_revoked"):
            assert audit.events(event), event
        assert all(f'reason="{reason}"' in joined for reason in ("dashboard", "client_request", "replay", "cli", "password_reset"))
        assert 'route="/local-login"' in joined and 'route="/connections/login"' in joined
        assert f'owner="{owner}"' in joined and "owner=null" in joined
        assert 'address="203.0.113.7"' in joined and 'address="2001:db8::7"' in joined
        assert "known_device=true" in joined and "known_device=false" in joined
        assert password not in joined and "incorrect" not in joined and "notes_" not in joined and "typed-into" not in joined
