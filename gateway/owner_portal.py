import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
import unicodedata
from collections import OrderedDict
from datetime import datetime, timezone
from html import escape

from starlette.concurrency import run_in_threadpool
from starlette.responses import HTMLResponse, RedirectResponse
from starlette.routing import Route

from oauth_limits import MAX_SIGN_IN_FAILURES, audit, remember


SESSION_SECONDS = 1800
STYLE = """
:root {color-scheme: light dark; font: 16px/1.5 system-ui,sans-serif}
body {max-width: 48rem; margin: 0 auto; padding: 2rem 1rem}
header, .actions, .label {display:flex; flex-wrap:wrap; align-items:center; gap:.75rem}
header {justify-content:space-between}
article {border-top:1px solid GrayText; padding:1rem 0}
h1,h2,p {margin:.45rem 0} h2 {font-size:1.18rem; overflow-wrap:anywhere}
input,button {font:inherit; padding:.4rem .65rem; max-width:100%; box-sizing:border-box}
button {cursor:pointer} .signin label {display:block; margin:.7rem 0}
small {color:GrayText} .critical {margin-top:1.5rem}
"""
STYLE_HASH = base64.b64encode(hashlib.sha256(STYLE.encode()).digest()).decode()
HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
           "Content-Security-Policy": "default-src 'none'; form-action 'self'; frame-ancestors 'none'",
           "X-Content-Type-Options": "nosniff"}
MAX_CLIENT_NAME_CHARS = 64
MAX_STACKED_MARKS = 2
CLOCK_SKEW_SECONDS = 60
NOT_PROVIDED = "not provided"
DROPPED_CATEGORIES = {"Cf", "Cn", "Co", "Cs"}
BLANK_CHARACTERS = frozenset(map(chr, (
    0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, *range(0x180B, 0x1810), 0x2800, 0x3164, *range(0xFE00, 0xFE10), 0xFFA0,
    *range(0xE0100, 0xE01F0))))
AGE_UNITS = (("day", 86400), ("hour", 3600), ("minute", 60), ("second", 1))


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def page(title, body, status=200):
    headers = {**HEADERS, "Referrer-Policy": "same-origin", "Content-Security-Policy": HEADERS["Content-Security-Policy"] +
               f"; base-uri 'none'; style-src 'sha256-{STYLE_HASH}'"}
    return HTMLResponse(f'<!doctype html><html lang="en"><meta charset="utf-8">'
                        f'<meta name="viewport" content="width=device-width, initial-scale=1">'
                        f'<title>{title} · Notes &amp; Docs</title><style>{STYLE}</style>'
                        f'<main>{body}</main></html>', status, headers)


def csrf_input(token):
    return f'<input type="hidden" name="csrf" value="{escape(token)}">'


def valid_csrf(expected, supplied):
    return bool(expected) and hmac.compare_digest(digest(expected), digest(str(supplied)))


def timestamp(value):
    return datetime.fromtimestamp(value, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def age(seconds):
    unit, size = next((unit, size) for unit, size in AGE_UNITS if seconds >= size or size == 1)
    count = seconds // size
    return f"{count} {unit}{'' if count == 1 else 's'} ago"


def plain_client_name(value):
    if not isinstance(value, str):
        return ""
    kept, stacked = [], 0
    for char in unicodedata.normalize("NFC", value):
        category = unicodedata.category(char)
        if category in DROPPED_CATEGORIES or char in BLANK_CHARACTERS:
            continue
        stacked = stacked + 1 if category in {"Mn", "Me"} else 0
        if stacked <= MAX_STACKED_MARKS:
            kept.append(" " if category in {"Cc", "Zl", "Zp"} else char)
    name = " ".join("".join(kept).split()).replace('"', "'")
    if len(name) > MAX_CLIENT_NAME_CHARS:
        return name[:MAX_CLIENT_NAME_CHARS - 1].rstrip() + "…"
    return name


def registered(issued, now):
    if type(issued) is not int or not 0 <= issued <= now + CLOCK_SKEW_SECONDS:
        return NOT_PROVIDED
    return f"{timestamp(issued)}, {age(max(0, now - issued))}"


def client_identity(record, now):
    details = json.loads(record) if record else {}
    name = plain_client_name(details.get("client_name"))
    shown = f'<code>"<bdi>{escape(name)}</bdi>"</code>' if name else NOT_PROVIDED
    return (f"Self-reported client name (not verified): {shown}<br>"
            f"Client registered: {registered(details.get('client_id_issued_at'), now)}")


class OwnerPortal:
    def __init__(self, auth):
        self.auth = auth
        self.home_path = auth.cookie_path
        self.session = auth.cookie_prefix + "notes-owner"
        self.login_cookie = auth.cookie_prefix + "notes-signin"
        self.nonce_key = secrets.token_bytes(32)
        self.failed_sign_ins = OrderedDict()
        self.lock = threading.Lock()

    def session_cookie(self, response, name, value, seconds):
        response.set_cookie(name, value, max_age=seconds, path=self.home_path, secure=True, httponly=True, samesite="strict")

    def redirect_home(self):
        return RedirectResponse(self.home_path, status_code=303, headers=HEADERS)

    def routes(self):
        return [Route("/", self.home, methods=["GET"]),
                Route("/connections/login", self.submit, methods=["POST"]),
                Route("/connections/manage", self.submit, methods=["POST"])]

    def session_owner(self, db, token):
        if token:
            row = db.execute("SELECT subject FROM owner_sessions WHERE hash=? AND expires>?",
                             (digest(token), int(time.time()))).fetchone()
            if row and row[0] in self.auth.subjects and (not self.auth.private_subject or row[0] == self.auth.private_subject):
                return row[0]
        return None

    def nonce_signature(self, value):
        return hmac.digest(self.nonce_key, value.encode(), "sha256").hex()

    def issued_nonce(self, nonce):
        value, _, signature = nonce.partition(".")
        return hmac.compare_digest(signature.encode(), self.nonce_signature(value).encode())

    def sign_in_page(self, status=200, message="", nonce=None, retry_after=0):
        if not nonce:
            value = secrets.token_urlsafe(32)
            nonce = value + "." + self.nonce_signature(value)
        body = ('<h1>Sign in to manage connections</h1>' + message +
                f'<form class="signin" method="post" action="{self.home_path}connections/login">' + csrf_input(nonce) +
                '<label>Owner <input name="owner" autocomplete="username" required></label>'
                '<label>Password <input type="password" name="password" autocomplete="current-password" required></label>'
                '<button>Sign in</button></form>')
        response = page("Sign in", body, status)
        if retry_after:
            response.headers["Retry-After"] = str(retry_after)
        self.session_cookie(response, self.login_cookie, nonce, 600)
        return response

    def sign_in_failures(self, nonce, added=0):
        key = digest(nonce)
        with self.lock:
            count = self.failed_sign_ins.get(key, 0) + added
            if added:
                remember(self.failed_sign_ins, key, count)
        return count

    def sign_in_retired(self):
        response = page("Sign-in failed", f'<p>Sign-in failed too many times. <a href="{self.home_path}">Start again</a></p>', 403)
        self.session_cookie(response, self.login_cookie, "", 0)
        return response

    def grants(self, db, owner):
        return db.execute("""SELECT g.id,g.agent,g.created,a.label,a.last_used,c.record FROM grants g
            LEFT JOIN grant_activity a ON a.grant_id=g.id LEFT JOIN clients c ON c.id=g.client WHERE subject=? AND EXISTS
            (SELECT 1 FROM tokens t WHERE t.grant_id=g.id AND t.kind IN ('access','refresh','code') AND t.expires>?)
            ORDER BY g.created DESC,g.id""", (owner, int(time.time()))).fetchall()

    def dashboard(self, owner, csrf, rows):
        hidden = csrf_input(csrf)
        form = f'<form method="post" action="{self.home_path}connections/manage">' + hidden
        body = ['<header><h1>Connections</h1>', form,
                '<button name="action" value="logout">Sign out</button></form></header>',
                f'<p>Signed in as <strong>{escape(owner)}</strong></p>']
        if self.auth.legacy:
            body.append('<p>This page manages connections issued by the local gateway. Manage legacy grants separately.</p>')
        now = int(time.time())
        for row in rows:
            agent = {"chatgpt": "ChatGPT", "claude": "Claude"}.get(row["agent"], row["agent"])
            agent = escape(agent)
            label = escape(row["label"] or "")
            gid = escape(row["id"])
            last = timestamp(row["last_used"]) if row["last_used"] is not None else "No request recorded yet"
            body.extend([f'<article><h2>{label or agent}</h2><small>{agent} · {gid[:8]}</small>',
                         f'<p>Approved {timestamp(row["created"])}<br>Last MCP request: {last}<br>'
                         f'{client_identity(row["record"], now)}</p>',
                         form, f'<input name="grant" type="hidden" value="{gid}"><div class="actions">',
                         f'<label class="label">Label <input name="label" value="{label}" maxlength="80"></label>',
                         '<button name="action" value="rename">Save label</button>',
                         '<button name="action" value="review">Revoke…</button></div></form></article>'])
        if rows:
            body.extend([form, '<button class="critical" name="action" value="review-all">Revoke all connections…</button></form>'])
        else:
            body.append('<p>No active connections.</p>')
        return page("Connections", "".join(body))

    async def home(self, request):
        return await run_in_threadpool(self.view, request)

    def view(self, request):
        token = request.cookies.get(self.session, "")
        with self.auth.db(write=False) as db:
            owner = self.session_owner(db, token)
            if owner:
                return self.dashboard(owner, digest("csrf:" + token), self.grants(db, owner))
        return self.sign_in_page()

    async def submit(self, request):
        origin = self.auth.owner_origin or self.auth.origin
        if request.headers.get("origin", origin) != origin:
            return page("Request rejected", "<p>Open the gateway and try again.</p>", 403)
        form = await request.form()
        return await run_in_threadpool(self.handle, request, form)

    def handle(self, request, form):
        token = request.cookies.get(self.session, "")
        if request.url.path == "/connections/login":
            nonce = request.cookies.get(self.login_cookie, "")
            if not valid_csrf(nonce, form.get("csrf")) or not self.issued_nonce(nonce):
                return self.sign_in_page(403, "<p>Sign-in expired. Try again.</p>")
            with self.auth.db() as db:
                failures = self.sign_in_failures(nonce)
                if failures >= MAX_SIGN_IN_FAILURES:
                    return self.sign_in_retired()
                owner, retry = self.auth.sign_in(db, request, form, "/connections/login", failures + 1)
                if retry:
                    return self.sign_in_page(429, f"<p>Too many failed sign-ins. Wait {retry} seconds and try again.</p>",
                                             nonce, retry)
                if not owner and self.sign_in_failures(nonce, 1) < MAX_SIGN_IN_FAILURES:
                    return self.sign_in_page(403, "<p>Sign-in failed. Try again.</p>", nonce)
                if not owner:
                    return self.sign_in_retired()
                device = self.auth.new_device(db)
                db.execute("DELETE FROM owner_sessions WHERE hash=? OR expires<=?", (digest(token), int(time.time())))
                token = secrets.token_urlsafe(32)
                db.execute("INSERT INTO owner_sessions VALUES (?,?,?)",
                           (digest(token), owner, int(time.time()) + SESSION_SECONDS))
            response = self.redirect_home()
            self.session_cookie(response, self.session, token, SESSION_SECONDS)
            self.session_cookie(response, self.login_cookie, "", 0)
            self.auth.remember_device(response, device)
            return response
        csrf = digest("csrf:" + token)
        with self.auth.db() as db:
            owner = self.session_owner(db, token)
            if not owner:
                return self.sign_in_page(401, "<p>Sign in to continue.</p>")
            if not valid_csrf(csrf, form.get("csrf")):
                return page("Request rejected", "<p>Reload the connections page and try again.</p>", 403)
            action = form.get("action")
            if action == "logout":
                db.execute("DELETE FROM owner_sessions WHERE hash=?", (digest(token),))
                response = self.redirect_home()
                self.session_cookie(response, self.session, "", 0)
                return response
            rows = self.grants(db, owner)
            bulk = action in {"review-all", "revoke-all"}
            selected = rows if bulk else [r for r in rows if r["id"] == form.get("grant")]
            if not selected:
                return page("Connection unavailable", f'<p>Connection unavailable. <a href="{self.home_path}">View connections</a></p>', 404)
            gid = selected[0]["id"]
            if action == "rename":
                label = str(form.get("label", "")).strip()
                if len(label) > 80 or not all(c.isprintable() for c in label):
                    return page("Invalid label", f'<p>Use a label of up to 80 printable characters. <a href="{self.home_path}">Return</a></p>', 400)
                db.execute("""INSERT INTO grant_activity(grant_id,label) VALUES (?,?)
                    ON CONFLICT(grant_id) DO UPDATE SET label=excluded.label""", (gid, label))
                return self.redirect_home()
            ids = ",".join(r["id"] for r in selected)
            confirm = hmac.digest(token.encode(), f"{bulk}:{ids}".encode(), "sha256").hex()
            if action in {"review", "review-all"}:
                target = f"all {len(selected)} connections" if bulk else escape(selected[0]["label"] or selected[0]["agent"])
                operation = "revoke-all" if bulk else "revoke"
                return page("Confirm revocation", f'<h1>Revoke {target}?</h1><p>Reconnecting requires a fresh gateway sign-in.</p>'
                            f'<form method="post" action="{self.home_path}connections/manage">' + csrf_input(csrf) +
                            f'<input type="hidden" name="grant" value="{escape(gid)}">'
                            f'<input type="hidden" name="confirmation" value="{confirm}">'
                            f'<div class="actions"><button name="action" value="{operation}">Confirm revocation</button>'
                            f'<a href="{self.home_path}">Cancel</a></div></form>')
            if action not in {"revoke", "revoke-all"} or not valid_csrf(confirm, form.get("confirmation")):
                return page("Confirmation required", f'<p>Review the current connections before revoking. <a href="{self.home_path}">Return</a></p>', 409)
            db.executemany("DELETE FROM grants WHERE id=? AND subject=?", [(r["id"], owner) for r in selected])
            for row in selected:
                audit("grant_revoked", owner=owner, grant=row["id"], reason="dashboard")
            return self.redirect_home()
