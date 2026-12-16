import argparse
import getpass
import hashlib
import hmac
import logging
import os
import secrets
import sqlite3
import sys
import threading
import time
from contextlib import closing, contextmanager
from html import escape
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from fastmcp.server.auth import AccessToken, OAuthProvider
from mcp.server.auth.provider import (
    AuthorizationCode, AuthorizationParams, AuthorizeError, RefreshToken, RegistrationError,
    TokenError, construct_redirect_uri,
)
from mcp.server.auth.routes import MetadataHandler, build_metadata, cors_middleware, create_auth_routes
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyHttpUrl
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import MutableHeaders
from starlette.responses import HTMLResponse, RedirectResponse
from starlette.routing import Route

import config
from oauth_limits import (
    MAX_SIGN_IN_FAILURES, REGISTRATION_TTL_SECONDS, SignInBackoff, audit, client_address, proxy_holds_grant,
)
from owner_portal import HEADERS, OwnerPortal, client_identity, digest

ACCESS_SECONDS = 3600
REFRESH_SECONDS = 30 * 86400
DEVICE_SECONDS = 365 * 86400
MAX_DEVICE_COOKIE_CHARS = 128
SCOPES = ["openid", "offline_access"]
GRANT_KINDS = {"authorization_code": ("code", "used-code"), "refresh_token": ("refresh", "used")}
SCHEMA = (
    (
        "CREATE TABLE IF NOT EXISTS clients(id TEXT PRIMARY KEY, record TEXT NOT NULL, expires INTEGER)",
        "CREATE TABLE IF NOT EXISTS owners(id TEXT PRIMARY KEY, salt BLOB, verifier BLOB)",
        """CREATE TABLE IF NOT EXISTS pending(id TEXT PRIMARY KEY, client TEXT, params TEXT,
            expires INTEGER, browser TEXT)""",
        """CREATE TABLE IF NOT EXISTS grants(id TEXT PRIMARY KEY, client TEXT, subject TEXT,
            agent TEXT, scopes TEXT, created INTEGER)""",
        """CREATE TABLE IF NOT EXISTS tokens(hash TEXT PRIMARY KEY, kind TEXT, grant_id TEXT
            REFERENCES grants(id) ON DELETE CASCADE, expires INTEGER, details TEXT)""",
        """CREATE TABLE IF NOT EXISTS owner_sessions(hash TEXT PRIMARY KEY, subject TEXT NOT NULL
            REFERENCES owners(id) ON DELETE CASCADE, expires INTEGER NOT NULL)""",
        """CREATE TABLE IF NOT EXISTS grant_activity(grant_id TEXT PRIMARY KEY
            REFERENCES grants(id) ON DELETE CASCADE, label TEXT, last_used INTEGER)""",
        "CREATE INDEX IF NOT EXISTS tokens_by_grant ON tokens(grant_id)",
        "CREATE INDEX IF NOT EXISTS clients_by_expiry ON clients(expires)",
    ),
    ("ALTER TABLE pending ADD COLUMN failures INTEGER NOT NULL DEFAULT 0",),
    ("CREATE TABLE IF NOT EXISTS signing_keys(name TEXT PRIMARY KEY, value BLOB NOT NULL)",),
)


def password_hash(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=64*1024*1024)


class LocalAuth(OAuthProvider):
    def __init__(self, origin, directory, subjects, callbacks, claim_key, legacy=None):
        super().__init__(base_url=origin, required_scopes=["openid"],
                         client_registration_options=ClientRegistrationOptions(
                             enabled=True, default_scopes=SCOPES, valid_scopes=SCOPES),
                         revocation_options=RevocationOptions(enabled=True))
        self.origin = origin.rstrip("/")
        owner_url, self.owner_login, self.private_subject = config.private_owner(self.origin, subjects)
        url = urlsplit(owner_url)
        self.owner_origin = f"{url.scheme}://{url.netloc}" if owner_url else ""
        self.owner_prefix = url.path
        self.cookie_path = self.owner_prefix + "/"
        self.cookie_prefix = "__Secure-" if self.owner_prefix else "__Host-"
        self.resource = self.origin + "/mcp"
        self.subjects = set(subjects)
        self.callbacks = callbacks
        self.claim_key = claim_key
        self.legacy = legacy
        self.cull_legacy = getattr(legacy, "_maybe_cull_expired_state", None)
        if legacy is not None and self.cull_legacy is None:
            audit("legacy_cleanup_unavailable", logging.WARNING)
        self.address_header = config.client_ip_header()
        self.backoff = SignInBackoff()
        self.device_cookie = self.cookie_prefix + "notes-device"
        self.readers = threading.local()
        directory = Path(directory)
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = directory / "local-oauth.sqlite"
        os.close(os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600))
        self.migrate()

    def migrate(self):
        with self.db() as db:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version > len(SCHEMA):
                raise RuntimeError(f"{self.path} has schema version {version}; this gateway supports up to {len(SCHEMA)}")
            for number, statements in enumerate(SCHEMA[version:], version + 1):
                for statement in statements:
                    db.execute(statement)
                db.execute(f"PRAGMA user_version={number}")
            db.execute("INSERT OR IGNORE INTO signing_keys VALUES ('device',?)", (secrets.token_bytes(32),))

    def reader(self):
        status = self.path.stat()
        identity = status.st_dev, status.st_ino
        if getattr(self.readers, "identity", None) != identity:
            if getattr(self.readers, "db", None):
                self.readers.db.close()
            self.readers.db = sqlite3.connect(self.path.absolute().as_uri() + "?mode=ro", uri=True, timeout=5,
                                              isolation_level=None)
            self.readers.identity = identity
        return self.readers.db

    @contextmanager
    def db(self, *, write=True):
        with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db

    def cull(self):
        now = int(time.time())
        with self.db() as db:
            db.execute("DELETE FROM pending WHERE expires<=?", (now,))
            db.execute("DELETE FROM owner_sessions WHERE expires<=?", (now,))
            db.execute("DELETE FROM tokens WHERE expires<=?", (now,))
            db.execute("DELETE FROM grants WHERE NOT EXISTS (SELECT 1 FROM tokens WHERE grant_id=grants.id AND kind!='used')")
            db.execute("DELETE FROM clients WHERE expires<=? AND id NOT IN (SELECT client FROM grants)", (now,))
        if self.cull_legacy:
            self.cull_legacy()

    async def get_client(self, client_id):
        with self.db(write=False) as db:
            row = db.execute("SELECT record FROM clients WHERE id=? AND (expires>? OR id IN (SELECT client FROM grants))",
                             (client_id, time.time())).fetchone()
        if row:
            return OAuthClientInformationFull.model_validate_json(row[0])
        if self.legacy:
            return await self.legacy.get_client(client_id)
        return None

    async def holds_grant(self, client_id, grant_type, secret):
        if grant_type == "refresh_token" and self.legacy and not secret.startswith("notes_"):
            return await proxy_holds_grant(self.legacy, client_id, grant_type, secret)
        row = self.reader().execute("""SELECT g.subject FROM tokens t JOIN grants g ON g.id=t.grant_id
            WHERE t.hash=? AND t.kind IN (?,?) AND t.expires>? AND g.client=?""",
                                    (digest(secret), *GRANT_KINDS[grant_type], time.time(), client_id)).fetchone()
        return bool(row) and row[0] in self.subjects

    def device_signature(self, db, device):
        key = db.execute("SELECT value FROM signing_keys WHERE name='device'").fetchone()
        return hmac.digest(key[0], device.encode(), "sha256").hex().encode() if key else None

    def known_device(self, cookies, db=None):
        value = cookies.get(self.device_cookie, "")
        device, _, signature = value.partition(".")
        if not device or len(value) > MAX_DEVICE_COOKIE_CHARS:
            return None
        expected = self.device_signature(db or self.reader(), device)
        return device if expected and hmac.compare_digest(signature.encode(), expected) else None

    def new_device(self, db):
        device = secrets.token_urlsafe(16)
        return device + "." + self.device_signature(db, device).decode()

    def remember_device(self, response, value):
        response.set_cookie(self.device_cookie, value, max_age=DEVICE_SECONDS, path=self.cookie_path,
                            secure=True, httponly=True, samesite="lax")

    def agent(self, client):
        redirects = client.redirect_uris or []
        if len(redirects) != 1 or str(redirects[0]) not in self.callbacks:
            raise RegistrationError("invalid_redirect_uri", "Use one configured connector callback")
        return self.callbacks[str(redirects[0])]

    async def register_client(self, client_info):
        self.agent(client_info)
        with self.db() as db:
            db.execute("INSERT INTO clients VALUES (?,?,?)", (
                client_info.client_id, client_info.model_dump_json(), int(time.time()) + REGISTRATION_TTL_SECONDS))

    async def authorize(self, client, params):
        if params.resource and params.resource != self.resource:
            raise AuthorizeError("invalid_target", "Unknown MCP resource")
        self.agent(client)
        if str(params.redirect_uri) not in self.callbacks or not params.code_challenge:
            raise AuthorizeError("invalid_request", "A configured callback and PKCE are required")
        txn = secrets.token_urlsafe(32)
        now = int(time.time())
        with self.db() as db:
            db.execute("INSERT OR IGNORE INTO clients VALUES (?,?,?)",
                       (client.client_id, client.model_dump_json(), now + REGISTRATION_TTL_SECONDS))
            db.execute("INSERT INTO pending(id,client,params,expires) VALUES (?,?,?,?)",
                       (digest(txn), client.client_id, params.model_dump_json(), now + 600))
        return (self.owner_origin or self.origin) + self.owner_prefix + "/local-login?" + urlencode({"request": txn})

    def set_mcp_path(self, mcp_path):
        super().set_mcp_path(mcp_path)
        if self.legacy:
            self.legacy.set_mcp_path(mcp_path)

    def identify_callback_issuer(self, app):
        async def wrapped(scope, receive, send):
            async def send_with_issuer(message):
                if message["type"] == "http.response.start" and 300 <= message["status"] < 400:
                    headers = MutableHeaders(scope=message)
                    location = headers.get("location", "")
                    if location.partition("?")[0] in self.callbacks:
                        headers["location"] = construct_redirect_uri(location, iss=str(self.issuer_url))
                await send(message)
            await app(scope, receive, send_with_issuer)
        return wrapped

    def get_routes(self, mcp_path=None):
        protocol = super().get_routes(mcp_path)
        for index, route in enumerate(protocol):
            if route.path == "/.well-known/oauth-authorization-server":
                metadata = build_metadata(self.base_url, self.service_documentation_url,
                                          self.client_registration_options, self.revocation_options)
                if self.owner_origin:
                    metadata.authorization_endpoint = AnyHttpUrl(self.owner_origin + self.cookie_path + "authorize")
                metadata.issuer = self.issuer_url
                metadata.authorization_response_iss_parameter_supported = True
                methods = ["GET", "OPTIONS"]
                protocol[index] = Route(route.path, cors_middleware(MetadataHandler(metadata).handle, methods),
                                        methods=methods)
            elif route.path == "/authorize" and not self.owner_origin:
                route.app = self.identify_callback_issuer(route.app)
        if self.owner_origin:
            return [route for route in protocol if route.path != "/authorize"]
        return [*protocol, *self.owner_routes()]

    def owner_routes(self):
        routes = [Route("/local-login", self.login, methods=["GET", "POST"]), *OwnerPortal(self).routes()]
        if self.owner_origin:
            sdk_routes = create_auth_routes(self, self.base_url)
            authorize = next((route for route in sdk_routes if route.path == "/authorize"), None)
            if authorize is None:
                raise RuntimeError("The OAuth SDK did not provide the authorization route")
            authorize.app = self.identify_callback_issuer(authorize.app)
            routes.append(authorize)
        return routes

    async def login(self, request):
        form = await request.form() if request.method == "POST" else {}
        return await run_in_threadpool(self.login_form, request, form)

    def verify_owner(self, db, owner, password):
        if self.private_subject and owner != self.private_subject:
            return False
        stored = db.execute("SELECT salt,verifier FROM owners WHERE id=?", (owner,)).fetchone()
        verifier = password_hash(password, stored["salt"] if stored else bytes(16))
        return stored and hmac.compare_digest(stored["verifier"], verifier) and owner in self.subjects

    def seen_address(self, request):
        address = client_address(request.headers, self.address_header)
        return address and str(address)

    def sign_in(self, db, request, form, route, attempt):
        address = client_address(request.headers, self.address_header)
        device = self.known_device(request.cookies, db)
        counters = self.backoff.counters(device, address, bool(self.address_header))
        seen, known = address and str(address), bool(device)
        retry = self.backoff.retry_after(counters)
        if retry:
            audit("sign_in_throttled", logging.WARNING, route=route, address=seen, known_device=known, retry_after=retry)
            return None, retry
        owner = str(form.get("owner", ""))
        if self.verify_owner(db, owner, str(form.get("password", ""))):
            self.backoff.succeeded(counters)
            audit("sign_in", route=route, owner=owner, address=seen, known_device=known)
            return owner, 0
        self.backoff.failed(counters)
        audit("sign_in_failed", logging.WARNING, route=route, owner=owner if owner in self.subjects else None,
              address=seen, known_device=known, attempt=attempt, limit=MAX_SIGN_IN_FAILURES)
        return None, 0

    def login_form(self, request, form):
        txn = request.query_params.get("request", "")
        key = digest(txn)
        cookie = self.cookie_prefix + "notes-" + key[:16]
        browser = request.cookies.get(cookie, "")
        now = int(time.time())
        device = None
        with self.db() as db:
            row = db.execute("SELECT * FROM pending WHERE id=? AND expires>?", (key, now)).fetchone()
            if not row:
                return HTMLResponse("Request expired. Connect again.", 400, HEADERS)
            params = AuthorizationParams.model_validate_json(row["params"])
            agent = self.callbacks[str(params.redirect_uri)]
            if request.method == "GET":
                if row["browser"] is None:
                    browser = secrets.token_urlsafe(32)
                    db.execute("UPDATE pending SET browser=? WHERE id=?",
                               (digest(browser), key))
                elif not hmac.compare_digest(row["browser"], digest(browser)):
                    return HTMLResponse("Open the original browser session.", 403, HEADERS)
                client = db.execute("SELECT record FROM clients WHERE id=?", (row["client"],)).fetchone()
                html = (f"<title>Connect Notes &amp; Docs</title><h1>Connect {escape(agent)} to Notes &amp; Docs</h1>"
                        "<p>Approve only a request you started yourself just now.</p>"
                        f"<p>{client_identity(client and client['record'], now)}</p>"
                        "<p>This connector will have the tool permissions configured for your account.</p>"
                        "<form method=post><label>Owner <input name=owner autocomplete=username></label> "
                        "<label>Password <input name=password type=password autocomplete=current-password></label>"
                        "<label>Connection label (optional) <input name=label maxlength=80></label> "
                        f"<input type=hidden name=csrf value='{escape(browser)}'> "
                        "<button name=action value=approve>Connect</button> <button name=action value=deny>Cancel</button></form>"
                        )
                headers = {**HEADERS, "Referrer-Policy": "same-origin", "Content-Security-Policy": (
                    "default-src 'none'; frame-ancestors 'none'; form-action 'self' " + str(params.redirect_uri))}
                response = HTMLResponse(html, headers=headers)
                response.set_cookie(cookie, browser, secure=True, httponly=True, samesite="lax", path=self.cookie_path, max_age=600)
                return response
            if (not browser or not row["browser"] or not hmac.compare_digest(row["browser"], digest(browser))
                    or not hmac.compare_digest(digest(str(form.get("csrf", ""))), row["browser"])):
                return HTMLResponse("Browser verification failed.", 403, HEADERS)
            if form.get("action") == "deny":
                query = {"error": "access_denied"}
            elif form.get("action") == "approve":
                attempt = row["failures"] + 1
                owner, retry = self.sign_in(db, request, form, "/local-login", attempt)
                if retry:
                    return HTMLResponse(f"Too many failed sign-ins. Wait {retry} seconds, then return to the form and try again.",
                                        429, {**HEADERS, "Retry-After": str(retry)})
                if not owner and attempt < MAX_SIGN_IN_FAILURES:
                    db.execute("UPDATE pending SET failures=? WHERE id=?", (attempt, key))
                    return HTMLResponse("Sign-in failed. Return to the form to try again.", 403, HEADERS)
                if not owner:
                    db.execute("DELETE FROM pending WHERE id=?", (key,))
                    return HTMLResponse("Sign-in failed too many times. Connect again from the app.", 403, HEADERS)
                device = self.new_device(db)
                label = str(form.get("label", "")).strip()
                if len(label) > 80 or not all(c.isprintable() for c in label):
                    return HTMLResponse("Use up to 80 printable characters for the label.", 400, HEADERS)
                gid, code = secrets.token_hex(16), secrets.token_urlsafe(32)
                db.execute("INSERT INTO grants VALUES (?,?,?,?,?,?)", (gid, row["client"], owner, agent,
                           " ".join(params.scopes or ["openid"]), now))
                db.execute("INSERT INTO tokens VALUES (?,?,?,?,?)",
                           (digest(code), "code", gid, now + 120, params.model_dump_json()))
                if label:
                    db.execute("INSERT INTO grant_activity(grant_id,label) VALUES (?,?)", (gid, label))
                audit("grant_created", owner=owner, agent=agent, grant=gid, address=self.seen_address(request))
                query = {"code": code}
            else:
                return HTMLResponse("Choose Connect or Cancel.", 400, HEADERS)
            db.execute("DELETE FROM pending WHERE id=?", (key,))
        response = RedirectResponse(construct_redirect_uri(str(params.redirect_uri), state=params.state, iss=str(self.issuer_url), **query),
                                    status_code=303, headers=HEADERS)
        response.delete_cookie(cookie, path=self.cookie_path, secure=True, httponly=True, samesite="lax")
        if device:
            self.remember_device(response, device)
        return response

    def lookup(self, db, token, kind, client_id=None):
        row = db.execute("""SELECT g.*,t.expires,t.details FROM tokens t JOIN grants g ON g.id=t.grant_id
                         WHERE t.hash=? AND t.kind=? AND t.expires>?""", (digest(token), kind, time.time())).fetchone()
        if row and row["subject"] in self.subjects and (client_id is None or row["client"] == client_id):
            return row
        return None

    def revoke_replayed(self, db, token, kind, client_id):
        used = self.lookup(db, token, kind, client_id)
        if used:
            db.execute("DELETE FROM grants WHERE id=?", (used["id"],))
            audit("grant_revoked", logging.WARNING, owner=used["subject"], grant=used["id"], reason="replay")

    async def load_authorization_code(self, client, authorization_code):
        with self.db(write=False) as db:
            row = self.lookup(db, authorization_code, "code", client.client_id)
        if not row:
            with self.db() as db:
                self.revoke_replayed(db, authorization_code, "used-code", client.client_id)
            return None
        params = AuthorizationParams.model_validate_json(row["details"])
        return AuthorizationCode(code=authorization_code, scopes=row["scopes"].split(),
                                 client_id=row["client"], expires_at=row["expires"], subject=row["subject"],
                                 resource=self.resource, redirect_uri=params.redirect_uri,
                                 redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
                                 code_challenge=params.code_challenge)

    def issue(self, db, row, scopes):
        now = int(time.time())
        access, refresh = ("notes_" + secrets.token_urlsafe(32) for _ in range(2))
        scope = " ".join(scopes)
        db.executemany("INSERT INTO tokens VALUES (?,?,?,?,?)", [
            (digest(access), "access", row["id"], now + ACCESS_SECONDS, scope),
            (digest(refresh), "refresh", row["id"], now + REFRESH_SECONDS, scope)])
        db.execute("UPDATE clients SET expires=? WHERE id=?", (now + REGISTRATION_TTL_SECONDS, row["client"]))
        return OAuthToken(access_token=access, refresh_token=refresh, expires_in=ACCESS_SECONDS, scope=scope)

    async def exchange_authorization_code(self, client, authorization_code):
        with self.db() as db:
            row = self.lookup(db, authorization_code.code, "code", client.client_id)
            if row:
                db.execute("UPDATE tokens SET kind='used-code' WHERE hash=?", (digest(authorization_code.code),))
                return self.issue(db, row, row["scopes"].split())
            self.revoke_replayed(db, authorization_code.code, "used-code", client.client_id)
        raise TokenError("invalid_grant", "Authorization code expired or consumed")

    async def load_refresh_token(self, client, refresh_token):
        if not refresh_token.startswith("notes_") and self.legacy:
            return await self.legacy.load_refresh_token(client, refresh_token)
        with self.db() as db:
            row = self.lookup(db, refresh_token, "refresh", client.client_id)
            if row:
                return RefreshToken(token=refresh_token, client_id=row["client"], scopes=row["details"].split(),
                                    expires_at=row["expires"], resource=self.resource, subject=row["subject"])
            self.revoke_replayed(db, refresh_token, "used", client.client_id)
        return None

    async def exchange_refresh_token(self, client, refresh_token, scopes):
        if not refresh_token.token.startswith("notes_") and self.legacy:
            return await self.legacy.exchange_refresh_token(client, refresh_token, scopes)
        with self.db() as db:
            row = self.lookup(db, refresh_token.token, "refresh", client.client_id)
            if row and set(scopes) <= set(row["details"].split()):
                db.execute("UPDATE tokens SET kind='used' WHERE hash=?", (digest(refresh_token.token),))
                return self.issue(db, row, scopes)
            self.revoke_replayed(db, refresh_token.token, "used", client.client_id)
        raise TokenError("invalid_grant", "Refresh unavailable")

    async def load_access_token(self, token):
        if not token.startswith("notes_") and self.legacy:
            return await self.legacy.load_access_token(token)
        with self.db() as db:
            row = self.lookup(db, token, "access")
            if row:
                db.execute("""INSERT INTO grant_activity(grant_id,last_used) VALUES (?,?)
                    ON CONFLICT(grant_id) DO UPDATE SET last_used=excluded.last_used
                    WHERE last_used IS NOT excluded.last_used""", (row["id"], int(time.time())))
        if row:
            return AccessToken(token=token, client_id=row["client"], scopes=row["details"].split(),
                               expires_at=row["expires"], resource=self.resource, subject=row["subject"],
                               claims={"sub": row["subject"], self.claim_key: row["agent"], "notes_grant": row["id"]})
        return None

    async def revoke_token(self, token):
        if not token.token.startswith("notes_") and self.legacy:
            return await self.legacy.revoke_token(token)
        with self.db() as db:
            for grant in db.execute("DELETE FROM grants WHERE id IN (SELECT grant_id FROM tokens WHERE hash=?) RETURNING id,subject",
                                    (digest(token.token),)).fetchall():
                audit("grant_revoked", owner=grant["subject"], grant=grant["id"], reason="client_request")

    def manage(self, args):
        if args.action == "set-password" and args.owner not in self.subjects:
            raise SystemExit("Unknown configured owner")
        if args.action == "set-password":
            if getattr(args, "password_stdin", False):
                password = sys.stdin.readline().rstrip("\n")
            else:
                password = getpass.getpass("New password (16+ characters): ")
                if password != getpass.getpass("Repeat password: "):
                    raise SystemExit("Passwords must match")
            if len(password) < 16:
                raise SystemExit("Passwords must match and contain at least 16 characters")
            salt = secrets.token_bytes(16)
            verifier = password_hash(password, salt)
        with self.db(write=args.action != "grants") as db:
            if args.action == "grants":
                for row in db.execute("SELECT id,subject,agent,created FROM grants ORDER BY created"):
                    print(*row)
            elif args.action == "revoke":
                revoked = db.execute("DELETE FROM grants WHERE id=? RETURNING subject", (args.value,)).fetchall()
                if not revoked:
                    raise SystemExit("Unknown grant")
                audit("grant_revoked", owner=revoked[0]["subject"], grant=args.value, reason="cli")
            elif args.action == "set-password":
                db.execute("INSERT OR REPLACE INTO owners VALUES (?,?,?)", (args.owner, salt, verifier))
                db.execute("INSERT OR REPLACE INTO signing_keys VALUES ('device',?)", (secrets.token_bytes(32),))
                for grant in db.execute("DELETE FROM grants WHERE subject=? RETURNING id", (args.owner,)).fetchall():
                    audit("grant_revoked", owner=args.owner, grant=grant["id"], reason="password_reset")


if __name__ == "__main__":
    import server

    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("grants")
    commands.add_parser("revoke").add_argument("value")
    change_password = commands.add_parser("set-password")
    change_password.add_argument("owner")
    change_password.add_argument("--password-stdin", action="store_true")
    if not hasattr(server.auth, "manage"):
        parser.exit(1, "The gateway is configured for external OIDC.\n")
    server.auth.manage(parser.parse_args())
