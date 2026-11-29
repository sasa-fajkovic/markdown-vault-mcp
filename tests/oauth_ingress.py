import asyncio
import base64
import hashlib
import importlib
import logging
import os
import re
import time
from contextlib import asynccontextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import AsyncMock, call, patch
from urllib.parse import parse_qs, urlsplit

from httpx2 import ASGITransport, AsyncClient
from starlette.responses import PlainTextResponse


class AuditLines(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


async def accepted(scope, receive, send):
    await PlainTextResponse("accepted")(scope, receive, send)


async def test_oauth(server):
    from fastmcp.server.auth import AccessToken
    from local_auth import LocalAuth
    from oauth_limits import OAuthLimits, REGISTRATION_TTL_SECONDS

    app = server.mcp.http_app(middleware=server.HTTP_MIDDLEWARE, stateless_http=True)
    registration = {
        "client_name": "Fixture connector",
        "application_type": "web",
        "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"],
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
    }

    @asynccontextmanager
    async def fixture_provider():
        async def fetch_token(**_):
            return {"access_token": "fixture-access", "expires_in": 3600, "scope": "openid"}

        yield SimpleNamespace(fetch_token=fetch_token)

    auth = server.auth
    store = auth._default_file_store
    auth_home = Path(os.environ["FASTMCP_HOME"])
    assert not list(auth_home.rglob("*.json"))

    async with AsyncClient(transport=ASGITransport(app), base_url=str(auth.base_url)) as client:
        response = await client.post("/register", json=registration)
        assert response.status_code == 201, response.text
        client_id = response.json()["client_id"]
        await auth._cull_task
        _, ttl = await store.ttl(key=client_id, collection="mcp-oauth-proxy-clients")
        assert REGISTRATION_TTL_SECONDS - 10 < ttl <= REGISTRATION_TTL_SECONDS

        verifier = "v" * 43
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        authorization = {
            "client_id": client_id,
            "redirect_uri": registration["redirect_uris"][0],
            "response_type": "code",
            "scope": "openid",
            "state": "fixture-state",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        response = await client.post("/authorize", data=authorization)
        assert response.is_redirect, response.text
        consent_url = response.headers["location"]
        txn_id = parse_qs(urlsplit(consent_url).query)["txn_id"][0]
        response = await client.get(consent_url)
        assert response.status_code == 200, response.text
        csrf_token = re.search(r'name="csrf_token"\s+value="([^"]+)"', response.text).group(1)
        response = await client.post("/consent", data={
            "txn_id": txn_id, "csrf_token": csrf_token, "action": "approve",
        })
        assert response.is_redirect, response.text
        state = parse_qs(urlsplit(response.headers["location"]).query)["state"][0]
        _, ttl = await store.ttl(key=client_id, collection="mcp-oauth-proxy-clients")
        assert REGISTRATION_TTL_SECONDS - 10 < ttl <= REGISTRATION_TTL_SECONDS
        with patch.object(auth, "_upstream_oauth_client", fixture_provider):
            response = await client.get("/auth/callback", params={"code": "fixture-code", "state": state})
        assert response.is_redirect, response.text
        result = parse_qs(urlsplit(response.headers["location"]).query)
        assert result["state"] == [authorization["state"]]

        record = await auth._client_store.get(key=client_id)
        await auth._client_store.put(key=client_id, value=record)
        _, ttl = await store.ttl(key=client_id, collection="mcp-oauth-proxy-clients")
        assert ttl is None
        with patch.object(OAuthLimits, "has_space", return_value=False):
            assert (await client.post("/register", json=registration)).status_code == 503
            assert (await client.get("/authorize", params=authorization)).status_code == 503
            assert (await client.get("/consent", params={"txn_id": txn_id})).status_code == 503
            response = await client.post("/token", data={
                "grant_type": "authorization_code", "client_id": client_id,
                "code": result["code"][0], "code_verifier": verifier,
                "redirect_uri": authorization["redirect_uri"],
            })
        assert response.status_code == 200, response.text
        assert response.json()["token_type"].lower() == "bearer"
        _, ttl = await store.ttl(key=client_id, collection="mcp-oauth-proxy-clients")
        assert REGISTRATION_TTL_SECONDS - 10 < ttl <= REGISTRATION_TTL_SECONDS

        legacy = server.external_auth()
        transition = LocalAuth(str(auth.base_url), auth_home, ["fixture-subject"], server.CALLBACK_AGENTS, "notes_client", legacy)
        transition.get_routes("/mcp")
        assert (await transition.get_client(client_id)).client_id == client_id
        verified = AccessToken(token="fixture-access", client_id=client_id, scopes=["openid"], claims={"sub":"fixture-subject"})
        with patch.object(legacy, "_get_verification_token", return_value="fixture-access"), patch.object(
                legacy._token_validator, "verify_token", new=AsyncMock(return_value=verified)):
            migrated = await transition.load_access_token(response.json()["access_token"])
        assert migrated and migrated.claims["notes_client"] == "chatgpt"

        recreated = server.mcp.http_app(middleware=server.HTTP_MIDDLEWARE, stateless_http=True)
        async with AsyncClient(transport=ASGITransport(recreated), base_url=str(auth.base_url)) as fresh:
            response = await fresh.get("/authorize", params=authorization)
            assert response.is_redirect, response.text


async def test_cleanup(server):
    auth = server.auth
    store = auth._default_file_store
    auth_home = Path(os.environ["FASTMCP_HOME"])
    await store.put(key="legacy", value={"fixture": True}, collection="test")
    baseline = set(auth_home.rglob("*.json"))
    await store.put(key="expired", value={"fixture": True}, collection="test", ttl=0.001)
    expired_files = set(auth_home.rglob("*.json")) - baseline
    assert expired_files
    await asyncio.sleep(0.02)

    app = server.mcp.http_app(middleware=server.HTTP_MIDDLEWARE, stateless_http=True)
    async with AsyncClient(transport=ASGITransport(app), base_url=str(auth.base_url)) as client:
        with patch.object(auth, "_last_cull_started", None):
            response = await client.post("/register", json={
                "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
            })
            assert response.status_code == 201, response.text
            await auth._cull_task
    assert not any(path.exists() for path in expired_files)
    assert all(path.exists() for path in baseline)


async def test_limits(server):
    from oauth_limits import MAX_BODY_BYTES, MAX_QUERY_BYTES, OAuthLimits, ROUTES

    async def chunked():
        for size in (MAX_BODY_BYTES, 1):
            yield b"a" * size

    async def stalled():
        await asyncio.sleep(1)
        yield b"a"

    now = [1000]
    routes = {path: (methods, 2, interval) for path, (methods, _, interval) in ROUTES.items()}
    app = server.mcp.http_app(middleware=server.HTTP_MIDDLEWARE, stateless_http=True)
    with (
        patch.dict(ROUTES, routes),
        patch("oauth_limits.time", SimpleNamespace(monotonic=lambda: now[0])),
        patch("oauth_limits.BODY_TIMEOUT_SECONDS", 0.01),
    ):
        async with AsyncClient(transport=ASGITransport(app), base_url=str(server.auth.base_url)) as client:
            assert (await client.post("/register", content=b"a" * (MAX_BODY_BYTES + 1))).status_code == 413
            assert (await client.post("/register", content=chunked())).status_code == 413
            assert (await client.get("/authorize?" + "a" * (MAX_QUERY_BYTES + 1))).status_code == 414
            assert (await client.post("/register", content=stalled())).status_code == 408
            limited = await client.post("/register", json={})
            assert limited.status_code == 429
            assert limited.headers["retry-after"] == "300"
            assert (await client.options("/register")).status_code != 429
            assert (await client.get("/.well-known/oauth-authorization-server")).status_code == 200
            assert (await client.post("/mcp", json={})).status_code == 401
            for _ in range(2):
                assert (await client.post("/token", data={})).status_code == 401
            assert (await client.post("/token", data={})).status_code == 429
            now[0] += 300
            assert (await client.post("/register", json={"redirect_uris": ["https://invalid.example/callback"]})).status_code == 400

    enough = SimpleNamespace(f_bavail=2, f_frsize=100, f_favail=3, f_files=100)
    with patch.dict(os.environ, {"OAUTH_MIN_FREE_BYTES": "200", "OAUTH_MIN_FREE_INODES": "3"}):
        gate = OAuthLimits(app, state_dir="/tmp", cull=lambda: None)
    with patch("oauth_limits.os.statvfs", return_value=enough):
        assert gate.has_space()
        enough.f_bavail = 1
        assert not gate.has_space()
        enough.f_bavail, enough.f_favail = 2, 2
        assert not gate.has_space()
        enough.f_files = 0
        assert gate.has_space()
    with patch("oauth_limits.os.statvfs", side_effect=OSError):
        assert not gate.has_space()

    with TemporaryDirectory() as volume:
        parent = Path(volume).resolve()
        auth_home = parent / "gateway" / "auth"
        with patch.dict(os.environ, {"OAUTH_MIN_FREE_BYTES": "200", "OAUTH_MIN_FREE_INODES": "3"}):
            cold = OAuthLimits(app, state_dir=auth_home, cull=lambda: None)
        with patch("oauth_limits.os.statvfs", side_effect=[FileNotFoundError, FileNotFoundError, enough]) as statvfs:
            assert cold.has_space()
            assert statvfs.call_args_list == [call(auth_home), call(auth_home.parent), call(parent)]
        with patch("oauth_limits.os.statvfs", side_effect=[FileNotFoundError, PermissionError]) as statvfs:
            assert not cold.has_space()
            assert statvfs.call_args_list == [call(auth_home), call(auth_home.parent)]

    with patch.dict(os.environ, {"OAUTH_MIN_FREE_BYTES": "0", "OAUTH_MIN_FREE_INODES": "0"}):
        disabled = OAuthLimits(app, state_dir="/tmp", cull=lambda: None)
    with patch("oauth_limits.os.statvfs", side_effect=OSError) as statvfs:
        assert disabled.has_space()
        statvfs.assert_not_called()


async def test_client_budgets(server):
    from fastmcp.server.auth.oauth_proxy.models import ClientCode
    from oauth_limits import ROUTES

    auth = server.auth
    now = [5000]
    routes = {path: (methods, 2, interval) for path, (methods, _, interval) in ROUTES.items()}
    audit = AuditLines()
    logging.getLogger("notes.auth").addHandler(audit)
    callback = "https://claude.ai/api/mcp/auth_callback"
    with patch.dict(ROUTES, routes), patch("oauth_limits.time", SimpleNamespace(monotonic=lambda: now[0])):
        app = server.mcp.http_app(middleware=server.HTTP_MIDDLEWARE, stateless_http=True)
        async with AsyncClient(transport=ASGITransport(app), base_url=str(auth.base_url)) as client:
            async def register():
                return (await client.post("/register", json={
                    "redirect_uris": [callback], "token_endpoint_auth_method": "none",
                    "grant_types": ["authorization_code", "refresh_token"]})).json()["client_id"]

            def exchange(client_id, code):
                return {"client_id": client_id, "grant_type": "authorization_code", "code": code,
                        "code_verifier": "v" * 43, "redirect_uri": callback}

            registered = await register()
            for _ in range(2):
                assert (await client.post("/token", data={})).status_code == 401
            assert (await client.post("/token", data={})).status_code == 429
            stolen = auth.jwt_issuer.issue_refresh_token(client_id="another-client", scopes=["openid"], jti="other", expires_in=600)
            junk = [exchange("unregistered", "junk"), exchange(os.environ["OIDC_ID"], "junk"),
                    {"client_id": registered, "grant_type": "refresh_token", "refresh_token": "junk"},
                    {"client_id": registered, "grant_type": "refresh_token", "refresh_token": stolen},
                    *[exchange(registered, f"junk-{index}") for index in range(120)]]
            assert {(await client.post("/token", data=data)).status_code for data in junk} == {429}
            code = "fixture-code"
            await auth._code_store.put(key=code, value=ClientCode(
                code=code, client_id=registered, redirect_uri=callback, code_challenge="c" * 43, code_challenge_method="S256",
                scopes=["openid"], idp_tokens={}, expires_at=time.time() + 300, created_at=time.time()), ttl=300)
            planted = await client.post("/token", data=exchange(registered, code))
            assert planted.status_code in (400, 401) and planted.json()["error"] == "invalid_grant", planted.text
            refresh = auth.jwt_issuer.issue_refresh_token(client_id=registered, scopes=["openid"], jti="fixture", expires_in=600)
            renewal = {"client_id": registered, "grant_type": "refresh_token", "refresh_token": refresh}
            response = await client.post("/token", data=renewal)
            assert response.status_code in (400, 401) and response.json()["error"] == "invalid_grant", response.text
            assert (await client.post("/token", data=renewal)).status_code == 429
            now[0] += 60
            for _ in range(2):
                assert (await client.post("/token", data={})).status_code == 401
            assert (await client.post("/token", data={})).status_code == 429
            attackers = []
            for _ in range(10):
                now[0] += 300
                attackers.append(await register())
            reached = [status for attacker in attackers for index in range(60)
                       if (status := (await client.post("/token", data=exchange(attacker, f"junk-{index}"))).status_code) != 429]
            assert len(reached) <= 2, reached
    limited = [line for line in audit.lines if line.startswith("event=oauth_rate_limited ")]
    assert limited == [f'event=oauth_rate_limited route="/token" address=null rejected={count} retry_after=1'
                       for count in (1, 126, 1)], limited


async def test_address_budgets():
    from oauth_limits import OAuthLimits, ROUTES

    now = [100]
    routes = {path: (methods, 2, interval) for path, (methods, _, interval) in ROUTES.items()}
    settings = {"OAUTH_CLIENT_IP_HEADER": "CF-Connecting-IP", "OAUTH_MIN_FREE_BYTES": "0", "OAUTH_MIN_FREE_INODES": "0"}

    def gate(**options):
        with patch.dict(os.environ, settings):
            return OAuthLimits(accepted, state_dir="/tmp", cull=lambda: None, **options)

    audit = AuditLines()
    logging.getLogger("notes.auth").addHandler(audit)
    with patch.dict(ROUTES, routes), patch("oauth_limits.time", SimpleNamespace(monotonic=lambda: now[0])):
        limits = gate()
        async with AsyncClient(transport=ASGITransport(limits), base_url="https://gateway.example.test") as client:
            async def register(*headers):
                return (await client.post("/register", headers=list(headers), content=b"{}")).status_code

            async def sign_in(value):
                return (await client.post("/connections/login", headers=[address(value)], content=b"")).status_code

            def address(value):
                return "CF-Connecting-IP", value

            assert [await register(address("203.0.113.7")) for _ in range(3)] == [200, 200, 429]
            assert [await register(address(value)) for value in ("198.51.100.20", "::ffff:198.51.100.20", "198.51.100.20")] == [200, 200, 429]
            assert (await client.get("/authorize", headers=[address("203.0.113.7")])).status_code == 200
            assert [await register(address(value)) for value in ("2001:db8:1:2::1", "2001:db8:1:2:ffff::9", "2001:db8:1:2::7")] == [200, 200, 429]
            assert [await register(*values) for values in ((), [address("not-an-address")],
                    [address("203.0.113.9, 198.51.100.1")], [address("192.0.2.1"), address("192.0.2.2")])] == [200, 200, 429, 429]
            assert await register(address("192.0.2.10")) == 429
            assert [await sign_in(value) for value in ("203.0.113.7", "203.0.113.7", "198.51.100.20")] == [200, 200, 429]
        limits = gate()
        async with AsyncClient(transport=ASGITransport(limits), base_url="https://gateway.example.test") as client:
            scoped = address("fe80::1%" + "x" * 16_000)
            assert [await register(scoped) for _ in range(3)] == [200, 200, 429]
            assert [await register(address("fe80::1%eth0")), await register(), await register(address("192.0.2.30"))] == [429, 429, 200]
    assert audit.lines and max(len(line) for line in audit.lines) < 300 and "%" not in "".join(audit.lines)

    with (patch.dict(ROUTES, routes), patch("oauth_limits.time", SimpleNamespace(monotonic=lambda: now[0])),
          patch("oauth_limits.MAX_TRACKED_BUDGETS", 8), patch("oauth_limits.SHARED_CEILING_FACTOR", 1000)):
        limits = gate()
        async with AsyncClient(transport=ASGITransport(limits), base_url="https://gateway.example.test") as client:
            for index in range(50):
                assert (await client.get("/authorize", headers={"CF-Connecting-IP": f"10.0.{index}.1"})).status_code == 200
            assert len(limits.addresses) == 8 and len(limits.shared) == 1
            for _ in range(2):
                assert (await client.get("/authorize", headers={"CF-Connecting-IP": "10.0.0.1"})).status_code == 200
            assert (await client.get("/authorize", headers={"CF-Connecting-IP": "10.0.0.1"})).status_code == 429
        public = SimpleNamespace(token_endpoint_auth_method="none", client_secret=None)
        trusted = gate(provider=SimpleNamespace(holds_grant=AsyncMock(return_value=True), get_client=AsyncMock(return_value=public)))
        async with AsyncClient(transport=ASGITransport(trusted), base_url="https://gateway.example.test") as client:
            for index in range(50):
                assert (await client.post("/token", data={"client_id": f"client-{index}", "grant_type": "refresh_token",
                                                          "refresh_token": "fixture"})).status_code == 200
            assert len(trusted.clients) == 8 and not trusted.shared and not trusted.addresses

    for value in ("CF Connecting IP", "X-Real-IP:"):
        with patch.dict(os.environ, {"OAUTH_CLIENT_IP_HEADER": value}):
            try:
                OAuthLimits(accepted, state_dir="/tmp", cull=lambda: None)
            except ValueError as error:
                assert "OAUTH_CLIENT_IP_HEADER" in str(error)
            else:
                raise AssertionError("An invalid client address header was accepted")


async def main():
    with TemporaryDirectory() as state:
        auth_home = Path(state) / "auth"
        assert not auth_home.exists()
        with patch.dict(os.environ, {
            "FASTMCP_HOME": str(auth_home),
            "MCP_PUBLIC_URL": "https://gateway.invalid",
            "OIDC_PROVIDER": "nextcloud",
            "OIDC_ISSUER": "https://identity.invalid",
            "OIDC_ID": "fixture-id",
            "OIDC_SECRET": "fixture-secret",
            "OIDC_SUBJECT": "fixture-subject",
            "OAUTH_MIN_FREE_BYTES": "134217728",
            "OAUTH_MIN_FREE_INODES": "1024",
        }):
            server = importlib.import_module("server")
            await test_oauth(server)
            await test_cleanup(server)
            await test_limits(server)
            await test_client_budgets(server)
            await test_address_budgets()
    print("Passed cold OAuth registration, consent TTL, token renewal, cleanup, ingress limits, per-client token budgets, "
          "code-checked exchanges, per-address budgets with a shared ceiling, sign-in ceilings, scoped address rejection, "
          "and bounded budget tables.")


if __name__ == "__main__":
    asyncio.run(main())
