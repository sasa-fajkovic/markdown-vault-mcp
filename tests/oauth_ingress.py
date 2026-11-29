import asyncio
import base64
import hashlib
import importlib
import os
import re
from contextlib import asynccontextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import AsyncMock, call, patch
from urllib.parse import parse_qs, urlsplit

from httpx2 import ASGITransport, AsyncClient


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
    print("Passed cold OAuth registration, consent TTL, token renewal, cleanup, and ingress limits.")


if __name__ == "__main__":
    asyncio.run(main())
