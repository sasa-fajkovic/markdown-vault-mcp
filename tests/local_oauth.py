import asyncio
import base64
import hashlib
import os
import re
import secrets
import tempfile
from argparse import Namespace
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from httpx2 import ASGITransport, AsyncClient


async def exercise(directory):
    import server
    from local_auth import LocalAuth
    from oauth_limits import OAuthLimits

    auth = server.auth
    assert isinstance(auth, LocalAuth) and auth.legacy is None
    owner = sorted(auth.subjects)[0]
    credentials = {}
    origin = auth.origin
    app = server.mcp.http_app(stateless_http=True, middleware=server.HTTP_MIDDLEWARE)
    browser = AsyncClient(transport=ASGITransport(app), base_url=origin)
    first_uri, second_uri = sorted(auth.callbacks, key=auth.callbacks.get)
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    password = secrets.token_urlsafe(30)
    def set_password():
        with patch("getpass.getpass", return_value=password):
            auth.manage(Namespace(action="set-password", owner=owner))

    async def register(uri, method="none"):
        return await browser.post("/register", json={"redirect_uris": [uri], "application_type": "web",
                                  "token_endpoint_auth_method": method, "grant_types": ["authorization_code", "refresh_token"]})

    async def connect(client, uri, action="approve", replay=False, headers=None):
        state = secrets.token_urlsafe(32)
        start = await browser.get("/authorize", params={
            "client_id": client, "redirect_uri": uri, "response_type": "code", "scope": "openid offline_access",
            "resource": auth.resource, "state": state, "code_challenge": challenge, "code_challenge_method": "S256"})
        assert start.is_redirect, start.text
        login = start.headers["location"]
        page = await browser.get(login)
        assert page.status_code == 200, page.text
        csrf = re.search("name=csrf value='([^']+)'", page.text)[1]
        form = {"action": action, "csrf": csrf}
        async with AsyncClient(transport=ASGITransport(app), base_url=origin) as other:
            assert (await other.post(login, data=form)).status_code == 403
        assert (await browser.post(login, data={**form, "action":"approve","owner":owner,"password":"incorrect"})).status_code == 403
        form.update(owner=owner, password=password)
        response = await browser.post(login, data=form)
        assert response.status_code == 303, response.text
        result = parse_qs(urlsplit(response.headers["location"]).query)
        assert result["state"] == [state] and result["iss"] == [issuer]
        assert (await browser.post(login, data=form)).status_code == 400
        if action == "deny":
            assert result["error"] == ["access_denied"]
            return
        data = {"grant_type": "authorization_code", "client_id": client, "code": result["code"][0],
                "redirect_uri": uri, "code_verifier": verifier, "resource": auth.resource, **credentials.get(client, {})}
        if headers:
            data.pop("client_id")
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

    set_password()
    with patch.object(OAuthLimits, "retry_after", return_value=0):
        async with browser, app.router.lifespan_context(app):
            issuer = (await browser.get("/.well-known/oauth-authorization-server")).json()["issuer"]
            assert issuer.rstrip("/") == origin
            assert (await browser.get("/.well-known/oauth-protected-resource/mcp")).json()["resource"] == auth.resource
            assert (await register("https://unconfigured.invalid/callback")).status_code == 400
            client, other = [(await register(uri)).json()["client_id"] for uri in [first_uri, second_uri]]
            confidential = (await register(first_uri, "client_secret_post")).json()
            credentials[confidential["client_id"]] = {"client_secret": confidential["client_secret"]}
            protected_pair = await connect(confidential["client_id"], first_uri)
            await tools(protected_pair, 200)
            basic = (await register(first_uri, "client_secret_basic")).json()
            encoded = base64.b64encode((basic["client_id"] + ":" + basic["client_secret"]).encode()).decode()
            basic_headers = {"Authorization": "Basic " + encoded}
            basic_pair = await connect(basic["client_id"], first_uri, headers=basic_headers)
            await tools(basic_pair, 200)
            assert (await browser.post("/revoke", headers=basic_headers, data={"token": basic_pair["access_token"]})).status_code == 200
            await tools(basic_pair, 401)
            await tools(await connect(client, first_uri, replay=True), 401)
            await connect(client, first_uri, action="deny")
            pairs = [await connect(client, first_uri), await connect(client, first_uri),
                     await connect(other, second_uri)]
            for pair in pairs:
                await tools(pair, 200)
            reopened = LocalAuth(origin, directory, auth.subjects, auth.callbacks, auth.claim_key)
            assert await reopened.load_access_token(pairs[0]["access_token"])
            assert (await renew(other, pairs[0])).json()["error"] == "invalid_grant"
            result = await browser.post("/revoke", data={"client_id":client, "token":pairs[0]["refresh_token"]})
            assert result.status_code == 200, result.text
            await tools(pairs[0],401)
            assert (await renew(client,pairs[0])).json()["error"] == "invalid_grant"
            for pair in pairs[1:]:
                await tools(pair,200)
            replacement = await connect(client,first_uri)
            rotated = await renew(client,replacement)
            assert rotated.status_code == 200, rotated.text
            await tools(rotated.json(),200)
            assert (await renew(client,replacement)).json()["error"] == "invalid_grant"
            await tools(rotated.json(),401)
            await tools(pairs[1],200)
            assert not await reopened.load_access_token(pairs[0]["access_token"])
            set_password()
            for pair in pairs[1:]:
                await tools(pair,401)
            new_pair = await connect(other,second_uri)
            await tools(new_pair,200)
            with auth.db() as db:
                gid = db.execute("SELECT id FROM grants").fetchone()[0]
            auth.manage(Namespace(action="revoke",value=gid))
            await tools(new_pair,401)


with tempfile.TemporaryDirectory() as directory:
    os.environ.update(MCP_AUTH_MODE="local", FASTMCP_HOME=directory, MCP_PUBLIC_URL="https://notes.invalid",
                      VAULT_OWNER="test-owner")
    asyncio.run(exercise(Path(directory)))
print("Passed local owner setup/recovery, browser binding, approval/denial, PKCE, resource, three grants, restart persistence, rotation, revocation and authenticated MCP discovery.")
