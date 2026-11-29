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
        for path in ("/", "/local-login", "/connections/login", "/connections/manage", auth.cookie_path):
            assert (await browser.get(path)).status_code == 404
            assert (await browser.post(path, data={"owner": owner, "password": "fixture"})).status_code == 404
        for headers in ({}, {"Tailscale-User-Login": "other-user"}, {"Tailscale-User-Login": auth.owner_login, "Host": "wrong.invalid"}):
            async with AsyncClient(transport=ASGITransport(private_app), headers=headers) as outsider:
                assert (await outsider.get(auth.owner_origin + auth.cookie_path)).status_code == 403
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
    else:
        private_app = app
        owner_browser = browser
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
        assert login.startswith((auth.owner_origin or origin) + auth.cookie_path + "local-login?")
        page = await owner_browser.get(login)
        assert page.status_code == 200, page.text
        assert page.headers["referrer-policy"] == "same-origin"
        assert "Path=" + auth.cookie_path in page.headers["set-cookie"]
        csrf = re.search("name=csrf value='([^']+)'", page.text)[1]
        form = {"action": action, "csrf": csrf}
        async with AsyncClient(transport=ASGITransport(private_app), headers=owner_browser.headers, base_url=origin) as other:
            assert (await other.post(login, data=form)).status_code == 403
        assert (await owner_browser.post(login, data={**form, "action":"approve","owner":owner,"password":"incorrect"})).status_code == 403
        form.update(owner=owner, password=password)
        response = await owner_browser.post(login, data=form, headers={"Origin": auth.owner_origin or origin})
        assert response.status_code == 303, response.text
        result = parse_qs(urlsplit(response.headers["location"]).query)
        assert result["state"] == [state] and result["iss"] == [issuer]
        assert (await owner_browser.post(login, data=form)).status_code == 400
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

    set_password()
    with patch.object(OAuthLimits, "retry_after", return_value=0):
        async with app.router.lifespan_context(app):
            discovery = (await browser.get("/.well-known/oauth-authorization-server")).json()
            assert discovery["authorization_response_iss_parameter_supported"] is True
            issuer = discovery["issuer"]
            assert issuer.rstrip("/") == origin
            protected = (await browser.get("/.well-known/oauth-protected-resource/mcp")).json()
            assert protected["resource"] == auth.resource and protected["authorization_servers"] == [issuer]
            assert (await register("https://unconfigured.invalid/callback")).status_code == 400
            client, other = [(await register(uri)).json()["client_id"] for uri in [first_uri, second_uri]]
            rejected = await browser.get("/authorize", params={
                "client_id": client, "redirect_uri": first_uri, "response_type": "code", "scope": "unavailable",
                "state": "check", "code_challenge": challenge, "code_challenge_method": "S256"})
            location = urlsplit(rejected.headers["location"])
            error = parse_qs(location.query)
            assert rejected.is_redirect and location._replace(query="").geturl() == first_uri
            assert error["iss"] == [issuer] and error["error"] == ["invalid_scope"] and error["state"] == ["check"]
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
            await check_portal(client, first_uri, other, second_uri)


    await browser.aclose()
    if owner_browser is not browser:
        await owner_browser.aclose()


with tempfile.TemporaryDirectory() as directory:
    os.environ.update(MCP_AUTH_MODE="local", FASTMCP_HOME=directory, MCP_PUBLIC_URL="https://notes.invalid",
                      VAULT_OWNER="test-owner")
    asyncio.run(exercise(Path(directory)))
print("Passed local owner setup/recovery, browser binding, approval/denial, PKCE, resource, three grants, restart persistence, rotation, revocation authenticated MCP discovery, owner portal login/logout/expiry/reset, private grant labels and activity, individual revocation, confirmed bulk revocation and owner isolation.")
