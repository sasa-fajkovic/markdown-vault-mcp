import base64
import hashlib
import os
import re
import secrets
import tempfile
from argparse import Namespace
from pathlib import Path
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qs, urlsplit

fixture = tempfile.TemporaryDirectory(prefix="notes-gateway-fixture-")
os.environ.update(MCP_AUTH_MODE="local", VAULT_OWNER="fixture", MCP_PUBLIC_URL="https://vault.invalid",
                  MCP_OWNER_URL="https://owner.invalid/approve", MCP_OWNER_SUBJECT="fixture",
                  MCP_OWNER_TAILSCALE_LOGIN="fixture@example.test", MCP_HERMES_READ_FOLDER="Examples/Shared", FASTMCP_HOME=str(Path(fixture.name) / "auth"),
                  OAUTH_MIN_FREE_BYTES="0", OAUTH_MIN_FREE_INODES="0")

import pytest
from fastmcp.server.auth import AccessToken
from private_owner import owner_app
from httpx2 import ASGITransport, AsyncClient

import policy
import server
import vaults

pytestmark = pytest.mark.own_process


def access(client):
    return AccessToken(token="fixture", client_id="fixture-client", scopes=["openid"],
                       claims={"sub": policy.OWNER, "notes_client": client, "notes_grant": "fixture-grant"})


async def enroll(client, owner):
    uri = "http://127.0.0.1:8768/callback"
    registration = {"redirect_uris": [uri], "client_name": "Hermes Agent", "application_type": "native",
                    "token_endpoint_auth_method": "none", "scope": "openid offline_access",
                    "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"]}
    invalid = await client.post("/register", json={**registration, "redirect_uris": [uri + "/foreign"]})
    assert invalid.status_code == 400
    registration_response = await client.post("/register", json=registration)
    assert registration_response.status_code == 201, registration_response.text
    client_id = registration_response.json()["client_id"]
    password = secrets.token_urlsafe(24)
    with patch("getpass.getpass", return_value=password):
        server.auth.manage(Namespace(action="set-password", owner=policy.OWNER))
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    state = secrets.token_urlsafe(24)
    assert (await client.get("/authorize")).status_code == 404
    start = await owner.get(server.auth.cookie_path + "authorize", params={"client_id": client_id, "redirect_uri": uri, "state": state,
        "scope": "openid offline_access", "resource": server.auth.resource, "response_type": "code",
        "code_challenge": challenge, "code_challenge_method": "S256"})
    login = start.headers["location"]
    assert login.startswith("https://owner.invalid/approve/local-login?")
    assert (await client.get("/local-login")).status_code == 404
    page = await owner.get(login)
    assert page.status_code == 200 and "Connect hermes" in page.text
    csrf = re.search("name=csrf value='([^']+)'", page.text)[1]
    authorized = await owner.post(login, data={"csrf": csrf, "action": "approve", "owner": policy.OWNER,
                                                "password": password, "label": "Synthetic Hermes"})
    redirected = urlsplit(authorized.headers["location"])
    assert redirected._replace(query="").geturl() == uri
    callback = parse_qs(redirected.query)
    assert callback["state"] == [state]
    exchange = await client.post("/token", data={"grant_type": "authorization_code", "client_id": client_id,
        "code": callback["code"][0], "code_verifier": verifier, "resource": server.auth.resource, "redirect_uri": uri})
    assert exchange.status_code == 200
    refreshed = await client.post("/token", data={"grant_type": "refresh_token", "client_id": client_id,
        "refresh_token": exchange.json()["refresh_token"], "resource": server.auth.resource})
    assert refreshed.status_code == 200
    return refreshed.json()["access_token"]


async def test_owner_approved_read_only_share(tmp_path):
    root = tmp_path / "vault"
    policy.DATABASE_PATH = Path(fixture.name) / "policy.sqlite"
    shared = root / "Examples/Shared"
    shared.mkdir(parents=True)
    (root / "AGENTS.md").write_text("RULE-OUTSIDE")
    (shared / "AGENTS.md").write_text("RULE-INSIDE")
    (root / "private.md").write_text("PRIVATE-SENTINEL")
    (shared / "note.md").write_text("PUBLIC-SENTINEL")
    (root / "IGNORE.md").write_text("/Examples/Shared/root-hidden.md\n/note.md\n")
    (shared / "IGNORE.md").write_text("folder-hidden.md\n")
    (shared / "root-hidden.md").write_text("ROOT-HIDDEN-SENTINEL")
    (shared / "folder-hidden.md").write_text("FOLDER-HIDDEN-SENTINEL")
    (shared / "link.md").symlink_to(root / "private.md")
    (shared / "link-dir").symlink_to(root, target_is_directory=True)
    with policy.database() as db:
        db.executemany("INSERT OR REPLACE INTO rules VALUES (?,?,?,?)",
                       [(policy.OWNER, "*", operation, "allow") for operation in policy.OPERATIONS])
    headers = {"Accept": "application/json, text/event-stream"}
    app = server.mcp.http_app(stateless_http=True, json_response=True, middleware=server.HTTP_MIDDLEWARE)
    private = owner_app(server.auth, server.oauth_middleware())
    with patch.object(vaults, "root", return_value=root):
        async with (
            app.router.lifespan_context(app),
            AsyncClient(transport=ASGITransport(app), base_url="https://vault.invalid") as client,
            AsyncClient(transport=ASGITransport(private), base_url="https://owner.invalid",
                        headers={"Tailscale-User-Login": "fixture@example.test"}) as owner,
        ):
            headers["Authorization"] = "Bearer " + await enroll(client, owner)

            async def tool(name, **arguments):
                response = await client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1,
                    "method": "tools/call", "params": {"name": name, "arguments": arguments}})
                response.raise_for_status()
                return response.json()["result"]

            assert server.CALLBACK_AGENTS["http://127.0.0.1:8768/callback"] == "hermes"
            listed = await tool("list_files", recursive=True)
            assert not listed["isError"], listed
            assert {item["path"] for item in listed["structuredContent"]["items"]} == {"AGENTS.md", "note.md"}
            assert (await tool("search", query="PRIVATE-SENTINEL"))["structuredContent"]["items"] == []
            assert (await tool("search", query="PUBLIC-SENTINEL"))["structuredContent"]["items"] == ["note.md"]
            note = await tool("read_file", path="note.md")
            assert "RULE-INSIDE" in str(note) and "RULE-OUTSIDE" not in str(note)
            assert note["structuredContent"]["content"] == "PUBLIC-SENTINEL"
            assert note["structuredContent"]["sync_status"]["reason"] == "shared_folder"
            assert (await tool("read_lines", path="note.md"))["structuredContent"]["content"] == "PUBLIC-SENTINEL"
            for sentinel, path in (("ROOT-HIDDEN-SENTINEL", "root-hidden.md"),
                                   ("FOLDER-HIDDEN-SENTINEL", "folder-hidden.md"), ("", "IGNORE.md")):
                if sentinel:
                    assert (await tool("search", query=sentinel))["structuredContent"]["items"] == []
                for operation in ("read_file", "read_lines"):
                    assert "[hidden]" in str(await tool(operation, path=path))
            for path in ("../private.md", "private.md", "/private.md", "link.md", "link-dir/private.md"):
                denied = await tool("read_file", path=path)
                assert denied["isError"] and "PRIVATE-SENTINEL" not in str(denied), denied
            for operation, arguments in (("create_file", {"path": "test.md", "content": "rejected"}),
                                         ("list_conflicts", {}), ("sync_status", {"path": "private.md"})):
                assert "[access_denied]" in str(await tool(operation, **arguments))
            assert not (shared / "test.md").exists()
            with patch.object(server, "HERMES_FOLDER", ("Examples", "Shared", "link-dir")):
                assert (await tool("list_files"))["isError"]
            with patch.object(server, "HERMES_FOLDER", ()):
                assert "[access_denied]" in str(await tool("list_files"))
            with patch.object(server.auth, "verify_token", AsyncMock(return_value=access("chatgpt"))):
                assert "private.md" in (await tool("list_files"))["structuredContent"]["items"]
