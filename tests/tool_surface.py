import asyncio
import base64
import logging
import os
import tempfile
import uuid
from pathlib import Path
from unittest.mock import AsyncMock, patch

os.environ.update(MCP_AUTH_MODE="oidc", OIDC_PROVIDER="nextcloud", OIDC_ISSUER="https://identity.invalid",
                  OIDC_ID="fixture-id", OIDC_SECRET="fixture-secret", OIDC_SUBJECT="fixture-subject",
                  MCP_PUBLIC_URL="https://gateway.invalid", MCP_EXTRA_INSTRUCTIONS="Fixture operator sentence.",
                  MCP_REJECTED_FOLDER_NAMES="Attachments, Inbox")

from fastmcp.server.auth import AccessToken
from fastmcp.server.auth.oidc_proxy import OIDCProxy
from httpx2 import ASGITransport, AsyncClient

import files
import policy
import vaults

UPSTREAM_CULL = "_maybe_cull_expired_state"
upstream_owner = next(cls for cls in OIDCProxy.__mro__ if UPSTREAM_CULL in vars(cls))
upstream_cull = vars(upstream_owner)[UPSTREAM_CULL]
delattr(upstream_owner, UPSTREAM_CULL)
try:
    with patch.object(logging.getLogger("notes.oauth"), "warning") as missing_cull_warning:
        import server
finally:
    setattr(upstream_owner, UPSTREAM_CULL, upstream_cull)


CLIENT = "claude"
READS = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}


def writes(destructive, idempotent):
    return {"readOnlyHint": False, "destructiveHint": destructive, "idempotentHint": idempotent, "openWorldHint": False}


EXPECTED = {
    **dict.fromkeys(["list_files", "search", "sync_status", "list_conflicts", "read_conflict_versions", "read_file",
                     "read_lines", "get_folder_instructions", "list_sections", "read_section"], READS),
    "create_file": writes(False, False),
    "create_log_entry": writes(False, True),
    "restore_file": writes(False, True),
    "edit_file": writes(True, False),
    "replace_section": writes(True, False),
    "move_file": writes(True, False),
    "merge_conflict": writes(True, False),
    "delete_file": writes(True, True),
}


def rejected(error, text, call, *args):
    try:
        call(*args)
    except error as caught:
        assert text in str(caught), str(caught)
        return
    raise AssertionError(f"{getattr(call, '__name__', call)} did not raise {error.__name__}")


async def check_listing():
    app = server.mcp.http_app(stateless_http=True, json_response=True, middleware=server.HTTP_MIDDLEWARE)
    token = AccessToken(token="fixture-access", client_id="fixture-client", scopes=["openid"],
                        claims={"sub": policy.OWNER, "notes_client": CLIENT})
    headers = {"Accept": "application/json, text/event-stream", "Authorization": "Bearer fixture-access"}
    with patch.object(server.auth, "verify_token", new=AsyncMock(return_value=token)):
        async with app.router.lifespan_context(app), AsyncClient(
                transport=ASGITransport(app), base_url="https://gateway.invalid") as client:
            async def call(method, params):
                response = await client.post("/mcp", headers=headers,
                                             json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
                assert response.status_code == 200, response.text[:300]
                return response.json()["result"]

            instructions = (await call("initialize", {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "fixture", "version": "1"}}))["instructions"]
            tools = {tool["name"]: tool for tool in (await call("tools/list", {}))["tools"]}
    assert "Excalidraw" not in instructions
    assert instructions.endswith("before making further edits. Fixture operator sentence."), instructions[-120:]
    assert set(tools) == set(EXPECTED), sorted(set(tools) ^ set(EXPECTED))
    for name, tool in tools.items():
        assert tool.get("annotations") == EXPECTED[name], (name, tool.get("annotations"))
    assert tools["create_file"]["description"].endswith(
        "Generic Attachments or Inbox folders and existing destinations are rejected.")
    assert tools["move_file"]["description"].endswith("Generic Attachments or Inbox folders are rejected as destinations.")


def check_cull():
    missing_cull_warning.assert_called_once()
    assert server.HTTP_MIDDLEWARE[0].kwargs["cull"]() is None
    assert server.expired_state_cull(server.auth) == server.auth._maybe_cull_expired_state


def check_instruction_limits():
    with patch.dict(os.environ, MCP_EXTRA_INSTRUCTIONS=""):
        assert server.operator_instructions() == ""
    with patch.dict(os.environ, MCP_EXTRA_INSTRUCTIONS="  " + "a" * 2000 + "  "):
        assert server.operator_instructions() == " " + "a" * 2000
    for text in ("a" * 2001, "First line\nSecond line", "Tab\tseparated"):
        with patch.dict(os.environ, MCP_EXTRA_INSTRUCTIONS=text):
            rejected(ValueError, "MCP_EXTRA_INSTRUCTIONS", server.operator_instructions)


def check_placement(vault):
    message = "Use a descriptive project or topic folder instead of a generic Attachments folder."
    rejected(ValueError, message, server.create_file, "Projects/Attachments/plan.md", "text")
    rejected(ValueError, "generic inbox folder", server.create_file, "projects/inbox/plan.md", "text")
    moved = server.create_file("Projects/Garden/plan.md", "text")
    rejected(ValueError, "generic ATTACHMENTS folder", server.move_file, moved["path"], "Notes/ATTACHMENTS/plan.md",
             moved["revision"])
    rejected(ValueError, message, server.create_log_entry, "Log/Attachments", str(uuid.uuid4()), "# Visit\n")
    assert not (vault / "Projects/Attachments").exists() and not (vault / "Log/Attachments").exists()
    with patch.dict(os.environ, MCP_REJECTED_FOLDER_NAMES="Projects/Attachments"):
        rejected(ValueError, "MCP_REJECTED_FOLDER_NAMES", files.rejected_folders)
    with patch.dict(os.environ, MCP_REJECTED_FOLDER_NAMES=""):
        assert files.rejected_folders() == []
        server.create_file("Projects/Attachments/plan.md", "text")
        server.move_file(moved["path"], "Notes/Attachments/plan.md", moved["revision"])
        entry = server.create_log_entry("Log/Attachments", str(uuid.uuid4()), "# Visit\n")
    assert (vault / "Projects/Attachments/plan.md").read_text() == "text"
    assert (vault / "Notes/Attachments/plan.md").read_text() == "text"
    assert (vault / entry["path"]).read_text() == "# Visit\n"


def check_binary_reads():
    path = "Projects/Design/plot.bin"
    data = bytes(range(128, 256))
    server.create_file(path, base64.b64encode(data).decode(), "base64")
    for call in (server.read_file, server.read_lines):
        rejected(ValueError, "The file is not UTF-8 text. Call read_file with encoding base64", call, path)
    assert base64.b64decode(server.read_file(path, "base64")["content"]) == data


def main():
    asyncio.run(check_listing())
    check_cull()
    check_instruction_limits()
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        vault = root / "vault"
        vault.mkdir()
        with (
            patch.object(policy, "DATABASE_PATH", root / "policy.sqlite"),
            patch.object(vaults, "root", return_value=vault),
            patch.object(server, "identity", return_value=(policy.OWNER, CLIENT)),
            patch.object(server.conflicts, "guard", return_value={"remote_deleted": True}),
            patch.object(server.conflicts, "status", return_value={"state": "no_known_conflict"}),
        ):
            with policy.database() as db:
                db.executemany("INSERT INTO rules VALUES (?,?,?,?)",
                               [(policy.OWNER, CLIENT, operation, "allow") for operation in policy.OPERATIONS])
            check_placement(vault)
            check_binary_reads()
    print("Tool annotations, operator instructions, opt-in folder rules, binary read errors and the OIDC cull fallback passed.")


if __name__ == "__main__":
    main()
