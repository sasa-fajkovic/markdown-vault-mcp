import asyncio
import base64
import importlib.util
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


def rejected(error, text, call, *args, **kwargs):
    try:
        call(*args, **kwargs)
    except error as caught:
        assert text in str(caught), str(caught)
        return str(caught)
    raise AssertionError(f"{getattr(call, '__name__', call)} did not raise {error.__name__}")


def load_server(**environment):
    spec = importlib.util.spec_from_file_location("server_variant", server.__file__)
    module = importlib.util.module_from_spec(spec)
    with patch.dict(os.environ, {key: value for key, value in environment.items() if value is not None}):
        for key, value in environment.items():
            if value is None:
                del os.environ[key]
        spec.loader.exec_module(module)
    return module


async def listing(module):
    app = module.mcp.http_app(stateless_http=True, json_response=True, middleware=module.HTTP_MIDDLEWARE)
    token = AccessToken(token="fixture-access", client_id="fixture-client", scopes=["openid"],
                        claims={"sub": policy.OWNER, "notes_client": CLIENT})
    headers = {"Accept": "application/json, text/event-stream", "Authorization": "Bearer fixture-access"}
    with patch.object(module.auth, "verify_token", new=AsyncMock(return_value=token)):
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
    return instructions, tools


async def check_listing():
    instructions, tools = await listing(server)
    defaults, default_tools = await listing(load_server(MCP_EXTRA_INSTRUCTIONS=None, MCP_REJECTED_FOLDER_NAMES=None))
    assert "Excalidraw" not in defaults
    assert defaults.endswith("verify the mirror content before making further edits."), defaults[-120:]
    assert instructions == defaults + " Fixture operator sentence.", instructions[-120:]
    assert set(tools) == set(default_tools) == set(EXPECTED), sorted(set(tools) ^ set(EXPECTED))
    for name, tool in tools.items():
        assert tool.get("annotations") == default_tools[name].get("annotations") == EXPECTED[name], name
        if name not in {"create_file", "move_file"}:
            assert tool["description"] == default_tools[name]["description"], name
    distinct = " A name that differs from an existing file or non-empty folder only by letter case or Unicode form is rejected."
    case_rename = (" A destination name that differs from an existing file or non-empty folder only by letter case or Unicode form"
                   " is rejected. To change only the case of a name, move the file to a different name, wait until"
                   " sync_status on the old path shows remote_deleted true or remote_document false, then move it"
                   " to the final name. For a folder name, first move every file out of the folder.")
    assert tools["create_file"]["description"].endswith(
        "link them relative to the note. Generic Attachments or Inbox folders and existing destinations are rejected."
        + distinct)
    assert tools["move_file"]["description"].endswith(
        "use the relevant project or topic folder. Generic Attachments or Inbox folders are rejected as destinations."
        + case_rename)
    assert default_tools["create_file"]["description"].endswith(
        "link them relative to the note. Existing destinations are rejected." + distinct)
    assert default_tools["move_file"]["description"].endswith("use the relevant project or topic folder." + case_rename)
    for name in ("create_file", "move_file"):
        assert not any(word in default_tools[name]["description"] for word in ("Generic", "Attachments", "Inbox")), name


def check_cull():
    missing_cull_warning.assert_called_once()
    assert server.HTTP_MIDDLEWARE[0].kwargs["cull"]() is None
    assert server.expired_state_cull(server.auth) == server.auth._maybe_cull_expired_state


def check_instruction_limits():
    with patch.dict(os.environ, MCP_EXTRA_INSTRUCTIONS=""):
        assert server.operator_instructions() == ""
    with patch.dict(os.environ, MCP_EXTRA_INSTRUCTIONS="  " + "a" * 2000 + "  "):
        assert server.operator_instructions() == " " + "a" * 2000
    with patch.dict(os.environ, MCP_EXTRA_INSTRUCTIONS="Écris les notes en français, café à 2 €."):
        assert server.operator_instructions() == " Écris les notes en français, café à 2 €."
    hidden = [f"Hidden{character}text" for character in "\x7f\u0085\u009b  ‮​﻿"]
    for text in ("a" * 2001, "First line\nSecond line", "Tab\tseparated", *hidden):
        with patch.dict(os.environ, MCP_EXTRA_INSTRUCTIONS=text):
            rejected(ValueError, "MCP_EXTRA_INSTRUCTIONS", server.operator_instructions)
    rejected(ValueError, "MCP_EXTRA_INSTRUCTIONS", load_server, MCP_EXTRA_INSTRUCTIONS="Hidden‮text")


def check_folder_names():
    assert all(files.folder_key(chr(code) * 2) == (chr(code) * 2).strip().casefold() for code in range(32, 127))
    for value in (".", "..", ".obsidian", "x\\y", "a\nb", "Projects/Attachments", "Attachments, .trash"):
        with patch.dict(os.environ, MCP_REJECTED_FOLDER_NAMES=value):
            rejected(ValueError, "MCP_REJECTED_FOLDER_NAMES", files.rejected_folders)
            rejected(ValueError, "MCP_REJECTED_FOLDER_NAMES", files.check_placement, "Projects/plan.md")
    rejected(ValueError, "MCP_REJECTED_FOLDER_NAMES", load_server, MCP_REJECTED_FOLDER_NAMES=".obsidian")
    composed, decomposed = "Café", "Café"
    message = f"Use a descriptive project or topic folder instead of a generic {composed} folder."
    with patch.dict(os.environ, MCP_REJECTED_FOLDER_NAMES=f" {decomposed} , Attachments, attachments,"):
        assert files.rejected_folders() == [composed, "Attachments"]
        for folder in (composed, decomposed, "CAFÉ", "café"):
            assert rejected(ValueError, message, files.check_placement, f"Projects/{folder}/plan.md") == message
        files.check_placement("Projects/Cafe/plan.md")


def check_auth_settings():
    explicit = "Set OIDC_ISSUER for MCP_AUTH_MODE=oidc"
    assert rejected(ValueError, explicit, load_server, OIDC_ISSUER=None) == explicit
    assert rejected(ValueError, explicit, load_server, OIDC_ISSUER=None, MCP_AUTH_MODE=None) == (
        explicit + ", inferred because OIDC_ID is set and MCP_AUTH_MODE is empty")
    rejected(ValueError, "Set OIDC_ISSUER, OIDC_ID, OIDC_SECRET for MCP_AUTH_MODE=oidc", load_server,
             OIDC_ISSUER=None, OIDC_ID=None, OIDC_SECRET=None)
    spec = importlib.util.spec_from_file_location("policy_variant", policy.__file__)
    for value in ("Local", "OIDC", "local ", "none"):
        with patch.dict(os.environ, MCP_AUTH_MODE=value, VAULT_OWNER="fixture-subject"):
            rejected(ValueError, f"Set MCP_AUTH_MODE to local, oidc or migration, not {value!r}",
                     spec.loader.exec_module, importlib.util.module_from_spec(spec))


def check_placement(vault):
    message = "Use a descriptive project or topic folder instead of a generic Attachments folder."
    for folder in ("Attachments", "ATTACHMENTS", "attachments", "aTTachments", " attachments "):
        assert rejected(ValueError, message, server.create_file, f"Projects/{folder}/plan.md", "text") == message
    inbox = "Use a descriptive project or topic folder instead of a generic Inbox folder."
    assert rejected(ValueError, inbox, server.create_file, "projects/INBOX/plan.md", "text") == inbox
    moved = server.create_file("Projects/Garden/plan.md", "text")
    assert rejected(ValueError, message, server.move_file, moved["path"], "Notes/ATTACHMENTS/plan.md",
                    moved["revision"]) == message
    assert rejected(ValueError, message, server.create_log_entry, "Log/attachments", str(uuid.uuid4()),
                    "# Visit\n") == message
    assert not any((vault / folder).exists() for folder in ("Projects/Attachments", "Notes", "Log"))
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
    check_folder_names()
    check_auth_settings()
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
    print("Tool annotations, operator instructions, opt-in folder rules, auth mode and OIDC setting errors, binary read "
          "errors and the OIDC cull fallback passed.")


if __name__ == "__main__":
    main()
