import asyncio
import base64
import errno
import hashlib
import hmac
import importlib.util
import io
import json
import logging
import os
import re
import tempfile
import uuid
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
from types import SimpleNamespace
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
import refusals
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
SENTINEL = "fixture-sentinel-4417"
TITLE_SENTINEL = "fixtureLogTitle4417"
ACCESS_TOKEN = "fixture-access-4417"
READS = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
NO_DELETE_RULE = ("The owner has not granted the delete operation to this agent. No rule is configured for this "
                  "operation, so ask the owner to add one.")
CODED = re.compile(r"\[([a-z0-9_]+)\] \S")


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
    note = "Projects/Design/legacy.md"
    revision = server.create_file(note, base64.b64encode(b"# Title\n\xff\n").decode(), "base64")["revision"]
    unreadable = "The file is not UTF-8 text. Call read_file with encoding base64 to read its bytes."
    assert rejected(ValueError, unreadable, server.list_sections, note) == unreadable
    assert rejected(ValueError, unreadable, server.read_section, note, 1, revision) == unreadable
    assert rejected(ValueError, unreadable, server.replace_section, note, 1, revision, "# Title\n") == unreadable


def check_observer_errors():
    class Connection:
        reason = None

        def __init__(self, host, timeout):
            self.status = 503

        def request(self, *args):
            pass

        def getresponse(self):
            if Connection.reason == "observer_timeout":
                raise TimeoutError("fixture observer timeout")
            return self

        def read(self, size=-1):
            return json.dumps({"reason": Connection.reason}).encode()

        def close(self):
            pass

    listing = "LiveSync conflict status unavailable: listing conflicts did not finish in time. Retry later."
    reconnect = "LiveSync conflict status unavailable. Retry after the mirror and CouchDB reconnect."
    with patch.object(server.conflicts, "ObserverConnection", Connection):
        for reason in ("couchdb_timeout", "deadline_exceeded", "observer_timeout"):
            Connection.reason = reason
            assert rejected(RuntimeError, listing, server.list_conflicts).endswith("check single paths with sync_status.")
            assert rejected(RuntimeError, reconnect, server.conflicts.request, "/status", path="Plan.md") == reconnect
        Connection.reason = "couchdb_unreachable"
        assert rejected(RuntimeError, reconnect, server.list_conflicts) == reconnect


class AuditRecords(logging.Handler):
    def __init__(self):
        super().__init__()
        self.records = []

    def emit(self, record):
        self.records.append(record)


def audit_record(line):
    event, _, rest = line.partition(" ")
    assert event.startswith("event=") and not any(mark in line for mark in "\n\r\x1b\u2028"), line
    fields, decoder, index = {"event": event.removeprefix("event=")}, json.JSONDecoder(), 0
    while index < len(rest):
        separator = rest.index("=", index)
        name = rest[index:separator]
        assert name.isidentifier() and name not in fields, line
        fields[name], index = decoder.raw_decode(rest, separator + 1)
        assert index == len(rest) or rest[index] == " ", line
        index += 1
    return fields


def expect(record, **fields):
    assert record.pop("event") == "tool_call", record
    assert isinstance(record.pop("elapsed_ms"), int), record
    assert record == fields, (record, fields)


def set_rule(operation, mode):
    with policy.database() as db:
        if mode is None:
            db.execute("DELETE FROM rules WHERE client=? AND operation=?", (CLIENT, operation))
        else:
            db.execute("INSERT OR REPLACE INTO rules VALUES (?,?,?,?)", (policy.OWNER, CLIENT, operation, mode))


def set_requests(status):
    with policy.database() as db:
        request, = db.execute("SELECT id FROM requests WHERE status='pending'").fetchall()
        db.execute("UPDATE requests SET status=? WHERE id=?", (status, request["id"]))
    return request["id"]


def observer(vault):
    def respond(endpoint, *, payload=None, **params):
        if endpoint == "/delete-base":
            return {"ready": True, "revision": "remote-base"}
        if endpoint == "/delete":
            (vault / payload["path"]).unlink()
            return {"remote_revision": "remote-deleted"}
        if endpoint == "/merge":
            return {"path": payload["path"], "remote_revision": "remote-merged", "sha256": "0" * 64, "branches": 1}
        if endpoint == "/conflicts":
            return {"conflicts": [{"path": f"Audit/{SENTINEL}.md", "branches": 2}], "unclassified": 0, "next": None}
        if endpoint == "/versions":
            return {"path": params["path"], "revisions": ["2-left", "2-right"], "versions": [
                {"revision": name, "deleted": False, "content": f"{SENTINEL} {name}.\n", "ctime": 1, "mtime": 1}
                for name in ("2-left", "2-right")]}
        raise AssertionError(endpoint)
    return respond


async def check_audit(vault):
    records = AuditRecords()
    logging.getLogger("notes.audit").addHandler(records)
    app = server.mcp.http_app(stateless_http=True, json_response=True, middleware=server.HTTP_MIDDLEWARE)
    token = AccessToken(token=ACCESS_TOKEN, client_id="fixture-client", scopes=["openid"],
                        claims={"sub": policy.OWNER, "notes_client": CLIENT})
    headers = {"Accept": "application/json, text/event-stream", "Authorization": "Bearer " + ACCESS_TOKEN}
    who = {"agent": CLIENT, "grant": None, "client": "fixture-client"}
    allowed = {**who, "decision": "allow"}
    with patch.object(server.auth, "verify_token", new=AsyncMock(return_value=token)):
        async with app.router.lifespan_context(app), AsyncClient(
                transport=ASGITransport(app), base_url="https://gateway.invalid") as client:
            async def send(tool, arguments):
                response = await client.post("/mcp", headers=headers, json={
                    "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": arguments}})
                assert response.status_code == 200, response.text[:300]
                return response.json()["result"]

            async def call(tool, **arguments):
                start = len(records.records)
                result = await send(tool, arguments)
                added = records.records[start:]
                assert len(added) == 1, [record.getMessage() for record in added]
                assert added[0].levelno == logging.INFO
                return result, audit_record(added[0].getMessage())

            (vault / "Audit").mkdir()
            (vault / "Audit/AGENTS.md").write_text(f"Follow the {SENTINEL} conventions.\n")
            body = f"# Plan\n\n## Part\n{SENTINEL} body.\n"
            result, record = await call("create_file", path="Audit/Plan.md", content=body)
            revision = result["structuredContent"]["revision"]
            expect(record, tool="create_file", operation="create", path="Audit/Plan.md", content_chars=len(body),
                   outcome="ok", result_revision=revision, **allowed)

            result, record = await call("read_file", path="Audit/Plan.md")
            assert SENTINEL in result["structuredContent"]["content"]
            assert SENTINEL in result["structuredContent"]["folder_instructions"][0]["content"]
            expect(record, tool="read_file", operation="read", path="Audit/Plan.md", outcome="ok",
                   result_revision=revision, **allowed)

            result, record = await call("list_sections", path="Audit/Plan.md")
            section = result["structuredContent"]["sections"][1]["section_id"]
            expect(record, tool="list_sections", operation="read", path="Audit/Plan.md", outcome="ok",
                   result_revision=revision, **allowed)
            result, record = await call("read_section", path="Audit/Plan.md", section_id=section, revision=revision)
            assert SENTINEL in result["structuredContent"]["content"]
            expect(record, tool="read_section", operation="read", path="Audit/Plan.md", section_id=section,
                   revision=revision, outcome="ok", result_revision=revision, **allowed)

            result, record = await call("search", query=SENTINEL)
            assert "Audit/Plan.md" in result["structuredContent"]["result"]
            expect(record, tool="search", operation="search", query_chars=len(SENTINEL), outcome="ok", **allowed)
            result, record = await call("list_files", folder="Audit", recursive=True)
            expect(record, tool="list_files", operation="list", folder="Audit", outcome="ok", **allowed)

            edited = f"# Plan\n\n## Part\n{SENTINEL} edited.\n"
            result, record = await call("edit_file", path="Audit/Plan.md", revision=revision, content=edited)
            current = result["structuredContent"]["revision"]
            expect(record, tool="edit_file", operation="edit", path="Audit/Plan.md", revision=revision,
                   content_chars=len(edited), outcome="ok", result_revision=current, **allowed)
            result, record = await call("edit_file", path="Audit/Plan.md", revision=revision, content=SENTINEL)
            assert result["isError"] and "The file changed" in result["content"][0]["text"]
            assert result["content"][0]["text"] == "[stale_revision] The file changed. Read the latest revision first."
            expect(record, tool="edit_file", operation="edit", path="Audit/Plan.md", revision=revision,
                   content_chars=len(SENTINEL), outcome="stale_revision", error="FileChanged", code="stale_revision",
                   **allowed)

            replacement = f"## Part\n{SENTINEL} replaced.\n"
            result, record = await call("replace_section", path="Audit/Plan.md", section_id=section, revision=current,
                                        content=replacement)
            previous, current = current, result["structuredContent"]["revision"]
            expect(record, tool="replace_section", operation="edit", path="Audit/Plan.md", section_id=section,
                   revision=previous, content_chars=len(replacement), outcome="ok", result_revision=current, **allowed)

            result, record = await call("move_file", path="Audit/Plan.md", destination="Audit/Moved.md", revision=current)
            previous, current = current, result["structuredContent"]["revision"]
            expect(record, tool="move_file", operation="move", path="Audit/Plan.md", destination="Audit/Moved.md",
                   revision=previous, outcome="ok", result_revision=current, **allowed)

            with patch.object(server.conflicts, "request", side_effect=observer(vault)):
                result, record = await call("delete_file", path="Audit/Moved.md", revision=current)
                ticket = result["structuredContent"]["restore_id"]
                expect(record, tool="delete_file", operation="delete", path="Audit/Moved.md", revision=current,
                       outcome="ok", restore_id=ticket, sync_status="confirmed", remote_revision="remote-deleted",
                       **allowed)
                result, record = await call("restore_file", restore_id=ticket)
                expect(record, tool="restore_file", operation="restore", restore_id=ticket, path="Audit/Moved.md",
                       outcome="ok", status="restored", **allowed)
                revisions = [f"{index}-fixture" for index in range(20)]
                merged = f"{SENTINEL} merged.\n"
                result, record = await call("merge_conflict", path="Audit/Moved.md", revisions=revisions, content=merged)
                expect(record, tool="merge_conflict", operation="edit", path="Audit/Moved.md", revisions=revisions[:16],
                       content_chars=len(merged), outcome="ok", remote_revision="remote-merged",
                       truncated=["revisions"], **allowed)
                result, record = await call("list_conflicts", bookmark=SENTINEL)
                assert result["structuredContent"]["conflicts"][0]["path"] == f"Audit/{SENTINEL}.md"
                expect(record, tool="list_conflicts", operation="list", outcome="ok", **allowed)
                result, record = await call("read_conflict_versions", path="Audit/Moved.md")
                assert SENTINEL in result["structuredContent"]["versions"][0]["content"]
                expect(record, tool="read_conflict_versions", operation="read", path="Audit/Moved.md", outcome="ok",
                       **allowed)
            current = (await call("read_file", path="Audit/Moved.md"))[0]["structuredContent"]["revision"]
            result, record = await call("read_lines", path="Audit/Moved.md")
            assert SENTINEL in result["structuredContent"]["content"]
            expect(record, tool="read_lines", operation="read", path="Audit/Moved.md", outcome="ok",
                   result_revision=current, **allowed)
            result, record = await call("get_folder_instructions", path="Audit/Moved.md")
            assert SENTINEL in result["structuredContent"]["result"][0]["content"]
            expect(record, tool="get_folder_instructions", operation="read", path="Audit/Moved.md", outcome="ok",
                   **allowed)
            entry = str(uuid.uuid4())
            note = f"# {TITLE_SENTINEL}\n{SENTINEL} body.\n"
            result, record = await call("create_log_entry", folder="Audit/Log", entry_id=entry, content=note)
            assert TITLE_SENTINEL in result["structuredContent"]["path"]
            expect(record, tool="create_log_entry", operation="create", folder="Audit/Log", entry_id=entry,
                   content_chars=len(note), outcome="ok", result_revision=result["structuredContent"]["revision"],
                   **allowed)
            result, record = await call("create_file", path="Audit/Binary.md", content="not base64!", encoding="base64")
            assert result["isError"]
            assert result["content"][0]["text"] == "[invalid_base64] The content is not valid base64."
            expect(record, tool="create_file", operation="create", path="Audit/Binary.md", content_chars=11,
                   outcome="refused", error="binascii.Error", code="invalid_base64", **allowed)

            upstream = AccessToken(token="fixture-upstream", client_id="fixture-client", scopes=["openid"],
                                   claims={"sub": policy.OWNER, "notes_grant": "fixture-upstream-grant"})
            registration = SimpleNamespace(redirect_uris=["https://claude.ai/api/mcp/auth_callback"])
            issuer = SimpleNamespace(verify_token=lambda token: {"client_id": "fixture-client"})
            with (patch.object(OIDCProxy, "load_access_token", new=AsyncMock(return_value=upstream)),
                  patch.object(server.VaultAuth, "jwt_issuer", new=issuer),
                  patch.object(server.auth, "get_client", new=AsyncMock(return_value=registration))):
                loaded = await server.auth.load_access_token("fixture-upstream")
            assert loaded.claims == {"sub": policy.OWNER, "notes_client": CLIENT}, loaded.claims
            with patch.object(server.auth, "verify_token", new=AsyncMock(return_value=loaded)):
                result, record = await call("list_files", folder="Audit")
            expect(record, tool="list_files", operation="list", folder="Audit", outcome="ok", **allowed)

            set_rule("delete", "deny")
            result, record = await call("delete_file", path="Audit/Moved.md", revision=current)
            assert result["isError"] and "Denied by your rule" in result["content"][0]["text"]
            assert result["content"][0]["text"] == "[denied] Denied by your rule for this operation"
            expect(record, tool="delete_file", operation="delete", path="Audit/Moved.md", revision=current,
                   outcome="denied", error="PermissionError", code="denied", **{**allowed, "decision": "deny"})
            set_rule("delete", None)
            result, record = await call("delete_file", path="Audit/Moved.md", revision=current)
            assert result["isError"] and result["content"][0]["text"] == "[no_rule] " + NO_DELETE_RULE, result
            expect(record, tool="delete_file", operation="delete", path="Audit/Moved.md", revision=current,
                   outcome="denied", error="PermissionError", code="no_rule", **{**allowed, "decision": "no_rule"})
            set_rule("restore", "deny")
            result, record = await call("restore_file", restore_id=ticket)
            assert result["isError"] and "Denied by your rule" in result["content"][0]["text"]
            expect(record, tool="restore_file", operation="restore", restore_id=ticket, path="Audit/Moved.md",
                   outcome="denied", error="PermissionError", code="denied", **{**allowed, "decision": "deny"})
            set_rule("restore", "allow")

            set_rule("edit", "ask")
            approval = f"{SENTINEL} approval.\n"
            result, record = await call("edit_file", path="Audit/Moved.md", revision=current, content=approval)
            request = set_requests("approved")
            assert result["isError"] and request in result["content"][0]["text"]
            assert result["content"][0]["text"] == (f"[approval_required] Owner approval required for {request}. "
                                                    "Retry the identical call after approval.")
            asked = {"tool": "edit_file", "operation": "edit", "path": "Audit/Moved.md", "revision": current,
                     "content_chars": len(approval), **who}
            expect(record, **asked, decision="ask_pending", request=request, outcome="approval_required",
                   error="PermissionError", code="approval_required")
            result, record = await call("edit_file", path="Audit/Moved.md", revision=current, content=approval)
            previous, current = current, result["structuredContent"]["revision"]
            expect(record, **asked, decision="ask_approved", request=request, outcome="ok", result_revision=current)
            asked["revision"] = current
            await call("edit_file", path="Audit/Moved.md", revision=current, content=approval)
            request = set_requests("declined")
            result, record = await call("edit_file", path="Audit/Moved.md", revision=current, content=approval)
            assert result["isError"] and "declined" in result["content"][0]["text"]
            assert result["content"][0]["text"] == "[approval_declined] The owner declined this request"
            expect(record, **asked, decision="ask_declined", request=request, outcome="denied", error="PermissionError",
                   code="approval_declined")
            set_rule("edit", "allow")

            with patch.object(server.files, "snapshot", side_effect=RuntimeError(f"fixture failure {SENTINEL}")):
                result, record = await call("read_file", path="Audit/Moved.md")
            assert result["isError"]
            assert result["content"][0]["text"] == f"[internal_error] Error calling tool 'read_file': fixture failure {SENTINEL}"
            expect(record, tool="read_file", operation="read", path="Audit/Moved.md", outcome="error",
                   error="RuntimeError", code="internal_error", **allowed)

            hostile = 'Audit/Evil".md\nevent=tool_call tool="delete_file" outcome="ok"\r\x1b[31m\u2028'
            result, record = await call("read_file", path=hostile)
            assert result["isError"]
            assert result["content"][0]["text"] == "[invalid_path] Use a relative vault path with visible file and folder names"
            expect(record, tool="read_file", operation="read", path=hostile, outcome="refused", error="ValueError",
                   code="invalid_path", **allowed)
            quoted = 'Audit/Say "hello".md'
            result, record = await call("create_file", path=quoted, content=SENTINEL)
            expect(record, tool="create_file", operation="create", path=quoted, content_chars=len(SENTINEL),
                   outcome="ok", result_revision=result["structuredContent"]["revision"], **allowed)
            long_path = "Audit/" + "x" * 5000 + ".md"
            result, record = await call("sync_status", path=long_path)
            expect(record, tool="sync_status", operation="read", path=long_path[:512], truncated=["path"],
                   outcome="ok", **allowed)

            result, record = await call("read_file", path={"nested": SENTINEL})
            assert result["isError"] and result["content"][0]["text"].startswith(
                "[invalid_argument] 1 validation error for call[read_file]\npath\n"), result
            expect(record, tool="read_file", operation=None, path={"type": "dict"}, outcome="invalid_argument",
                   error="ValidationError", code="invalid_argument", **{**who, "decision": None})
            result, record = await call("no_such_tool", path="Audit/Moved.md")
            assert result["isError"]
            assert result["content"][0]["text"] == "[unknown_tool] Unknown tool: 'no_such_tool'"
            expect(record, tool="no_such_tool", operation=None, path="Audit/Moved.md", outcome="not_found",
                   error="NotFoundError", code="unknown_tool", **{**who, "decision": None})

            start = len(records.records)
            with patch.object(server, "audit_fields", side_effect=RuntimeError(SENTINEL)):
                result = await send("read_file", {"path": "Audit/Moved.md"})
            assert not result["isError"] and result["structuredContent"]["revision"] == current
            unrecorded, = records.records[start:]
            assert unrecorded.levelno == logging.ERROR
            assert audit_record(unrecorded.getMessage()) == {
                "event": "tool_call_unrecorded", "tool": "read_file", "error": "RuntimeError"}

            start = len(records.records)
            with patch.object(server.tool_audit, "info", side_effect=RuntimeError(SENTINEL)):
                result = await send("read_file", {"path": "Audit/Moved.md"})
                assert not result["isError"] and result["structuredContent"]["revision"] == current
                set_rule("delete", "deny")
                result = await send("delete_file", {"path": "Audit/Moved.md", "revision": current})
                assert result["isError"] and "Denied by your rule" in result["content"][0]["text"], result
                set_rule("delete", "allow")
                result = await send("create_file", {"path": "Audit/Logged.md", "content": "logged\n"})
                assert not result["isError"] and (vault / "Audit/Logged.md").read_text() == "logged\n", result
            assert [(record.levelno, audit_record(record.getMessage())) for record in records.records[start:]] == [
                (logging.ERROR, {"event": "tool_call_unrecorded", "tool": tool, "error": "RuntimeError"})
                for tool in ("read_file", "delete_file", "create_file")]
            fallback = AuditRecords()
            broken = [patch.object(server.tool_audit, "info", side_effect=RuntimeError(SENTINEL)),
                      patch.object(server.tool_audit, "error", side_effect=RuntimeError(SENTINEL))]
            with broken[0], broken[1], patch.object(logging, "lastResort", fallback):
                result = await send("read_file", {"path": "Audit/Moved.md"})
                assert not result["isError"] and result["structuredContent"]["revision"] == current
                missing = await send("read_file", {"path": "Audit/Missing.md"})
            assert missing["isError"] and missing == await send("read_file", {"path": "Audit/Missing.md"})
            assert [(record.levelno, record.getMessage()) for record in fallback.records] == [
                (logging.ERROR, 'event=tool_call_unrecorded tool="read_file" error="RuntimeError"')] * 2
            broken = [patch.object(server.tool_audit, "info", side_effect=RuntimeError(SENTINEL)),
                      patch.object(server.tool_audit, "error", side_effect=RuntimeError(SENTINEL))]
            with broken[0], broken[1], patch.object(logging, "lastResort", None):
                result = await send("read_file", {"path": "Audit/Moved.md"})
            assert not result["isError"] and result["structuredContent"]["revision"] == current

            wide = "\U0001F600" * 600
            start = len(records.records)
            result = await send(wide, {**dict.fromkeys(("path", "destination", "folder", "restore_id", "entry_id",
                                                        "revision"), wide), "revisions": [wide] * 20,
                                       "section_id": 2 ** 62})
            assert result["isError"]
            line, = [record.getMessage() for record in records.records[start:]]
            assert len(line.encode()) < 8192, len(line.encode())
            cut = wide[:512 // len(json.dumps(wide[0])[1:-1])]
            expect(audit_record(line), tool=cut, operation=None, path=cut, destination=cut, folder=cut, restore_id=cut,
                   entry_id=cut, section_id=2 ** 62, revision=cut, revisions=[cut, cut], outcome="not_found",
                   error="NotFoundError", code="unknown_tool", truncated=["tool", "path", "destination", "folder", "restore_id", "entry_id",
                                                     "revision", "revisions"], **{**who, "decision": None})

            set_rule("delete", "deny")
            set_rule("move", "ask")
            unchanged = [("read_file", {"path": "Audit/Moved.md"}), ("list_files", {}), ("search", {"query": SENTINEL}),
                         ("delete_file", {"path": "Audit/Moved.md", "revision": current}),
                         ("move_file", {"path": "Audit/Moved.md", "destination": "Audit/Asked.md", "revision": current}),
                         ("edit_file", {"path": "Audit/Moved.md", "revision": previous, "content": SENTINEL}),
                         ("read_file", {"path": hostile}), ("read_file", {"path": 5}), ("no_such_tool", {})]
            audited = [await send(tool, arguments) for tool, arguments in unchanged]
            start = len(records.records)
            middleware = [item for item in server.mcp.middleware if not isinstance(item, server.ToolCallAudit)]
            with patch.object(server.mcp, "middleware", middleware):
                plain = [await send(tool, arguments) for tool, arguments in unchanged]
            assert audited == plain and len(records.records) == start, (audited, plain)
            set_rule("delete", "allow")
            set_rule("move", "allow")
    logging.getLogger("notes.audit").removeHandler(records)
    lines = [record.getMessage() for record in records.records]
    assert len(lines) > 30 and not any(secret in line for line in lines
                                       for secret in (SENTINEL, TITLE_SENTINEL, ACCESS_TOKEN))
    assert set(EXPECTED) <= {audit_record(line).get("tool") for line in lines}


class FakeObserver:
    replies = {}

    def __init__(self, host, timeout):
        self.endpoint = None

    def request(self, method, url, body=None, headers=None):
        self.endpoint = url.partition("?")[0]

    def getresponse(self):
        status, body = self.replies.get(self.endpoint, (200, json.dumps({"state": "no_known_conflict"})))
        return SimpleNamespace(status=status, read=io.BytesIO(body.encode()).read)

    def close(self):
        pass


def trash_receipt(vault, ticket, path, *suffixes):
    trash = vault / ".brain-mcp-trash"
    trash.mkdir(mode=0o700, exist_ok=True)
    (trash / (ticket + ".json")).write_text(json.dumps(path))
    for suffix in suffixes:
        (trash / (ticket + suffix)).write_bytes(b"fixture")


def signed_token(subject):
    return AccessToken(token=ACCESS_TOKEN, client_id="fixture-client", scopes=["openid"],
                       claims={"sub": subject, "notes_client": CLIENT})


@contextmanager
def watching():
    logs, audit = AuditRecords(), AuditRecords()
    watched = [logging.getLogger("fastmcp"), logging.getLogger()]
    level = watched[0].level
    watched[0].setLevel(logging.DEBUG)
    for logger in watched:
        logger.addHandler(logs)
    logging.getLogger("notes.audit").addHandler(audit)
    try:
        yield logs, audit
    finally:
        watched[0].setLevel(level)
        for logger in watched:
            logger.removeHandler(logs)
        logging.getLogger("notes.audit").removeHandler(audit)


@asynccontextmanager
async def serving(signed_in):
    app = server.mcp.http_app(stateless_http=True, json_response=True, middleware=server.HTTP_MIDDLEWARE)
    headers = {"Accept": "application/json, text/event-stream", "Authorization": "Bearer " + ACCESS_TOKEN}
    with patch.object(server.auth, "verify_token", new=AsyncMock(side_effect=lambda _: signed_in["token"])):
        async with app.router.lifespan_context(app), AsyncClient(
                transport=ASGITransport(app), base_url="https://gateway.invalid") as client:
            async def send(tool, arguments):
                response = await client.post("/mcp", headers=headers, json={
                    "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": arguments}})
                assert response.status_code == 200, response.text[:300]
                return response.json()["result"]
            yield send


async def failed(send, logs, audit, tool, arguments, detail, error):
    log_start, audit_start = len(logs.records), len(audit.records)
    result = await send(tool, arguments)
    prefix = f"[internal_error] Error calling tool {tool!r}: "
    text = result["content"][0]["text"]
    assert result["isError"] and len(result["content"]) == 1 and text.startswith(prefix), result
    shown = text.removeprefix(prefix)
    assert detail.fullmatch(shown) if isinstance(detail, re.Pattern) else shown == detail, (shown, detail)
    failures = [(record.name, record.getMessage(), bool(record.exc_info))
                for record in logs.records[log_start:] if record.levelno >= logging.ERROR]
    assert failures == [("fastmcp.server.server", f"Error calling tool {tool!r}", True)], failures
    line, = [record.getMessage() for record in audit.records[audit_start:]]
    record = audit_record(line)
    assert (record["tool"], record["outcome"], record["error"], record["code"]) == (
        tool, "error", error, "internal_error"), record
    assert shown not in line, line


@contextmanager
def drifting(suffix, change):
    real = os.fstat
    calls = []

    def fstat(descriptor):
        info = real(descriptor)
        if not os.readlink(f"/proc/self/fd/{descriptor}").endswith(suffix):
            return info
        calls.append(descriptor)
        return change(info, len(calls))

    with patch.object(files.os, "fstat", side_effect=fstat):
        yield
    assert calls, suffix


def moved_during_read(info, call):
    return info if call == 1 else SimpleNamespace(st_mode=info.st_mode, st_size=info.st_size,
                                                  st_mtime_ns=info.st_mtime_ns + 1)


def grew_during_read(info, call):
    return SimpleNamespace(st_mode=info.st_mode, st_size=1, st_mtime_ns=info.st_mtime_ns) if call == 1 else info


def descriptors():
    return len(os.listdir("/proc/self/fd"))


def raised(call, *args, **kwargs):
    try:
        call(*args, **kwargs)
    except OSError as error:
        return str(error)
    raise AssertionError(f"{call} did not fail")


async def check_error_codes(vault):
    owner, stranger = signed_token(policy.OWNER), signed_token("fixture-stranger")
    signed_in = {"token": owner}
    produced = set()
    with watching() as (logs, audit):
        async with serving(signed_in) as send:
            async def refused(code, tool, arguments, sentence, outcome, error, *, decision="allow", prefix=False):
                log_start, audit_start = len(logs.records), len(audit.records)
                result = await send(tool, arguments)
                text = result["content"][0]["text"]
                expected = "[" + code + "] " + (sentence() if callable(sentence) else sentence)
                assert result["isError"] and CODED.match(text) and len(result["content"]) == 1, result
                assert text.startswith(expected) if prefix else text == expected, (text, expected)
                named = [value for name, value in arguments.items() if name in ("path", "destination")]
                secrets = [*re.findall("[0-9a-f]{32}", text),
                           *(value.rpartition("/")[2] for value in named if isinstance(value, str))]
                added = logs.records[log_start:]
                assert not any(record.levelno >= logging.ERROR or record.exc_info for record in added), [
                    (record.name, record.getMessage()) for record in added]
                shown = [record.getMessage() for record in added if record.levelno >= logging.INFO]
                assert not any(secret in message for message in shown for secret in secrets), shown
                calls = [(record.name, record.levelno) for record in added
                         if record.getMessage() == f"Error calling tool {tool!r}"]
                warnings = [(record.levelno, record.getMessage().partition(":")[0]) for record in added
                            if record.name.startswith("fastmcp") and record.levelno >= logging.INFO]
                if error == "ValidationError":
                    assert (calls, warnings) == ([], [(logging.WARNING, f"Invalid arguments for tool {tool!r}")])
                elif error == "NotFoundError":
                    assert (calls, warnings) == ([], []), (calls, warnings)
                else:
                    assert (calls, warnings) == ([("fastmcp.server.server", logging.DEBUG)], []), (calls, warnings)
                line, = [record.getMessage() for record in audit.records[audit_start:]]
                record = audit_record(line)
                assert (record["tool"], record["outcome"], record["error"], record["code"], record["decision"]) == (
                    tool, outcome, error, code, decision), record
                assert expected.partition("] ")[2] not in line, line
                produced.add(code)

            codes = vault / "Codes"
            codes.mkdir()
            (codes / "Plan.md").write_text("# Plan\n\nbody\n\n# Next\n\nmore\n")
            (codes / "Binary.md").write_bytes(b"# \xff\n")
            (codes / "Folder").mkdir()
            (codes / "Folder/inner.md").write_text("inner\n")
            os.symlink("Plan.md", codes / "Link.md")
            os.symlink("Folder", codes / "FolderLink")
            os.mkfifo(codes / "Pipe.md")
            plan = {"path": "Codes/Plan.md"}
            revision = (await send("read_file", plan))["structuredContent"]["revision"]
            edit = {**plan, "revision": revision, "content": "changed\n"}

            signed_in["token"] = stranger
            await refused("access_denied", "read_file", plan, "Access denied", "denied", "PermissionError",
                          decision=None)
            signed_in["token"] = owner
            set_rule("delete", "deny")
            await refused("denied", "delete_file", {**plan, "revision": revision},
                          "Denied by your rule for this operation", "denied", "PermissionError", decision="deny")
            set_rule("delete", None)
            await refused("no_rule", "delete_file", {**plan, "revision": revision}, NO_DELETE_RULE, "denied",
                          "PermissionError", decision="no_rule")
            set_rule("delete", "allow")
            set_rule("edit", "ask")

            def pending():
                with policy.database() as db:
                    request, = db.execute("SELECT id FROM requests WHERE status='pending'").fetchall()
                return request["id"]

            await refused("approval_required", "edit_file", edit, lambda: f"Owner approval required for {pending()}. "
                          "Retry the identical call after approval.", "approval_required", "PermissionError",
                          decision="ask_pending")
            set_requests("declined")
            await refused("approval_declined", "edit_file", edit, "The owner declined this request", "denied",
                          "PermissionError", decision="ask_declined")
            set_rule("edit", "allow")

            await refused("invalid_argument", "list_files", {"limit": 0},
                          "Use a nonnegative offset and a limit between 1 and 200", "invalid_argument", "ValueError")
            await refused("invalid_argument", "create_log_entry", {"folder": "Codes/Log", "entry_id": "entry-1",
                                                                   "content": "# Entry\n"},
                          "Use a UUID for entry_id, in the form xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx.",
                          "invalid_argument", "ValueError")
            await refused("invalid_argument", "read_file", {"path": {"nested": SENTINEL}},
                          "1 validation error for call[read_file]\npath\n", "invalid_argument", "ValidationError",
                          decision=None, prefix=True)
            await refused("unknown_tool", "no_such_tool", plan, "Unknown tool: 'no_such_tool'", "not_found",
                          "NotFoundError", decision=None)
            await refused("invalid_path", "read_file", {"path": ".obsidian/Plan.md"},
                          "Use a relative vault path with visible file and folder names", "refused", "ValueError")
            await refused("not_found", "read_file", {"path": "Codes/Missing.md"},
                          "Nothing exists at this path. Check the name with list_files or search.", "not_found",
                          "FileNotFoundError")
            linked = "A folder in this path is a file or a symbolic link."
            await refused("not_found", "read_file", {"path": "Codes/Plan.md/Inner.md"}, linked, "not_found",
                          "NotADirectoryError")
            await refused("not_found", "read_file", {"path": "Codes/FolderLink/inner.md"}, linked, "not_found",
                          "NotADirectoryError")
            await refused("not_found", "list_files", {"folder": "Codes/FolderLink"}, linked, "not_found",
                          "NotADirectoryError")
            await refused("not_found", "create_file", {"path": "Codes/FolderLink/z.md", "content": "x"}, linked,
                          "not_found", "NotADirectoryError")
            for instructions in ("Codes/Plan.md/x.md", "Codes/FolderLink/x.md"):
                await refused("not_found", "get_folder_instructions", {"path": instructions}, linked, "not_found",
                              "NotADirectoryError")
            await refused("not_found", "restore_file", {"restore_id": "0" * 32}, "No deleted file has this restore ID.",
                          "not_found", "FileNotFoundError")
            await refused("not_a_file", "read_file", {"path": "Codes/Folder"}, "This path is a folder, not a file.",
                          "refused", "IsADirectoryError")
            opened_before = descriptors()
            for _ in range(50):
                assert (await send("read_file", {"path": "Codes/Folder"}))["isError"]
            assert descriptors() == opened_before, (opened_before, descriptors())
            await refused("not_a_file", "read_file", {"path": "Codes/Link.md"}, "This path is a symbolic link, which "
                          "the gateway does not follow.", "refused", "OSError")
            await refused("not_a_file", "read_file", {"path": "Codes/Pipe.md"}, "This path is not a regular file.",
                          "refused", "ValueError")
            await refused("already_exists", "create_file", {**plan, "content": "x"},
                          "A file or folder already exists at the target path.", "conflict", "FileExistsError")
            (codes / "Mover.md").write_text("mover\n")
            mover = {"path": "Codes/Mover.md",
                     "revision": (await send("read_file", {"path": "Codes/Mover.md"}))["structuredContent"]["revision"]}
            for occupied in ("Codes/Plan.md", "Codes/Folder", "Codes/Link.md", "Codes/Pipe.md"):
                await refused("already_exists", "move_file", {**mover, "destination": occupied}, files.EXISTS,
                              "conflict", "FileExistsError")
            assert (codes / "Mover.md").read_text() == "mover\n" and (codes / "Folder/inner.md").exists()
            await refused("rejected_folder", "create_file", {"path": "Codes/Inbox/Note.md", "content": "x"},
                          "Use a descriptive project or topic folder instead of a generic Inbox folder.", "refused",
                          "ValueError")
            await refused("name_collision", "create_file", {"path": "Codes/plan.md", "content": "x"},
                          "Codes/Plan.md already exists with a name that differs only by letter case or Unicode form, "
                          "and synced copies cannot keep both apart. Use that exact name or choose a different one.",
                          "refused", "ValueError")
            await refused("case_only_rename", "move_file", {**plan, "destination": "Codes/PLAN.md",
                                                            "revision": revision},
                          "A rename that changes only letter case or Unicode form does not sync reliably. Move the "
                          "file to a different name or folder, wait until sync_status on the old path reports "
                          "remote_deleted, then move it to the final name.", "refused", "ValueError")
            await refused("unsyncable_name", "create_file", {"path": "Codes/Trail.", "content": "x"},
                          "Windows devices drop a trailing dot or space from file and folder names, so this name "
                          "would sync onto a different file there. Choose a name without one.", "refused", "ValueError")
            unreadable = "The file is not UTF-8 text. Call read_file with encoding base64 to read its bytes."
            await refused("not_utf8", "list_sections", {"path": "Codes/Binary.md"}, unreadable, "refused", "ValueError")
            await refused("not_utf8", "read_file", {"path": "Codes/Binary.md"}, unreadable, "refused", "ValueError")
            await refused("invalid_base64", "create_file", {"path": "Codes/New.bin", "content": "not base64!",
                                                            "encoding": "base64"},
                          "The content is not valid base64.", "refused", "binascii.Error")
            with patch.object(files, "LIMIT", 8):
                await refused("too_large", "create_file", {"path": "Codes/Big.md", "content": "x" * 9},
                              "File exceeds 4 MiB", "refused", "ValueError")
                await refused("too_large", "read_file", plan, "File exceeds 4 MiB", "refused", "ValueError")
            await refused("section_boundary", "replace_section", {**plan, "section_id": 1, "revision": revision,
                                                                  "content": "# Plan\n```\n"},
                          "This replacement would change headings outside the selected section, even with blank lines "
                          "around it. Close any code fence, HTML block or front matter it opens, and end any list "
                          "before an indented heading that follows it.", "refused", "ValueError")
            await refused("stale_revision", "edit_file", {**edit, "revision": "v2-old"},
                          "The file changed. Read the latest revision first.", "stale_revision", "FileChanged")
            entry = {"folder": "Codes/Log", "entry_id": str(uuid.uuid4()), "content": "# Entry\n"}
            assert not (await send("create_log_entry", entry))["isError"]
            await refused("entry_id_in_use", "create_log_entry", {**entry, "content": "# Other\n"},
                          "This log entry ID is already in use with different content.", "refused", "ValueError")
            log = codes / "Log"
            events = [str(uuid.uuid4()) for _ in range(6)]
            (log / f"{events[0]}.md").mkdir()
            os.symlink("../Plan.md", log / f"Linked - {events[1]}.md")
            os.mkfifo(log / f"{events[2]}.md")
            (log / f"{events[3]}.md").write_text("x" * 9)
            (log / f"{events[4]}.md").write_text("# E\n")
            for event, code, sentence, error in (
                    (events[0], "not_a_file", "This path is a folder, not a file.", "IsADirectoryError"),
                    (events[1], "not_a_file", files.SYMBOLIC_LINK, "OSError"),
                    (events[2], "not_a_file", "This path is not a regular file.", "ValueError")):
                await refused(code, "create_log_entry", {"folder": "Codes/Log", "entry_id": event, "content": "# E\n"},
                              sentence, "refused", error)
            with patch.object(files, "LIMIT", 8):
                await refused("too_large", "create_log_entry", {"folder": "Codes/Log", "entry_id": events[3],
                                                                "content": "# E\n"},
                              "File exceeds 4 MiB", "refused", "ValueError")
            with drifting(f"/{events[4]}.md", moved_during_read):
                await refused("stale_revision", "create_log_entry", {"folder": "Codes/Log", "entry_id": events[4],
                                                                     "content": "# E\n"},
                              "The file changed. Read the latest revision first.", "stale_revision", "FileChanged")
            staged = {"folder": "Codes/Log", "entry_id": events[5], "content": "# Staged\n"}
            recorded = vault / (await send("create_log_entry", staged))["structuredContent"]["path"]
            recorded.unlink()
            recorded.mkdir()
            store = vault / server.log_entries.STORE
            (store / (server.log_entries.key_for("Codes/Log", events[5]) + ".pending")).write_bytes(b"# Staged\n")
            await refused("not_a_file", "create_log_entry", staged, "This path is a folder, not a file.", "refused",
                          "IsADirectoryError")
            trash_receipt(vault, "a" * 32, "Codes/Unconfirmed.md", "", ".base")
            await refused("delete_unconfirmed", "restore_file", {"restore_id": "a" * 32},
                          "Deletion has not been confirmed. Retry the original delete first.", "refused", "ValueError")
            trash_receipt(vault, "b" * 32, "Codes/Unavailable.md", ".base", ".confirmed")
            await refused("restore_unavailable", "restore_file", {"restore_id": "b" * 32},
                          "Archived bytes are unavailable. Check vault history or a backup.", "refused", "ValueError")
            trash_receipt(vault, "d" * 32, "Codes/Plan.md", "", ".base", ".confirmed")
            await refused("already_exists", "restore_file", {"restore_id": "d" * 32}, files.EXISTS, "conflict",
                          "FileExistsError")
            trash_receipt(vault, "e" * 32, "Codes/Late.md", "")
            touched = os.utime

            def late(*args, **kwargs):
                (codes / "Late.md").write_text("late\n")
                return touched(*args, **kwargs)

            with patch.object(files.os, "utime", side_effect=late):
                await refused("already_exists", "restore_file", {"restore_id": "e" * 32}, files.EXISTS, "conflict",
                              "FileExistsError")
            assert (codes / "Late.md").read_text() == "late\n"
            assert (vault / ".brain-mcp-trash" / ("e" * 32)).read_bytes() == b"fixture"
            with patch.object(files, "BYTES_PER_GB", 1), patch.dict(os.environ, MCP_EDIT_ARCHIVE_MAX_GB="1"):
                files.edit_archive_ledger.update(scope=None)
                await refused("archive_full", "edit_file", edit, "Edit recovery storage is full. Archiving this edit "
                              "would take the archives that MCP_EDIT_RETENTION_DAYS=30 keeps past "
                              "MCP_EDIT_ARCHIVE_MAX_GB=1.", "refused", "ValueError", prefix=True)
            files.edit_archive_ledger.update(scope=None)

            FakeObserver.replies = {"/status": (200, json.dumps({"state": "conflict"}))}
            await refused("sync_conflict", "edit_file", edit, "Unresolved LiveSync conflict. Resolve the competing "
                          "versions before changing this path.", "conflict", "ValueError")
            FakeObserver.replies = {"/merge": (409, "The branches changed. Read the current versions again."),
                                    "/versions": (413, "Too many branches for one recovery.")}
            await refused("sync_changed", "merge_conflict", {**plan, "revisions": ["2-left", "2-right"],
                                                             "content": "merged\n"},
                          "The branches changed. Read the current versions again.", "conflict", "ObserverRefused")
            await refused("too_large", "read_conflict_versions", plan, "Too many branches for one recovery.",
                          "refused", "ObserverRefused")
            FakeObserver.replies = {"/versions": (422, "Choose a visible Markdown note")}
            await refused("sync_refused", "read_conflict_versions", plan, "Choose a visible Markdown note",
                          "refused", "ObserverRefused")
            FakeObserver.replies = {"/conflicts": (422, "Invalid bookmark")}
            await refused("invalid_argument", "list_conflicts", {"bookmark": "YQ=="}, "Invalid bookmark",
                          "invalid_argument", "ObserverRefused")
            await refused("invalid_argument", "list_conflicts", {"bookmark": "x" * 4097}, "Invalid bookmark",
                          "invalid_argument", "ValueError")
            transient = "LiveSync conflict status unavailable. Retry after the mirror and CouchDB reconnect."
            FakeObserver.replies = {"/status": (503, ""), "/conflicts": (503, "")}
            await refused("sync_unavailable", "list_conflicts", {}, transient, "unavailable", "ObserverUnavailable")
            await refused("sync_unavailable", "edit_file", edit, transient, "unavailable", "ObserverUnavailable")
            FakeObserver.replies = {"/conflicts": (503, json.dumps({"reason": "deadline_exceeded"}))}
            await refused("sync_unavailable", "list_conflicts", {}, "LiveSync conflict status unavailable: listing "
                          "conflicts did not finish in time. Retry later. If it keeps failing, the vault database may "
                          "be too large to list, so check single paths with sync_status.", "unavailable",
                          "ObserverUnavailable")
            FakeObserver.replies = {"/status": (503, json.dumps({"reason": "couchdb_auth"}))}
            await refused("sync_needs_owner", "edit_file", edit, "LiveSync conflict status unavailable: the sync "
                          "setup needs the owner's attention (couchdb_auth). Retrying will not help until the owner "
                          "fixes it.", "unavailable", "ObserverUnavailable")
            FakeObserver.replies = {"/status": (200, json.dumps({"state": "no_known_conflict", "remote_document": True,
                                                                 "remote_deleted": False}))}
            await refused("sync_pending", "create_file", {"path": "Codes/Fresh.md", "content": "x"},
                          "The sync server still has a live file at this name or a letter-case variant of it, usually "
                          "a rename or deletion that has not finished syncing. Retry shortly.", "refused", "ValueError")
            FakeObserver.replies = {}

            assert os.geteuid(), "Run this check as the unprivileged gateway user"
            locked = codes / "Locked.md"
            locked.write_text("locked\n")
            locked.chmod(0)
            await failed(send, logs, audit, "read_file", {"path": "Codes/Locked.md"},
                         "[Errno 13] Permission denied: 'Locked.md'", "PermissionError")
            opened = os.open

            def broken(name, *args, **kwargs):
                if name == "Folder":
                    raise OSError(errno.EIO, os.strerror(errno.EIO))
                return opened(name, *args, **kwargs)

            with patch.object(files.os, "open", side_effect=broken):
                await failed(send, logs, audit, "read_file", {"path": "Codes/Folder/inner.md"},
                             "[Errno 5] Input/output error", "OSError")
            with patch.object(server.files, "utf8_text", side_effect=ValueError(f"fixture value {SENTINEL}")):
                await failed(send, logs, audit, "read_file", plan, f"fixture value {SENTINEL}", "ValueError")

            log_start, audit_start = len(logs.records), len(audit.records)
            with patch.object(server.files, "snapshot", side_effect=RuntimeError(f"fixture failure {SENTINEL}")):
                result = await send("read_file", plan)
            assert result["isError"] and result["content"] == [{"type": "text", "text": (
                f"[internal_error] Error calling tool 'read_file': fixture failure {SENTINEL}")}], result
            failure, = [record for record in logs.records[log_start:] if record.levelno >= logging.ERROR]
            assert (failure.name, failure.getMessage()) == ("fastmcp.server.server", "Error calling tool 'read_file'")
            assert failure.exc_info and SENTINEL in logging.Formatter().formatException(failure.exc_info)
            line, = [record.getMessage() for record in audit.records[audit_start:]]
            record = audit_record(line)
            assert (record["outcome"], record["error"], record["code"]) == ("error", "RuntimeError", "internal_error")
            assert SENTINEL not in line
            produced.add("internal_error")
            assert (await send("read_file", plan))["structuredContent"]["revision"] == revision
    assert produced == set(refusals.CODES), sorted(produced ^ set(refusals.CODES))
    assert len(refusals.CODES) == len(set(refusals.CODES))


async def check_internal_faults(vault):
    elsewhere = vault.parent / "elsewhere"
    elsewhere.mkdir()
    loose = vault.parent / "loose.txt"
    loose.write_text("loose\n")
    (vault / "Notes").mkdir()
    (vault / "Notes/Plan.md").write_text("# Plan\n")
    trash = vault / ".brain-mcp-trash"
    plan = {"path": "Notes/Plan.md"}
    with watching() as (logs, audit):
        async with serving({"token": signed_token(policy.OWNER)}) as send:
            async def fault(tool, arguments, detail, error):
                await failed(send, logs, audit, tool, arguments, detail, error)

            revision = (await send("read_file", plan))["structuredContent"]["revision"]
            remove = {**plan, "revision": revision}
            os.symlink(elsewhere, trash)
            not_directory = "[Errno 20] Not a directory: '.brain-mcp-trash'"
            await fault("delete_file", remove, not_directory, "NotADirectoryError")
            await fault("restore_file", {"restore_id": "0" * 32}, not_directory, "NotADirectoryError")
            trash.unlink()
            os.symlink(loose, trash)
            await fault("delete_file", remove, raised(trash.mkdir, mode=0o700, exist_ok=True), "FileExistsError")
            trash.unlink()
            trash.mkdir(mode=0o700)
            key = trash / ".receipt-key"
            for target in ("/etc/passwd", elsewhere):
                os.symlink(target, key)
                await fault("delete_file", remove, "[Errno 40] Too many levels of symbolic links: '.receipt-key'",
                            "OSError")
                key.unlink()
            for hidden, tool, arguments in (
                    (".brain-mcp-edits", "edit_file", {**remove, "content": "changed\n"}),
                    (".brain-mcp-log", "create_log_entry", {"folder": "Notes/Log", "entry_id": str(uuid.uuid4()),
                                                            "content": "# Entry\n"})):
                os.symlink(elsewhere, vault / hidden)
                await fault(tool, arguments, f"[Errno 20] Not a directory: '{hidden}'", "NotADirectoryError")
                (vault / hidden).unlink()
            receipt = trash / ("c" * 32 + ".json")
            receipt.mkdir()
            await fault("restore_file", {"restore_id": "c" * 32}, re.compile(r"\[Errno 21\] Is a directory: \d+"),
                        "IsADirectoryError")
            receipt.rmdir()
            secret = bytes(range(32))
            key.write_bytes(secret)
            legacy = hmac.digest(secret, b"Notes/Plan.md\x00" + revision.encode(), "sha256").hex()[:32]
            (trash / (legacy + ".json")).write_text(json.dumps("Notes/Plan.md"))
            await fault("delete_file", remove, f"[Errno 2] No such file or directory: '{legacy}'", "FileNotFoundError")
            with drifting("/.receipt-key", moved_during_read):
                await fault("delete_file", remove, "The record changed while it was read", "ValueError")
            irregular = "Expected a regular file of at most 4 MiB"
            os.mkfifo(trash / ("e" * 32 + ".json"))
            await fault("restore_file", {"restore_id": "e" * 32}, irregular, "ValueError")
            trash_receipt(vault, "f" * 32, "Notes/Plan.md")
            with patch.object(files, "LIMIT", 8):
                await fault("restore_file", {"restore_id": "f" * 32}, irregular, "ValueError")
                with drifting("/" + "f" * 32 + ".json", grew_during_read):
                    await fault("restore_file", {"restore_id": "f" * 32}, "File exceeds 4 MiB", "ValueError")
            for ticket, target in (("1" * 32, "../x.md"), ("2" * 32, 5)):
                trash_receipt(vault, ticket, target)
                await fault("restore_file", {"restore_id": ticket}, "Expected a vault path in the trash receipt",
                            "ValueError")
            store = vault / server.log_entries.STORE
            store.mkdir(mode=0o700)
            (store / "imported").write_bytes(b"1")
            entry = "# Entry\n"
            for target in (5, "../x.md"):
                event = str(uuid.uuid4())
                (store / server.log_entries.key_for("Notes/Log", event)).write_text(json.dumps(
                    {"path": target, "sha256": hashlib.sha256(entry.encode()).hexdigest()}))
                await fault("create_log_entry", {"folder": "Notes/Log", "entry_id": event, "content": entry},
                            "Expected a vault path in the log entry record", "ValueError")
            missing = vault.parent / "missing"
            absent = raised(os.open, missing, files.DIRECTORY)
            with patch.object(vaults, "root", return_value=missing):
                await fault("read_file", plan, absent, "FileNotFoundError")
                await fault("list_files", {"folder": "Notes"}, absent, "FileNotFoundError")
            assert (await send("read_file", plan))["structuredContent"]["revision"] == revision
            assert (vault / "Notes/Plan.md").read_text() == "# Plan\n"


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
            check_observer_errors()
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        vault = root / "vault"
        vault.mkdir()
        with (
            patch.object(policy, "DATABASE_PATH", root / "policy.sqlite"),
            patch.object(vaults, "root", return_value=vault),
            patch.object(server.conflicts, "guard", return_value={"remote_deleted": True}),
            patch.object(server.conflicts, "status", return_value={"state": "no_known_conflict"}),
        ):
            for operation in policy.OPERATIONS:
                set_rule(operation, "allow")
            asyncio.run(check_audit(vault))
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        vault = root / "vault"
        vault.mkdir()
        with (
            patch.object(policy, "DATABASE_PATH", root / "policy.sqlite"),
            patch.object(vaults, "root", return_value=vault),
            patch.object(server.conflicts, "ObserverConnection", FakeObserver),
        ):
            for operation in policy.OPERATIONS:
                set_rule(operation, "allow")
            asyncio.run(check_error_codes(vault))
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        vault = root / "vault"
        vault.mkdir()
        with (
            patch.object(policy, "DATABASE_PATH", root / "policy.sqlite"),
            patch.object(vaults, "root", return_value=vault),
            patch.object(server.conflicts, "ObserverConnection", FakeObserver),
        ):
            for operation in policy.OPERATIONS:
                set_rule(operation, "allow")
            asyncio.run(check_internal_faults(vault))
    print("Tool annotations, operator instructions, opt-in folder rules, auth mode and OIDC setting errors, binary read "
          "errors, conflict listing timeout hints, the OIDC cull fallback, the tool call audit log, coded tool errors and "
          "internal faults passed.")


if __name__ == "__main__":
    main()
