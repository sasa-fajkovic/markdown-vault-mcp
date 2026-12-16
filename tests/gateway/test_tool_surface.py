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
import resource
import shutil
import sys
import tempfile
import threading
import uuid
from contextlib import ExitStack, asynccontextmanager, contextmanager, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

pytestmark = pytest.mark.own_process

os.environ.update(MCP_AUTH_MODE="oidc", OIDC_PROVIDER="nextcloud", OIDC_ISSUER="https://identity.invalid",
                  OIDC_ID="fixture-id", OIDC_SECRET="fixture-secret", OIDC_SUBJECT="fixture-subject",
                  MCP_PUBLIC_URL="https://gateway.invalid", MCP_EXTRA_INSTRUCTIONS="Fixture operator sentence.",
                  MCP_REJECTED_FOLDER_NAMES="Attachments, Inbox")

from fastmcp.server.auth import AccessToken
from fastmcp.server.auth.oidc_proxy import OIDCProxy
from httpx2 import ASGITransport, AsyncClient

import config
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
    metadata = (defaults + json.dumps(default_tools)).casefold()
    assert all(name not in metadata for name in ("obsidian", "livesync", "wikilinks"))
    assert "[Plan](Plan.md)" in defaults and "![Map](images/map.png)" in defaults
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
    assert server.FOLDER_SESSION.strip() in defaults
    assert tools["get_folder_instructions"]["description"].startswith("Get optional AGENTS.md instructions")
    check_paging_surface(instructions, tools)


PAGED_TOOLS = {
    "list_files": "the same folder and recursive values", "search": "the same query",
    "list_conflicts": None, "read_conflict_versions": "the same path", "get_folder_instructions": "the same path",
    "list_sections": "the same path",
}
NEXT_SCHEMA = {"anyOf": [{"type": "string"}, {"type": "null"}]}


def check_paging_surface(instructions, tools):
    assert ("while a result's next is not null, call the same tool again with the same path, folder, query or "
            "recursive value and cursor set to next.") in instructions, instructions
    assert "refused with [read_limit]" in instructions and "says how to read that rule" in instructions
    for name, same in PAGED_TOOLS.items():
        tool = tools[name]
        schema, inputs = tool["outputSchema"], tool["inputSchema"]["properties"]
        assert {"items", "next"} <= set(schema["required"]), (name, schema)
        assert schema["properties"]["items"]["type"] == "array" and schema["properties"]["next"] == NEXT_SCHEMA, name
        assert "x-fastmcp-wrap-result" not in schema, name
        assert inputs["cursor"] == {**NEXT_SCHEMA, "default": None}, (name, inputs)
        assert not {"offset", "bookmark"} & set(inputs), (name, inputs)
        sentence = (f"While next is not null, call again with {same} and cursor set to next" if same
                    else "While next is not null, call again with cursor set to next.")
        assert sentence in tool["description"], (name, tool["description"])
    for name in ("read_file", "read_lines"):
        assert tools[name]["outputSchema"]["properties"]["next"] == NEXT_SCHEMA, name
        assert "cursor" in tools[name]["inputSchema"]["properties"], name
    assert tools["list_files"]["outputSchema"]["properties"]["items"]["items"]["anyOf"][0] == {"type": "string"}
    assert tools["search"]["outputSchema"]["properties"]["items"]["items"] == {"type": "string"}
    assert set(tools["list_sections"]["outputSchema"]["properties"]["items"]["items"]["required"]) == {
        "section_id", "heading", "level", "start_line", "end_line"}
    assert tools["read_lines"]["inputSchema"]["properties"]["start_line"]["default"] is None
    assert "Text longer than 100,000 characters is refused with read_limit" in tools["read_file"]["description"]
    assert "Base64 content comes in pages of at most 100,000 characters." in tools["read_file"]["description"]
    assert "A section longer than 100,000 characters is refused" in tools["read_section"]["description"]
    assert "at most limit lines and 12,000 characters" in tools["read_lines"]["description"]
    assert "without start_line, start_column or revision" in tools["read_lines"]["description"]
    assert ("A call without cursor on a Markdown note also returns its folder_instructions, as read_file does."
            in tools["read_lines"]["description"])
    assert tools["read_lines"]["outputSchema"]["properties"]["folder_instructions"]["type"] == "array"
    assert ("The content replaces the whole file, so send its complete new text, never only the part you read with "
            "read_lines.") in tools["edit_file"]["description"]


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
            rejected(ValueError, "MCP_REJECTED_FOLDER_NAMES", config.rejected_folders)
            rejected(ValueError, "MCP_REJECTED_FOLDER_NAMES", files.check_placement, "Projects/plan.md")
    rejected(ValueError, "MCP_REJECTED_FOLDER_NAMES", load_server, MCP_REJECTED_FOLDER_NAMES=".obsidian")
    composed, decomposed = "Café", "Café"
    message = f"Use a descriptive project or topic folder instead of a generic {composed} folder."
    with patch.dict(os.environ, MCP_REJECTED_FOLDER_NAMES=f" {decomposed} , Attachments, attachments,"):
        assert config.rejected_folders() == [composed, "Attachments"]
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
        assert config.rejected_folders() == []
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

    listing = "Sync conflict status unavailable: listing conflicts did not finish in time. Retry later."
    reconnect = "Sync conflict status unavailable. Retry after the mirror and CouchDB reconnect."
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
            section = result["structuredContent"]["items"][1]["section_id"]
            expect(record, tool="list_sections", operation="read", path="Audit/Plan.md", outcome="ok",
                   result_revision=revision, **allowed)
            result, record = await call("read_section", path="Audit/Plan.md", section_id=section, revision=revision)
            assert SENTINEL in result["structuredContent"]["content"]
            expect(record, tool="read_section", operation="read", path="Audit/Plan.md", section_id=section,
                   revision=revision, outcome="ok", result_revision=revision, **allowed)

            result, record = await call("search", query=SENTINEL)
            assert result["structuredContent"] == {"items": ["Audit/AGENTS.md", "Audit/Plan.md"], "next": None}, result
            expect(record, tool="search", operation="search", query_chars=len(SENTINEL), outcome="ok", **allowed)
            for index in range(3):
                (vault / f"Audit/Paged {TITLE_SENTINEL} {index}.md").write_text(f"{SENTINEL} page.\n")
            cursors, found, cursor = [], [], None
            while True:
                result, record = await call("search", query=TITLE_SENTINEL, limit=1,
                                            **({"cursor": cursor} if cursor else {}))
                found += result["structuredContent"]["items"]
                expect(record, tool="search", operation="search", query_chars=len(TITLE_SENTINEL), outcome="ok",
                       **allowed)
                cursor = result["structuredContent"]["next"]
                if cursor is None:
                    break
                cursors.append(cursor)
            assert found == [f"Audit/Paged {TITLE_SENTINEL} {index}.md" for index in range(3)] and len(cursors) == 2
            result, record = await call("list_files", folder="Audit", limit=1)
            cursors.append(result["structuredContent"]["next"])
            result, record = await call("list_files", folder="Audit", limit=1, cursor=cursors[-1])
            expect(record, tool="list_files", operation="list", folder="Audit", outcome="ok", **allowed)
            for index in range(3):
                (vault / f"Audit/Paged {TITLE_SENTINEL} {index}.md").unlink()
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
                result, record = await call("list_conflicts", cursor=SENTINEL)
                assert result["structuredContent"]["items"][0]["path"] == f"Audit/{SENTINEL}.md"
                expect(record, tool="list_conflicts", operation="list", outcome="ok", **allowed)
                result, record = await call("read_conflict_versions", path="Audit/Moved.md")
                assert SENTINEL in result["structuredContent"]["items"][0]["content"]
                expect(record, tool="read_conflict_versions", operation="read", path="Audit/Moved.md", outcome="ok",
                       **allowed)
            current = (await call("read_file", path="Audit/Moved.md"))[0]["structuredContent"]["revision"]
            result, record = await call("read_lines", path="Audit/Moved.md")
            assert SENTINEL in result["structuredContent"]["content"]
            expect(record, tool="read_lines", operation="read", path="Audit/Moved.md", outcome="ok",
                   result_revision=current, **allowed)
            result, record = await call("read_lines", path="Audit/Moved.md", limit=3)
            assert SENTINEL not in result["structuredContent"]["content"]
            cursors.append(result["structuredContent"]["next"])
            result, record = await call("read_lines", path="Audit/Moved.md", limit=1, cursor=cursors[-1])
            assert SENTINEL in result["structuredContent"]["content"]
            expect(record, tool="read_lines", operation="read", path="Audit/Moved.md", outcome="ok",
                   result_revision=current, **allowed)
            result, record = await call("get_folder_instructions", path="Audit/Moved.md")
            assert SENTINEL in result["structuredContent"]["items"][0]["content"]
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
                                       for secret in (SENTINEL, TITLE_SENTINEL, ACCESS_TOKEN, *cursors))
    assert len(cursors) == 4 and all(cursors), cursors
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


@contextmanager
def descriptor_limit(spare):
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (max(map(int, os.listdir("/proc/self/fd"))) + spare, hard))
    try:
        yield
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


TOO_MANY_FILES = "[Errno 24] Too many open files"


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
                          "Use a limit between 1 and 200", "invalid_argument", "ValueError")
            await refused("invalid_argument", "search", {"query": "body", "limit": 201},
                          "Use a limit between 1 and 200", "invalid_argument", "ValueError")
            await refused("invalid_argument", "list_files", {"cursor": "not a cursor"}, server.paging.INVALID,
                          "invalid_argument", "ValueError")
            foreign = (await send("search", {"query": "e", "limit": 1}))["structuredContent"]["next"]
            await refused("invalid_argument", "list_files", {"cursor": foreign}, server.paging.FOREIGN,
                          "invalid_argument", "ValueError")
            await refused("invalid_argument", "search", {"query": "x", "cursor": foreign}, server.paging.FOREIGN,
                          "invalid_argument", "ValueError")
            await refused("invalid_argument", "read_file", {**plan, "cursor": foreign}, "Pass cursor only with "
                          "encoding base64. Read long text with read_lines.", "invalid_argument", "ValueError")
            following = (await send("read_lines", {**plan, "limit": 1}))["structuredContent"]["next"]
            await refused("invalid_argument", "read_lines", {**plan, "start_line": 1, "cursor": following},
                          "Pass cursor without start_line, start_column or revision. The cursor already holds the "
                          "position and revision.", "invalid_argument", "ValueError")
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
            for tool, arguments, decision in (("read_file", {}, "allow"), ("create_file", {"content": "x"}, None)):
                await refused("invalid_path", tool, {"path": "Codes/" + "x/" * 2038 + "Plan.md", **arguments},
                              "Use a vault path of at most 4088 bytes in UTF-8", "refused", "ValueError", decision=decision)
            for tool, path, arguments in (("read_file", "Codes/" + "n" * 256 + ".md", {}),
                                          ("create_file", "Codes/" + "n" * 256 + ".md", {"content": "x"}),
                                          ("create_file", "Codes/" + "n" * 256 + "/Plan.md", {"content": "x"})):
                await refused("invalid_path", tool, {"path": path, **arguments},
                              "Use file and folder names of at most 255 bytes in UTF-8", "refused", "OSError")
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
            (codes / "Private").mkdir()
            (codes / "Private/IGNORE.md").write_text("*\n")
            (codes / "Private/Secret.md").write_text("secret\n")
            (codes / "Journal").mkdir()
            (codes / "Journal/IGNORE.md").write_text("Secret *\n")
            for tool, arguments in (("read_file", {"path": "Codes/Private/Secret.md"}),
                                    ("read_file", {"path": "Codes/Private/Missing.md"}),
                                    ("create_file", {"path": "Codes/Private/New.md", "content": "x"}),
                                    ("create_file", {"path": "Codes/ignore.md", "content": "x"}),
                                    ("create_log_entry", {"folder": "Codes/Private", "entry_id": str(uuid.uuid4()),
                                                          "content": "# Visit\n"}),
                                    ("create_log_entry", {"folder": "Codes/Journal", "entry_id": str(uuid.uuid4()),
                                                          "content": "# Secret plan\n"})):
                await refused("hidden", tool, arguments, files.HIDDEN, "denied", "PermissionError", decision=None)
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
            (codes / "Lines.md").write_text("one\ntwo\n")
            following = (await send("read_lines", {"path": "Codes/Lines.md", "limit": 1}))["structuredContent"]["next"]
            (codes / "Lines.md").write_text("one\ntwo\nthree\n")
            await refused("stale_revision", "read_lines", {"path": "Codes/Lines.md", "cursor": following},
                          "The file changed. Start a new read to use the current revision.", "stale_revision",
                          "ValueError")
            with patch.object(server, "READ_CAP", 1000):
                (codes / "Long.md").write_text("é" * 1001)
                await refused("read_limit", "read_file", {"path": "Codes/Long.md"}, "This file has 1,001 characters, "
                              "more than the 1,000 one read returns. Read it in pages with read_lines, or use "
                              "list_sections and read_section to read one heading. Read the folder instructions with "
                              "get_folder_instructions for this path before acting.", "refused", "ValueError")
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
            trash_receipt(vault, "9" * 32, "Codes/" + "x/" * 2038 + "Plan.md", "", ".base", ".confirmed")
            await refused("invalid_path", "restore_file", {"restore_id": "9" * 32},
                          "The original path of this deleted file is longer than 4088 bytes in UTF-8, too long to restore",
                          "refused", "ValueError")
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
            await refused("sync_conflict", "edit_file", edit, "Unresolved sync conflict. Resolve the competing "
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
            await refused("invalid_argument", "list_conflicts", {"cursor": "YQ=="}, server.paging.INVALID,
                          "invalid_argument", "ObserverRefused")
            await refused("invalid_argument", "list_conflicts", {"cursor": "x" * 4097}, server.paging.INVALID,
                          "invalid_argument", "ValueError")
            transient = "Sync conflict status unavailable. Retry after the mirror and CouchDB reconnect."
            FakeObserver.replies = {"/status": (503, ""), "/conflicts": (503, "")}
            await refused("sync_unavailable", "list_conflicts", {}, transient, "unavailable", "ObserverUnavailable")
            await refused("sync_unavailable", "edit_file", edit, transient, "unavailable", "ObserverUnavailable")
            foreign = (await send("list_files", {"limit": 1}))["structuredContent"]["next"]
            assert foreign, foreign
            await refused("invalid_argument", "list_conflicts", {"cursor": foreign}, server.paging.FOREIGN,
                          "invalid_argument", "ValueError")
            bookmark = base64.urlsafe_b64encode(b"f:" + b"0" * 64).decode().rstrip("=")
            FakeObserver.replies = {"/conflicts": (200, json.dumps({"conflicts": [], "unclassified": 50,
                                                                     "next": bookmark}))}
            assert (await send("list_conflicts", {}))["structuredContent"]["next"] == bookmark
            for tool, arguments in (("list_files", {}), ("search", {"query": "plan"})):
                await refused("invalid_argument", tool, {**arguments, "cursor": bookmark}, server.paging.INVALID,
                              "invalid_argument", "ValueError")
            FakeObserver.replies = {"/conflicts": (503, json.dumps({"reason": "deadline_exceeded"}))}
            await refused("sync_unavailable", "list_conflicts", {}, "Sync conflict status unavailable: listing "
                          "conflicts did not finish in time. Retry later. If it keeps failing, the vault database may "
                          "be too large to list, so check single paths with sync_status.", "unavailable",
                          "ObserverUnavailable")
            FakeObserver.replies = {"/status": (503, json.dumps({"reason": "couchdb_auth"}))}
            await refused("sync_needs_owner", "edit_file", edit, "Sync conflict status unavailable: the sync "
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
            for ticket, target in (("1" * 32, "../x.md"), ("2" * 32, 5), ("3" * 32, "../" + "x/" * 2045 + "y.md")):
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
            (vault / "/".join(["Limit", *["d"] * 300])).mkdir(parents=True)
            with descriptor_limit(100):
                await fault("search", {"query": "limitneedle"}, TOO_MANY_FILES, "OSError")
                await fault("list_files", {}, TOO_MANY_FILES, "OSError")
            shutil.rmtree(vault / "Limit")
            assert (await send("read_file", plan))["structuredContent"]["revision"] == revision
            assert (vault / "Notes/Plan.md").read_text() == "# Plan\n"


def refusal(call, *args, **kwargs):
    try:
        call(*args, **kwargs)
    except Exception as error:
        return getattr(error, "refusal_code", None), str(error)
    raise AssertionError(f"{call.__name__} did not refuse")


def paged(call, *args, cursor=None, limit=None, **kwargs):
    sized = {"limit": limit} if limit else {}
    pages = [call(*args, **sized, **kwargs, **({"cursor": cursor} if cursor else {}))]
    while pages[-1]["next"] is not None:
        assert isinstance(pages[-1]["next"], str) and pages[-1]["next"], pages[-1]
        assert len(pages) < 500, ("paging did not end", pages[-3:])
        pages.append(call(*args, **sized, **kwargs, cursor=pages[-1]["next"]))
    assert limit is None or all(len(page.get("items", "")) <= limit for page in pages), pages
    return pages


def joined(pages):
    return [item for page in pages for item in page["items"]]


def walked(vault):
    found = []
    for directory, folders, names in os.walk(vault):
        folders[:] = [name for name in folders if files.addressable(name)]
        found += [Path(directory, name).relative_to(vault).as_posix() for name in names if files.addressable(name)]
    return sorted(found)


def tree(vault, folder, recursive=True):
    found = []

    def visit(parts):
        for name in sorted(os.listdir(vault.joinpath(*parts))):
            if files.addressable(name):
                found.append("/".join([*parts, name]))
                if recursive and vault.joinpath(*parts, name).is_dir():
                    visit([*parts, name])

    visit(folder.split("/"))
    return found


def matching(vault, query):
    folded = query.casefold()
    return [path for path in walked(vault) if folded in path.casefold() or path.lower().endswith(".md")
            and folded in (vault / path).read_bytes().decode(errors="replace").casefold()]


def check_listing_pages(vault):
    folder = vault / "Paging"
    for path, text in {"a.md": "needle", "a b.md": "plain", "a-b.md": "a NEEDLE", "a/inner.md": "needle",
                       "a/deeper/x.md": "plain", "b.md": "plain", "B.md": "plain", "é.md": "needle",
                       "z/README.md": "plain", "z/needle-name.txt": "plain", "z/zz.md": "plain"}.items():
        (folder / path).parent.mkdir(parents=True, exist_ok=True)
        (folder / path).write_text(text + "\n")
    flat = sorted([*(f"Paging/{name}" for name in ("a.md", "a b.md", "a-b.md", "b.md", "B.md", "é.md")),
                   "Paging/a/", "Paging/z/"])
    opened = descriptors()
    for limit in (1, 3):
        pages = paged(server.list_files, folder="Paging", limit=limit)
        assert len(pages) >= 3 and joined(pages) == flat, (limit, pages)
        for recursive in (True, False):
            pages = paged(server.list_files, folder="Paging", recursive=recursive, limit=limit)
            assert len(pages) >= 3 and [item["path"] for item in joined(pages)] == tree(vault, "Paging", recursive)
            assert {item["path"]: item.get("readme_path") for item in joined(pages)}.get("Paging/z") == (
                "Paging/z/README.md")
        pages = paged(server.list_files, limit=limit)
        assert len(pages) >= 3 and joined(pages) == walked(vault), (limit, joined(pages))
        for query in ("needle", "NEEDLE", "é", "plain"):
            pages = paged(server.search, query, limit=limit)
            assert joined(pages) == matching(vault, query), (query, limit, joined(pages))
            assert len(pages) >= 3 or limit > 1 or query == "é", (query, limit, pages)
    assert descriptors() == opened, (opened, descriptors())
    assert server.list_files(folder="Paging") == {"items": flat, "next": None}
    assert server.search("needle") == {"items": matching(vault, "needle"), "next": None}
    assert server.list_files(folder="Paging", limit=len(flat))["next"] is None
    assert server.search("needle", limit=len(matching(vault, "needle")))["next"] is None

    with patch.object(server, "READ_CAP", 1000):
        wide = vault / "Wide"
        wide.mkdir()
        for index in range(12):
            (wide / f"{index:02} {'w' * 200}.md").write_text("wide\n")
        pages = paged(server.list_files, folder="Wide", limit=200)
        assert len(pages) >= 3 and joined(pages) == tree(vault, "Wide", False), pages
        assert all(sum(len(json.dumps(item, ensure_ascii=False)) for item in page["items"]) <= 1000
                   for page in pages), pages

    first = server.list_files(folder="Paging", limit=3)
    (folder / "0 early.md").write_text("early\n")
    (vault / first["items"][1]).unlink()
    (folder / "zz late.md").write_text("late needle\n")
    rest = joined(paged(server.list_files, folder="Paging", limit=3, cursor=first["next"]))
    later = [entry for entry in server.list_files(folder="Paging", limit=200)["items"] if entry > first["items"][-1]]
    assert rest == later and "Paging/zz late.md" in rest and "Paging/0 early.md" not in rest, rest

    first = server.search("needle", limit=2)
    (vault / first["items"][0]).write_text("changed, no match\n")
    (folder / "a/inner.md").unlink()
    rest = joined(paged(server.search, "needle", limit=2, cursor=first["next"]))
    assert rest == [path for path in matching(vault, "needle") if path > first["items"][-1]], rest
    assert not set(rest) & set(first["items"]) and "Paging/zz late.md" in rest

    first = server.list_files(folder="Paging", recursive=True, limit=4)
    assert [item["path"] for item in first["items"]][-1] == "Paging/a/deeper", first
    for path in ("a/deeper/x.md", "a/inner.md"):
        if (folder / path).exists():
            (folder / path).unlink()
    (folder / "a/deeper").rmdir()
    (folder / "a").rmdir()
    rest = [item["path"] for item in joined(paged(server.list_files, folder="Paging", recursive=True, limit=3,
                                                  cursor=first["next"]))]
    assert rest == [path for path in tree(vault, "Paging") if path.split("/") > ["Paging", "a", "deeper"]], rest


def check_read_pages(vault):
    note = "Pages/Outline.md"
    (vault / "Pages").mkdir()
    (vault / note).write_text("# One\n\n## Two\n\n## Three\n\n# Four\n\n## Five\n")
    whole = server.list_sections(note)
    assert whole["next"] is None and [item["heading"] for item in whole["items"]] == ["One", "Two", "Three", "Four",
                                                                                     "Five"]
    note_object = server.sections.Note(note)
    assert whole["items"] == [item.describe() for item in note_object.sections.values()]
    pages = paged(server.list_sections, note, limit=2)
    assert len(pages) == 3 and joined(pages) == whole["items"]
    assert {page["revision"] for page in pages} == {whole["revision"]}
    first = server.list_sections(note, limit=2)
    (vault / note).write_text("# One\n\n# Inserted\n\n## Two\n")
    assert refusal(server.list_sections, note, limit=2, cursor=first["next"]) == (
        "stale_revision", "The file changed. List its sections again.")

    text = "".join(f"line {number}\n" for number in range(1, 8))
    (vault / "Pages/Lines.txt").write_text(text)
    pages = paged(server.read_lines, "Pages/Lines.txt", limit=2)
    assert len(pages) == 4 and "".join(page["content"] for page in pages) == text
    assert [page["start_line"] for page in pages] == [1, 3, 5, 7] and len({page["revision"] for page in pages}) == 1
    first = server.read_lines("Pages/Lines.txt", limit=2)
    (vault / "Pages/Lines.txt").write_text(text + "line 8\n")
    assert refusal(server.read_lines, "Pages/Lines.txt", limit=2, cursor=first["next"]) == (
        "stale_revision", "The file changed. Start a new read to use the current revision.")
    assert refusal(server.read_lines, note, cursor=first["next"]) == ("invalid_argument", server.paging.FOREIGN)
    sections_cursor = server.list_sections(note, limit=1)["next"]
    assert refusal(server.read_lines, note, cursor=sections_cursor) == ("invalid_argument", server.paging.FOREIGN)
    scope = json.loads(base64.urlsafe_b64decode(first["next"] + "=" * (-len(first["next"]) % 4)))["scope"]
    for broken in ("%%%", first["next"][:-4] + "AAAA", "A" * 20000, base64.urlsafe_b64encode(json.dumps(
            {"v": 1, "scope": scope, "revision": "x", "line": "2", "column": 1}).encode()).decode().rstrip("=")):
        assert refusal(server.read_lines, "Pages/Lines.txt", cursor=broken) == (
            "invalid_argument", server.paging.INVALID), broken

    data = bytes(range(250)) * 8
    (vault / "Pages/blob.bin").write_bytes(data)
    assert server.read_file("Pages/blob.bin", "base64")["next"] is None
    with patch.object(server, "READ_CAP", 1000):
        pages = paged(server.read_file, "Pages/blob.bin", "base64")
        assert [len(page["content"]) for page in pages] == [1000, 1000, 668], [len(page["content"]) for page in pages]
        assert b"".join(base64.b64decode(page["content"]) for page in pages) == data
        first = server.read_file("Pages/blob.bin", "base64")
        (vault / "Pages/blob.bin").write_bytes(data + b"x")
        assert refusal(server.read_file, "Pages/blob.bin", "base64", first["next"]) == (
            "stale_revision", "The file changed. Read it again without cursor.")
        assert refusal(server.read_file, "Pages/blob.bin", "text", first["next"]) == (
            "invalid_argument", "Pass cursor only with encoding base64. Read long text with read_lines.")

    rules = vault / "Rules/One/Two"
    rules.mkdir(parents=True)
    for index, place in enumerate((vault / "Rules", vault / "Rules/One", rules)):
        (place / "AGENTS.md").write_text(str(index) * 600)
    target = "Rules/One/Two/Plan.md"
    small = server.get_folder_instructions(target)
    assert small == {"items": files.folder_instructions(target), "next": None} and len(small["items"]) == 3
    with patch.object(server, "READ_CAP", 1000):
        pages = paged(server.get_folder_instructions, target)
        assert len(pages) == 3 and joined(pages) == small["items"], pages
        first = server.get_folder_instructions(target)
        (vault / "Rules/One/AGENTS.md").write_text("unseen rule, revised\n")
        rest = joined(paged(server.get_folder_instructions, target, cursor=first["next"]))
        assert [rule["content"] for rule in rest] == ["unseen rule, revised\n", "2" * 600], rest
        first = server.get_folder_instructions(target)
        (vault / "Rules/AGENTS.md").write_text("seen rule, revised\n")
        assert refusal(server.get_folder_instructions, target, first["next"]) == (
            "stale_revision", "The folder instructions changed. Call get_folder_instructions again without cursor and "
            "read every page.")

    versions = {"path": "Pages/Outline.md", "revisions": ["3-a", "3-b", "3-c"], "versions": [
        {"revision": name, "deleted": False, "content": name[-1] * 600, "ctime": 1, "mtime": 1}
        for name in ("3-a", "3-b", "3-c")]}

    def observed(endpoint, **params):
        assert endpoint == "/versions" and params == {"path": "Pages/Outline.md"}, (endpoint, params)
        return json.loads(json.dumps(versions))

    with patch.object(server.conflicts, "request", side_effect=observed):
        whole = server.read_conflict_versions("Pages/Outline.md")
        assert whole == {"path": "Pages/Outline.md", "revisions": versions["revisions"], "items": versions["versions"],
                         "next": None}
        with patch.object(server, "READ_CAP", 1000):
            pages = paged(server.read_conflict_versions, "Pages/Outline.md")
            assert len(pages) == 3 and joined(pages) == versions["versions"], pages
            assert all(page["revisions"] == versions["revisions"] for page in pages)
            first = server.read_conflict_versions("Pages/Outline.md")
            versions["revisions"].append("3-d")
            versions["versions"].append({"revision": "3-d", "deleted": True, "content": None, "ctime": 1, "mtime": 1})
            assert refusal(server.read_conflict_versions, "Pages/Outline.md", first["next"]) == (
                "sync_changed", "The branches changed. Read the current versions again without cursor.")
            assert refusal(server.read_conflict_versions, "Elsewhere.md", first["next"]) == (
                "invalid_argument", server.paging.FOREIGN)

    listed = {"": ([{"path": "A.md", "branches": 2}], "first"), "first": ([], "second"),
              "second": ([{"path": "C.md", "branches": 3}], None)}

    def conflicts(endpoint, bookmark):
        assert endpoint == "/conflicts", endpoint
        found, following = listed[bookmark]
        return {"conflicts": found, "unclassified": 1, "next": following}

    with patch.object(server.conflicts, "request", side_effect=conflicts):
        pages = paged(server.list_conflicts)
        assert [page["next"] for page in pages] == ["first", "second", None]
        assert joined(pages) == [{"path": "A.md", "branches": 2}, {"path": "C.md", "branches": 3}]
        assert all(page["unclassified"] == 1 for page in pages)
        assert refusal(server.list_conflicts, "x" * 4097) == ("invalid_argument", server.paging.INVALID)
        for cursor in (server.list_files(limit=1)["next"], server.search("Pages", limit=1)["next"]):
            assert cursor and refusal(server.list_conflicts, cursor) == ("invalid_argument", server.paging.FOREIGN)


def check_read_cap(vault):
    (vault / "Cap").mkdir()
    over = "more than the 1,000 one read returns."
    rules_first = " Read the folder instructions with get_folder_instructions for this path before acting."
    with patch.object(server, "READ_CAP", 1000):
        for unit in ("x", "é", "\U0001F4D7"):
            for name, advice in (("Cap/note.md", " Read it in pages with read_lines, or use list_sections and "
                                                  "read_section to read one heading." + rules_first),
                                 ("Cap/note.txt", " Read it in pages with read_lines.")):
                (vault / name).write_text(unit * 1000)
                assert server.read_file(name)["content"] == unit * 1000
                (vault / name).write_text(unit * 1001)
                assert refusal(server.read_file, name) == ("read_limit", f"This file has 1,001 characters, {over}"
                                                                         + advice), (unit, name)
                assert base64.b64decode(joined_content(server.read_file, name)) == (unit * 1001).encode()
        (vault / "Cap/long.txt").write_text("y" * 3000)
        page = server.read_lines("Cap/long.txt")
        assert len(page["content"]) == 1000 and page["next"] is not None
        assert "".join(item["content"] for item in paged(server.read_lines, "Cap/long.txt")) == "y" * 3000

        sections = "# A\n" + "x" * 995 + "\n# B\n" + "y" * 996 + "\n"
        (vault / "Cap/sections.md").write_text(sections)
        outline = server.list_sections("Cap/sections.md")
        assert len(server.read_section("Cap/sections.md", 1, outline["revision"])["content"]) == 1000
        assert refusal(server.read_section, "Cap/sections.md", 3, outline["revision"]) == (
            "read_limit", f"This section has 1,001 characters, {over} Read lines 3 to 4 in pages with read_lines and "
            "this revision, or read its subsections from list_sections." + rules_first)

        (vault / "Cap/AGENTS.md").write_text("r" * 1000)
        assert server.get_folder_instructions("Cap/x.md")["items"][0]["content"] == "r" * 1000
        (vault / "Cap/AGENTS.md").write_text("r" * 1001)
        rule, = server.get_folder_instructions("Cap/x.md")["items"]
        assert rule == {"path": "Cap/AGENTS.md", "content": None, "revision": files.folder_instructions("Cap/x.md")[0][
            "revision"], "error": "These folder instructions have 1,001 characters, more than the 1,000 one read "
                                  "returns. Read them in pages with read_lines on this path before acting."}, rule
        (vault / "Cap/AGENTS.md").write_text("r" * 400)
        rule, = files.folder_instructions("Cap/x.md")
        room = 1000 - files.rule_size(rule)
        assert room == 1000 - len(json.dumps(rule, ensure_ascii=False)) < 600, room
        pointer = {"path": "Cap/AGENTS.md", "content": None, "revision": rule["revision"],
                   "error": "These folder instructions did not fit in this response. Read them with "
                            "get_folder_instructions for the same path before acting."}
        (vault / "Cap/fits.md").write_text("f" * room)
        assert server.read_file("Cap/fits.md")["folder_instructions"][0]["content"] == "r" * 400
        (vault / "Cap/fits.md").write_text("f" * (room + 1))
        rule, = server.read_file("Cap/fits.md")["folder_instructions"]
        assert rule == pointer, rule
        assert server.get_folder_instructions("Cap/fits.md")["items"][0]["content"] == "r" * 400

        (vault / "Cap/fits.md").write_text("# F\n" + "f" * (room - 5) + "\n")
        revision = server.read_lines("Cap/fits.md")["revision"]
        section = server.read_section("Cap/fits.md", 1, revision)
        assert len(section["content"]) == room and section["folder_instructions"][0]["content"] == "r" * 400
        (vault / "Cap/fits.md").write_text("# F\n" + "f" * (room - 4) + "\n")
        revision = server.read_lines("Cap/fits.md")["revision"]
        section = server.read_section("Cap/fits.md", 1, revision)
        assert len(section["content"]) == room + 1 and section["folder_instructions"] == [pointer], section

        (vault / "Cap/lines.md").write_text("l" * (room - 1) + "\n" + "m" * 999 + "\n")
        first = server.read_lines("Cap/lines.md", limit=1)
        assert first["content"] == "l" * (room - 1) + "\n" and first["folder_instructions"][0]["content"] == "r" * 400
        assert "folder_instructions" not in server.read_lines("Cap/lines.md", cursor=first["next"])
        assert server.read_lines("Cap/lines.md", start_line=2)["folder_instructions"] == [pointer]
        assert server.read_lines("Cap/lines.md", limit=1, start_column=2)["folder_instructions"][0]["content"] == (
            "r" * 400)
        (vault / "Cap/lines.txt").write_text("plain\n")
        assert "folder_instructions" not in server.read_lines("Cap/lines.txt")

    with patch.object(server, "READ_CAP", 0):
        (vault / "Cap/huge.md").write_text("h" * 150_000)
        assert server.read_file("Cap/huge.md")["content"] == "h" * 150_000
        assert server.read_file("Cap/huge.md", "base64")["next"] is None
        assert len(server.read_lines("Cap/huge.md")["content"]) == 12000
    assert refusal(server.read_file, "Cap/huge.md")[0] == "read_limit"
    (vault / "Cap/AGENTS.md").write_text("Cap rules.\n")
    (vault / "Cap/small.md").write_text("# Small\nbody\n")
    small = server.read_file("Cap/small.md")
    assert small == {"content": "# Small\nbody\n", "revision": small["revision"], "path": "Cap/small.md",
                     "sync_status": {"state": "no_known_conflict"}, "next": None,
                     "folder_instructions": files.folder_instructions("Cap/small.md")}, small
    assert small["folder_instructions"][-1]["content"] == "Cap rules.\n"
    section = server.read_section("Cap/small.md", 1, small["revision"])
    assert section["content"] == "# Small\nbody\n"
    assert section["folder_instructions"] == files.folder_instructions("Cap/small.md")


def joined_content(call, *args):
    return "".join(page["content"] for page in paged(call, *args, "base64"))


RULES_FIRST = " Read the folder instructions with get_folder_instructions for this path before acting."


def check_long_note_rules(vault):
    (vault / "AGENTS.md").write_text("Root rule.\n")
    (vault / "Long").mkdir()
    (vault / "Long/AGENTS.md").write_text("Folder rule.\n")
    (vault / "Long/Big.md").write_text("b" * 100_001)
    assert refusal(server.read_file, "Long/Big.md") == (
        "read_limit", "This file has 100,001 characters, more than the 100,000 one read returns. Read it in pages with "
        "read_lines, or use list_sections and read_section to read one heading." + RULES_FIRST)
    first = server.read_lines("Long/Big.md")
    assert first["folder_instructions"] == files.folder_instructions("Long/Big.md")
    assert [rule["content"] for rule in first["folder_instructions"]] == ["Root rule.\n", "Folder rule.\n"]
    (vault / "Long/Big.md").write_text("# Big\n" + "b" * 100_001 + "\n")
    code, sentence = refusal(server.read_section, "Long/Big.md", 1, server.list_sections("Long/Big.md")["revision"])
    assert code == "read_limit" and sentence.endswith(RULES_FIRST), sentence

    (vault / "AGENTS.md").write_text("r" * 99_000)
    (vault / "Long/AGENTS.md").write_text("s" * 500)
    (vault / "Long/Note.md").write_text("# N\n" + "n" * 595 + "\n")
    note = server.read_file("Long/Note.md")
    for rules in (note["folder_instructions"], server.read_lines("Long/Note.md")["folder_instructions"],
                  server.read_section("Long/Note.md", 1, note["revision"])["folder_instructions"]):
        assert [(rule["path"], rule["content"]) for rule in rules] == [("AGENTS.md", None),
                                                                      ("Long/AGENTS.md", "s" * 500)], rules
        assert "get_folder_instructions" in rules[0]["error"]
    room = 100_000 - sum(map(files.rule_size, files.folder_instructions("Long/Note.md")))
    (vault / "Long/Note.md").write_text("# N\n" + "n" * (room - 5) + "\n")
    assert [rule["content"] for rule in server.read_file("Long/Note.md")["folder_instructions"]] == [
        "r" * 99_000, "s" * 500]
    (vault / "Long/Note.md").write_text("# N\n" + "n" * (room - 4) + "\n")
    assert [rule["content"] for rule in server.read_file("Long/Note.md")["folder_instructions"]] == [None, "s" * 500]
    (vault / "AGENTS.md").unlink()


def pending_requests():
    shown = io.StringIO()
    with patch.object(sys, "argv", ["policy.py", "pending"]), redirect_stdout(shown):
        policy.main()
    return {row["id"]: row for row in map(json.loads, shown.getvalue().splitlines())}


def approval_request(call, *args, **kwargs):
    code, sentence = refusal(call, *args, **kwargs)
    assert code == "approval_required", (code, sentence)
    return re.fullmatch(r"Owner approval required for ([a-f0-9]{32})\. Retry the identical call after approval\.",
                        sentence).group(1)


BOOKMARK = base64.urlsafe_b64encode(b"f:" + b"a" * 64).decode().rstrip("=")


def check_paged_permissions(vault):
    (vault / "Perm/Sub").mkdir(parents=True)
    for name in ("a.md", "b.md", "c.md"):
        (vault / "Perm" / name).write_text(f"# {name}\n\npermneedle\n\n# Two\n")
    (vault / "Perm/AGENTS.md").write_text("p" * 600)
    (vault / "Perm/Sub/AGENTS.md").write_text("q" * 600)
    (vault / "Perm/blob.bin").write_bytes(bytes(range(256)) * 8)

    def observed(endpoint, **params):
        if endpoint == "/versions":
            return {"path": params["path"], "revisions": ["3-a", "3-b"], "versions": [
                {"revision": name, "deleted": False, "content": name[-1] * 600, "ctime": 1, "mtime": 1}
                for name in ("3-a", "3-b")]}
        assert endpoint == "/conflicts", endpoint
        return {"conflicts": [{"path": "Perm/a.md", "branches": 2}], "unclassified": 0,
                "next": None if params["bookmark"] else BOOKMARK}

    calls = [
        ("list", server.list_files, (), {"folder": "Perm", "limit": 1}),
        ("list", server.list_files, (), {"limit": 1}),
        ("list", server.list_files, (), {"folder": "Perm", "recursive": True, "limit": 1}),
        ("search", server.search, ("permneedle",), {"limit": 1}),
        ("read", server.list_sections, ("Perm/a.md",), {"limit": 1}),
        ("read", server.read_lines, ("Perm/a.md",), {"limit": 1}),
        ("read", server.read_file, ("Perm/blob.bin", "base64"), {}),
        ("read", server.get_folder_instructions, ("Perm/Sub/x.md",), {}),
        ("read", server.read_conflict_versions, ("Perm/a.md",), {}),
        ("list", server.list_conflicts, (), {}),
    ]
    with patch.object(server, "READ_CAP", 1000), patch.object(server.conflicts, "request", side_effect=observed):
        for operation, call, args, kwargs in calls:
            first = call(*args, **kwargs)
            cursor = first["next"]
            assert cursor, (call.__name__, first)
            following = call(*args, **kwargs, cursor=cursor)
            set_rule(operation, "deny")
            assert refusal(call, *args, **kwargs, cursor=cursor) == (
                "denied", "Denied by your rule for this operation"), call.__name__
            set_rule(operation, "ask")
            request = approval_request(call, *args, **kwargs, cursor=cursor)
            shown = json.loads(pending_requests()[request]["arguments"])
            assert shown["cursor"] == server.paging.position(cursor), (call.__name__, shown)
            if call is server.list_conflicts:
                assert shown["cursor"] == BOOKMARK, shown
            else:
                assert isinstance(shown["cursor"], dict) and cursor not in json.dumps(shown), (call.__name__, shown)
            with patch.object(sys, "argv", ["policy.py", "approve", request]):
                policy.main()
            assert approval_request(call, *args, **kwargs) != request, call.__name__
            assert call(*args, **kwargs, cursor=cursor) == following, call.__name__
            assert approval_request(call, *args, **kwargs, cursor=cursor) != request, call.__name__
            set_rule(operation, "allow")
            with policy.database() as db:
                db.execute("DELETE FROM requests")
    shown = server.paging.position(server.list_files(folder="Perm", limit=1)["next"])
    assert shown == {"after": "Perm/AGENTS.md"}, shown
    nested = base64.urlsafe_b64encode(b"[" * 100_000 + b"]" * 100_000).decode().rstrip("=")
    longest = server.paging.encode("x", after="a" * 20_000)
    deepest = base64.urlsafe_b64encode(b"[" * 6144 + b"]" * 6144).decode()
    assert len(deepest) == server.paging.MAX_CURSOR_CHARS < len(longest) < len(nested)
    set_rule("search", "ask")
    for cursor in (nested, longest):
        request = approval_request(server.search, "permneedle", cursor=cursor)
        assert json.loads(pending_requests()[request]["arguments"])["cursor"] == cursor
    set_rule("search", "allow")
    with policy.database() as db:
        db.execute("DELETE FROM requests")
    outcomes = []
    threading.stack_size(256 * 1024)
    try:
        worker = threading.Thread(target=lambda: outcomes.extend([
            server.paging.position(deepest), refusal(server.paging.decode, deepest, "x", after=str)]))
        worker.start()
        worker.join()
    finally:
        threading.stack_size(0)
    assert outcomes == [deepest, ("invalid_argument", server.paging.INVALID)], outcomes


def check_deep_tree(vault):
    deep = "/".join(["Deep", *["d"] * 1100, "deepneedle.md"])
    server.create_file(deep, "deep\n")
    (vault / "Deep/a.md").write_text("deep\n")
    (vault / "Deep/z.md").write_text("deep\n")
    opened = descriptors()
    assert server.search("deepneedle") == {"items": [deep], "next": None}
    pages = paged(server.search, "deep", limit=1)
    assert joined(pages) == matching(vault, "deep"), pages
    assert [path for path in joined(pages) if path.startswith("Deep/")] == ["Deep/a.md", deep, "Deep/z.md"]
    assert joined(paged(server.list_files, limit=200)) == walked(vault)
    assert deep in walked(vault)
    assert descriptors() == opened, (opened, descriptors())
    shutil.rmtree(vault / "Deep")


def check_long_paths(vault):
    deepest = "Byte" + "/x" * 2039
    longest = deepest + "/ab.md"
    assert len(longest.encode()) == files.MAX_PATH_BYTES
    server.create_file(longest, "longneedle\n")
    fd = os.open(vault, os.O_RDONLY | os.O_DIRECTORY)
    for name in deepest.split("/"):
        child = os.open(name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
        os.close(fd)
        fd = child
    try:
        os.mkdir("abcdef", dir_fd=fd)
        for name in ("abc.md", "abcdef/n.md"):
            with open(name, "w", opener=lambda path, flags: os.open(path, flags, dir_fd=fd)) as stream:
                stream.write("longneedle\n")
    finally:
        os.close(fd)
    assert server.search("longneedle") == {"items": [longest], "next": None}
    assert server.list_files(folder=deepest) == {"items": [longest], "next": None}
    assert server.list_files(folder=deepest, recursive=True) == {"items": [{"path": longest, "type": "file"}],
                                                                 "next": None}
    everything = joined(paged(server.list_files, limit=200))
    assert [path for path in everything if path.startswith("Byte/")] == [longest]
    for arguments, over in (({}, deepest + "/abc.md"), ({"query": "longneedle"}, deepest + "/abc.md"),
                            ({"folder": deepest}, deepest + "/abcdef/"),
                            ({"folder": deepest, "recursive": True}, deepest + "/abcdef")):
        call = server.search if "query" in arguments else server.list_files
        scope = (server.paging.digest("search", arguments["query"]) if "query" in arguments else
                 server.paging.digest("list_files", arguments.get("folder"), arguments.get("recursive")))
        assert refusal(call, **arguments, cursor=server.paging.encode(scope, after=over)) == (
            "invalid_argument", server.paging.INVALID), arguments
        page = call(**arguments, cursor=server.paging.encode(scope, after=longest))
        assert not [item for item in page["items"] if "Byte/" in str(item)], (arguments, page)
    shutil.rmtree(vault / "Byte")


def check_deep_rules(vault):
    folder = vault / "Layers"
    for level in range(40):
        folder.mkdir()
        (folder / "AGENTS.md").write_text(f"Rule {level}.\n")
        folder = folder / "d"
    folder.mkdir()
    (folder / "n.md").write_text("# N\nbody\n")
    note = (folder / "n.md").relative_to(vault).as_posix()
    rules = files.folder_instructions(note)
    assert len(rules) == 40 and sum(map(files.rule_size, rules)) > 5000
    with patch.object(server, "READ_CAP", 1000):
        read = server.read_file(note)
        for result in (read, server.read_lines(note), server.read_section(note, 1, read["revision"])):
            first, *shown = result["folder_instructions"]
            left = len(rules) - len(shown) - 1
            assert left > 0 and first == {
                "path": "Layers/AGENTS.md", "content": None, "revision": None,
                "error": f"These folder instructions and the {left:,} after them did not fit in this response. Read "
                         "all of them with get_folder_instructions for the same path before acting."}, first
            for entry, rule in zip(shown, rules[left + 1:], strict=True):
                assert entry == rule or (entry["path"], entry["content"], entry["revision"]) == (
                    rule["path"], None, rule["revision"]) and "get_folder_instructions" in entry["error"], entry
            assert len(result["content"]) + sum(map(files.rule_size, shown)) <= 1000, result
        pages = paged(server.get_folder_instructions, note)
        assert joined(pages) == rules and len(pages) > 5, pages
        assert all(sum(map(files.rule_size, page["items"])) <= 1000 for page in pages), pages
    with patch.object(server, "READ_CAP", 0):
        assert server.read_file(note)["folder_instructions"] == rules
    shutil.rmtree(vault / "Layers")


def exhausted(call, *args, **kwargs):
    try:
        call(*args, **kwargs)
    except OSError as error:
        return error.errno
    raise AssertionError(f"{call.__name__} returned without an error")


def check_descriptor_limit(vault):
    deep = "/".join(["Limit", *["d"] * 300, "limitneedle.md"])
    (vault / deep).parent.mkdir(parents=True)
    (vault / deep).write_text("limitcontent\n")
    (vault / "Limit/a.md").write_text("limitcontent\n")
    assert server.search("limitcontent") == {"items": ["Limit/a.md", deep], "next": None}
    opened = descriptors()
    with descriptor_limit(100):
        for call, args in ((server.search, ("limitneedle",)), (server.search, ("limitcontent",)),
                           (server.list_files, ())):
            assert exhausted(call, *args, limit=200) == errno.EMFILE, call.__name__
    assert descriptors() == opened, (opened, descriptors())
    real_open, real_scandir = os.open, os.scandir

    def failing(code, target):
        def opener(path, flags, mode=0o777, *, dir_fd=None):
            if os.fspath(path) == target:
                raise OSError(code, os.strerror(code), path)
            return real_open(path, flags, mode, dir_fd=dir_fd)
        return opener

    def unlisted(code):
        def scandir(path="."):
            if isinstance(path, int) and os.readlink(f"/proc/self/fd/{path}") == os.fspath(vault / "Limit"):
                raise OSError(code, os.strerror(code))
            return real_scandir(path)
        return scandir

    for code in (errno.EMFILE, errno.ENFILE):
        for name, replacement in (("open", failing(code, os.fspath(vault))), ("open", failing(code, "d")),
                                  ("scandir", unlisted(code))):
            with patch.object(files.os, name, replacement):
                for call, args in ((server.search, ("limitneedle",)), (server.list_files, ())):
                    assert exhausted(call, *args, limit=200) == code, (code, name, call.__name__)
        with patch.object(files, "read_bytes", side_effect=OSError(code, os.strerror(code))):
            assert exhausted(server.search, "limitcontent") == code, code
    with patch.object(files.os, "open", failing(errno.EACCES, os.fspath(vault))):
        assert server.search("limitneedle") == server.list_files() == {"items": [], "next": None}
    outside = [path for path in walked(vault) if not path.startswith("Limit/")]
    for name, replacement, inside in (("open", failing(errno.EACCES, "d"), ["Limit/a.md"]),
                                      ("scandir", unlisted(errno.EACCES), [])):
        with patch.object(files.os, name, replacement):
            assert server.search("limitneedle") == {"items": [], "next": None}, name
            assert joined(paged(server.list_files, limit=200)) == sorted(outside + inside), name
    with patch.object(files, "read_bytes", side_effect=OSError(errno.EACCES, os.strerror(errno.EACCES))):
        assert server.search("limitcontent") == {"items": [], "next": None}
    assert descriptors() == opened, (opened, descriptors())
    shutil.rmtree(vault / "Limit")


def check_unreadable_names(vault):
    folder = vault / "Names"
    (folder / "Inner").mkdir(parents=True)
    raw = os.fsencode(folder)
    os.mkdir(raw + b"/bad\xfe")
    for name in (b"a.md", b"b\xff.md", b"c.md", b"bad\xfe/inner.md", b"Inner/d\xff.md", b"Inner/e.md"):
        with open(raw + b"/" + name, "w") as stream:
            stream.write("namesneedle\n")
    readable = ["Names/Inner/e.md", "Names/a.md", "Names/c.md"]
    assert server.list_files(folder="Names") == {"items": ["Names/Inner/", "Names/a.md", "Names/c.md"], "next": None}
    tree_pages = paged(server.list_files, folder="Names", recursive=True, limit=1)
    assert [item["path"] for item in joined(tree_pages)] == ["Names/Inner", *readable], tree_pages
    assert joined(paged(server.search, "namesneedle", limit=1)) == readable
    everything = joined(paged(server.list_files, limit=200))
    assert [path for path in everything if path.startswith("Names/")] == readable
    json.dumps(everything, ensure_ascii=False).encode()
    shutil.rmtree(folder)


def check_read_setting():
    for value, expected in (("", 100_000), ("  ", 100_000), ("0", 0), ("1000", 1000), (" 250000 ", 250_000)):
        with patch.dict(os.environ, MCP_READ_MAX_CHARS=value):
            assert config.read_limit() == expected, value
    with patch.dict(os.environ):
        os.environ.pop("MCP_READ_MAX_CHARS", None)
        assert config.read_limit() == 100_000
    message = ("Set MCP_READ_MAX_CHARS to a whole number of characters one read may return, at least 1000, 0 for no "
               "cap, or leave it empty for the default 100000")
    for value in ("-1", "1.5", "ten", "999", "1", "1e5", "100_000", "+1000", "١٠٠٠"):
        with patch.dict(os.environ, MCP_READ_MAX_CHARS=value):
            assert rejected(ValueError, "MCP_READ_MAX_CHARS", config.read_limit) == message, value
    assert rejected(ValueError, "MCP_READ_MAX_CHARS", load_server, MCP_READ_MAX_CHARS="999") == message
    assert load_server(MCP_READ_MAX_CHARS="5000").READ_CAP == 5000
    _, uncapped = asyncio.run(listing(load_server(MCP_READ_MAX_CHARS="0")))
    _, small = asyncio.run(listing(load_server(MCP_READ_MAX_CHARS="5000")))
    assert "read_limit" not in uncapped["read_file"]["description"] and "characters" not in uncapped[
        "list_files"]["description"]
    assert "at most limit lines and 12,000 characters" in uncapped["read_lines"]["description"]
    assert "Text longer than 5,000 characters is refused" in small["read_file"]["description"]
    assert "at most limit lines and 5,000 characters" in small["read_lines"]["description"]
    assert "in pages of at most limit entries and 5,000 characters." in small["list_files"]["description"]


@contextmanager
def fresh_vault(*patches):
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        vault = root / "vault"
        vault.mkdir()
        with ExitStack() as stack:
            stack.enter_context(patch.object(policy, "DATABASE_PATH", root / "policy.sqlite"))
            stack.enter_context(patch.object(vaults, "root", return_value=vault))
            for change in patches:
                stack.enter_context(change)
            yield vault


def test_listing():
    asyncio.run(check_listing())


def test_read_setting():
    check_read_setting()


def test_cull():
    check_cull()


def test_instruction_limits():
    check_instruction_limits()


def test_folder_session_context():
    with fresh_vault(
        patch.object(server, "permission"),
        patch.object(server.conflicts, "status", return_value={"state": "no_known_conflict"}),
    ) as vault:
        garden = "Projects/Garden"
        design = f"{garden}/Design"
        for folder in (design, "Projects/Kitchen", "Inbox"):
            (vault / folder).mkdir(parents=True)
        for folder in ("Projects", design, "Projects/Kitchen"):
            (vault / folder / "AGENTS.md").write_text(f"Rules for {folder}")
        (vault / garden / "README.md").write_text("Garden plans")

        readme = server.read_file(f"{garden}/README.md")
        assert readme["content"] == "Garden plans"
        inherited = server.get_folder_instructions(garden)
        assert inherited == {"items": readme["folder_instructions"], "next": None}
        assert [rule["path"] for rule in inherited["items"]] == ["Projects/AGENTS.md"]

        with pytest.raises(FileNotFoundError) as missing:
            server.read_file(f"{design}/README.md")
        assert missing.value.refusal_code == "not_found"
        rules = server.get_folder_instructions(design)
        assert [(rule["path"], rule["content"]) for rule in rules["items"]] == [
            ("Projects/AGENTS.md", "Rules for Projects"),
            (f"{design}/AGENTS.md", f"Rules for {design}"),
        ]
        assert rules["next"] is None
        with patch.object(server.conflicts, "status", return_value={"state": "conflict"}):
            unavailable = server.read_file(f"{design}/README.md")
            assert unavailable["content"] is None
            assert "folder_instructions" not in unavailable
            assert server.get_folder_instructions(design) == rules

        (vault / design / "README.md").write_text("Design brief\n" + "x" * 2000)
        with patch.object(server, "READ_CAP", 1000):
            first = server.read_lines(f"{design}/README.md", limit=1)
        assert first["content"].strip() == "Design brief"
        assert first["next"]
        assert first["folder_instructions"] == rules["items"]
        assert server.get_folder_instructions("Inbox") == {"items": [], "next": None}


def test_folder_names():
    check_folder_names()


def test_auth_settings():
    check_auth_settings()


@pytest.fixture(scope="class")
def shared_vault():
    with fresh_vault(
        patch.object(server, "identity", return_value=(policy.OWNER, CLIENT)),
        patch.object(server.conflicts, "guard", return_value={"remote_deleted": True}),
        patch.object(server.conflicts, "status", return_value={"state": "no_known_conflict"}),
    ) as vault:
        with policy.database() as db:
            db.executemany("INSERT INTO rules VALUES (?,?,?,?)",
                           [(policy.OWNER, CLIENT, operation, "allow") for operation in policy.OPERATIONS])
        yield vault


@pytest.mark.incremental
@pytest.mark.usefixtures("shared_vault")
class TestSharedVault:
    def test_placement(self, shared_vault):
        check_placement(shared_vault)

    def test_binary_reads(self):
        check_binary_reads()

    def test_observer_errors(self):
        check_observer_errors()

    def test_listing_pages(self, shared_vault):
        check_listing_pages(shared_vault)

    def test_read_pages(self, shared_vault):
        check_read_pages(shared_vault)

    def test_read_cap(self, shared_vault):
        check_read_cap(shared_vault)

    def test_long_note_rules(self, shared_vault):
        check_long_note_rules(shared_vault)

    def test_paged_permissions(self, shared_vault):
        check_paged_permissions(shared_vault)

    def test_deep_tree(self, shared_vault):
        check_deep_tree(shared_vault)

    def test_long_paths(self, shared_vault):
        check_long_paths(shared_vault)

    def test_unreadable_names(self, shared_vault):
        check_unreadable_names(shared_vault)

    def test_deep_rules(self, shared_vault):
        check_deep_rules(shared_vault)

    def test_descriptor_limit(self, shared_vault):
        check_descriptor_limit(shared_vault)


def test_audit():
    with fresh_vault(
        patch.object(server.conflicts, "guard", return_value={"remote_deleted": True}),
        patch.object(server.conflicts, "status", return_value={"state": "no_known_conflict"}),
    ) as vault:
        for operation in policy.OPERATIONS:
            set_rule(operation, "allow")
        asyncio.run(check_audit(vault))


def test_error_codes():
    with fresh_vault(patch.object(server.conflicts, "ObserverConnection", FakeObserver)) as vault:
        for operation in policy.OPERATIONS:
            set_rule(operation, "allow")
        asyncio.run(check_error_codes(vault))


def test_internal_faults():
    with fresh_vault(patch.object(server.conflicts, "ObserverConnection", FakeObserver)) as vault:
        for operation in policy.OPERATIONS:
            set_rule(operation, "allow")
        asyncio.run(check_internal_faults(vault))
