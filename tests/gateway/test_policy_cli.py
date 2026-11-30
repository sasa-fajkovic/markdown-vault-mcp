import hashlib
import json
import os
import re
import sys
import time
from types import SimpleNamespace
from unittest.mock import patch

import pytest

pytestmark = pytest.mark.own_process

os.environ.update(VAULT_OWNER="owner", MCP_PUBLIC_URL="https://notes.example.test")

import policy
import vaults

CLIENT = "claude"
NO_REQUEST = "error: No live pending request with this ID\n"


@pytest.fixture(autouse=True)
def database(tmp_path):
    with patch.object(policy, "DATABASE_PATH", tmp_path / "policy.sqlite"):
        yield


def cli(capsys, *args):
    with patch.object(sys, "argv", ["policy.py", *args]):
        policy.main()
    return capsys.readouterr()


def refused_cli(capsys, *args):
    with pytest.raises(SystemExit) as stopped:
        cli(capsys, *args)
    return stopped.value.code, capsys.readouterr()


def clock(now):
    return patch.object(policy, "time", SimpleNamespace(time=lambda: now))


def ask(operation, arguments, now=None):
    with clock(time.time() if now is None else now), pytest.raises(PermissionError) as refused:
        policy.authorize(policy.OWNER, CLIENT, operation, arguments)
    return refused.value


def ticket(error):
    return re.fullmatch(r"Owner approval required for ([0-9a-f]{32})\. Retry the identical call after approval\.",
                        str(error))[1]


def rows():
    with policy.database() as db:
        return {row["id"]: dict(row) for row in db.execute("SELECT id,status,expires FROM requests")}


def test_pending_prints_one_json_object_per_live_request(capsys):
    cli(capsys, "set", CLIENT, "edit", "ask")
    cli(capsys, "set", CLIENT, "read", "ask")
    edit = ticket(ask("edit", {"path": "Notes/Café.md", "content": "héllo"}))
    read = ticket(ask("read", {"path": "Notes/Plan.md"}))
    with policy.database() as db:
        db.execute("INSERT INTO requests VALUES ('expired',?,?,'read','{}','x','pending',?)",
                   (policy.OWNER, CLIENT, int(time.time()) - 5))
    cli(capsys, "approve", read)
    shown = cli(capsys, "pending")
    assert shown.err == ""
    listed = [json.loads(line) for line in shown.out.splitlines()]
    assert sorted(item["id"] for item in listed) == sorted([edit, read])
    by_id = {item["id"]: item for item in listed}
    assert all(list(item) == ["id", "person", "client", "operation", "arguments", "status"] for item in listed)
    assert by_id[edit]["status"] == "pending" and by_id[read]["status"] == "approved"
    assert by_id[edit]["person"] == policy.OWNER and by_id[edit]["client"] == CLIENT
    assert json.loads(by_id[edit]["arguments"]) == {
        "path": "Notes/Café.md", "content_bytes": 6, "content_sha256": hashlib.sha256("héllo".encode()).hexdigest()}
    assert "héllo" not in shown.out
    assert "expired" not in rows()
    assert cli(capsys, "pending").out.count("\n") == 2


def test_pending_prints_nothing_without_requests(capsys):
    assert cli(capsys, "pending") == ("", "")


def test_approve_and_decline_print_nothing(capsys):
    cli(capsys, "set", CLIENT, "edit", "ask")
    first = ticket(ask("edit", {"path": "A.md", "content": "a"}))
    second = ticket(ask("edit", {"path": "B.md", "content": "b"}))
    assert cli(capsys, "approve", first) == ("", "")
    assert cli(capsys, "decline", second) == ("", "")
    assert {key: value["status"] for key, value in rows().items()} == {first: "approved", second: "declined"}


def test_approval_lasts_ten_minutes_from_the_decision(capsys):
    cli(capsys, "set", CLIENT, "edit", "ask")
    asked = int(time.time())
    request = ticket(ask("edit", {"path": "A.md", "content": "a"}, asked))
    with clock(asked + 300):
        cli(capsys, "approve", request)
    assert rows()[request]["expires"] == asked + 300 + policy.APPROVAL_SECONDS
    with clock(asked + 900):
        policy.authorize(policy.OWNER, CLIENT, "edit", {"path": "A.md", "content": "a"})
    assert request not in rows()


def test_approval_lapses_ten_minutes_after_the_decision(capsys):
    cli(capsys, "set", CLIENT, "edit", "ask")
    asked = int(time.time())
    arguments = {"path": "A.md", "content": "a"}
    request = ticket(ask("edit", arguments, asked))
    with clock(asked + 300):
        cli(capsys, "approve", request)
    renewed = ticket(ask("edit", arguments, asked + 901))
    assert renewed != request and list(rows()) == [renewed]


def test_decline_lasts_ten_minutes_from_the_decision(capsys):
    cli(capsys, "set", CLIENT, "edit", "ask")
    asked = int(time.time())
    arguments = {"path": "A.md", "content": "a"}
    request = ticket(ask("edit", arguments, asked))
    with clock(asked + 300):
        cli(capsys, "decline", request)
    assert rows()[request] == {"id": request, "status": "declined", "expires": asked + 300 + policy.APPROVAL_SECONDS}
    for moment in (asked + 601, asked + 900):
        assert str(ask("edit", arguments, moment)) == "The owner declined this request"
        assert list(rows()) == [request]
    renewed = ticket(ask("edit", arguments, asked + 901))
    assert renewed != request and list(rows()) == [renewed]
    assert rows()[renewed]["status"] == "pending"


def test_unknown_request_is_refused(capsys):
    cli(capsys, "set", CLIENT, "edit", "ask")
    request = ticket(ask("edit", {"path": "A.md", "content": "a"}))
    for action in ("approve", "decline"):
        code, shown = refused_cli(capsys, action, "0" * 32)
        assert code == 2 and shown.out == "" and shown.err.startswith("usage: ") and shown.err.endswith(NO_REQUEST)
    assert rows()[request]["status"] == "pending"


@pytest.mark.parametrize("first, second", [("approve", "approve"), ("approve", "decline"),
                                           ("decline", "approve"), ("decline", "decline")])
def test_decided_request_cannot_be_decided_again(capsys, first, second):
    cli(capsys, "set", CLIENT, "edit", "ask")
    request = ticket(ask("edit", {"path": "A.md", "content": "a"}))
    cli(capsys, first, request)
    decided = rows()[request]
    code, shown = refused_cli(capsys, second, request)
    assert code == 2 and shown.err.endswith(NO_REQUEST)
    assert rows()[request] == decided


def test_expired_request_cannot_be_decided(capsys):
    cli(capsys, "set", CLIENT, "edit", "ask")
    request = ticket(ask("edit", {"path": "A.md", "content": "a"}, time.time() - policy.APPROVAL_SECONDS - 5))
    assert request in rows()
    code, shown = refused_cli(capsys, "approve", request)
    assert code == 2 and shown.err.endswith(NO_REQUEST)
    assert cli(capsys, "pending") == ("", "")
    assert request not in rows()


def test_purge_trash_counts_then_removes_expired_archives(capsys, tmp_path):
    trash = tmp_path / "vault" / ".brain-mcp-trash"
    trash.mkdir(parents=True, mode=0o700)
    expired, recent = "a" * 32, "b" * 32
    for ticket in (expired, recent):
        for suffix in ("", ".base", ".json", ".confirmed"):
            (trash / (ticket + suffix)).write_text("x")
    old = time.time() - 3 * 86400
    os.utime(trash / (expired + ".confirmed"), (old, old))
    with patch.object(vaults, "root", return_value=tmp_path / "vault"):
        assert cli(capsys, "purge-trash", "--older-than-days", "2") == ('{"eligible": 1}\n', "")
        assert (trash / expired).exists()
        assert cli(capsys, "purge-trash", "--older-than-days", "2", "--apply") == ('{"purged": 1}\n', "")
        code, shown = refused_cli(capsys, "purge-trash", "--older-than-days", "0")
    assert not (trash / expired).exists() and (trash / recent).exists()
    assert code == 2 and shown.out == "" and shown.err.endswith("error: Trash retention must be at least one day\n")
