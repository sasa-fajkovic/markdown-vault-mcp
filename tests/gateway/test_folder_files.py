import json
import logging
import os
import tempfile
import uuid
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

import pytest

pytestmark = pytest.mark.own_process

os.environ.update(MCP_AUTH_MODE="oidc", OIDC_PROVIDER="nextcloud", OIDC_ISSUER="https://identity.invalid",
                  OIDC_ID="fixture-id", OIDC_SECRET="fixture-secret", OIDC_SUBJECT="fixture-subject",
                  MCP_PUBLIC_URL="https://gateway.invalid")

import files
import policy
import vaults

with patch.object(logging.getLogger("notes.oauth"), "warning"):
    import server

CLIENT = "claude"
CANARY = "CANARY"
TREE = {
    "AGENTS.md": "Root rules.\n",
    "README.md": "Root description.\n",
    "IGNORE.md": "# Hidden from agents\n*.pdf\n*.abc\n* (private).md\nDrafts/\n!Drafts/keep.md\nPrivate/\n",
    "Scan.pdf": "CANARY scan\n",
    "Notes/Plan.md": "# Plan\n\nplan shown\n",
    "Notes/Plan (private).md": "CANARY private plan\n",
    "Notes/IGNORE.md": "Secret *\n",
    "Notes/Secret diary.md": "CANARY diary\n",
    "Drafts/Idea.md": "CANARY draft\n",
    "Drafts/keep.md": "keep shown\n",
    "Private/Key.md": "CANARY key\n",
    "Health/IGNORE.md": "*\n!Vaccines.md\n!Kids/School.md\n",
    "Health/AGENTS.md": "CANARY health rules\n",
    "Health/README.md": "CANARY health description\n",
    "Health/Vaccines.md": "# Vaccines\n\nvaccines shown\n",
    "Health/Labs.md": "# Labs\n\nCANARY labs\n",
    "Health/Kids/School.md": "school shown\n",
    "Health/Kids/Doctor.md": "CANARY doctor\n",
    "Clinic/IGNORE.md": "*\n!AGENTS.md\n!Visit.md\n",
    "Clinic/AGENTS.md": "Clinic rules.\n",
    "Clinic/Visit.md": "visit shown\n",
    "Clinic/Bill.md": "CANARY bill\n",
    "Wealth/IGNORE.md": "/Salary.md\n/Payslips 2026.md\nTax return *.md\n",
    "Wealth/AGENTS.md": "Wealth rules.\n",
    "Wealth/README.md": "Wealth description.\n",
    "Wealth/Budget.md": "budget shown\n",
    "Wealth/Salary.md": "CANARY salary\n",
    "Wealth/Payslips 2026.md": "CANARY payslips\n",
    "Wealth/Archive/Tax return 2019.md": "CANARY tax\n",
    "Wealth/Archive/Notes.md": "archive shown\n",
    "Recipes/IGNORE.md": "!*.pdf\n",
    "Recipes/Pie.pdf": "pie shown\n",
    "Recipes/Cakes/Torte.pdf": "torte shown\n",
    "Fruit/IGNORE.md": "! /banana.abc\n",
    "Fruit/banana.abc": "banana shown\n",
    "Fruit/apple.abc": "CANARY apple\n",
    "Fruit/Tropical/banana.abc": "CANARY tropical\n",
    "Broken/IGNORE.md": "**/x.md\n",
    "Broken/a.md": "CANARY broken\n",
    "Projects/AGENTS.md": "Projects rules.\n",
    "Projects/Garden/README.md": "Garden description.\n",
    "Projects/Garden/Design/AGENTS.md": "Design rules.\n",
    "Projects/Garden/Design/Plan.md": "# Design\n\ndesign shown\n",
}
VISIBLE = sorted([
    "AGENTS.md", "Clinic/AGENTS.md", "Clinic/Visit.md", "Drafts/keep.md", "Fruit/banana.abc",
    "Health/Kids/School.md", "Health/Vaccines.md", "Notes/Plan.md", "Projects/AGENTS.md",
    "Projects/Garden/Design/AGENTS.md", "Projects/Garden/Design/Plan.md", "Projects/Garden/README.md", "README.md",
    "Recipes/Cakes/Torte.pdf", "Recipes/Pie.pdf", "Wealth/AGENTS.md", "Wealth/Archive/Notes.md", "Wealth/Budget.md",
    "Wealth/README.md",
])
HIDDEN = sorted(set(TREE) - set(VISIBLE))
responses = []


def call(tool, *args, **kwargs):
    result = tool(*args, **kwargs)
    responses.append(json.dumps(result, ensure_ascii=False))
    return result


def refusal(tool, *args, **kwargs):
    try:
        result = tool(*args, **kwargs)
    except Exception as error:
        responses.append(str(error))
        return getattr(error, "refusal_code", None)
    responses.append(json.dumps(result, ensure_ascii=False))
    raise AssertionError(f"{tool.__name__}{args} returned {result}")


def build(vault, tree):
    for path, text in tree.items():
        (vault / path).parent.mkdir(parents=True, exist_ok=True)
        (vault / path).write_text(text)


def everything(**kwargs):
    items, cursor = [], None
    while True:
        page = call(server.list_files, limit=200, cursor=cursor, **kwargs)
        items += page["items"]
        cursor = page["next"]
        if cursor is None:
            return items


def revision(vault, path):
    return files.revision(os.stat(vault / path), (vault / path).read_bytes())


def conflict_observer(endpoint, **params):
    if endpoint == "/conflicts":
        return {"conflicts": [{"path": "Wealth/Salary.md", "branches": 2}, {"path": "Notes/Plan.md", "branches": 2},
                              {"path": "Health/Labs.md", "branches": 2}], "unclassified": 0, "next": None}
    raise AssertionError(endpoint)


@pytest.fixture(scope="module")
def vault():
    with tempfile.TemporaryDirectory() as scratch, ExitStack() as stack:
        root = Path(scratch) / "vault"
        root.mkdir()
        stack.enter_context(patch.object(policy, "DATABASE_PATH", Path(scratch) / "policy.sqlite"))
        stack.enter_context(patch.object(vaults, "root", return_value=root))
        stack.enter_context(patch.object(server, "identity", return_value=(policy.OWNER, CLIENT)))
        stack.enter_context(patch.object(server.conflicts, "guard", return_value={"remote_deleted": True}))
        stack.enter_context(patch.object(server.conflicts, "status", return_value={"state": "no_known_conflict"}))
        with policy.database() as db:
            db.executemany("INSERT INTO rules VALUES (?,?,?,?)",
                           [(policy.OWNER, CLIENT, operation, "allow") for operation in policy.RULE_OPERATIONS])
        build(root, TREE)
        yield root
    assert not any(CANARY in response for response in responses), [r for r in responses if CANARY in r][:3]


def test_listings_show_only_visible_files(vault):
    tree = everything(recursive=True)
    assert sorted(item["path"] for item in tree if item["type"] == "file") == VISIBLE
    assert sorted(item["path"] for item in tree if item["type"] == "folder") == [
        "Clinic", "Drafts", "Fruit", "Health", "Health/Kids", "Notes", "Projects", "Projects/Garden", "Projects/Garden/Design",
        "Recipes", "Recipes/Cakes", "Wealth", "Wealth/Archive"]
    assert everything() == VISIBLE
    assert call(server.list_files, folder="")["items"] == [
        "AGENTS.md", "Clinic/", "Drafts/", "Fruit/", "Health/", "Notes/", "Projects/", "README.md", "Recipes/",
        "Wealth/"]
    assert call(server.list_files, folder="Health")["items"] == ["Health/Kids/", "Health/Vaccines.md"]
    assert call(server.list_files, folder="Drafts")["items"] == ["Drafts/keep.md"]
    assert call(server.list_files, folder="Broken")["items"] == []
    assert call(server.list_files, folder="Wealth", recursive=False)["items"] == [
        {"path": "Wealth/AGENTS.md", "type": "file"}, {"path": "Wealth/Archive", "type": "folder"},
        {"path": "Wealth/Budget.md", "type": "file"}, {"path": "Wealth/README.md", "type": "file"}]


def test_search_skips_hidden_files(vault):
    assert call(server.search, CANARY) == {"items": [], "next": None}
    assert call(server.search, "shown")["items"] == [path for path in VISIBLE
                                                     if path.endswith(".md") and "shown" in TREE[path]]
    assert call(server.search, "salary") == {"items": [], "next": None}
    assert call(server.search, "ignore") == {"items": [], "next": None}


def test_folder_descriptions_and_rules(vault):
    folders = {item["path"]: item for item in everything(recursive=True) if item["type"] == "folder"}
    assert folders["Wealth"]["readme_path"] == "Wealth/README.md"
    assert folders["Projects/Garden"]["readme_path"] == "Projects/Garden/README.md"
    assert "readme_path" not in folders["Health"] and "readme_path" not in folders["Projects/Garden/Design"]
    rules = call(server.read_file, "Projects/Garden/Design/Plan.md")["folder_instructions"]
    assert [rule["path"] for rule in rules] == ["AGENTS.md", "Projects/AGENTS.md", "Projects/Garden/Design/AGENTS.md"]
    assert "Garden description" not in json.dumps(call(server.read_file, "Projects/Garden/Design/Plan.md"))
    assert [rule["path"] for rule in call(server.get_folder_instructions, "Projects/Garden")["items"]] == [
        "AGENTS.md", "Projects/AGENTS.md"]
    assert [rule["path"] for rule in call(server.read_file, "Health/Vaccines.md")["folder_instructions"]] == [
        "AGENTS.md"]
    assert [rule["path"] for rule in call(server.get_folder_instructions, "Health")["items"]] == ["AGENTS.md"]
    assert [rule["path"] for rule in call(server.read_file, "Clinic/Visit.md")["folder_instructions"]] == [
        "AGENTS.md", "Clinic/AGENTS.md"]
    assert [rule["path"] for rule in call(server.read_lines, "Wealth/Budget.md")["folder_instructions"]] == [
        "AGENTS.md", "Wealth/AGENTS.md"]
    assert call(server.read_file, "Health/Kids/School.md")["content"] == "school shown\n"
    assert call(server.read_file, "Fruit/banana.abc")["content"] == "banana shown\n"


@pytest.mark.parametrize("path", HIDDEN + [
    "Wealth/salary.md", "Wealth/SALARY.MD", "Health/Missing.md", "Drafts/New.md", "Private/Missing/Deep.md",
    "Notes/Secret plan.md", "Fruit/Tropical/New.abc", "Notes/ignore.md", "Notes/Ignore.MD", "Broken/Missing.md",
    "health/Labs.md", "HEALTH/kids/Doctor.md", "health/New.md", "wealth/Salary.md", "broken/a.md"])
def test_hidden_paths_refuse_every_tool(vault, path):
    revision_value = "v2-" + "0" * 64
    for tool, args, kwargs in (
            (server.read_file, (path,), {}),
            (server.read_file, (path,), {"encoding": "base64"}),
            (server.read_lines, (path,), {}),
            (server.list_sections, (path,), {}),
            (server.read_section, (path, 1, revision_value), {}),
            (server.sync_status, (path,), {}),
            (server.read_conflict_versions, (path,), {}),
            (server.get_folder_instructions, (path,), {}),
            (server.create_file, (path, "x"), {}),
            (server.edit_file, (path, revision_value, "x"), {}),
            (server.replace_section, (path, 1, revision_value, "x"), {}),
            (server.delete_file, (path, revision_value), {}),
            (server.move_file, (path, "Notes/Moved.md", revision_value), {}),
            (server.move_file, ("Notes/Plan.md", path, revision(vault, "Notes/Plan.md")), {}),
            (server.merge_conflict, (path, ["2-a", "2-b"], "x"), {})):
        assert refusal(tool, *args, **kwargs) == "hidden", (tool.__name__, path)
    assert (vault / "Notes/Plan.md").read_text() == TREE["Notes/Plan.md"]
    assert not (vault / "Notes/Moved.md").exists()


def test_files_never_change_through_hidden_paths(vault):
    assert sorted(path.relative_to(vault).as_posix() for path in vault.rglob("*")
                  if path.is_file() and not any(part.startswith(".") for part in path.relative_to(vault).parts)
                  ) == sorted(TREE)
    for path, text in TREE.items():
        assert (vault / path).read_text() == text, path


def test_folder_variants_reveal_nothing_but_shown_files(vault):
    assert refusal(server.read_file, "health/Vaccines.md") == "not_found"
    assert refusal(server.create_file, "health/Vaccines.md", "x") == "name_collision"
    assert refusal(server.create_file, "wealth/Plan.md", "x") == "name_collision"


def test_hidden_folders(vault):
    for folder in ("Private", "Private/Missing", "Drafts/Sub", "Notes/Secret notes"):
        assert refusal(server.list_files, folder=folder) == "hidden", folder
        assert refusal(server.list_files, folder=folder, recursive=True) == "hidden", folder
        assert refusal(server.get_folder_instructions, folder + "/") == "hidden", folder
    assert refusal(server.get_folder_instructions, "Private") == "hidden"
    assert call(server.get_folder_instructions, "Drafts")["items"][0]["path"] == "AGENTS.md"


def test_log_entries_respect_hidden_paths(vault):
    entry = str(uuid.uuid4())
    assert refusal(server.create_log_entry, "Drafts", entry, "# Idea\n") == "hidden"
    assert refusal(server.create_log_entry, "Notes", entry, "# Secret plan\n") == "hidden"
    assert refusal(server.create_log_entry, "Private/Log", entry, "# Note\n") == "hidden"
    assert not list((vault / "Notes").glob(f"*{entry}*")) and not (vault / "Private/Log").exists()
    created = call(server.create_log_entry, "Notes", entry, "# Daily plan\n")
    assert created["path"] == f"Notes/Daily plan - {entry}.md"
    (vault / created["path"]).unlink()


def test_restore_to_a_hidden_path_is_refused(vault):
    trash = vault / ".brain-mcp-trash"
    trash.mkdir(mode=0o700, exist_ok=True)
    for ticket, path in (("a" * 32, "Drafts/Old.md"), ("b" * 32, "Wealth/Salary.md"), ("c" * 32, "Notes/IGNORE.md")):
        (trash / (ticket + ".json")).write_text(json.dumps(path))
        (trash / ticket).write_text("CANARY restored\n")
        assert refusal(server.restore_file, ticket) == "hidden", path
    assert not (vault / "Drafts/Old.md").exists()


def test_conflict_listing_leaves_out_hidden_paths(vault):
    with patch.object(server.conflicts, "request", side_effect=conflict_observer):
        assert call(server.list_conflicts)["items"] == [{"path": "Notes/Plan.md", "branches": 2}]


def test_a_changed_ignore_file_applies_on_the_next_call(vault):
    rules = vault / "Wealth/IGNORE.md"
    assert call(server.read_file, "Wealth/Budget.md")["content"] == "budget shown\n"
    rules.write_text(TREE["Wealth/IGNORE.md"] + "/Budget.md\n")
    try:
        assert refusal(server.read_file, "Wealth/Budget.md") == "hidden"
        assert "Wealth/Budget.md" not in everything()
    finally:
        rules.write_text(TREE["Wealth/IGNORE.md"])
    assert call(server.read_file, "Wealth/Budget.md")["content"] == "budget shown\n"
    rules.unlink()
    try:
        assert call(server.read_file, "Wealth/Salary.md")["content"] == "CANARY salary\n"
        responses.pop()
    finally:
        rules.write_text(TREE["Wealth/IGNORE.md"])
    assert refusal(server.read_file, "Wealth/Salary.md") == "hidden"


@pytest.mark.parametrize("name,make,reason", [
    ("unsupported", lambda path: path.write_text("ok.md\n[ab].md\n"), "reason=unsupported_line line=2"),
    ("binary", lambda path: path.write_bytes(b"\xff\xfe\n"), "reason=not_utf8"),
    ("large", lambda path: path.write_text("#" * (64 * 1024 + 1)), "reason=too_large"),
    ("folder", lambda path: path.mkdir(), "reason=unreadable"),
    ("link", lambda path: path.symlink_to("Other.md"), "reason=unreadable"),
    ("pipe", lambda path: os.mkfifo(path), "reason=unreadable"),
    ("twice", lambda path: (path.write_text("/x.md\n"), path.with_name("ignore.md").write_text("/y.md\n")),
     "reason=several_files"),
])
def test_an_unusable_ignore_file_hides_its_folder(vault, name, make, reason):
    folder = vault / f"Unusable {name}"
    folder.mkdir()
    (folder / "Other.md").write_text("CANARY other\n")
    (folder / "Sub").mkdir()
    (folder / "Sub/Deep.md").write_text("CANARY deep\n")
    make(folder / "IGNORE.md")
    records = []
    handler = logging.Handler()
    handler.emit = records.append
    files.ignore_log.addHandler(handler)
    try:
        for path in (f"Unusable {name}/Other.md", f"Unusable {name}/Sub/Deep.md", f"Unusable {name}/New.md"):
            assert refusal(server.read_file, path) == "hidden", path
            assert refusal(server.create_file, path, "x") == "hidden", path
        assert not [path for path in everything() if path.startswith("Unusable")]
        assert call(server.search, "CANARY") == {"items": [], "next": None}
        assert refusal(server.read_file, f"Unusable {name}/Other.md") == "hidden"
    finally:
        files.ignore_log.removeHandler(handler)
    messages = [record.getMessage() for record in records]
    assert len(messages) == 1 and "event=ignore_file_unusable" in messages[0] and reason in messages[0], messages
    assert "Other.md" not in messages[0] and "CANARY" not in messages[0]
    for child in sorted(folder.rglob("*"), key=lambda item: -len(item.parts)):
        if child.is_dir() and not child.is_symlink():
            child.rmdir()
        else:
            child.unlink()
    folder.rmdir()


def test_server_instructions_explain_hidden():
    assert ("[hidden] means the owner has hidden that path from agents: do not try to reach it another way, and tell "
            "the user.") in server.mcp.instructions
    assert server.OUTCOMES["hidden"] == "denied"
