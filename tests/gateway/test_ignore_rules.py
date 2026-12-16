import unicodedata

import pytest

import ignore


def hidden(rules, path, folder=False):
    parts = path.split("/")
    layers = []
    for depth in range(len(parts)):
        text = rules.get("/".join(parts[:depth]))
        layers.append((depth, None if text is False else ignore.parse(text) if text is not None else []))
    return ignore.hides(layers, [ignore.key(part) for part in parts], folder)


SCENARIOS = {
    "whole folder": ({"Health": "*\n"}, {
        "Health/Labs.md": True, "Health/Kids/School.md": True, "Health": False, "Wealth/Labs.md": False}),
    "one file": ({"Wealth": "/Salary.md\n"}, {
        "Wealth/Salary.md": True, "Wealth/2026/Salary.md": False, "Wealth/Budget.md": False,
        "Salary.md": False}),
    "several files": ({"Wealth": "/Salary.md\n/Payslips 2026.md\nTax return *.md\n"}, {
        "Wealth/Salary.md": True, "Wealth/Payslips 2026.md": True, "Wealth/Payslips 2025.md": False,
        "Wealth/Tax return 2025.md": True, "Wealth/Archive/Tax return 2019.md": True,
        "Wealth/Tax returns.md": False}),
    "extensions and patterns": ({"": "*.pdf\n* (private).md\nDrafts/\n", "Recipes": "!*.pdf\n"}, {
        "Scan.pdf": True, "Health/Scan.pdf": True, "Recipes/Pie.pdf": False, "Recipes/Cakes/Torte.pdf": False,
        "Notes/Plan (private).md": True, "Notes/Plan.md": False, "Drafts/Idea.md": True,
        "Projects/Drafts/Idea.md": True, "Projects/Drafts": False}),
    "folder with exceptions": ({"Health": "*\n!Vaccines.md\n!Kids/School.md\n"}, {
        "Health/Vaccines.md": False, "Health/Labs.md": True, "Health/Kids/School.md": False,
        "Health/Kids/Doctor.md": True, "Health/Old/Vaccines.md": False, "Health/Old/Kids/School.md": True}),
    "root pattern with an exception in one folder": ({"": "*.abc\n", "Fruit": "!/banana.abc\n"}, {
        "Fruit/banana.abc": False, "Fruit/apple.abc": True, "Fruit/Tropical/banana.abc": True,
        "Veg/banana.abc": True, "banana.abc": True}),
    "root pattern with an exception below one folder": ({"": "*.abc\n", "Fruit": "!banana.abc\n"}, {
        "Fruit/banana.abc": False, "Fruit/Tropical/banana.abc": False, "Veg/banana.abc": True}),
    "a space after the exclamation mark": ({"": "*.abc\n", "Fruit": "! /banana.abc\n"}, {
        "Fruit/banana.abc": False, "Fruit/Tropical/banana.abc": True}),
    "a child file that does not match keeps the parent rule": ({"": "*.abc\n", "Fruit": "/notes.txt\n"}, {
        "Fruit/banana.abc": True, "Fruit/notes.txt": True, "Fruit/plan.md": False}),
    "the deepest matching file decides": ({"": "*.md\n", "A": "!*.md\n", "A/B": "*.md\n"}, {
        "x.md": True, "A/x.md": False, "A/B/x.md": True, "A/B/C/x.md": True, "A/C/x.md": False}),
    "the last matching line decides": ({"Show": "a.md\n!a.md\n", "Hide": "!a.md\na.md\n"}, {
        "Show/a.md": False, "Hide/a.md": True}),
    "letter case and Unicode form": ({"Wealth": "/salary.MD\n" + unicodedata.normalize("NFC", "/Café.md\n")}, {
        "Wealth/Salary.md": True, "Wealth/SALARY.md": True,
        unicodedata.normalize("NFD", "Wealth/Café.md"): True, "Wealth/Cafe.md": False}),
    "comments, blank lines and surrounding spaces": ({"Notes": "# Hidden from agents\n\n   /Secret.md   \r\n"}, {
        "Notes/Secret.md": True, "Notes/# Hidden from agents": False}),
    "a byte order mark": ({"Notes": "﻿/Secret.md\n"}, {"Notes/Secret.md": True}),
    "single-character wildcard": ({"Notes": "Note?.md\n"}, {
        "Notes/Note1.md": True, "Notes/Note10.md": False, "Notes/Note.md": False}),
    "a pattern with a slash is anchored": ({"Health": "Kids/School.md\n"}, {
        "Health/Kids/School.md": True, "Health/Old/Kids/School.md": False}),
    "folder patterns match folders only": ({"": "Drafts/\n"}, {
        "Drafts/a/b.md": True, "Drafts": False}),
    "an exception inside a hidden folder": ({"": "Drafts/\n!Drafts/keep.md\n"}, {
        "Drafts/keep.md": False, "Drafts/other.md": True}),
    "an exception for a whole subfolder": ({"Health": "*\n!Kids/\n"}, {
        "Health/Kids/School.md": False, "Health/Kids/Deep/Note.md": False, "Health/Labs.md": True}),
    "IGNORE.md is always hidden": ({"": "!IGNORE.md\n!*\n"}, {
        "IGNORE.md": True, "Notes/Ignore.MD": True, "Notes/IGNORE.md/inner.md": True, "Notes/a.md": False}),
    "an unusable IGNORE.md hides its folder": ({"Health": False}, {
        "Health/a.md": True, "Health/Kids/b.md": True, "Wealth/a.md": False}),
}


@pytest.mark.parametrize("name", SCENARIOS)
def test_scenario(name):
    rules, expected = SCENARIOS[name]
    found = {path: hidden(rules, path) for path in expected}
    assert found == expected, name


def test_folder_patterns_match_a_folder_path():
    assert hidden({"": "Drafts/\n"}, "Drafts", folder=True)
    assert hidden({"Health": "*\n!Kids/\n"}, "Health/Kids", folder=True) is False


@pytest.mark.parametrize("text,line", [
    ("**/x.md\n", 1), ("ok.md\n[ab].md\n", 2), ("a\\b.md\n", 1), ("/\n", 1), ("!\n", 1), ("a//b.md\n", 1),
    ("# comment\n\nDrafts//\n", 3), ("! \n", 1),
])
def test_unsupported_lines(text, line):
    with pytest.raises(ignore.Unsupported) as refused:
        ignore.parse(text)
    assert refused.value.line == line


def test_empty_and_comment_only_files_hide_nothing():
    assert ignore.parse("") == ignore.parse("# nothing\n\n") == []
    assert not hidden({"": ""}, "Notes/a.md")
