import os
from contextlib import contextmanager
from unittest.mock import patch

import pytest

os.environ.update(VAULT_OWNER="owner", MCP_PUBLIC_URL="https://notes.example.test")

import files
import sections


def outline(text):
    return [tuple(section.describe()[key] for key in ("section_id", "heading", "level", "end_line"))
            for section in sections.outline(sections.LINE.findall(text)).values()]


@contextmanager
def opened(path):
    yield None, path


def note(text):
    with (patch.object(files, "parent", opened),
          patch.object(files, "snapshot", lambda fd, name, agent: (text.encode(), "revision"))):
        return sections.Note("Note.md")


def replaced(text, section_id, content):
    loaded = note(text)
    return loaded.replace(loaded.section(section_id), content)


@pytest.mark.parametrize("text, expected", [
    ("```\n# fenced\n```\n# Real\n", [(4, "Real", 1, 4)]),
    ("~~~\n# fenced\n~~~\n# Real\n", [(4, "Real", 1, 4)]),
    ("```python\n# comment\n```\n", []),
    ("````\n```\n# inner\n```\n# still inside\n````\n# Real\n", [(7, "Real", 1, 7)]),
    ("~~~\n```\n# inside\n~~~\n# Real\n", [(5, "Real", 1, 5)]),
    ("# Top\n```\n# never closed\n\n## Also inside\n", [(1, "Top", 1, 5)]),
    ("    # indented code\n\n# Real\n", [(3, "Real", 1, 3)]),
    ("   # Three spaces\n", [(1, "Three spaces", 1, 1)]),
    ("> # Quoted\n\n# Real\n", [(3, "Real", 1, 3)]),
    ("- # Listed\n\n# Real\n", [(3, "Real", 1, 3)]),
    ("<div>\n# inside html\n</div>\n\n# Real\n", [(5, "Real", 1, 5)]),
], ids=["backticks", "tildes", "info_string", "longer_outer_fence", "other_fence_char", "unclosed", "indented",
        "three_spaces", "block_quote", "list_item", "html_block"])
def test_headings_in_code_and_containers(text, expected):
    assert outline(text) == expected


@pytest.mark.parametrize("text, expected", [
    ("Title\n=====\nBody.\n", [(1, "Title", 1, 3)]),
    ("Title\n---\nBody.\n", [(1, "Title", 2, 3)]),
    ("Title\n   ---   \n", [(1, "Title", 2, 2)]),
    ("Paragraph.\n\n---\nAfter.\n", []),
    ("===\n", []),
    ("Line one\r\n  Line two  \r\n---\r\n", [(1, "Line one Line two", 2, 3)]),
    ("# A\nText.\n\nB\n=\n", [(1, "A", 1, 3), (4, "B", 1, 5)]),
], ids=["level_one", "level_two", "padded_underline", "thematic_break", "lone_underline", "multi_line_crlf",
        "after_atx"])
def test_setext_headings(text, expected):
    assert outline(text) == expected


def test_nested_sections_end_before_the_next_heading_at_their_level_or_above():
    assert outline("# A\n## B\n### C\n## D\n# E\n") == [
        (1, "A", 1, 4), (2, "B", 2, 3), (3, "C", 3, 3), (4, "D", 2, 4), (5, "E", 1, 5)]


def test_duplicate_headings_are_separate_sections():
    text = "# Same\none\n# Same\ntwo\n## Same\nthree\n"
    assert outline(text) == [(1, "Same", 1, 2), (3, "Same", 1, 6), (5, "Same", 2, 6)]
    assert replaced(text, 3, "# Same\nchanged\n") == "# Same\none\n# Same\nchanged\n"
    assert replaced(text, 5, "## Same\nchanged\n") == "# Same\none\n# Same\ntwo\n## Same\nchanged\n"
    assert replaced(text, 1, "# Same\nchanged\n") == "# Same\nchanged\n# Same\ntwo\n## Same\nthree\n"


@pytest.mark.parametrize("text, expected", [
    ("# A\n# B\n", [(1, "A", 1, 1), (2, "B", 1, 2)]),
    ("#\n## \n### ###\n", [(1, "", 1, 3), (2, "", 2, 3), (3, "", 3, 3)]),
    ("# A\n\n\n# B\n", [(1, "A", 1, 3), (4, "B", 1, 4)]),
], ids=["adjacent", "empty_titles", "blank_lines_only"])
def test_empty_sections(text, expected):
    assert outline(text) == expected


def test_empty_section_can_be_filled_or_removed():
    assert replaced("# A\n# B\n", 1, "# A\nNew.") == "# A\nNew.\n# B\n"
    assert replaced("# A\n# B\n", 1, "") == "# B\n"
    assert replaced("#\n# B\n", 1, "# A\n") == "# A\n# B\n"


@pytest.mark.parametrize("text, title", [
    ("## Title ##\n", "Title"),
    ("# Title #####   \n", "Title"),
    ("## Title#\n", "Title#"),
    ("## C#\n", "C#"),
    ("## Title ## more\n", "Title ## more"),
    ("## Title \\#\n", "Title \\#"),
    ("#   Spaced   \n", "Spaced"),
    ("## **Bold** and `code` [link](Other.md) <b>x</b>\n", "**Bold** and `code` [link](Other.md) <b>x</b>"),
    ("*Emphasis* [[Wiki link]]\n---\n", "*Emphasis* [[Wiki link]]"),
], ids=["closing_hashes", "long_closing_hashes", "hash_without_space", "language_name", "hashes_mid_title",
        "escaped_hash", "padding", "inline_markup", "setext_markup"])
def test_titles_drop_closing_hashes_and_keep_markup_raw(text, title):
    assert [item[1] for item in outline(text)] == [title]


@pytest.mark.parametrize("text", ["#hashtag\n", "####### Seven\n", "\\# Escaped\n"],
                         ids=["hashtag", "seven_hashes", "escaped"])
def test_not_headings(text):
    assert outline(text) == []


def test_line_endings_do_not_change_the_outline():
    text = "# A\nx\n\nB\n=\n## C\n```\n# no\n```\n"
    expected = [(1, "A", 1, 3), (4, "B", 1, 9), (6, "C", 2, 9)]
    assert outline(text) == expected
    assert outline(text.replace("\n", "\r\n")) == expected
    assert outline(text.replace("\n", "\r")) == expected
    assert outline("# A\r\nx\n## B\rbody\r\n") == [(1, "A", 1, 4), (3, "B", 2, 4)]


def test_replacement_keeps_the_file_line_endings():
    assert replaced("# A\r\nx\r\n# B\r\ny\r\n", 1, "# A\r\nnew") == "# A\r\nnew\r\n# B\r\ny\r\n"
    assert replaced("# A\rx\r# B\ry\r", 1, "# A\rnew") == "# A\rnew\r# B\ry\r"


@pytest.mark.parametrize("text, expected", [
    ("# A\nx\n# B", [(1, "A", 1, 2), (3, "B", 1, 3)]),
    ("# A\nx\n# B\ny", [(1, "A", 1, 2), (3, "B", 1, 4)]),
    ("Title\n---", [(1, "Title", 2, 2)]),
    ("Title\n===", [(1, "Title", 1, 2)]),
    ("# A", [(1, "A", 1, 1)]),
], ids=["last_heading", "last_body", "setext_two", "setext_one", "single_heading"])
def test_no_final_newline(text, expected):
    assert outline(text) == expected


def test_replacement_without_final_newline():
    assert replaced("# A\nx\n# B\ny", 3, "# B\nz") == "# A\nx\n# B\nz"
    assert replaced("# A\nx\n# B\ny", 1, "# A\nz") == "# A\nz\n# B\ny"
    assert replaced("# A\nx\n# B\ny\n", 3, "# B\nz") == "# A\nx\n# B\nz"


@pytest.mark.parametrize("text, expected", [
    ("---\ntitle: x\n---\n# A\n", [(4, "A", 1, 4)]),
    ("---\ntitle: x\n...\n# A\n", [(4, "A", 1, 4)]),
    ("---\n# a YAML comment\ntitle: x\n---\n# A\n", [(5, "A", 1, 5)]),
    ("---\r\ntitle: x\r\n---\r\n# A\r\n", [(4, "A", 1, 4)]),
    ("---   \ntitle: x\n---   \n# A\n", [(4, "A", 1, 4)]),
    ("---\n---\n# A\n", [(3, "A", 1, 3)]),
    ("---\ntitle: x\n---\nIntro\n=====\n", [(4, "Intro", 1, 5)]),
    ("---\ntitle: x\n---", []),
    ("---\ntitle: x\n# A\n", [(3, "A", 1, 3)]),
    ("\n---\ntitle: x\n---\n# A\n", [(3, "title: x", 2, 4), (5, "A", 1, 5)]),
    ("Intro.\n---\ntitle: x\n---\n", [(1, "Intro.", 2, 2), (3, "title: x", 2, 4)]),
    (" ---\nIntro\n---\nBody", [(2, "Intro", 2, 4)]),
    ("\t---\nIntro\n---\nBody", [(2, "Intro", 2, 4)]),
    ("    ---\nIntro\n---\nBody", [(2, "Intro", 2, 4)]),
], ids=["dashes", "dots", "yaml_comment", "crlf", "padded_markers", "empty", "setext_after", "no_body", "unclosed",
        "not_first_line", "mid_note", "space_before_marker", "tab_before_marker", "code_indent_before_marker"])
def test_front_matter(text, expected):
    assert outline(text) == expected


def test_front_matter_after_a_byte_order_mark():
    loaded = note("\ufeff---\ntitle: x\n---\n# A\nBody.\n")
    assert [section.describe() for section in loaded.sections.values()] == [
        {"section_id": 4, "heading": "A", "level": 1, "start_line": 4, "end_line": 5}]
    assert loaded.replace(loaded.section(4), "# A\nNew.\n") == "\ufeff---\ntitle: x\n---\n# A\nNew.\n"
