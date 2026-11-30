import re
from dataclasses import dataclass

from markdown_it import MarkdownIt
from markdown_it.rules_block.table import table

import files
from refusals import refuse


LINE = re.compile(r"[^\r\n]*(?:\r\n|\r|\n)|[^\r\n]+$")
PAGE_CHARS = 12000
BOM = "\ufeff"
MARKDOWN = MarkdownIt("commonmark").disable("inline")
MARKDOWN.block.ruler.after("heading", "table_after_heading", table, {"alt": ["paragraph", "reference"]})


def line_page(text, start_line, start_column, limit, page_chars=PAGE_CHARS):
    result = []
    remaining = page_chars
    for number, match in enumerate(LINE.finditer(text), 1):
        if number < start_line:
            continue
        column = start_column if number == start_line else 1
        if number >= start_line + limit or remaining == 0:
            return "".join(result), {"start_line": number, "start_column": 1}
        if column > len(match[0]):
            raise refuse("invalid_argument", "Column is outside the requested line.")
        part = match[0][column - 1:column - 1 + remaining]
        result.append(part)
        remaining -= len(part)
        if column - 1 + len(part) < len(match[0]):
            return "".join(result), {"start_line": number, "start_column": column + len(part)}
    if not result and (text or (start_line, start_column) != (1, 1)):
        raise refuse("invalid_argument", "Line is outside the file.")
    return "".join(result), None


@dataclass
class Section:
    title: str
    level: int
    start: int
    stop: int

    def describe(self):
        return {"section_id": self.start + 1, "heading": self.title, "level": self.level,
                "start_line": self.start + 1, "end_line": self.stop}


def ending(line):
    return line[len(line.rstrip("\r\n")):]


def outline(lines):
    first = 0
    if lines and lines[0].rstrip() == "---":
        first = next((i + 1 for i in range(1, len(lines)) if lines[i].rstrip() in ("---", "...")), 0)
    tokens = MARKDOWN.parse("".join(lines[first:]))
    sections = {}
    parents = []
    for index, token in enumerate(tokens):
        if token.type != "heading_open" or token.level != 0:
            continue
        level = int(token.tag[1:])
        start = first + token.map[0]
        while parents and parents[-1].level >= level:
            parents.pop().stop = start
        title = tokens[index + 1].content
        if not token.markup.startswith("#"):
            title = " ".join(part.strip() for part in title.splitlines())
        section = Section(title, level, start, len(lines))
        sections[start + 1] = section
        parents.append(section)
    return sections


class Note:
    def __init__(self, path, expected=None):
        if not path.lower().endswith(".md"):
            raise refuse("invalid_argument", "Choose a Markdown (.md) note")
        with files.parent(path) as (fd, name):
            data, self.revision = files.snapshot(fd, name, agent=True)
        if expected is not None and self.revision != expected:
            raise refuse("stale_revision", "The file changed. List its sections again.")
        text = files.utf8_text(data)
        self.bom = BOM if text.startswith(BOM) else ""
        self.lines = LINE.findall(text[len(self.bom):])
        self.sections = outline(self.lines)

    def section(self, section_id):
        if section_id not in self.sections:
            raise refuse("invalid_argument", "Use a section_id from list_sections for this revision")
        return self.sections[section_id]

    def replace(self, section, content):
        if self.bom and section.start == 0:
            content = content.removeprefix(BOM)
        if content and section.stop < len(self.lines) and not content.endswith(("\n", "\r")):
            content += ending(self.lines[section.stop - 1]) or "\n"
        head, tail = self.lines[:section.start], self.lines[section.stop:]
        expected = surroundings(self.lines, self.sections, section.start, len(tail))
        found, lines = rebuild(head, content, tail)
        if found != expected:
            middle = LINE.findall(content)
            padded = list(middle)
            if found[0] != expected[0] and touching(head, padded or tail):
                padded.insert(0, ending(head[-1]))
            if found[1] != expected[1] and touching(padded or head, tail):
                padded.append(ending((padded or head)[-1]))
            if padded != middle:
                found, lines = rebuild(head, "".join(padded), tail)
        if found != expected:
            raise refuse("section_boundary", "This replacement would change headings outside the selected section, even "
                         "with blank lines around it. Close any code fence, HTML block or front matter it opens, and end "
                         "any list before an indented heading that follows it.")
        return self.bom + "".join(lines)


def touching(above, below):
    return bool(above and below and above[-1].strip() and below[0].strip())


def rebuild(head, content, tail):
    lines = LINE.findall("".join(head) + content + "".join(tail))
    return surroundings(lines, outline(lines), len(head), len(tail)), lines


def surroundings(lines, sections, start, tail):
    return ([(item.start, item.level, item.title) for item in sections.values() if item.start < start],
            [(len(lines) - item.start, item.level, item.title) for item in sections.values()
             if item.start >= len(lines) - tail])
