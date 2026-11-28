import re
from dataclasses import dataclass

from markdown_it import MarkdownIt

import files


@dataclass
class Section:
    title: str
    level: int
    start: int
    stop: int

    def describe(self):
        return {"section_id": self.start + 1, "heading": self.title, "level": self.level,
                "start_line": self.start + 1, "end_line": self.stop}


class Note:
    def __init__(self, path, expected=None):
        if not path.lower().endswith(".md"):
            raise ValueError("Choose a Markdown (.md) note")
        with files.parent(path) as (fd, name):
            data, self.revision = files.snapshot(fd, name)
        if expected is not None and self.revision != expected:
            raise ValueError("The file changed. List its sections again.")
        self.lines = re.findall(r"[^\r\n]*(?:\r\n|\r|\n)|[^\r\n]+$", data.decode())
        first = 0
        if self.lines and self.lines[0].strip() == "---":
            first = next((i + 1 for i in range(1, len(self.lines)) if self.lines[i].rstrip() in ("---", "...")), 0)
        tokens = MarkdownIt("commonmark").disable("inline").parse("".join(self.lines[first:]))
        self.sections = {}
        parents = []
        for index, token in enumerate(tokens):
            if token.type != "heading_open" or token.level != 0 or not token.markup.startswith("#"):
                continue
            level = len(token.markup)
            start = first + token.map[0]
            while parents and parents[-1].level >= level:
                parents.pop().stop = start
            section = Section(tokens[index + 1].content, level, start, len(self.lines))
            self.sections[start + 1] = section
            parents.append(section)

    def section(self, section_id):
        if section_id not in self.sections:
            raise ValueError("Use a section_id from list_sections for this revision")
        return self.sections[section_id]

    def replace(self, section, content):
        if content and section.stop < len(self.lines) and not content.endswith(("\n", "\r")):
            previous = self.lines[section.stop - 1]
            content += previous[len(previous.rstrip("\r\n")):] or "\n"
        return "".join(self.lines[:section.start]) + content + "".join(self.lines[section.stop:])
