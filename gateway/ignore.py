import re
import unicodedata
from collections import namedtuple

NAME = "IGNORE.md"
MAX_BYTES = 64 * 1024
UNSUPPORTED = re.compile(r"\*\*|[\[\]\\]")
Rule = namedtuple("Rule", "shown folder anchored parts")


class Unsupported(ValueError):
    def __init__(self, line):
        super().__init__(f"Unsupported pattern on line {line}")
        self.line = line


def key(name):
    return unicodedata.normalize("NFC", unicodedata.normalize("NFD", name.strip()).casefold())


NAME_KEY = key(NAME)


def component(text):
    return re.compile("".join(".*" if char == "*" else "." if char == "?" else re.escape(char) for char in key(text)),
                      re.DOTALL)


def parse(text):
    rules = []
    for number, line in enumerate(text.removeprefix("﻿").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        shown = line.startswith("!")
        pattern = line[1:].strip() if shown else line
        folder = pattern.endswith("/")
        pattern = pattern.removesuffix("/")
        parts = pattern.removeprefix("/").split("/")
        if UNSUPPORTED.search(pattern) or not all(parts):
            raise Unsupported(number)
        rules.append(Rule(shown, folder, "/" in pattern, tuple(map(component, parts))))
    return rules


def matches(rule, names, folder):
    last = len(names) - 1
    if rule.anchored:
        size = len(rule.parts)
        if size > len(names) or rule.folder and size == len(names) and not folder:
            return False
        return all(part.fullmatch(name) for part, name in zip(rule.parts, names))
    return any(rule.parts[0].fullmatch(name) and (index < last or folder or not rule.folder)
               for index, name in enumerate(names))


def hides(layers, names, folder):
    if NAME_KEY in names:
        return True
    hidden = False
    for depth, rules in layers:
        if rules is None:
            return True
        for rule in rules:
            if matches(rule, names[depth:], folder):
                hidden = not rule.shown
    return hidden
