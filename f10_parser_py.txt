"""Line-level reading of a shell script: comments, continuations, quoting."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional


@dataclass(frozen=True)
class Line:
    number: int
    text: str
    raw: str


def strip_comment(line: str) -> str:
    """Remove a shell comment, respecting quotes and escaped #."""
    out: List[str] = []
    quote: Optional[str] = None
    i = 0
    while i < len(line):
        ch = line[i]
        if quote:
            out.append(ch)
            if ch == "\\" and quote == '"' and i + 1 < len(line):
                out.append(line[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "\\" and i + 1 < len(line):
            out.append(ch)
            out.append(line[i + 1])
            i += 2
            continue
        if ch == "#" and (i == 0 or line[i - 1].isspace()):
            break
        out.append(ch)
        i += 1
    return "".join(out).rstrip()


def join_continuations(text: str) -> List[Line]:
    """Join backslash-continued lines, keeping the first line's number."""
    raw_lines = text.splitlines()
    joined: List[Line] = []
    buf: List[str] = []
    start = 1
    for number, raw in enumerate(raw_lines, start=1):
        stripped = strip_comment(raw)
        if not buf:
            start = number
        if stripped.endswith("\\") and not stripped.endswith("\\\\"):
            buf.append(stripped[:-1].rstrip())
            continue
        buf.append(stripped)
        joined.append(Line(number=start, text=" ".join(p for p in buf if p).strip(), raw=raw))
        buf = []
    if buf:
        joined.append(Line(number=start, text=" ".join(p for p in buf if p).strip(), raw=raw_lines[start - 1]))
    return joined


def split_commands(text: str) -> List[str]:
    """Split one logical line on unquoted ; && || | and background &."""
    parts: List[str] = []
    buf: List[str] = []
    quote: Optional[str] = None
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if quote:
            buf.append(ch)
            if ch == "\\" and quote == '"' and i + 1 < n:
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            buf.append(ch)
            buf.append(text[i + 1])
            i += 2
            continue
        if ch in ";&|":
            part = "".join(buf).strip()
            if part:
                parts.append(part)
            buf = []
            i += 2 if text[i:i + 2] in ("&&", "||", ";;") else 1
            continue
        buf.append(ch)
        i += 1
    part = "".join(buf).strip()
    if part:
        parts.append(part)
    return parts


def mask_quoted(text: str) -> str:
    """Replace quoted segments with a placeholder of the same shape.

    Single-quoted text is masked fully. Double-quoted text keeps ``$`` and
    backslash so variable expansion can still be inspected.
    """
    out: List[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "'":
            j = i + 1
            while j < n and text[j] != "'":
                j += 1
            out.append("'" + " " * max(0, j - i - 1) + "'")
            i = j + 1
            continue
        if ch == '"':
            j = i + 1
            inner: List[str] = []
            while j < n and text[j] != '"':
                if text[j] == "\\" and j + 1 < n:
                    inner.append("  ")
                    j += 2
                    continue
                inner.append(text[j])
                j += 1
            out.append('"' + "".join(inner) + '"')
            i = j + 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def first_word(command: str) -> str:
    command = command.strip()
    while command.startswith(("sudo ", "command ", "builtin ", "exec ", "env ", "nohup ", "time ", "!")):
        for prefix in ("sudo ", "command ", "builtin ", "exec ", "env ", "nohup ", "time ", "! "):
            if command.startswith(prefix):
                command = command[len(prefix):].strip()
                break
        else:
            break
    while re.match(r"^[A-Za-z_][A-Za-z0-9_]*=\S*\s+", command):
        command = re.sub(r"^[A-Za-z_][A-Za-z0-9_]*=\S*\s+", "", command, count=1)
    match = []
    for ch in command:
        if ch.isspace():
            break
        match.append(ch)
    return "".join(match)
