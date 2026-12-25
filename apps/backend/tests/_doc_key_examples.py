# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Read the guide examples that send an API key.

It starts from the key, not from the command: each key found in a fenced code
block must belong to a ``curl`` command whose method and URL were read, be a
header shown next to request lines that are then checked, or sit on one of the
few lines that call nothing. Anything else in such a block is reported.

A key is recognised by the names the guides use (``TRUSTEDOSS_API_KEY``,
``TRUSTEDOSS_BASELINE_API_KEY``), a ``tos_`` value, ``Bearer tos_`` followed by
anything, or a placeholder such as ``<API_KEY>``.

Known limits, where an example can still pass unread:

- a key held in a variable of any other name;
- code fenced with ``~~~``, indented code, ``<pre>`` and code inside a quote;
- an inline code span that runs over two lines;
- a ``wget`` that is commented out;
- a URL held in a variable: a path on a nearby line is read in its place.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_KEY = re.compile(
    r"TRUSTEDOSS(?:_BASELINE)?_API_KEY"
    r"|\btos_(?=<|[A-Za-z0-9]{4})"
    r"|Bearer\s+tos_"
    r"|<(?i:(?:[\w-]*[-_])?api[-_]?key)>"
)

# Lines that carry a key and send nothing.
_NO_CALL = tuple(
    re.compile(pattern)
    for pattern in (
        r"^\s*(#|//)",  # comment
        r"^\s*api-key:\s*\$\{\{\s*secrets\.\w+\s*\}\}\s*$",  # action input
        r"^\s*TRUSTEDOSS\w*API_KEY:\s*\$\{\{\s*secrets\.\w+\s*\}\}\s*$",  # env: entry
        r"^\s*(withCredentials\(\[string\(.*)?variable:\s*'TRUSTEDOSS\w*API_KEY'\)\]\)\s*\{\s*$",
        r"^\s*tos_[\w<>.…-]+\s*$",  # the key's format, shown alone
        r"^\s*\"detail\":",  # an error body naming a key prefix
    )
)

# A header shown on its own is let through only where the block asks for nothing.
_HEADER = re.compile(r"^\s*Authorization:\s*Bearer\s+\S+\s*$")
_REQUEST_LINE = re.compile(r"^\s*(GET|HEAD|POST|PUT|PATCH|DELETE)\s")

_CURL = re.compile(r"\bcurl(?=\s)")
_SEPARATOR = re.compile(r"&&|\|\||;|\bprintf\b")
_PAYLOAD = re.compile(r"(?:-d|-H|--data[\w-]*|--header|--json)\s+('[^']*'|\"(?:\\.|[^\"\\])*\")")
_API_PATH = re.compile(r"/(?:v1|auth)/[^\s\"'`\\)]*")
_ANY_URL = re.compile(r"https?://[^/\s\"'`]+([^\s\"'`\\)]*)")


@dataclass(frozen=True)
class Call:
    method: str
    path: str
    text: str


def _urls(command: str) -> list[str]:
    """The paths this command names itself: any ``/v1`` or ``/auth`` path,
    whatever stands for the host, or else whatever absolute URL it has."""
    bare = _PAYLOAD.sub(" ", command)
    return _API_PATH.findall(bare) or [path or "/" for path in _ANY_URL.findall(bare)]


def _method(command: str) -> str | None:
    """None when ``-X`` names something other than a method, such as a variable."""
    explicit = re.search(r"(?<=\s)(?:-[A-Za-z]*X\s*|--request[\s=]+)(\S+)", command)
    if explicit:
        value = explicit[1].strip("\"'")
        return value if re.fullmatch(r"[A-Z]+", value) else None
    if re.search(r"(?<=\s)(?:--get|-[A-Za-z]*G)(?=\s)", command):
        return "GET"
    sends = r"(?<=\s)(?:-[sSkLfvi]*[dF](?![A-Za-z-])|--data[\w-]*|--form[\w-]*|--json)"
    return "POST" if re.search(sends, command) else "GET"


def _split(line: str) -> list[str]:
    """One segment per ``curl``, each keeping the pipeline that feeds it."""
    starts = [match.start() for match in _CURL.finditer(line)]
    cuts = [0]
    for left, right in zip(starts, starts[1:], strict=False):
        separators = list(_SEPARATOR.finditer(line, left, right))
        cuts.append(separators[-1].start() if separators else right)
    cuts.append(len(line))
    return [line[a:b] for a, b in zip(cuts, cuts[1:], strict=False)]


def _borrowed(lines: list[str], index: int) -> tuple[str, str]:
    """``(line, path)`` of the nearest URL that belongs to no other command:
    a YAML folded script and a ``set --`` list put it on its own line."""
    nearby = lines[index + 1 : index + 7] + lines[max(index - 6, 0) : index][::-1]
    for line in nearby:
        if not _CURL.search(line) and (paths := _API_PATH.findall(line)):
            return line, paths[0]
    return "", ""


def read_examples(markdown: str) -> tuple[list[Call], list[str]]:
    """``(calls made with a key, key uses that could not be read)``."""
    calls: list[Call] = []
    unread: list[str] = []

    def command(segment: str, lines: list[str], index: int) -> None:
        text = segment.strip()[:160]
        paths = _urls(segment)
        source = segment
        if not paths:
            line, path = _borrowed(lines, index)
            paths, source = [path] if path else [], f"{segment} {line}"
        if not paths:
            # A command cut short with "..." names no endpoint.
            if not re.search(r"\.\.\.\s*$", segment):
                unread.append(f"no URL this test can read: {text}")
            return
        method = _method(source)
        if method is None:
            unread.append(f"no method this test can read: {text}")
            return
        for path in paths:
            calls.append(Call(method, path.split("?")[0], text))

    def header(lines: list[str]) -> None:
        """The requests an ``Authorization`` line is shown with, in its block."""
        for line in lines:
            if line.lstrip().startswith(("#", "//")) or _CURL.search(line):
                continue
            paths = _API_PATH.findall(line)
            request = _REQUEST_LINE.match(line)
            if paths and not request:
                unread.append(f"no method this test can read: {line.strip()[:160]}")
            elif request:
                calls.extend(Call(request[1], p.split("?")[0], line.strip()[:160]) for p in paths)

    def read(line: str, lines: list[str], index: int) -> None:
        for segment in _split(line):
            if not _KEY.search(segment):
                continue
            if _CURL.search(segment):
                command(segment, lines, index)
            elif _HEADER.search(segment):
                header(lines)
            elif not any(pattern.search(segment) for pattern in _NO_CALL):
                unread.append(f"a key no curl command takes: {segment.strip()[:160]}")

    fenced = re.compile(r"^[ \t]*```[^\n]*\n(.*?)^[ \t]*```", re.M | re.S)
    for block in fenced.findall(markdown):
        joined = re.sub(r"\\[ \t]*\n\s*", " ", block)
        joined = re.sub(r"(?<!\|)\|[ \t]*\n\s*", " | ", joined)
        lines = joined.split("\n")
        for index, line in enumerate(lines):
            read(line, lines, index)

    for span in re.findall(r"`([^`\n]+)`", fenced.sub("", markdown)):
        # Prose names keys often; only a command in it is an example.
        if re.search(r"\b(curl|wget)\s|requests\.", span):
            read(span, [span], 0)
    return calls, unread
