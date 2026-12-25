# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Read the guide examples that send an API key.

It starts from the key, not from the command: every key in a code block must
belong to a ``curl`` command whose URL was read, or sit on one of the few
lines that call nothing. Anything else is reported, so a form this reader does
not understand fails instead of passing unread.

A key is recognised by the names the guides use (``TRUSTEDOSS_API_KEY``,
``TRUSTEDOSS_BASELINE_API_KEY``) or a literal ``tos_`` value. Known limit: a
key held in a variable of any other name is not seen.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_KEY = re.compile(r"TRUSTEDOSS(?:_BASELINE)?_API_KEY|\btos_(?=<|[A-Za-z0-9]{4})")

# Lines that carry a key and send nothing.
_NO_CALL = tuple(
    re.compile(pattern)
    for pattern in (
        r"^\s*(#|//)",  # comment
        r"^\s*api-key:\s*\$\{\{\s*secrets\.\w+\s*\}\}\s*$",  # action input
        r"^\s*TRUSTEDOSS\w*API_KEY:\s*\$\{\{\s*secrets\.\w+\s*\}\}\s*$",  # env: entry
        r"^\s*(withCredentials\(\[string\(.*)?variable:\s*'TRUSTEDOSS\w*API_KEY'\)\]\)\s*\{\s*$",
        r"^\s*tos_[\w<>.…-]+\s*$",  # the key's format, shown alone
        r"^\s*Authorization: Bearer tos_<prefix>_<secret>\s*$",
        r"^\s*\"detail\":",  # an error body naming a key prefix
    )
)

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


def _method(command: str) -> str:
    explicit = re.search(r"(?<=\s)(?:-[A-Za-z]*X\s*|--request[\s=]+)[\"']?([A-Z]+)", command)
    if explicit:
        return explicit[1]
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
        for path in paths:
            calls.append(Call(_method(source), path.split("?")[0], text))

    def read(line: str, lines: list[str], index: int) -> None:
        for segment in _split(line):
            if not _KEY.search(segment):
                continue
            if _CURL.search(segment):
                command(segment, lines, index)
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
