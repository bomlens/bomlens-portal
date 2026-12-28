# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The published API reference carries no internal references.

Route docstrings, summaries and schema descriptions become
``docs-site/static/openapi.json`` and the Postman collection. A reader of
those cannot look up a rule number, a work item, an issue or a file of this
repository, so none of them may appear there. Code comments are not checked.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

import pytest

import core.openapi
from main import app

_TEXT_KEYS = frozenset({"description", "summary", "title"})

#: Words that look like a work item but are public names.
_PUBLIC_NAMES = re.compile(r"G7|CWE-\d+|SHA-\d+|GPL-\d")

_INTERNAL = re.compile(
    r"CLAUDE"
    r"|\b[\w-]+\.(?:md|py)\b"  # a file of this repository
    r"|\bdocs/\S+"
    r"|\bdocstring\b"
    r"|#\d+"  # an issue or a pull request
    r"|(?<![\w-])[A-Z]{1,3}-?\d{1,3}[a-z]?\b(?!-\d)"  # W2, ER28a, M-15
    r"|\b\d[a-z]?-\d{2}[a-z]\b"  # 4-05b
    r"|\bv2\.\d"  # a development milestone, never a release
    r"|\b(?:Phase|Track|Wave|Chore|unit|plan|rule) #?(?:[A-Z]\b|\d)"
)


def _internal_references(text: str) -> list[str]:
    return [
        m[0] for m in _INTERNAL.finditer(text) if not _PUBLIC_NAMES.fullmatch(m[0])
    ]


def _texts(node: Any, path: str = "") -> Iterator[tuple[str, str]]:
    if isinstance(node, dict):
        for key, value in node.items():
            if key in _TEXT_KEYS and isinstance(value, str):
                yield f"{path}/{key}", value
            else:
                yield from _texts(value, f"{path}/{key}")
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _texts(value, f"{path}/{index}")


#: Switches whose environment variable is not the function name in capitals.
_VARIABLES = {"gate_field_reflects_exceptions_enabled": "GATE_FIELD_REFLECTS_EXCEPTIONS"}


@pytest.fixture
def full_document(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """The document with every optional route and field in it."""
    switches = [name for name in vars(core.openapi) if name.endswith("_enabled")]
    assert switches
    for name in switches:
        monkeypatch.setenv(_VARIABLES.get(name, name.upper()), "true")
    still_off = [name for name in switches if not getattr(core.openapi, name)()]
    assert not still_off, f"switches this test did not turn on: {still_off}"
    return app.openapi()


def test_published_texts_carry_no_internal_reference(
    full_document: dict[str, Any],
) -> None:
    texts = list(_texts(full_document))
    assert len(texts) > 1000

    found = [
        f"{path}: {', '.join(references)}"
        for path, text in texts
        if (references := _internal_references(text))
    ]
    assert not found, (
        "internal references in the published API reference (say what the API "
        "does, or move the note into a code comment):\n  " + "\n  ".join(found)
    )


@pytest.mark.parametrize(
    "text",
    [
        "Public (explicit exception to CLAUDE.md core rule #12).",
        "Filter by verdict (gap #27).",
        "W2 toggle.",
        "Owner of the work (ER28a).",
        "A half-configured provider (M-15).",
        "The policy loosening (4-05b).",
        "Reachability signal (v2.3).",
        "Phase M verdict.",
        "See services/vex_import.py.",
    ],
)
def test_the_check_recognises_an_internal_reference(text: str) -> None:
    assert _internal_references(text)


@pytest.mark.parametrize(
    "text",
    [
        "Observable Response Discrepancy (CWE-204).",
        "The seven G7 clusters.",
        "GPL-3.0-only outranks MIT; release label v1.2.3; hour of day (0-23).",
        "A CVE id such as CVE-2024-1234.",
    ],
)
def test_the_check_leaves_public_names_alone(text: str) -> None:
    assert not _internal_references(text)
