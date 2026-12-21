# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unreleased migrations stay inside the upgrade's transaction (unit 4-22a).

``alembic/env.py`` runs the whole upgrade in one transaction that holds the
migration lock (``pg_advisory_xact_lock``). An ``autocommit_block`` commits
that transaction, which releases the lock, so a second replica starting at the
same moment can run the same revisions. ``ALTER TYPE ... ADD VALUE`` is the
usual reason for the block; PostgreSQL 12 and later run it inside a
transaction, on one condition: the new value cannot be used before the commit,
so no revision of the same upgrade may use it.

Revisions that shipped are left as they are: installations ran them.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

VERSIONS = Path(__file__).resolve().parents[2] / "alembic" / "versions"
#: The last revision in a released tag (v0.30.1). Every later one is checked.
#: Leaving it behind after a release only keeps checking revisions that pass.
LAST_RELEASED = 116

_ADD_VALUE = re.compile(r"ADD\s+VALUE\s+(?:IF\s+NOT\s+EXISTS\s+)?'([^']+)'", re.IGNORECASE)


def _unreleased() -> list[Path]:
    return sorted(p for p in VERSIONS.glob("[0-9]*.py") if int(p.name[:4]) > LAST_RELEASED)


def _names(tree: ast.AST) -> set[str]:
    return {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)} | {
        n.id for n in ast.walk(tree) if isinstance(n, ast.Name)
    }


def _code_strings(path: Path) -> list[str]:
    """The string constants of a revision, docstrings left out."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    docs = {
        id(node.body[0].value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Module | ast.FunctionDef | ast.ClassDef)
        and node.body
        and isinstance(node.body[0], ast.Expr)
    }
    return [
        n.value
        for n in ast.walk(tree)
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs
    ]


def test_the_unreleased_revisions_are_found() -> None:
    found = {p.name[:4] for p in _unreleased()}
    assert {"0122", "0136", "0137"} <= found
    assert "0116" not in found


@pytest.mark.parametrize("path", _unreleased(), ids=lambda p: p.name[:4])
def test_no_unreleased_revision_leaves_the_transaction(path: Path) -> None:
    assert "autocommit_block" not in _names(ast.parse(path.read_text(encoding="utf-8")))


def test_no_unreleased_revision_uses_an_enum_value_the_same_upgrade_adds() -> None:
    strings = {p.name[:4]: _code_strings(p) for p in _unreleased()}
    added = {
        value: revision
        for revision, texts in strings.items()
        for text in texts
        for value in _ADD_VALUE.findall(text)
    }
    assert {
        "change_request_decided",
        "commit_status_forged",
        "exception_requested",
        "exception_decided",
    } <= set(added)
    for value in added:
        users = [
            revision
            for revision, texts in strings.items()
            for text in texts
            if value in _ADD_VALUE.sub("", text)
        ]
        assert users == [], f"{value} is added and used in the same upgrade by {users}"
