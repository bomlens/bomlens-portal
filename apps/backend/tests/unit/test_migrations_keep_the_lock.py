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


def _uses(text: str, value: str) -> bool:
    """Whether the value stands in a string as a word of its own: the string
    itself, quoted in SQL, in an array literal or in the rows of a COPY.

    Not as part of a longer name: a table may be named after a value.
    """
    rest = _ADD_VALUE.sub("", text)
    return re.search(rf"(?<![\w$]){re.escape(value)}(?![\w$])", rest) is not None


def _users(strings: dict[str, list[str]], value: str) -> list[str]:
    return [rev for rev, texts in strings.items() if any(_uses(t, value) for t in texts)]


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
        users = _users(strings, value)
        assert users == [], f"{value} is added and used in the same upgrade by {users}"


_ADD = "op.execute(\"ALTER TYPE k ADD VALUE IF NOT EXISTS 'disk_alert'\")"


@pytest.mark.parametrize(
    ("code", "used"),
    [
        ("", False),
        ('op.create_table("disk_alert_states")', False),
        ("op.execute(\"GRANT SELECT ON disk_alert_states TO app\")", False),
        ("op.execute(\"INSERT INTO t (name) VALUES ('disk_alert_states')\")", False),
        ("op.execute(\"UPDATE n SET kind = 'disk_alert'\")", True),
        ("op.execute(\"UPDATE n SET kind = 'disk_alert'::k WHERE id = 1\")", True),
        ('op.bulk_insert(n, [{"kind": "disk_alert"}])', True),
        ("op.execute(\"UPDATE r SET kinds = '{cve,disk_alert}'\")", True),
        ("op.execute('UPDATE r SET kinds = \\'{\"disk_alert\"}\\'')", True),
        ('ROWS = "1\\tdisk_alert\\n2\\tcve\\n"', True),
        ('ROWS = "1\\told_disk_alert\\n2\\tdisk_alert2\\n"', False),
        ("op.execute(\"UPDATE r SET kinds = '{old_disk_alert,disk_alert_2}'\")", False),
        ('KIND = "disk_alert"\n    op.execute(f"UPDATE n SET kind = \'{KIND}\'")', True),
        # In the statement that also adds it.
        (
            "op.execute(\"ALTER TYPE k ADD VALUE 'disk_alert'; UPDATE n SET kind = 'disk_alert'\")",
            True,
        ),
    ],
)
def test_what_counts_as_using_a_value(tmp_path: Path, code: str, used: bool) -> None:
    revision = tmp_path / "0999_example.py"
    revision.write_text(f"def upgrade():\n    {_ADD}\n    {code}\n", encoding="utf-8")
    strings = {"0999": _code_strings(revision)}
    assert _users(strings, "disk_alert") == (["0999"] if used else [])
