# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Every write of a finding's person-owned columns moves its ``If-Match`` token.

Why this file exists
--------------------
On a cut-over pair the SCA API's ``If-Match`` token is the identity row's
``security_findings.verdict_changed_at`` (unit 2b-10e). A write that changes
a person's verdict or ownership (:data:`PERSON_OWNED_COLUMNS`) and leaves the
token where it was lets a drawer opened before the change save over it: the
save's token still matches. Unit 2b-09a's R10 clearing did exactly that until
2b-10d. So the token is held by the code, not by memory: a function in the
application that builds a write of ``SecurityFinding`` naming one of those
columns must also call :func:`services.sca_verdict.verdict_token_bump`, or be
listed in :data:`TOKEN_EXEMPT` with the reason it does not need to.

What counts as such a write is what the status write guard of
``test_judgment_read_sites.py`` counts (its scanner, with this column set):
``update()``/``insert()`` of the class or its table, the table's own
``update()``, bulk mappings or a ``SecurityFinding(...)`` row, in a function
that names a column as a keyword argument, a dict key or a dict
comprehension key (an unresolved key is ``?``), an assignment to the column
of a row, and SQL that sets it. The unit is the function, as there: a
statement and its values are often built apart. The bump must be called in
the same function; one in a nested function or in the caller does not count
(the cutover's two-step write is listed instead).

A ticket check (``ticket_status`` and friends) is the tracker's answer, not a
person's change, and moves no token (2b-10e); those columns are not here.
``status`` is the lifecycle, which a scan moves; not here either.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass

import pytest

from services.sca_verdict import ASSIGNMENT_COLUMNS, FINDING_COLUMN_OF, VERDICT_COLUMNS
from tests.unit.test_judgment_read_sites import (
    BACKEND,
    DYNAMIC,
    _WriteVisitor,
    backend_modules,
)

#: A person's verdict and ownership on the identity row: the moved verdict
#: and assignment columns under their identity names (``verdict_status`` for
#: the snapshot's ``status``, ``committed_due_on`` for its ``due_on``).
PERSON_OWNED_COLUMNS: frozenset[str] = frozenset(
    FINDING_COLUMN_OF[name] for name in (*VERDICT_COLUMNS, *ASSIGNMENT_COLUMNS)
)
BUMP = "verdict_token_bump"

#: ``(module, function)`` that write a person-owned column without calling
#: the bump themselves, and why that is right. An entry that no longer
#: matches a write fails as stale.
TOKEN_EXEMPT: dict[tuple[str, str], str] = {
    ("services/sca_verdict_cutover.py", "_write"): (
        "The cutover's verdict move: one UPDATE from VALUES per batch with a "
        "comprehension over the moved column names. cutover_pair moves the token of "
        "every identity row of the pair right after it (_renew_tokens), in the same "
        "transaction."
    ),
    ("services/security_check_ingest_service.py", "_finding_upsert"): (
        "The SARIF upsert: its conflict assignments are a comprehension over the "
        "observation columns the caller passes; a person-owned column is never one."
    ),
    ("services/security_check_ingest_service.py", "persist_results"): (
        "The SARIF save: the id map is a comprehension keyed by fingerprint, not a "
        "column; the write is _finding_upsert's."
    ),
    ("services/security_finding_write_service.py", "refresh_ticket"): (
        "The ticket check writes the ticket check columns only (not a person's change, "
        "2b-10e). ticket_url and ticket_key are keyword arguments of the outbound "
        "check call, and the audit's previous values a comprehension over the written "
        "keys."
    ),
}


@dataclass(frozen=True)
class Gap:
    module: str
    function: str
    line: int
    columns: tuple[str, ...]

    def __str__(self) -> str:
        return (
            f"{self.module}:{self.line} {self.function}() writes {', '.join(self.columns)} "
            f"of security_findings without {BUMP}()"
        )


class _TokenVisitor(_WriteVisitor):
    """The status write scan with :data:`PERSON_OWNED_COLUMNS`, which also
    records, per function, whether it calls the bump."""

    def __init__(self, module: str) -> None:
        super().__init__(module, PERSON_OWNED_COLUMNS)
        self.gaps: list[Gap] = []
        self._names: list[str] = ["<module>"]
        self._bumps: list[list[bool]] = []
        self._hits_before: list[int] = []

    def visit_Module(self, node: ast.Module) -> None:
        self._bumps.append([False])
        self._hits_before.append(0)
        super().visit_Module(node)

    def _visit_scope(self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda) -> None:
        self._names.append(node.name if not isinstance(node, ast.Lambda) else "<lambda>")
        self._bumps.append([False])
        self._hits_before.append(len(self.hits))
        super()._visit_scope(node)
        self._names.pop()

    visit_FunctionDef = _visit_scope
    visit_AsyncFunctionDef = _visit_scope
    visit_Lambda = _visit_scope

    def _close_frame(self) -> None:
        before = self._hits_before.pop()
        super()._close_frame()
        bumped = self._bumps.pop()[0]
        # Hits of nested frames were already taken by their own close.
        mine = self.hits[before:]
        del self.hits[before:]
        if mine and not bumped:
            self.gaps.append(
                Gap(
                    self.module,
                    ".".join(self._names[1:]) or "<module>",
                    min(hit.line for hit in mine),
                    tuple(sorted({hit.column for hit in mine})),
                )
            )

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
        if name == BUMP:
            self._bumps[-1][0] = True
        super().visit_Call(node)


def scan_token_source(source: str, module: str) -> list[Gap]:
    visitor = _TokenVisitor(module)
    visitor.visit(ast.parse(source, filename=module))
    return visitor.gaps


def scan_backend_tokens() -> list[Gap]:
    gaps: list[Gap] = []
    for path in backend_modules():
        rel = path.relative_to(BACKEND).as_posix()
        gaps.extend(scan_token_source(path.read_text(encoding="utf-8"), rel))
    return gaps


# ---------------------------------------------------------------------------
# The guard
# ---------------------------------------------------------------------------


def test_the_person_owned_columns_are_the_verdict_and_the_assignment() -> None:
    assert PERSON_OWNED_COLUMNS == {
        "verdict_status",
        "analysis_state",
        "analysis_justification",
        "analysis_source",
        "vex_origin",
        "analyst_user_id",
        "analyzed_at",
        "assignee_user_id",
        "committed_due_on",
        "ticket_url",
        "ticket_key",
    }


def test_every_write_of_a_person_owned_column_moves_the_token() -> None:
    gaps = [g for g in scan_backend_tokens() if (g.module, g.function) not in TOKEN_EXEMPT]
    assert gaps == [], "\n".join(str(g) for g in gaps)


def test_no_exemption_is_stale() -> None:
    found = {(g.module, g.function) for g in scan_backend_tokens()}
    stale = sorted(set(TOKEN_EXEMPT) - found)
    assert stale == [], stale


# ---------------------------------------------------------------------------
# The scanner itself (each shape fails without the bump, rule 7)
# ---------------------------------------------------------------------------

_HEADER = (
    "from sqlalchemy import update\n"
    "from models import SecurityFinding as F\n"
    "from services.sca_verdict import verdict_token_bump\n"
)


@pytest.mark.parametrize(
    ("body", "columns"),
    [
        # A keyword argument.
        (
            "def clear(s, ids):\n"
            "    s.execute(update(F).where(F.id.in_(ids)).values(verdict_status=None))\n",
            ("verdict_status",),
        ),
        # A dict key built apart from the statement.
        (
            "def assign(s, ids, who):\n"
            "    values = {'assignee_user_id': who}\n"
            "    s.execute(update(F).where(F.id.in_(ids)).values(values))\n",
            ("assignee_user_id",),
        ),
        # A column object as the key.
        (
            "def note(s, ids, text):\n"
            "    s.execute(update(F).values({F.analysis_justification: text}))\n",
            ("analysis_justification",),
        ),
        # A comprehension over names the scan cannot resolve.
        (
            "def copy(s, names, row):\n"
            "    s.execute(update(F).values({name: getattr(row, name) for name in names}))\n",
            (DYNAMIC,),
        ),
        # SQL.
        (
            "from sqlalchemy import text\n"
            "def raw(s):\n"
            "    s.execute(text('UPDATE security_findings SET ticket_key = NULL'))\n",
            ("ticket_key",),
        ),
    ],
)
def test_a_write_without_the_bump_is_a_gap(body: str, columns: tuple[str, ...]) -> None:
    gaps = scan_token_source(_HEADER + body, "services/example.py")
    assert [(g.function, g.columns) for g in gaps] == [(body.split("(")[0].split()[-1], columns)]


def test_the_bump_in_the_same_function_closes_the_gap() -> None:
    source = _HEADER + (
        "def clear(s, ids, now):\n"
        "    s.execute(update(F).where(F.id.in_(ids)).values(\n"
        "        verdict_status=None, verdict_changed_at=verdict_token_bump(now)))\n"
    )
    assert scan_token_source(source, "services/example.py") == []


def test_a_bump_in_a_nested_function_does_not_count_for_the_outer_one() -> None:
    source = _HEADER + (
        "def outer(s, ids, now):\n"
        "    def inner():\n"
        "        return verdict_token_bump(now)\n"
        "    s.execute(update(F).values(verdict_status=None))\n"
    )
    gaps = scan_token_source(source, "services/example.py")
    assert [(g.function, g.columns) for g in gaps] == [("outer", ("verdict_status",))]


def test_a_status_or_ticket_check_write_needs_no_bump() -> None:
    source = _HEADER + (
        "def judge(s, ids):\n"
        "    s.execute(update(F).values(status='fixed', ticket_status='Done'))\n"
    )
    assert scan_token_source(source, "services/example.py") == []


def test_a_read_of_a_person_owned_column_is_not_a_write() -> None:
    source = _HEADER + (
        "from sqlalchemy import select\n"
        "def read(s):\n"
        "    return s.execute(select(F).where(F.verdict_status == 'fixed')).all()\n"
    )
    assert scan_token_source(source, "services/example.py") == []
