# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Every write of a finding's status or resolution goes through the episode
record (stage 5, unit 5-01a).

Why this file exists
--------------------
``security_finding_episodes`` is the history the finding layer does not keep:
a recurrence clears ``resolved_at``. A write of ``security_findings.status``
or ``resolved_at`` that does not call
:func:`services.finding_episodes.record_episodes` leaves a hole in that
history which nothing can fill later: an episode that never closes, or a
reopening that never opens one, and every mean time to remediate after it is
wrong. So the record is held by the code: a function in the application that
builds a write of ``SecurityFinding`` naming either column must also name
``record_episodes`` (a call, or the function handed to ``run_sync``), or be
listed in :data:`EXEMPT` with the exact columns the scan finds there and why.

The scan is the status write scan of ``test_judgment_read_sites.py`` through
the token guard's visitor (``test_verdict_token_sites.py``), with these two
columns: ``update()``/``insert()`` of the class or its table, a
``SecurityFinding(...)`` row, bulk mappings, an assignment to a row's
column, SQL that sets it; a keyword, a dict key or a comprehension key in
the same function, ``?`` for a key it cannot resolve. The unit is the
function. Known limit, shared with those guards: a column name written by a
helper in another function (``sca_verdict.lifecycle_resolution`` returns the
``resolved_at`` its caller writes) is seen only through the caller's other
columns (``status`` in the same statement).
"""

from __future__ import annotations

import ast

import pytest

from tests.unit.test_judgment_read_sites import BACKEND, DYNAMIC, backend_modules
from tests.unit.test_verdict_token_sites import Gap, _TokenVisitor

#: The columns whose writes the episode record follows.
EPISODE_COLUMNS: frozenset[str] = frozenset({"status", "resolved_at"})
RECORD = "record_episodes"

#: ``(module, function)`` that write one of the columns without naming the
#: record: the exact columns found there, and why that is right.
EXEMPT: dict[tuple[str, str], tuple[frozenset[str], str]] = {
    ("services/security_finding_ingest.py", "_transition_statement"): (
        frozenset({"status", "resolved_at"}),
        "Builds the statement only; its one caller, write_finding_transitions, "
        "executes it and records the episodes "
        "(test_the_transition_statement_has_one_caller_that_records).",
    ),
    ("services/security_check_ingest_service.py", "_finding_upsert"): (
        frozenset({DYNAMIC}),
        "The SARIF upsert writes observation columns only "
        "(test_the_sarif_finding_columns_hold_no_episode_column); the state comes "
        "from the judgment, through write_finding_transitions.",
    ),
    ("services/security_check_ingest_service.py", "persist_results"): (
        frozenset({DYNAMIC}),
        "The SARIF save: the comprehension is the id map keyed by fingerprint, "
        "not a column; the write is _finding_upsert's.",
    ),
    ("services/security_finding_write_service.py", "update_assignment"): (
        frozenset({DYNAMIC}),
        "The assignment: its values are the allowed assignment fields, checked "
        "against a fixed set before the write, never the status.",
    ),
    ("services/sca_verdict.py", "write_ownership"): (
        frozenset({DYNAMIC}),
        "The ownership write: its values are refused unless every key is one of "
        "OWNERSHIP_COLUMNS (test_the_ownership_columns_hold_no_episode_column).",
    ),
    ("services/sca_verdict_seed.py", "set_seeded_verdict"): (
        frozenset({DYNAMIC}),
        "The demo and end-to-end seeds write the person's verdict columns of "
        "seeded rows (verdict_status), refused unless every key is in SEEDABLE "
        "(test_the_seedable_columns_hold_no_episode_column).",
    ),
}


def _scan(source: str, module: str) -> list[Gap]:
    visitor = _TokenVisitor(module, EPISODE_COLUMNS, frozenset({RECORD}))
    tree = ast.parse(source, filename=module)
    # ``run_sync(record_episodes, ...)`` names the function without calling it.
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _call_name(node) == "run_sync" and node.args:
            first = node.args[0]
            if isinstance(first, ast.Name) and first.id == RECORD:
                first_call = ast.Call(
                    func=ast.Name(id=RECORD, ctx=ast.Load()), args=[], keywords=[]
                )
                ast.copy_location(first_call, first)
                node.args[0] = first_call  # type: ignore[call-overload]
    visitor.visit(tree)
    return visitor.gaps


def _call_name(node: ast.Call) -> str | None:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def scan_backend() -> list[Gap]:
    gaps: list[Gap] = []
    for path in backend_modules():
        rel = path.relative_to(BACKEND).as_posix()
        gaps.extend(_scan(path.read_text(encoding="utf-8"), rel))
    return gaps


# ---------------------------------------------------------------------------
# The guard
# ---------------------------------------------------------------------------


def test_every_status_or_resolution_write_records_the_episode() -> None:
    gaps = [
        g
        for g in scan_backend()
        if (g.module, g.function) not in EXEMPT
        or frozenset(g.columns) != EXEMPT[(g.module, g.function)][0]
    ]
    assert gaps == [], "\n".join(
        f"{g.module}:{g.line} {g.function}() writes {', '.join(g.columns)} of "
        f"security_findings without {RECORD}()"
        for g in gaps
    )


def test_no_exemption_is_stale() -> None:
    found = {(g.module, g.function) for g in scan_backend()}
    stale = sorted(set(EXEMPT) - found)
    assert stale == [], stale


def test_the_three_writers_record_the_episode() -> None:
    """The writers the module docstring of ``services.finding_episodes`` names
    are found by the scan as writers and pass because they record: drop the
    record from one and the guard above fails (rule 7)."""
    writers = {
        "services/security_finding_ingest.py": "write_finding_transitions",
        "services/security_finding_write_service.py": "write_transitions",
        "services/sca_verdict.py": "_write_findings",
    }
    for module, function in writers.items():
        source = (BACKEND / module).read_text(encoding="utf-8")
        assert RECORD in source, module
        broken = source.replace(f"{RECORD},", "_not_the_record,").replace(
            f"{RECORD}(", "_not_the_record("
        )
        assert broken != source, f"the mutation did not reach {module}"
        gaps = {(g.module, g.function) for g in _scan(broken, module)}
        # The ingest's statement is built in _transition_statement (exempt);
        # its caller writes through it, so the check there is the caller test.
        if function == "write_finding_transitions":
            continue
        assert any(f == function or f.endswith("." + function) for _, f in gaps), (
            module,
            gaps,
        )


def test_the_transition_statement_has_one_caller_that_records() -> None:
    """The exemption of ``_transition_statement`` holds only while the one
    function that executes it also records the episodes."""
    source = (BACKEND / "services/security_finding_ingest.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    callers: set[str] = set()
    recorders: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            for inner in ast.walk(node):
                if isinstance(inner, ast.Call):
                    name = _call_name(inner)
                    if name == "_transition_statement":
                        callers.add(node.name)
                    if name == RECORD:
                        recorders.add(node.name)
    assert callers == {"write_finding_transitions"}
    assert "write_finding_transitions" in recorders


def test_the_ownership_columns_hold_no_episode_column() -> None:
    from services.sca_verdict import FINDING_COLUMN_OF, OWNERSHIP_COLUMNS

    names = {FINDING_COLUMN_OF.get(name, name) for name in OWNERSHIP_COLUMNS}
    assert (names | set(OWNERSHIP_COLUMNS)) & EPISODE_COLUMNS == set()


def test_the_seedable_columns_hold_no_episode_column() -> None:
    from services.sca_verdict import FINDING_COLUMN_OF
    from services.sca_verdict_seed import SEEDABLE

    assert {FINDING_COLUMN_OF[name] for name in SEEDABLE} & EPISODE_COLUMNS == set()


def test_the_sarif_finding_columns_hold_no_episode_column() -> None:
    """The SARIF upsert's exemption rests on this (rule 2)."""
    from integrations.sarif.records import _FINDING_FIELDS

    assert (set(_FINDING_FIELDS) | {"tool_family"}) & EPISODE_COLUMNS == set()


# ---------------------------------------------------------------------------
# The scan itself (each shape fails without the record, rule 7)
# ---------------------------------------------------------------------------

_HEADER = (
    "from sqlalchemy import update\n"
    "from models import SecurityFinding as F\n"
    "from services.finding_episodes import record_episodes\n"
)


@pytest.mark.parametrize(
    ("body", "columns"),
    [
        (
            "def close(s, ids):\n"
            "    s.execute(update(F).where(F.id.in_(ids)).values(status='fixed'))\n",
            ("status",),
        ),
        (
            "def resolve(s, ids, at):\n"
            "    values = {'resolved_at': at}\n"
            "    s.execute(update(F).where(F.id.in_(ids)).values(values))\n",
            ("resolved_at",),
        ),
        (
            "from sqlalchemy import text\n"
            "def raw(s):\n"
            "    s.execute(text('UPDATE security_findings SET status = NULL'))\n",
            ("status",),
        ),
        (
            "def assign(row: F):\n    row.resolved_at = None\n",
            ("resolved_at",),
        ),
    ],
)
def test_a_write_without_the_record_is_a_gap(body: str, columns: tuple[str, ...]) -> None:
    gaps = _scan(_HEADER + body, "services/example.py")
    name = body.split("(")[0].split()[-1]
    assert [(g.function, g.columns) for g in gaps] == [(name, columns)]


def test_a_record_call_in_the_same_function_closes_the_gap() -> None:
    source = _HEADER + (
        "def close(s, ids, events):\n"
        "    s.execute(update(F).where(F.id.in_(ids)).values(status='fixed'))\n"
        "    record_episodes(s, events)\n"
    )
    assert _scan(source, "services/example.py") == []


def test_the_record_handed_to_run_sync_closes_the_gap() -> None:
    source = _HEADER + (
        "async def close(s, ids, events):\n"
        "    await s.execute(update(F).where(F.id.in_(ids)).values(status='fixed'))\n"
        "    await s.run_sync(record_episodes, events)\n"
    )
    assert _scan(source, "services/example.py") == []


def test_a_record_in_a_nested_function_does_not_count() -> None:
    source = _HEADER + (
        "def outer(s, ids, events):\n"
        "    def inner():\n"
        "        record_episodes(s, events)\n"
        "    s.execute(update(F).values(status='fixed'))\n"
    )
    gaps = _scan(source, "services/example.py")
    assert [(g.function, g.columns) for g in gaps] == [("outer", ("status",))]


def test_another_column_needs_no_record() -> None:
    source = _HEADER + (
        "def note(s, ids):\n    s.execute(update(F).values(verdict_status='fixed', due_on=None))\n"
    )
    assert _scan(source, "services/example.py") == []
