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
function, and in it the call must be where every write it covers reaches
it: in the block of the write or a block around it, never only in another
branch (``if``/``else``, ``try``/``except``) or in a nested function or
lambda.

What the guard cannot see:

* a column name written by a helper in another function
  (``sca_verdict.lifecycle_resolution`` returns the ``resolved_at`` its caller
  writes) is seen only through the caller's other columns (``status`` in the
  same statement);
* which findings the call reports: a call given a filtered event list (only
  some of the rows the function wrote) passes. The writers build the list
  from the same rows they write, and the integration tests of
  ``tests/integration/test_finding_episodes*.py`` hold each writer to it;
* whether the call runs: a ``return`` between the write and the call, or a
  condition inside the call's arguments, is not followed.
"""

from __future__ import annotations

import ast
from collections.abc import Iterator
from typing import Any

import pytest

from tests.unit.test_judgment_read_sites import BACKEND, DYNAMIC, _WriteVisitor, backend_modules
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


_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
_BLOCK_FIELDS = ("body", "orelse", "finalbody", "handlers")


def _own_statements(
    block: list[ast.stmt], chain: tuple[int, ...], out: list[tuple[ast.stmt, tuple[int, ...]]]
) -> None:
    """Every statement of a function outside nested scopes, with the blocks
    around it (outermost first, its own block last)."""
    here = (*chain, id(block))
    for stmt in block:
        out.append((stmt, here))
        if isinstance(stmt, _SCOPES):
            continue
        for field in _BLOCK_FIELDS:
            inner = getattr(stmt, field, None)
            if isinstance(inner, list) and inner and isinstance(inner[0], ast.stmt):
                _own_statements(inner, here, out)
            elif isinstance(inner, list):
                for handler in inner:
                    if isinstance(handler, ast.ExceptHandler):
                        _own_statements(handler.body, here, out)
        for case in getattr(stmt, "cases", []) or []:
            _own_statements(case.body, here, out)


def _innermost(statements: list[tuple[ast.stmt, tuple[int, ...]]], line: int, col: int = 0) -> Any:
    best: tuple[ast.stmt, tuple[int, ...]] | None = None
    for stmt, chain in statements:
        start = (stmt.lineno, stmt.col_offset)
        end = (stmt.end_lineno or stmt.lineno, stmt.end_col_offset or 10**6)
        if start <= (line, col) <= end or stmt.lineno == line:
            if (
                best is None
                or len(chain) > len(best[1])
                or (len(chain) == len(best[1]) and stmt.lineno >= best[0].lineno)
            ):
                best = (stmt, chain)
    return best


def _own_calls(node: ast.AST) -> Iterator[ast.Call]:
    """Calls in ``node`` outside nested scopes."""
    for child in ast.iter_child_nodes(node):
        if isinstance(child, _SCOPES):
            continue
        if isinstance(child, ast.Call):
            yield child
        yield from _own_calls(child)


class _EpisodeVisitor(_TokenVisitor):
    """The token guard's scan, with the record required where the write
    reaches it (module docstring)."""

    def __init__(self, module: str) -> None:
        super().__init__(module, EPISODE_COLUMNS, frozenset({RECORD}))
        self._scope_nodes: list[ast.AST] = []

    def _visit_scope(self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda) -> None:
        self._scope_nodes.append(node)
        super()._visit_scope(node)
        self._scope_nodes.pop()

    visit_FunctionDef = _visit_scope
    visit_AsyncFunctionDef = _visit_scope
    visit_Lambda = _visit_scope

    def _close_frame(self) -> None:
        before = self._hits_before.pop()
        _WriteVisitor._close_frame(self)
        recorded = self._bumps.pop()[0]
        mine = self.hits[before:]
        del self.hits[before:]
        if not mine:
            return
        node = self._scope_nodes[-1] if self._scope_nodes else None
        missing = list(mine) if not recorded else self._unreached(node, mine)
        if missing:
            self.gaps.append(
                Gap(
                    self.module,
                    ".".join(self._names[1:]) or "<module>",
                    min(hit.line for hit in missing),
                    tuple(sorted({hit.column for hit in missing})),
                )
            )

    @staticmethod
    def _unreached(node: ast.AST | None, hits: list[Any]) -> list[Any]:
        """The writes no record call of the function reaches."""
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            return []  # a lambda or the module: one expression, one block
        missing = set(_unreached_lines(node, [hit.line for hit in hits]))
        return [hit for hit in hits if hit.line in missing]


def _unreached_lines(node: ast.FunctionDef | ast.AsyncFunctionDef, lines: list[int]) -> list[int]:
    """The lines of ``node`` no record call of its own reaches: none in the
    block of the line or a block around it, outside nested scopes."""
    statements: list[tuple[ast.stmt, tuple[int, ...]]] = []
    _own_statements(node.body, (), statements)
    call_blocks: set[int] = set()
    for stmt, _chain in statements:
        if isinstance(stmt, _SCOPES):
            continue
        for call in _own_calls(stmt):
            if _call_name(call) != RECORD:
                continue
            found = _innermost(statements, call.lineno, call.col_offset)
            if found is not None:
                call_blocks.add(found[1][-1])
    missing = []
    for line in lines:
        found = _innermost(statements, line)
        if found is None or not call_blocks & set(found[1]):
            missing.append(line)
    return missing


def _scan(source: str, module: str) -> list[Gap]:
    visitor = _EpisodeVisitor(module)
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


def _statement_callers(source: str) -> dict[str, list[str]]:
    """Each function that calls ``_transition_statement`` itself (not in a
    nested function), with the lines of those calls the function's own record
    call does not reach (the general check's rule). A call inside a lambda
    counts for the function the lambda is in (``<module>`` outside any), and
    only a record call inside that same lambda reaches it, as in the general
    check: ``(lambda: s.execute(_transition_statement()))()`` in another
    function is a second caller."""
    callers: dict[str, list[str]] = {}
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        lines = [
            call.lineno for call in _own_calls(node) if _call_name(call) == "_transition_statement"
        ]
        if lines:
            callers[node.name] = [str(line) for line in _unreached_lines(node, lines)]
    for owner, lam in _lambdas(tree, "<module>"):
        own = list(_own_calls(lam))  # the body itself included when it is a call
        calls = [call for call in own if _call_name(call) == "_transition_statement"]
        if not calls:
            continue
        recorded = any(_call_name(call) == RECORD for call in own)
        unreached = [] if recorded else [str(call.lineno) for call in calls]
        callers[owner] = sorted({*callers.get(owner, []), *unreached}, key=int)
    return callers


def _lambdas(node: ast.AST, owner: str) -> Iterator[tuple[str, ast.Lambda]]:
    """Every lambda under ``node`` with the name of the nearest function
    around it."""
    for child in ast.iter_child_nodes(node):
        if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef):
            yield from _lambdas(child, child.name)
            continue
        if isinstance(child, ast.Lambda):
            yield owner, child
        yield from _lambdas(child, owner)


def test_the_transition_statement_has_one_caller_that_records() -> None:
    """The exemption of ``_transition_statement`` holds only while the one
    function that executes it also records the episodes, where the general
    check would require it: not only in another branch, a nested function or
    a lambda."""
    source = (BACKEND / "services/security_finding_ingest.py").read_text(encoding="utf-8")
    assert _statement_callers(source) == {"write_finding_transitions": []}


@pytest.mark.parametrize(
    "body",
    [
        "def write_finding_transitions(s, events, ok):\n"
        "    if ok:\n"
        "        s.execute(_transition_statement())\n"
        "    else:\n"
        "        record_episodes(s, events)\n",
        "def write_finding_transitions(s, events):\n"
        "    def later():\n"
        "        record_episodes(s, events)\n"
        "    s.execute(_transition_statement())\n",
        "def write_finding_transitions(s, events):\n"
        "    s.execute(_transition_statement())\n"
        "    after = lambda: record_episodes(s, events)\n",
        # The statement only inside a lambda, the record outside it.
        "def write_finding_transitions(s, events):\n"
        "    (lambda: s.execute(_transition_statement()))()\n"
        "    record_episodes(s, events)\n",
    ],
)
def test_the_statement_caller_check_refuses_a_record_it_does_not_reach(body: str) -> None:
    [line] = [
        str(n + 1) for n, text in enumerate(body.splitlines()) if "_transition_statement" in text
    ]
    assert _statement_callers(body) == {"write_finding_transitions": [line]}


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        # Codex low of the 5-01a re-check: a lambda called at once in another
        # function executes the statement without the record.
        (
            "def write_finding_transitions(s, events):\n"
            "    s.execute(_transition_statement())\n"
            "    record_episodes(s, events)\n"
            "def elsewhere(s):\n"
            "    (lambda: s.execute(_transition_statement()))()\n",
            {"write_finding_transitions": [], "elsewhere": ["5"]},
        ),
        # The statement as the lambda's whole body.
        (
            "def elsewhere(s):\n    build = lambda: _transition_statement()\n",
            {"elsewhere": ["2"]},
        ),
        # Outside any function.
        (
            "run = (lambda s: s.execute(_transition_statement()))\n",
            {"<module>": ["1"]},
        ),
        # A lambda inside a nested function counts for that function.
        (
            "def outer(s):\n"
            "    def inner():\n"
            "        (lambda: s.execute(_transition_statement()))()\n",
            {"inner": ["3"]},
        ),
        # A record call inside the same lambda reaches it.
        (
            "def elsewhere(s, events):\n"
            "    (lambda: (s.execute(_transition_statement()), record_episodes(s, events)))()\n",
            {"elsewhere": []},
        ),
    ],
)
def test_the_statement_caller_check_sees_a_call_in_a_lambda(
    body: str, expected: dict[str, list[str]]
) -> None:
    assert _statement_callers(body) == expected


def test_the_one_caller_check_fails_on_a_lambda_caller_added_to_the_ingest() -> None:
    """Rule 7 on the real module: a function that executes the statement in
    an immediately called lambda makes the one-caller check fail."""
    source = (BACKEND / "services/security_finding_ingest.py").read_text(encoding="utf-8")
    broken = source + (
        "\n\ndef _sneaky(session, project_id, check_type, batch):\n"
        "    (lambda: session.execute(_transition_statement(project_id, check_type, batch)))()\n"
    )
    callers = _statement_callers(broken)
    assert callers.get("_sneaky") == [str(len(broken.splitlines()))]
    assert callers != {"write_finding_transitions": []}


def test_the_statement_caller_check_accepts_a_record_around_the_call() -> None:
    body = (
        "def write_finding_transitions(s, chunks, events):\n"
        "    for chunk in chunks:\n"
        "        s.execute(_transition_statement(chunk))\n"
        "    record_episodes(s, events)\n"
    )
    assert _statement_callers(body) == {"write_finding_transitions": []}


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


@pytest.mark.parametrize(
    "body",
    [
        # The record only in the other branch.
        "def close(s, ids, events, ok):\n"
        "    if ok:\n"
        "        s.execute(update(F).values(status='fixed'))\n"
        "    else:\n"
        "        record_episodes(s, events)\n",
        # The record only in an except clause.
        "def close(s, ids, events):\n"
        "    try:\n"
        "        s.execute(update(F).values(status='fixed'))\n"
        "    except ValueError:\n"
        "        record_episodes(s, events)\n",
        # The record only inside a branch the write is outside of.
        "def close(s, ids, events, ok):\n"
        "    s.execute(update(F).values(status='fixed'))\n"
        "    if ok:\n"
        "        record_episodes(s, events)\n",
        # The record only in a lambda.
        "def close(s, ids, events):\n"
        "    later = lambda: record_episodes(s, events)\n"
        "    s.execute(update(F).values(status='fixed'))\n",
        # The record only in a nested function handed to run_sync.
        "async def close(s, ids, events):\n"
        "    def inner(sync):\n"
        "        record_episodes(sync, events)\n"
        "    await s.execute(update(F).values(status='fixed'))\n"
        "    await s.run_sync(inner)\n",
    ],
)
def test_a_record_the_write_does_not_reach_is_a_gap(body: str) -> None:
    gaps = _scan(_HEADER + body, "services/example.py")
    assert [(g.function, g.columns) for g in gaps] == [("close", ("status",))]


def test_a_record_around_the_write_closes_the_gap() -> None:
    """A write inside a loop or a branch is reached by a record after it in
    the enclosing block."""
    source = _HEADER + (
        "def close(s, batches, events, ok):\n"
        "    for ids in batches:\n"
        "        if ok:\n"
        "            s.execute(update(F).where(F.id.in_(ids)).values(status='fixed'))\n"
        "    record_episodes(s, events)\n"
    )
    assert _scan(source, "services/example.py") == []
