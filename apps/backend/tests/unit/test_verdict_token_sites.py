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
    _call_name,
    _own_nodes,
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
#: the bump themselves: the exact columns the scan finds there (``?`` for a
#: key it cannot resolve), and why that is right. A function whose columns
#: differ from its entry fails, so an exemption never covers more than it
#: names; an entry that no longer matches a write fails as stale.
TOKEN_EXEMPT: dict[tuple[str, str], tuple[frozenset[str], str]] = {
    ("services/sca_verdict_cutover.py", "_write"): (
        frozenset(
            {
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
        ),
        "The cutover's verdict move: one UPDATE from VALUES per batch over the "
        "columns of _WRITTEN_TYPES. cutover_pair moves the token of every identity "
        "row of the pair right after it (_renew_tokens), in the same transaction.",
    ),
    ("services/security_check_ingest_service.py", "_finding_upsert"): (
        frozenset({DYNAMIC}),
        "The SARIF upsert: its conflict assignments are a comprehension over the "
        "observation columns the caller passes (SarifResult.finding_columns, held "
        "apart from the person-owned columns by "
        "test_the_sarif_finding_columns_hold_no_person_owned_column).",
    ),
    ("services/security_check_ingest_service.py", "persist_results"): (
        frozenset({DYNAMIC}),
        "The SARIF save: the id map is a comprehension keyed by fingerprint, not a "
        "column; the write is _finding_upsert's, over the same columns.",
    ),
    ("services/security_finding_write_service.py", "refresh_ticket"): (
        frozenset({"ticket_url", "ticket_key"}),
        "The ticket check writes the ticket check columns only (not a person's change, "
        "2b-10e). ticket_url and ticket_key are keyword arguments of the outbound "
        "check call.",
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
        #: Module-level dicts with literal string keys: their keys.
        self._module_keys: dict[str, set[str]] = {}
        #: Per frame: local names bound to a dict literal, with its keys and
        #: the keys assigned to it later (``name["key"] = ...``), and local
        #: names bound to a module dict (``names = list(_DICT)``).
        self._locals: list[tuple[dict[str, set[str]], dict[str, str]]] = []

    def visit_Module(self, node: ast.Module) -> None:
        for stmt in node.body:
            target, value = _assigned(stmt)
            if isinstance(target, ast.Name) and isinstance(value, ast.Dict):
                keys = _literal_keys(value)
                if keys is not None:
                    self._module_keys[target.id] = keys
        self._bumps.append([False])
        self._hits_before.append(0)
        self._locals.append(self._collect_locals(node.body))
        super().visit_Module(node)
        self._locals.pop()

    def _collect_locals(self, body: list[ast.stmt]) -> tuple[dict[str, set[str]], dict[str, str]]:
        dicts: dict[str, set[str]] = {}
        aliases: dict[str, str] = {}
        for node in _own_nodes(body):
            target, value = _assigned(node)
            if isinstance(target, ast.Name) and isinstance(value, ast.Dict):
                keys = _literal_keys(value)
                if keys is not None:
                    dicts.setdefault(target.id, set()).update(keys)
            elif isinstance(target, ast.Name) and value is not None:
                source = value
                if (
                    isinstance(source, ast.Call)
                    and isinstance(source.func, ast.Name)
                    and source.func.id in {"list", "tuple", "set", "frozenset", "sorted"}
                    and len(source.args) == 1
                ):
                    source = source.args[0]
                if isinstance(source, ast.Name) and source.id in self._module_keys:
                    aliases[target.id] = source.id
        for node in _own_nodes(body):
            target, _ = _assigned(node)
            if (
                isinstance(target, ast.Subscript)
                and isinstance(target.value, ast.Name)
                and target.value.id in dicts
                and isinstance(target.slice, ast.Constant)
                and isinstance(target.slice.value, str)
            ):
                dicts[target.value.id].add(target.slice.value)
        return dicts, aliases

    def _visit_scope(self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda) -> None:
        self._names.append(node.name if not isinstance(node, ast.Lambda) else "<lambda>")
        self._bumps.append([False])
        self._hits_before.append(len(self.hits))
        body = node.body if isinstance(node.body, list) else []
        self._locals.append(self._collect_locals(body))
        super()._visit_scope(node)
        self._locals.pop()
        self._names.pop()

    def _keys_of(self, name: str) -> set[str] | None:
        """The keys a local or module name holds, if the scan can tell."""
        dicts, aliases = self._locals[-1]
        if name in dicts:
            return dicts[name]
        source = aliases.get(name, name)
        return self._module_keys.get(source)

    def visit_Assign(self, node: ast.Assign) -> None:
        # ``values["verdict_status"] = ...``: a key added to a dict a write
        # may take whole.
        for target in node.targets:
            if (
                isinstance(target, ast.Subscript)
                and isinstance(target.slice, ast.Constant)
                and target.slice.value in self.columns
            ):
                self._token(target, str(target.slice.value))
        self.generic_visit(node)

    def visit_DictComp(self, node: ast.DictComp) -> None:
        if (
            isinstance(node.key, ast.Name)
            and len(node.generators) == 1
            and isinstance(node.generators[0].target, ast.Name)
            and node.generators[0].target.id == node.key.id
            and isinstance(node.generators[0].iter, ast.Name)
        ):
            keys = self._keys_of(node.generators[0].iter.id)
            if keys is not None:
                for column in sorted(keys & self.columns):
                    self._token(node, column)
                ast.NodeVisitor.generic_visit(self, node)
                return
        super().visit_DictComp(node)

    def _writes_chain(self, node: ast.AST) -> bool:
        """``node`` is, or is built on, a write of the model."""
        while isinstance(node, ast.Call | ast.Attribute):
            if isinstance(node, ast.Call):
                if self._is_write(node, _call_name(node)):
                    return True
                node = node.func
            else:
                node = node.value
        return False

    def _opaque(self, arg: ast.expr) -> bool:
        """A ``.values()`` argument whose keys the scan cannot see."""
        if isinstance(arg, ast.Dict | ast.DictComp):
            return False
        if isinstance(arg, ast.Name):
            return arg.id not in self._locals[-1][0]
        return True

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
        if name == "values" and isinstance(func, ast.Attribute) and self._writes_chain(func.value):
            # ``.values(**name)``, ``.values(**call())``, ``.values(name)``
            # whose keys are not a literal of this function: any column.
            for arg in node.args:
                if self._opaque(arg):
                    self._token(arg, DYNAMIC)
            for kw in node.keywords:
                if kw.arg is None and self._opaque(kw.value):
                    self._token(kw, DYNAMIC)
        super().visit_Call(node)


def _assigned(node: ast.AST) -> tuple[ast.expr | None, ast.expr | None]:
    if isinstance(node, ast.Assign) and len(node.targets) == 1:
        return node.targets[0], node.value
    if isinstance(node, ast.AnnAssign):
        return node.target, node.value
    return None, None


def _literal_keys(node: ast.Dict) -> set[str] | None:
    keys: set[str] = set()
    for key in node.keys:
        if not (isinstance(key, ast.Constant) and isinstance(key.value, str)):
            return None
        keys.add(key.value)
    return keys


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
    gaps = [
        g
        for g in scan_backend_tokens()
        if (g.module, g.function) not in TOKEN_EXEMPT
        or frozenset(g.columns) != TOKEN_EXEMPT[(g.module, g.function)][0]
    ]
    assert gaps == [], "\n".join(str(g) for g in gaps)


def test_the_sarif_finding_columns_hold_no_person_owned_column() -> None:
    """The SARIF upsert's exemption rests on this (rule 2): the columns it
    writes from a result (``SarifResult.finding_columns``) are never a
    person's."""
    from integrations.sarif.records import _FINDING_FIELDS

    assert (set(_FINDING_FIELDS) | {"tool_family"}) & PERSON_OWNED_COLUMNS == set()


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


@pytest.mark.parametrize(
    "body",
    [
        "def f(s, values):\n    s.execute(update(F).values(**values))\n",
        "def f(s, build):\n    s.execute(update(F).where(F.id == 1).values(**build()))\n",
        "def f(s, values):\n    s.execute(update(F).values(values))\n",
        "def f(s, rows):\n    s.execute(update(F).values(rows[0]))\n",
    ],
)
def test_opaque_values_of_a_write_are_dynamic(body: str) -> None:
    gaps = scan_token_source(_HEADER + body, "services/example.py")
    assert [(g.function, g.columns) for g in gaps] == [("f", (DYNAMIC,))]


def test_values_from_a_local_literal_are_read_by_their_keys() -> None:
    source = _HEADER + (
        "def f(s, done):\n"
        "    values = {'ticket_checked_at': done}\n"
        "    values['ticket_status'] = 'Done'\n"
        "    s.execute(update(F).values(**values))\n"
        "def g(s, who):\n"
        "    values = {'ticket_checked_at': who}\n"
        "    values['assignee_user_id'] = who\n"
        "    s.execute(update(F).values(values))\n"
    )
    gaps = scan_token_source(source, "services/example.py")
    assert [(g.function, g.columns) for g in gaps] == [("g", ("assignee_user_id",))]


def test_a_comprehension_over_a_module_dict_is_read_by_its_keys() -> None:
    source = _HEADER + (
        "_TYPES = {'verdict_status': 1, 'status': 2, 'ticket_status': 3}\n"
        "def f(s):\n"
        "    names = list(_TYPES)\n"
        "    s.execute(update(F).values({n: _TYPES[n] for n in names}))\n"
    )
    gaps = scan_token_source(source, "services/example.py")
    assert [(g.function, g.columns) for g in gaps] == [("f", ("verdict_status",))]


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
