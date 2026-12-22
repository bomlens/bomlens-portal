# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""No module reads the SCA judgment columns migration 0117 dropped.

Why this file exists
--------------------
Stage 2b moved the SCA verdict (``status``, the ``analysis_*`` columns and
the analyst stamp), the assignment and deadline, the ticket and its last
check, and ``first_detected_at`` from the per-scan ``vulnerability_findings``
rows to the findings layer (``security_findings``), and migration 0117 (unit
2b-17) dropped them from the scan rows. The verdict accessor
(``services/sca_verdict.py``) reads them from the identity row, under the
same names. During the move ``judgment_read_sites.json`` listed every module
that still read the snapshot columns; the contract emptied the list, and
this test keeps it empty:

* any read of one of those columns on ``VulnerabilityFinding`` (or its table,
  or SQL naming the table and the column) fails, with the module, line and
  column in the message;
* the model has none of them as an attribute or a column
  (:func:`test_the_model_has_none_of_the_dropped_columns`), which also
  catches what the scan cannot see: an instance reached through a name the
  scan cannot resolve, a column name computed at run time.

A bare name is no evidence: the identity row has columns of the same names
(``status``, ``due_on``, ``ticket_url``), so the scan resolves the owner of
every access and only reports ``VulnerabilityFinding``'s.

What counts as a read
---------------------
The scan is structural (``ast``), not a text search, and it only reports an
access whose owner resolves to ``VulnerabilityFinding``:

* ``VulnerabilityFinding.status`` and friends, including through a local
  import, an alias (``VF = VulnerabilityFinding``), ``aliased(...)``, or
  ``models.VulnerabilityFinding``;
* ``VulnerabilityFinding.__table__.c.status`` and ``.c["status"]``, also
  through a name bound to the table;
* ``getattr(VulnerabilityFinding, "status")`` with a literal name;
* ``.filter_by(status=...)`` on a statement built from the class;
* ``x.status`` where ``x`` is annotated as, or constructed as, a
  ``VulnerabilityFinding``;
* SQL handed to ``text()``, ``literal_column()`` or ``exec_driver_sql()``
  that names the ``vulnerability_findings`` table and one of the columns.

A ``status`` attribute on any other model is not a hit, which is the point:
``Scan.status`` and ``SecurityFinding.status`` are everywhere. The cost of
resolving the owner is that an instance loaded with ``select(VulnerabilityFinding)``
and read later through an unannotated name is not seen. Those reads sit in
modules that also query the columns, so the module-level list still holds
them; the scan does not claim line-level completeness.

Each entry also records the read modes the site will use once it reads
through the accessor (``read_modes``, held equal to
``services.sca_verdict.SITE_READ_MODES``) and the 2b unit that moves it.

Who writes the lifecycle and the verdict of a finding
-----------------------------------------------------
The same file lists the modules that write ``security_findings.status`` or
``verdict_status`` (``status_write_sites``). On a package finding the two are
a person's verdict and the lifecycle (plan 4.0, D2b-23); a new writer that
does not go through the accessor would write one and not the other. The scan
counts, with the owner resolved the same way:

* ``update()``, ``insert()`` or a PostgreSQL ``insert()`` (under any imported
  name) of ``SecurityFinding`` or its table, the table's own ``update()`` and
  ``insert()``, ``bulk_update_mappings``/``bulk_insert_mappings`` of the
  class, or a ``SecurityFinding(...)`` row, in a function that also names one
  of the two columns as a keyword argument, a dict key (a string,
  ``F.status``, ``table.c.status``) or a dict comprehension key (resolved
  through a module-level map or tuple of names; an unresolved name or lookup
  counts as ``?``);
* ``x.status = ...`` or ``setattr(x, "status", ...)`` where ``x`` is a
  ``SecurityFinding`` row (annotated, constructed, or loaded with
  ``scalar_one()`` and friends);
* SQL (``text()``, ``exec_driver_sql()``) that updates or inserts into
  ``security_findings`` (``ONLY``, a schema and an alias included) and sets
  one of them.

Calls of the accessor's view (``verdict_view``, ``verdict_select``) are
checked too: the read mode must be a literal or a ``VERDICT_READ_*`` name,
the module must be in ``services.sca_verdict.SITE_READ_MODES`` with that
mode, and a module on the PR gate path (:data:`PR_GATE_PATH_MODULES`, a list
kept here so it outlives the direct-read list) reads ``scan_pinned`` only.

Known limits: a column name computed at run time (``getattr(VF, name)``,
SQL assembled from variables), a row object reached through an unannotated
name, and a write through a helper defined in another module are not seen.
The module-level lists cover the first two in practice (those modules also
query the columns directly); the third is why the writers are listed by
module and the accessor's own writes are pinned by line.
"""

from __future__ import annotations

import ast
import json
import pathlib
import re
import typing
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any

import pytest

from services.sca_verdict import MOVED_SNAPSHOT_COLUMNS, SITE_READ_MODES

BACKEND = pathlib.Path(__file__).resolve().parents[2]
SITES_FILE = pathlib.Path(__file__).with_name("judgment_read_sites.json")

#: The snapshot columns 2b moved and 0117 dropped (plan 4.3): the verdict, the
#: assignment and deadline, the ticket and its last check, and
#: ``first_detected_at``. The accessor's tuple; the test below pins it to
#: migration 0117's ``DROPPED_COLUMNS``. ``analysis_response`` is not here: it
#: is Trivy's own entry for the match, which the rematch refreshes and which
#: stays on the scan row.
JUDGMENT_COLUMNS: frozenset[str] = frozenset(MOVED_SNAPSHOT_COLUMNS)

#: The ticket check columns ``services.ticket_status_service`` writes.
TICKET_CHECK_COLUMNS: frozenset[str] = frozenset(
    {"ticket_status", "ticket_resolved", "ticket_checked_at", "ticket_check_error"}
)

MODEL = "VulnerabilityFinding"
TABLE_NAME = "vulnerability_findings"
#: Where each scanned model can be imported from.
MODEL_MODULES: dict[str, frozenset[str]] = {
    "VulnerabilityFinding": frozenset({"models", "models.scan"}),
    "SecurityFinding": frozenset({"models", "models.security_check"}),
}
_SKIPPED_TOP_DIRS = frozenset({"tests", "alembic", ".venv", "venv", "node_modules"})


@dataclass(frozen=True)
class Hit:
    module: str
    line: int
    column: str
    kind: str

    def __str__(self) -> str:
        return f"{self.module}:{self.line} reads {self.column} ({self.kind})"


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------


# A binding is one of: CLASS (the model class or an alias of it), INSTANCE
# (one row object), PLAIN (anything else, which hides an outer binding), or a
# container of those: ("rows", k) for an iterable of k, ("tuple", (k, ...))
# for a result row, ("stmt", (k, ...)) for a statement selecting those
# entities, ("result", (k, ...)) for its executed result, ("scalars", k).
CLASS = "class"
INSTANCE = "instance"
#: ``Model.__table__``, or a name bound to it.
TABLE = "table"
PLAIN = "plain"
#: Kinds nest as plain tuples; ``Any`` keeps the matching code readable.
Kind = Any

_CHAIN_KEEPS_STATEMENT = frozenset(
    {
        "where",
        "filter",
        "join",
        "outerjoin",
        "join_from",
        "order_by",
        "group_by",
        "having",
        "limit",
        "offset",
        "distinct",
        "options",
        "with_for_update",
        "execution_options",
        "select_from",
        "correlate",
    }
)
_ITERABLE_TYPES = frozenset({"list", "Sequence", "Iterable", "Iterator", "set", "frozenset"})


_NESTED_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)


def _own_nodes(body: Iterable[ast.AST]) -> Iterator[ast.AST]:
    """Walk ``body`` without descending into nested scopes."""
    stack = [node for node in body if not isinstance(node, _NESTED_SCOPES)]
    while stack:
        node = stack.pop()
        yield node
        for child in ast.iter_child_nodes(node):
            if isinstance(child, _NESTED_SCOPES):
                continue
            stack.append(child)


def _call_name(node: ast.Call) -> str | None:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


class _Scope:
    def __init__(
        self,
        parent: _Scope | None,
        functions: dict[str, ast.expr | None],
        model: str | None = None,
    ) -> None:
        self.parent = parent
        self.functions = functions
        #: The model class whose columns this scan looks for.
        self.model: str = model or (parent.model if parent is not None else MODEL)
        self.bindings: dict[str, Kind] = {}
        self.strings: dict[str, str] = {}

    def lookup(self, name: str) -> Kind | None:
        scope: _Scope | None = self
        while scope is not None:
            if name in scope.bindings:
                kind = scope.bindings[name]
                return None if kind == PLAIN else kind
            scope = scope.parent
        return None

    def string(self, name: str) -> str | None:
        scope: _Scope | None = self
        while scope is not None:
            if name in scope.strings:
                return scope.strings[name]
            scope = scope.parent
        return None

    def bind(self, target: ast.AST, kind: Kind | None) -> bool:
        """Bind ``target`` to ``kind``; the first resolved binding of a name wins."""
        if kind is None:
            return False
        if isinstance(target, ast.Name):
            if self.bindings.get(target.id, PLAIN) != PLAIN:
                return False
            self.bindings[target.id] = kind
            return True
        if isinstance(target, ast.Tuple | ast.List):
            if isinstance(kind, tuple) and kind[0] == "tuple":
                changed = False
                for elt, elt_kind in zip(target.elts, kind[1], strict=False):
                    changed |= self.bind(elt, elt_kind)
                return changed
        return False


def _is_class_expr(node: ast.AST, scope: _Scope) -> bool:
    return _kind_of(node, scope) == CLASS


def _entities(args: Iterable[ast.expr], scope: _Scope) -> tuple[Kind | None, ...] | None:
    kinds = tuple(INSTANCE if _is_class_expr(a, scope) else None for a in args)
    return kinds if INSTANCE in kinds else None


def _annotation_kind(node: ast.AST | None, scope: _Scope) -> Kind | None:
    if node is None:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        try:
            node = ast.parse(node.value, mode="eval").body
        except SyntaxError:
            return None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        # ``VulnerabilityFinding | None``
        return _annotation_kind(node.left, scope) or _annotation_kind(node.right, scope)
    if isinstance(node, ast.Subscript):
        base = node.value
        base_name = base.id if isinstance(base, ast.Name) else getattr(base, "attr", None)
        elts = node.slice.elts if isinstance(node.slice, ast.Tuple) else [node.slice]
        if base_name == "Optional":
            return _annotation_kind(elts[0], scope)
        if base_name in _ITERABLE_TYPES:
            inner = _annotation_kind(elts[0], scope)
            return ("rows", inner) if inner is not None else None
        if base_name == "tuple":
            kinds = tuple(_annotation_kind(e, scope) for e in elts)
            return ("tuple", kinds) if any(k is not None for k in kinds) else None
        return None
    if isinstance(node, ast.Name | ast.Attribute) and _is_class_expr(node, scope):
        return INSTANCE
    return None


def _kind_of(node: ast.AST, scope: _Scope) -> Kind | None:  # noqa: C901, PLR0911, PLR0912
    """What ``node`` evaluates to, as far as the model is concerned."""
    if isinstance(node, ast.Await):
        return _kind_of(node.value, scope)
    if isinstance(node, ast.Name):
        return scope.lookup(node.id)
    if isinstance(node, ast.Attribute):
        if node.attr == scope.model:
            return CLASS
        if node.attr == "__table__" and _kind_of(node.value, scope) == CLASS:
            return TABLE
        return None
    if isinstance(node, ast.Subscript):
        base = _kind_of(node.value, scope)
        if isinstance(base, tuple):
            if base[0] == "tuple":
                index = node.slice
                if isinstance(index, ast.Constant) and isinstance(index.value, int):
                    if 0 <= index.value < len(base[1]):
                        return base[1][index.value]
            elif base[0] == "rows" and not isinstance(node.slice, ast.Slice):
                return base[1]
        return None
    if not isinstance(node, ast.Call):
        return None

    name = _call_name(node)
    func = node.func
    if _kind_of(func, scope) == CLASS:
        return INSTANCE  # VulnerabilityFinding(...)
    first = node.args[0] if node.args else None
    if name == "aliased" and first is not None and _is_class_expr(first, scope):
        return CLASS
    if name in {"cast", "get"} and first is not None and _is_class_expr(first, scope):
        return INSTANCE  # typing.cast(VulnerabilityFinding, x) / session.get(...)
    if name is not None and name.lstrip("_").endswith("select"):
        ents = _entities(node.args, scope)
        return ("stmt", ents) if ents is not None else None
    if name in {"list", "tuple", "sorted"} and first is not None:
        inner = _kind_of(first, scope)
        if isinstance(inner, tuple) and inner[0] == "rows":
            return inner
        return None

    # session.execute(stmt) / session.scalars(stmt) / session.scalar(stmt)
    if name in {"execute", "scalars", "scalar"} and first is not None:
        stmt = _kind_of(first, scope)
        if isinstance(stmt, tuple) and stmt[0] == "stmt":
            selected: tuple[Kind, ...] = stmt[1]
            if name == "execute":
                return ("result", selected)
            if name == "scalars":
                return ("scalars", selected[0])
            return selected[0]

    if isinstance(func, ast.Attribute):
        receiver = _kind_of(func.value, scope)
        if isinstance(receiver, tuple):
            tag, payload = receiver
            if tag == "stmt" and name in _CHAIN_KEEPS_STATEMENT:
                return receiver
            if tag == "result":
                if name == "scalars":
                    return ("scalars", payload[0])
                if name in {"scalar", "scalar_one", "scalar_one_or_none"}:
                    return payload[0]
                if name in {"first", "one", "one_or_none"}:
                    return ("tuple", payload)
                if name in {"all", "fetchall"}:
                    return ("rows", ("tuple", payload))
                if name == "unique":
                    return receiver
            if tag == "scalars":
                if name in {"all", "fetchall"}:
                    return ("rows", payload)
                if name in {"first", "one", "one_or_none"}:
                    return payload
                if name == "unique":
                    return receiver

    # A call to a function of this module whose return annotation names the
    # model: ``finding, project = await _load_finding_scope(...)``.
    if name is not None and name in scope.functions:
        return _annotation_kind(scope.functions[name], scope)
    return None


def _iterated(kind: Kind | None) -> Kind | None:
    if isinstance(kind, tuple):
        if kind[0] in {"rows", "scalars"}:
            return kind[1]
        if kind[0] == "result":
            return ("tuple", kind[1])
    return None


def _string_value(node: ast.AST, scope: _Scope) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(
            v.value if isinstance(v, ast.Constant) and isinstance(v.value, str) else " ? "
            for v in node.values
        )
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add | ast.Mod):
        left = _string_value(node.left, scope)
        if isinstance(node.op, ast.Mod):
            return left
        right = _string_value(node.right, scope)
        if left is None and right is None:
            return None
        return (left or "") + (right or "")
    if isinstance(node, ast.Name):
        return scope.string(node.id)
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    ):
        return _string_value(node.func.value, scope)
    return None


def _collect_bindings(nodes: Iterable[ast.AST], scope: _Scope) -> None:  # noqa: C901
    nodes = list(nodes)
    for node in nodes:
        if isinstance(node, ast.ImportFrom) and node.module in MODEL_MODULES[scope.model]:
            for alias in node.names:
                if alias.name == scope.model:
                    scope.bindings[alias.asname or alias.name] = CLASS
    # Bindings feed each other (``stmt`` -> ``result`` -> ``row``) in any
    # textual order, so iterate until nothing new resolves. Each pass can only
    # add a name, so this ends.
    changed = True
    while changed:
        changed = False
        for node in nodes:
            if isinstance(node, ast.Assign):
                kind = _kind_of(node.value, scope)
                for target in node.targets:
                    changed |= scope.bind(target, kind)
                text_value = _string_value(node.value, scope)
                if text_value is not None:
                    for target in node.targets:
                        if isinstance(target, ast.Name) and target.id not in scope.strings:
                            scope.strings[target.id] = text_value
                            changed = True
            elif isinstance(node, ast.AnnAssign):
                kind = _annotation_kind(node.annotation, scope)
                if kind is None and node.value is not None:
                    kind = _kind_of(node.value, scope)
                changed |= scope.bind(node.target, kind)
            elif isinstance(node, ast.For | ast.AsyncFor | ast.comprehension):
                changed |= scope.bind(node.target, _iterated(_kind_of(node.iter, scope)))


_SQL_COLUMN_PATTERNS = {
    col: re.compile(rf"(?<![\w.]){re.escape(col)}\b|\b(?P<q>\w+)\.{re.escape(col)}\b")
    for col in JUDGMENT_COLUMNS
}
_TABLE_ALIAS = re.compile(
    rf"\b{TABLE_NAME}\b(?:\s+(?:AS\s+)?(?!(?:WHERE|JOIN|ON|SET|LEFT|RIGHT|INNER|OUTER|"
    rf"GROUP|ORDER|USING|LIMIT|RETURNING|FOR|AND|OR|UNION)\b)(\w+))?",
    re.IGNORECASE,
)


def sql_judgment_columns(sql: str) -> set[str]:
    """The judgment columns that ``sql`` reads from ``vulnerability_findings``.

    A qualified reference counts only when the qualifier is the table or one
    of its aliases in the same statement; an unqualified one counts when the
    statement names the table at all.
    """
    if not re.search(rf"\b{TABLE_NAME}\b", sql):
        return set()
    owners = {TABLE_NAME}
    for m in _TABLE_ALIAS.finditer(sql):
        if m.group(1):
            owners.add(m.group(1))
    found: set[str] = set()
    for col, pattern in _SQL_COLUMN_PATTERNS.items():
        for m in pattern.finditer(sql):
            qualifier = m.group("q")
            if qualifier is None or qualifier in owners:
                found.add(col)
                break
    return found


#: Calls that take SQL as their first argument.
_SQL_CALLS = frozenset({"text", "literal_column", "exec_driver_sql"})


def _table_column(node: ast.AST, scope: _Scope, columns: frozenset[str]) -> str | None:
    """``table.c.col``, ``table.c["col"]`` (or ``.columns``) of the scope's
    model, when ``col`` is one of ``columns``."""
    if isinstance(node, ast.Attribute):
        owner, name = node.value, node.attr
    elif isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
        owner, name = node.value, node.slice.value
    else:
        return None
    if (
        name in columns
        and isinstance(owner, ast.Attribute)
        and owner.attr in {"c", "columns"}
        and _kind_of(owner.value, scope) == TABLE
    ):
        return str(name)
    return None


class _Visitor(ast.NodeVisitor):
    def __init__(self, module: str, model: str = MODEL) -> None:
        self.module = module
        self.hits: list[Hit] = []
        self.functions: dict[str, ast.expr | None] = {}
        #: Calls whose first argument is SQL: ``sqlalchemy.text`` and
        #: ``literal_column`` under any local name, and a connection's
        #: ``exec_driver_sql``.
        self.text_names: set[str] = set(_SQL_CALLS)
        self.scope = _Scope(None, self.functions, model)

    def _hit(self, node: ast.AST, column: str, kind: str) -> None:
        self.hits.append(Hit(self.module, getattr(node, "lineno", 0), column, kind))

    def visit_Module(self, node: ast.Module) -> None:
        # Return annotations by function name. A name defined twice with
        # different annotations resolves to nothing rather than to a guess.
        seen: dict[str, list[ast.expr | None]] = {}
        for fn in ast.walk(node):
            if isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
                seen.setdefault(fn.name, []).append(fn.returns)
        for imp in ast.walk(node):
            if isinstance(imp, ast.ImportFrom) and (imp.module or "").startswith("sqlalchemy"):
                self.text_names |= {a.asname or a.name for a in imp.names if a.name in _SQL_CALLS}
        for name, returns in seen.items():
            dumped = {ast.dump(r) if r is not None else "" for r in returns}
            self.functions[name] = returns[0] if len(dumped) == 1 else None
        _collect_bindings(_own_nodes(node.body), self.scope)
        self.generic_visit(node)

    def _visit_scope(self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda) -> None:
        outer = self.scope
        self.scope = _Scope(outer, self.functions)
        args = node.args
        for arg in [*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg]:
            if arg is None:
                continue
            # A parameter that is not a finding still shadows an outer
            # binding of the same name.
            kind = _annotation_kind(arg.annotation, self.scope)
            self.scope.bindings[arg.arg] = kind if kind is not None else PLAIN
        body: list[ast.AST] = list(node.body) if isinstance(node.body, list) else [node.body]
        _collect_bindings(_own_nodes(body), self.scope)
        self.generic_visit(node)
        self.scope = outer

    visit_FunctionDef = _visit_scope
    visit_AsyncFunctionDef = _visit_scope
    visit_Lambda = _visit_scope

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr in JUDGMENT_COLUMNS and isinstance(node.ctx, ast.Load):
            owner = node.value
            owner_kind = _kind_of(owner, self.scope)
            if owner_kind == CLASS:
                self._hit(node, node.attr, "orm")
            elif owner_kind == INSTANCE:
                self._hit(node, node.attr, "instance")
            elif _table_column(node, self.scope, JUDGMENT_COLUMNS) is not None:
                self._hit(node, node.attr, "table")
        elif (
            node.attr in JUDGMENT_COLUMNS
            and isinstance(node.ctx, ast.Store)
            and _kind_of(node.value, self.scope) == INSTANCE
        ):
            # Stage 2b-17: a write is as wrong as a read once the column is gone.
            self._hit(node, node.attr, "assign")
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        column = _table_column(node, self.scope, JUDGMENT_COLUMNS)
        if column is not None and isinstance(node.ctx, ast.Load):
            self._hit(node, column, "table")
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        fname = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
        if fname in self.text_names and node.args:
            sql = _string_value(node.args[0], self.scope)
            if sql is not None:
                for col in sorted(sql_judgment_columns(sql)):
                    self._hit(node, col, "sql")
        elif fname == "filter_by" and isinstance(func, ast.Attribute):
            if self._statement_mentions_model(func.value):
                for kw in node.keywords:
                    if kw.arg in JUDGMENT_COLUMNS:
                        self._hit(node, kw.arg, "filter_by")
        elif fname == "getattr" and len(node.args) >= 2:
            target, name = node.args[0], node.args[1]
            if (
                isinstance(name, ast.Constant)
                and name.value in JUDGMENT_COLUMNS
                and _kind_of(target, self.scope) in {CLASS, INSTANCE}
            ):
                self._hit(node, str(name.value), "getattr")
        elif _is_class_expr(func, self.scope):
            # ``VulnerabilityFinding(status=...)``: a row built with a column
            # the table no longer has.
            for kw in node.keywords:
                if kw.arg in JUDGMENT_COLUMNS:
                    self._hit(node, kw.arg, "constructor")
        elif fname == "values" and isinstance(func, ast.Attribute):
            # ``update(VulnerabilityFinding).values(due_on=...)`` and inserts.
            if self._statement_mentions_model(func.value):
                for kw in node.keywords:
                    if kw.arg in JUDGMENT_COLUMNS:
                        self._hit(node, kw.arg, "values")
        self.generic_visit(node)

    def _statement_mentions_model(self, node: ast.AST) -> bool:
        while True:
            if isinstance(node, ast.Call):
                if any(_is_class_expr(a, self.scope) for a in node.args):
                    return True
                node = node.func
            elif isinstance(node, ast.Attribute):
                node = node.value
            else:
                return False


def scan_source(source: str, module: str) -> list[Hit]:
    visitor = _Visitor(module)
    visitor.visit(ast.parse(source, filename=module))
    return visitor.hits


def backend_modules() -> Iterator[pathlib.Path]:
    for path in sorted(BACKEND.rglob("*.py")):
        rel = path.relative_to(BACKEND)
        if rel.parts[0] in _SKIPPED_TOP_DIRS:
            continue
        yield path


def scan_backend() -> list[Hit]:
    hits: list[Hit] = []
    for path in backend_modules():
        rel = path.relative_to(BACKEND).as_posix()
        hits.extend(scan_source(path.read_text(encoding="utf-8"), rel))
    return hits


def load_sites() -> dict[str, dict[str, object]]:
    data = json.loads(SITES_FILE.read_text(encoding="utf-8"))
    return {entry["module"]: entry for entry in data["sites"]}


def load_write_sites() -> dict[str, dict[str, object]]:
    data = json.loads(SITES_FILE.read_text(encoding="utf-8"))
    return {entry["module"]: entry for entry in data["status_write_sites"]}


# ---------------------------------------------------------------------------
# Write scanner: security_findings.status and verdict_status
# ---------------------------------------------------------------------------

FINDING_MODEL = "SecurityFinding"
FINDING_TABLE_NAME = "security_findings"
#: The two status columns of an identity row (plan 4.0).
WRITTEN_COLUMNS: frozenset[str] = frozenset({"status", "verdict_status"})
#: Calls that build a write statement from their first argument, under the
#: names SQLAlchemy and its PostgreSQL dialect export them; an aliased import
#: of either adds its local name.
_WRITE_CALLS = frozenset({"update", "insert", "pg_insert"})
#: Session calls that write rows of the class they are given.
_BULK_CALLS = frozenset({"bulk_update_mappings", "bulk_insert_mappings"})
#: A token for a dict key the scan cannot resolve, in a function that writes
#: the model: the module is listed as a writer of an unknown column.
DYNAMIC = "?"

_TABLE_REF = rf"(?:ONLY\s+)?(?:public\.)?{FINDING_TABLE_NAME}\b(?:\s+(?:AS\s+)?(?!SET\b)\w+)?"
_SQL_WRITES = (
    re.compile(
        rf"\bUPDATE\s+{_TABLE_REF}\s+SET\b(?P<set>.*?)(?:\bWHERE\b|\bFROM\b|\bRETURNING\b|$)",
        re.IGNORECASE | re.DOTALL,
    ),
    re.compile(
        rf"\bINSERT\s+INTO\s+{_TABLE_REF}\s*\((?P<set>[^)]*)\)",
        re.IGNORECASE,
    ),
)


def sql_written_columns(sql: str, columns: frozenset[str] = WRITTEN_COLUMNS) -> set[str]:
    """The ``columns`` (the status columns by default) ``sql`` sets on
    ``security_findings``."""
    found: set[str] = set()
    for pattern in _SQL_WRITES:
        for m in pattern.finditer(sql):
            for col in columns:
                if re.search(rf"(?<![\w.]){col}\b(?!\s*(?:IS|<>|!=))", m.group("set")):
                    found.add(col)
    return found


def _module_strings(tree: ast.Module) -> dict[str, set[str]]:
    """Module-level names and the strings they can produce: the values of a
    dict (what a subscript returns), the elements of anything else (what an
    iteration yields)."""
    found: dict[str, set[str]] = {}
    for node in tree.body:
        targets: list[ast.expr] = []
        value: ast.expr | None = None
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign):
            targets, value = [node.target], node.value
        if value is None:
            continue
        parts: list[ast.AST] = list(value.values) if isinstance(value, ast.Dict) else [value]
        strings = {
            n.value
            for part in parts
            for n in ast.walk(part)
            if isinstance(n, ast.Constant) and isinstance(n.value, str)
        }
        for target in targets:
            if isinstance(target, ast.Name):
                found[target.id] = strings
    return found


class _WriteVisitor(_Visitor):
    """Finds writes of :data:`WRITTEN_COLUMNS` (or ``columns``) on ``SecurityFinding``.

    A statement and its values are often built apart (``values = {...}`` then
    ``update(F).values(**values)``), so the unit is the function: one that
    builds a write of the model and names a column as a keyword argument, a
    dict key (a string, ``F.status`` or ``table.c.status``) or the key of a
    dict comprehension writes it. A comprehension key that is a name or a
    lookup the scan cannot resolve counts as :data:`DYNAMIC`. Reads (``F.status == x``) are neither.
    """

    def __init__(self, module: str, columns: frozenset[str] = WRITTEN_COLUMNS) -> None:
        super().__init__(module, FINDING_MODEL)
        #: The columns whose writes count (another guard reuses the scan
        #: with its own set: ``test_verdict_token_sites.py``).
        self.columns = columns
        self._frames: list[tuple[list[bool], list[tuple[ast.AST, str]]]] = []
        self.write_names: set[str] = set(_WRITE_CALLS)
        self.module_strings: dict[str, set[str]] = {}

    def visit_Module(self, node: ast.Module) -> None:
        for imp in ast.walk(node):
            if isinstance(imp, ast.ImportFrom) and (imp.module or "").startswith("sqlalchemy"):
                self.write_names |= {
                    a.asname or a.name for a in imp.names if a.name in {"insert", "update"}
                }
        self.module_strings = _module_strings(node)
        self._frames.append(([False], []))
        super().visit_Module(node)
        self._close_frame()

    def _visit_scope(self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda) -> None:
        self._frames.append(([False], []))
        super()._visit_scope(node)
        self._close_frame()

    visit_FunctionDef = _visit_scope
    visit_AsyncFunctionDef = _visit_scope
    visit_Lambda = _visit_scope

    def _close_frame(self) -> None:
        writes, tokens = self._frames.pop()
        if writes[0]:
            for node, column in tokens:
                self._hit(node, column, "write")

    def _token(self, node: ast.AST, column: str) -> None:
        self._frames[-1][1].append((node, column))

    def _key_columns(self, key: ast.AST) -> set[str] | None:
        """The columns a dict key names; None when it cannot be resolved."""
        if isinstance(key, ast.Constant):
            return {key.value} & self.columns if isinstance(key.value, str) else set()
        if isinstance(key, ast.Attribute) and _kind_of(key.value, self.scope) == CLASS:
            return {key.attr} & self.columns
        column = _table_column(key, self.scope, self.columns)
        if column is not None:
            return {column}
        if isinstance(key, ast.Subscript) and isinstance(key.value, ast.Name):
            strings = self.module_strings.get(key.value.id)
            return strings & self.columns if strings is not None else None
        return None

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if (
            node.attr in self.columns
            and isinstance(node.ctx, ast.Store)
            and _kind_of(node.value, self.scope) == INSTANCE
        ):
            self._hit(node, node.attr, "assign")
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        self.generic_visit(node)

    def visit_Dict(self, node: ast.Dict) -> None:
        for key in node.keys:
            if key is None:
                continue
            for column in sorted(self._key_columns(key) or set()):
                self._token(key, column)
        self.generic_visit(node)

    def visit_DictComp(self, node: ast.DictComp) -> None:
        columns = self._key_columns(node.key)
        if columns is None and isinstance(node.key, ast.Name):
            # ``{column: ... for column in NAMES}``: what NAMES yields.
            for gen in node.generators:
                if (
                    isinstance(gen.target, ast.Name)
                    and gen.target.id == node.key.id
                    and isinstance(gen.iter, ast.Name)
                    and gen.iter.id in self.module_strings
                ):
                    columns = self.module_strings[gen.iter.id] & self.columns
        if columns is None and isinstance(node.key, ast.Name | ast.Subscript):
            # A name or a lookup can be a column name. A key built from a
            # row (``row.id``) or a call is not taken for one.
            self._token(node, DYNAMIC)
        elif columns is None:
            pass
        else:
            for column in sorted(columns):
                self._token(node, column)
        self.generic_visit(node)

    def _is_write(self, node: ast.Call, name: str | None) -> bool:
        func = node.func
        first = node.args[0] if node.args else None
        if _kind_of(func, self.scope) == CLASS:
            return True  # SecurityFinding(...)
        if name in self.write_names and first is not None:
            return _kind_of(first, self.scope) in {CLASS, TABLE}
        if name in _BULK_CALLS and first is not None:
            return _kind_of(first, self.scope) == CLASS
        # ``SecurityFinding.__table__.update()``
        return (
            name in {"update", "insert"}
            and isinstance(func, ast.Attribute)
            and _kind_of(func.value, self.scope) == TABLE
        )

    def visit_Call(self, node: ast.Call) -> None:
        name = _call_name(node)
        if self._is_write(node, name):
            self._frames[-1][0][0] = True
        for kw in node.keywords:
            if kw.arg in self.columns:
                self._token(kw, kw.arg)
        if (
            name == "setattr"
            and len(node.args) >= 2
            and isinstance(node.args[1], ast.Constant)
            and node.args[1].value in self.columns
            and _kind_of(node.args[0], self.scope) == INSTANCE
        ):
            self._hit(node, str(node.args[1].value), "assign")
        if name in self.text_names and node.args:
            sql = _string_value(node.args[0], self.scope)
            if sql is not None:
                for col in sorted(sql_written_columns(sql, self.columns)):
                    self._hit(node, col, "sql")
        ast.NodeVisitor.generic_visit(self, node)


def scan_writes_source(source: str, module: str) -> list[Hit]:
    visitor = _WriteVisitor(module)
    visitor.visit(ast.parse(source, filename=module))
    return visitor.hits


def scan_backend_writes() -> list[Hit]:
    hits: list[Hit] = []
    for path in backend_modules():
        rel = path.relative_to(BACKEND).as_posix()
        hits.extend(scan_writes_source(path.read_text(encoding="utf-8"), rel))
    return hits


# ---------------------------------------------------------------------------
# The guard
# ---------------------------------------------------------------------------


def _migration_0117() -> Any:
    import importlib.util

    (path,) = (BACKEND / "alembic" / "versions").glob("0117_*.py")
    spec = importlib.util.spec_from_file_location("rev_0117", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_column_set_is_every_column_0117_dropped() -> None:
    """The guarded set is the accessor's moved columns and the contract
    migration's dropped ones, and ``analysis_response`` is in neither."""
    dropped = _migration_0117().DROPPED_COLUMNS
    assert set(dropped) == JUDGMENT_COLUMNS
    assert len(dropped) == len(MOVED_SNAPSHOT_COLUMNS) == len(JUDGMENT_COLUMNS)
    assert TICKET_CHECK_COLUMNS <= JUDGMENT_COLUMNS
    assert "analysis_response" not in JUDGMENT_COLUMNS


def test_the_model_has_none_of_the_dropped_columns() -> None:
    """What the scan cannot resolve (an unannotated instance, a name built at
    run time) still fails at run time if the model keeps nothing to read."""
    from models import VulnerabilityFinding

    table = VulnerabilityFinding.__table__
    assert not JUDGMENT_COLUMNS & set(table.columns.keys())
    assert not [name for name in JUDGMENT_COLUMNS if hasattr(VulnerabilityFinding, name)]
    # Still the right table: the scan rows' own columns are there.
    assert {"analysis_response", "fixed_version", "security_finding_id"} <= set(
        table.columns.keys()
    )


def test_no_module_reads_a_dropped_column() -> None:
    hits = scan_backend()
    assert not hits, (
        "These modules read columns migration 0117 dropped from "
        "vulnerability_findings:\n  "
        + "\n  ".join(str(h) for h in hits)
        + "\nA finding's verdict, assignment, ticket and first detection live on "
        "its identity row: read them through services/sca_verdict.py."
    )


def test_the_read_list_is_empty() -> None:
    """The move is over: nothing is waiting to leave the snapshot columns."""
    assert load_sites() == {}


def test_no_listed_module_is_stale() -> None:
    reading = {h.module for h in scan_backend()}
    stale = sorted(set(load_sites()) - reading)
    assert not stale, (
        f"judgment_read_sites.json lists {stale}, but the scan finds no read of "
        "a judgment column there any more. Remove the entry so the list stays "
        "the exact set of sites 2b has to change."
    )


def test_each_entry_carries_the_recorded_fields() -> None:
    for module, entry in load_sites().items():
        assert (BACKEND / module).is_file(), f"{module} does not exist"
        reason = entry.get("reason")
        assert isinstance(reason, str) and reason.strip() and "\n" not in reason, module
        for flag in ("reads_security_findings_in_2b", "pr_gate_path", "reads_active_exception_id"):
            assert isinstance(entry.get(flag), bool), f"{module}: {flag} must be true or false"


def _module_reads_active_exception_id(path: pathlib.Path) -> bool:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr == "active_exception_id":
            return True
        if isinstance(node, ast.Constant) and node.value == "active_exception_id":
            return True
    return False


def test_active_exception_id_flag_matches_the_code() -> None:
    """The threat-model flag is checked, not just recorded.

    2a-15 noted that PR-only rows can match path-pattern and group-rule
    exceptions whose ``location_uri`` the uploader controls. If the PR gate
    path starts reading ``active_exception_id``, that note has to be revisited;
    flipping this flag without the code (or the reverse) fails here.
    """
    for module, entry in load_sites().items():
        actual = _module_reads_active_exception_id(BACKEND / module)
        assert entry["reads_active_exception_id"] is actual, (
            f"{module}: reads_active_exception_id is recorded as "
            f"{entry['reads_active_exception_id']} but the code says {actual}"
        )


# ---------------------------------------------------------------------------
# The scanner itself: each resolution path finds what it should, and the
# same attribute on another owner is not a hit.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            "from models import VulnerabilityFinding\n"
            "q = select(VulnerabilityFinding.id).where(VulnerabilityFinding.status == 'new')\n",
            [("status", "orm", 2)],
        ),
        (
            "def f():\n"
            "    from models.scan import VulnerabilityFinding as VF\n"
            "    return VF.analysis_state\n",
            [("analysis_state", "orm", 3)],
        ),
        (
            "from models import VulnerabilityFinding\n"
            "A = VulnerabilityFinding\nB = aliased(A)\nx = B.analyzed_at\n",
            [("analyzed_at", "orm", 4)],
        ),
        (
            "import models\nx = models.VulnerabilityFinding.vex_origin\n",
            [("vex_origin", "orm", 2)],
        ),
        (
            "from models import VulnerabilityFinding\n"
            "x = VulnerabilityFinding.__table__.c.analysis_source\n",
            [("analysis_source", "table", 2)],
        ),
        (
            "from models import VulnerabilityFinding\n"
            "def f(row: VulnerabilityFinding | None):\n    return row.status\n",
            [("status", "instance", 3)],
        ),
        (
            "from models import VulnerabilityFinding\n"
            "def f():\n    vf = VulnerabilityFinding()\n    return vf.analyst_user_id\n",
            [("analyst_user_id", "instance", 4)],
        ),
        (
            "from models import VulnerabilityFinding\n"
            "q = select(VulnerabilityFinding).filter_by(status='new')\n",
            [("status", "filter_by", 2)],
        ),
        (
            "from models import VulnerabilityFinding\n"
            "row = VulnerabilityFinding(scan_id=s, status='new', fixed_version=v)\n",
            [("status", "constructor", 2)],
        ),
        (
            "from models import VulnerabilityFinding as VF\n"
            "q = update(VF).where(VF.id == i).values(due_on=d, fixed_version=v)\n",
            [("due_on", "values", 2)],
        ),
        (
            "from models import VulnerabilityFinding\n"
            "def f(row: VulnerabilityFinding):\n    row.ticket_url = None\n",
            [("ticket_url", "assign", 3)],
        ),
        (
            "SQL = 'SELECT vf.ticket_key FROM vulnerability_findings vf'\nq = text(SQL)\n",
            [("ticket_key", "sql", 2)],
        ),
        # The widened set: assignment, deadline, ticket check, first detection.
        (
            "from models import VulnerabilityFinding as VF\n"
            "q = select(VF.assignee_user_id, VF.due_on, VF.ticket_checked_at, "
            "VF.first_detected_at)\n",
            [
                ("assignee_user_id", "orm", 2),
                ("due_on", "orm", 2),
                ("ticket_checked_at", "orm", 2),
                ("first_detected_at", "orm", 2),
            ],
        ),
        # A name bound to the table.
        (
            "from models import VulnerabilityFinding\n"
            "def f():\n"
            "    table = VulnerabilityFinding.__table__\n"
            "    return table.c.ticket_resolved\n",
            [("ticket_resolved", "table", 4)],
        ),
        # A subscript of the table's columns.
        (
            "from models import VulnerabilityFinding as VF\nx = VF.__table__.c['status']\n",
            [("status", "table", 2)],
        ),
        # getattr with a literal name.
        (
            "from models import VulnerabilityFinding as VF\nx = getattr(VF, 'due_on')\n",
            [("due_on", "getattr", 2)],
        ),
        # literal_column and exec_driver_sql take SQL too.
        (
            "x = literal_column('vulnerability_findings.ticket_status')\n",
            [("ticket_status", "sql", 1)],
        ),
        (
            "def f(conn):\n"
            "    conn.exec_driver_sql('SELECT due_on FROM vulnerability_findings')\n",
            [("due_on", "sql", 2)],
        ),
        (
            "q = sa.text('UPDATE vulnerability_findings SET x = 1 WHERE status = :s')\n",
            [("status", "sql", 1)],
        ),
        (
            "from sqlalchemy import text as t\n"
            "q = t(f'SELECT analyst_user_id FROM vulnerability_findings WHERE id = {x}')\n",
            [("analyst_user_id", "sql", 2)],
        ),
        (
            "from models import VulnerabilityFinding\n"
            "async def f(s, i):\n"
            "    vf = await s.get(VulnerabilityFinding, i)\n"
            "    return vf.status\n",
            [("status", "instance", 4)],
        ),
        (
            "from models import VulnerabilityFinding\n"
            "async def f(s):\n"
            "    stmt = select(VulnerabilityFinding).where(x)\n"
            "    row = (await s.execute(stmt)).scalar_one()\n"
            "    return row.analyzed_at\n",
            [("analyzed_at", "instance", 5)],
        ),
        (
            "from models import Project, VulnerabilityFinding\n"
            "async def load(s) -> tuple[VulnerabilityFinding, Project] | None: ...\n"
            "async def f(s):\n"
            "    finding, project = await load(s)\n"
            "    return finding.status, project.status\n",
            [("status", "instance", 5)],
        ),
        (
            "from models import Vulnerability, VulnerabilityFinding\n"
            "async def f(s):\n"
            "    result = await s.execute(select(VulnerabilityFinding, Vulnerability.id))\n"
            "    for finding, vid in result.all():\n"
            "        print(finding.analysis_source, vid.status)\n",
            [("analysis_source", "instance", 5)],
        ),
        (
            "from models import VulnerabilityFinding\n"
            "def f(subject):\n"
            "    finding = cast(VulnerabilityFinding, subject)\n"
            "    return finding.status\n",
            [("status", "instance", 4)],
        ),
    ],
)
def test_scanner_finds_each_kind_of_read(source: str, expected: list[tuple[str, str, int]]) -> None:
    hits = scan_source(source, "m.py")
    assert [(h.column, h.kind, h.line) for h in hits] == expected


@pytest.mark.parametrize(
    "source",
    [
        # Same attribute name, other models.
        "from models import Scan, SecurityFinding\n"
        "q = select(Scan.status, SecurityFinding.status)\n",
        # An unannotated name is not assumed to be a finding.
        "def f(row):\n    return row.status\n",
        # A parameter named like the class shadows the import.
        "from models import VulnerabilityFinding\n"
        "def f(VulnerabilityFinding):\n    return VulnerabilityFinding.status\n",
        # A write to another model's column of the same name.
        "from models import SecurityFinding\n"
        "def f(sf: SecurityFinding):\n    sf.status = 'fixed'\n",
        # SQL against the table that qualifies the column with another table.
        "q = text('SELECT s.status FROM scans s '\n"
        "         'JOIN vulnerability_findings vf ON vf.scan_id = s.id')\n",
        # SQL that reads a status column from another table only.
        "q = text('SELECT status FROM scans')\n",
        # A cast to another model; sqlalchemy's cast of a column is not a row.
        "from models import SecurityFinding, VulnerabilityFinding\n"
        "def f(subject):\n"
        "    finding = cast(SecurityFinding, subject)\n"
        "    other = cast(VulnerabilityFinding.id, String)\n"
        "    return finding.status, other.status\n",
        # A binding in one function does not leak into another.
        "from models import VulnerabilityFinding\n"
        "def f(s, i):\n    row = s.get(VulnerabilityFinding, i)\n"
        "def g(row):\n    return row.status\n",
        # filter_by on a statement over another model.
        "from models import Scan\nq = select(Scan).filter_by(status='done')\n",
        # Trivy's own entry for the match is an observation, not a verdict.
        "from models import VulnerabilityFinding\nx = VulnerabilityFinding.analysis_response\n",
        "q = text('SELECT analysis_response FROM vulnerability_findings')\n",
    ],
)
def test_scanner_ignores_other_owners(source: str) -> None:
    assert scan_source(source, "m.py") == []


# ---------------------------------------------------------------------------
# Read modes and units
# ---------------------------------------------------------------------------

#: The 2b units that move a site (units plan section 5). ``2b-17`` is the
#: contract, which removes the accessor's snapshot branch.
UNITS = frozenset(
    {
        "2b-04",
        "2b-05a",
        "2b-05b",
        "2b-06",
        "2b-07",
        "2b-08a",
        "2b-08b",
        "2b-08c",
        "2b-09a",
        "2b-09b",
        "2b-10a",
        "2b-10c",
        "2b-10d",
        "2b-17",
    }
)


def test_each_site_names_its_unit_and_read_modes() -> None:
    from models.security_finding_vocab import VERDICT_READ_MODES

    for module, entry in load_sites().items():
        assert entry.get("unit") in UNITS, f"{module}: unit {entry.get('unit')!r}"
        modes = entry.get("read_modes")
        assert isinstance(modes, list), f"{module}: read_modes must be a list"
        assert set(modes) <= set(VERDICT_READ_MODES), f"{module}: {modes}"
        assert len(modes) == len(set(modes)), module


def moved_site_modes() -> dict[str, frozenset[str]]:
    """The read modes of each module that calls the accessor's view and is no
    longer on the direct-read list: a site its unit has moved. A call whose
    mode cannot be resolved adds nothing here; the view-call check fails on
    it instead."""
    listed = set(load_sites())
    moved: dict[str, set[str]] = {}
    for use in scan_view_uses():
        if use.module not in listed:
            modes = moved.setdefault(use.module, set())
            if use.mode is not None:
                modes.add(use.mode)
    return {module: frozenset(modes) for module, modes in moved.items()}


def test_read_modes_match_the_accessor_table() -> None:
    """Plan 4.0: which site reads in which mode is fixed in the accessor and
    checked here, so a site cannot move to the other mode in one place only.

    A site still on the list records its modes there. A site that moved (it
    reads through the view and has left the list, as the 2b units remove
    their entries) is held by the modes of its view calls instead, so its row
    in the table can neither outlive the calls nor name a mode they do not
    use."""
    recorded = {
        module: frozenset(typing.cast(list[str], entry["read_modes"]))
        for module, entry in load_sites().items()
        if entry["read_modes"]
    }
    assert {**moved_site_modes(), **recorded} == SITE_READ_MODES


#: The sites the 2b units have moved off the direct-read list, each reading
#: ``scan_pinned`` through the view: 2b-06 the build gate, PR comment and
#: SARIF filter, 2b-07 the SBOM and VEX exports, 2b-08b the VEX import (the
#: value the accessor's write checks a move from).
MOVED_SCAN_PINNED_SITES = (
    "api/v1/policy_gate.py",
    "services/policy_gate.py",
    "services/sbom_export.py",
    "services/vex_export.py",
    "services/vex_import.py",
)


def test_a_moved_site_is_held_by_its_view_calls() -> None:
    """The units that moved their sites are off the direct-read list and
    read ``scan_pinned`` through the view."""
    listed = set(load_sites())
    moved = moved_site_modes()
    for module in MOVED_SCAN_PINNED_SITES:
        assert module not in listed, module
        assert moved.get(module) == frozenset({"scan_pinned"}), module


#: The sites units 2b-05a and 2b-05b moved, with the modes of their view
#: calls (plan 4.0, as decided for those units).
MOVED_IN_2B_05: dict[str, frozenset[str]] = {
    "services/action_queue_service.py": frozenset({"scan_pinned", "current"}),
    "services/dashboard_trends_service.py": frozenset({"scan_pinned"}),
    "services/iso18974_evidence_service.py": frozenset({"current"}),
    "services/metrics_service.py": frozenset({"current"}),
    "services/security_check_self_scan.py": frozenset({"scan_pinned"}),
    "services/inventory_service.py": frozenset({"current"}),
    "services/project_diff_service.py": frozenset({"scan_pinned"}),
    "services/remediation_service.py": frozenset({"current"}),
    "services/search_results_service.py": frozenset({"current"}),
    "services/upgrade_cluster_service.py": frozenset({"current", "scan_pinned"}),
}


def test_the_2b_05_sites_are_held_by_their_view_calls() -> None:
    """The sites 2b-05 moved are off the direct-read list and call the view
    in exactly the recorded modes."""
    listed = set(load_sites())
    moved = moved_site_modes()
    for module, modes in MOVED_IN_2B_05.items():
        assert module not in listed, module
        assert moved.get(module) == modes, module


#: The sites unit 2b-08a moved: the triage API reads the current scan in
#: ``current`` and a pinned past scan in ``scan_pinned``; the ticket check
#: reads the finding's ticket as it is now.
MOVED_IN_2B_08A: dict[str, frozenset[str]] = {
    "services/vulnerability_service.py": frozenset({"current", "scan_pinned"}),
    "services/ticket_status_service.py": frozenset({"current"}),
}


def test_the_2b_08a_sites_are_held_by_their_view_calls() -> None:
    """The sites 2b-08a moved are off the direct-read list and call the view
    in exactly the recorded modes."""
    listed = set(load_sites())
    moved = moved_site_modes()
    for module, modes in MOVED_IN_2B_08A.items():
        assert module not in listed, module
        assert moved.get(module) == modes, module


#: The site unit 2b-09b moved: the SCA sweep reads the work owed now.
MOVED_IN_2B_09B: dict[str, frozenset[str]] = {
    "tasks/vuln_sla_sweep.py": frozenset({"current"}),
}


def test_the_2b_09b_site_is_held_by_its_view_calls() -> None:
    """The SCA sweep is off the direct-read list and calls the view in
    ``current`` mode only."""
    listed = set(load_sites())
    moved = moved_site_modes()
    for module, modes in MOVED_IN_2B_09B.items():
        assert module not in listed, module
        assert moved.get(module) == modes, module


def test_the_gate_path_does_not_read_the_applied_exception() -> None:
    """D2b-13: no module on the gate path reads
    ``security_findings.active_exception_id`` itself (2a-15 noted PR-only rows
    can match exceptions whose ``location_uri`` the uploader controls). The
    gate modules left the direct-read list in 2b-06, which held this flag for
    them, so the gate path list holds it from here. Since unit 4-08 the
    per-gate checks read an exception, through the read service only, from
    the functions ``test_active_exception_reader_guard`` names."""
    for module in sorted(PR_GATE_PATH_MODULES):
        assert not _module_reads_active_exception_id(BACKEND / module), module


def test_the_gate_path_reads_scan_pinned() -> None:
    """D2b-18: the PR gate path never sees the automatic resolution."""
    for module, entry in load_sites().items():
        if entry["pr_gate_path"]:
            assert entry["read_modes"] == ["scan_pinned"], module


# ---------------------------------------------------------------------------
# Writes of security_findings.status and verdict_status
# ---------------------------------------------------------------------------


def test_every_module_writing_a_finding_status_is_listed() -> None:
    listed = set(load_write_sites())
    unlisted = [h for h in scan_backend_writes() if h.module not in listed]
    assert not unlisted, (
        "These modules write security_findings.status or verdict_status but are "
        "not in status_write_sites of tests/unit/judgment_read_sites.json:\n  "
        + "\n  ".join(str(h) for h in unlisted)
        + "\nOn a package finding the two are a person's verdict and the lifecycle "
        "(plan 4.0, D2b-23); write the verdict through services/sca_verdict.py, "
        "or add the module with a one-line reason."
    )


def test_no_listed_write_site_is_stale() -> None:
    writing = {h.module for h in scan_backend_writes()}
    stale = sorted(set(load_write_sites()) - writing)
    assert not stale, f"status_write_sites lists {stale}, which write no status any more"


def test_each_write_site_carries_the_recorded_fields() -> None:
    for module, entry in load_write_sites().items():
        assert (BACKEND / module).is_file(), f"{module} does not exist"
        reason = entry.get("reason")
        assert isinstance(reason, str) and reason.strip() and "\n" not in reason, module
        assert entry.get("unit") in UNITS, module


def test_the_accessor_writes_both_columns() -> None:
    """Found at the writes themselves, not at the audit row's ``previous``:
    ``verdict_status`` through the comprehension that renames the snapshot
    columns, ``status`` through the lifecycle values."""
    module = "services/sca_verdict.py"
    source = (BACKEND / module).read_text(encoding="utf-8").splitlines()
    hits = {(h.column, h.line) for h in scan_backend_writes() if h.module == module}
    assert {column for column, _ in hits} == {"status", "verdict_status"}

    def line_of(prefix: str) -> int:
        [line] = [i for i, text in enumerate(source, 1) if text.strip().startswith(prefix)]
        return line

    assert ("verdict_status", line_of("values = {FINDING_COLUMN_OF[k]: v")) in hits
    assert ("status", line_of('lifecycle = {"status": change.target')) in hits


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        # update() with keyword values.
        (
            "from models import SecurityFinding as F\n"
            "def f(s):\n"
            "    s.execute(update(F).values(status='fixed'))\n",
            [("status", "write", 3)],
        ),
        # The values built apart from the statement, in the same function.
        (
            "from models import SecurityFinding\n"
            "def f(s, ids):\n"
            "    values = {'verdict_status': 'analyzing'}\n"
            "    s.execute(update(SecurityFinding).where(SecurityFinding.id.in_(ids))"
            ".values(**values))\n",
            [("verdict_status", "write", 3)],
        ),
        # A name bound to the table, as the ingest writes it.
        (
            "from models import SecurityFinding\n"
            "def f(s):\n"
            "    table = SecurityFinding.__table__\n"
            "    return update(table).values(status=None)\n",
            [("status", "write", 4)],
        ),
        # An upsert's set_.
        (
            "from models.security_check import SecurityFinding\n"
            "def f():\n"
            "    stmt = pg_insert(SecurityFinding)\n"
            "    return stmt.on_conflict_do_update(set_={'status': stmt.excluded.status})\n",
            [("status", "write", 4)],
        ),
        # A new row.
        (
            "from models import SecurityFinding\n"
            "def f():\n    return SecurityFinding(status='new')\n",
            [("status", "write", 3)],
        ),
        # An ORM attribute set on a loaded row.
        (
            "from models import SecurityFinding\n"
            "def f(row: SecurityFinding):\n    row.verdict_status = 'fixed'\n",
            [("verdict_status", "assign", 3)],
        ),
        # A key that is the column attribute, or the table's column.
        (
            "from models import SecurityFinding as F\n"
            "def f(s):\n"
            "    s.execute(update(F).values({F.status: 'fixed'}))\n",
            [("status", "write", 3)],
        ),
        (
            "from models import SecurityFinding as F\n"
            "def f(s):\n"
            "    t = F.__table__\n"
            "    s.execute(update(t).values({t.c.verdict_status: 'new'}))\n",
            [("verdict_status", "write", 4)],
        ),
        # A comprehension renaming through a module-level map.
        (
            "from models import SecurityFinding as F\n"
            "NAMES = {'status': 'verdict_status'}\n"
            "def f(s, v):\n"
            "    values = {NAMES[k]: x for k, x in v.items()}\n"
            "    s.execute(update(F).values(**values))\n",
            [("verdict_status", "write", 4)],
        ),
        # A comprehension over a module-level tuple of names.
        (
            "from models import SecurityFinding as F\n"
            "COLS = ('status', 'due_on')\n"
            "def f(s):\n"
            "    s.execute(update(F).values(**{c: None for c in COLS}))\n",
            [("status", "write", 4)],
        ),
        # A comprehension key the scan cannot resolve.
        (
            "from models import SecurityFinding as F\n"
            "def f(s, changes):\n"
            "    s.execute(update(F).values(**{k: v for k, v in changes.items()}))\n",
            [("?", "write", 3)],
        ),
        # The table's own update().
        (
            "from models import SecurityFinding\n"
            "def f(s):\n"
            "    s.execute(SecurityFinding.__table__.update().values(status='fixed'))\n",
            [("status", "write", 3)],
        ),
        # update imported under another name.
        (
            "from sqlalchemy import update as change\n"
            "from models import SecurityFinding as F\n"
            "def f(s):\n"
            "    s.execute(change(F).values(verdict_status='new'))\n",
            [("verdict_status", "write", 4)],
        ),
        (
            "from sqlalchemy.dialects.postgresql import insert as upsert\n"
            "from models import SecurityFinding as F\n"
            "def f(s):\n"
            "    s.execute(upsert(F).values(status='new'))\n",
            [("status", "write", 4)],
        ),
        # Bulk mappings.
        (
            "from models import SecurityFinding as F\n"
            "def f(s, i):\n"
            "    s.bulk_update_mappings(F, [{'id': i, 'status': 'fixed'}])\n",
            [("status", "write", 3)],
        ),
        # setattr with a literal name.
        (
            "from models import SecurityFinding\n"
            "def f(row: SecurityFinding):\n    setattr(row, 'verdict_status', 'fixed')\n",
            [("verdict_status", "assign", 3)],
        ),
        # A row loaded with scalar_one().
        (
            "from models import SecurityFinding as F\n"
            "async def f(s, i):\n"
            "    row = (await s.execute(select(F).where(F.id == i))).scalar_one()\n"
            "    row.status = 'fixed'\n",
            [("status", "assign", 4)],
        ),
        # SQL.
        (
            "q = text('UPDATE security_findings SET status = :s WHERE id = :i')\n",
            [("status", "sql", 1)],
        ),
        (
            "q = text('UPDATE ONLY public.security_findings AS f SET verdict_status = :s')\n",
            [("verdict_status", "sql", 1)],
        ),
        (
            "def f(conn):\n"
            "    conn.exec_driver_sql('UPDATE security_findings f SET status = %s')\n",
            [("status", "sql", 2)],
        ),
        (
            "q = text('INSERT INTO security_findings (id, verdict_status) VALUES (:i, :v)')\n",
            [("verdict_status", "sql", 1)],
        ),
    ],
)
def test_write_scanner_finds_each_kind_of_write(
    source: str, expected: list[tuple[str, str, int]]
) -> None:
    hits = scan_writes_source(source, "m.py")
    assert [(h.column, h.kind, h.line) for h in hits] == expected


@pytest.mark.parametrize(
    "source",
    [
        # A read is not a write.
        "from models import SecurityFinding as F\n"
        "def f(s):\n    return s.execute(select(F).where(F.status == 'new'))\n",
        # A status key in a function that writes another model.
        "from models import SecurityFinding, SecurityFindingHold\n"
        "def f(s):\n"
        "    s.execute(update(SecurityFindingHold).values(status='released'))\n"
        "    return {'status': 'x'}\n",
        # A function that writes the model but not a status column.
        "from models import SecurityFinding as F\n"
        "def f(s):\n    s.execute(update(F).values(due_on=None))\n"
        "def g():\n    return {'status': 'unrelated'}\n",
        # The snapshot model is a different table.
        "from models import VulnerabilityFinding as VF\n"
        "def f(s):\n    s.execute(update(VF).values(status='fixed'))\n",
        # An attribute set on a row of another model.
        "from models import Scan\ndef f(row: Scan):\n    row.status = 'done'\n",
        # SQL that only compares the status.
        "q = text('UPDATE security_findings SET due_on = NULL WHERE status = :s')\n",
        # A comprehension keyed by a row attribute is a lookup table, not values.
        "from models import SecurityFinding as F\n"
        "def f(s, rows):\n"
        "    s.execute(update(F).values(due_on=None))\n"
        "    return {r.id: r for r in rows}\n",
        # A dict's own update() is not a statement.
        "def f(values):\n    values.update(status='x')\n",
    ],
)
def test_write_scanner_ignores_reads_and_other_tables(source: str) -> None:
    assert scan_writes_source(source, "m.py") == []


# ---------------------------------------------------------------------------
# Calls of the accessor's view: the read mode each module uses
# ---------------------------------------------------------------------------

ACCESSOR = "services/sca_verdict.py"
ACCESSOR_MODULE = "services.sca_verdict"
VIEW_FUNCTIONS = frozenset({"verdict_view", "verdict_select"})

#: Modules on the PR gate path (build gate, PR comment, SARIF filter, and
#: since unit 4-08 the per-gate checks). Kept here rather than read from the
#: direct-read list, so a module that stops reading the snapshot columns
#: directly (unit 2b-06) is still held to ``scan_pinned`` when it calls the
#: view (D2b-18).
PR_GATE_PATH_MODULES = frozenset(
    {
        "api/v1/policy_gate.py",
        "services/policy_gate.py",
        "services/sca_comment.py",
        "services/gate_checks.py",
    }
)


@dataclass(frozen=True)
class ViewUse:
    module: str
    line: int
    #: The resolved read mode; None when the argument is not a literal mode
    #: or a ``VERDICT_READ_*`` name, or the function is not called.
    mode: str | None


def _mode_names() -> dict[str, str]:
    from models import security_finding_vocab as vocab

    return {
        "VERDICT_READ_SCAN_PINNED": vocab.VERDICT_READ_SCAN_PINNED,
        "VERDICT_READ_CURRENT": vocab.VERDICT_READ_CURRENT,
    }


def _resolve_mode(node: ast.Call) -> str | None:
    from models.security_finding_vocab import VERDICT_READ_MODES

    arg: ast.expr | None = node.args[0] if node.args else None
    for kw in node.keywords:
        if kw.arg == "mode":
            arg = kw.value
    if isinstance(arg, ast.Constant) and arg.value in VERDICT_READ_MODES:
        return str(arg.value)
    name = arg.id if isinstance(arg, ast.Name) else getattr(arg, "attr", None)
    return _mode_names().get(name) if isinstance(name, str) else None


def _dotted(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        inner = _dotted(node.value)
        return f"{inner}.{node.attr}" if inner is not None else None
    return None


def view_uses(source: str, module: str) -> list[ViewUse]:
    """Every use of ``verdict_view``/``verdict_select`` in ``source``: a call
    with its resolved mode, or any other reference (passing the function
    around), which has no mode."""
    tree = ast.parse(source, filename=module)
    functions: set[str] = set()  # local names of the functions
    modules: set[str] = {ACCESSOR_MODULE}  # dotted names of the accessor module
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == ACCESSOR_MODULE:
            functions |= {a.asname or a.name for a in node.names if a.name in VIEW_FUNCTIONS}
        elif isinstance(node, ast.ImportFrom) and node.module == "services":
            modules |= {a.asname or a.name for a in node.names if a.name == "sca_verdict"}
        elif isinstance(node, ast.Import):
            modules |= {a.asname for a in node.names if a.name == ACCESSOR_MODULE and a.asname}

    def is_view(node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return node.id in functions
        if isinstance(node, ast.Attribute) and node.attr in VIEW_FUNCTIONS:
            return _dotted(node.value) in modules
        return False

    calls = {
        id(node.func): node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and is_view(node.func)
    }
    uses: list[ViewUse] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Name | ast.Attribute) and is_view(node):
            call = calls.get(id(node))
            mode = _resolve_mode(call) if call is not None else None
            uses.append(ViewUse(module, getattr(node, "lineno", 0), mode))
    return sorted(uses, key=lambda u: u.line)


def view_use_problems(
    uses: Iterable[ViewUse],
    table: dict[str, frozenset[str]],
    gate_modules: frozenset[str],
) -> list[str]:
    problems: list[str] = []
    for use in uses:
        where = f"{use.module}:{use.line}"
        if use.mode is None:
            problems.append(f"{where}: read mode not a literal or VERDICT_READ_* name")
            continue
        if use.module not in table:
            problems.append(f"{where}: module not in services.sca_verdict.SITE_READ_MODES")
        elif use.mode not in table[use.module]:
            problems.append(f"{where}: {use.mode} is not a read mode recorded for it")
        if use.module in gate_modules and use.mode != "scan_pinned":
            problems.append(f"{where}: the PR gate path reads scan_pinned only, not {use.mode}")
    return problems


def scan_view_uses() -> list[ViewUse]:
    uses: list[ViewUse] = []
    for path in backend_modules():
        rel = path.relative_to(BACKEND).as_posix()
        if rel == ACCESSOR:
            continue
        uses.extend(view_uses(path.read_text(encoding="utf-8"), rel))
    return uses


def test_every_view_call_uses_a_recorded_mode() -> None:
    """Plan 4.0, D2b-18: the mode a module reads in is the one the accessor's
    table records for it, and the PR gate path never reads ``current``."""
    problems = view_use_problems(scan_view_uses(), SITE_READ_MODES, PR_GATE_PATH_MODULES)
    assert not problems, "\n".join(problems)


def test_the_gate_list_covers_the_recorded_gate_path() -> None:
    recorded = {m for m, entry in load_sites().items() if entry["pr_gate_path"]}
    assert recorded <= PR_GATE_PATH_MODULES
    for module in PR_GATE_PATH_MODULES:
        assert (BACKEND / module).is_file(), module


#: Modules that decide a build gate result, the PR gate path and the helpers
#: that judge its axes. None may use a finding priority.
PRIORITY_FREE_GATE_MODULES = PR_GATE_PATH_MODULES | {
    "services/gate_axis_outcome.py",
    "services/epss_gate_outcome.py",
    "services/gate_sarif.py",
    "services/gate_policy_service.py",
    # Stage 4 (4-02, 4-04): the per-gate policy and its strictness order.
    "services/security_check_policy.py",
    "services/policy_strictness.py",
}
PRIORITY_MODULE = "services.finding_priority"
#: The priority columns unit 3-06 adds to ``security_findings`` (0123).
PRIORITY_COLUMNS = frozenset(
    {
        "priority_tier",
        "priority_key",
        "priority_reasons",
        "priority_model",
        "priority_computed_at",
    }
)


#: A priority column as a whole SQL word. ``\b`` counts ``_`` as a word
#: character, so ``x_priority_key`` and ``priority_tiers`` are other names.
PRIORITY_COLUMN_WORD = re.compile(
    r"\b(" + "|".join(sorted(PRIORITY_COLUMNS, key=len, reverse=True)) + r")\b"
)


def priority_uses(source: str) -> list[str]:
    """How a module reaches a finding priority: an import of the priority
    module (any form, inside a function too), a name of its rule table, or a
    priority column."""
    found = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found += [a.name for a in node.names if a.name.startswith(PRIORITY_MODULE)]
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if module.startswith(PRIORITY_MODULE):
                found.append(module)
            elif module == "services":
                found += [
                    f"services.{a.name}"
                    for a in node.names
                    if a.name.startswith("finding_priority")
                ]
            found += [a.name for a in node.names if a.name.startswith("PRIORITY_")]
        elif isinstance(node, ast.Attribute):
            if node.attr.startswith("PRIORITY_") or node.attr in PRIORITY_COLUMNS:
                found.append(node.attr)
        elif isinstance(node, ast.Name) and node.id in PRIORITY_COLUMNS:
            found.append(node.id)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if node.value.startswith(PRIORITY_MODULE):
                found.append(node.value)
            else:
                # A column named anywhere in a string: ``text("... ORDER BY
                # priority_key")`` as much as ``row["priority_tier"]``.
                found += PRIORITY_COLUMN_WORD.findall(node.value)
    return found


#: Unit 4-23 (plan row 4-23, D4-2: "the priority column is added in 4-23"):
#: the per-gate checks count a finding against a policy's ``block_priority``
#: by its stored tier, behind ``BLOCK_PRIORITY_ENABLED``. They may read the
#: tier column and nothing else of the priority: not the key, the reasons or
#: the model, and not the module that computes them.
PRIORITY_THRESHOLD_READS: dict[str, frozenset[str]] = {
    "services/gate_checks.py": frozenset({"priority_tier"}),
}


def test_the_gate_path_does_not_use_a_finding_priority() -> None:
    """Stage 3 revision 1 (D4-2): a priority tier is never a build gate
    condition of its own accord. A tier moves with the model and with EPSS,
    and a scan-pinned gate result must not. Direct uses only: the gate path
    imports the judgment modules that will recompute priorities (unit
    3-06), so the transitive closure would hold the priority module by
    design. The one exception is a policy's priority threshold (unit 4-23,
    :data:`PRIORITY_THRESHOLD_READS`)."""
    assert set(PRIORITY_THRESHOLD_READS) <= PRIORITY_FREE_GATE_MODULES
    for module in sorted(PRIORITY_FREE_GATE_MODULES):
        path = BACKEND / module
        assert path.is_file(), module
        uses = priority_uses(path.read_text(encoding="utf-8"))
        allowed = PRIORITY_THRESHOLD_READS.get(module, frozenset())
        assert set(uses) <= allowed, (module, uses)


def test_the_threshold_reader_reads_the_tier() -> None:
    """The exception is used, so a later change that drops it also drops the
    allowance (and the allowance does not quietly grow into a habit)."""
    for module, allowed in PRIORITY_THRESHOLD_READS.items():
        uses = priority_uses((BACKEND / module).read_text(encoding="utf-8"))
        assert set(uses) == allowed, module


@pytest.mark.parametrize(
    "source",
    [
        "import services.finding_priority\n",
        "import services.finding_priority as fp\n",
        "from services import finding_priority\n",
        "from services.finding_priority import compute_priority\n",
        "def f():\n    from services.finding_priority import compute_priority\n",
        "from models.security_finding_vocab import PRIORITY_TIER_VALUES\n",
        "from models import security_finding_vocab as v\nx = v.PRIORITY_RULES\n",
        "x = F.priority_tier\n",
        "x = table.c.priority_reasons\n",
        "x = row['priority_model']\n",
        "x = F.priority_computed_at\n",
        "from services.finding_priority_store import recompute_pair\n",
        "from services import finding_priority_store\n",
        "q = text('SELECT id FROM security_findings ORDER BY priority_key, id')\n",
        'q = text("""\n  SELECT f.priority_tier\n  FROM security_findings f\n""")\n',
        "q = 'WHERE priority_reasons @> :r'\n",
        "q = f'SELECT {col} FROM t WHERE priority_computed_at > now()'\n",
        "import importlib\nm = importlib.import_module('services.finding_priority')\n",
    ],
)
def test_priority_use_scanner_sees_each_form(source: str) -> None:
    assert priority_uses(source) != []


@pytest.mark.parametrize(
    "source",
    [
        "q = text('SELECT id FROM security_findings ORDER BY priority_rank')\n",
        "q = text('SELECT x_priority_key, priority_tiers FROM t')\n",
        "msg = 'the priority tier and key are not gate inputs'\n",
        "q = text('SELECT severity FROM security_findings')\n",
        "# ORDER BY priority_key\nx = 1\n",
    ],
)
def test_priority_use_scanner_ignores_other_words(source: str) -> None:
    """Counterexamples: other names that contain a column's letters, the
    words in prose, and a comment (not a string) stay allowed."""
    assert priority_uses(source) == []


def test_priority_use_scanner_ignores_the_upgrade_rank() -> None:
    """The PR gate already sorts upgrade advice by ``priority_rank``; that is
    a different ranking and stays allowed."""
    source = "from services.upgrade_recommendation import priority_rank\nk = priority_rank(r)\n"
    assert priority_uses(source) == []


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            "from services.sca_verdict import verdict_view\nv = verdict_view('scan_pinned')\n",
            [(2, "scan_pinned")],
        ),
        (
            "from services.sca_verdict import verdict_select as vs\n"
            "from models.security_finding_vocab import VERDICT_READ_CURRENT\n"
            "v = vs(mode=VERDICT_READ_CURRENT)\n",
            [(3, "current")],
        ),
        (
            "from services import sca_verdict\n"
            "from models import security_finding_vocab as vocab\n"
            "v = sca_verdict.verdict_view(vocab.VERDICT_READ_SCAN_PINNED)\n",
            [(3, "scan_pinned")],
        ),
        (
            "from services import sca_verdict as sv\nv = sv.verdict_view('current', name='x')\n",
            [(2, "current")],
        ),
        (
            "import services.sca_verdict\nv = services.sca_verdict.verdict_view('current')\n",
            [(2, "current")],
        ),
        # A mode from a variable cannot be checked.
        (
            "from services.sca_verdict import verdict_view\n"
            "def f(m):\n    return verdict_view(m)\n",
            [(3, None)],
        ),
        # Nor a function passed around.
        (
            "from services.sca_verdict import verdict_view\nviews = [verdict_view]\n",
            [(2, None)],
        ),
        # Another module's function of the same name is not the accessor.
        ("from other import verdict_view\nv = verdict_view('current')\n", []),
    ],
)
def test_view_uses_resolve_each_form(source: str, expected: list[tuple[int, str | None]]) -> None:
    assert [(u.line, u.mode) for u in view_uses(source, "m.py")] == expected


def test_a_gate_module_reading_current_fails_even_if_recorded() -> None:
    """The mutation the guard exists for: a gate module calling
    ``verdict_view("current")``. Recording ``current`` for it in the table
    does not make it pass."""
    module = "services/policy_gate.py"
    uses = view_uses(
        "from services.sca_verdict import verdict_view\nv = verdict_view('current')\n", module
    )
    table = {**SITE_READ_MODES, module: frozenset({"scan_pinned", "current"})}
    assert view_use_problems(uses, table, PR_GATE_PATH_MODULES) == [
        f"{module}:2: the PR gate path reads scan_pinned only, not current"
    ]
    # With the real table it fails twice: not recorded, and not allowed.
    assert len(view_use_problems(uses, SITE_READ_MODES, PR_GATE_PATH_MODULES)) == 2


def test_view_use_problems_name_each_failure() -> None:
    def uses(module: str, mode: str | None) -> list[ViewUse]:
        return [ViewUse(module, 1, mode)]

    table = {"services/a.py": frozenset({"current"})}
    gates = frozenset({"services/g.py"})
    assert view_use_problems(uses("services/a.py", "current"), table, gates) == []
    assert (
        "not a read mode recorded"
        in view_use_problems(uses("services/a.py", "scan_pinned"), table, gates)[0]
    )
    assert (
        "not in services.sca_verdict.SITE_READ_MODES"
        in view_use_problems(uses("services/b.py", "current"), table, gates)[0]
    )
    assert "not a literal" in view_use_problems(uses("services/a.py", None), table, gates)[0]
