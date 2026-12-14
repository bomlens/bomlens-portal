# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Every module that reads the SCA judgment columns is on a recorded list.

Why this file exists
--------------------
Stage 2b moves the SCA verdict (``status``, the ``analysis_*`` columns and
the analyst stamp) from the per-scan ``vulnerability_findings`` rows into the
findings layer (``security_findings``). Every query that reads those columns
has to be rewritten or deliberately left on the snapshot. A list in a planning
document goes stale the day a new query lands, so the list lives in
``judgment_read_sites.json`` next to this file and this test keeps it exact:

* a module that reads a judgment column and is not listed fails, with the
  module, line and column in the message;
* a listed module that no longer reads one fails as a stale entry, so the list
  never claims more work than there is.

What counts as a read
---------------------
The scan is structural (``ast``), not a text search, and it only reports an
access whose owner resolves to ``VulnerabilityFinding``:

* ``VulnerabilityFinding.status`` and friends, including through a local
  import, an alias (``VF = VulnerabilityFinding``), ``aliased(...)``, or
  ``models.VulnerabilityFinding``;
* ``VulnerabilityFinding.__table__.c.status``;
* ``.filter_by(status=...)`` on a statement built from the class;
* ``x.status`` where ``x`` is annotated as, or constructed as, a
  ``VulnerabilityFinding``;
* SQL handed to ``text()`` that names the ``vulnerability_findings`` table and
  one of the columns.

A ``status`` attribute on any other model is not a hit, which is the point:
``Scan.status`` and ``SecurityFinding.status`` are everywhere. The cost of
resolving the owner is that an instance loaded with ``select(VulnerabilityFinding)``
and read later through an unannotated name is not seen. Those reads sit in
modules that also query the columns, so the module-level list still holds
them; the scan does not claim line-level completeness.
"""

from __future__ import annotations

import ast
import json
import pathlib
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any

import pytest

from services.vulnerability_matching import _TRIAGE_FIELDS

BACKEND = pathlib.Path(__file__).resolve().parents[2]
SITES_FILE = pathlib.Path(__file__).with_name("judgment_read_sites.json")

#: The judgment columns 2b moves. The same tuple the rescan inheritance
#: carries forward (``_TRIAGE_FIELDS``); the test below pins the two together.
JUDGMENT_COLUMNS: frozenset[str] = frozenset(
    {
        "status",
        "analysis_state",
        "analysis_justification",
        "analysis_response",
        "analysis_source",
        "vex_origin",
        "analyst_user_id",
        "analyzed_at",
    }
)

MODEL = "VulnerabilityFinding"
TABLE = "vulnerability_findings"
_MODEL_MODULES = frozenset({"models", "models.scan"})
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
    def __init__(self, parent: _Scope | None, functions: dict[str, ast.expr | None]) -> None:
        self.parent = parent
        self.functions = functions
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
        return CLASS if node.attr == MODEL else None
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
        if isinstance(node, ast.ImportFrom) and node.module in _MODEL_MODULES:
            for alias in node.names:
                if alias.name == MODEL:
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
    rf"\b{TABLE}\b(?:\s+(?:AS\s+)?(?!(?:WHERE|JOIN|ON|SET|LEFT|RIGHT|INNER|OUTER|"
    rf"GROUP|ORDER|USING|LIMIT|RETURNING|FOR|AND|OR|UNION)\b)(\w+))?",
    re.IGNORECASE,
)


def sql_judgment_columns(sql: str) -> set[str]:
    """The judgment columns that ``sql`` reads from ``vulnerability_findings``.

    A qualified reference counts only when the qualifier is the table or one
    of its aliases in the same statement; an unqualified one counts when the
    statement names the table at all.
    """
    if not re.search(rf"\b{TABLE}\b", sql):
        return set()
    owners = {TABLE}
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


class _Visitor(ast.NodeVisitor):
    def __init__(self, module: str) -> None:
        self.module = module
        self.hits: list[Hit] = []
        self.functions: dict[str, ast.expr | None] = {}
        #: Local names of ``sqlalchemy.text`` (``from sqlalchemy import text as t``).
        self.text_names: set[str] = {"text"}
        self.scope = _Scope(None, self.functions)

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
                self.text_names |= {a.asname or a.name for a in imp.names if a.name == "text"}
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
            elif (
                isinstance(owner, ast.Attribute)
                and owner.attr in {"c", "columns"}
                and isinstance(owner.value, ast.Attribute)
                and owner.value.attr == "__table__"
                and _is_class_expr(owner.value.value, self.scope)
            ):
                self._hit(node, node.attr, "table")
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


# ---------------------------------------------------------------------------
# The guard
# ---------------------------------------------------------------------------


def test_the_column_set_is_the_one_rescans_carry_forward() -> None:
    """The guarded set and the inherited verdict set are one vocabulary.

    A column added to the verdict (and so to ``_TRIAGE_FIELDS``) is a column
    2b has to move; leaving it out here would let its readers grow unseen.
    """
    assert set(_TRIAGE_FIELDS) == JUDGMENT_COLUMNS


def test_every_module_reading_judgment_columns_is_listed() -> None:
    listed = set(load_sites())
    unlisted = [h for h in scan_backend() if h.module not in listed]
    assert not unlisted, (
        "These modules read SCA judgment columns of vulnerability_findings "
        "but are not in tests/unit/judgment_read_sites.json:\n  "
        + "\n  ".join(str(h) for h in unlisted)
        + "\nStage 2b moves these columns to security_findings. Add the module "
        "with a one-line reason, or read the verdict through a listed module."
    )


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
            "SQL = 'SELECT vf.analysis_response FROM vulnerability_findings vf'\nq = text(SQL)\n",
            [("analysis_response", "sql", 2)],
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
        # Writes are not reads.
        "from models import VulnerabilityFinding\n"
        "def f(vf: VulnerabilityFinding):\n    vf.status = 'fixed'\n",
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
    ],
)
def test_scanner_ignores_other_owners(source: str) -> None:
    assert scan_source(source, "m.py") == []
