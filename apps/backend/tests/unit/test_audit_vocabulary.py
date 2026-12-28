# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
The audit ``target_table`` filter covers what is actually written.

Three things are pinned: the filter's Literal equals the computed vocabulary
(so a new model is added or this fails), the shared fixture the frontend
reads equals both, and every place that builds an audit row names its table
from ``DIRECT_AUDIT_TARGETS``.

The last one reads the source. A table name that is not a constant is
reported unless it is in ``_PASS_THROUGH``: a helper that forwards a name
must have its callers covered by one of the shapes below, so add the helper
to ``_HELPERS`` when you add it there.
"""

from __future__ import annotations

import ast
import importlib
import json
import re
from pathlib import Path
from typing import Any, get_args

import pytest
from pydantic import ValidationError

from core.audit_vocabulary import _SAME_TABLE, DIRECT_AUDIT_TARGETS, audit_target_tables
from schemas.admin_ops import AuditSearchQuery, AuditTargetTable

BACKEND = Path(__file__).resolve().parents[2]
FIXTURE = BACKEND.parents[1] / "tests/contracts/audit-target-tables.json"

# helper name -> the keyword that carries the table name
_HELPERS = {
    "AuditLog": "target_table",
    "dict": "target_table",
    "values": "target_table",
    "_audit_row": "table",
    "audit_row": "table",
    "_report_forgery": "target_table",
    "_report_check_runs": "target_table",
}

# (file, source of the expression): forwards a name that is checked at its
# origin, or copies it out of a row that already exists.
_PASS_THROUGH = {
    ("core/audit.py", "table"),
    ("services/sca_verdict.py", "table"),
    ("services/security_finding_ingest.py", "table"),
    ("services/commit_status_guard.py", "target_table"),
    ("services/audit_export_service.py", "row.target_table"),
    ("services/user_export_service.py", "row.target_table"),
    ("api/v1/admin/audit.py", "target_table"),
    ("api/v1/audit.py", "target_table"),
    ("scripts/seed_demo.py", 'spec["target_table"]'),
    ("scripts/seed_demo.py", "target_table"),
}


def _source_files() -> list[Path]:
    skip = {"tests", "alembic", ".venv", "node_modules", "__pycache__"}
    return [
        path
        for path in sorted(BACKEND.rglob("*.py"))
        if not skip & set(path.relative_to(BACKEND).parts)
    ]


def _callee(node: ast.Call) -> str:
    func = node.func
    if isinstance(func, ast.Attribute):
        return func.attr
    return func.id if isinstance(func, ast.Name) else ""


def _sites(tree: ast.AST) -> list[ast.expr]:
    """Expressions that become ``audit_logs.target_table``."""
    found: list[ast.expr] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _callee(node)
            keyword = _HELPERS.get(name)
            if keyword:
                found += [kw.value for kw in node.keywords if kw.arg == keyword]
            # AuditBatch.add(action, table, target_id, diff)
            if (
                name == "add"
                and len(node.args) == 4
                and isinstance(node.func, ast.Attribute)
                and "audit" in ast.unparse(node.func.value)
            ):
                found.append(node.args[1])
            if name == "_audit_row_spec":
                found.append(node.args[1])
        elif isinstance(node, ast.Dict):
            keys = {k.value for k in node.keys if isinstance(k, ast.Constant)}
            # An audit row, or the diff-less shape that is passed to one.
            if "target_table" in keys and "action" in keys:
                found += [
                    value
                    for key, value in zip(node.keys, node.values, strict=True)
                    if isinstance(key, ast.Constant) and key.value == "target_table"
                ]
    return found


def _resolve(expr: ast.expr, module: Any) -> set[str] | None:
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return {expr.value}
    if isinstance(expr, ast.IfExp):
        body, orelse = _resolve(expr.body, module), _resolve(expr.orelse, module)
        return None if body is None or orelse is None else body | orelse
    if isinstance(expr, ast.Name):
        value = getattr(module, expr.id, None)
        return {value} if isinstance(value, str) else None
    if isinstance(expr, ast.Attribute) and expr.attr == "__tablename__":
        if isinstance(expr.value, ast.Name):
            model = getattr(module, expr.value.id, None)
            table = getattr(model, "__tablename__", None)
            return {table} if isinstance(table, str) else None
    return None


def _scan() -> tuple[set[str], set[tuple[str, str]]]:
    written: set[str] = set()
    unresolved: set[tuple[str, str]] = set()
    for path in _source_files():
        source = path.read_text(encoding="utf-8")
        relative = path.relative_to(BACKEND).as_posix()
        for match in re.finditer(r"INSERT INTO audit_logs\b.{0,200}?VALUES\s*\(", source, re.S):
            values = source[match.end() : match.end() + 120]
            names = re.findall(r"'([a-z_]+)'", values)
            # (actor, action, target_table, ...): the second quoted word.
            assert len(names) >= 2, f"{relative}: audit_logs INSERT without a literal table"
            written.add(names[1])
        sites = _sites(ast.parse(source))
        if not sites:
            continue
        module = importlib.import_module(relative.removesuffix(".py").replace("/", "."))
        for expr in sites:
            names_at_site = _resolve(expr, module)
            if names_at_site is None:
                unresolved.add((relative, ast.unparse(expr).replace("'", '"')))
            else:
                written |= names_at_site
    return written, unresolved


def test_directly_written_tables_are_listed_exactly() -> None:
    written, unresolved = _scan()

    assert unresolved - _PASS_THROUGH == set(), (
        "an audit row takes its table name from something this test cannot "
        "read. Use a constant, or see the module docstring."
    )
    assert _PASS_THROUGH - unresolved == set(), "stale _PASS_THROUGH entry"
    assert written == DIRECT_AUDIT_TARGETS, (
        "core.audit_vocabulary.DIRECT_AUDIT_TARGETS differs from the names "
        "the code writes"
    )


def test_filter_literal_equals_the_vocabulary() -> None:
    """A new model (or a removed one) fails here until the Literal follows."""
    assert set(get_args(AuditTargetTable)) == audit_target_tables()


def test_shared_fixture_equals_the_names_stored_for_one_table() -> None:
    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))["same_table"]
    assert {frozenset(names) for names in fixture} == set(_SAME_TABLE)


def test_shared_fixture_equals_the_filter_literal() -> None:
    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))["target_tables"]
    assert fixture == list(get_args(AuditTargetTable))


@pytest.mark.parametrize("field", ["target_id", "request_id"])
def test_the_query_model_bounds_the_identifiers_itself(field: str) -> None:
    """The routes bound them too, so an HTTP test cannot see this layer."""
    base = {"target_table": "projects"}
    AuditSearchQuery.model_validate({**base, field: "x" * 64})
    with pytest.raises(ValidationError):
        AuditSearchQuery.model_validate({**base, field: "x" * 65})
