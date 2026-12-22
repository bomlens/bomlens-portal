# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Only the upload and the link suggestion touch the reported values (D3-8).

``security_check_runs.reported_service`` and ``reported_environment`` are
chosen by whoever holds an upload key. If the priority model, a service
attribute or a link read them, a key holder could report
``non_production`` and lower a rank. This test fails when application code
outside the files below names either column: an attribute, a name, a
keyword argument, or a string (SQL text, ``getattr``), docstrings aside.
A new reader is a design change: it goes through the plan, then here.

The detector reads the syntax tree, and is shown to find every shape it
looks for (rule 7).
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[2]
SKIPPED_DIRS = {"tests", "alembic", ".venv", "node_modules", "__pycache__"}
COLUMNS = {"reported_service", "reported_environment"}
_IN_TEXT = re.compile(r"\breported_(?:service|environment)\b")

#: The column (model), its writer (fields, upload), its one reader
#: (suggestions) and the wire shapes of that reader.
ALLOWED = {
    "models/security_check.py",
    "services/security_check_fields.py",
    "services/security_check_upload_service.py",
    "services/service_link_suggestions.py",
    "schemas/service.py",
    "api/v1/services.py",
}

#: Modules that decide a priority, an exposure, an environment or a link.
#: Each must exist, so a rename cannot make the guard pass by accident.
DECIDERS = {
    "services/finding_priority.py",
    "services/finding_priority_store.py",
    "services/finding_priority_read.py",
    "services/risk_v2.py",
    "services/service_catalog.py",
    "services/security_finding_read_service.py",
}


def _docstrings(tree: ast.Module) -> set[int]:
    ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
            body = node.body
            if (
                body
                and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)
            ):
                ids.add(id(body[0].value))
    return ids


def mentions(source: str) -> list[int]:
    """Line numbers where *source* names a reported column."""
    tree = ast.parse(source)
    skip = _docstrings(tree)
    lines: list[int] = []
    for node in ast.walk(tree):
        hit = (
            (isinstance(node, ast.Attribute) and node.attr in COLUMNS)
            or (isinstance(node, ast.Name) and node.id in COLUMNS)
            or (isinstance(node, ast.keyword) and node.arg in COLUMNS)
            or (isinstance(node, ast.arg) and node.arg in COLUMNS)
            or (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and id(node) not in skip
                and _IN_TEXT.search(node.value) is not None
            )
        )
        if hit:
            lines.append(getattr(node, "lineno", 0))
    return lines


def _python_files() -> list[Path]:
    return [
        path
        for path in BACKEND.rglob("*.py")
        if not SKIPPED_DIRS.intersection(path.relative_to(BACKEND).parts)
    ]


def test_only_the_upload_and_the_suggestion_name_the_reported_columns() -> None:
    found = {}
    for path in _python_files():
        relative = path.relative_to(BACKEND).as_posix()
        lines = mentions(path.read_text(encoding="utf-8"))
        if lines and relative not in ALLOWED:
            found[relative] = lines
    assert found == {}, f"a new reader of reported values: {found}"


def test_every_allowed_file_still_names_them_and_no_decider_is_allowed() -> None:
    for relative in ALLOWED:
        assert mentions((BACKEND / relative).read_text(encoding="utf-8")), relative
    for relative in DECIDERS:
        assert (BACKEND / relative).is_file(), relative
    assert not ALLOWED & DECIDERS


def test_the_detector_finds_each_shape() -> None:
    shapes = [
        "x = run.reported_service",
        "x = row.c.reported_environment",
        "x = getattr(run, 'reported_environment')",
        "x = text('select reported_service from security_check_runs')",
        "f(reported_environment='production')",
        "def f(reported_service): pass",
        "reported_service = 1",
        "x = {'reported_service': 1}",
    ]
    for source in shapes:
        assert mentions(source), source


def test_the_detector_leaves_other_names_and_docstrings_alone() -> None:
    clean = [
        '"""Mentions reported_service in a docstring."""',
        "def f():\n    '''reported_environment here too.'''\n    return 1",
        "x = security_check_reported_service_enabled()",
        "x = run.reported_outcome",
        "x = 'not_reported_service_x'",
    ]
    for source in clean:
        assert mentions(source) == [], source
