# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Who reads ``security_findings.active_exception_id`` (unit 2a-11, Note-5).

The column records the exception a finding last had applied, and it stays set
after that exception's last day until the daily sweep runs. A reader that took
it at face value would keep findings suppressed past their exception's end.
Reads go through ``services.security_finding_read_service`` (``_in_force`` and
``_excepted_now`` compare the expiry date); the modules that write the column
or protect what it points at are the only other ones allowed to touch it.

Found on the syntax tree, not by text: an attribute access, a keyword
argument and a string key all count, while a docstring or a comment that
names the column does not.
"""

from __future__ import annotations

import ast
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[2]
COLUMN = "active_exception_id"

#: Modules that may touch the column, and why. Held both ways: a module that
#: stops touching it has to leave the list too.
ALLOWED: dict[str, str] = {
    # The one reader: compares the expiry date before treating it as active.
    "services/security_finding_read_service.py": "reads through _in_force/_excepted_now",
    # Writes it (recompute) and finds the findings that record an exception.
    "services/finding_exception_apply.py": "the one writer",
    # Counts the findings an exception covers, for its own read model.
    "services/finding_exception_service.py": "covered_finding_count",
    # Keeps an exception a finding points at from being deleted.
    "services/security_check_retention.py": "retention protection",
    # The SLA pause (unit 2a-12): pause_in_force compares expires_on with the
    # day as _excepted_now does, and adds pauses_sla. Held by
    # test_an_exception_past_its_last_day_no_longer_pauses_before_its_sweep.
    "services/security_finding_sla.py": "SLA pause, compares the expiry date",
    # The fingerprint recompute (unit 2b-03) never merges away a row that an
    # exception was applied to, whatever its last day: protection, not a read
    # of what is in force.
    "services/sca_identity_backfill.py": "merge protection",
}

#: Declarations, not reads.
DECLARING_DIRS = ("models/",)
DECLARING_FILES = {"schemas/security_finding_read.py"}

EXCLUDED_DIRS = ("tests/", "alembic/", ".venv/")


def _docstring_ids(tree: ast.AST) -> set[int]:
    found: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                found.add(id(body[0].value))
    return found


def _module_touches(tree: ast.AST) -> bool:
    docstrings = _docstring_ids(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr == COLUMN:
            return True
        if isinstance(node, ast.keyword) and node.arg == COLUMN:
            return True
        if isinstance(node, ast.Constant) and node.value == COLUMN and id(node) not in docstrings:
            return True
    return False


def touching_modules(root: Path = BACKEND) -> set[str]:
    found: set[str] = set()
    for path in root.rglob("*.py"):
        rel = path.relative_to(root).as_posix()
        if rel.startswith(EXCLUDED_DIRS) or rel.startswith(DECLARING_DIRS):
            continue
        if rel in DECLARING_FILES:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
        if _module_touches(tree):
            found.add(rel)
    return found


def test_only_the_listed_modules_touch_active_exception_id() -> None:
    assert touching_modules() == set(ALLOWED), (
        "read active_exception_id through security_finding_read_service "
        "(_in_force/_excepted_now), or list the module here with the reason"
    )


def test_the_guard_sees_each_form_and_not_a_docstring(tmp_path: Path) -> None:
    """The finder is checked against what it must and must not count."""
    samples = {
        "services/attr.py": "def f(row):\n    return row.active_exception_id\n",
        "services/kw.py": "def f(F):\n    return dict(active_exception_id=None)\n",
        "services/key.py": "def f(row):\n    return row['active_exception_id']\n",
        "services/doc.py": (
            '"""Mentions active_exception_id."""\n\ndef f():\n    """active_exception_id"""\n'
        ),
        "tests/ignored.py": "def f(row):\n    return row.active_exception_id\n",
    }
    for rel, text in samples.items():
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    assert touching_modules(tmp_path) == {"services/attr.py", "services/kw.py", "services/key.py"}


def test_the_reader_compares_the_expiry_date() -> None:
    """The allowed reader keeps the two helpers that make it safe."""
    source = (BACKEND / "services/security_finding_read_service.py").read_text(encoding="utf-8")
    names = {node.name for node in ast.walk(ast.parse(source)) if isinstance(node, ast.FunctionDef)}
    assert {"_in_force", "_excepted_now"} <= names


#: Modules allowed for one use only: the function that may touch the column.
ALLOWED_FUNCTIONS: dict[str, str] = {
    "services/sca_identity_backfill.py": "_anchored_condition",
}


def _touching_functions(tree: ast.AST) -> set[str]:
    """The top-level functions that touch the column (``<module>`` outside)."""
    found: set[str] = set()
    owners: dict[int, str] = {}
    for node in getattr(tree, "body", []):
        name = node.name if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) else "<module>"
        for inner in ast.walk(node):
            owners[id(inner)] = name
    docstrings = _docstring_ids(tree)
    for node in ast.walk(tree):
        hit = (
            (isinstance(node, ast.Attribute) and node.attr == COLUMN)
            or (isinstance(node, ast.keyword) and node.arg == COLUMN)
            or (
                isinstance(node, ast.Constant)
                and node.value == COLUMN
                and id(node) not in docstrings
            )
        )
        if hit:
            found.add(owners.get(id(node), "<module>"))
    return found


def test_the_recompute_touches_the_column_in_one_function_only() -> None:
    for rel, function in ALLOWED_FUNCTIONS.items():
        tree = ast.parse((BACKEND / rel).read_text(encoding="utf-8"))
        assert _touching_functions(tree) == {function}, rel


def test_the_function_finder_names_the_function() -> None:
    tree = ast.parse(
        "def a(F):\n    return F.active_exception_id\n\n"
        "def b(F):\n    return F.other\n\n"
        "X = dict(active_exception_id=1)\n"
    )
    assert _touching_functions(tree) == {"a", "<module>"}
