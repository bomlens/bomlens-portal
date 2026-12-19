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


# ---------------------------------------------------------------------------
# The gate path (unit 4-08, stage 3 plan revision 1: the guard by function)
# ---------------------------------------------------------------------------

#: The read service's one exception reader for a gate. It compares the last
#: day and the exception's status itself, so a caller cannot forget either.
GATE_READER_MODULE = "services/security_finding_read_service.py"
GATE_READER = "gate_exception_in_force"

#: Who on the gate path may call it, by function. The legacy gate
#: (``evaluate_gate``, the PR comment, the gate route) calls it nowhere:
#: ``gate`` does not reflect exceptions during the stage 4 patch releases
#: (D4-10). The per-gate checks call it where they count findings.
GATE_READER_CALLERS: dict[str, frozenset[str]] = {
    "services/gate_checks.py": frozenset({"_sca_counts", "_upload_counts"}),
}

#: Names that would read an exception some other way: the model, or the
#: read service's private helpers, which compare the day but not the status.
GATE_FORBIDDEN_NAMES = frozenset({"FindingException", "_in_force", "_excepted_now"})


def _gate_path_modules() -> frozenset[str]:
    from tests.unit.test_judgment_read_sites import PR_GATE_PATH_MODULES

    return PR_GATE_PATH_MODULES


def _callers_of(tree: ast.AST, name: str) -> set[str]:
    """Top-level functions that call or refer to ``name`` (``<module>`` outside)."""
    found: set[str] = set()
    for node in getattr(tree, "body", []):
        owner = (
            node.name if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) else "<module>"
        )
        for inner in ast.walk(node):
            if isinstance(inner, ast.Name) and inner.id == name:
                found.add(owner)
            elif isinstance(inner, ast.Attribute) and inner.attr == name:
                found.add(owner)
    return found


def _imported_names(tree: ast.AST) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.Import):
            names.update(alias.name.rsplit(".", 1)[-1] for alias in node.names)
    return names


def test_the_gate_path_reads_exceptions_only_through_the_read_service() -> None:
    assert set(GATE_READER_CALLERS) <= _gate_path_modules()
    for rel in sorted(_gate_path_modules()):
        tree = ast.parse((BACKEND / rel).read_text(encoding="utf-8"), filename=rel)
        assert not _module_touches(tree), rel
        assert not _imported_names(tree) & GATE_FORBIDDEN_NAMES, rel
        callers = _callers_of(tree, GATE_READER) - {"<module>"}
        assert callers == GATE_READER_CALLERS.get(rel, frozenset()), rel
        if callers:
            imports = [
                node
                for node in ast.walk(tree)
                if isinstance(node, ast.ImportFrom)
                and any(a.name == GATE_READER for a in node.names)
            ]
            assert [n.module for n in imports] == ["services.security_finding_read_service"], rel


def test_the_gate_reader_compares_the_day_and_the_status() -> None:
    tree = ast.parse((BACKEND / GATE_READER_MODULE).read_text(encoding="utf-8"))
    reader = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == GATE_READER
    )
    attributes = {n.attr for n in ast.walk(reader) if isinstance(n, ast.Attribute)}
    names = {n.id for n in ast.walk(reader) if isinstance(n, ast.Name)}
    assert {"expires_on", "status", "active_exception_id", "scope_kind"} <= attributes
    assert "EXCEPTION_ACTIVE_STATUS" in names


def test_the_caller_finder_names_the_function() -> None:
    tree = ast.parse(
        "from services.security_finding_read_service import gate_exception_in_force\n"
        "def a(F):\n    return gate_exception_in_force(F)\n\n"
        "def b(F):\n    return read.gate_exception_in_force(F)\n\n"
        "def c(F):\n    return F\n"
    )
    assert _callers_of(tree, GATE_READER) == {"a", "b"}
    assert _imported_names(ast.parse("from models import FindingException\nimport x.y")) == {
        "FindingException",
        "y",
    }
