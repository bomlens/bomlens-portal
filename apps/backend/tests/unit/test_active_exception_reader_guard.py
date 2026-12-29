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

import pytest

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

#: The read service: the gate path reaches exceptions through it and the
#: import walk stops there (it is the allowed reader).
GATE_READER_MODULE = "services/security_finding_read_service.py"
GATE_READER_DOTTED = "services.security_finding_read_service"
#: Its functions that read an exception for a gate.
GATE_READERS = frozenset(
    {
        "gate_exception_in_force",
        "gate_exception_in_force_id",
        "gate_exception_candidates",
        "gate_occurrence_released",
        "gate_occurrence_releasing_ids",
    }
)

#: Entry points of the gate path. The legacy gate route and PR comment are
#: not imported by the per-gate checks, so they are named; everything the
#: per-gate checks import is found by walking the import graph.
GATE_ENTRY_MODULES = (
    "services/gate_checks.py",
    "services/policy_gate.py",
    "api/v1/policy_gate.py",
    "services/sca_comment.py",
)
#: The per-gate checks: every import followed, function-local ones too.
FULLY_WALKED_MODULE = "services/gate_checks.py"
#: First-party packages the walk follows. ``models`` declares the column and
#: the exception model; reaching it is checked by name instead.
WALKED_PACKAGES = ("services", "api", "core", "integrations", "tasks")

#: Who on the gate path may call which reader, by function. The legacy gate
#: (``evaluate_gate``, the PR comment, the gate route) calls none itself:
#: behind GATE_FIELD_REFLECTS_EXCEPTIONS all of them get the exceptions from
#: ``reflect_exceptions`` and ``released_finding_ids`` below.
GATE_READER_CALLERS: dict[str, dict[str, frozenset[str]]] = {
    "services/gate_checks.py": {
        # Counts and, for the gate verdict (unit 4-13), which exceptions
        # released what is counted: one statement.
        "_sca_counts": frozenset({"gate_exception_in_force_id"}),
        # The judged occurrences the counts and the list of the worst
        # findings share (unit 4-19).
        "_per_finding": frozenset({"gate_occurrence_released"}),
        "_upload_checks": frozenset({"gate_exception_candidates"}),
        # Unit 4-13: which exceptions released what was counted, for the
        # gate verdict; the same rules as the two readers above.
        "_upload_exception_ids": frozenset({"gate_occurrence_releasing_ids"}),
        # The findings named in the comment and job log (unit 4-19): what an
        # exception releases is left out as in the counts.
        "_sca_violations": frozenset({"gate_exception_in_force"}),
        "_upload_violations": frozenset({"gate_exception_candidates"}),
        # What the scope exclusion left out: an excepted finding would not
        # have counted, by the same rule as the counts.
        "_sca_left_out": frozenset({"gate_exception_in_force"}),
        # Behind GATE_FIELD_REFLECTS_EXCEPTIONS: the one rule for the gate
        # field's critical count (``reflect_exceptions``, unit 4-24) and the
        # findings the comment and SARIF leave out (``released_finding_ids``,
        # unit Q1-13a).
        "excepted_and_held": frozenset({"gate_exception_in_force"}),
    },
}

#: Names that would read an exception some other way: the model, or the
#: read service's private helpers, which compare the day but not the status.
GATE_FORBIDDEN_NAMES = frozenset({"FindingException", "_in_force", "_excepted_now"})
EXCEPTION_TABLE = "finding_exceptions"


def _module_path(root: Path, dotted: str) -> str | None:
    rel = dotted.replace(".", "/")
    for candidate in (f"{rel}.py", f"{rel}/__init__.py"):
        if (root / candidate).is_file():
            return candidate
    return None


def _package_of(rel: str) -> str:
    parts = rel[: -len(".py")].split("/")
    return ".".join(parts[:-1])


def _imports_of(root: Path, rel: str, tree: ast.AST) -> set[str]:
    """First-party modules ``rel`` imports, as paths under ``root``."""
    found: set[str] = set()
    for node in ast.walk(tree):
        bases: list[str] = []
        if isinstance(node, ast.Import):
            bases = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                package = _package_of(rel).split(".")
                package = package[: len(package) - (node.level - 1)]
                base = ".".join([*package, node.module] if node.module else package)
            else:
                base = node.module or ""
            bases = [base] + [f"{base}.{alias.name}" for alias in node.names]
        for dotted in bases:
            if dotted.split(".")[0] not in WALKED_PACKAGES:
                continue
            path = _module_path(root, dotted)
            if path is not None:
                found.add(path)
    return found


def gate_path_modules(root: Path = BACKEND) -> set[str]:
    """The entry modules and every first-party module they reach, not
    walking past the read service."""
    seen: set[str] = set()
    todo = [m for m in GATE_ENTRY_MODULES if (root / m).is_file()]
    while todo:
        rel = todo.pop()
        if rel in seen or rel == GATE_READER_MODULE:
            continue
        seen.add(rel)
        tree = ast.parse((root / rel).read_text(encoding="utf-8"), filename=rel)
        if rel != FULLY_WALKED_MODULE:
            # What importing the module loads. A function-local import is
            # checked by name in the module's own text but not followed:
            # ``sca_verdict`` lazily imports the exception writers for its
            # write paths, which the gate never calls.
            tree = ast.Module(body=[n for n in tree.body if not _is_function(n)], type_ignores=[])
        todo.extend(_imports_of(root, rel, tree) - seen)
    return seen


def _is_function(node: ast.stmt) -> bool:
    return isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef)


def _owner_map(tree: ast.Module) -> dict[int, str]:
    owners: dict[int, str] = {}
    for node in tree.body:
        name = node.name if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) else "<module>"
        for inner in ast.walk(node):
            owners[id(inner)] = name
    return owners


def _reader_calls(tree: ast.Module) -> dict[str, set[str]]:
    """Function -> the readers it refers to (imports not counted)."""
    owners = _owner_map(tree)
    found: dict[str, set[str]] = {}
    for node in ast.walk(tree):
        name = None
        if isinstance(node, ast.Name) and node.id in GATE_READERS:
            name = node.id
        elif isinstance(node, ast.Attribute) and node.attr in GATE_READERS:
            name = node.attr
        if name is not None:
            found.setdefault(owners.get(id(node), "<module>"), set()).add(name)
    return found


def gate_path_problems(root: Path = BACKEND) -> list[str]:
    problems: list[str] = []
    for rel in sorted(gate_path_modules(root)):
        tree = ast.parse((root / rel).read_text(encoding="utf-8"), filename=rel)
        docstrings = _docstring_ids(tree)
        if _module_touches(tree):
            problems.append(f"{rel}: touches {COLUMN}")
        for node in ast.walk(tree):
            names: set[str] = set()
            if isinstance(node, ast.ImportFrom | ast.Import):
                names = {alias.name.rsplit(".", 1)[-1] for alias in node.names}
            elif isinstance(node, ast.Name):
                names = {node.id}
            elif isinstance(node, ast.Attribute):
                names = {node.attr}
            for hit in sorted(names & GATE_FORBIDDEN_NAMES):
                problems.append(f"{rel}:{getattr(node, 'lineno', 0)}: refers to {hit}")
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and EXCEPTION_TABLE in node.value
                and id(node) not in docstrings
            ):
                problems.append(f"{rel}:{node.lineno}: names the {EXCEPTION_TABLE} table")
            if isinstance(node, ast.ImportFrom) and any(a.name in GATE_READERS for a in node.names):
                if node.module != GATE_READER_DOTTED:
                    problems.append(f"{rel}:{node.lineno}: reader imported from {node.module}")
        calls = _reader_calls(tree)
        allowed = GATE_READER_CALLERS.get(rel, {})
        for function, readers in sorted(calls.items()):
            extra = readers - allowed.get(function, frozenset())
            if extra:
                problems.append(f"{rel}: {function} calls {sorted(extra)}")
    return problems


def test_the_gate_path_reads_exceptions_only_through_the_read_service() -> None:
    modules = gate_path_modules()
    # The walk really follows imports: the resolver and the legacy gate's
    # helpers are reached, the read service is the boundary.
    assert {
        "services/gate_checks.py",
        "services/security_check_policy.py",
        "services/scan_resolution.py",
        "services/gate_policy_service.py",
    } <= modules
    assert GATE_READER_MODULE not in modules
    assert gate_path_problems() == []
    # Every allowed caller still calls what it is allowed (the list is held
    # both ways).
    for rel, allowed in GATE_READER_CALLERS.items():
        tree = ast.parse((BACKEND / rel).read_text(encoding="utf-8"))
        assert _reader_calls(tree) == {f: set(r) for f, r in allowed.items()}, rel


def test_the_hand_kept_gate_list_is_inside_the_walked_one() -> None:
    from tests.unit.test_judgment_read_sites import PR_GATE_PATH_MODULES

    assert PR_GATE_PATH_MODULES <= gate_path_modules()


def _plant(root: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")


_CLEAN_ENTRY = (
    "from services.security_finding_read_service import gate_exception_in_force_id\n"
    "def _sca_counts(F):\n    return gate_exception_in_force_id(F)\n"
)


def test_a_clean_planted_tree_has_no_problem(tmp_path: Path) -> None:
    _plant(tmp_path, {"services/gate_checks.py": _CLEAN_ENTRY, GATE_READER_MODULE: ""})
    assert gate_path_problems(tmp_path) == []


@pytest.mark.parametrize(
    ("files", "expected"),
    [
        (
            {
                "services/gate_checks.py": "from services import helper\n",
                "services/helper.py": "import models\nX = models.FindingException\n",
            },
            "services/helper.py:2: refers to FindingException",
        ),
        (
            {
                "services/gate_checks.py": (
                    "from sqlalchemy import text\n"
                    "Q = text('SELECT 1 FROM finding_exceptions WHERE id = :i')\n"
                ),
            },
            "services/gate_checks.py:2: names the finding_exceptions table",
        ),
        (
            {
                "services/gate_checks.py": "from .deep import helper\n",
                "services/deep/__init__.py": "",
                "services/deep/helper.py": "def f(row):\n    return row.active_exception_id\n",
            },
            "services/deep/helper.py: touches active_exception_id",
        ),
        (
            {
                "services/gate_checks.py": (
                    _CLEAN_ENTRY + "def _other(F):\n    return gate_exception_in_force_id(F)\n"
                ),
            },
            "services/gate_checks.py: _other calls ['gate_exception_in_force_id']",
        ),
        (
            {
                "services/gate_checks.py": (
                    "from services.elsewhere import gate_occurrence_released\n"
                    "def _upload_counts(c):\n    return gate_occurrence_released(c)\n"
                ),
            },
            "services/gate_checks.py:1: reader imported from services.elsewhere",
        ),
        (
            {
                "services/gate_checks.py": "def f():\n    from services import lazy\n",
                "services/lazy.py": "from models import FindingException\n",
            },
            "services/lazy.py:1: refers to FindingException",
        ),
        (
            {
                "services/gate_checks.py": "",
                "services/policy_gate.py": (
                    "from services.security_finding_read_service import _excepted_now\n"
                ),
            },
            "services/policy_gate.py:1: refers to _excepted_now",
        ),
    ],
)
def test_each_guard_fails_on_a_planted_violation(
    tmp_path: Path, files: dict[str, str], expected: str
) -> None:
    _plant(tmp_path, {GATE_READER_MODULE: "", **files})
    assert expected in gate_path_problems(tmp_path)


def test_the_walk_stops_at_the_read_service(tmp_path: Path) -> None:
    _plant(
        tmp_path,
        {
            "services/gate_checks.py": _CLEAN_ENTRY,
            GATE_READER_MODULE: "def f(row):\n    return row.active_exception_id\n",
        },
    )
    assert gate_path_problems(tmp_path) == []
