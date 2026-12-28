# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Who may call ``evaluate_gate`` or ``evaluate_gates`` directly (unit Q1-13c).

They count what an approved exception released. A surface that stated its
answer would say ``fail`` where the gate result says ``pass`` once
``GATE_FIELD_REFLECTS_EXCEPTIONS`` is on, so surfaces read
``services.stated_gate`` instead.
"""

from __future__ import annotations

import ast
from collections.abc import Callable
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[2]
NAMES = ("evaluate_gate", "evaluate_gates")

#: Module -> why it refers to the base verdict. Held both ways.
ALLOWED: dict[str, str] = {
    "services/policy_gate.py": "defines it",
    "services/stated_gate.py": "the one verdict every surface states",
    "services/gate_checks.py": "the SCA check replaces its critical clause by the policy's",
}
EXCLUDED_DIRS = ("tests/", "alembic/", ".venv/")


#: Reads of ``CheckResult.gate_result``, the base verdict the SCA check keeps.
READS_GATE_RESULT: dict[str, str] = {
    "services/gate_checks.py": "reads its relaxation, to list the rows the check counted",
}


def _modules_where(root: Path, matches: Callable[[ast.AST], bool]) -> set[str]:
    """By the syntax tree: a docstring or a comment naming it is no use."""
    found: set[str] = set()
    for path in root.rglob("*.py"):
        rel = path.relative_to(root).as_posix()
        if rel.startswith(EXCLUDED_DIRS):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
        if any(matches(node) for node in ast.walk(tree)):
            found.add(rel)
    return found


def modules_that_refer_to_it(root: Path = BACKEND) -> set[str]:
    return _modules_where(
        root,
        lambda node: (isinstance(node, ast.Name) and node.id in NAMES)
        or (isinstance(node, ast.Attribute) and node.attr in NAMES)
        or (isinstance(node, ast.alias) and node.name.rsplit(".", 1)[-1] in NAMES)
        or (isinstance(node, ast.AsyncFunctionDef) and node.name in NAMES),
    )


def modules_that_read_gate_result(root: Path = BACKEND) -> set[str]:
    return _modules_where(
        root, lambda node: isinstance(node, ast.Attribute) and node.attr == "gate_result"
    )


def test_only_the_listed_modules_refer_to_the_base_verdict() -> None:
    assert modules_that_refer_to_it() == set(ALLOWED), (
        "state the gate through services.stated_gate.stated_verdict, or list the "
        "module here with the reason"
    )


def test_only_the_listed_modules_read_the_checks_base_verdict() -> None:
    assert modules_that_read_gate_result() == set(READS_GATE_RESULT), (
        "state the gate through services.stated_gate.stated_verdict, or list the "
        "module here with the reason"
    )


def test_the_finder_sees_each_form_and_not_a_docstring(tmp_path: Path) -> None:
    samples = {
        "services/call.py": "from services.policy_gate import evaluate_gate as judge\n",
        "services/attr.py": "import services.policy_gate as g\n\nx = g.evaluate_gate\n",
        "services/many.py": "from services.policy_gate import evaluate_gates\n",
        "services/doc.py": '"""Mentions evaluate_gate."""\n# evaluate_gate\n',
        "services/check.py": "def f(c):\n    return c.gate_result.gate\n",
        "services/local.py": "gate_result = None\n# c.gate_result\n",
        "tests/ignored.py": "from services.policy_gate import evaluate_gate\n",
    }
    for rel, text in samples.items():
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    assert modules_that_refer_to_it(tmp_path) == {
        "services/call.py",
        "services/attr.py",
        "services/many.py",
    }
    assert modules_that_read_gate_result(tmp_path) == {"services/check.py"}
