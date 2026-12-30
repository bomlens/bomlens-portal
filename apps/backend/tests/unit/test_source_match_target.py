# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""One place decides that a scan is matched, and with which registration.

A target made anywhere else would send files without the switches, the consent
and the key's address having been looked at.
"""

from __future__ import annotations

import ast
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[2]


def _makes_a_target(tree: ast.AST) -> bool:
    return any(
        isinstance(node, ast.Call)
        and "MatchTarget" in (getattr(node.func, "id", ""), getattr(node.func, "attr", ""))
        for node in ast.walk(tree)
    )


def test_both_spellings_are_seen() -> None:
    assert _makes_a_target(ast.parse("MatchTarget(generation=1)"))
    assert _makes_a_target(ast.parse("source_match.MatchTarget(generation=1)"))
    assert not _makes_a_target(ast.parse("def f(target: MatchTarget): ..."))


def test_only_the_plan_makes_a_target() -> None:
    found = [
        path.relative_to(BACKEND).as_posix()
        for path in BACKEND.rglob("*.py")
        if path.relative_to(BACKEND).parts[0] not in ("tests", "alembic")
        and not path.relative_to(BACKEND).parts[0].startswith(".")
        and _makes_a_target(ast.parse(path.read_text(encoding="utf-8")))
    ]
    assert found == ["services/source_match_plan.py"]
