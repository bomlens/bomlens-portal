# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Nobody can turn source matching on yet.

The services that register the match service, turn projects on and choose a
scan's target exist without a route or a task that calls them. The change that
connects them brings the screens, the documentation and the rest of the gate,
and replaces this test.
"""

from __future__ import annotations

import ast
from pathlib import Path

import main

BACKEND = Path(__file__).resolve().parents[2]
UNCONNECTED = {"source_match_registration", "source_match_projects", "source_match_plan"}


def _imported(tree: ast.AST) -> set[str]:
    """The services a module imports, in any of the three spellings."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            names |= {node.module} | {f"{node.module}.{a.name}" for a in node.names}
    return {name.split(".")[1] for name in names if name.startswith("services.")}


def test_the_three_spellings_are_seen() -> None:
    for source in (
        "import services.source_match_plan",
        "from services import source_match_plan",
        "def f():\n    from services.source_match_plan import plan_match",
    ):
        assert _imported(ast.parse(source)) & UNCONNECTED == {"source_match_plan"}, source


def test_no_route_or_task_uses_the_switches() -> None:
    users: dict[str, set[str]] = {}
    seen = 0
    for path in BACKEND.rglob("*.py"):
        relative = path.relative_to(BACKEND)
        if relative.parts[0] in ("tests", "alembic") or relative.parts[0].startswith("."):
            continue
        seen += 1
        used = _imported(ast.parse(path.read_text(encoding="utf-8"))) & UNCONNECTED
        if used:
            users[relative.as_posix()] = used
    assert seen > 300
    assert users == {
        "services/source_match_projects.py": {"source_match_registration"},
        # Decides on a request to release evidence, which no route opens.
        "services/change_request_service.py": {"source_match_projects"},
    }


def test_no_route_is_named_after_it() -> None:
    paths = main.app.openapi()["paths"]
    assert len(paths) > 100
    assert [path for path in paths if "source-match" in path or "source_match" in path] == []
