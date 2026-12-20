# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Only the BomLens engine result path may ask for the excluded-scope exemption.

``persist_sbom_components(engine_result=True)`` marks a scan so the build gate
can leave its excluded Go modules out. An uploaded SBOM, BomLens-made or not,
must never get that mark, so the argument is pinned at every call site.
"""

from __future__ import annotations

import ast
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[2]
SKIPPED = {"tests", "alembic", "__pycache__", ".venv"}


def _calls() -> list[tuple[str, str | None]]:
    """``(file, engine_result argument)`` of every call of the persist step."""
    found: list[tuple[str, str | None]] = []
    for path in sorted(BACKEND.rglob("*.py")):
        relative = path.relative_to(BACKEND)
        if SKIPPED & set(relative.parts):
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
            if name != "persist_sbom_components":
                continue
            argument = next((k.value for k in node.keywords if k.arg == "engine_result"), None)
            # A ``**kwargs`` splat could carry it unseen.
            assert all(k.arg is not None for k in node.keywords), relative
            found.append((relative.as_posix(), None if argument is None else ast.unparse(argument)))
    return found


def test_only_the_engine_result_path_asks_for_the_mark() -> None:
    assert _calls() == [
        ("tasks/bomlens_result.py", "True"),
        ("tasks/ingest_sbom.py", None),
        ("tasks/scan_source.py", None),
    ]


def test_the_default_is_no_mark() -> None:
    import inspect

    from tasks.scan_source import persist_sbom_components

    assert inspect.signature(persist_sbom_components).parameters["engine_result"].default is False
