# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Only the start of a new pair writes ``sca_verdict_cutover_at`` (stage 2b).

The column says since when a pair's verdict lives on the finding layer, and
the portal's live judgment and the SLA hand-over read it. Until 0.31.0 the
cutover (2b-10a), the finalize (2b-16b) and the reverse sync (2b-10d) wrote
it while they moved the verdict; migration 0117 dropped the scan rows'
verdict columns and those writers with them (2b-17). What is left is a new
pair, which starts finalized at its first save with nothing to move
(:mod:`services.sca_verdict_new_pair`). This test fails when any other
application code gains a write.

The detector reads the syntax tree, not the text, so a read such as
``state.sca_verdict_cutover_at.is_not(None)`` is not a write, and it is shown
to find every write shape it looks for (rule 7).
"""

from __future__ import annotations

import ast
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[2]
COLUMN = "sca_verdict_cutover_at"
#: Where the column is declared, not written: the model and the migrations.
DECLARING = {BACKEND / "models" / "security_finding_state.py"}
SKIPPED_DIRS = {"tests", "alembic", ".venv", "node_modules", "__pycache__"}


def writes_in(source: str) -> list[int]:
    """Line numbers of writes to the column in one module."""
    found: list[int] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.keyword) and node.arg == COLUMN:
            found.append(node.value.lineno)
        elif isinstance(node, ast.Assign | ast.AugAssign | ast.AnnAssign):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            found.extend(
                t.lineno for t in targets if isinstance(t, ast.Attribute) and t.attr == COLUMN
            )
        elif isinstance(node, ast.Dict):
            found.extend(
                k.lineno for k in node.keys if isinstance(k, ast.Constant) and k.value == COLUMN
            )
        elif isinstance(node, ast.Call) and getattr(node.func, "id", None) == "setattr":
            if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant):
                if node.args[1].value == COLUMN:
                    found.append(node.lineno)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            text = node.value.upper()
            if COLUMN.upper() in text and ("UPDATE" in text or "INSERT" in text):
                found.append(node.lineno)
    return found


def application_modules() -> list[Path]:
    return [
        path
        for path in BACKEND.rglob("*.py")
        if not SKIPPED_DIRS & set(path.relative_to(BACKEND).parts) and path not in DECLARING
    ]


def test_the_detector_finds_every_write_shape() -> None:
    sample = """
row.sca_verdict_cutover_at = now
update(S).values(sca_verdict_cutover_at=now)
insert_rows = [{"sca_verdict_cutover_at": now}]
setattr(row, "sca_verdict_cutover_at", now)
text("UPDATE security_check_judgment_states SET sca_verdict_cutover_at = now()")
row.sca_verdict_cutover_at: datetime = now
"""
    assert sorted(writes_in(sample)) == [2, 3, 4, 5, 6, 7]
    reads = "state.sca_verdict_cutover_at.is_not(None)\nx = state.sca_verdict_cutover_at\n"
    assert writes_in(reads) == []


def test_the_scan_covers_the_application() -> None:
    names = {path.relative_to(BACKEND).as_posix() for path in application_modules()}
    assert "services/sca_identity_link.py" in names
    assert "services/security_check_baseline_source.py" in names
    assert not any(name.startswith(("tests/", "alembic/")) for name in names)


#: The modules allowed to write the column: a new pair starts finalized at
#: its first save (2b-16b, unconditional since 2b-17, when the cutover, the
#: finalize and the reverse sync went with the scan rows' verdict columns).
WRITERS = {
    "services/sca_verdict_new_pair.py",
}


def test_only_the_cutover_writes_the_cutover_column() -> None:
    writers = {
        path.relative_to(BACKEND).as_posix()
        for path in application_modules()
        if writes_in(path.read_text(encoding="utf-8"))
    }
    assert writers == WRITERS, (
        "sca_verdict_cutover_at is written only by the start of a new pair, which "
        "has nothing to move (stage 2b-17)"
    )
