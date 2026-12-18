# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Only the cutover writes ``sca_verdict_cutover_at`` (stage 2b).

A pair reads its SCA verdict from the scan snapshot rows until the column is
set, and from the finding layer after. Everything that branches on it (the
link of a busy cut-over pair refuses to commit, a cut-over pair's portal rows
become findings, the verdict accessor reads the identity rows) assumes the
verdict moved when the column was written, so the one writer is the cutover
of unit 2b-10a (:mod:`services.sca_verdict_cutover`), which moves the verdict
in the same transaction. The reverse sync of 2b-10d adds itself here. This
test fails when any other application code gains a write.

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


#: The modules allowed to write the column: the cutover sets it, the reverse
#: sync (2b-10d) clears it, each moving the verdict in the same transaction,
#: and a new pair with nothing on the scan rows starts finalized at its first
#: save once the installation converged (2b-16b), when there is nothing to move.
WRITERS = {
    "services/sca_verdict_cutover.py",
    "services/sca_verdict_reverse_sync.py",
    "services/sca_verdict_new_pair.py",
}


def test_only_the_cutover_writes_the_cutover_column() -> None:
    writers = {
        path.relative_to(BACKEND).as_posix()
        for path in application_modules()
        if writes_in(path.read_text(encoding="utf-8"))
    }
    assert writers == WRITERS, (
        "sca_verdict_cutover_at is written only by the cutover and the reverse sync, "
        "which move the verdict in the same transaction, and by the start of a new "
        "pair with nothing to move"
    )
