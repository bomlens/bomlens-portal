# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The stage 3 overview and operator guides against the code (unit 3-13).

The priority rule tables, the services history table and the v2 behaviour have
their own guard tests; this holds what only these two pages state.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from core import config
from services import finding_priority_store, risk_score
from tasks import finding_priority
from tasks.celery_app import celery_app
from tests.unit.test_judgment_read_sites import PR_GATE_PATH_MODULES

BACKEND = Path(__file__).resolve().parents[2]
REPO = BACKEND.parents[1]
ROOTS = (
    REPO / "docs-site" / "docs",
    REPO / "docs-site" / "i18n" / "ko" / "docusaurus-plugin-content-docs" / "current",
)
SWITCHES = {
    "PRIORITY_STORAGE_ENABLED": config.priority_storage_enabled,
    "SERVICES_ENABLED": config.services_enabled,
    "RISK_V2_ENABLED": config.risk_v2_enabled,
}


def _read(root: Path, name: str) -> str:
    return (root / name).read_text(encoding="utf-8")


@pytest.mark.parametrize("root", ROOTS, ids=["en", "ko"])
def test_the_settings_table_matches_the_code_defaults(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    text = _read(root, "admin-guide/prioritisation.md")
    rows = dict(re.findall(r"^\| `(\w+_ENABLED)` \| `env\.\w+` \| `(\w+)` \|", text, re.M))
    assert set(rows) == set(SWITCHES)
    for name, enabled in SWITCHES.items():
        monkeypatch.delenv(name, raising=False)
        assert rows[name] == str(enabled()).lower()


@pytest.mark.parametrize("root", ROOTS, ids=["en", "ko"])
def test_the_guide_states_the_task_its_schedule_and_its_bounds(root: Path) -> None:
    text = _read(root, "admin-guide/prioritisation.md")
    assert f"call {finding_priority.BACKFILL_TASK_NAME}\n" in text
    [entry] = [
        e
        for e in celery_app.conf.beat_schedule.values()
        if e["task"] == finding_priority.BACKFILL_TASK_NAME
    ]
    assert entry["schedule"].hour == {3} and entry["schedule"].minute == {35}
    assert "03:35" in text
    assert str(finding_priority.CHUNK_SECONDS) in text
    assert f"{finding_priority_store.INLINE_ROW_LIMIT:,}" in text


@pytest.mark.parametrize("root", ROOTS, ids=["en", "ko"])
def test_the_overview_names_every_reason_for_a_missing_score(root: Path) -> None:
    text = _read(root, "user-guide/prioritisation.md")
    for reason in risk_score.RISK_REASON_VALUES:
        assert f"`{reason}`" in text


def test_no_gate_module_imports_services_or_risk_v2() -> None:
    """The guides say neither changes a build gate result. The priority half
    of that promise is held by ``test_judgment_read_sites``."""
    banned = {"risk_v2", "service_catalog"}
    for module in sorted(PR_GATE_PATH_MODULES):
        tree = ast.parse((BACKEND / module).read_text(encoding="utf-8"))
        names: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                names.update((node.module or "").split("."))
                names.update(alias.name for alias in node.names)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    names.update(alias.name.split("."))
        assert not names & banned, module
