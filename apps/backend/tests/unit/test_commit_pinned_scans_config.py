# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``COMMIT_PINNED_SCANS_ENABLED`` and the vocabulary of unit 4-06.

The switch is off by default in the code, in compose, in the Helm chart, in
the template and in both references, and read on every call (rule #11). The
``sha_source`` values are one set in the model, the migration and both
guide pages (rule 2), and the guide states what the API does (rule 4).
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import pytest
import yaml

from core.config import commit_pinned_scans_enabled
from models.scan import COMMIT_SHA_PATTERN, SHA_SOURCE_VALUES

REPO = Path(__file__).resolve().parents[4]
BACKEND = REPO / "apps" / "backend"
KO = REPO / "docs-site" / "i18n" / "ko" / "docusaurus-plugin-content-docs" / "current"
PAGES = (
    REPO / "docs-site" / "docs" / "reference" / "commit-pinned-scans.md",
    KO / "reference" / "commit-pinned-scans.md",
)


@pytest.mark.parametrize(
    ("raw", "on"),
    [
        (None, False),
        ("", False),
        ("false", False),
        ("ture", False),
        ("true", True),
        ("1", True),
        ("YES", True),
        (" on ", True),
    ],
)
def test_only_an_explicit_yes_turns_it_on(
    monkeypatch: pytest.MonkeyPatch, raw: str | None, on: bool
) -> None:
    if raw is None:
        monkeypatch.delenv("COMMIT_PINNED_SCANS_ENABLED", raising=False)
    else:
        monkeypatch.setenv("COMMIT_PINNED_SCANS_ENABLED", raw)
    assert commit_pinned_scans_enabled() is on


def test_it_is_read_at_call_time(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("COMMIT_PINNED_SCANS_ENABLED", "true")
    assert commit_pinned_scans_enabled()
    monkeypatch.setenv("COMMIT_PINNED_SCANS_ENABLED", "false")
    assert not commit_pinned_scans_enabled()


def test_compose_passes_it_off_by_default() -> None:
    compose = yaml.safe_load((REPO / "docker-compose.yml").read_text())
    assert compose["x-backend-env"]["COMMIT_PINNED_SCANS_ENABLED"] == (
        "${COMMIT_PINNED_SCANS_ENABLED:-false}"
    )


def test_the_helm_chart_passes_it_off_by_default() -> None:
    chart = REPO / "charts" / "trustedoss"
    values = yaml.safe_load((chart / "values.yaml").read_text())
    assert values["env"]["commitPinnedScans"] is False
    configmap = (chart / "templates" / "configmap-env.yaml").read_text()
    assert "COMMIT_PINNED_SCANS_ENABLED: {{ .Values.env.commitPinnedScans | quote }}" in configmap


def test_the_template_and_both_references_document_it_off() -> None:
    template = (REPO / ".env.example").read_text()
    assert re.search(r"^# COMMIT_PINNED_SCANS_ENABLED=false$", template, re.M)
    for reference in (
        REPO / "docs-site" / "docs" / "reference" / "env-variables.md",
        KO / "reference" / "env-variables.md",
    ):
        assert re.search(
            r"^\| `COMMIT_PINNED_SCANS_ENABLED` \| `false` \|", reference.read_text(), re.M
        ), reference
    for page in PAGES:
        assert "COMMIT_PINNED_SCANS_ENABLED=true" in page.read_text(), page


def _migration_0126() -> object:
    path = BACKEND / "alembic" / "versions" / "0126_scans_commit_pinned.py"
    spec = importlib.util.spec_from_file_location("mig0126", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_follow_up_table_uses_the_same_commit_shape() -> None:
    """0127's CHECK and the model's are the scan columns' pattern, frozen."""
    from models import Base

    path = BACKEND / "alembic" / "versions" / "0127_scan_followups.py"
    spec = importlib.util.spec_from_file_location("mig0127", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module._SHA == COMMIT_SHA_PATTERN
    checks = {
        c.name: str(c.sqltext)  # type: ignore[attr-defined]
        for c in Base.metadata.tables["scan_followups"].constraints
        if c.name == "ck_scan_followups_commit_sha"
    }
    assert checks == {"ck_scan_followups_commit_sha": f"commit_sha ~ '{COMMIT_SHA_PATTERN}'"}
    tip = {
        c.name: str(c.sqltext)  # type: ignore[attr-defined]
        for c in Base.metadata.tables["scans"].constraints
        if c.name == "ck_scans_ref_tip_sha"
    }
    assert tip == {
        "ck_scans_ref_tip_sha": f"ref_tip_sha IS NULL OR ref_tip_sha ~ '{COMMIT_SHA_PATTERN}'"
    }


def test_the_migration_is_frozen_to_the_model_vocabulary() -> None:
    module = _migration_0126()
    checks = dict(module._CHECKS)  # type: ignore[attr-defined]
    assert set(re.findall(r"'([a-z_]+)'", checks["ck_scans_sha_source"])) == set(SHA_SOURCE_VALUES)
    assert module._SHA == COMMIT_SHA_PATTERN  # type: ignore[attr-defined]


@pytest.mark.parametrize("page", PAGES, ids=["en", "ko"])
def test_each_guide_lists_exactly_the_sha_sources(page: Path) -> None:
    text = page.read_text()
    row = next(line for line in text.splitlines() if line.startswith("| `sha_source`"))
    assert set(re.findall(r"`([a-z_]+)`", row)) - {"sha_source", "scanned_sha"} == set(
        SHA_SOURCE_VALUES
    )


@pytest.mark.parametrize("page", PAGES, ids=["en", "ko"])
def test_each_guide_states_the_api_contract(page: Path) -> None:
    """The statuses, fields and error prefix the guide promises, each of
    which an integration test asserts against the running API."""
    text = page.read_text()
    for promise in (
        "422",
        "409",
        "`loc`",
        '["body", "commit_sha"]',
        "`scan_already_in_progress: true`",
        "`active_scan_id`",
        "`active_scan_commit_differs: true`",
        "`fetch aborted:`",
        "`after`",
        "`pull_request.head.sha`",
        "`checkout_sha`",
        "`object_attributes.last_commit.id`",
    ):
        assert promise in text, (page, promise)


def test_the_openapi_document_shows_commit_sha_only_while_on(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The document follows the switch both ways (the cache is keyed on it)."""
    from main import app

    def _has_field() -> bool:
        schema = app.openapi()["components"]["schemas"]["ScanCreate"]
        return "commit_sha" in schema["properties"]

    monkeypatch.delenv("COMMIT_PINNED_SCANS_ENABLED", raising=False)
    assert not _has_field()
    monkeypatch.setenv("COMMIT_PINNED_SCANS_ENABLED", "true")
    assert _has_field()
    monkeypatch.setenv("COMMIT_PINNED_SCANS_ENABLED", "false")
    assert not _has_field()
