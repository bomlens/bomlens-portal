# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 5-01a without a database: the vocabularies of migration 0141 against
the model (rule 2), the two settings, and the pure parts of
:mod:`services.finding_episodes`."""

from __future__ import annotations

import importlib.util
import re
import uuid
from datetime import UTC, date, datetime
from pathlib import Path
from types import ModuleType

import pytest
import yaml

from core.config import finding_history_enabled, finding_history_retention_days
from models.security_check_vocab import CHECK_TYPE_VALUES
from models.security_finding_episode import EPISODE_CHECKS, SecurityFindingEpisode
from models.security_finding_vocab import (
    EPISODE_CLOSE_KINDS,
    EPISODE_OPEN_CAUSES,
    RESOLUTION_CONTEXT_VALUES,
)
from services import finding_episodes as episodes

MIGRATION = (
    Path(__file__).resolve().parents[2] / "alembic/versions/0141_security_finding_episodes.py"
)


def _migration() -> ModuleType:
    spec = importlib.util.spec_from_file_location("migration_0141", MIGRATION)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_migration_freezes_the_model_vocabularies() -> None:
    m = _migration()
    assert set(m._CHECK_TYPES) == set(CHECK_TYPE_VALUES)
    assert m._OPEN_CAUSES == EPISODE_OPEN_CAUSES
    assert m._CLOSE_KINDS == EPISODE_CLOSE_KINDS
    assert m._RESOLUTION_CONTEXTS == RESOLUTION_CONTEXT_VALUES
    assert (m.revision, m.down_revision) == ("0141", "0140")


def _normalized(sql: str) -> str:
    return " ".join(sql.replace("(", " ( ").replace(")", " ) ").replace(",", " , ").split())


def test_the_migration_checks_are_the_model_checks() -> None:
    m = _migration()
    assert set(m.CHECKS) == set(EPISODE_CHECKS)
    for name, condition in EPISODE_CHECKS.items():
        if name.endswith("_check_type"):
            continue  # same set, possibly another order (above)
        assert _normalized(m.CHECKS[name]) == _normalized(condition), name


def test_no_column_has_a_foreign_key() -> None:
    assert [c.name for c in SecurityFindingEpisode.__table__.columns if c.foreign_keys] == []


@pytest.mark.parametrize(
    ("raw", "expected"),
    [(None, True), ("", False), ("false", False), ("no", False), ("true", True), ("ON", True)],
)
def test_the_switch(monkeypatch: pytest.MonkeyPatch, raw: str | None, expected: bool) -> None:
    if raw is None:
        monkeypatch.delenv("FINDING_HISTORY_ENABLED", raising=False)
    else:
        monkeypatch.setenv("FINDING_HISTORY_ENABLED", raw)
    assert finding_history_enabled() is expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [(None, 1095), ("400", 400), ("399", 1095), ("0", 1095), ("2000", 2000), ("x", 1095)],
)
def test_the_retention(monkeypatch: pytest.MonkeyPatch, raw: str | None, expected: int) -> None:
    if raw is None:
        monkeypatch.delenv("FINDING_HISTORY_RETENTION_DAYS", raising=False)
    else:
        monkeypatch.setenv("FINDING_HISTORY_RETENTION_DAYS", raw)
    assert finding_history_retention_days() == expected


def test_with_the_switch_off_the_record_sends_no_statement(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The record returns before touching the session; a session that fails
    on any use proves it (rule 7: the same call with the switch on does use
    it)."""

    class Refusing:
        def execute(self, *_: object, **__: object) -> object:
            raise AssertionError("a statement was sent")

    event = episodes.EpisodeEvent(
        finding_id=uuid.uuid4(), was_open=True, source="scan", at=datetime.now(tz=UTC)
    )
    monkeypatch.setenv("FINDING_HISTORY_ENABLED", "false")
    assert episodes.record_episodes(Refusing(), [event]).closed == 0  # type: ignore[arg-type]
    monkeypatch.setenv("FINDING_HISTORY_ENABLED", "true")
    with pytest.raises(AssertionError, match="a statement was sent"):
        episodes.record_episodes(Refusing(), [event])  # type: ignore[arg-type]


def test_with_the_switch_off_the_seeding_sends_no_statement(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The service checks the switch itself, not only the task that calls it
    (rule 8: each layer on its own)."""

    class Refusing:
        def execute(self, *_: object, **__: object) -> object:
            raise AssertionError("a statement was sent")

    monkeypatch.setenv("FINDING_HISTORY_ENABLED", "false")
    assert episodes.seed_open_findings(Refusing()).seeded == 0  # type: ignore[arg-type]
    monkeypatch.setenv("FINDING_HISTORY_ENABLED", "true")
    with pytest.raises(AssertionError, match="a statement was sent"):
        episodes.seed_open_findings(Refusing())  # type: ignore[arg-type]


def test_the_close_kinds_time_to_remediate_counts() -> None:
    """D5-5 and the 5-01a review: only a fix counts; a person's other close,
    a switch's close and a close the record did not see are left out. Only a
    person's or a switch's close is taken back by a reopening."""
    from models.security_finding_vocab import (
        EPISODE_MTTR_CLOSE_KINDS,
        EPISODE_REVERSIBLE_CLOSE_KINDS,
    )

    assert EPISODE_MTTR_CLOSE_KINDS == ("fixed_by_scan", "fixed_by_person")
    assert set(EPISODE_REVERSIBLE_CLOSE_KINDS) == {
        "fixed_by_person",
        "closed_by_person",
        "closed_by_config",
    }
    assert set(EPISODE_MTTR_CLOSE_KINDS) | set(EPISODE_REVERSIBLE_CLOSE_KINDS) | {
        "closed_unrecorded"
    } == set(EPISODE_CLOSE_KINDS)


def test_an_event_names_a_cause_its_source_may_give() -> None:
    at = datetime.now(tz=UTC)
    with pytest.raises(ValueError, match="cannot open"):
        episodes.EpisodeEvent(uuid.uuid4(), False, "scan", at, cause="seeded")
    with pytest.raises(ValueError, match="reversal"):
        episodes.EpisodeEvent(uuid.uuid4(), False, "person", at, cause="recurred")
    with pytest.raises(ValueError, match="baseline source switch"):
        episodes.EpisodeEvent(uuid.uuid4(), False, "person", at, by_config=True)
    episodes.EpisodeEvent(uuid.uuid4(), False, "scan", at, cause="recurred")
    episodes.EpisodeEvent(uuid.uuid4(), True, "scan", at, by_config=True)


def _after(**values: object) -> episodes._After:
    base: dict[str, object] = {
        "id": uuid.uuid4(),
        "project_id": uuid.uuid4(),
        "group_id": uuid.uuid4(),
        "check_type": "sast",
        "status": "new",
        "resolved_at": None,
        "resolution_context": None,
        "severity": "high",
        "sla_started_at": None,
        "first_detected_at": None,
        "reopened_count": 0,
        "sla_paused_days": 0,
        "sla_paused_on": None,
        "sla_paused_until": None,
    }
    base.update(values)
    return episodes._After(**base)  # type: ignore[arg-type]


def test_paused_days_count_the_running_pause_up_to_its_last_day() -> None:
    row = _after(
        sla_paused_days=3, sla_paused_on=date(2026, 12, 1), sla_paused_until=date(2026, 12, 5)
    )
    assert episodes.paused_days_through(row, date(2026, 12, 1)) == 3
    assert episodes.paused_days_through(row, date(2026, 12, 4)) == 6
    # Never past the exception's last day.
    assert episodes.paused_days_through(row, date(2026, 12, 20)) == 3 + 5
    # A day before the pause began adds nothing.
    assert episodes.paused_days_through(row, date(2026, 11, 20)) == 3
    assert episodes.paused_days_through(_after(sla_paused_days=2), date(2026, 12, 4)) == 2


def test_where_the_time_starts() -> None:
    started = datetime(2026, 12, 1, tzinfo=UTC)
    detected = datetime(2026, 11, 1, tzinfo=UTC)
    assert episodes.measure_start(_after(check_type="sca", first_detected_at=detected)) is None
    assert episodes.measure_start(_after(check_type="container", sla_started_at=started)) == started
    assert episodes.measure_start(_after(check_type="sast", first_detected_at=detected)) == detected
    assert (
        episodes.measure_start(
            _after(
                check_type="secret_detection", sla_started_at=started, first_detected_at=detected
            )
        )
        == started
    )


# ---------------------------------------------------------------------------
# The switch and the retention on every surface that sets them (rule 4)
# ---------------------------------------------------------------------------

REPO = Path(__file__).resolve().parents[4]
KO = REPO / "docs-site" / "i18n" / "ko" / "docusaurus-plugin-content-docs" / "current"
SURFACES = (
    ("FINDING_HISTORY_ENABLED", "findingHistory", "true", True),
    ("FINDING_HISTORY_RETENTION_DAYS", "findingHistoryRetentionDays", "1095", 1095),
)


@pytest.mark.parametrize("compose", ["docker-compose.yml", "docker-compose.dev.yml"])
@pytest.mark.parametrize(("name", "key", "default", "value"), SURFACES)
def test_both_compose_files_pass_the_default(
    compose: str, name: str, key: str, default: str, value: object
) -> None:
    loaded = yaml.safe_load((REPO / compose).read_text())
    # A switch uses `-`, so an empty value in .env reaches the backend and
    # reads as off; a number keeps `:-`, so an empty value takes its default.
    operator = "-" if name.endswith("_ENABLED") else ":-"
    assert loaded["x-backend-env"][name] == f"${{{name}{operator}{default}}}"


@pytest.mark.parametrize(("name", "key", "default", "value"), SURFACES)
def test_the_chart_template_and_references_carry_the_default(
    name: str, key: str, default: str, value: object
) -> None:
    chart = REPO / "charts" / "trustedoss"
    assert yaml.safe_load((chart / "values.yaml").read_text())["env"][key] == value
    configmap = (chart / "templates" / "configmap-env.yaml").read_text()
    assert f"{name}: {{{{ .Values.env.{key} | quote }}}}" in configmap
    row = f"| `env.{key}` | `{default}` |"
    for page in (
        chart / "README.md",
        REPO / "docs-site" / "docs" / "installation" / "helm.md",
        KO / "installation" / "helm.md",
    ):
        assert row in page.read_text(), page
    assert re.search(rf"^# {name}={default}$", (REPO / ".env.example").read_text(), re.M)
    for reference in (
        REPO / "docs-site" / "docs" / "reference" / "env-variables.md",
        KO / "reference" / "env-variables.md",
    ):
        assert re.search(rf"^\| `{name}` \| `{default}` \|", reference.read_text(), re.M)


def test_the_guide_states_the_minimum_and_the_beat_times() -> None:
    from tasks.celery_app import _build_beat_schedule

    schedule = _build_beat_schedule()
    retention = schedule["finding-episode-retention-daily"]
    seed = schedule["finding-episode-seed-hourly"]
    assert retention["task"] == "trustedoss.finding_episode_retention"
    assert seed["task"] == "trustedoss.finding_episode_seed"
    assert (retention["schedule"].hour, retention["schedule"].minute) == ({4}, {35})  # type: ignore[attr-defined]
    assert seed["schedule"].minute == {50}  # type: ignore[attr-defined]
    for page, words in (
        (REPO / "docs-site/docs/admin-guide/finding-history.md", ("04:35 UTC", "minute 50", "400")),
        (KO / "admin-guide/finding-history.md", ("04:35 UTC", "매시 50분", "400")),
    ):
        text = page.read_text()
        for word in words:
            assert word in text, (page, word)
