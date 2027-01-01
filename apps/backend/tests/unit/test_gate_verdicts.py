# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 4-10 without a database: the status name rules (D4-9), the stored
per-gate JSON, the vocabularies and patterns against migration 0131, the
repost window setting and its wiring, and the retention beat entry.

The database side is in ``tests/integration/test_gate_verdicts.py``.
"""

from __future__ import annotations

import importlib.util
import re
import uuid
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType

import pytest
from sqlalchemy import CheckConstraint, Table

from core.config import gate_verdict_repost_window_days
from models.gate_verdict import (
    GATE_VERDICT_OVERALL_VALUES,
    GATE_VERDICT_SHA_SOURCES,
    GATE_VERDICT_TARGET_STATES,
    MAX_ASKED,
    MAX_ASKED_REFS,
    MAX_CHECKS,
    MAX_CHECKS_BYTES,
    MAX_EVIDENCE_RUN_IDS,
    MAX_EXCEPTION_IDS,
    STATUS_NAME_PATTERN,
    GateVerdict,
)
from models.scan import COMMIT_SHA_PATTERN
from services.gate_checks import CheckResult, SeverityCounts
from services.gate_verdict_service import (
    SUFFIX_LENGTHS,
    AskedEntry,
    asked_entries,
    asked_more,
    asked_of,
    check_record,
    evidence_of,
    repository_key,
    status_name_of,
    status_slug,
    validate_status_name,
)
from services.security_check_policy import ResolvedCheckPolicy

BACKEND = Path(__file__).resolve().parents[2]
REPO = BACKEND.parents[1]
MIGRATION = BACKEND / "alembic" / "versions" / "0131_gate_verdicts.py"
PID = uuid.UUID("0123abcd-0000-4000-8000-000000000000")


def _migration() -> ModuleType:
    spec = importlib.util.spec_from_file_location("mig_0131", MIGRATION)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ---------------------------------------------------------------------------
# Status name
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("slug", "expected"),
    [
        ("api", "api"),
        ("My API", "my-api"),
        ("web_app.v2", "web_app.v2"),
        ("--edge--", "edge"),
        ("a//b??c", "a-b-c"),
        ("한글", "project"),
        ("서비스-api", "api"),
        ("", "project"),
        ("._-", "project"),
    ],
)
def test_status_slug_is_ascii_and_trimmed(slug: str, expected: str) -> None:
    assert status_slug(slug) == expected


def test_status_name_has_the_prefix_and_matches_the_check() -> None:
    assert status_name_of("api") == "bomlens-portal/api"
    assert status_name_of("api", PID) == "bomlens-portal/api-0123abcd"
    assert re.match(STATUS_NAME_PATTERN, status_name_of("x", PID))


def test_status_name_is_at_most_255_characters_with_the_suffix_kept() -> None:
    name = status_name_of("a" * 400, PID)
    assert len(name) == 255
    assert name.endswith("-0123abcd")
    plain = status_name_of("b" * 400)
    assert len(plain) == 255
    # A cut that would end on a separator is trimmed back to a letter.
    cut = status_name_of("a" * 239 + "-" + "b" * 50)
    assert re.match(STATUS_NAME_PATTERN, cut)
    assert len(cut) <= 255


@pytest.mark.parametrize(
    "name",
    [
        "bomlens-portal/",
        "bomlens-portal/-api",
        "bomlens-portal/API",
        "trustedoss/api",
        "bomlens-portal/a b",
        "bomlens-portal/" + "a" * 241,
    ],
)
def test_validate_status_name_refuses(name: str) -> None:
    with pytest.raises(ValueError):
        validate_status_name(name)


def test_validate_status_name_accepts_the_longest() -> None:
    name = "bomlens-portal/" + "a" * 240
    assert validate_status_name(name) == name


@pytest.mark.parametrize(
    ("url", "key"),
    [
        ("https://github.com/Acme/API.git", "github.com/acme/api"),
        ("https://github.com/acme/api/", "github.com/acme/api"),
        ("https://user:tok@github.com:443/acme/api", "github.com/acme/api"),
        ("git@github.com:acme/api.git", "github.com/acme/api"),
        ("ssh://git@gitlab.example.com:2222/grp/sub/proj.git", "gitlab.example.com/grp/sub/proj"),
        ("https://github.com", None),
        ("", None),
        (None, None),
        ("   ", None),
    ],
)
def test_repository_key(url: str | None, key: str | None) -> None:
    assert repository_key(url) == key


# ---------------------------------------------------------------------------
# Stored JSON
# ---------------------------------------------------------------------------


def _policy(mode: str = "block") -> ResolvedCheckPolicy:
    return ResolvedCheckPolicy(
        check_type="sast",
        block_severity="high",
        enforcement_mode=mode,
        missing_run_mode="failed",
        commit_status_enforcement_mode="observe",
        commit_status_observe_reason="no_protected_key",
    )


def test_check_record_holds_every_field_json_ready() -> None:
    run = uuid.uuid4()
    check = CheckResult(
        check_type="sast",
        state="violation",
        verdict="fail",
        policy=_policy(),
        counts=SeverityCounts(high=2, low=1),
        excepted_counts=SeverityCounts(critical=1),
        blocking_count=2,
        commit_sha="a" * 40,
        sha_source="caller",
        run_ids=(run,),
        reason="runs_failed",
        blocked_by=("kev",),
        evidence_truncated=True,
    )
    record = check_record(check)
    assert record == {
        "check_type": "sast",
        "state": "violation",
        "verdict": "fail",
        "decides_overall": True,
        "counts": {"critical": 0, "high": 2, "medium": 0, "low": 1, "info": 0, "unknown": 0},
        "excepted_counts": {
            "critical": 1,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
            "unknown": 0,
        },
        "excepted_count": 1,
        "blocking_count": 2,
        "policy": {
            "block_severity": "high",
            "enforcement_mode": "block",
            "missing_run_mode": "failed",
            "commit_status_enforcement_mode": "observe",
            "commit_status_observe_reason": "no_protected_key",
        },
        "scan_id": None,
        "run_ids": [str(run)],
        "commit_sha": "a" * 40,
        "sha_source": "caller",
        "reason_codes": ["runs_failed", "evidence_truncated", "kev"],
    }


def test_check_record_of_a_warn_gate_does_not_decide_and_names_its_scan() -> None:
    scan = uuid.uuid4()
    check = CheckResult(
        check_type="sca",
        state="pass",
        verdict="pass",
        policy=_policy("warn"),
        scan_id=scan,
        reason="evidence_truncated",
        evidence_truncated=True,
    )
    record = check_record(check)
    assert record["decides_overall"] is False
    assert record["scan_id"] == str(scan)
    assert record["reason_codes"] == ["evidence_truncated"]


def test_evidence_of_takes_the_scan_and_each_run_once() -> None:
    scan, r1, r2 = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    checks = [
        CheckResult(check_type="sca", state="pass", verdict="pass", policy=_policy(), scan_id=scan),
        CheckResult(
            check_type="sast", state="pass", verdict="pass", policy=_policy(), run_ids=(r1, r2)
        ),
        CheckResult(
            check_type="iac", state="pass", verdict="pass", policy=_policy(), run_ids=(r1,)
        ),
    ]
    assert evidence_of(checks) == (scan, [r1, r2])
    assert evidence_of([]) == (None, [])


# ---------------------------------------------------------------------------
# Vocabularies and patterns, migration against model
# ---------------------------------------------------------------------------


def _model_check(name: str) -> str:
    table = GateVerdict.__table__
    assert isinstance(table, Table)
    for constraint in table.constraints:
        if isinstance(constraint, CheckConstraint) and constraint.name == name:
            return str(constraint.sqltext)
    raise AssertionError(name)


def test_the_migration_freezes_the_model_vocabularies() -> None:
    migration = _migration()
    assert migration._VOCAB_CHECKS == {
        "ck_gate_verdicts_overall": GATE_VERDICT_OVERALL_VALUES,
        "ck_gate_verdicts_target_state": GATE_VERDICT_TARGET_STATES,
        "ck_gate_verdicts_sha_source": GATE_VERDICT_SHA_SOURCES,
    }
    assert migration._COMMIT_SHA_PATTERN == COMMIT_SHA_PATTERN
    assert migration._STATUS_NAME_PATTERN == STATUS_NAME_PATTERN


def test_the_migration_freezes_the_model_size_bounds() -> None:
    migration = _migration()
    assert migration._MAX_CHECKS == MAX_CHECKS == 32
    assert migration._MAX_CHECKS_BYTES == MAX_CHECKS_BYTES == 262144
    assert migration._MAX_RUN_IDS == MAX_EVIDENCE_RUN_IDS == 500
    assert migration._MAX_EXCEPTION_IDS == MAX_EXCEPTION_IDS == 1000
    assert str(MAX_CHECKS) in _model_check("ck_gate_verdicts_checks_size")
    assert str(MAX_CHECKS_BYTES) in _model_check("ck_gate_verdicts_checks_size")
    assert str(MAX_EVIDENCE_RUN_IDS) in _model_check("ck_gate_verdicts_evidence_run_ids")
    assert str(MAX_EXCEPTION_IDS) in _model_check("ck_gate_verdicts_exception_ids")


@pytest.mark.parametrize("length", SUFFIX_LENGTHS)
def test_each_suffix_length_is_a_valid_name_of_its_length(length: int) -> None:
    name = status_name_of("api", PID, length)
    assert name == f"bomlens-portal/api-{PID.hex[:length]}"
    assert validate_status_name(name) == name
    assert len(status_name_of("x" * 300, PID, length)) == 255


def test_suffix_lengths_grow_and_start_at_eight() -> None:
    assert SUFFIX_LENGTHS[0] == 8
    assert list(SUFFIX_LENGTHS) == sorted(set(SUFFIX_LENGTHS))
    assert SUFFIX_LENGTHS[-1] == 32


@pytest.mark.parametrize(
    ("name", "values"),
    [
        ("ck_gate_verdicts_overall", GATE_VERDICT_OVERALL_VALUES),
        ("ck_gate_verdicts_target_state", GATE_VERDICT_TARGET_STATES),
        ("ck_gate_verdicts_sha_source", GATE_VERDICT_SHA_SOURCES),
    ],
)
def test_the_model_checks_list_each_value(name: str, values: tuple[str, ...]) -> None:
    sql = _model_check(name)
    assert set(re.findall(r"'([a-z_]+)'", sql)) == set(values)


def test_overall_follows_the_gate_checks_vocabulary() -> None:
    from typing import get_args

    from services.gate_checks import Overall

    assert set(get_args(Overall)) == set(GATE_VERDICT_OVERALL_VALUES)


def test_sha_source_covers_scans_and_the_caller() -> None:
    from models.scan import SHA_SOURCE_VALUES
    from services.gate_checks import SHA_SOURCE_CALLER

    assert set(GATE_VERDICT_SHA_SOURCES) == {*SHA_SOURCE_VALUES, SHA_SOURCE_CALLER}


# ---------------------------------------------------------------------------
# GATE_VERDICT_REPOST_WINDOW_DAYS
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [(None, 30), ("", 30), ("7", 7), ("0", 1), ("-3", 1), ("junk", 30), ("99999", 3650)],
)
def test_repost_window_days(
    raw: str | None, expected: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    if raw is None:
        monkeypatch.delenv("GATE_VERDICT_REPOST_WINDOW_DAYS", raising=False)
    else:
        monkeypatch.setenv("GATE_VERDICT_REPOST_WINDOW_DAYS", raw)
    assert gate_verdict_repost_window_days() == expected


@pytest.mark.parametrize(
    ("path", "needle"),
    [
        (
            "docker-compose.yml",
            "GATE_VERDICT_REPOST_WINDOW_DAYS: ${GATE_VERDICT_REPOST_WINDOW_DAYS:-30}",
        ),
        (
            "docker-compose.dev.yml",
            "GATE_VERDICT_REPOST_WINDOW_DAYS: ${GATE_VERDICT_REPOST_WINDOW_DAYS:-30}",
        ),
        (".env.example", "# GATE_VERDICT_REPOST_WINDOW_DAYS=30"),
        ("charts/trustedoss/values.yaml", "gateVerdictRepostWindowDays: 30"),
        (
            "charts/trustedoss/templates/configmap-env.yaml",
            "GATE_VERDICT_REPOST_WINDOW_DAYS: "
            "{{ .Values.env.gateVerdictRepostWindowDays | quote }}",
        ),
        ("charts/trustedoss/README.md", "`env.gateVerdictRepostWindowDays` | `30`"),
        (
            "docs-site/docs/reference/env-variables.md",
            "| `GATE_VERDICT_REPOST_WINDOW_DAYS` | `30` |",
        ),
        (
            "docs-site/i18n/ko/docusaurus-plugin-content-docs/current/reference/env-variables.md",
            "| `GATE_VERDICT_REPOST_WINDOW_DAYS` | `30` |",
        ),
        ("docs-site/docs/installation/helm.md", "`env.gateVerdictRepostWindowDays` | `30`"),
        (
            "docs-site/i18n/ko/docusaurus-plugin-content-docs/current/installation/helm.md",
            "`env.gateVerdictRepostWindowDays` | `30`",
        ),
        ("docs-site/docs/admin-guide/data-retention.md", "## Gate verdicts {#gate-verdicts}"),
        (
            "docs-site/i18n/ko/docusaurus-plugin-content-docs/current/admin-guide/data-retention.md",
            "## 게이트 판정 {#gate-verdicts}",
        ),
    ],
)
def test_the_setting_is_wired_and_documented(path: str, needle: str) -> None:
    assert needle in (REPO / path).read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# The retention beat
# ---------------------------------------------------------------------------


def test_the_retention_beat_is_daily_on_its_own_lane() -> None:
    from tasks.celery_app import _TASK_INCLUDES, celery_app

    assert "tasks.gate_verdict_retention" in _TASK_INCLUDES
    schedule = celery_app.conf.beat_schedule
    entry = schedule["gate-verdict-retention-daily"]
    assert entry["task"] == "trustedoss.gate_verdict_retention"
    assert entry["schedule"].hour == {4}
    assert entry["schedule"].minute == {20}
    slots = [
        (frozenset(e["schedule"].hour), frozenset(e["schedule"].minute))
        for key, e in schedule.items()
        if key != "gate-verdict-retention-daily" and hasattr(e["schedule"], "hour")
    ]
    assert (frozenset({4}), frozenset({20})) not in slots


def test_the_retention_task_skips_when_the_audit_retention_is_zero(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tasks import gate_verdict_retention as task

    monkeypatch.setenv("AUDIT_LOG_RETENTION_DAYS", "0")

    def boom(*_a: object, **_k: object) -> int:
        raise AssertionError("pruned with retention 0")

    monkeypatch.setattr(task, "prune_old_verdicts", boom)
    assert task.gate_verdict_retention_task.run() == {
        "status": "skipped",
        "skipped_reason": "disabled",
        "deleted": 0,
        "retention_days": 0,
    }


def test_checks_size_counts_the_text_postgres_writes() -> None:
    from services.gate_verdict_service import checks_size

    # jsonb text: ", " between items and ": " after keys, UTF-8 bytes.
    assert checks_size([{"a": 1, "b": [1, 2]}]) == len('[{"a": 1, "b": [1, 2]}]')
    assert checks_size([{"n": "판정"}]) == len('[{"n": "판정"}]'.encode())
    assert checks_size([]) == 2


# ---------------------------------------------------------------------------
# The refs a commit was asked for
# ---------------------------------------------------------------------------


def test_the_migration_freezes_how_many_refs_are_kept() -> None:
    text = (MIGRATION.parent / "0163_gate_verdict_asked_refs.py").read_text()
    assert f"_MAX_ASKED = {MAX_ASKED}\n" in text
    assert str(MAX_ASKED) in _model_check("ck_gate_verdicts_asked_refs")
    assert MAX_ASKED == MAX_ASKED_REFS + 1


def test_a_verdict_says_when_there_were_more_refs() -> None:
    one, none = {"ref": "r", "scan_id": None}, {"ref": None, "scan_id": None}
    assert not asked_more(GateVerdict(asked_refs=None))
    assert not asked_more(GateVerdict(asked_refs=[one, none]))
    assert asked_more(GateVerdict(asked_refs=[one, {**none, "more": True}]))


def test_a_verdict_without_a_list_was_asked_for_as_its_own_ref() -> None:
    scan = uuid.uuid4()
    checks = [{"check_type": "sast"}, {"check_type": "sca", "scan_id": str(scan)}]
    assert asked_of(GateVerdict(ref="r", checks=checks)) == [("r", scan)]
    assert asked_of(GateVerdict(ref=None, checks=[])) == [(None, None)]
    listed = [{"ref": "r", "scan_id": str(scan)}, {"ref": None, "scan_id": None}]
    assert asked_of(GateVerdict(asked_refs=listed)) == [("r", scan), (None, None)]


def test_what_a_verdict_says_of_each_ref() -> None:
    scan = uuid.uuid4()
    # Before the status of each was stored, and after.
    old = {"ref": "r", "scan_id": str(scan)}
    new = {**old, "ref": None, "state": "failure", "once": True}
    assert asked_entries(GateVerdict(asked_refs=[old, new])) == [
        AskedEntry("r", scan, None, kept=True),
        AskedEntry(None, scan, "failure", kept=False),
    ]
    assert asked_entries(GateVerdict(ref="r", checks=[], target_state="pending")) == [
        AskedEntry("r", None, "pending")
    ]
    # When it was not stored when a ref asked, it was not after the verdict.
    at, before = datetime(2027, 1, 2, tzinfo=UTC), datetime(2027, 1, 1, tzinfo=UTC)
    waiting = [{"ref": "w", "asked_at": before.isoformat()}]
    listed = [old, {**new, "asked_at": before.isoformat(), "waiting": waiting}]
    [one, other] = asked_entries(GateVerdict(asked_refs=listed, created_at=at))
    assert (one.asked_at, other.asked_at) == (at, before)
    assert [(name.ref, name.kept, name.asked_at) for name in other.waiting] == [
        ("w", False, before)
    ]
