# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The stored priority key and the contract of migration 0123 (unit 3-06).

* Ordering by ``priority_key`` is ordering by ``(tier position, *sort_key)``
  for every tier, KEV state, severity and EPSS group, and across the whole
  EPSS score range (the coordinator's acceptance rule for the bit layout).
* The key decodes back to the tuple and refuses a value outside its field.
* The migration's frozen vocabularies and CHECKs are the model's.
* Only :mod:`services.finding_priority_store` writes the ``priority_*``
  columns, and it writes no other column but ``updated_at`` (kept).
* ``PRIORITY_STORAGE_ENABLED`` is off unless a true token is given.
"""

from __future__ import annotations

import ast
import importlib.util
import itertools
from pathlib import Path
from types import ModuleType
from typing import cast

import pytest
from sqlalchemy import CheckConstraint, Table

from models import SecurityFinding
from models.security_finding_vocab import (
    PRIORITY_REASON_CODES,
    PRIORITY_SEVERITY_ORDER,
    PRIORITY_TIER_VALUES,
)
from services.finding_priority import PriorityResult
from services.finding_priority_store import decode_priority_key, encode_priority_key
from tests.unit.test_judgment_read_sites import DYNAMIC, _WriteVisitor, backend_modules

BACKEND = Path(__file__).resolve().parents[2]
STORE = "services/finding_priority_store.py"
PRIORITY_COLUMNS = frozenset(
    {
        "priority_tier",
        "priority_key",
        "priority_reasons",
        "priority_model",
        "priority_computed_at",
    }
)

SCORES = (0, -1, -2, -499_999, -500_000, -999_999, -1_000_000)


def _result(tier: str, kev: int, severity: int, group: int, score: int) -> PriorityResult:
    return PriorityResult(tier=tier, sort_key=(kev, severity, group, score), reasons=(), model="p1")


def _all_results() -> list[PriorityResult]:
    return [
        _result(*combo)
        for combo in itertools.product(
            PRIORITY_TIER_VALUES,
            (0, 1),
            range(len(PRIORITY_SEVERITY_ORDER)),
            (0, 1, 2),
            SCORES,
        )
    ]


def test_ordering_by_the_key_is_ordering_by_the_tuple() -> None:
    results = _all_results()
    by_tuple = sorted(results, key=lambda r: r.order_key)
    by_key = sorted(results, key=encode_priority_key)
    assert [r.order_key for r in by_key] == [r.order_key for r in by_tuple]
    # Distinct tuples get distinct keys: no two findings tie on the key alone
    # unless they tie on the tuple.
    assert len({encode_priority_key(r) for r in results}) == len({r.order_key for r in results})


def test_each_field_outranks_every_field_after_it() -> None:
    """The worst value of a later field never passes the next value of an
    earlier one (a carry between fields would)."""
    worst_rest = _result("urgent", 1, len(PRIORITY_SEVERITY_ORDER) - 1, 2, 0)
    assert encode_priority_key(worst_rest) < encode_priority_key(
        _result("high", 0, 0, 0, -1_000_000)
    )
    assert encode_priority_key(_result("low", 0, 5, 2, 0)) < encode_priority_key(
        _result("low", 1, 0, 0, -1_000_000)
    )
    assert encode_priority_key(_result("low", 1, 0, 2, 0)) < encode_priority_key(
        _result("low", 1, 1, 0, -1_000_000)
    )
    assert encode_priority_key(_result("low", 1, 1, 0, 0)) < encode_priority_key(
        _result("low", 1, 1, 1, -1_000_000)
    )


def test_a_higher_epss_score_sorts_first() -> None:
    higher = encode_priority_key(_result("medium", 1, 1, 0, -900_000))
    lower = encode_priority_key(_result("medium", 1, 1, 0, -100_000))
    assert higher < lower


def test_the_key_decodes_to_the_tuple() -> None:
    for result in _all_results():
        assert decode_priority_key(encode_priority_key(result)) == result.order_key


def test_the_key_fits_in_28_bits() -> None:
    largest = max(encode_priority_key(r) for r in _all_results())
    assert 0 <= largest < 2**28


@pytest.mark.parametrize(
    "bad",
    [
        _result("low", 2, 0, 0, 0),
        _result("low", 0, 8, 0, 0),
        _result("low", 0, 0, 4, 0),
        _result("low", 0, 0, 0, 1),
        _result("low", 0, 0, 0, -1_000_001),
    ],
)
def test_a_field_out_of_range_is_refused(bad: PriorityResult) -> None:
    with pytest.raises(ValueError):
        encode_priority_key(bad)


# ---------------------------------------------------------------------------
# Migration 0123 contract (hardening rule 2)
# ---------------------------------------------------------------------------


def _migration() -> ModuleType:
    path = BACKEND / "alembic" / "versions" / "0123_security_findings_priority.py"
    spec = importlib.util.spec_from_file_location("migration_0123", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_frozen_vocabularies_are_the_models() -> None:
    m = _migration()
    assert m._TIERS == PRIORITY_TIER_VALUES
    assert m._REASONS == PRIORITY_REASON_CODES
    assert set(m._COLUMNS) == PRIORITY_COLUMNS


def test_the_migration_checks_are_the_models() -> None:
    m = _migration()
    table = cast(Table, SecurityFinding.__table__)
    model_checks = {
        c.name: str(c.sqltext)
        for c in table.constraints
        if isinstance(c, CheckConstraint)
        and c.name
        and str(c.name).startswith("ck_security_findings_priority")
    }
    assert set(model_checks) == set(m.CHECKS)
    for name, condition in m.CHECKS.items():
        assert " ".join(condition.split()) == " ".join(model_checks[name].split()), name


def test_the_index_predicate_is_the_models() -> None:
    m = _migration()
    [index] = [
        i
        for i in cast(Table, SecurityFinding.__table__).indexes
        if i.name == "ix_security_findings_open_priority"
    ]
    assert [c.name for c in index.columns] == ["project_id", "priority_key", "first_seen_at", "id"]
    where = str(index.dialect_options["postgresql"]["where"])
    assert " ".join(where.split()) == " ".join(m.INDEX_PREDICATE.split())


def test_the_model_columns_are_the_migrations() -> None:
    assert PRIORITY_COLUMNS <= set(SecurityFinding.__table__.c.keys())


# ---------------------------------------------------------------------------
# Write guard: who writes the priority columns, and what the store writes
# ---------------------------------------------------------------------------


def _writes(columns: frozenset[str]) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    for path in backend_modules():
        rel = path.relative_to(BACKEND).as_posix()
        visitor = _WriteVisitor(rel, columns)
        visitor.visit(ast.parse(path.read_text(encoding="utf-8"), filename=rel))
        for hit in visitor.hits:
            found.setdefault(rel, set()).add(hit.column)
    return found


#: Modules whose write of ``SecurityFinding`` builds its column names at run
#: time, so the scan reports them as :data:`DYNAMIC` for any column set. Each
#: is held apart from the priority columns another way.
DYNAMIC_WRITERS: dict[str, str] = {
    "services/security_check_ingest_service.py": (
        "The SARIF upsert writes SarifResult.finding_columns, which hold no priority "
        "column (test_the_sarif_finding_columns_hold_no_priority_column)."
    ),
    "services/security_finding_write_service.py": (
        "The assignment write builds its values from the changed request fields "
        "(assignee, committed day, ticket), a schema with no priority field."
    ),
    "services/sca_verdict_seed.py": (
        "The demo seed writes the verdict and ownership fields its seed data names."
    ),
}


def test_only_the_store_writes_a_priority_column() -> None:
    found = _writes(PRIORITY_COLUMNS)
    named = {module: cols - {DYNAMIC} for module, cols in found.items() if cols - {DYNAMIC}}
    assert named == {STORE: set(PRIORITY_COLUMNS)}
    dynamic = {module for module, cols in found.items() if DYNAMIC in cols}
    assert dynamic == set(DYNAMIC_WRITERS)


def test_the_sarif_finding_columns_hold_no_priority_column() -> None:
    from integrations.sarif.records import _FINDING_FIELDS

    assert (set(_FINDING_FIELDS) | {"tool_family"}) & PRIORITY_COLUMNS == set()


def test_the_store_writes_no_other_column_of_the_finding() -> None:
    """No person-owned column, no ``verdict_changed_at`` token, no state:
    the priority columns only, and ``updated_at`` set to itself so the
    model's onupdate does not move it (the integration test checks the value)."""
    others = frozenset(SecurityFinding.__table__.c.keys()) - PRIORITY_COLUMNS
    written = _writes(others).get(STORE, set())
    assert written == {"updated_at"}


def test_the_guard_scan_sees_a_write_in_the_store_shape() -> None:
    """Rule 7: the scan finds the shape the store uses, so an added column there
    would be caught."""
    source = (
        "from sqlalchemy import update\n"
        "from models import SecurityFinding as F\n"
        "def w(s):\n"
        "    s.execute(update(F).values(priority_tier=1, verdict_status='x'))\n"
    )
    visitor = _WriteVisitor("x.py", frozenset({"verdict_status"}))
    visitor.visit(ast.parse(source))
    assert [h.column for h in visitor.hits] == ["verdict_status"]


# ---------------------------------------------------------------------------
# The setting
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "on"),
    [
        (None, False),
        ("false", False),
        ("ture", False),
        ("", False),
        ("true", True),
        ("1", True),
        ("ON", True),
        (" yes ", True),
    ],
)
def test_the_setting_is_off_unless_a_true_token(
    monkeypatch: pytest.MonkeyPatch, raw: str | None, on: bool
) -> None:
    from core.config import priority_storage_enabled

    if raw is None:
        monkeypatch.delenv("PRIORITY_STORAGE_ENABLED", raising=False)
    else:
        monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", raw)
    assert priority_storage_enabled() is on


def test_nothing_is_sent_while_the_setting_is_off(monkeypatch: pytest.MonkeyPatch) -> None:
    import tasks.finding_priority as task
    from services import finding_priority_store as store

    sent: list[object] = []
    monkeypatch.setattr(task, "enqueue_recompute", lambda **kw: sent.append(kw))
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "false")
    store.request_recompute(cause="t")
    assert task.finding_priority_backfill_task() == {"enabled": False}
    assert sent == []
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true")
    store.request_recompute(project_ids=[], cause="t")
    assert sent == [
        {"project_ids": [], "check_types": None, "naming_a_vulnerability": False, "cause": "t"}
    ]


# ---------------------------------------------------------------------------
# Wiring: compose, Helm, .env.example, Celery
# ---------------------------------------------------------------------------

REPO = BACKEND.parents[1]


def test_compose_passes_it_to_every_backend_service_with_the_default() -> None:
    import yaml

    compose = yaml.safe_load((REPO / "docker-compose.yml").read_text(encoding="utf-8"))
    assert (
        compose["x-backend-env"]["PRIORITY_STORAGE_ENABLED"] == "${PRIORITY_STORAGE_ENABLED:-false}"
    )


def test_helm_passes_it_with_the_default() -> None:
    import yaml

    values = yaml.safe_load(
        (REPO / "charts" / "trustedoss" / "values.yaml").read_text(encoding="utf-8")
    )
    assert values["env"]["priorityStorage"] is False
    configmap = (REPO / "charts" / "trustedoss" / "templates" / "configmap-env.yaml").read_text(
        encoding="utf-8"
    )
    assert "  PRIORITY_STORAGE_ENABLED: {{ .Values.env.priorityStorage | quote }}\n" in configmap


def test_env_example_offers_it_off() -> None:
    lines = (REPO / ".env.example").read_text(encoding="utf-8").splitlines()
    assert "PRIORITY_STORAGE_ENABLED=false" in lines


def test_the_backfill_beat_runs_daily_after_the_feeds() -> None:
    from celery.schedules import crontab

    from tasks.celery_app import create_celery_app
    from tasks.finding_priority import BACKFILL_TASK_NAME

    app = create_celery_app()
    [entry] = [e for e in app.conf.beat_schedule.values() if e["task"] == BACKFILL_TASK_NAME]
    assert entry["schedule"] == crontab(hour=3, minute=35)
    assert entry["options"] == {"expires": 24 * 3600}
    assert "tasks.finding_priority" in app.conf.include
