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
* ``PRIORITY_STORAGE_ENABLED`` is on unless a false token or an empty value is
  given (the default since 0.31.1).
"""

from __future__ import annotations

import ast
import importlib.util
import itertools
import uuid
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any, cast

import pytest
from sqlalchemy import CheckConstraint, Table

from models import SecurityFinding
from models.security_finding_vocab import (
    PRIORITY_REASON_CODES,
    PRIORITY_RULES,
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


def _migration_0133() -> Any:
    path = BACKEND / "alembic" / "versions" / "0133_deployment_records.py"
    spec = importlib.util.spec_from_file_location("migration_0133", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_0133_freezes_every_reason_code() -> None:
    assert _migration_0133()._REASONS == PRIORITY_REASON_CODES


def test_the_frozen_vocabularies_are_the_models() -> None:
    m = _migration()
    assert m._TIERS == PRIORITY_TIER_VALUES
    # 0123 froze model p1's codes; 0133 replaced the CHECK with every code.
    assert m._REASONS == tuple(code for code, _e, _a in PRIORITY_RULES)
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
    later = _migration_0133()
    for name, condition in m.CHECKS.items():
        if name == later.REASONS_CHECK:
            # Replaced by 0133 with model p2's codes.
            condition = later.REASONS_CONDITION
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
        (None, True),
        ("false", False),
        ("ture", False),
        ("", False),
        ("true", True),
        ("1", True),
        ("ON", True),
        (" yes ", True),
    ],
)
def test_the_setting_is_on_unless_set_to_anything_but_a_true_token(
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
        compose["x-backend-env"]["PRIORITY_STORAGE_ENABLED"] == "${PRIORITY_STORAGE_ENABLED-true}"
    )


def test_helm_passes_it_with_the_default() -> None:
    import yaml

    values = yaml.safe_load(
        (REPO / "charts" / "trustedoss" / "values.yaml").read_text(encoding="utf-8")
    )
    assert values["env"]["priorityStorage"] is True
    configmap = (REPO / "charts" / "trustedoss" / "templates" / "configmap-env.yaml").read_text(
        encoding="utf-8"
    )
    assert "  PRIORITY_STORAGE_ENABLED: {{ .Values.env.priorityStorage | quote }}\n" in configmap


def test_env_example_offers_it_on() -> None:
    lines = (REPO / ".env.example").read_text(encoding="utf-8").splitlines()
    # Commented: an active line is appended to an operator's .env by upgrade.sh
    # and never touched again, so a later default change would not reach it.
    assert "# PRIORITY_STORAGE_ENABLED=true" in lines
    assert "PRIORITY_STORAGE_ENABLED=true" not in lines


def test_the_backfill_beat_runs_daily_after_the_feeds() -> None:
    from celery.schedules import crontab

    from tasks.celery_app import create_celery_app
    from tasks.finding_priority import BACKFILL_TASK_NAME

    app = create_celery_app()
    [entry] = [e for e in app.conf.beat_schedule.values() if e["task"] == BACKFILL_TASK_NAME]
    assert entry["schedule"] == crontab(hour=3, minute=35)
    assert entry["options"] == {"expires": 24 * 3600}
    assert "tasks.finding_priority" in app.conf.include


def test_the_catch_up_beat_runs_every_five_minutes_and_does_not_pile_up() -> None:
    from datetime import timedelta

    from tasks.celery_app import create_celery_app
    from tasks.finding_priority import CATCH_UP_TASK_NAME

    app = create_celery_app()
    [entry] = [e for e in app.conf.beat_schedule.values() if e["task"] == CATCH_UP_TASK_NAME]
    assert entry["schedule"].run_every == timedelta(minutes=5)
    assert entry["options"] == {"expires": 5 * 60}


# ---------------------------------------------------------------------------
# Review fixes: the beat with the setting off, chunks, deadlock retry
# ---------------------------------------------------------------------------


def test_the_registered_beat_entry_does_no_work_while_the_setting_is_off(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Review item 5: the beat entry stays registered; the task it names,
    looked up in the app's registry and called with the entry's arguments,
    returns before it reads anything."""
    import tasks.finding_priority as task
    from tasks.celery_app import celery_app

    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "false")

    def no_read(*_a: object, **_k: object) -> None:
        raise AssertionError("read while the setting is off")

    monkeypatch.setattr(task, "pairs_to_recompute", no_read)
    monkeypatch.setattr(task, "recompute_pairs", no_read)
    monkeypatch.setattr(task, "sync_session_scope", no_read)
    entry = celery_app.conf.beat_schedule["finding-priority-backfill-daily"]
    registered = celery_app.tasks[entry["task"]]
    assert registered.run(*entry.get("args", ()), **entry.get("kwargs", {})) == {"enabled": False}


def _pairs(n: int) -> list[tuple[uuid.UUID, str]]:
    return sorted(((uuid.uuid4(), "sca") for _ in range(n)), key=lambda p: (str(p[0]), p[1]))


@pytest.fixture
def chunked(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """The task with no database: a fixed pair list, a recompute that
    records each pair, a clock that moves one second a pair, and sends
    recorded instead of queued."""
    import contextlib

    import tasks.finding_priority as task
    from services import finding_priority_store as store

    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true")
    world: dict[str, Any] = {"pairs": _pairs(5), "done": [], "sent": [], "now": [0.0]}

    @contextlib.contextmanager
    def session_scope() -> Any:
        class _S:
            def rollback(self) -> None:
                pass

        yield _S()

    monkeypatch.setattr(task, "sync_session_scope", session_scope)
    monkeypatch.setattr(task, "pairs_to_recompute", lambda _s, **_k: list(world["pairs"]))

    def recompute(session: Any, project_id: uuid.UUID, check_type: str) -> Any:
        world["done"].append((project_id, check_type))
        world["now"][0] += 1.0
        return store.PairRecompute("recomputed", rows=1, changed=0)

    @contextlib.contextmanager
    def store_scope() -> Any:
        class _S:
            def commit(self) -> None:
                pass

        yield _S()

    monkeypatch.setattr("core.db.sync_session_scope", store_scope)
    monkeypatch.setattr("services.finding_exception_expiry._worker_lock", lambda *_a, **_k: None)
    monkeypatch.setattr(store, "recompute_pair", recompute)
    # Each module's own ``time`` name, so the process clock stays real.
    clock = SimpleNamespace(monotonic=lambda: world["now"][0])
    monkeypatch.setattr(store, "time", clock)
    monkeypatch.setattr(task, "time", clock)
    monkeypatch.setattr(task, "_send", lambda name, **kw: world["sent"].append((name, kw)))
    return world


def test_a_chunk_stops_at_its_time_and_sends_the_rest_with_a_cursor(
    chunked: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review item 5: pairs past the chunk's time are not started; the run
    sends itself again after the last pair it ran, and the chain covers
    every pair once, in order, and ends."""
    import tasks.finding_priority as task

    monkeypatch.setattr(task, "chunk_seconds", lambda: 2.0)
    kwargs: dict[str, Any] = {}
    runs = 0
    while True:
        runs += 1
        result = task.finding_priority_backfill_task.run(**kwargs)
        if not chunked["sent"]:
            break
        name, kwargs = chunked["sent"].pop()
        assert name == task.BACKFILL_TASK_NAME
        assert kwargs["after"] == [str(chunked["done"][-1][0]), chunked["done"][-1][1]]
        assert runs < 10
    assert chunked["done"] == chunked["pairs"]
    assert runs == 3  # 2 + 2 + 1 pairs
    assert result["continued"] is False


def test_a_chunk_always_runs_its_first_pair(
    chunked: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A chunk whose time is already up still runs one pair, so a chain
    always moves on."""
    import tasks.finding_priority as task

    monkeypatch.setattr(task, "chunk_seconds", lambda: 0.0)
    result = task.finding_priority_recompute_task.run(cause="t")
    assert chunked["done"] == chunked["pairs"][:1]
    assert result["continued"] is True
    [(name, kwargs)] = chunked["sent"]
    assert name == task.RECOMPUTE_TASK_NAME
    assert kwargs["after"] == [str(chunked["pairs"][0][0]), "sca"]
    assert kwargs["cause"] == "t"


def test_the_chunk_time_stays_inside_a_small_soft_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    import tasks.finding_priority as task

    monkeypatch.setenv("DEFAULT_TASK_SOFT_TIME_LIMIT_SECONDS", "2400")
    assert task.chunk_seconds() == task.CHUNK_SECONDS
    monkeypatch.setenv("DEFAULT_TASK_SOFT_TIME_LIMIT_SECONDS", "30")
    assert task.chunk_seconds() == 15


def test_a_soft_time_limit_is_not_swallowed_as_a_failed_pair(
    chunked: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    from celery.exceptions import SoftTimeLimitExceeded

    from services import finding_priority_store as store

    def out_of_time(*_a: object, **_k: object) -> None:
        raise SoftTimeLimitExceeded()

    monkeypatch.setattr(store, "recompute_pair", out_of_time)
    with pytest.raises(SoftTimeLimitExceeded):
        store.recompute_pairs(chunked["pairs"], cause="t")


class _Orig:
    def __init__(self, sqlstate: str) -> None:
        self.sqlstate = sqlstate


def _db_error(sqlstate: str) -> Exception:
    from sqlalchemy.exc import DBAPIError

    return DBAPIError("DELETE", {}, _Orig(sqlstate))


@pytest.fixture
def retention_sessions(monkeypatch: pytest.MonkeyPatch) -> None:
    import contextlib

    import tasks.scan_retention as retention

    @contextlib.contextmanager
    def scope() -> Any:
        yield object()

    monkeypatch.setattr(retention, "sync_session_scope", scope)


@pytest.mark.parametrize(
    ("errors", "outcome", "calls"),
    [
        (["40P01"], 3, 2),  # one deadlock: tried once more
        (["40P01", "40P01"], "40P01", 2),  # a second one propagates
        (["55P03"], "55P03", 1),  # not a deadlock: no retry
        ([], 3, 1),
    ],
)
def test_retention_retries_a_step_once_after_a_deadlock(
    retention_sessions: None, errors: list[str], outcome: object, calls: int
) -> None:
    """Review item 8."""
    from sqlalchemy.exc import DBAPIError

    import tasks.scan_retention as retention

    left = list(errors)
    made: list[int] = []

    def step(_session: object) -> int:
        made.append(1)
        if left:
            raise _db_error(left.pop(0))
        return 3

    if isinstance(outcome, int):
        assert retention._retry_once_on_deadlock("superseded", step) == outcome
    else:
        with pytest.raises(DBAPIError) as raised:
            retention._retry_once_on_deadlock("superseded", step)
        assert raised.value.orig.sqlstate == outcome  # type: ignore[union-attr]
    assert len(made) == calls


def test_retention_runs_both_steps_through_the_retry() -> None:
    import ast as _ast

    source = (BACKEND / "tasks" / "scan_retention.py").read_text(encoding="utf-8")
    tree = _ast.parse(source)
    retried = {
        call.args[1].body.func.id  # type: ignore[attr-defined]
        for call in _ast.walk(tree)
        if isinstance(call, _ast.Call)
        and isinstance(call.func, _ast.Name)
        and call.func.id == "_retry_once_on_deadlock"
    }
    assert retried == {"_reclaim_superseded", "_reclaim_aged"}


@pytest.mark.parametrize(
    ("errors", "outcome", "calls", "rollbacks"),
    [
        (["40P01"], None, 2, 1),
        (["40P01", "40P01"], "40P01", 2, 1),
        (["55P03"], "55P03", 1, 0),
    ],
)
async def test_a_scan_delete_retries_once_after_a_deadlock(
    monkeypatch: pytest.MonkeyPatch,
    errors: list[str],
    outcome: str | None,
    calls: int,
    rollbacks: int,
) -> None:
    """Review item 8: rolled back and done again from the first read."""
    from sqlalchemy.exc import DBAPIError

    from services import scan_service

    left = list(errors)
    made: list[int] = []

    async def once(_session: object, **_kw: object) -> None:
        made.append(1)
        if left:
            raise _db_error(left.pop(0))

    class _Session:
        rolled = 0

        async def rollback(self) -> None:
            self.rolled += 1

    monkeypatch.setattr(scan_service, "_delete_scan_once", once)
    session = _Session()
    kwargs: dict[str, Any] = {"scan_id": uuid.uuid4(), "actor": object()}
    if outcome is None:
        await scan_service.delete_scan(session, **kwargs)  # type: ignore[arg-type]
    else:
        with pytest.raises(DBAPIError):
            await scan_service.delete_scan(session, **kwargs)  # type: ignore[arg-type]
    assert len(made) == calls
    assert session.rolled == rollbacks
