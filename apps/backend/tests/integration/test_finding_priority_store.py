# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Stored finding priorities on PostgreSQL (stage 3, unit 3-06).

Real tasks, services and hooks; every assertion reads committed rows through
a session that did not write them (hardening rule 6). What it pins:

* the backfill stores what model p1 says for each row, open and closed,
  from the KEV list, the catalogue's EPSS, and the last portal scan's
  reachability and fixed version; an alias ref (GHSA) is KEV and EPSS
  unknown even when the catalogue holds a KEV flag and a score for it;
* a second run writes nothing (idempotent), and no run touches a
  person-owned column, the ``If-Match`` token or ``updated_at``;
* with ``PRIORITY_STORAGE_ENABLED`` off nothing is written by a hook, a
  task or the beat;
* each trigger recomputes and commits: the SARIF ingest, the portal scan
  save, a verdict write, a stage 2a status write, a baseline source switch,
  the EPSS and KEV refreshes, the reachability analysis, scan retention;
* the recompute takes the pair's judgment lock before any row lock, and a
  wait on either ends at the workers' ``lock_timeout`` as busy;
* lifecycle: an archived project keeps its values, a project live again
  is brought up to date by the backfill, a reclaimed scan's inputs become
  unknown;
* review fixes: an inline recompute waits a bounded time on a row outside
  the pair's lock order; a real SQL failure inside it leaves the writer's
  change and audit row committed and queues the pair once, after the
  top-level commit; a released savepoint, a rollback or a close sends
  nothing; a request path recomputes only the rows it touched, and a pair
  with no stored value goes to the task; a package status write
  recomputes once, in the verdict accessor.
"""

from __future__ import annotations

import threading
import time
import uuid
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker
from sqlalchemy.orm import Session

from core.db import get_sync_session_factory, sync_session_scope
from models import (
    Component,
    ComponentVersion,
    KevCatalogEntry,
    Organization,
    Project,
    Scan,
    SecurityFinding,
    Team,
    User,
    Vulnerability,
    VulnerabilityFinding,
)
from services import finding_priority_store as store
from services import priority_debt
from services.finding_priority import PriorityInputs, compute_priority
from services.security_check_ingest_service import acquire_judgment_lock
from tests._db_required import migrate_to_head
from tests._helpers import principal_for
from tests._security_check_ingest import ingest_run, seed_upload
from tests.integration._sca_verdict_world import World
from tests.unit.integrations.sarif import _fixtures as fx

pytestmark = pytest.mark.integration

F = SecurityFinding
VF = VulnerabilityFinding
PRIORITY = ("priority_tier", "priority_key", "priority_reasons", "priority_model")
ALL_PRIORITY = (*PRIORITY, "priority_computed_at")


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """The recompute task as a trigger sends it, run at once in this process
    (the task body, committing its own transactions)."""
    import tasks.finding_priority as task

    calls: list[dict[str, Any]] = []

    def run_now(**kwargs: Any) -> None:
        calls.append(kwargs)
        task.run_recompute(**kwargs)

    monkeypatch.setattr(task, "enqueue_recompute", run_now)
    return calls


@pytest.fixture
def on(monkeypatch: pytest.MonkeyPatch, sent: list[dict[str, Any]]) -> list[dict[str, Any]]:
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true")
    return sent


# ---------------------------------------------------------------------------
# World
# ---------------------------------------------------------------------------


def _cve() -> str:
    """One that no test before this one left in the catalogue."""
    with sync_session_scope() as s:
        while True:
            cve = f"CVE-2099-{uuid.uuid4().int % 10**12:012d}"
            if s.scalar(select(Vulnerability.id).where(Vulnerability.external_id == cve)) is None:
                return cve


def _project(*, archived: bool = False) -> tuple[uuid.UUID, uuid.UUID, User]:
    suffix = uuid.uuid4().hex[:10]
    with sync_session_scope() as s:
        org = Organization(name=f"Org {suffix}", slug=f"org-{suffix}")
        s.add(org)
        s.flush()
        group = Team(organization_id=org.id, name=f"G {suffix}", slug=f"g-{suffix}")
        s.add(group)
        s.flush()
        project = Project(team_id=group.id, name=f"P {suffix}", slug=f"p-{suffix}")
        admin = User(email=f"a-{suffix}@example.com", hashed_password="x", full_name="Admin")
        s.add_all([project, admin])
        s.flush()
        from models import Membership

        s.add(Membership(user_id=admin.id, team_id=group.id, role="group_admin"))
        if archived:
            project.archived_at = datetime.now(tz=UTC)
        s.commit()
        s.expunge(admin)
        return project.id, group.id, admin


def _finding(
    project_id: uuid.UUID,
    *,
    check_type: str = "sca",
    severity: str = "high",
    ref: str | None = None,
    status: str | None = "new",
    **values: Any,
) -> uuid.UUID:
    now = datetime.now(tz=UTC)
    package = check_type in ("sca", "container")
    with sync_session_scope() as s:
        row = F(
            project_id=project_id,
            check_type=check_type,
            fingerprint=uuid.uuid4().hex * 2,
            fingerprint_version=1,
            tool_family=None if package else "semgrep",
            rule_id=ref or "rule",
            vulnerability_ref=ref,
            fingerprint_basis="package" if package else "tool",
            severity=severity,
            first_seen_at=now,
            last_seen_at=now,
            status=status,
            resolved_at=now if status == "fixed" else None,
            **values,
        )
        s.add(row)
        s.commit()
        return row.id


def _catalogue(
    external_id: str, *, score: str | None, percentile: str | None, kev: bool = False
) -> uuid.UUID:
    with sync_session_scope() as s:
        row = Vulnerability(
            external_id=external_id,
            source="nvd",
            severity="high",
            epss_score=Decimal(score) if score else None,
            epss_percentile=Decimal(percentile) if percentile else None,
            kev=kev,
        )
        s.add(row)
        s.commit()
        return row.id


def _kev(cve: str) -> None:
    with sync_session_scope() as s:
        s.add(KevCatalogEntry(cve_id=cve))
        s.commit()


def _portal_observation(
    project_id: uuid.UUID,
    finding_id: uuid.UUID,
    vulnerability_id: uuid.UUID,
    *,
    reachable: bool | None,
    fixed_version: str | None,
    created_at: datetime | None = None,
) -> uuid.UUID:
    """A succeeded portal scan with one snapshot row linked to the finding,
    and the finding's last portal observation pointed at it."""
    suffix = uuid.uuid4().hex[:10]
    with sync_session_scope() as s:
        component = Component(purl=f"pkg:golang/x/{suffix}", package_type="golang", name=suffix)
        s.add(component)
        s.flush()
        version = ComponentVersion(
            component_id=component.id, version="1.0.0", purl_with_version=f"{component.purl}@1.0.0"
        )
        scan = Scan(project_id=project_id, kind="source", status="succeeded", progress_percent=0)
        if created_at is not None:
            scan.created_at = created_at
        s.add_all([version, scan])
        s.flush()
        s.add(
            VF(
                scan_id=scan.id,
                component_version_id=version.id,
                vulnerability_id=vulnerability_id,
                security_finding_id=finding_id,
                reachable=reachable,
                fixed_version=fixed_version,
            )
        )
        s.execute(
            sa.update(F)
            .where(F.id == finding_id)
            .values(
                observed_by=["portal"],
                portal_last_seen_at=datetime.now(tz=UTC),
                portal_last_seen_scan_id=scan.id,
            )
        )
        s.commit()
        return scan.id


def _row(finding_id: uuid.UUID) -> dict[str, Any]:
    """Every column of a committed row, read by a fresh session."""
    with sync_session_scope() as s:
        row = s.execute(select(F.__table__).where(F.id == finding_id)).mappings().one()
        return dict(row)


def _stored(finding_id: uuid.UUID) -> tuple[Any, ...]:
    row = _row(finding_id)
    return tuple(row[c] for c in PRIORITY)


def _expected(**inputs: Any) -> tuple[Any, ...]:
    result = compute_priority(PriorityInputs(**inputs))
    return (result.tier, store.encode_priority_key(result), list(result.reasons), result.model)


def _backfill() -> dict[str, Any]:
    from tasks.finding_priority import finding_priority_backfill_task

    summary: dict[str, Any] = finding_priority_backfill_task()
    assert summary.get("failed", 0) == 0 and summary.get("busy", 0) == 0, summary
    return summary


def _clear(project_id: uuid.UUID) -> None:
    with sync_session_scope() as s:
        s.execute(
            sa.update(F).where(F.project_id == project_id).values(**{c: None for c in ALL_PRIORITY})
        )
        s.commit()


def _recompute(project_id: uuid.UUID, check_type: str) -> store.RecomputeSummary:
    return store.recompute_pairs([(project_id, check_type)], cause="test")


def _store_only(project_id: uuid.UUID, check_type: str, finding_id: uuid.UUID) -> None:
    """Store one row's value under the pair lock, so the pair has one."""
    with sync_session_scope() as s:
        acquire_judgment_lock(s, project_id, check_type)
        store.recompute_pair(s, project_id, check_type, finding_ids=[finding_id])
        s.commit()


def _settle(project_id: uuid.UUID, check_type: str) -> None:
    """The pair owes no computation of all its rows (unit 4-23): a writer
    that computes its own has nothing to ask the task for."""
    with sync_session_scope() as s:
        debt = priority_debt.read(s, project_id, check_type)
        priority_debt.settle(s, project_id, check_type, debt)
        s.commit()


def _rows_seen_by(run_id: uuid.UUID) -> set[uuid.UUID]:
    from models import SecurityCheckResult

    with sync_session_scope() as s:
        return set(
            s.execute(
                select(SecurityCheckResult.finding_id).where(SecurityCheckResult.run_id == run_id)
            ).scalars()
        )


# ---------------------------------------------------------------------------
# What is stored
# ---------------------------------------------------------------------------


def test_the_backfill_stores_the_model_result_for_every_row(on: list[dict[str, Any]]) -> None:
    project_id, _, _ = _project()
    listed = _cve()
    _kev(listed)
    scored = _cve()
    _catalogue(scored, score="0.50000", percentile="0.97000")
    alias = f"GHSA-{uuid.uuid4().hex[:4]}-aaaa-bbbb".upper()
    # The catalogue knows the alias and even flags it; the alias still
    # resolves to nothing (3-03), so KEV and EPSS are unknown.
    _catalogue(alias, score="0.99000", percentile="0.99000", kev=True)
    observed = _cve()
    observed_vuln = _catalogue(observed, score="0.01000", percentile="0.10000")

    kev_row = _finding(project_id, severity="low", ref=listed)
    scored_row = _finding(project_id, severity="high", ref=scored)
    alias_row = _finding(project_id, severity="critical", ref=alias)
    closed_row = _finding(project_id, severity="medium", ref=scored, status="fixed")
    portal_row = _finding(project_id, severity="critical", ref=observed)
    _portal_observation(
        project_id, portal_row, observed_vuln, reachable=False, fixed_version="1.2.3"
    )
    secret_row = _finding(project_id, check_type="secret_detection", severity="medium")
    sast_row = _finding(project_id, check_type="sast", severity="high", status=None)

    _backfill()

    assert _stored(kev_row) == _expected(check_type="sca", severity="low", kev=True)
    assert _stored(scored_row) == _expected(
        check_type="sca", severity="high", kev=False, epss_score=0.5, epss_percentile=0.97
    )
    assert _stored(alias_row) == _expected(check_type="sca", severity="critical")
    assert {"kev_unknown", "epss_unknown"} <= set(_stored(alias_row)[2])
    assert _stored(closed_row) == _expected(
        check_type="sca", severity="medium", kev=False, epss_score=0.5, epss_percentile=0.97
    )
    assert _stored(portal_row) == _expected(
        check_type="sca",
        severity="critical",
        kev=False,
        epss_score=0.01,
        epss_percentile=0.1,
        reachable=False,
        fix_available=True,
    )
    assert {"unreachable", "fix_available"} <= set(_stored(portal_row)[2])
    assert _stored(secret_row) == _expected(check_type="secret_detection", severity="medium")
    assert _stored(secret_row)[0] == "high"
    assert _stored(sast_row) == _expected(check_type="sast", severity="high")
    assert _stored(kev_row)[0] == "urgent"
    for row in (kev_row, scored_row, alias_row, closed_row, portal_row, secret_row, sast_row):
        assert _row(row)["priority_computed_at"] is not None


def test_a_second_run_writes_nothing(on: list[dict[str, Any]]) -> None:
    project_id, _, _ = _project()
    rows = [_finding(project_id, severity=s, ref=_cve()) for s in ("critical", "low", "info")]
    first = _recompute(project_id, "sca")
    assert (first.pairs, first.rows, first.changed) == (1, 3, 3)
    before = {r: _row(r) for r in rows}

    second = _recompute(project_id, "sca")

    assert (second.pairs, second.rows, second.changed) == (1, 3, 0)
    assert {r: _row(r) for r in rows} == before


def test_a_changed_input_rewrites_only_its_row(on: list[dict[str, Any]]) -> None:
    project_id, _, _ = _project()
    cve = _cve()
    _catalogue(cve, score="0.10000", percentile="0.50000")
    moving = _finding(project_id, ref=cve)
    still = _finding(project_id, ref=_cve())
    _recompute(project_id, "sca")
    still_before = _row(still)
    with sync_session_scope() as s:
        s.execute(
            sa.update(Vulnerability)
            .where(Vulnerability.external_id == cve)
            .values(epss_percentile=Decimal("0.99000"))
        )
        s.commit()

    summary = _recompute(project_id, "sca")

    assert summary.changed == 1
    assert "epss_high" in _stored(moving)[2]
    assert _row(still) == still_before


def test_person_owned_columns_the_token_and_updated_at_stay(on: list[dict[str, Any]]) -> None:
    project_id, _, admin = _project()
    finding_id = _finding(
        project_id,
        ref=_cve(),
        verdict_status="exploitable",
        analysis_state="exploitable",
        analysis_justification="seen in prod",
        analyst_user_id=admin.id,
        assignee_user_id=admin.id,
        committed_due_on=date(2027, 1, 31),
        ticket_url="https://tracker.example/T-1",
        ticket_key="T-1",
    )
    with sync_session_scope() as s:
        s.execute(
            sa.update(F)
            .where(F.id == finding_id)
            .values(
                verdict_changed_at=datetime(2026, 1, 2, tzinfo=UTC),
                updated_at=datetime(2026, 1, 3, tzinfo=UTC),
            )
        )
        s.commit()
    before = _row(finding_id)

    assert _recompute(project_id, "sca").changed == 1

    after = _row(finding_id)
    assert after["priority_tier"] is not None
    assert {k: v for k, v in after.items() if k not in ALL_PRIORITY} == {
        k: v for k, v in before.items() if k not in ALL_PRIORITY
    }
    assert after["verdict_changed_at"] == datetime(2026, 1, 2, tzinfo=UTC)
    assert after["updated_at"] == datetime(2026, 1, 3, tzinfo=UTC)


# ---------------------------------------------------------------------------
# The setting
# ---------------------------------------------------------------------------


def test_with_the_setting_off_nothing_writes(
    monkeypatch: pytest.MonkeyPatch, sent: list[dict[str, Any]], tmp_path: Any
) -> None:
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "false")
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    project_id, _, _ = _project()
    finding_id = _finding(project_id, ref=_cve())
    from tasks.finding_priority import (
        finding_priority_backfill_task,
        finding_priority_recompute_task,
    )

    assert finding_priority_backfill_task() == {"enabled": False, "skipped_reason": "disabled"}
    assert finding_priority_recompute_task(project_ids=[str(project_id)]) == {
        "enabled": False,
        "skipped_reason": "disabled",
    }
    assert _recompute(project_id, "sca").pairs == 0
    store.request_recompute(project_ids=[project_id], cause="test")
    with sync_session_scope() as s:
        acquire_judgment_lock(s, project_id, "sca")
        assert store.recompute_in_transaction(s, project_id, "sca", cause="test") is None
        assert store.recompute_pair(s, project_id, "sca").status == "disabled"
        s.commit()
    # A whole upload, through the ingest hook.
    run_id = seed_upload(project_id, (fx.FIXTURES / fx.GRYPE_CVE).read_bytes(), check_type="sca")
    assert ingest_run(run_id)["status"] == "completed"

    assert sent == []
    assert _stored(finding_id) == (None, None, None, None)
    with sync_session_scope() as s:
        assert (
            s.execute(
                select(sa.func.count()).where(
                    F.project_id == project_id, F.priority_model.is_not(None)
                )
            ).scalar_one()
            == 0
        )


# ---------------------------------------------------------------------------
# Triggers (each executed and committed)
# ---------------------------------------------------------------------------


def _all_stored(project_id: uuid.UUID, check_type: str) -> tuple[int, int]:
    with sync_session_scope() as s:
        total, stored = s.execute(
            select(sa.func.count(), sa.func.count(F.priority_model)).where(
                F.project_id == project_id, F.check_type == check_type
            )
        ).one()
        return int(total), int(stored)


def test_the_sarif_ingest_stores_its_pairs_priorities(
    on: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    project_id, _, _ = _project()
    run_id = seed_upload(project_id, (fx.FIXTURES / fx.GRYPE_CVE).read_bytes(), check_type="sca")

    assert ingest_run(run_id)["status"] == "completed"

    # The pair had no stored value: its first computation is the task's.
    assert [c["cause"] for c in on] == ["upload_ingest"]
    total, stored = _all_stored(project_id, "sca")
    assert total > 0 and stored == total

    # Stored now: the next upload recomputes the rows it saw, inline, and
    # leaves a row it did not see to the task.
    anchor = _finding(project_id, ref=_cve())  # keeps a stored value in the pair
    untouched = _finding(project_id, ref=_cve())
    _clear(project_id)
    _store_only(project_id, "sca", anchor)
    seen = _rows_seen_by(run_id)
    run_id = seed_upload(project_id, (fx.FIXTURES / fx.GRYPE_CVE).read_bytes(), check_type="sca")
    assert ingest_run(run_id)["status"] == "completed"

    assert [c["cause"] for c in on] == ["upload_ingest"]  # no second task
    assert all(_stored(f)[0] is not None for f in seen)
    assert _stored(untouched) == (None, None, None, None)


def test_the_portal_scan_save_stores_its_pairs_priorities(
    on: list[dict[str, Any]], sync_session: Session
) -> None:
    world = World(sync_session)
    world.persist(world.scan())

    total, stored = _all_stored(world.project.id, "sca")
    assert total > 0 and stored == total
    # The world's advisory ids carry a suffix, so they are aliases: unknown.
    with sync_session_scope() as s:
        reasons = (
            s.execute(select(F.priority_reasons).where(F.project_id == world.project.id))
            .scalars()
            .all()
        )
    assert all({"kev_unknown", "epss_unknown"} <= set(r) for r in reasons)


async def test_a_verdict_write_stores_the_rows_it_moved(
    on: list[dict[str, Any]], sync_session: Session, db_factory: async_sessionmaker[Any]
) -> None:
    from services import sca_verdict

    world = World(sync_session)
    snapshot = world.persist(world.scan())
    _clear(world.project.id)
    [first, *rest] = sorted(snapshot.values())
    with sync_session_scope() as s:
        moved, others = (
            s.execute(select(VF.security_finding_id).where(VF.id == first)).scalar_one(),
            set(s.execute(select(VF.security_finding_id).where(VF.id.in_(rest))).scalars()),
        )
    others.discard(moved)

    async with db_factory() as session:
        await sca_verdict.write_verdicts(
            session,
            project_id=world.project.id,
            check_type="sca",
            snapshot_ids=[first],
            change=sca_verdict.VerdictChange(target="analyzing", analyst_id=world.member.id),
        )
        await session.commit()

    assert _stored(moved)[0] is not None
    assert others and all(_stored(f) == (None, None, None, None) for f in others)


async def test_a_status_write_stores_the_rows_it_moved(
    on: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch, db_factory: async_sessionmaker[Any]
) -> None:
    from services.security_finding_write_service import transition_finding

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    project_id, group_id, admin = _project()
    moved = _finding(project_id, check_type="sast", severity="high")
    other = _finding(project_id, check_type="sast", severity="low")
    _settle(project_id, "sast")
    actor = principal_for(admin, team_ids=[group_id], role="group_admin")

    async with db_factory() as session:
        await transition_finding(
            session,
            actor,
            project_id,
            moved,
            target="analyzing",
            justification=None,
            expected_status=None,
            revocation_confirmed=False,
        )
        await session.commit()

    assert _stored(moved) == _expected(check_type="sast", severity="high")
    assert _stored(other) == (None, None, None, None)


def test_the_epss_refresh_recomputes_the_pairs_naming_a_vulnerability(
    on: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    from integrations.epss_feed import EpssEntry, EpssFeed
    from tasks import epss_catalog_refresh as task

    project_id, _, _ = _project()
    cve = _cve()
    _catalogue(cve, score="0.01000", percentile="0.10000")
    finding_id = _finding(project_id, ref=cve)
    _recompute(project_id, "sca")
    assert "epss_high" not in _stored(finding_id)[2]
    monkeypatch.setenv("EPSS_REFRESH_ENABLED", "true")
    monkeypatch.setattr(task, "_FEED_SANITY_FLOOR", 1)
    feed = EpssFeed(
        scores={cve: EpssEntry(score=Decimal("0.90000"), percentile=Decimal("0.99000"))},
        model_version="v2025.03.14",
        score_date=None,
        rows_read=1,
    )
    monkeypatch.setattr(task, "fetch_epss_scores", lambda wanted: feed)

    summary = task.refresh_epss_scores.run()

    assert summary["updated"] >= 1, summary
    assert [c["cause"] for c in on] == ["epss_refresh"]
    assert on[0]["naming_a_vulnerability"] is True
    assert "epss_high" in _stored(finding_id)[2]


def test_the_kev_refresh_recomputes_the_pairs_naming_a_vulnerability(
    on: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    from integrations.kev_feed import KevEntry
    from tasks import kev_catalog_refresh as task

    project_id, _, _ = _project()
    cve = _cve()
    finding_id = _finding(project_id, severity="low", ref=cve)
    _recompute(project_id, "sca")
    assert _stored(finding_id)[0] != "urgent"
    monkeypatch.setenv("KEV_REFRESH_ENABLED", "true")
    monkeypatch.setattr(task, "_FEED_SANITY_FLOOR", 1)
    monkeypatch.setattr(
        task,
        "fetch_kev_catalog",
        lambda: {cve: KevEntry(date_added=date(2026, 12, 1), due_date=None)},
    )

    task.refresh_kev_catalog.run()

    assert "kev_refresh" in [c["cause"] for c in on]
    assert _stored(finding_id)[0] == "urgent"
    assert "kev" in _stored(finding_id)[2]


def test_the_reachability_analysis_recomputes_the_scans_project(on: list[dict[str, Any]]) -> None:
    from tasks import scan_reachability

    project_id, _, _ = _project()
    cve = _cve()
    vuln = _catalogue(cve, score=None, percentile=None)
    finding_id = _finding(project_id, ref=cve)
    scan_id = _portal_observation(project_id, finding_id, vuln, reachable=None, fixed_version=None)
    _recompute(project_id, "sca")
    assert "reachability_unknown" in _stored(finding_id)[2]

    updated, reachable = scan_reachability._apply_verdicts(scan_uuid=scan_id, verdicts={cve: True})
    assert (updated, reachable) == (1, 1)
    scan_reachability._recompute_priorities(project_id)

    assert [c["cause"] for c in on] == ["reachability"]
    assert "reachable" in _stored(finding_id)[2]


async def test_a_baseline_source_switch_stores_the_rederived_rows(
    sent: list[dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
    db_factory: async_sessionmaker[Any],
) -> None:
    from httpx import ASGITransport, AsyncClient

    from api.v1.security_check_projects import router as projects_router
    from tests._helpers import make_scan
    from tests._security_check_upload import build_app, jwt_for

    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    import tasks.notify

    monkeypatch.setattr(tasks.notify.send_notification_task, "delay", lambda *a, **k: None)
    project_id, _, admin = _project()
    async with db_factory() as session:
        project = await session.get(Project, project_id)
        assert project is not None
        await make_scan(session, project=project, kind="source", status="succeeded")
    # Uploaded with the setting off: nothing stored yet.
    run_id = seed_upload(project_id, (fx.FIXTURES / fx.GRYPE_CVE).read_bytes(), check_type="sca")
    assert ingest_run(run_id)["status"] == "completed"
    assert _all_stored(project_id, "sca")[1] == 0

    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true")
    app = build_app()
    app.include_router(projects_router)
    async with AsyncClient(
        transport=ASGITransport(app=app, raise_app_exceptions=False), base_url="http://testserver"
    ) as client:
        response = await client.put(
            f"/v1/projects/{project_id}/security-checks/sca/baseline-source",
            json={"baseline_source": "sarif_upload", "reason": "the team triages in CI"},
            headers={"authorization": f"Bearer {jwt_for(admin)}"},
        )
    assert response.status_code == 200, response.text
    assert response.json()["switched_at"] is not None

    # The pair had no stored value: the task computed it after the commit.
    assert [c["cause"] for c in sent] == ["baseline_source"]
    total, stored = _all_stored(project_id, "sca")
    assert total > 0 and stored == total


# ---------------------------------------------------------------------------
# Locks
# ---------------------------------------------------------------------------


def _pid(session: Session) -> int:
    return int(session.execute(select(sa.func.pg_backend_pid())).scalar_one())


def test_a_busy_pair_is_left_after_the_lock_timeout(
    on: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    import services.finding_exception_expiry as expiry

    monkeypatch.setattr(expiry, "WORKER_LOCK_TIMEOUT_SECONDS", 1)
    project_id, _, _ = _project()
    finding_id = _finding(project_id, ref=_cve())
    holder = get_sync_session_factory()()
    try:
        acquire_judgment_lock(holder, project_id, "sca")
        started = time.monotonic()
        summary = _recompute(project_id, "sca")
        waited = time.monotonic() - started
    finally:
        holder.rollback()
        holder.close()

    assert (summary.busy, summary.pairs, summary.busy_pairs) == (1, 0, [(project_id, "sca")])
    assert 0.9 <= waited < 10
    assert _stored(finding_id) == (None, None, None, None)
    assert _recompute(project_id, "sca").pairs == 1
    assert _stored(finding_id)[0] is not None


def test_a_row_lock_wait_is_bounded_too(
    on: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    import services.finding_exception_expiry as expiry

    monkeypatch.setattr(expiry, "WORKER_LOCK_TIMEOUT_SECONDS", 1)
    project_id, _, _ = _project()
    finding_id = _finding(project_id, ref=_cve())
    holder = get_sync_session_factory()()
    try:
        holder.execute(select(F.id).where(F.id == finding_id).with_for_update()).all()
        summary = _recompute(project_id, "sca")
    finally:
        holder.rollback()
        holder.close()

    assert summary.busy == 1
    assert _stored(finding_id) == (None, None, None, None)


def test_the_pair_lock_comes_before_any_row_lock(on: list[dict[str, Any]]) -> None:
    """While another session holds the pair's judgment lock, the recompute
    waits on it holding no lock on ``security_findings``; it takes its row
    locks only after the pair lock is granted."""
    project_id, _, _ = _project()
    rows = [_finding(project_id, ref=_cve()) for _ in range(3)]
    holder = get_sync_session_factory()()
    result: dict[str, Any] = {}
    acquire_judgment_lock(holder, project_id, "sca")
    worker = threading.Thread(target=lambda: result.update(summary=_recompute(project_id, "sca")))
    worker.start()
    try:
        waiting_pid = None
        for _ in range(100):
            waiting_pid = holder.execute(
                sa.text(
                    "SELECT pid FROM pg_locks WHERE locktype = 'advisory' AND NOT granted "
                    "AND pid <> pg_backend_pid()"
                )
            ).scalar()
            if waiting_pid is not None:
                break
            time.sleep(0.05)
        assert waiting_pid is not None, "the recompute never waited for the pair lock"
        table_locks = (
            holder.execute(
                sa.text(
                    "SELECT mode FROM pg_locks WHERE pid = :pid AND relation = "
                    "'security_findings'::regclass"
                ),
                {"pid": waiting_pid},
            )
            .scalars()
            .all()
        )
        assert table_locks == []
    finally:
        holder.rollback()
        holder.close()
        worker.join(timeout=30)
    assert result["summary"].pairs == 1
    assert all(_stored(r)[0] is not None for r in rows)


# ---------------------------------------------------------------------------
# Lifecycle
# ---------------------------------------------------------------------------


def test_an_archived_project_keeps_its_values_until_it_is_live_again(
    on: list[dict[str, Any]],
) -> None:
    project_id, _, _ = _project()
    cve = _cve()
    _catalogue(cve, score="0.10000", percentile="0.10000")
    finding_id = _finding(project_id, ref=cve)
    _recompute(project_id, "sca")
    before = _row(finding_id)
    with sync_session_scope() as s:
        s.execute(
            sa.update(Project).where(Project.id == project_id).values(archived_at=sa.func.now())
        )
        s.execute(
            sa.update(Vulnerability)
            .where(Vulnerability.external_id == cve)
            .values(epss_percentile=Decimal("0.99000"))
        )
        s.commit()

    summary = _recompute(project_id, "sca")
    _backfill()

    assert summary.skipped == 1
    assert _row(finding_id) == before

    with sync_session_scope() as s:
        s.execute(sa.update(Project).where(Project.id == project_id).values(archived_at=None))
        s.commit()
    _backfill()

    assert "epss_high" in _stored(finding_id)[2]


def test_a_reclaimed_scan_takes_its_inputs_with_it(on: list[dict[str, Any]]) -> None:
    from tasks.scan_retention import scan_retention_task

    project_id, _, _ = _project()
    cve = _cve()
    vuln = _catalogue(cve, score=None, percentile=None)
    finding_id = _finding(project_id, ref=cve)
    scan_id = _portal_observation(
        project_id,
        finding_id,
        vuln,
        reachable=True,
        fixed_version="2.0.0",
        created_at=datetime.now(tz=UTC) - timedelta(days=400),
    )
    with sync_session_scope() as s:
        s.execute(
            sa.update(Scan)
            .where(Scan.id == scan_id)
            .values(superseded_at=datetime.now(tz=UTC) - timedelta(days=400))
        )
        # The scan that replaced it: the project's current scan is never removed.
        s.add(Scan(project_id=project_id, kind="source", status="succeeded", progress_percent=0))
        s.commit()
    _recompute(project_id, "sca")
    assert {"reachable", "fix_available"} <= set(_stored(finding_id)[2])

    assert scan_retention_task()["reclaimed_superseded"] >= 1

    assert "scan_retention" in [c["cause"] for c in on]
    reasons = set(_stored(finding_id)[2])
    assert {"reachability_unknown", "fix_unknown"} <= reasons
    assert not {"reachable", "fix_available"} & reasons
    with sync_session_scope() as s:
        assert s.get(Scan, scan_id) is None


async def test_a_deleted_scan_takes_its_inputs_with_it(
    on: list[dict[str, Any]], db_factory: async_sessionmaker[Any]
) -> None:
    from services.scan_service import delete_scan

    project_id, group_id, admin = _project()
    cve = _cve()
    vuln = _catalogue(cve, score=None, percentile=None)
    finding_id = _finding(project_id, ref=cve)
    scan_id = _portal_observation(
        project_id, finding_id, vuln, reachable=True, fixed_version="2.0.0"
    )
    _recompute(project_id, "sca")
    assert {"reachable", "fix_available"} <= set(_stored(finding_id)[2])

    async with db_factory() as session:
        actor = principal_for(admin, team_ids=[group_id], role="group_admin")
        await delete_scan(session, scan_id=scan_id, actor=actor)

    assert "scan_deleted" in [c["cause"] for c in on]
    reasons = set(_stored(finding_id)[2])
    assert {"reachability_unknown", "fix_unknown"} <= reasons
    assert not {"reachable", "fix_available"} & reasons


def test_an_empty_id_list_never_widens_to_the_pair(on: list[dict[str, Any]]) -> None:
    project_id, _, _ = _project()
    finding_id = _finding(project_id, ref=_cve())
    with sync_session_scope() as s:
        acquire_judgment_lock(s, project_id, "sca")
        assert store.recompute_pair(s, project_id, "sca", finding_ids=[]).status == "no_rows"
        s.commit()
    assert _stored(finding_id) == (None, None, None, None)


def test_the_10000_row_pair_timing(
    on: list[dict[str, Any]], capsys: pytest.CaptureFixture[str]
) -> None:
    """The figure the PR records: one pair of 10,000 findings, first run and
    a run with nothing to change, and how long the pair's lock is held."""
    project_id, _, _ = _project()
    now = datetime.now(tz=UTC)
    cves = [_cve() for _ in range(10)]
    with sync_session_scope() as s:
        s.execute(
            sa.insert(F.__table__),
            [
                {
                    "project_id": project_id,
                    "check_type": "sca",
                    "fingerprint": uuid.uuid4().hex * 2,
                    "fingerprint_version": 1,
                    "rule_id": "r",
                    "vulnerability_ref": cves[i % 10],
                    "fingerprint_basis": "package",
                    "severity": ("critical", "high", "medium", "low")[i % 4],
                    "first_seen_at": now,
                    "last_seen_at": now,
                    "status": "new",
                }
                for i in range(10_000)
            ],
        )
        s.commit()
    timings = []
    for _ in range(2):
        with sync_session_scope() as s:
            started = time.monotonic()
            acquire_judgment_lock(s, project_id, "sca")
            result = store.recompute_pair(s, project_id, "sca")
            s.commit()
            timings.append((result.changed, round((time.monotonic() - started) * 1000)))
    with capsys.disabled():
        print(f"\n10,000-row pair: first {timings[0]}, second {timings[1]} (changed, lock held ms)")
    assert timings[0][0] == 10_000 and timings[1][0] == 0


# ---------------------------------------------------------------------------
# Review fixes: bounded inline wait, savepoint fallback, after-commit dispatch
# ---------------------------------------------------------------------------


class Queued:
    """The recompute task as a trigger sends it, recorded and not run. Each
    call records what :attr:`probe` (a fresh-session read) saw at that
    moment, to tell a send after the writer's commit from one before."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.probe: Any = None

    def __call__(self, **kwargs: Any) -> None:
        self.calls.append({**kwargs, "committed": self.probe() if self.probe else None})

    @property
    def causes(self) -> list[tuple[str, Any]]:
        return [(c["cause"], c["committed"]) for c in self.calls]


@pytest.fixture
def queued(monkeypatch: pytest.MonkeyPatch) -> Queued:
    import tasks.finding_priority as task

    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true")
    recorder = Queued()
    monkeypatch.setattr(task, "enqueue_recompute", recorder)
    return recorder


def _fail_in_sql(monkeypatch: pytest.MonkeyPatch, *, gate: str | None = None) -> None:
    """Make :func:`recompute_pair` fail on a real SQL error (division by
    zero) inside its savepoint, for every gate or for ``gate`` only."""
    real = store._snapshot_facts

    def failing(session: Session, project_id: Any, check_type: str, ids: Any) -> Any:
        if gate is None or check_type == gate:
            session.execute(sa.text("SELECT 1 / 0"))
        return real(session, project_id, check_type, ids)

    monkeypatch.setattr(store, "_snapshot_facts", failing)


def _scan_rows_committed(scan_id: uuid.UUID) -> bool:
    with sync_session_scope() as s:
        return bool(s.execute(select(sa.func.count()).where(VF.scan_id == scan_id)).scalar_one())


def test_an_inline_recompute_waits_a_bounded_time_on_a_row_outside_the_save(
    queued: Queued, sync_session: Session
) -> None:
    """Review item 1: the portal save restores its own (here unbounded) wait
    after the pair lock. A pair row the save does not touch, held by a
    session that takes no pair lock, holds the inline recompute only for
    INLINE_LOCK_TIMEOUT_MS; the save commits and the pair goes to the task."""
    world = World(sync_session)
    world.persist(world.scan())
    outside = _finding(world.project.id, ref=_cve())
    _clear(world.project.id)
    holder = get_sync_session_factory()()
    holder.execute(select(F.id).where(F.id == outside).with_for_update()).all()
    second = world.scan()
    queued.probe = lambda: _scan_rows_committed(second)
    try:
        started = time.monotonic()
        rows = world.persist(second)
        elapsed = time.monotonic() - started
    finally:
        holder.rollback()
        holder.close()

    bound = store.INLINE_LOCK_TIMEOUT_MS / 1000
    assert bound <= elapsed < bound + 8, elapsed
    assert rows and _scan_rows_committed(second)
    assert queued.causes == [("portal_scan", True)]
    assert _stored(outside) == (None, None, None, None)
    _recompute(world.project.id, "sca")
    total, stored = _all_stored(world.project.id, "sca")
    assert stored == total


@pytest.mark.parametrize("fail", [False, True])
def test_the_inline_wait_is_restored_after_the_recompute(
    queued: Queued, monkeypatch: pytest.MonkeyPatch, fail: bool
) -> None:
    """The bounded wait is the recompute's only: the writer's own setting is
    back afterwards, whether the recompute stored or failed."""
    if fail:
        _fail_in_sql(monkeypatch)
    project_id, _, _ = _project()
    _finding(project_id, ref=_cve())
    with sync_session_scope() as s:
        acquire_judgment_lock(s, project_id, "sca")
        s.execute(select(sa.func.set_config("lock_timeout", "7s", True)))
        result = store.recompute_in_transaction(s, project_id, "sca", cause="test")
        setting = s.execute(select(sa.func.current_setting("lock_timeout"))).scalar_one()
        s.rollback()
    assert (result is None) is fail
    assert setting == "7s"


def test_an_ingest_whose_recompute_fails_in_sql_commits_and_queues_once(
    queued: Queued, monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    """Review item 2, the ingest: the upload and its audit row commit, the
    pair is queued once and only after the commit, nothing is stored."""
    from models import AuditLog, SecurityCheckRun

    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    project_id, _, _ = _project()
    document = (fx.FIXTURES / fx.GRYPE_CVE).read_bytes()
    first = seed_upload(project_id, document, check_type="sca")
    assert ingest_run(first)["status"] == "completed"
    anchor = _finding(project_id, ref=_cve())
    _clear(project_id)
    _store_only(project_id, "sca", anchor)
    queued.calls.clear()
    _fail_in_sql(monkeypatch)
    run_id = seed_upload(project_id, document, check_type="sca")

    def committed() -> bool:
        with sync_session_scope() as s:
            run = s.get(SecurityCheckRun, run_id)
            audit = s.execute(
                select(sa.func.count()).where(
                    AuditLog.target_table == "security_check_runs",
                    AuditLog.target_id == str(run_id),
                )
            ).scalar_one()
            return run is not None and run.processing_status == "completed" and audit > 0

    queued.probe = committed
    assert ingest_run(run_id)["status"] == "completed"

    assert committed()
    assert queued.causes == [("upload_ingest", True)]
    seen = _rows_seen_by(run_id)
    assert seen and all(_stored(f) == (None, None, None, None) for f in seen)


async def test_a_verdict_write_whose_recompute_fails_in_sql_commits_and_queues_once(
    queued: Queued,
    monkeypatch: pytest.MonkeyPatch,
    sync_session: Session,
    db_factory: async_sessionmaker[Any],
) -> None:
    """Review item 2, the async verdict write: the verdict and its audit row
    commit, the pair is queued once after the commit, nothing is stored,
    and the session's loaded objects stay readable (no MissingGreenlet)."""
    from models import AuditLog
    from services import sca_verdict

    world = World(sync_session)
    snapshot = world.persist(world.scan())
    _clear(world.project.id)
    queued.calls.clear()
    _fail_in_sql(monkeypatch)
    first = sorted(snapshot.values())[0]
    with sync_session_scope() as s:
        moved = s.execute(select(VF.security_finding_id).where(VF.id == first)).scalar_one()

    def committed() -> bool:
        with sync_session_scope() as s:
            status = s.execute(select(F.verdict_status).where(F.id == moved)).scalar_one()
            audit = s.execute(
                select(sa.func.count()).where(
                    AuditLog.target_table == F.__tablename__, AuditLog.target_id == str(moved)
                )
            ).scalar_one()
            return status == "analyzing" and audit > 0

    queued.probe = committed
    async with db_factory() as session:
        loaded = await session.get(F, moved)
        assert loaded is not None
        written = await sca_verdict.write_verdicts(
            session,
            project_id=world.project.id,
            check_type="sca",
            snapshot_ids=[first],
            change=sca_verdict.VerdictChange(target="analyzing", analyst_id=world.member.id),
        )
        # Plain attribute reads after the rolled back savepoint: an expired
        # attribute would need a lazy load, which fails here.
        assert loaded.id == moved and loaded.project_id == world.project.id
        assert [w.snapshot_id for w in written] == [first]
        assert queued.calls == []  # not before the commit
        await session.commit()

    assert committed()
    assert queued.causes == [("verdict_write", True)]
    assert _stored(moved) == (None, None, None, None)


def test_a_released_savepoint_after_a_failed_gate_sends_nothing(
    queued: Queued, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review item 3: the first gate fails, the next gate's savepoint is
    released (``after_commit`` fires for it); only the top-level commit
    sends, and sends the failed gate once."""
    _fail_in_sql(monkeypatch, gate="sast")
    project_id, _, _ = _project()
    _finding(project_id, check_type="sast")
    ok = _finding(project_id, check_type="iac")
    with sync_session_scope() as s:
        acquire_judgment_lock(s, project_id, "iac")
        assert store.recompute_in_transaction(s, project_id, "sast", cause="test") is None
        assert store.recompute_in_transaction(s, project_id, "iac", cause="test") is not None
        assert queued.calls == []
        s.commit()
    assert [(c["check_types"], c["cause"]) for c in queued.calls] == [(["sast"], "test")]
    assert _stored(ok)[0] is not None


@pytest.mark.parametrize("end", ["rollback", "close"])
def test_a_transaction_that_does_not_commit_drops_its_requests(
    queued: Queued, monkeypatch: pytest.MonkeyPatch, end: str
) -> None:
    """Review item 3: a rolled back (or closed) top-level transaction drops
    what it queued; a later commit on the same session sends nothing."""
    _fail_in_sql(monkeypatch)
    project_id, _, _ = _project()
    _finding(project_id, check_type="sast")
    factory = get_sync_session_factory()
    s = factory()
    try:
        assert store.recompute_in_transaction(s, project_id, "sast", cause="test") is None
        if end == "rollback":
            s.rollback()
        else:
            s.close()
        s.execute(select(1))
        s.commit()
    finally:
        s.close()
    assert queued.calls == []


async def test_a_package_status_write_recomputes_once_in_the_verdict_accessor(
    on: list[dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
    sync_session: Session,
    db_factory: async_sessionmaker[Any],
) -> None:
    """Review item 9: a status write of a package finding goes through the
    verdict accessor, which recomputes its rows; the status write's own
    hook skips them."""
    from services.security_finding_write_service import transition_finding

    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    world = World(sync_session)
    snapshot = world.persist(world.scan())
    with sync_session_scope() as s:
        moved = s.execute(
            select(VF.security_finding_id).where(VF.id == sorted(snapshot.values())[0])
        ).scalar_one()
    causes: list[str] = []
    real = store.recompute_in_transaction

    def spy(*args: Any, **kwargs: Any) -> Any:
        causes.append(kwargs["cause"])
        return real(*args, **kwargs)

    monkeypatch.setattr(store, "recompute_in_transaction", spy)
    actor = principal_for(world.member, team_ids=[world.group.id], role="group_admin")
    async with db_factory() as session:
        await transition_finding(
            session,
            actor,
            world.project.id,
            moved,
            target="analyzing",
            justification=None,
            expected_status=None,
            revocation_confirmed=False,
        )
        await session.commit()

    assert causes == ["verdict_write"]


def test_an_upload_past_the_inline_bound_goes_to_the_task(
    queued: Queued, monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    """Review item 4: more touched rows than INLINE_ROW_LIMIT are not
    recomputed in the upload's transaction; the pair goes to the task."""
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    project_id, _, _ = _project()
    anchor = _finding(project_id, ref=_cve())
    _store_only(project_id, "sca", anchor)
    document = (fx.FIXTURES / fx.GRYPE_CVE).read_bytes()
    run_id = seed_upload(project_id, document, check_type="sca")
    monkeypatch.setattr(store, "INLINE_ROW_LIMIT", 0)

    assert ingest_run(run_id)["status"] == "completed"

    assert [cause for cause, _ in queued.causes] == ["upload_ingest"]
    seen = _rows_seen_by(run_id)
    assert seen and all(_stored(f) == (None, None, None, None) for f in seen)


async def test_a_baseline_source_switch_on_a_stored_pair_recomputes_its_moved_rows(
    sent: list[dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Any,
    db_factory: async_sessionmaker[Any],
) -> None:
    """Review item 4: with values stored in the pair, the switch recomputes
    the rows it moved inline and sends no task."""
    from httpx import ASGITransport, AsyncClient

    from api.v1.security_check_projects import router as projects_router
    from tests._helpers import make_scan
    from tests._security_check_upload import build_app, jwt_for

    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    monkeypatch.setenv("SECURITY_CHECK_STORAGE_PATH", str(tmp_path / "security-checks"))
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")
    import tasks.notify

    monkeypatch.setattr(tasks.notify.send_notification_task, "delay", lambda *a, **k: None)
    project_id, _, admin = _project()
    async with db_factory() as session:
        project = await session.get(Project, project_id)
        assert project is not None
        await make_scan(session, project=project, kind="source", status="succeeded")
    run_id = seed_upload(project_id, (fx.FIXTURES / fx.GRYPE_CVE).read_bytes(), check_type="sca")
    assert ingest_run(run_id)["status"] == "completed"
    monkeypatch.setenv("PRIORITY_STORAGE_ENABLED", "true")
    anchor = _finding(project_id, ref=_cve())
    _store_only(project_id, "sca", anchor)
    _settle(project_id, "sca")
    seen = _rows_seen_by(run_id)
    assert seen and all(_stored(f)[0] is None for f in seen)

    app = build_app()
    app.include_router(projects_router)
    async with AsyncClient(
        transport=ASGITransport(app=app, raise_app_exceptions=False), base_url="http://testserver"
    ) as client:
        response = await client.put(
            f"/v1/projects/{project_id}/security-checks/sca/baseline-source",
            json={"baseline_source": "sarif_upload", "reason": "the team triages in CI"},
            headers={"authorization": f"Bearer {jwt_for(admin)}"},
        )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["findings_opened"] + body["findings_changed"] > 0

    assert sent == []
    stored = [f for f in seen if _stored(f)[0] is not None]
    assert len(stored) == body["findings_opened"] + body["findings_changed"]
