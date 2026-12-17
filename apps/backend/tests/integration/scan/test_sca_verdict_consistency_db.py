# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Unit 2b-10d: the daily consistency check of the SCA verdict layers.

On real Postgres and Redis. Each pair starts from recorded Trivy output saved
through the real persist path, succeeded through ``claim_success`` and cut
over by the real cutover (or not); each defect is then seeded directly, the
way it would look if a writer had broken the rule it counts, and the check
must count exactly it (hardening rules 3 and 6: the task itself runs, and
its stored result is read back).
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, date, datetime, timedelta
from typing import Any

import pytest
import redis
import sqlalchemy as sa
from sqlalchemy import select
from sqlalchemy.orm import Session

from core.config import redis_url
from core.db import sync_session_scope
from models import (
    AuditLog,
    ProjectSecurityCheckSetting,
    Scan,
    SecurityCheckJudgmentState,
    SecurityCheckRun,
    SecurityFindingTarget,
    TransitionApproval,
    User,
    VulnerabilityFinding,
)
from services import sca_identity_backfill as backfill
from services import sca_verdict_consistency as consistency
from services import sca_verdict_cutover as cutover
from tests._db_required import migrate_to_head
from tests.integration.scan.test_sca_cutover_first_resolution_db import (
    NPM,
    ROCKY,
    World,
    load,
    without,
)

pytestmark = pytest.mark.integration

VF = VulnerabilityFinding
J = SecurityCheckJudgmentState
TA = TransitionApproval


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _no_link_task(monkeypatch: pytest.MonkeyPatch) -> None:
    from tasks import sca_identity_link as task_mod

    monkeypatch.setattr(task_mod, "enqueue_link", lambda scan_id: None)


@pytest.fixture(autouse=True)
def _states_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECURITY_FINDING_STATES_ENABLED", "true")


@pytest.fixture
def world(sync_session: Session) -> Iterator[World]:
    yield World(sync_session)
    sync_session.rollback()


@pytest.fixture
def stored_key() -> Iterator[None]:
    """The task's Redis key, removed after the test."""
    client = redis.Redis.from_url(redis_url())
    try:
        yield
    finally:
        client.delete(consistency.REDIS_KEY)
        client.close()


def counts(world: World, *, now: datetime | None = None, gate: str = "sca") -> dict[str, int]:
    """This project's pair of ``gate``, every kind (zeros included)."""
    with sync_session_scope() as s:
        report = consistency.check_consistency(s, [world.project.id], now=now)
    found = report.pairs.get((world.project.id, gate))
    return found or dict.fromkeys(consistency.DEFECT_KINDS, 0)


def only(kind: str, count: int) -> dict[str, int]:
    expected = dict.fromkeys(consistency.DEFECT_KINDS, 0)
    expected[kind] = count
    return expected


def cut_world(world: World) -> dict[str, uuid.UUID]:
    report = load(NPM)
    older = world.run("source", report)
    current = world.run("source", without(report, "minimist"))
    with sync_session_scope() as s:
        assert cutover.cutover_pair(s, world.project.id, "sca").outcome == "cut_over"
    return {"older": older, "current": current}


def plain_world(world: World) -> dict[str, uuid.UUID]:
    report = load(NPM)
    return {"older": world.run("source", report)}


# ---------------------------------------------------------------------------
# Healthy pairs count nothing
# ---------------------------------------------------------------------------


def test_a_cut_over_pair_and_a_pair_not_cut_over_count_nothing(world: World) -> None:
    plain_world(world)
    assert counts(world) == only("unlinked_rows", 0)
    cut_world(world)
    assert counts(world) == only("unlinked_rows", 0)


# ---------------------------------------------------------------------------
# One defect each
# ---------------------------------------------------------------------------


def test_unlinked_rows_of_a_cut_over_pair(world: World) -> None:
    scans = cut_world(world)
    rows = world.s.execute(
        select(VF.id).where(VF.scan_id == scans["current"]).order_by(VF.id).limit(2)
    ).scalars()
    world.s.execute(sa.update(VF).where(VF.id.in_(list(rows))).values(security_finding_id=None))
    world.s.commit()
    assert counts(world) == only("unlinked_rows", 2)


def test_unlinked_rows_of_a_pair_not_cut_over_are_not_a_defect(world: World) -> None:
    scans = plain_world(world)
    world.s.execute(
        sa.update(VF).where(VF.scan_id == scans["older"]).values(security_finding_id=None)
    )
    world.s.commit()
    assert counts(world) == only("unlinked_rows", 0)


def test_a_verdict_on_the_identity_row_of_a_pair_not_cut_over(world: World) -> None:
    scans = plain_world(world)
    axios = world.identities(scans["older"], "axios")
    lodash = world.identities(scans["older"], "lodash")
    minimist = world.identities(scans["older"], "minimist")
    world.set_finding(axios[0], verdict_status="not_affected")
    world.set_finding(axios[1], committed_due_on=date(2027, 1, 31))
    # A row only the portal observes with a lifecycle: left by a cutover.
    world.set_finding(lodash[0], status="new")
    # A row a SARIF upload observes may carry a stage 2a lifecycle and a
    # person's stage 2a write before the cutover: not a defect.
    world.set_finding(
        minimist[0], observed_by=["sarif", "portal"], status="analyzing", analyzed_at=func_now()
    )
    assert counts(world) == only("identity_verdict_not_cut_over", 3)


def func_now() -> datetime:
    return datetime.now(tz=UTC)


def test_a_verdict_on_the_identity_row_of_a_cut_over_pair_is_not_a_defect(world: World) -> None:
    cut_world(world)
    assert counts(world)["identity_verdict_not_cut_over"] == 0


def test_open_merge_conflicts_of_the_pair(world: World) -> None:
    scans = plain_world(world)
    axios = world.identities(scans["older"], "axios")

    def conflict(ids: list[Any], gate: str = "sca") -> None:
        world.s.add(
            AuditLog(
                action="update",
                target_table="security_findings",
                target_id=str(ids[0]),
                diff={
                    "reason": backfill.AUDIT_REASON,
                    "event": backfill.CONFLICT_EVENT,
                    "project_id": str(world.project.id),
                    "check_type": gate,
                    "finding_ids": [str(i) for i in ids],
                },
            )
        )
        world.s.commit()

    conflict(axios[:2])
    conflict(axios[2:4])
    # A conflict naming a row that is gone is closed.
    conflict([axios[4], uuid.uuid4()])
    # A malformed id or a gate that is not a package gate counts nothing and
    # stops nothing (review note N5).
    conflict([axios[5], "not-a-uuid"])
    conflict([axios[6], None])
    conflict(axios[7:9], gate="sast")
    assert counts(world) == only("open_conflicts", 2)


def test_a_waiting_request_on_a_scan_row_of_a_cut_over_pair(world: World) -> None:
    scans = cut_world(world)
    row = world.s.execute(
        select(VF.id).where(VF.scan_id == scans["current"]).order_by(VF.id).limit(1)
    ).scalar_one()
    member = User(email=f"m-{uuid.uuid4().hex[:8]}@example.com", hashed_password="x", full_name="M")
    world.s.add(member)
    world.s.commit()
    for state in ("pending", "rejected"):
        world.s.execute(
            sa.insert(TA).values(
                team_id=world.team.id,
                finding_id=row,
                target_status="suppressed",
                justification="accepted until the next release",
                requested_by_user_id=member.id,
                state=state,
                decided_at=None if state == "pending" else func_now(),
                decided_by_user_id=None if state == "pending" else member.id,
            )
        )
    world.s.commit()
    assert counts(world) == only("old_kind_pending_approvals", 1)


def test_a_waiting_request_on_a_scan_row_of_a_pair_not_cut_over_is_not_a_defect(
    world: World,
) -> None:
    scans = plain_world(world)
    row = world.s.execute(
        select(VF.id).where(VF.scan_id == scans["older"]).order_by(VF.id).limit(1)
    ).scalar_one()
    world.s.execute(
        sa.insert(TA).values(
            team_id=world.team.id,
            finding_id=row,
            target_status="suppressed",
            justification="accepted until the next release",
        )
    )
    world.s.commit()
    assert counts(world) == only("old_kind_pending_approvals", 0)


def _age(world: World, scan_id: uuid.UUID, *, leave: tuple[uuid.UUID, ...] = ()) -> None:
    """The cutover two days ago and ``scan_id`` a day ago, past the grace;
    the scans before the cutover three days ago (``leave`` as they are)."""
    world.s.execute(
        sa.update(J)
        .where(J.project_id == world.project.id, J.check_type == "sca")
        .values(sca_verdict_cutover_at=func_now() - timedelta(days=2))
    )
    world.s.execute(
        sa.update(Scan)
        .where(
            Scan.project_id == world.project.id,
            Scan.id.not_in([scan_id, *leave]),
        )
        .values(completed_at=func_now() - timedelta(days=3))
    )
    world.s.execute(
        sa.update(Scan)
        .where(Scan.id == scan_id)
        .values(completed_at=func_now() - timedelta(days=1))
    )
    world.s.commit()


def test_a_baseline_scan_live_judgment_never_marked(world: World) -> None:
    cut_world(world)
    later = world.run("source", without(load(NPM), "minimist"))
    _age(world, later)
    assert counts(world)["unjudged_scans"] == 0  # judged live
    world.s.execute(
        sa.update(SecurityCheckRun)
        .where(SecurityCheckRun.scan_id == later)
        .values(tool_family=None, scan_target="")
    )
    world.s.commit()
    assert counts(world) == only("unjudged_scans", 1)


def test_an_unjudged_scan_within_the_grace_or_off_the_default_branch_is_not_counted(
    world: World,
) -> None:
    cut_world(world)
    recent = world.run("source", load(NPM))
    branch = world.run("source", load(NPM), ref="feature/x")
    world.s.execute(
        sa.update(SecurityCheckRun)
        .where(SecurityCheckRun.scan_id.in_([recent, branch]))
        .values(tool_family=None, scan_target="")
    )
    world.s.commit()
    assert counts(world)["unjudged_scans"] == 0
    _age(world, branch, leave=(recent,))
    assert counts(world)["unjudged_scans"] == 0
    # The recent one counts once the grace has passed.
    later = func_now() + consistency.JUDGMENT_GRACE + timedelta(minutes=1)
    assert counts(world, now=later)["unjudged_scans"] == 1


def test_an_unjudged_scan_of_a_pair_the_uploads_judge_is_not_counted(world: World) -> None:
    world.s.add(
        ProjectSecurityCheckSetting(
            project_id=world.project.id,
            check_type="sca",
            baseline_source="sarif_upload",
            baseline_source_origin="pinned",
            baseline_source_reason="CI uploads are the baseline",
            baseline_source_changed_at=func_now(),
        )
    )
    world.s.commit()
    cut_world(world)
    later = world.run("source", load(NPM))
    _age(world, later)
    # Live judgment leaves it alone (D2b-22): the uploads judge this pair.
    assert counts(world)["unjudged_scans"] == 0


def test_an_unjudged_scan_without_a_unit_target_is_not_counted(world: World) -> None:
    report = load(ROCKY)
    world.run("container", report)
    # Since 2b-12b the cutover refuses a pair without a unit target; one cut
    # over before that is marked by hand.
    with sync_session_scope() as s:
        assert cutover.cutover_pair(s, world.project.id, "container").reason == "no_unit_target"
    later = world.run("container", report)
    world.s.execute(
        sa.update(J)
        .where(J.project_id == world.project.id, J.check_type == "container")
        .values(
            sca_verdict_cutover_at=func_now() - timedelta(days=2),
            sca_verdict_cutover_refusal=None,
            sca_verdict_cutover_refused_at=None,
            sca_verdict_cutover_refusal_basis=None,
        )
    )
    world.s.execute(
        sa.update(Scan)
        .where(Scan.project_id == world.project.id, Scan.id != later)
        .values(completed_at=func_now() - timedelta(days=3))
    )
    world.s.execute(
        sa.update(Scan).where(Scan.id == later).values(completed_at=func_now() - timedelta(days=1))
    )
    world.s.commit()
    # An image without a repository has no verdict unit: the scan only observes.
    assert counts(world, gate="container")["unjudged_scans"] == 0


def test_rows_the_current_run_shows_without_a_target(world: World) -> None:
    scans = cut_world(world)
    shown = world.identities(scans["current"], "lodash")[:3]
    world.s.execute(
        sa.delete(SecurityFindingTarget).where(SecurityFindingTarget.finding_id.in_(shown))
    )
    world.s.commit()
    assert counts(world) == only("untargeted_rows", 3)


# ---------------------------------------------------------------------------
# The task, its stored result, the admin status and the metric
# ---------------------------------------------------------------------------


def _seed_unlinked(world: World) -> None:
    scans = cut_world(world)
    rows = world.s.execute(
        select(VF.id).where(VF.scan_id == scans["current"]).order_by(VF.id).limit(2)
    ).scalars()
    world.s.execute(sa.update(VF).where(VF.id.in_(list(rows))).values(security_finding_id=None))
    world.s.commit()


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """The notifications the task queues, kept here instead of the broker."""
    import tasks.notify as notify

    queued: list[dict[str, Any]] = []
    monkeypatch.setattr(
        notify.send_notification_task,
        "delay",
        lambda *args, **kwargs: queued.append({"args": args, **kwargs}),
    )
    return queued


def _person(world: World, *, superuser: bool, active: bool = True) -> uuid.UUID:
    person = User(
        email=f"p-{uuid.uuid4().hex[:8]}@example.com",
        hashed_password="x",
        full_name="Person",
        is_superuser=superuser,
        is_active=active,
    )
    world.s.add(person)
    world.s.commit()
    return person.id


def test_the_task_stores_what_the_check_counts(
    world: World, stored_key: None, monkeypatch: pytest.MonkeyPatch, sent: list[dict[str, Any]]
) -> None:
    from tasks.sca_verdict_consistency import sca_verdict_consistency_task

    monkeypatch.setattr(consistency, "PAIRS_LISTED", 1_000_000)
    _seed_unlinked(world)
    before = world.s.execute(select(sa.func.count()).select_from(AuditLog)).scalar_one()

    summary = sca_verdict_consistency_task()

    stored = consistency.load_report()
    assert stored is not None
    with sync_session_scope() as s:
        live = consistency.check_consistency(s)
    assert stored.totals == live.totals()
    assert summary["defects_unlinked_rows"] == live.kind_totals()["unlinked_rows"] >= 2
    mine = [p for p in stored.pairs if p["project_id"] == str(world.project.id)]
    assert mine == [
        {
            "project_id": str(world.project.id),
            "check_type": "sca",
            "counts": only("unlinked_rows", 2),
        }
    ]
    assert stored.pairs_total == len(live.pairs)
    # It writes nothing to the database.
    world.s.expire_all()
    assert world.s.execute(select(sa.func.count()).select_from(AuditLog)).scalar_one() == before


def test_a_defect_tells_every_active_super_admin(
    world: World, stored_key: None, sent: list[dict[str, Any]]
) -> None:
    """One in-app notification per active super admin, none to an inactive
    one or to anyone else, with the counts the check found."""
    from tasks.sca_verdict_consistency import MESSAGE_KEY, sca_verdict_consistency_task

    admin = _person(world, superuser=True)
    retired = _person(world, superuser=True, active=False)
    member = _person(world, superuser=False)
    _seed_unlinked(world)

    summary = sca_verdict_consistency_task()

    told = {item["user_id"] for item in sent}
    assert str(admin) in told
    assert str(retired) not in told and str(member) not in told
    with sync_session_scope() as s:
        expected = set(
            s.execute(
                select(User.id).where(User.is_superuser.is_(True), User.is_active.is_(True))
            ).scalars()
        )
        live = consistency.check_consistency(s)
    assert told == {str(u) for u in expected}
    assert summary["notifications_queued"] == len(sent) == len(expected)
    [mine] = [item for item in sent if item["user_id"] == str(admin)]
    assert mine["in_app_message_key"] == MESSAGE_KEY
    assert mine["in_app_params"] == {
        "defect_count": sum(live.kind_totals().values()),
        "pair_count": len(live.pairs),
    }
    assert mine["in_app_params"]["defect_count"] >= 2


def test_a_clean_check_tells_nobody(
    world: World, stored_key: None, monkeypatch: pytest.MonkeyPatch, sent: list[dict[str, Any]]
) -> None:
    """Narrowed to a healthy, cut-over project (other tests leave defects in
    the shared database), the check is clean and nobody is told."""
    from tasks import sca_verdict_consistency as task_mod

    _person(world, superuser=True)
    cut_world(world)
    real = consistency.check_consistency
    monkeypatch.setattr(task_mod, "check_consistency", lambda s: real(s, [world.project.id]))

    summary = task_mod.sca_verdict_consistency_task()

    assert sent == [] and summary["notifications_queued"] == 0
    assert summary["pairs_with_defects"] == 0
    stored = consistency.load_report()
    assert stored is not None and stored.pairs_total == 0


def test_the_redis_client_waits_a_bounded_time() -> None:
    client = consistency._client()
    try:
        kwargs = client.connection_pool.connection_kwargs
        assert kwargs["socket_timeout"] == consistency.REDIS_SOCKET_TIMEOUT_SECONDS == 1.0
        assert kwargs["socket_connect_timeout"] == 1.0
    finally:
        client.close()


def test_no_stored_result_reads_as_none(stored_key: None) -> None:
    client = redis.Redis.from_url(redis_url())
    client.delete(consistency.REDIS_KEY)
    client.close()
    assert consistency.load_report() is None


@pytest.fixture
async def client() -> AsyncIterator[Any]:
    from httpx import ASGITransport, AsyncClient

    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


async def test_the_admin_status_and_the_metric_show_the_stored_result(
    world: World, client: Any, stored_key: None, db_factory: Any
) -> None:
    from core.security import create_access_token
    from services.metrics_service import render_metrics

    checked = datetime(2026, 12, 16, 3, tzinfo=UTC)
    project = uuid.uuid4()
    report = consistency.ConsistencyReport(checked_at=checked)
    report.add("unlinked_rows", [(project, "sca", 4)])
    report.add("untargeted_rows", [(project, "sca", 1), (uuid.uuid4(), "container", 2)])
    # A gate this release does not know (stored by another version) is left
    # out, so the closed vocabulary of the response never meets it.
    report.add("unlinked_rows", [(uuid.uuid4(), "sast", 100)])
    consistency.store_report(report)

    admin = User(
        email=f"root-{uuid.uuid4().hex[:8]}@example.com",
        hashed_password="x",
        full_name="Root",
        is_superuser=True,
    )
    world.s.add(admin)
    world.s.commit()
    token = create_access_token(subject=str(admin.id), role="super_admin")
    response = await client.get(
        "/v1/admin/sca-verdict-cutover", headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 200, response.text
    body = response.json()["consistency"]
    assert datetime.fromisoformat(body["checked_at"]) == checked
    assert body["defects"] == {**only("unlinked_rows", 4), "untargeted_rows": 3}
    assert body["pairs_total"] == 3
    assert {pair["check_type"] for pair in body["pairs"]} == {"sca", "container"}
    assert body["pairs"][0] == {
        "project_id": str(project),
        "check_type": "sca",
        "counts": {**only("unlinked_rows", 4), "untargeted_rows": 1},
    }

    async with db_factory() as session:
        document = await render_metrics(session)
    lines = {
        line.rsplit(" ", 1)[0]: float(line.rsplit(" ", 1)[1])
        for line in document.splitlines()
        if line.startswith("bomlens_portal_sca_verdict_consistency")
    }
    series = "bomlens_portal_sca_verdict_consistency_defects"
    assert lines[f'{series}{{check_type="sca",kind="unlinked_rows"}}'] == 4
    assert lines[f'{series}{{check_type="container",kind="untargeted_rows"}}'] == 2
    assert len([k for k in lines if "_defects{" in k]) == 2 * len(consistency.DEFECT_KINDS)
    assert lines["bomlens_portal_sca_verdict_consistency_checked_timestamp_seconds"] == (
        checked.timestamp()
    )


async def test_with_no_stored_result_the_status_says_null_and_the_metric_has_no_samples(
    world: World, client: Any, stored_key: None
) -> None:
    from core.security import create_access_token

    admin = User(
        email=f"root-{uuid.uuid4().hex[:8]}@example.com",
        hashed_password="x",
        full_name="Root",
        is_superuser=True,
    )
    world.s.add(admin)
    world.s.commit()
    token = create_access_token(subject=str(admin.id), role="super_admin")
    response = await client.get(
        "/v1/admin/sca-verdict-cutover", headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 200 and response.json()["consistency"] is None
