# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The build gate of a scan judged on what an earlier source match found,
through the real save, success and API steps.

The scans are those of ``tests/_source_match_world``; the match of a scan is
given to the save step, so no service is asked.
"""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import Text, cast, delete, select, update
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from core.security import create_access_token
from models import (
    ComponentVersion,
    GroupLicenseException,
    License,
    LicensePolicy,
    Organization,
    Project,
    Scan,
    Team,
)
from models.auth import AuditLog
from models.source_match import SourceMatchEvidence, SourceMatchResult
from models.source_match_registration import SourceMatchProject, SourceMatchRegistration
from services.sca_identity_link import link_scan_findings
from services.source_match import (
    AlsoDeclared,
    LeftOut,
    MatchedComponent,
    SourceMatchOutcome,
    _note_copy,
)
from services.source_match_access import SourceMatchConflict
from services.source_match_projects import project_view, release_evidence
from services.source_match_switch import follow_switch
from tasks._scan_pipeline import mark_succeeded
from tests._db_required import migrate_to_head
from tests._helpers import make_membership, make_user, principal_for
from tests._source_match_settings import one_registration  # noqa: F401 - a fixture
from tests._source_match_world import LODASH, MatchWorld, remove_worlds, unverified, verified
from tests.integration._sca_verdict_world import StatementCounter

pytestmark = [pytest.mark.integration, pytest.mark.usefixtures("one_registration")]

GPL = "GPL-2.0-only"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[MatchWorld]:
    monkeypatch.setenv("LICENSE_FETCH_ENABLED", "false")
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    with sync_session_scope() as session:
        world = MatchWorld(session, tmp_path, "main")
        register_service(session)
        switch(world, on=True)
        yield world
        session.rollback()
    remove_worlds()


def register_service(session: Session) -> None:
    session.add(
        SourceMatchRegistration(
            generation=1,
            url="https://match.example.com",
            host="match.example.com",
            agreed_at=datetime.now(UTC),
        )
    )
    session.commit()


def switch(world: MatchWorld, *, on: bool) -> None:
    with sync_session_scope() as session:
        row = session.scalars(
            select(SourceMatchProject).where(SourceMatchProject.project_id == world.project_id)
        ).one_or_none() or SourceMatchProject(project_id=world.project_id, generation=1)
        row.state = "enabled" if on else "excluded"
        row.confirmed_branch = "main"
        session.add(row)
        session.flush()
        for statement in follow_switch(world.project_id):
            session.execute(statement)
        session.commit()


class Api:
    """The API as a person of the project's group sees it."""

    def __init__(self, client: AsyncClient, project_id: uuid.UUID, team_id: uuid.UUID) -> None:
        self.http, self.project_id, self.team_id = client, project_id, team_id
        self.users: dict[str, Any] = {}

    def headers(self, role: str = "developer") -> dict[str, str]:
        token = create_access_token(subject=str(self.users[role].id), role=None)
        return {"Authorization": f"Bearer {token}"}

    async def gate(self, scan_id: uuid.UUID | None = None) -> dict[str, Any]:
        response = await self.http.get(
            f"/v1/projects/{self.project_id}/gate-result",
            headers=self.headers(),
            params={"scan_id": str(scan_id), "view": "snapshot"} if scan_id else {},
        )
        assert response.status_code == 200, response.text
        body: dict[str, Any] = response.json()
        assert "match.example.com" not in response.text
        return body

    async def policy(self, **values: Any) -> None:
        response = await self.http.put(
            f"/v1/license-policies/teams/{self.team_id}",
            headers=self.headers("group_admin"),
            json=values,
        )
        assert response.status_code in (200, 201), response.text


@pytest.fixture
async def api(world: MatchWorld) -> AsyncIterator[Api]:
    from core.db import _ensure_state
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    with sync_session_scope() as session:
        team_id = session.scalars(
            select(Project.group_id).where(Project.id == world.project_id)
        ).one()
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        api = Api(client, world.project_id, team_id)
        async with _ensure_state(app)() as session:
            team = await session.get(Team, team_id)
            assert team is not None
            organization = await session.get(Organization, team.organization_id)
            assert organization is not None
            organization.policy_change_approval = "off"
            for role in ("developer", "group_admin"):
                api.users[role] = await make_user(session)
                await make_membership(session, user=api.users[role], team=team, role=role)
        yield api


def clean() -> SourceMatchOutcome:
    """A confirmed match that found nothing."""
    return verified()


def found(*licenses: str, purl: str = LODASH) -> SourceMatchOutcome:
    return SourceMatchOutcome(
        status="verified",
        generation=1,
        host="match.example.com",
        components=(
            MatchedComponent(purl=purl, name="lodash", version="4.17.21", licenses=licenses),
        ),
        review_count=0,
    )


# ---------------------------------------------------------------------------
# Every state a scan can be judged in
# ---------------------------------------------------------------------------


async def test_a_project_that_never_matched_answers_as_before(world: MatchWorld, api: Api) -> None:
    switch(world, on=False)
    world.scan(None)
    body = await api.gate()
    assert (body["gate"], body["reason"]) == ("pass", None)
    assert "source_match" not in body and "matched_eol_count" not in body


async def test_without_evidence_the_scan_passes_and_says_so(world: MatchWorld, api: Api) -> None:
    world.scan(unverified())
    body = await api.gate()
    assert body["gate"] == "pass"
    assert body["reason"] == "the source match of this scan could not be confirmed"
    assert body["source_match"] == {
        "state": "unconfirmed",
        "reason": "service_unavailable",
        "evidence_ref": None,
        "evidence_scan_id": None,
        "evidence_scan_created_at": None,
        "blocking_count": 0,
        "blocking": [],
        "how_to_resolve": None,
    }


async def test_evidence_that_blocks_nothing_passes_and_says_so(world: MatchWorld, api: Api) -> None:
    first = world.scan(found("MIT"))
    world.scan(unverified(), hour=1)
    body = await api.gate()
    assert (body["gate"], body["source_match"]["blocking_count"]) == ("pass", 0)
    assert body["source_match"]["evidence_scan_id"] == str(first)
    assert "could not be confirmed" in body["reason"]


async def test_evidence_that_blocks_is_named_through_every_outage(
    world: MatchWorld, api: Api
) -> None:
    first = world.scan(verified(LODASH))
    for hour in (1, 2):
        scan = world.scan(unverified(), hour=hour)
        body = await api.gate()
        assert (body["gate"], body["scan_id"]) == ("fail", str(scan))
        # The scan itself does not have it.
        assert body["forbidden_license_count"] == 0
        assert "1 library of the last confirmed match still blocks" in body["reason"]
        match = body["source_match"]
        assert (match["state"], match["blocking_count"]) == ("unconfirmed", 1)
        (library,) = match["blocking"]
        assert (library["purl"], library["name"]) == (LODASH, "lodash")
        assert library["forbidden_licenses"] == [GPL]
        assert library["scan_id"] == match["evidence_scan_id"] == str(first)
        assert library["scan_created_at"] is not None and library["hidden_by"] is None
        assert "Scan again" in match["how_to_resolve"]
    # The service is back and the library is gone.
    world.scan(clean(), hour=3)
    body = await api.gate()
    assert (body["gate"], "source_match" in body) == ("pass", False)


async def test_a_new_branch_during_an_outage_is_judged_on_the_default_one(
    world: MatchWorld, api: Api
) -> None:
    world.scan(verified(LODASH))
    branch = world.scan(unverified(), "feature/x", hour=1)
    body = await api.gate(branch)
    assert (body["gate"], body["source_match"]["evidence_ref"]) == ("fail", "main")


async def test_a_container_scan_has_no_source_match(world: MatchWorld, api: Api) -> None:
    world.scan(verified(LODASH))
    judged = world.result(world.scan(unverified(), hour=1))
    assert judged is not None and judged.evidence is not None
    for hour, kind in ((2, "source"), (3, "container"), (4, "sbom")):
        scan = world.start_scan("main", hour=hour)
        with sync_session_scope() as session:
            session.add(
                SourceMatchResult(
                    scan_id=scan,
                    status=judged.status,
                    reason=judged.reason,
                    generation=1,
                    host=judged.host,
                    evidence=judged.evidence,
                )
            )
            session.execute(
                update(Scan).where(Scan.id == scan).values(kind=kind, status="succeeded")
            )
            session.commit()
        assert ("source_match" in await api.gate(scan)) is (kind == "source")


async def test_off_and_released(world: MatchWorld, api: Api) -> None:
    world.scan(verified(LODASH))
    scan = world.scan(unverified(), hour=1)
    switch(world, on=False)
    body = await api.gate()
    assert (body["gate"], body["source_match"]["state"]) == ("fail", "release_pending")
    assert "source matching is off" in body["reason"]
    assert "release the evidence" in body["source_match"]["how_to_resolve"]
    await _release(world, api)
    body = await api.gate(scan)
    assert (body["gate"], body["reason"]) == ("pass", None)
    assert "source_match" not in body


async def _release(world: MatchWorld, api: Api) -> dict[str, Any]:
    from core.db import _ensure_state
    from main import app

    async with _ensure_state(app)() as session:
        actor = principal_for(
            api.users["group_admin"],
            team_ids=[api.team_id],
            team_roles={api.team_id: "group_admin"},
        )
        done = await release_evidence(session, actor, world.project_id, justification="checked")
    assert done.change_request is None and world.evidence_rows() == {}
    with sync_session_scope() as session:
        row = session.scalars(
            select(AuditLog)
            .where(
                AuditLog.action == "source_match.evidence_released",
                AuditLog.target_id == str(world.project_id),
            )
            .order_by(AuditLog.created_at.desc())
            .limit(1)
        ).one()
        assert row.diff is not None
        return dict(row.diff)


async def _only_the_pull_request_has_it(
    world: MatchWorld, outcome: SourceMatchOutcome | None = None
) -> uuid.UUID:
    """The default branch is clean again, after a branch was given a copy of what
    it had."""
    world.scan(verified(LODASH))
    branch = world.scan(outcome or unverified(), "feature/x", hour=1)
    world.scan(clean(), hour=2)
    return branch


@pytest.mark.parametrize("gone", ["emptied", "cleaned up", "cleaned up after a confirmed match"])
async def test_a_copy_without_its_evidence_is_released_too(
    world: MatchWorld, api: Api, monkeypatch: pytest.MonkeyPatch, gone: str
) -> None:
    from services import gate_verdict_triggers

    confirmed = gone == "cleaned up after a confirmed match"
    branch = await _only_the_pull_request_has_it(world, hidden() if confirmed else None)
    if gone != "emptied":
        with sync_session_scope() as session:
            session.execute(
                delete(SourceMatchEvidence).where(
                    SourceMatchEvidence.project_id == world.project_id
                )
            )
            session.commit()
    switch(world, on=False)
    assert world.evidence_rows() == {}
    body = await api.gate(branch)
    assert (body["gate"], body["source_match"]["state"]) == ("fail", "release_pending")

    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")
    sent: list[dict[str, Any]] = []
    monkeypatch.setattr(gate_verdict_triggers, "_send", sent.append)
    said = await _release(world, api)
    assert [(s["project_ids"], s["cause"]) for s in sent] == [
        ([str(world.project_id)], "source_match_release")
    ]
    assert (said["component_count"], said["blocking_count"], said["scans_with_a_copy"]) == (1, 1, 1)
    assert said["components"][0]["purl"] == LODASH
    body = await api.gate(branch)
    assert (body["gate"], "source_match" in body) == ("pass", False)
    with pytest.raises(SourceMatchConflict) as refused:
        await _release(world, api)
    assert refused.value.reason == "no_evidence"


@pytest.mark.parametrize("evidence_left", [True, False])
async def test_a_second_administrator_sees_what_only_a_scan_still_has(
    world: MatchWorld, api: Api, evidence_left: bool
) -> None:
    from core.db import _ensure_state
    from main import app
    from models import Team
    from services import change_request_service as crs

    old = await _only_the_pull_request_has_it(world)
    purls = {LODASH}
    if evidence_left:
        purls.add("pkg:github/acme/now@1.0")
        world.scan(verified("pkg:github/acme/now@1.0"), hour=3)
    switch(world, on=False)
    with sync_session_scope() as session:
        team_row = select(Team.organization_id).where(Team.id == api.team_id).scalar_subquery()
        session.execute(
            update(Organization)
            .where(Organization.id == team_row)
            .values(policy_change_approval="all")
        )
        session.commit()
    async with _ensure_state(app)() as session:
        team = await session.get(Team, api.team_id)
        second = await make_user(session)
        await make_membership(session, user=second, team=team, role="group_admin")
        roles = {"team_ids": [api.team_id], "team_roles": {api.team_id: "group_admin"}}
        boss = principal_for(api.users["group_admin"], **roles)
        view = await project_view(session, boss, world.project_id)
        assert view.scans_with_a_copy == 1
        asked = await release_evidence(session, boss, world.project_id, justification="x")
        assert asked.change_request is not None
        said = asked.change_request.payload
        assert (said["component_count"], said["blocking_count"]) == (len(purls), len(purls))
        assert {item["purl"] for item in said["components"]} == purls
        request_id, approver = asked.change_request.id, principal_for(second, **roles)
        # A scan since then has another copy, which nobody agreed to.
        _change_evidence(old, critical_cves=["CVE-2099-7"])
        with pytest.raises(crs.ChangeRequestApplyUnavailable):
            await crs.decide_request(session, approver, request_id, approve=True)
        _change_evidence(old, critical_cves=[])
        # One of what the request is about does not stand in the way.
        later = world.scan(unverified("project_disabled", "withdrawn"), hour=4)
        if evidence_left:
            assert world.judged_on(later) == ["pkg:github/acme/now@1.0"]
        done = await crs.decide_request(session, approver, request_id, approve=True)
        assert done.state == "applied"
    for scan in (old, later):
        assert (await api.gate(scan))["gate"] == "pass"


def _copy_of(scan_id: uuid.UUID) -> tuple[str | None, int | None, bool]:
    with sync_session_scope() as session:
        row = session.get_one(SourceMatchResult, scan_id)
        return row.copy_sha256, row.copy_count, row.copy_released


async def test_a_finished_scan_has_the_digest_of_what_it_is_judged_on(
    world: MatchWorld, api: Api
) -> None:
    """Of its copy, by the same text as the evidence row it was taken from."""
    other = "pkg:github/acme/other@1.0"
    first = world.scan(verified(LODASH, other))
    unconfirmed = world.scan(unverified(), hour=1)
    with sync_session_scope() as session:
        texts = session.scalars(
            select(cast(SourceMatchEvidence.components, Text)).where(
                SourceMatchEvidence.project_id == world.project_id
            )
        ).all()
    (digest,) = {hashlib.sha256(text.encode()).hexdigest() for text in texts}
    assert _copy_of(first) == (None, None, False)
    assert _copy_of(unconfirmed) == (digest, 2, False)
    # A confirmed match is judged on what it found again and did not count.
    confirmed = world.scan(hidden(), hour=2)
    found_again, count, _ = _copy_of(confirmed)
    assert count == 1 and found_again not in (None, digest)


async def test_a_release_leaves_the_copies_as_they_are(world: MatchWorld, api: Api) -> None:
    def stored(scan_id: uuid.UUID) -> Any:
        with sync_session_scope() as session:
            return session.get_one(SourceMatchResult, scan_id).evidence

    world.scan(clean())
    judged_clean = world.scan(unverified(), hour=1)
    world.scan(verified(LODASH), hour=2)
    judged = world.scan(unverified(), hour=3)
    before = stored(judged), stored(judged_clean)
    assert before[1]["components"] == []
    switch(world, on=False)
    said = await _release(world, api)
    # A copy without a library is no copy to release.
    assert said["scans_with_a_copy"] == 1
    assert (_copy_of(judged)[2], _copy_of(judged_clean)) == (True, (None, None, False))
    assert (stored(judged), stored(judged_clean)) == before


async def test_copies_are_read_before_the_lock_and_again_only_when_they_changed(
    world: MatchWorld, api: Api, monkeypatch: pytest.MonkeyPatch
) -> None:
    from services import source_match_projects as projects

    await _only_the_pull_request_has_it(world)
    switch(world, on=False)
    events: list[str] = []
    read, lock = projects._read, projects._lock_for_release

    async def reading(session: Any, copies: Any) -> Any:
        events.append(f"read {len(copies)}")
        return await read(session, copies)

    async def locking(session: Any, project_id: uuid.UUID) -> bool:
        events.append("lock")
        if late:
            # As when a scan finishes while the release waits.
            _change_evidence(late.pop(), critical_cves=["CVE-2099-7"])
        return await lock(session, project_id)

    monkeypatch.setattr(projects, "_read", reading)
    monkeypatch.setattr(projects, "_lock_for_release", locking)
    (copy,) = [scan for scan in _scans(world) if _copy_of(scan)[0]]
    late = [copy]
    said = await _release(world, api)
    assert events == ["read 1", "lock", "read 1"]
    assert said["components"][0]["critical_cves"] == ["CVE-2099-7"]

    events.clear()
    with sync_session_scope() as session:
        session.execute(
            update(SourceMatchResult)
            .where(SourceMatchResult.scan_id == copy)
            .values(copy_released=False)
        )
        session.commit()
    await _release(world, api)
    assert events == ["read 1", "lock"]


@pytest.mark.parametrize("named", [True, False])
async def test_a_request_that_does_not_name_every_copy_needs_the_same_ones(
    world: MatchWorld, api: Api, monkeypatch: pytest.MonkeyPatch, named: bool
) -> None:
    """One that names them all still applies when a scan is gone."""
    from core.db import _ensure_state
    from main import app
    from services import source_match_projects as projects
    from services.project_check_changes import unappliable

    monkeypatch.setattr(projects, "MAX_NAMED_COPIES", 2 if named else 1)
    await _only_the_pull_request_has_it(world)
    (one,) = [scan for scan in _scans(world) if _copy_of(scan)[0]]
    world.scan(verified("pkg:github/acme/other@1.0"), hour=5)
    two = world.scan(unverified(), hour=6)
    switch(world, on=False)
    async with _ensure_state(app)() as session:
        project = await session.get_one(Project, world.project_id)
        held = await projects._to_release(session, project.id)
        assert len(held.copies) == 2
        said = await projects._describe(
            session, project, held, await projects._read_ahead(session, project.id)
        )
        await session.rollback()
    assert (len(said["copies"]), said["copy_count"]) == (2 if named else 1, 2)

    async def applies() -> bool:
        request = SimpleNamespace(
            id=uuid.uuid4(),
            target_id=world.project_id,
            target_key="",
            organization_id=None,
            group_id=api.team_id,
            justification="x",
            payload={"project_id": str(world.project_id), **said},
        )
        async with _ensure_state(app)() as session:

            async def project_of(*_: Any) -> Project:
                return await session.get_one(Project, world.project_id)

            monkeypatch.setattr(projects, "locked_project", project_of)
            try:
                await projects.apply_release_request(session, None, request)  # type: ignore[arg-type]
            except type(unappliable("")):
                return False
            finally:
                await session.rollback()
            return True

    assert await applies()
    assert two != one
    with sync_session_scope() as sync:
        sync.execute(delete(SourceMatchResult).where(SourceMatchResult.scan_id == one))
        sync.commit()
    assert await applies() is named


async def test_the_release_names_a_malicious_package_first(
    world: MatchWorld, api: Api, flagged: None
) -> None:
    fine = [
        MatchedComponent(purl=f"pkg:github/acme/a{n:02}@1", name=f"a{n:02}", licenses=("MIT",))
        for n in range(60)
    ]
    outcome = found("MIT")
    world.scan(replace(outcome, components=(*fine, *outcome.components)))
    _flag(malicious_state="flagged")
    switch(world, on=False)
    said = await _release(world, api)
    assert (said["component_count"], said["blocking_count"]) == (61, 1)
    assert (said["components"][0]["purl"], said["components"][0]["malicious"]) == (LODASH, True)
    assert not said["components"][1]["malicious"]


async def test_a_known_package_that_is_not_malicious_is_not_called_so(
    world: MatchWorld, api: Api, flagged: None
) -> None:
    world.scan(found("MIT"))
    _flag(malicious_state="clear")
    switch(world, on=False)
    said = await _release(world, api)
    assert (said["blocking_count"], said["components"][0]["malicious"]) == (0, False)


async def test_a_waived_malicious_package_does_not_count_as_blocking(
    world: MatchWorld, api: Api, flagged: None
) -> None:
    world.scan(found("MIT"))
    _flag(malicious_state="flagged")
    ends = (datetime.now(UTC) + timedelta(days=2)).isoformat()
    waiver = {"component_purl": "pkg:npm/lodash", "reason": "mistake", "expires_at": ends}
    await api.policy(malicious_exceptions=[waiver])
    switch(world, on=False)
    said = await _release(world, api)
    assert (said["blocking_count"], said["components"][0]["malicious"]) == (0, False)


async def test_the_lists_of_projects_say_nothing_new_without_a_match(
    world: MatchWorld, api: Api
) -> None:
    async def read() -> tuple[dict[str, Any], dict[str, Any]]:
        band = await api.http.get(
            f"/v1/projects/{world.project_id}/governance", headers=api.headers()
        )
        queue = await api.http.get("/v1/dashboard/action-queue", headers=api.headers())
        assert (band.status_code, queue.status_code) == (200, 200), queue.text
        return band.json()["gate"], queue.json()

    # Blocked for another reason, so the list has an entry of it.
    world.critical_cve(world.scan(None))
    band, queue = await read()
    assert (band["status"], len(queue["gate_blocked"])) == ("fail", 1)
    assert "source_match" not in str(band) + str(queue)
    world.scan(verified(LODASH), hour=1)
    world.scan(unverified(), hour=2)
    band, queue = await read()
    assert (band["status"], band["source_match_blocking_count"]) == ("fail", 1)
    assert queue["gate_blocked"][0]["source_match_blocking_count"] == 1
    assert str(queue).count("source_match_unverified") >= 1


async def test_evidence_in_several_batches_is_judged_like_in_one(
    world: MatchWorld, api: Api, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from core.db import _ensure_state
    from main import app
    from services import source_match_gate
    from services.policy_gate import evaluate_gates

    scans: dict[uuid.UUID, uuid.UUID] = {}
    for n in range(3):
        one = world if n == 0 else MatchWorld(world.s, tmp_path, "main")
        switch(one, on=True)
        one.scan(verified(*(f"pkg:github/acme/l{i}@1.0" for i in range(n))))
        scans[one.project_id] = one.scan(unverified(), hour=1)
    found_by = []
    for limit in (50, 1):
        monkeypatch.setattr(source_match_gate, "BATCH_SCANS", limit)
        async with _ensure_state(app)() as session:
            results = await evaluate_gates(session, scans)
        found_by.append(
            [r.source_match and r.source_match.blocking_count for r in results.values()]
        )
    assert found_by == [[0, 1, 2], [0, 1, 2]]


async def test_the_release_asks_for_the_commit_status_again(
    world: MatchWorld, api: Api, monkeypatch: pytest.MonkeyPatch
) -> None:
    from services import gate_verdict_triggers

    monkeypatch.setenv("GATE_VERDICTS_ENABLED", "true")
    sent: list[dict[str, Any]] = []
    world.scan(verified(LODASH))
    world.scan(unverified(), hour=1)
    switch(world, on=False)
    monkeypatch.setattr(gate_verdict_triggers, "_send", sent.append)
    await _release(world, api)
    assert [(s["project_ids"], s["cause"]) for s in sent] == [
        ([str(world.project_id)], "source_match_evidence_write")
    ]


async def test_a_portfolio_takes_as_many_statements_as_one_project(
    world: MatchWorld, api: Api, tmp_path: Path
) -> None:
    from core.db import _ensure_state
    from main import app
    from services.policy_gate import evaluate_gates

    scans: dict[uuid.UUID, uuid.UUID] = {}
    for n in range(3):
        one = world if n == 0 else MatchWorld(world.s, tmp_path, "main")
        switch(one, on=n != 1)
        one.scan(verified(LODASH))
        scans[one.project_id] = one.scan(hidden() if n == 2 else unverified(), hour=1)
    counts = []
    async with _ensure_state(app)() as session:
        for chosen in (dict(list(scans.items())[:1]), scans):
            with StatementCounter().watching(session.bind.sync_engine) as counter:
                results = await evaluate_gates(session, chosen)
            counts.append(counter.count)
    assert [r.source_match and r.source_match.state for r in results.values()] == [
        "unconfirmed",
        "release_pending",
        "hidden_by_declaration",
    ]
    assert counts[0] == counts[1] > 0, counts


# ---------------------------------------------------------------------------
# A confirmed match with a library that a declaration hides
# ---------------------------------------------------------------------------


def hidden() -> SourceMatchOutcome:
    """The service recognised lodash again, and the engine kept it out as a
    package of that name is declared."""
    return SourceMatchOutcome(
        status="verified",
        generation=1,
        host="match.example.com",
        review_count=0,
        left_out=(LeftOut(name="lodash", licenses=(GPL,)),),
    )


async def test_a_hidden_library_blocks_until_its_evidence_is_released(
    world: MatchWorld, api: Api
) -> None:
    first = world.scan(verified(LODASH))
    # Found again under the default branch's name and without one: both rows.
    for hour, ref in ((1, "main"), (2, None)):
        scan = world.scan(hidden(), ref, hour=hour)
        body = await api.gate(scan)
        assert body["gate"] == "fail"
        match = body["source_match"]
        assert (match["state"], match["reason"]) == ("hidden_by_declaration", None)
        (library,) = match["blocking"]
        assert (library["purl"], library["hidden_by"]) == (LODASH, "name_declared")
        assert library["scan_id"] == str(first)
        assert "hidden by a declared package" in body["reason"]
    await api.policy(license_exceptions=[_exception()])
    body = await api.gate(scan)
    assert (body["gate"], "source_match" in body) == ("pass", False)
    await api.policy()
    assert (await api.gate(scan))["gate"] == "fail"

    switch(world, on=False)
    assert (await api.gate(scan))["source_match"]["state"] == "release_pending"
    await _release(world, api)
    for judged in _scans(world):
        body = await api.gate(judged)
        assert "source_match" not in body, judged
    # On again: what was released is not carried on from anywhere.
    switch(world, on=True)
    again = world.scan(hidden(), hour=3)
    body = await api.gate(again)
    assert (body["gate"], "source_match" in body) == ("pass", False)
    assert set(map(tuple, world.evidence_rows().values())) == {()}


async def test_a_library_declared_with_another_license_blocks_too(
    world: MatchWorld, api: Api
) -> None:
    first = world.scan(verified(LODASH))
    declared = AlsoDeclared(purl=LODASH, name="lodash", licenses=(GPL,), declared_purl=LODASH)
    body = await api.gate(world.scan(replace(hidden(), left_out=(), also_declared=(declared,))))
    assert body["gate"] == "fail"
    assert body["source_match"]["state"] == "hidden_by_declaration"
    (library,) = body["source_match"]["blocking"]
    assert (library["scan_id"], library["hidden_by"]) == (str(first), "declared_otherwise")


async def test_the_release_says_how_many_scans_it_reached(world: MatchWorld, api: Api) -> None:
    world.scan(verified(LODASH))
    world.scan(hidden(), hour=1)
    world.scan(unverified(), hour=2)
    switch(world, on=False)
    await _release(world, api)
    with sync_session_scope() as session:
        row = session.scalars(
            select(AuditLog).where(
                AuditLog.action == "source_match.evidence_released",
                AuditLog.target_id == str(world.project_id),
            )
        ).one()
        assert row.diff is not None and row.diff["scans_with_a_copy"] == 2


def _scans(world: MatchWorld) -> list[uuid.UUID]:
    """Without the first, which has the library itself."""
    with sync_session_scope() as session:
        return list(
            session.scalars(
                select(SourceMatchResult.scan_id)
                .join(Scan, Scan.id == SourceMatchResult.scan_id)
                .where(Scan.project_id == world.project_id)
                .order_by(Scan.created_at)
            )
        )[1:]


# ---------------------------------------------------------------------------
# What releases a blocked build without a scan
# ---------------------------------------------------------------------------


async def test_an_exception_for_one_library_leaves_the_other(world: MatchWorld, api: Api) -> None:
    other = "pkg:github/acme/other@1.0"
    world.scan(verified(LODASH, other))
    world.scan(unverified(), hour=1)
    assert (await api.gate())["source_match"]["blocking_count"] == 2
    await api.policy(license_exceptions=[_exception()])
    body = await api.gate()
    assert body["gate"] == "fail"
    assert [b["purl"] for b in body["source_match"]["blocking"]] == [other]


async def test_the_action_queue_puts_the_worst_build_first(
    world: MatchWorld, api: Api, tmp_path: Path
) -> None:
    from core.db import _ensure_state
    from main import app
    from services.action_queue_service import _blocked_for_projects

    world.scan(verified(LODASH, "pkg:github/acme/other@1.0"))
    world.scan(unverified(), hour=1)
    less = MatchWorld(world.s, tmp_path, "main")
    switch(less, on=True)
    less.scan(verified(LODASH))
    less.scan(unverified(), hour=1)
    ids = [less.project_id, world.project_id]
    with sync_session_scope() as session:
        for project_id, name in zip(ids, ("a", "z"), strict=True):
            session.execute(update(Project).where(Project.id == project_id).values(name=name))
        session.commit()
    async with _ensure_state(app)() as session:
        blocked = await _blocked_for_projects(session, project_ids=ids)
    assert [(b.project_name, b.source_match_blocking_count) for b in blocked] == [
        ("z", 2),
        ("a", 1),
    ]
    assert blocked[0].blocked_by == ["source_match_unverified"]


async def test_no_more_than_fifty_libraries_are_named(world: MatchWorld, api: Api) -> None:
    world.scan(verified(*(f"pkg:github/acme/l{n:02}@1.0" for n in range(60))))
    world.scan(unverified(), hour=1)
    match = (await api.gate())["source_match"]
    assert (match["blocking_count"], len(match["blocking"])) == (60, 50)


def _exception(purl: str = LODASH) -> dict[str, Any]:
    ends = (datetime.now(UTC) + timedelta(days=2)).isoformat()
    return {"spdx_id": GPL, "reason": "agreed", "component_purl": purl, "expires_at": ends}


async def test_a_license_exception_releases_it_and_its_end_blocks_again(
    world: MatchWorld, api: Api
) -> None:
    world.scan(verified(LODASH))
    world.scan(unverified(), hour=1)
    assert (await api.gate())["gate"] == "fail"
    url = f"/v1/license-policies/teams/{api.team_id}/exceptions"
    # The route the "add an exception" button uses.
    response = await api.http.post(url, headers=api.headers("group_admin"), json=_exception())
    assert response.status_code == 200, response.text
    body = await api.gate()
    assert (body["gate"], body["source_match"]["blocking_count"]) == ("pass", 0)
    _end_exceptions(api)
    assert (await api.gate())["gate"] == "fail"


@pytest.mark.parametrize(
    ("other", "gate"),
    [
        ("MIT", "pass"),
        # Not in the catalog, so it can be the part that is forbidden.
        (f"LicenseRef-{uuid.uuid4().hex}", "fail"),
    ],
)
async def test_an_exception_releases_its_part_of_a_matched_expression(
    world: MatchWorld, api: Api, other: str, gate: str
) -> None:
    """Without a policy, a library found by an earlier match is judged by the
    category its expression is stored with, like a component of the scan."""
    expression = f"{GPL} AND {other}"
    world.scan(found(expression))
    world.scan(unverified(), hour=1)
    with sync_session_scope() as session:
        stored = select(License).where(License.spdx_id == expression)
        row = session.scalars(stored).one_or_none() or License(spdx_id=expression, name=expression)
        row.category = "forbidden"
        session.add(row)
        session.commit()
    before = await api.gate()
    assert (before["gate"], before["source_match"]["blocking_count"]) == ("fail", 1)
    url = f"/v1/license-policies/teams/{api.team_id}/exceptions"
    response = await api.http.post(url, headers=api.headers("group_admin"), json=_exception())
    assert response.status_code == 200, response.text
    body = await api.gate()
    assert body["gate"] == gate
    assert [b["forbidden_licenses"] for b in body["source_match"]["blocking"]] == (
        [] if gate == "pass" else [[expression]]
    )


def _end_exceptions(api: Api) -> None:
    now = datetime.now(UTC)
    with sync_session_scope() as session:
        session.execute(
            update(GroupLicenseException)
            .where(GroupLicenseException.group_id == api.team_id)
            .values(expires_at=now - timedelta(minutes=1))
        )
        for policy in session.scalars(
            select(LicensePolicy).where(LicensePolicy.group_id == api.team_id)
        ):
            past = (now - timedelta(minutes=1)).isoformat()
            for name in ("license_exceptions", "malicious_exceptions"):
                setattr(policy, name, [{**e, "expires_at": past} for e in getattr(policy, name)])
        session.commit()


@pytest.mark.parametrize("under_a_policy", [True, False])
@pytest.mark.parametrize("excepted", ["first", "second", "above the first"])
async def test_an_exception_of_one_group_is_not_its_siblings(
    world: MatchWorld,
    api: Api,
    tmp_path: Path,
    under_a_policy: bool,
    excepted: str,
) -> None:
    """Judged together, two groups that share the organization's policy, or have
    none, are judged like each alone. One inherits an exception of the group above
    it like its own."""
    from core.db import _ensure_state
    from main import app
    from services.policy_gate import evaluate_gates

    # The policy is the only one that forbids it, or its stored category does.
    name = "MIT" if under_a_policy else GPL
    other = MatchWorld(world.s, tmp_path, "main")
    with sync_session_scope() as session:
        group = session.get_one(Team, api.team_id)
        sibling = Team(
            organization_id=group.organization_id, name="sibling", slug=f"s-{uuid.uuid4().hex}"
        )
        session.add(sibling)
        session.flush()
        session.get_one(Project, other.project_id).group_id = sibling.id
        above = Team(
            organization_id=group.organization_id, name="above", slug=f"a-{uuid.uuid4().hex}"
        )
        session.add(above)
        session.flush()
        group.parent_group_id = above.id
        if under_a_policy:
            session.add(
                LicensePolicy(
                    organization_id=group.organization_id, category_overrides={"MIT": "forbidden"}
                )
            )
        session.add(
            GroupLicenseException(
                group_id={"first": group, "second": sibling}.get(excepted, above).id,
                spdx_id=name,
                reason="agreed",
                component_purl=LODASH,
                expires_at=datetime.now(UTC) + timedelta(days=2),
                time_limited=True,
            )
        )
        session.commit()
    scans: dict[uuid.UUID, uuid.UUID] = {}
    for one in (world, other):
        switch(one, on=True)
        one.scan(found(name))
        scans[one.project_id] = one.scan(unverified(), hour=1)
    async with _ensure_state(app)() as session:
        alone = {p: (await evaluate_gates(session, {p: s}))[p] for p, s in scans.items()}
        together = await evaluate_gates(session, scans)
    expected = ["fail", "pass"] if excepted == "second" else ["pass", "fail"]
    assert [alone[p].gate for p in scans] == expected
    assert [together[p].gate for p in scans] == expected


@pytest.mark.parametrize("purl", ["pkg:npm/lodash@4.17.20", "pkg:npm/other@4.17.21"])
async def test_an_exception_for_another_component_does_not(
    world: MatchWorld, api: Api, purl: str
) -> None:
    world.scan(verified(LODASH))
    world.scan(unverified(), hour=1)
    await api.policy(license_exceptions=[_exception(purl)])
    assert (await api.gate())["gate"] == "fail"


@pytest.mark.parametrize("policy", [True, False])
async def test_an_exception_for_the_named_license_of_an_expression_clears_it(
    world: MatchWorld, api: Api, policy: bool
) -> None:
    world.scan(found("GPL-2.0-only AND MIT"))
    world.scan(unverified(), hour=1)
    if policy:
        await api.policy(category_overrides={"Zlib": "allowed"})
    body = await api.gate()
    assert body["gate"] == "fail"
    (library,) = body["source_match"]["blocking"]
    assert library["forbidden_licenses"] == ["GPL-2.0-only AND MIT"]
    assert library["exception_licenses"] == ["GPL-2.0-only"]
    (name,) = library["exception_licenses"]
    await api.policy(license_exceptions=[{**_exception(library["purl"]), "spdx_id": name}])
    assert (await api.gate())["gate"] == "pass"


async def test_a_policy_made_stricter_during_the_outage_blocks(world: MatchWorld, api: Api) -> None:
    world.scan(found("Zlib"))
    world.scan(unverified(), hour=1)
    assert (await api.gate())["gate"] == "pass"
    await api.policy(category_overrides={"Zlib": "forbidden"})
    body = await api.gate()
    assert body["gate"] == "fail"
    assert body["source_match"]["blocking"][0]["forbidden_licenses"] == ["Zlib"]


@pytest.mark.parametrize(
    ("branch", "status", "gate"),
    [
        ("main", "not_affected", "pass"),
        ("feature/x", "not_affected", "pass"),
        # The fix was seen on the default branch; another one can still lack it.
        ("main", "fixed", "pass"),
        ("feature/x", "fixed", "fail"),
    ],
)
async def test_a_verdict_on_the_cve_releases_it(
    world: MatchWorld, api: Api, branch: str, status: str, gate: str
) -> None:
    first = world.start_scan("main")
    world.save(first, found("MIT"))
    cve = world.critical_cve(first)
    with sync_session_scope() as session:
        link_scan_findings(session, scan_uuid=first)
        session.commit()
    mark_succeeded(first)
    scan = world.scan(unverified(), branch, hour=1)
    body = await api.gate(scan)
    assert body["gate"] == "fail"
    assert body["source_match"]["blocking"][0]["critical_cves"] == [cve]

    finding = await _finding(api, first, cve)
    for step in ("analyzing", status):
        response = await api.http.patch(
            f"/v1/vulnerability_findings/{finding}/status",
            headers=api.headers("group_admin"),
            json={"status": step, "justification": "code_not_reachable: not called"},
        )
        assert response.status_code == 200, response.text
    assert (await api.gate(scan))["gate"] == gate


async def _finding(api: Api, scan_id: uuid.UUID, cve: str) -> str:
    response = await api.http.get(
        f"/v1/projects/{api.project_id}/vulnerabilities",
        headers=api.headers(),
        params={"scan_id": str(scan_id), "search": cve},
    )
    assert response.status_code == 200, response.text
    (item,) = [i for i in response.json()["items"] if i["cve_id"] == cve]
    return str(item["id"])


@pytest.fixture
def flagged() -> Iterator[None]:
    """Puts the flags of lodash back: other tests share the row."""
    names = ("malicious_state", "eol_state", "eol_evaluated_at")
    columns = [getattr(ComponentVersion, name) for name in names]
    where = ComponentVersion.purl_with_version == LODASH
    with sync_session_scope() as session:
        before = session.execute(select(*columns).where(where)).one_or_none()
    yield
    if before is not None:
        with sync_session_scope() as session:
            session.execute(
                update(ComponentVersion).where(where).values(dict(zip(names, before, strict=True)))
            )
            session.commit()


def _flag(**values: Any) -> None:
    with sync_session_scope() as session:
        session.execute(
            update(ComponentVersion)
            .where(ComponentVersion.purl_with_version == LODASH)
            .values(**values)
        )
        session.commit()


async def test_a_malicious_package_and_its_waiver(
    world: MatchWorld, api: Api, flagged: None
) -> None:
    world.scan(found("MIT"))
    _without_lodash(world.scan(unverified(), hour=1))
    _flag(malicious_state="flagged")
    body = await api.gate()
    assert body["malicious_component_count"] == 0
    assert (body["gate"], body["source_match"]["blocking"][0]["malicious"]) == ("fail", True)
    ends = (datetime.now(UTC) + timedelta(days=2)).isoformat()
    waiver = {"component_purl": "pkg:npm/lodash", "reason": "mistake", "expires_at": ends}
    await api.policy(malicious_exceptions=[waiver])
    assert (await api.gate())["gate"] == "pass"
    _end_exceptions(api)
    assert (await api.gate())["gate"] == "fail"


async def test_end_of_life_warns_and_does_not_block(
    world: MatchWorld, api: Api, flagged: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GATE_EOL_ENABLED", "true")
    first = world.scan(found("MIT"))
    second = world.scan(unverified(), hour=1)
    _without_lodash(second)
    _flag(eol_state="eol", eol_evaluated_at=datetime.now(UTC))
    body = await api.gate(second)
    assert (body["gate"], body["matched_eol_count"], body["eol_gate_count"]) == ("pass", 1, 0)
    assert "1 library found by source matching is past end of life" in body["reason"]
    # One a manifest declares too is counted with the scan's own components.
    _change_evidence(second, declared=True)
    assert "matched_eol_count" not in await api.gate(second)
    # The scan that has it: the same library blocks only when a manifest names it.
    for source, expected in (("scanoss", ("pass", 1, 0)), ("npm", ("fail", 0, 1))):
        _source_of(first, source)
        body = await api.gate(first)
        assert (body["gate"], body.get("matched_eol_count", 0), body["eol_gate_count"]) == expected


async def test_end_of_life_of_a_scan_without_a_source_match_is_as_before(
    world: MatchWorld, api: Api, flagged: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The engine's own snippet scan has the same mark on its components."""
    monkeypatch.setenv("GATE_EOL_ENABLED", "true")
    plain = world.scan(None)
    matched = world.scan(found("MIT"), hour=1)
    _flag(eol_state="eol", eol_evaluated_at=datetime.now(UTC))
    for scan in (plain, matched):
        _source_of(scan, "scanoss")
    # Read together, as a list of projects is.
    from core.db import _ensure_state
    from main import app
    from services.policy_gate import _component_tallies

    async with _ensure_state(app)() as session:
        tallies = await _component_tallies(session, [plain, matched], [matched])
    assert [(tallies[s].eol, tallies[s].eol_matched) for s in (plain, matched)] == [(1, 0), (0, 1)]


def _change_evidence(scan_id: uuid.UUID, **values: Any) -> None:
    with sync_session_scope() as session:
        result = session.get_one(SourceMatchResult, scan_id)
        assert result.evidence is not None
        items = [{**item, **values} for item in result.evidence["components"]]
        result.evidence = {**result.evidence, "components": items}
        session.flush()
        _note_copy(session, scan_id)
        session.commit()


def _without_lodash(scan_id: uuid.UUID) -> None:
    """The recorded engine output declares it. A scan whose match is not
    confirmed does not have what only a match would find."""
    from models import ScanComponent

    with sync_session_scope() as session:
        of_lodash = select(ComponentVersion.id).where(ComponentVersion.purl_with_version == LODASH)
        session.execute(
            delete(ScanComponent).where(
                ScanComponent.scan_id == scan_id,
                ScanComponent.component_version_id.in_(of_lodash),
            )
        )
        session.commit()


def _source_of(scan_id: uuid.UUID, source: str) -> None:
    from models import ScanComponent

    with sync_session_scope() as session:
        rows = session.scalars(
            select(ScanComponent)
            .join(ComponentVersion, ComponentVersion.id == ScanComponent.component_version_id)
            .where(ScanComponent.scan_id == scan_id, ComponentVersion.purl_with_version == LODASH)
        ).all()
        assert rows
        for row in rows:
            row.raw_data = {**(row.raw_data or {}), "source": source}
        session.commit()
