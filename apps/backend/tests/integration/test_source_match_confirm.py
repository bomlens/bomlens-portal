# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""From a preview to decisions in force: who has to agree, what is looked at again
under the locks, and how a bundle ends with its change request.

The preview is a real one (``test_source_match_preview.py``)."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Callable, Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy import select
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from core.security import CurrentUser
from models import (
    ComponentVersion,
    GatePolicy,
    Organization,
    Project,
    Scan,
    ScanComponent,
    Team,
    Vulnerability,
    VulnerabilityFinding,
)
from models.auth import AuditLog, Membership
from models.change_request import ChangeRequest
from models.notification import Notification
from models.source_match import (
    SourceMatchBundle,
    SourceMatchDeletedRef,
    SourceMatchItem,
    SourceMatchReview,
)
from services import change_request_service as crs
from services import source_match_confirm, source_match_preview
from services.source_match_access import (
    SourceMatchBundleNotFound,
    SourceMatchConflict,
    SourceMatchError,
    SourceMatchForbidden,
    SourceMatchInvalid,
)
from services.source_match_confirm import Confirmed, confirm_bundle, request_key
from services.source_match_effect import Effect
from services.source_match_preview import end_bundles_of_deleted_ref
from services.source_match_retention import held_for_approval, sweep
from services.source_match_switch import lock_project
from tasks.change_request_expiry import change_request_expiry_task
from tests._db_required import migrate_to_head
from tests._helpers import make_team
from tests._source_match_settings import one_registration  # noqa: F401
from tests._source_match_world import MatchWorld, remove_worlds
from tests.integration.test_source_match_decisions import ALPHA, OPENSSL, _person, _register
from tests.integration.test_source_match_decisions import _review as _review_of
from tests.integration.test_source_match_decisions import _scan as _match_scan
from tests.integration.test_source_match_preview import (  # noqa: F401
    Engine,
    Entry,
    _bundle,
    _decide,
    _request,
    _run,
    _set,
    recorded,
)

pytestmark = [
    pytest.mark.integration,
    pytest.mark.usefixtures("one_registration", "recorded"),
]

#: Takes out a library with a forbidden licence.
GROUP: tuple[Entry, ...] = (("alpha", "ours", None), ("src/shared/x.c", "ours", None))
#: Takes out one that nothing is held against.
HARMLESS: tuple[Entry, ...] = (("openssl", "ours", None),)


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
def world(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sync_session: Session
) -> Iterator[MatchWorld]:
    monkeypatch.setenv("LICENSE_FETCH_ENABLED", "false")
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    yield MatchWorld(sync_session, tmp_path, default_branch="main")
    remove_worlds()


def _organization(world: MatchWorld, **values: Any) -> None:
    with sync_session_scope() as session:
        session.execute(
            sa.update(Organization)
            .where(
                Organization.id
                == select(Team.organization_id)
                .join(Project, Project.team_id == Team.id)
                .where(Project.id == world.project_id)
                .scalar_subquery()
            )
            .values(**values)
        )
        session.commit()


class Case:
    """A project with one scan, and a preview of decisions about it."""

    review_id: uuid.UUID
    tag: str

    def __init__(self, db_factory: Any, world: MatchWorld) -> None:
        self.db, self.world = db_factory, world
        self.people: dict[str, CurrentUser] = {}

    async def scan(self, case: str = "contest", ref: str = "main", *, hour: int = 0) -> uuid.UUID:
        scan_id = await asyncio.to_thread(_match_scan, self.world, case, ref, hour=hour)
        self.review_id, self.tag = _review_of(self.world, scan_id), "1.0"
        return scan_id

    async def preview(self, *entries: Entry) -> uuid.UUID:
        if entries:
            self.tag = await _decide(
                self.db, self.world, self.review_id, *entries, tag=self.tag
            )
        bundle_id = await _request(self.db, self.world, self.review_id, self.tag)
        assert await _run(bundle_id) == "ready", _bundle(bundle_id).failure_reason
        return bundle_id

    async def person(self, name: str) -> CurrentUser:
        """The same one for a name. Its first word is the role."""
        if name not in self.people:
            role = name.split()[0]
            async with self.db() as session:
                self.people[name] = await _person(
                    session, self.world, None if role == "stranger" else role
                )
        return self.people[name]

    async def confirm(
        self, bundle_id: uuid.UUID, who: str = "developer", **more: Any
    ) -> Confirmed:
        actor = await self.person(who)
        async with self.db() as session:
            return await confirm_bundle(
                session, actor, self.world.project_id, bundle_id, **more
            )

    async def decide(self, request_id: uuid.UUID, who: str = "group_admin", **more: Any) -> Any:
        actor = await self.person(who)
        async with self.db() as session:
            return await crs.decide_request(
                session, actor, request_id, **{"approve": True, **more}
            )


@pytest.fixture
async def case(db_factory: Any, world: MatchWorld) -> Case:
    async with db_factory() as session:
        await _register(session)
    # Unless a test says otherwise, one person is enough.
    _organization(world, policy_change_approval="off")
    return Case(db_factory, world)


async def _reason(call: Any) -> str:
    with pytest.raises(SourceMatchConflict) as refused:
        await call
    return refused.value.reason


def _requests(world: MatchWorld) -> list[ChangeRequest]:
    with sync_session_scope() as session:
        rows = session.scalars(
            select(ChangeRequest)
            .where(ChangeRequest.target_id == world.project_id)
            .order_by(ChangeRequest.created_at)
        ).all()
        session.expunge_all()
        return list(rows)


async def _asked(case: Case, *entries: Entry, scan: str = "contest") -> tuple[uuid.UUID, Any]:
    """A preview that waits for approval, and its request."""
    _organization(case.world, policy_change_approval="all")
    await case.scan(scan)
    bundle_id = await case.preview(*(entries or GROUP))
    confirmed = await case.confirm(bundle_id)
    assert confirmed.state == "pending_approval" and confirmed.change_request_id is not None
    return bundle_id, confirmed.change_request_id


# ---------------------------------------------------------------------------
# Whether a second person has to agree
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("mode", "scan", "entries", "asks"),
    [
        ("off", "contest", GROUP, False),
        ("loosening_only", "matched", HARMLESS, False),
        ("loosening_only", "contest", GROUP, True),
        ("all", "matched", HARMLESS, True),
    ],
)
async def test_who_has_to_agree(
    case: Case, mode: str, scan: str, entries: tuple[Entry, ...], asks: bool
) -> None:
    _organization(case.world, policy_change_approval=mode)
    await case.scan(scan)
    bundle_id = await case.preview(*entries)
    confirmed = await case.confirm(bundle_id, justification=" we wrote it\r\n")
    bundle = _bundle(bundle_id)
    assert bundle.state == confirmed.state == ("pending_approval" if asks else "effective")
    assert bundle.expires_at is None and bundle.approved is False
    assert bundle.change_request_id == confirmed.change_request_id
    if not asks:
        assert confirmed.change_request_id is None and _requests(case.world) == []
        assert bundle.confirmed_at is not None
        assert bundle.approval_settings == {
            "policy_change_approval": mode,
            "approval_required_statuses": [],
        }
        return
    assert bundle.confirmed_at is None and bundle.approval_settings is None
    [request] = _requests(case.world)
    assert request.id == confirmed.change_request_id
    assert request.target_key == request_key("main", "branch") != ""
    assert request.requested_by_user_id == case.people["developer"].id
    assert request.justification == "we wrote it"
    assert request.classification == ("loosening" if bundle.allowed else "other")
    assert request.payload["bundle_id"] == str(bundle_id)
    assert request.payload["allowed"] == bundle.allowed
    # A viewer may read it, and only a developer the decisions.
    assert "src/shared" not in str(request.payload)


async def test_an_open_vulnerability_where_one_person_may_not_close_one(case: Case) -> None:
    """With the setting for policy changes off, and one the gate does not block on."""
    scan_id = await case.scan("matched")
    with sync_session_scope() as session:
        found = Vulnerability(
            external_id=f"CVE-2099-{uuid.uuid4().int % 10**9}", source="NVD", severity="low"
        )
        session.add(found)
        session.flush()
        purl = (
            select(ComponentVersion.id)
            .join(ScanComponent, ScanComponent.component_version_id == ComponentVersion.id)
            .where(
                ScanComponent.scan_id == scan_id,
                ComponentVersion.purl_with_version.startswith(f"{OPENSSL}@"),
            )
        )
        session.add(
            VulnerabilityFinding(
                scan_id=scan_id,
                component_version_id=session.scalars(purl).one(),
                vulnerability_id=found.id,
            )
        )
        organization = session.scalars(
            select(Team.organization_id)
            .join(Project, Project.team_id == Team.id)
            .where(Project.id == case.world.project_id)
        ).one()
        session.add(
            GatePolicy(organization_id=organization, approval_required_statuses=["not_affected"])
        )
        session.commit()
    confirmed = await case.confirm(await case.preview(*HARMLESS))
    assert confirmed.state == "pending_approval"
    [request] = _requests(case.world)
    assert {entry["rule"] for entry in request.payload["allowed"]} == {"open_vulnerability"}


async def test_the_request_names_what_nobody_can_check_apart(case: Case) -> None:
    _organization(case.world, policy_change_approval="loosening_only")
    await case.scan("matched")
    bundle_id = await case.preview(*HARMLESS)
    other = {"rule": "critical_cve", "purl": "pkg:npm/a@1", "value": "CVE-1"}
    unchecked = {"rule": "unchecked", "purl": "pkg:github/o/r@1", "value": None}
    found = Effect([other, unchecked], [])

    async def compared(*_: Any, **__: Any) -> Effect:
        return found

    with sync_session_scope() as session:
        session.execute(
            sa.update(SourceMatchBundle)
            .where(SourceMatchBundle.id == bundle_id)
            .values(allowed=found.allowed, newly_blocking=[])
        )
        session.commit()
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(source_match_confirm, "compare", compared)
        confirmed = await case.confirm(bundle_id)
    assert confirmed.state == "pending_approval"
    [request] = _requests(case.world)
    names = ("allowed", "allowed_count", "unchecked", "unchecked_count")
    assert [request.payload[name] for name in names] == [[other], 1, [unchecked], 1]


async def test_without_change_requests_nothing_is_asked(
    case: Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    _organization(case.world, policy_change_approval="all")
    await case.scan()
    bundle_id = await case.preview(*GROUP)
    monkeypatch.setenv("CHANGE_REQUESTS_ENABLED", "false")
    assert await _reason(case.confirm(bundle_id)) == "change_requests_disabled"
    assert _bundle(bundle_id).state == "ready" and _requests(case.world) == []


async def test_one_takes_the_place_of_the_other(case: Case) -> None:
    await case.scan("same-purl")
    first = await case.preview(("onename", "ours", None))
    await case.confirm(first)
    second = await case.preview(("othername", "coincidence", None))
    await case.confirm(second)
    assert (_bundle(first).state, _bundle(second).state) == ("superseded", "effective")
    with sync_session_scope() as session:
        rows = session.scalars(
            select(AuditLog)
            .where(AuditLog.action == "source_match.confirmed")
            .where(AuditLog.target_id.in_([str(first), str(second)]))
            .order_by(AuditLog.created_at)
        ).all()
        diffs = [(row.target_id, row.diff or {}) for row in rows]
    said = [(target, diff["replaces"], diff["last_sequence"]) for target, diff in diffs]
    size = max(len(str(diff)) for _, diff in diffs)
    assert said == [(str(first), None, 1), (str(second), str(first), 2)]
    assert size < 2_000, "the audit log does not get the keys of the files"


# ---------------------------------------------------------------------------
# How a request ends
# ---------------------------------------------------------------------------


def _held(review_id: uuid.UUID | None) -> bool:
    with sync_session_scope() as session:
        found = session.scalar(
            select(SourceMatchReview.id).where(
                SourceMatchReview.id == review_id, held_for_approval()
            )
        )
        return found is not None


async def test_an_approval_puts_it_in_force(case: Case) -> None:
    bundle_id, request_id = await _asked(case)
    before = _bundle(bundle_id)
    assert _held(before.review_id)
    applied = await case.decide(request_id)
    bundle = _bundle(bundle_id)
    assert applied.state == "applied"
    assert (bundle.state, bundle.approved) == ("effective", True)
    assert bundle.confirmed_at is not None
    assert bundle.approval_settings == {
        "policy_change_approval": "all",
        "approval_required_statuses": [],
    }
    assert not _held(bundle.review_id)


async def _reject(case: Case, request_id: uuid.UUID) -> None:
    await case.decide(request_id, approve=False)


async def _cancel(case: Case, request_id: uuid.UUID) -> None:
    async with case.db() as session:
        await crs.cancel_request(session, case.people["developer"], request_id)


def _overdue(request_id: uuid.UUID, by: timedelta = timedelta(minutes=1)) -> None:
    past = datetime.now(UTC) - by
    with sync_session_scope() as session:
        session.execute(
            sa.update(ChangeRequest)
            .where(ChangeRequest.id == request_id)
            .values(created_at=past - timedelta(days=14), expires_at=past)
        )
        session.commit()


async def _expire(case: Case, request_id: uuid.UUID) -> None:
    _overdue(request_id)
    await asyncio.to_thread(change_request_expiry_task)


@pytest.mark.parametrize(
    ("end", "state"), [(_reject, "rejected"), (_cancel, "cancelled"), (_expire, "expired")]
)
async def test_the_bundle_ends_with_its_request(
    case: Case, end: Callable[[Case, uuid.UUID], Any], state: str
) -> None:
    bundle_id, request_id = await _asked(case)
    await end(case, request_id)
    [request] = _requests(case.world)
    bundle = _bundle(bundle_id)
    assert (request.state, bundle.state) == (state, state)
    assert not _held(bundle.review_id)
    assert await _reason(case.confirm(bundle_id)) == (
        "preview_expired" if state == "expired" else "preview_closed"
    )
    # The decisions are there still, and can be previewed again.
    assert (await case.confirm(await case.preview())).state == "pending_approval"


async def test_an_overdue_request_makes_way_for_a_new_one(case: Case) -> None:
    first, request_id = await _asked(case)
    second = await case.preview()
    _overdue(request_id)
    confirmed = await case.confirm(second, "developer other")
    assert (_bundle(first).state, _bundle(second).state) == ("expired", "pending_approval")
    old, new = _requests(case.world)
    assert (old.state, new.state, new.id) == ("expired", "pending", confirmed.change_request_id)


# ---------------------------------------------------------------------------
# One open request for a branch
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("who", "replace", "may"),
    [
        ("developer", False, False),
        ("group_admin", False, False),
        ("developer other", True, False),
        ("developer", True, True),
        ("group_admin", True, True),
        ("super_admin", True, True),
    ],
)
async def test_who_may_replace_an_open_request(
    case: Case, who: str, replace: bool, may: bool
) -> None:
    first, _ = await _asked(case)
    second = await case.preview()
    if not may:
        assert await _reason(case.confirm(second, who, replace=replace)) == "request_open"
        assert (_bundle(first).state, _bundle(second).state) == ("pending_approval", "ready")
        assert [x.state for x in _requests(case.world)] == ["pending"]
        return
    confirmed = await case.confirm(second, who, replace=replace)
    old, new = _requests(case.world)
    assert (old.state, new.state, new.id) == ("cancelled", "pending", confirmed.change_request_id)
    assert (_bundle(first).state, _bundle(second).state) == ("superseded", "pending_approval")


def _told(case: Case, who: str) -> list[tuple[str | None, str | None, Any]]:
    with sync_session_scope() as session:
        rows = session.execute(
            select(Notification.message_key, Notification.link, Notification.params)
            .where(Notification.user_id == case.people[who].id)
            .order_by(Notification.created_at)
        )
        return [(key, link, params) for key, link, params in rows]


def _recipients(request_id: uuid.UUID) -> list[tuple[uuid.UUID, str | None]]:
    """Everybody who was told something about the request."""
    with sync_session_scope() as session:
        rows = session.execute(
            select(Notification.user_id, Notification.message_key)
            .where(Notification.target_id == request_id)
            .order_by(Notification.created_at)
        )
        return [(user_id, key) for user_id, key in rows]


def _audited(action: str, target_id: uuid.UUID) -> list[Any]:
    with sync_session_scope() as session:
        return list(
            session.scalars(
                select(AuditLog.diff)
                .where(AuditLog.action == action, AuditLog.target_id == str(target_id))
                .order_by(AuditLog.created_at)
            )
        )


@pytest.mark.parametrize("mode", ["all", "off"])
@pytest.mark.parametrize("who", ["developer", "group_admin"])
async def test_who_asked_is_told_that_it_was_replaced(case: Case, who: str, mode: str) -> None:
    """Somebody else did it, and the request says why. Also where the newer one needs no
    approval."""
    _, request_id = await _asked(case)
    for name in ("developer other", "group_admin other", "viewer", "super_admin"):
        await case.person(name)
    _organization(case.world, policy_change_approval=mode)
    second = await case.preview()
    await case.confirm(second, who, replace=True, justification="  alpha is a fork  ")
    old = _requests(case.world)[0]
    assert (old.id, old.state, old.decision_note, old.decided_by_user_id) == (
        request_id,
        "cancelled",
        "alpha is a fork",
        None,
    )
    told = (
        []
        if who == "developer"
        else [
            (
                "change_request_replaced",
                f"/approvals?change={request_id}",
                {"target_kind": "source_match_decisions"},
            )
        ]
    )
    assert _told(case, "developer") == told
    assert _recipients(request_id) == [
        (case.people["developer"].id, "change_request_replaced") for _ in told
    ]
    [diff] = _audited("source_match.request_replaced", request_id)
    assert diff["replaced_by_bundle_id"] == str(second)
    assert diff["requested_by_user_id"] == str(case.people["developer"].id)
    assert (diff["ref"], diff["origin"]) == ("main", "branch")


async def test_a_withdrawal_is_not_a_replacement(case: Case) -> None:
    _, request_id = await _asked(case)
    await _cancel(case, request_id)
    assert _requests(case.world)[0].decision_note is None
    assert _audited("source_match.request_replaced", request_id) == []
    assert _recipients(request_id) == []


@pytest.mark.parametrize("fails", ["the reason", "after the audit record"])
async def test_a_replacement_that_is_refused_says_nothing(
    case: Case, monkeypatch: pytest.MonkeyPatch, fails: str
) -> None:
    first, request_id = await _asked(case)
    second = await case.preview()
    written: list[uuid.UUID] = []

    async def refuse(session: Any, *args: Any, **more: Any) -> Any:
        await session.flush()
        written.extend(
            await session.scalars(
                select(AuditLog.id).where(
                    AuditLog.action == "source_match.request_replaced",
                    AuditLog.target_id == str(request_id),
                )
            )
        )
        raise crs.ChangeRequestAlreadyOpen("another one is open")

    if fails == "the reason":
        with pytest.raises(SourceMatchInvalid):
            await case.confirm(second, "group_admin", replace=True, justification="x" * 2_001)
    else:
        monkeypatch.setattr(crs, "open_request", refuse)
        confirming = case.confirm(second, "group_admin", replace=True, justification="a fork")
        assert await _reason(confirming) == "request_open"
        assert len(written) == 1
    [request] = _requests(case.world)
    assert (request.state, request.decision_note) == ("pending", None)
    assert (_bundle(first).state, _bundle(second).state) == ("pending_approval", "ready")
    assert _audited("source_match.request_replaced", request_id) == []
    assert _recipients(request_id) == []


async def _moved(case: Case) -> Team:
    """The project in another group of the organization."""
    async with case.db() as session:
        project = await session.get(Project, case.world.project_id)
        was = await session.get(Team, project.team_id)
        organization = await session.get(Organization, was.organization_id)
        team = await make_team(session, organization=organization)
        project.team_id = team.id
        await session.commit()
        return team


@pytest.mark.parametrize("follows", [False, True])
async def test_the_reason_is_for_the_group_the_project_is_in(case: Case, follows: bool) -> None:
    """The request moves with the project. Who asked is told when they still can read it."""
    _, request_id = await _asked(case)
    old_team = [await case.person(name) for name in ("developer", "group_admin", "viewer")]
    team = await _moved(case)
    if follows:
        async with case.db() as session:
            session.add(
                Membership(user_id=old_team[0].id, team_id=team.id, role="viewer")
            )
            await session.commit()
    second = await case.preview()
    # A person is of the group the project is in when they are made.
    await case.confirm(second, "group_admin new", replace=True, justification="our secret fork")
    for actor in old_team[1:] if follows else old_team:
        async with case.db() as session:
            with pytest.raises(crs.ChangeRequestNotFound):
                await crs.get_request(session, actor, request_id)
            rows, total = await crs.list_requests(session, actor, limit=50)
            assert (rows, total) == ([], 0)
    for name in ("developer new", "viewer new"):
        async with case.db() as session:
            request = await crs.get_request(session, await case.person(name), request_id)
            assert (request.state, request.decision_note, request.group_id) == (
                "cancelled",
                "our secret fork",
                team.id,
            )
    assert _recipients(request_id) == (
        [(old_team[0].id, "change_request_replaced")] if follows else []
    )


async def test_who_left_the_group_is_not_told(case: Case) -> None:
    _, request_id = await _asked(case)
    second = await case.preview()
    with sync_session_scope() as session:
        session.execute(
            sa.delete(Membership).where(Membership.user_id == case.people["developer"].id)
        )
        session.commit()
    await case.confirm(second, "group_admin", replace=True)
    assert len(_audited("source_match.request_replaced", request_id)) == 1
    assert _recipients(request_id) == []


@pytest.mark.parametrize("replace", [False, True])
async def test_a_request_whose_branch_was_deleted_is_not_replaced(
    case: Case, replace: bool
) -> None:
    """Nobody could approve it any more. It only makes room."""
    first, request_id = await _asked(case)
    _set(first, queued_at=case.world.start + timedelta(minutes=10))
    await _deleted(case, "refs/heads/main", case.world.start + timedelta(minutes=30))
    assert _bundle(first).state == "superseded"
    tag = case.tag
    await case.scan(hour=1)
    case.tag = tag
    second = await case.preview(*GROUP)
    confirmed = await case.confirm(
        second, "developer other", replace=replace, justification="of the new branch"
    )
    old, new = _requests(case.world)
    assert (old.id, old.state, old.decision_note) == (request_id, "cancelled", None)
    assert (new.id, new.state) == (confirmed.change_request_id, "pending")
    assert new.justification == "of the new branch"
    assert _audited("source_match.request_replaced", request_id) == []
    assert _recipients(request_id) == []


@pytest.mark.parametrize("end", ["reject", "expire", "overdue"])
async def test_the_notification_is_about_the_decisions(case: Case, end: str) -> None:
    _, request_id = await _asked(case)
    if end == "reject":
        await _reject(case, request_id)
    elif end == "expire":
        await _expire(case, request_id)
    else:
        second = await case.preview()
        _overdue(request_id)
        await case.confirm(second, "developer other")
        assert _audited("source_match.request_replaced", request_id) == []
    key = "change_request_rejected" if end == "reject" else "change_request_expired"
    [told] = _told(case, "developer")
    assert told == (key, "/approvals", {"target_kind": "source_match_decisions"})


async def test_without_an_approval_the_open_request_counts_too(case: Case) -> None:
    """Else the open one would be about something else than what is in force."""
    first, _ = await _asked(case)
    _organization(case.world, policy_change_approval="off")
    second = await case.preview()
    assert await _reason(case.confirm(second)) == "request_open"
    await case.confirm(second, replace=True)
    assert (_bundle(first).state, _bundle(second).state) == ("superseded", "effective")
    assert [x.state for x in _requests(case.world)] == ["cancelled"]


async def test_a_request_nobody_can_approve_is_not_in_the_way(case: Case) -> None:
    """Its bundle ended with the branch, for example."""
    first, _ = await _asked(case)
    _set(first, state="superseded")
    second = await case.preview()
    assert (await case.confirm(second, "developer other")).state == "pending_approval"
    assert [x.state for x in _requests(case.world)] == ["cancelled", "pending"]


async def test_each_branch_has_a_request_of_its_own(case: Case) -> None:
    await _asked(case)
    await case.scan("contest", "feature", hour=1)
    confirmed = await case.confirm(await case.preview(*GROUP))
    assert confirmed.state == "pending_approval"
    assert len({x.target_key for x in _requests(case.world)}) == 2


# ---------------------------------------------------------------------------
# Who decides
# ---------------------------------------------------------------------------


async def test_nobody_approves_their_own_request(case: Case) -> None:
    _organization(case.world, policy_change_approval="all")
    await case.scan()
    bundle_id = await case.preview(*GROUP)
    confirmed = await case.confirm(bundle_id, "group_admin")
    assert confirmed.change_request_id is not None
    with pytest.raises(crs.ChangeRequestSelfDecision):
        await case.decide(confirmed.change_request_id, "group_admin")
    # Also not one that is out of time.
    _overdue(confirmed.change_request_id)
    with pytest.raises(crs.ChangeRequestSelfDecision):
        await case.decide(confirmed.change_request_id, "group_admin")
    assert _bundle(bundle_id).state == "pending_approval"


async def test_nobody_approves_the_preview_they_made(case: Case) -> None:
    """Whoever asked to confirm it. They may still say no."""
    bundle_id, request_id = await _asked(case)
    maker = await case.person("group_admin")
    _set(bundle_id, requested_by_user_id=maker.id)
    with pytest.raises(crs.ChangeRequestSelfDecision):
        await case.decide(request_id)
    # Also not one that is out of time.
    _overdue(request_id)
    with pytest.raises(crs.ChangeRequestSelfDecision):
        await case.decide(request_id)
    _overdue(request_id, by=timedelta(days=-1))
    assert _bundle(bundle_id).state == "pending_approval"
    await case.decide(request_id, approve=False)
    assert _bundle(bundle_id).state == "rejected"


@pytest.mark.parametrize("who", ["group_admin", "group_admin other"])
async def test_somebody_who_made_neither_approves(case: Case, who: str) -> None:
    bundle_id, request_id = await _asked(case)
    _set(bundle_id, requested_by_user_id=None)
    await case.decide(request_id, who)
    assert _bundle(bundle_id).state == "effective"


@pytest.mark.parametrize("who", ["stranger", "viewer", "developer other"])
async def test_who_may_not_approve(case: Case, who: str) -> None:
    bundle_id, request_id = await _asked(case)
    error = crs.ChangeRequestNotFound if who == "stranger" else crs.ChangeRequestForbidden
    with pytest.raises(error):
        await case.decide(request_id, who)
    assert _bundle(bundle_id).state == "pending_approval"


@pytest.mark.parametrize("role", [None, "viewer", "developer"])
async def test_the_requester_still_has_to_be_a_developer(case: Case, role: str | None) -> None:
    bundle_id, request_id = await _asked(case)
    asker = case.people["developer"].id
    with sync_session_scope() as session:
        mine = Membership.user_id == asker
        if role is None:
            session.execute(sa.delete(Membership).where(mine))
        else:
            session.execute(sa.update(Membership).where(mine).values(role=role))
        session.commit()
    if role == "developer":
        await case.decide(request_id)
        return
    with pytest.raises(crs.ChangeRequestRequesterUnauthorized):
        await case.decide(request_id)
    assert _bundle(bundle_id).state == "pending_approval"


# ---------------------------------------------------------------------------
# What may have changed since the preview
# ---------------------------------------------------------------------------


def _forbid(case: Case, _bundle_id: uuid.UUID) -> None:
    """The licence of the library that goes is not held against anybody now."""
    from models import LicensePolicy

    with sync_session_scope() as session:
        team, organization = session.execute(
            select(Team.id, Team.organization_id)
            .join(Project, Project.team_id == Team.id)
            .where(Project.id == case.world.project_id)
        ).one()
        names = [entry["value"] for entry in _bundle(_bundle_id).allowed or ()]
        assert names
        session.add(
            LicensePolicy(
                organization_id=organization,
                team_id=team,
                category_overrides=dict.fromkeys(names, "allowed"),
            )
        )
        session.commit()


def _malicious(case: Case, bundle_id: uuid.UUID) -> None:
    [gone] = {
        entry["purl"] for entry in _bundle(bundle_id).allowed or () if entry["purl"]
    }
    with sync_session_scope() as session:
        session.execute(
            sa.update(ComponentVersion)
            .where(ComponentVersion.purl_with_version == gone)
            .values(malicious_state="flagged")
        )
        session.commit()


def _other_generation(_case: Case, bundle_id: uuid.UUID) -> None:
    _set(bundle_id, generation=2)


def _other_decisions(_case: Case, bundle_id: uuid.UUID) -> None:
    entry, *rest = _bundle(bundle_id).document
    _set(bundle_id, document=[{**entry, "reason": "another"}, *rest])


def _other_base(case: Case, bundle_id: uuid.UUID) -> None:
    """Something else is in force for the branch."""
    row = _bundle(bundle_id)
    with sync_session_scope() as session:
        kept = {
            column.key: getattr(row, column.key)
            for column in SourceMatchBundle.__table__.columns
            if column.key not in ("id", "state", "change_request_id")
        }
        session.add(SourceMatchBundle(**{**kept, "state": "effective", "approval_settings": {}}))
        session.commit()


def _no_scan(case: Case, bundle_id: uuid.UUID) -> None:
    with sync_session_scope() as session:
        session.execute(
            sa.update(SourceMatchReview)
            .where(SourceMatchReview.id == _bundle(bundle_id).review_id)
            .values(scan_id=None)
        )
        session.commit()


def _project(**values: Any) -> Callable[[Case, uuid.UUID], None]:
    def change(case: Case, _bundle_id: uuid.UUID) -> None:
        with sync_session_scope() as session:
            session.execute(
                sa.update(Project).where(Project.id == case.world.project_id).values(**values)
            )
            session.commit()

    return change


def _matching_off(case: Case, _bundle_id: uuid.UUID) -> None:
    from models.source_match_registration import SourceMatchProject

    with sync_session_scope() as session:
        session.add(
            SourceMatchProject(
                project_id=case.world.project_id, generation=1, revision=1, state="excluded"
            )
        )
        session.commit()


CHANGES: dict[str, tuple[Callable[[Case, uuid.UUID], None], str]] = {
    "the licence policy": (_forbid, "preview_changed"),
    "the malicious packages": (_malicious, "preview_changed"),
    "the match service": (_other_generation, "preview_changed"),
    "the decisions it pinned": (_other_decisions, "preview_changed"),
    "what is in force": (_other_base, "preview_changed"),
    "its scan": (_no_scan, "rescan_needed"),
    "the repository": (_project(git_url="https://git.example.com/other.git"), "rescan_needed"),
    "the project": (_project(archived_at=datetime.now(UTC)), "project_archived"),
    "the switch": (_matching_off, "matching_off"),
}


@pytest.fixture
def _unflagged() -> Iterator[None]:
    """The catalogue is shared with other tests."""
    yield
    with sync_session_scope() as session:
        session.execute(
            sa.update(ComponentVersion)
            .where(ComponentVersion.purl_with_version.startswith(ALPHA))
            .values(malicious_state=None)
        )
        session.commit()


@pytest.mark.usefixtures("_unflagged")
@pytest.mark.parametrize("what", CHANGES)
async def test_a_confirmation_is_of_what_was_previewed(case: Case, what: str) -> None:
    change, reason = CHANGES[what]
    await case.scan()
    bundle_id = await case.preview(*GROUP)
    change(case, bundle_id)
    assert await _reason(case.confirm(bundle_id)) == reason
    assert _bundle(bundle_id).state == "ready"


@pytest.mark.usefixtures("_unflagged")
@pytest.mark.parametrize("what", CHANGES)
async def test_an_approval_is_of_what_was_previewed(case: Case, what: str) -> None:
    """Also of what changes without another revision of the policies."""
    change, _ = CHANGES[what]
    bundle_id, request_id = await _asked(case)
    change(case, bundle_id)
    with pytest.raises(crs.ChangeRequestApplyUnavailable):
        await case.decide(request_id)
    assert _bundle(bundle_id).state == "pending_approval"
    assert [x.state for x in _requests(case.world)] == ["pending"]


async def test_an_approval_after_a_policy_change_is_refused(case: Case) -> None:
    bundle_id, request_id = await _asked(case)
    _organization(case.world, policy_revision=Organization.policy_revision + 1)
    with pytest.raises(crs.ChangeRequestRevisionConflict):
        await case.decide(request_id)
    assert _bundle(bundle_id).state == "pending_approval"
    # The way out: the same decisions, asked again.
    confirmed = await case.confirm(await case.preview(), replace=True)
    assert confirmed.change_request_id is not None
    assert (await case.decide(confirmed.change_request_id)).state == "applied"


def _replace_payload(request_id: uuid.UUID, **values: Any) -> None:
    with sync_session_scope() as session:
        request = session.get(ChangeRequest, request_id)
        assert request is not None
        request.payload = {**request.payload, **values}
        session.commit()


@pytest.mark.parametrize(
    "change",
    [
        {"action": "apply_all"},
        {"bundle_id": str(uuid.uuid4())},
        {"project_id": str(uuid.uuid4())},
        {"pinned_sha256": "0" * 64},
        {"effect_sha256": "0" * 64},
    ],
    ids=lambda change: next(iter(change)),
)
async def test_a_request_that_is_not_about_the_bundle(case: Case, change: dict[str, Any]) -> None:
    bundle_id, request_id = await _asked(case)
    _replace_payload(request_id, **change)
    with pytest.raises(crs.ChangeRequestApplyUnavailable):
        await case.decide(request_id)
    assert _bundle(bundle_id).state == "pending_approval"


@pytest.mark.parametrize("column", ["before_libraries", "after_libraries", "recheck"])
async def test_what_the_approver_was_shown_is_what_is_applied(case: Case, column: str) -> None:
    """The lists the comparison starts from, too."""
    bundle_id, request_id = await _asked(case)
    _set(bundle_id, **{column: [*(getattr(_bundle(bundle_id), column) or []), {"index": 9}]})
    with pytest.raises(crs.ChangeRequestApplyUnavailable):
        await case.decide(request_id)


async def test_a_request_for_a_release_is_not_one_for_decisions(case: Case) -> None:
    """An approval of the one never does the other."""
    bundle_id, request_id = await _asked(case)
    with sync_session_scope() as session:
        session.execute(
            sa.update(ChangeRequest).where(ChangeRequest.id == request_id).values(target_key="")
        )
        session.commit()
    # Read as one for a release, it needs an administrator to ask.
    with pytest.raises(crs.ChangeRequestRequesterUnauthorized):
        await case.decide(request_id)
    _replace_payload(request_id, action=None, evidence=[], copies=[])
    with sync_session_scope() as session:
        session.execute(
            sa.update(ChangeRequest)
            .where(ChangeRequest.id == request_id)
            .values(target_key=request_key("main", "branch"))
        )
        session.commit()
    with pytest.raises(crs.ChangeRequestApplyUnavailable):
        await case.decide(request_id)
    assert _bundle(bundle_id).state == "pending_approval"


# ---------------------------------------------------------------------------
# A newer scan
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("asked", [False, True])
@pytest.mark.parametrize("differs", ["", "the files", "no items", "the files are gone"])
async def test_a_newer_scan_matters_where_a_decision_does_not_hold(
    case: Case, asked: bool, differs: str
) -> None:
    if asked:
        bundle_id, request_id = await _asked(case)
    else:
        await case.scan()
        bundle_id, request_id = await case.preview(*GROUP), None
    await case.scan(hour=1)
    with sync_session_scope() as session:
        if differs == "the files":
            item = session.scalars(
                select(SourceMatchItem).where(
                    SourceMatchItem.review_id == case.review_id, SourceMatchItem.name == "alpha"
                )
            ).one()
            item.files = [{**file, "rkey": "f" * 64} for file in item.files]
        elif differs:
            values: dict[str, Any] = (
                {"problem": "too_large"}
                if differs == "no items"
                else {"files_deleted_at": sa.func.now()}
            )
            session.execute(
                sa.update(SourceMatchReview)
                .where(SourceMatchReview.id == case.review_id)
                .values(**values)
            )
        session.commit()
    call = case.confirm(bundle_id) if request_id is None else case.decide(request_id)
    if not differs:
        await call
        assert _bundle(bundle_id).state == "effective"
        return
    with pytest.raises((SourceMatchConflict, crs.ChangeRequestApplyUnavailable)):
        await call
    assert _bundle(bundle_id).state == ("ready" if request_id is None else "pending_approval")


async def test_what_the_preview_left_out_may_differ_in_a_newer_scan(case: Case) -> None:
    await case.scan()
    bundle_id = await case.preview(*GROUP)
    await case.scan(hour=1)
    with sync_session_scope() as session:
        item = session.scalars(
            select(SourceMatchItem).where(
                SourceMatchItem.review_id == case.review_id, SourceMatchItem.name == "alpha"
            )
        ).one()
        item.files = [{**file, "rkey": "f" * 64} for file in item.files]
        session.commit()
    assert await _reason(case.confirm(bundle_id)) == "preview_changed"
    _set(bundle_id, recheck=[{"index": 0}, {"index": 1}])
    assert (await case.confirm(bundle_id)).state == "effective"


async def test_a_waiting_request_is_not_pushed_aside(case: Case) -> None:
    """By new decisions, or by a preview that fails."""
    bundle_id, request_id = await _asked(case)
    case.tag = await _decide(
        case.db, case.world, case.review_id, ("*", "later", None), tag=case.tag
    )
    again = await _decide(case.db, case.world, case.review_id, *GROUP, tag=case.tag)
    failed = await _request(case.db, case.world, case.review_id, again)
    _set(failed, state="failed", failure_reason="stopped")
    assert _bundle(bundle_id).state == "pending_approval"
    await case.decide(request_id)
    assert _bundle(bundle_id).state == "effective"


# ---------------------------------------------------------------------------
# At once
# ---------------------------------------------------------------------------


async def test_two_confirmations_at_once(case: Case) -> None:
    await case.scan()
    bundle_id = await case.preview(*GROUP)
    await case.person("developer")
    await case.person("developer other")
    found = await asyncio.gather(
        case.confirm(bundle_id), case.confirm(bundle_id, "developer other"), return_exceptions=True
    )
    [refused] = [x for x in found if isinstance(x, BaseException)]
    assert isinstance(refused, SourceMatchConflict) and refused.reason == "preview_closed"
    assert _bundle(bundle_id).state == "effective"


async def test_a_confirmation_waits_for_a_scan_that_finishes(case: Case) -> None:
    """The scan holds the project while it stores what the decisions left."""
    await case.scan()
    bundle_id = await case.preview(*GROUP)
    with sync_session_scope() as session:
        session.execute(lock_project(case.world.project_id, exclusive=False))
        call = asyncio.create_task(case.confirm(bundle_id))
        await asyncio.sleep(1)
        assert not call.done() and _bundle(bundle_id).state == "ready"
        session.rollback()
    assert (await call).state == "effective"


async def test_a_preview_that_ends_while_it_is_confirmed(
    case: Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The cleanup does not take the project's lock."""
    await case.scan()
    bundle_id = await case.preview(*GROUP)
    real = source_match_confirm.refuse_changed

    async def slow(*given: Any) -> None:
        await real(*given)
        _set(bundle_id, state="expired")

    monkeypatch.setattr(source_match_confirm, "refuse_changed", slow)
    assert await _reason(case.confirm(bundle_id)) == "preview_changed"
    assert _bundle(bundle_id).state == "expired"


@pytest.mark.parametrize("when", ["in the wait", "in the checks"])
async def test_a_preview_whose_time_is_over_meanwhile(
    case: Case, monkeypatch: pytest.MonkeyPatch, when: str
) -> None:
    """The time counts when it is confirmed, not when the request came."""
    await case.scan()
    bundle_id = await case.preview(*GROUP)
    await case.person("developer")
    if when == "in the checks":
        real = source_match_confirm.refuse_changed

        async def slow(*given: Any) -> None:
            await real(*given)
            _set(bundle_id, expires_at=sa.text("clock_timestamp()"))

        monkeypatch.setattr(source_match_confirm, "refuse_changed", slow)
        assert await _reason(case.confirm(bundle_id)) == "preview_expired"
    else:
        with sync_session_scope() as session:
            session.execute(lock_project(case.world.project_id, exclusive=True))
            call = asyncio.create_task(case.confirm(bundle_id))
            await asyncio.sleep(1)
            assert not call.done()
            _set(bundle_id, expires_at=sa.text("clock_timestamp()"))
            session.rollback()
        assert await _reason(call) == "preview_expired"
    assert _bundle(bundle_id).state == "ready"


async def test_an_administrator_of_everything_who_is_none_after_the_wait(case: Case) -> None:
    await case.scan()
    bundle_id = await case.preview(*GROUP)
    actor = replace(await case.person("stranger"), role="super_admin", is_superuser=True)
    case.people["super_admin"] = actor
    with sync_session_scope() as session:
        session.execute(lock_project(case.world.project_id, exclusive=True))
        call = asyncio.create_task(case.confirm(bundle_id, "super_admin"))
        await asyncio.sleep(1)
        session.rollback()
    with pytest.raises(SourceMatchBundleNotFound):
        await call
    assert _bundle(bundle_id).state == "ready"


async def test_an_api_key_does_not_confirm(case: Case) -> None:
    """Also where a route lets one in."""
    await case.scan()
    bundle_id = await case.preview(*GROUP)
    case.people["key"] = replace(await case.person("developer"), via_api_key=True)
    with pytest.raises(SourceMatchForbidden):
        await case.confirm(bundle_id, "key")
    assert _bundle(bundle_id).state == "ready"


async def test_a_role_that_was_lost_during_the_wait_counts(case: Case) -> None:
    await case.scan()
    bundle_id = await case.preview(*GROUP)
    actor = await case.person("developer")
    with sync_session_scope() as session:
        session.execute(lock_project(case.world.project_id, exclusive=True))
        call = asyncio.create_task(case.confirm(bundle_id))
        await asyncio.sleep(1)
        with sync_session_scope() as other:
            other.execute(
                sa.update(Membership).where(Membership.user_id == actor.id).values(role="viewer")
            )
            other.commit()
        session.rollback()
    with pytest.raises(SourceMatchError) as refused:
        await call
    assert refused.value.status_code == 403
    assert _bundle(bundle_id).state == "ready"


# ---------------------------------------------------------------------------
# A branch that was deleted
# ---------------------------------------------------------------------------


async def _deleted(case: Case, ref: str, at: datetime) -> None:
    async with case.db() as session:
        project = await session.get(Project, case.world.project_id)
        await end_bundles_of_deleted_ref(session, project, ref, at=at)
        await session.commit()


def _deletions(world: MatchWorld) -> dict[tuple[str, str], datetime]:
    row = SourceMatchDeletedRef
    with sync_session_scope() as session:
        found = session.execute(
            select(row.ref, row.origin, row.deleted_at).where(row.project_id == world.project_id)
        )
        return {(ref, origin): at for ref, origin, at in found}


async def test_a_deletion_that_only_left_a_record_is_audited(case: Case) -> None:
    """Once, and again when the ref is deleted again. Not of a ref never scanned."""
    await case.scan(ref="feature")
    first, last = (case.world.start + timedelta(minutes=x) for x in (30, 90))
    for ref, at in (
        ("refs/heads/feature", first),
        ("refs/heads/feature", first),
        ("refs/heads/other", first),
        ("refs/heads/feature", last),
        ("refs/heads/feature", first),
    ):
        await _deleted(case, ref, at)
    assert _audited("source_match.ref_deleted", case.world.project_id) == [
        {
            "ref": "feature",
            "origin": "branch",
            "deleted_at": at.isoformat(),
            "bundles": [],
            "approvals_dropped": False,
        }
        for at in (first, last)
    ]


@pytest.mark.parametrize("previewed", ["before", "after"])
async def test_what_was_reviewed_goes_with_its_branch(case: Case, previewed: str) -> None:
    """Also a preview that was asked for when the deletion was not known here yet."""
    at = case.world.start + timedelta(minutes=30)
    await case.scan(ref="feature")
    bundle_id = await case.preview(*GROUP)
    if previewed == "before":
        _set(bundle_id, queued_at=at - timedelta(minutes=10))
    await _deleted(case, "refs/heads/feature", at)
    reason = "preview_superseded" if previewed == "before" else "ref_deleted"
    assert await _reason(case.confirm(bundle_id)) == reason
    assert await _reason(case.preview()) == "ref_deleted"
    assert await _reason(case.preview(("openssl", "ours", None))) == "ref_deleted"

    # One made again under the name is scanned, and then reviewed.
    tag = case.tag
    await case.scan(ref="feature", hour=1)
    case.tag = tag
    assert (await case.confirm(await case.preview(*GROUP))).state == "effective"


async def test_a_scan_that_ran_while_its_branch_was_deleted(case: Case) -> None:
    await case.scan(ref="feature")
    await _deleted(case, "refs/heads/feature", case.world.start + timedelta(minutes=90))
    await case.scan(ref="feature", hour=1)
    assert await _reason(case.preview(*GROUP)) == "ref_deleted"


async def test_an_approval_for_a_branch_that_was_deleted(case: Case) -> None:
    _organization(case.world, policy_change_approval="all")
    await case.scan(ref="feature")
    bundle_id = await case.preview(*GROUP)
    confirmed = await case.confirm(bundle_id)
    assert confirmed.change_request_id is not None
    await _deleted(case, "refs/heads/feature", case.world.start + timedelta(minutes=30))
    with pytest.raises(crs.ChangeRequestApplyUnavailable, match="deleted"):
        await case.decide(confirmed.change_request_id)
    assert _bundle(bundle_id).state == "pending_approval"


async def test_a_deletion_is_of_one_ref(case: Case) -> None:
    await case.scan(ref="feature")
    await case.scan()
    bundle_id = await case.preview(*GROUP)
    at = case.world.start + timedelta(minutes=30)
    # Nothing is kept of a ref that was never scanned.
    for ref in ("refs/tags/main", "refs/heads/feature", "refs/heads/other"):
        await _deleted(case, ref, at)
    assert set(_deletions(case.world)) == {("main", "other_ref"), ("feature", "branch")}
    assert (await case.confirm(bundle_id)).state == "effective"


async def test_the_last_deletion_counts_while_there_are_scans(case: Case) -> None:
    await case.scan()
    first, last = (case.world.start + timedelta(minutes=x) for x in (10, 30))
    for at in (first, last, first):
        await _deleted(case, "refs/heads/main", at)
    assert _deletions(case.world) == {("main", "branch"): last}
    assert sweep(datetime.now(UTC))["deleted_refs"] == 0
    with sync_session_scope() as session:
        session.execute(sa.delete(Scan).where(Scan.project_id == case.world.project_id))
        session.commit()
    sweep(datetime.now(UTC))
    assert _deletions(case.world) == {}


# ---------------------------------------------------------------------------
# Size and cleanup
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("over", [0, 1])
async def test_what_is_too_large_to_compute_is_not_queued(
    case: Case, monkeypatch: pytest.MonkeyPatch, over: int
) -> None:
    await case.scan()
    ready = await case.preview(*GROUP)
    row = _bundle(ready)
    # Asked for again, one that can still be confirmed is the answer.
    _set(ready, expires_at=datetime.now(UTC) - timedelta(minutes=1))
    with sync_session_scope() as session:
        size = session.scalar(source_match_preview.decisions_size((ready,)))
        total = session.scalars(
            select(SourceMatchReview.total_bytes).where(SourceMatchReview.id == row.review_id)
        ).one()
    assert size
    monkeypatch.setattr(source_match_preview, "MAX_INPUT_BYTES", total + size - over)
    call = _request(case.db, case.world, case.review_id, case.tag)
    if not over:
        assert _bundle(await call).state == "queued"
        return
    assert await _reason(call) == "input_too_large"
    # The preview there was is as it was.
    assert _bundle(ready).state == "ready"


@pytest.mark.parametrize(
    ("state", "confirmed", "emptied"),
    [
        ("superseded", False, True),
        ("rejected", False, True),
        ("cancelled", False, True),
        ("expired", False, True),
        ("failed", False, True),
        ("superseded", True, False),
        ("effective", True, False),
        ("pending_approval", False, False),
        ("queued", False, False),
    ],
)
async def test_an_old_preview_lets_go_of_what_it_was_made_of(
    case: Case, state: str, confirmed: bool, emptied: bool
) -> None:
    await case.scan()
    bundle_id = await case.preview(*GROUP)
    before = _bundle(bundle_id)
    now = datetime.now(UTC)
    _set(
        bundle_id,
        state=state,
        approval_settings={},
        confirmed_at=now if confirmed else None,
        expires_at=now,
    )
    # A day before its time nothing goes.
    assert sweep(now + timedelta(days=29))["ended_previews"] == 0
    assert _bundle(bundle_id).document == before.document
    assert sweep(now + timedelta(days=31))["ended_previews"] == int(emptied)
    assert sweep(now + timedelta(days=31))["ended_previews"] == 0
    after = _bundle(bundle_id)
    assert (after.state, after.pinned_sha256) == (state, before.pinned_sha256)
    lists = (
        "before_libraries",
        "base_libraries",
        "after_libraries",
        "allowed",
        "newly_blocking",
        "recheck",
    )
    assert before.document and before.after_libraries
    if emptied:
        assert after.document == [] and after.premises == {"decisions": []}
        assert after.input_sha256 == {}
        assert [getattr(after, name) for name in lists] == [None] * 6
    else:
        assert after.document == before.document and after.premises == before.premises
        assert [getattr(after, x) for x in lists] == [getattr(before, x) for x in lists]


async def test_a_rejection_counts_from_the_day_of_it(case: Case) -> None:
    bundle_id, request_id = await _asked(case)
    old = datetime.now(UTC) - timedelta(days=40)
    _set(bundle_id, queued_at=old, started_at=old)
    await _reject(case, request_id)
    assert sweep(datetime.now(UTC) + timedelta(days=29))["ended_previews"] == 0
    assert sweep(datetime.now(UTC) + timedelta(days=31))["ended_previews"] == 1


async def test_nothing_is_decided_in_an_archived_project(case: Case) -> None:
    await case.scan()
    _project(archived_at=datetime.now(UTC))(case, uuid.uuid4())
    with pytest.raises(SourceMatchConflict) as refused:
        await _decide(case.db, case.world, case.review_id, *GROUP)
    assert refused.value.reason == "project_archived"
