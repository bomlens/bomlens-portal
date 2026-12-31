# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""License exceptions of a group without a policy of its own.

Each case is read from the build gate: how many of the scan's components carry a
forbidden license. Every license has an id no catalog knows, so what it is judged
by is the stored category or the policy of the case.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from core.config import database_url
from core.security import create_access_token
from models import (
    AuditLog,
    Component,
    ComponentVersion,
    GroupLicenseException,
    License,
    LicenseFinding,
    LicensePolicy,
    Organization,
    Project,
    Scan,
    ScanComponent,
    Team,
    User,
)
from schemas.license_policy import LicenseException, LicensePolicyUpsertIn, TeamLicensePolicyOut
from services import group_service, license_policy_service
from services.dependency_scope import EXCLUDED_SCOPE, SCOPE_RULE_KEY, scope_mark
from services.group_service import GroupHierarchyBusy
from services.license_policy_service import (
    AppliedPolicy,
    LicenseExceptionNotOneLicense,
    LicensePolicyBusy,
    LicensePolicyConflict,
    LicensePolicyForbidden,
    LicensePolicyNotFound,
    LicensePolicyValidationError,
    add_license_exception,
    delete_team_policy,
    get_applied_policies,
    get_applied_policy,
    get_effective_policy,
    get_policy,
    list_license_exceptions,
    remove_license_exception,
    upsert_org_policy,
    upsert_team_policy,
)
from services.policy_gate import (
    _with_exceptions,
    evaluate_gate,
    forbidden_pairs,
    left_out_component_version_ids,
    stored_license_categories,
)
from services.sbom_export import _component_verdicts_for_profile
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_scan,
    make_team,
    make_user,
    principal_for,
    unique_suffix,
)

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    from core.audit import install_audit_listeners

    engine = create_async_engine(database_url(), future=True)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    install_audit_listeners(factory)
    async with factory() as found:
        yield found
    await engine.dispose()


def _soon(days: float = 30) -> datetime:
    return datetime.now(UTC) + timedelta(days=days)


@dataclass
class World:
    """An organization, groups in a line, and a project in the lowest one whose
    scan has one component for each license."""

    session: AsyncSession
    org_id: uuid.UUID
    groups: list[Team]
    project: Project
    scan_id: uuid.UUID
    admin: User
    purls: dict[str, str] = field(default_factory=dict)
    ids: dict[str, str] = field(default_factory=dict)

    async def license(
        self,
        name: str,
        stored: str = "allowed",
        expression: str = "{0}",
        ecosystem: str = "npm",
    ) -> str:
        """A component with a license of this stored category; its SPDX id."""
        suffix = unique_suffix()
        spdx_id = f"Test-{name}-{suffix}"
        purl = f"pkg:{ecosystem}/{name.lower()}-{suffix}"
        component = Component(purl=purl, package_type=ecosystem, name=name)
        self.session.add(component)
        row = License(spdx_id=expression.format(spdx_id), name=name, category=stored)
        self.session.add(row)
        await self.session.flush()
        version = ComponentVersion(
            component_id=component.id, version="1", purl_with_version=f"{purl}@1"
        )
        self.session.add(version)
        await self.session.flush()
        self.session.add(ScanComponent(scan_id=self.scan_id, component_version_id=version.id))
        self.session.add(
            LicenseFinding(
                scan_id=self.scan_id,
                component_version_id=version.id,
                license_id=row.id,
                kind="declared",
            )
        )
        await self.session.commit()
        self.purls[name], self.ids[name] = f"{purl}@1", spdx_id
        return spdx_id

    async def policy(self, group: Team | None, **values: Any) -> LicensePolicy:
        row = LicensePolicy(
            organization_id=self.org_id, group_id=group.id if group else None, **values
        )
        self.session.add(row)
        await self.session.commit()
        await self.session.refresh(row)
        return row

    async def add(self, group: Team, spdx_id: str, **values: Any) -> Any:
        given = LicenseException(**{"spdx_id": spdx_id, "reason": "cleared", **values})
        return await add_license_exception(
            self.session, self.actor(group), team_id=group.id, exception=given
        )

    async def remove(self, group: Team, spdx_id: str, purl: str | None = None) -> Any:
        return await remove_license_exception(
            self.session,
            self.actor(group),
            team_id=group.id,
            spdx_id=spdx_id,
            component_purl=purl,
        )

    def actor(self, group: Team) -> Any:
        return principal_for(self.admin, team_ids=[group.id], role="group_admin")

    async def forbidden(self) -> set[str]:
        """The licenses that count for the gate, agreed on by all that judge."""
        result = await evaluate_gate(self.session, self.project.id)
        verdicts = await _component_verdicts_for_profile(
            self.session, project=self.project, scan_id=self.scan_id
        )
        purls = {
            row.id: row.purl_with_version
            for row in await self.session.scalars(
                select(ComponentVersion).where(ComponentVersion.id.in_(verdicts))
            )
        }
        found = {
            name
            for name, purl in self.purls.items()
            if any(purls[k] == purl and v.category == "forbidden" for k, v in verdicts.items())
        }
        assert result.forbidden_license_count == len(found)
        return found

    async def rows(self, group: Team) -> list[GroupLicenseException]:
        statement = select(GroupLicenseException).where(GroupLicenseException.group_id == group.id)
        return list(await self.session.scalars(statement.execution_options(populate_existing=True)))


async def _world(session: AsyncSession, depth: int = 1) -> World:
    org = await make_organization(session, policy_change_approval="off")
    groups: list[Team] = []
    for _ in range(depth):
        parent = groups[-1] if groups else None
        groups.append(await make_team(session, organization=org, parent=parent))
    admin = await make_user(session)
    project = await make_project(session, team=groups[-1])
    scan = await make_scan(session, project=project, status="succeeded")
    return World(session, org.id, groups, project, scan.id, admin)


# ---------------------------------------------------------------------------
# An exception changes only what it names
# ---------------------------------------------------------------------------


async def test_an_exception_leaves_the_policy_above_in_force(session: AsyncSession) -> None:
    world = await _world(session)
    (group,) = world.groups
    mit, unknown = await world.license("Mit"), await world.license("Unknown", "unknown")
    gpl, isc = await world.license("Gpl", "forbidden"), await world.license("Isc")
    await world.policy(
        None,
        category_overrides={mit: "forbidden", isc: "allowed"},
        unknown_license_category="forbidden",
        license_exceptions=[{"spdx_id": gpl, "reason": "r", "component_purl": world.purls["Gpl"]}],
        malicious_exceptions=[{"component_purl": "pkg:npm/m", "reason": "r"}],
    )
    before = await world.forbidden()
    assert before == {"Mit", "Unknown"}

    await world.add(group, isc)
    assert await world.forbidden() == before
    await world.add(group, unknown, component_purl=world.purls["Unknown"], expires_at=_soon())
    assert await world.forbidden() == {"Mit"}
    applied = await get_applied_policy(session, group.id)
    assert applied is not None
    assert applied.malicious_exceptions == [{"component_purl": "pkg:npm/m", "reason": "r"}]
    # The group has no policy, and the one above is not changed.
    stored = await get_effective_policy(session, team_id=group.id)
    assert stored is not None and stored.team_id is None
    await session.refresh(stored)
    assert len(stored.license_exceptions) == 1

    # A change above still reaches the group.
    stored.category_overrides = {mit: "allowed", isc: "allowed"}
    await session.commit()
    assert await world.forbidden() == set()

    await world.remove(group, unknown, world.purls["Unknown"])
    await world.remove(group, isc)
    assert await get_applied_policy(session, group.id) is stored


async def test_without_a_policy_the_stored_categories_stay(session: AsyncSession) -> None:
    """The catalog does not know these licenses: read again, none would be
    forbidden."""
    world = await _world(session)
    (group,) = world.groups
    await world.license("Stored", "forbidden")
    other = await world.license("Other", "forbidden")
    assert await world.forbidden() == {"Stored", "Other"}
    assert await get_applied_policy(session, group.id) is None

    await world.add(group, other, component_purl=world.purls["Other"], expires_at=_soon())
    assert await world.forbidden() == {"Stored"}
    applied = await get_applied_policy(session, group.id)
    pairs = {(world.ids[n], world.purls[n]) for n in ("Stored", "Other")}
    stored = await stored_license_categories(session, {name for name, _ in pairs})
    assert forbidden_pairs(pairs, applied, stored) == {(world.ids["Stored"], world.purls["Stored"])}

    await world.remove(group, other, world.purls["Other"])
    assert await get_applied_policy(session, group.id) is None
    assert await world.forbidden() == {"Stored", "Other"}


@pytest.mark.parametrize(
    ("expression", "forbidden"),
    [
        ("{0} AND MIT", False),
        ("{0} AND GPL-3.0-only", True),
        ("GPL-3.0-only OR {0}", False),
        # Not the license of the exception.
        ("{0}x AND MIT", True),
    ],
)
async def test_without_a_policy_an_exception_covers_its_part_of_an_expression(
    session: AsyncSession, expression: str, forbidden: bool
) -> None:
    world = await _world(session)
    part = await world.license("Part", "forbidden", expression)
    await world.add(world.groups[0], part)
    assert await world.forbidden() == ({"Part"} if forbidden else set())


async def test_without_a_policy_an_exception_never_makes_a_license_stricter(
    session: AsyncSession,
) -> None:
    world = await _world(session)
    part = await world.license("Part", "allowed", "{0} AND GPL-3.0-only")
    await world.add(world.groups[0], part)
    assert await world.forbidden() == set()


@pytest.mark.parametrize(
    ("expression", "stored", "excepted", "forbidden"),
    [
        # A part the catalog does not know can be what is forbidden.
        ("Named AND Unnamed", "forbidden", "Named", True),
        ("GPL-3.0-only AND Unnamed", "forbidden", "GPL-3.0-only", True),
        ("Named OR Unnamed", "forbidden", "Named", False),
        ("Named AND MPL-2.0", "forbidden", "Named", False),
        # The catalog has neither as forbidden, so it can be the other one.
        ("MIT AND MPL-2.0", "forbidden", "MIT", True),
        ("MPL-2.0", "forbidden", "MPL-2.0", False),
        ("GPL-3.0-only AND MIT", "forbidden", "GPL-3.0-only", False),
        # It cannot be read.
        ("Named AND (", "forbidden", "Named", True),
        ("GPL-3.0-only AND Unnamed", "conditional", "GPL-3.0-only", False),
        # The name after WITH is no license, so nothing is left without the base.
        ("GPL-2.0-only WITH Classpath-exception-2.0", "forbidden", "GPL-2.0-only", False),
        ("Named WITH Some-exception", "forbidden", "Named", False),
        ("(GPL-2.0-only WITH Some-exception) AND MIT", "forbidden", "GPL-2.0-only", False),
        ("GPL-2.0-only WITH Some-exception", "forbidden", "Some-exception", True),
        ("(GPL-2.0-only WITH Some-exception) AND Unnamed", "forbidden", "GPL-2.0-only", True),
        ("(GPL-2.0-only WITH Named) AND Named", "forbidden", "GPL-2.0-only", True),
        ("GPL-2.0-only WITH classpath-EXCEPTION-2.0", "forbidden", "GPL-2.0-only", False),
        ("GPL-2.0-only WITH linux-syscall-note", "forbidden", "GPL-2.0-only", False),
        # Any other name there counts as a license, however it is written.
        ("GPL-2.0-only WITH agpl-3.0-only", "forbidden", "GPL-2.0-only", True),
        ("GPL-2.0-only WITH AGPL-3.0+", "forbidden", "GPL-2.0-only", True),
        ("GPL-2.0-only WITH LicenseRef-Proprietary", "forbidden", "GPL-2.0-only", True),
        ("GPL-2.0-only AND (MIT WITH Commons-Clause)", "forbidden", "GPL-2.0-only", True),
        ("GPL-2.0-only WITH licenseref-Own-exception", "forbidden", "GPL-2.0-only", True),
        ("GPL-2.0-only WITH AGPL-3.0-With-Some-exception", "forbidden", "GPL-2.0-only", True),
        ("GPL-2.0-only WITH CAL-1.0-Combined-Work-Exception", "forbidden", "GPL-2.0-only", True),
        ("GPL-2.0-only WITH mpl-2.0-no-copyleft-exception", "forbidden", "GPL-2.0-only", True),
        ("GPL-2.0-only WITH (A-exception WITH B-exception)", "forbidden", "GPL-2.0-only", True),
        # Unless it is one, or can be what the whole is forbidden for.
        ("GPL-2.0-only WITH AGPL-3.0-only", "forbidden", "GPL-2.0-only", True),
        ("MIT WITH Some-condition", "forbidden", "MIT", True),
    ],
)
def test_without_a_policy_the_other_parts_stay_as_stored(
    expression: str, stored: str, excepted: str, forbidden: bool
) -> None:
    applied = AppliedPolicy(
        id=None,
        has_policy=False,
        category_overrides={},
        license_exceptions=[{"spdx_id": excepted, "reason": "r"}],
        malicious_exceptions=[],
        unknown_license_category="unknown",
        compound_operator_strategy={},
    )
    pair = (expression, "pkg:npm/a@1")
    found = forbidden_pairs({pair}, applied, {expression: stored})
    assert found == ({pair} if forbidden else set())


@pytest.mark.parametrize(("days", "reason"), [(None, "no_expiry"), (400, "expiry_too_far")])
async def test_without_a_policy_a_license_stored_as_forbidden_needs_an_expiry(
    session: AsyncSession, days: int | None, reason: str
) -> None:
    """The catalog does not know it: only its stored category says so."""
    world = await _world(session)
    (group,) = world.groups
    lic = await world.license("Lic", "conditional")
    values = {"expires_at": None if days is None else _soon(days)}
    await world.add(group, lic, **values)
    await session.execute(
        update(License).where(License.spdx_id == lic).values(category="forbidden")
    )
    await session.commit()
    assert await world.forbidden() == {"Lic"}
    listed = await list_license_exceptions(session, world.actor(group), team_id=group.id)
    (item,) = listed.license_exceptions
    assert (item.in_force, item.not_in_force_reason) == (False, reason)

    with pytest.raises(LicensePolicyValidationError, match="expiry"):
        await world.add(group, lic, **values)
    await world.add(group, lic, expires_at=_soon())
    assert await world.forbidden() == set()
    # A policy judges by the catalog and its own rules, not by the stored category.
    await world.policy(None, unknown_license_category="conditional")
    await world.add(group, lic, **values)
    # Also when a group without a policy is judged in the same call.
    other = await _world(session)
    session.add(
        GroupLicenseException(
            group_id=other.groups[0].id, spdx_id=lic, reason="r", time_limited=False
        )
    )
    await session.commit()
    applied = await get_applied_policies(session, [group.id, other.groups[0].id])
    assert isinstance(applied[group.id], AppliedPolicy)
    assert applied[other.groups[0].id] is None


async def test_a_component_left_out_of_the_build_does_not_count(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Left out is what would have counted without the scope: not a component
    whose license has an exception."""
    monkeypatch.setenv("DEPENDENCY_SCOPE_EXCLUDED_ENABLED", "true")
    world = await _world(session)
    await world.license("Counted", "forbidden", ecosystem="golang")
    excepted = await world.license("Excepted", "forbidden", ecosystem="golang")
    await world.add(world.groups[0], excepted, expires_at=_soon())
    assert await world.forbidden() == {"Counted"}

    await session.execute(
        update(ScanComponent)
        .where(ScanComponent.scan_id == world.scan_id)
        .values(dependency_scope=EXCLUDED_SCOPE)
    )
    scan = await session.get(Scan, world.scan_id)
    assert scan is not None
    scan.scan_metadata = {**scan.scan_metadata, SCOPE_RULE_KEY: scope_mark(scan.id)}
    await session.commit()
    assert (await evaluate_gate(session, world.project.id)).forbidden_license_count == 0
    versions = dict(
        (
            await session.execute(
                select(ComponentVersion.id, ComponentVersion.purl_with_version).where(
                    ComponentVersion.purl_with_version.in_(world.purls.values())
                )
            )
        )
        .tuples()
        .all()
    )
    left_out = await left_out_component_version_ids(
        session,
        project_id=world.project.id,
        scan_id=world.scan_id,
        excluded=frozenset(versions),
        epss_threshold=None,
        kev=False,
    )
    assert {versions[k] for k in left_out} == {world.purls["Counted"]}


# ---------------------------------------------------------------------------
# Several levels
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("middle", "low", "excepted"),
    [
        # The organization has a policy in each case. "beside": only exceptions.
        ("beside", "beside", {"Org", "Middle", "Low"}),
        ("policy", "beside", {"Middle", "Low"}),
        ("beside", "policy", {"Low"}),
        ("disabled", "beside", {"Org", "Low"}),
        ("beside", "disabled", {"Org", "Middle"}),
        ("none", "beside", {"Org", "Low"}),
    ],
)
async def test_exceptions_add_up_to_the_nearest_policy(
    session: AsyncSession, middle: str, low: str, excepted: set[str]
) -> None:
    world = await _world(session, depth=2)
    names = ("Org", "Middle", "Low")
    ids = {name: await world.license(name) for name in names}
    overrides = dict.fromkeys(ids.values(), "forbidden")

    def entry(name: str) -> list[dict[str, Any]]:
        return [{"spdx_id": ids[name], "reason": "r", "expires_at": _soon().isoformat()}]

    await world.policy(None, category_overrides=overrides, license_exceptions=entry("Org"))
    for name, group, kind in zip(names[1:], world.groups, (middle, low), strict=True):
        if kind == "beside":
            await world.add(group, ids[name], expires_at=_soon())
        elif kind != "none":
            await world.policy(
                group,
                category_overrides=overrides,
                license_exceptions=entry(name),
                enabled=kind == "policy",
            )
    assert await world.forbidden() == set(names) - excepted


async def test_exceptions_add_up_without_any_policy(session: AsyncSession) -> None:
    world = await _world(session, depth=3)
    ids = [await world.license(name, "forbidden") for name in ("A", "B", "C", "Kept")]
    for group, spdx_id in zip(world.groups, ids, strict=False):
        await world.add(group, spdx_id, expires_at=_soon())
    assert await world.forbidden() == {"Kept"}


async def test_an_exception_does_not_reach_a_sibling_or_the_group_above(
    session: AsyncSession,
) -> None:
    world = await _world(session, depth=2)
    top, low = world.groups
    lic = await world.license("Lic")
    policy = await world.policy(None, category_overrides={lic: "forbidden"})
    sibling = Team(
        organization_id=world.org_id,
        name="sibling",
        slug=f"sibling-{unique_suffix()}",
        parent_group_id=top.id,
    )
    session.add(sibling)
    await session.commit()
    await world.add(sibling, lic, expires_at=_soon())

    applied = await license_policy_service.get_applied_policies(
        session, [top.id, low.id, sibling.id]
    )
    assert applied[top.id] is policy and applied[low.id] is policy
    beside = applied[sibling.id]
    assert beside is not None and len(beside.license_exceptions) == 1
    assert policy.license_exceptions == []
    assert await world.forbidden() == {"Lic"}


async def test_a_moved_group_takes_its_exceptions_under_the_new_policy(
    session: AsyncSession,
) -> None:
    world = await _world(session, depth=2)
    top, low = world.groups
    mit, isc = await world.license("Mit"), await world.license("Isc")
    other = Team(organization_id=world.org_id, name="other", slug=f"other-{unique_suffix()}")
    session.add(other)
    await session.commit()
    await world.policy(top, category_overrides={mit: "forbidden"})
    await world.policy(other, category_overrides={isc: "forbidden"})
    await world.add(low, mit, expires_at=_soon())
    # No end, for a license that nothing forbids here.
    await world.add(low, isc)
    assert await world.forbidden() == set()

    root = await make_user(session, is_superuser=True)
    await group_service.reparent(
        session,
        actor=principal_for(root, role="super_admin"),
        group_id=low.id,
        new_parent_id=other.id,
    )
    await session.commit()
    assert await world.forbidden() == {"Isc"}


# ---------------------------------------------------------------------------
# Expiry
# ---------------------------------------------------------------------------


async def test_a_license_forbidden_above_needs_an_expiry_and_says_by_whom(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LICENSE_WAIVE_MAX_DAYS", "90")
    world = await _world(session, depth=2)
    top, low = world.groups
    by_org, by_top = await world.license("Org"), await world.license("Top")
    await world.policy(None, category_overrides={by_org: "forbidden"})
    for values in ({}, {"expires_at": _soon(91)}):
        with pytest.raises(LicensePolicyValidationError, match="of the organization"):
            await world.add(low, by_org, **values)
    await world.policy(top, category_overrides={by_top: "forbidden"})
    with pytest.raises(LicensePolicyValidationError, match=f"of group {top.id}"):
        await world.add(low, by_top)
    # The nearer policy does not forbid it.
    await world.add(low, by_org)
    await world.add(low, by_top, expires_at=_soon(89))
    assert len(await world.rows(low)) == 2


@pytest.mark.parametrize(
    ("days", "reason"),
    [(None, "no_expiry"), (4000, "expiry_too_far"), (30, None)],
    ids=["none", "far", "limited"],
)
async def test_an_exception_from_before_the_license_was_forbidden(
    session: AsyncSession, days: int | None, reason: str | None
) -> None:
    """It applies on only if its expiry is one a forbidden license may have."""
    world = await _world(session)
    (group,) = world.groups
    lic = await world.license("Lic", "conditional")
    policy = await world.policy(None, category_overrides={lic: "conditional"})
    await world.add(group, lic, expires_at=None if days is None else _soon(days))
    (item,) = (
        await list_license_exceptions(session, world.actor(group), team_id=group.id)
    ).license_exceptions
    assert item.in_force and item.not_in_force_reason is None

    policy.category_overrides = {lic: "forbidden"}
    await session.commit()
    assert await world.forbidden() == ({"Lic"} if reason else set())
    (item,) = (
        await list_license_exceptions(session, world.actor(group), team_id=group.id)
    ).license_exceptions
    assert (item.in_force, item.not_in_force_reason) == (reason is None, reason)


async def test_an_expired_exception_does_not_hide_a_longer_one(session: AsyncSession) -> None:
    world = await _world(session, depth=2)
    top, low = world.groups
    lic = await world.license("Lic")
    await world.policy(None, category_overrides={lic: "forbidden"})
    await world.add(top, lic, expires_at=_soon(60))
    await world.add(low, lic, expires_at=_soon(5))

    async def expire(group: Team) -> None:
        for row in await world.rows(group):
            row.expires_at = _soon(-1)
        await session.commit()

    await expire(low)
    assert await world.forbidden() == set()
    actor = world.actor(low)
    listed = await list_license_exceptions(session, actor, team_id=low.id)
    assert [e.not_in_force_reason for e in listed.license_exceptions] == ["expired", None]
    await expire(top)
    assert await world.forbidden() == {"Lic"}
    # Nothing is left of them: the policy is judged as it is stored.
    policy = await get_effective_policy(session, team_id=low.id)
    assert policy is not None and await get_applied_policy(session, low.id) is policy

    policy.license_exceptions = [
        {"spdx_id": lic, "reason": "r", "expires_at": _soon(days).isoformat()} for days in (-1, 1)
    ]
    await session.commit()
    listed = await list_license_exceptions(session, actor, team_id=low.id)
    assert [e.in_force for e in listed.license_exceptions] == [False, False, False, True]
    assert listed.license_exceptions[2].not_in_force_reason == "expired"


# ---------------------------------------------------------------------------
# With a policy of the group's own
# ---------------------------------------------------------------------------


async def test_a_group_with_a_policy_has_the_exception_in_it(session: AsyncSession) -> None:
    world = await _world(session)
    (group,) = world.groups
    lic = await world.license("Lic")
    policy = await world.policy(group, category_overrides={lic: "forbidden"})
    await world.add(group, lic, expires_at=_soon())
    assert await world.rows(group) == []
    assert [e["spdx_id"] for e in policy.license_exceptions] == [lic]
    assert await world.forbidden() == set()
    await world.remove(group, lic)
    assert policy.license_exceptions == []


@pytest.mark.parametrize("above", [True, False], ids=["policy above", "no policy"])
async def test_a_policy_written_replaces_the_groups_exceptions(
    session: AsyncSession, client: AsyncClient, above: bool
) -> None:
    """Add, read, leave one out, write back: what was left out applies no more."""
    world = await _world(session, depth=2)
    top, low = world.groups
    await make_membership(session, user=world.admin, team=low, role="group_admin")
    kept, dropped = await world.license("Kept"), await world.license("Dropped")
    upper = await world.license("Upper")
    overrides = dict.fromkeys((kept, dropped, upper), "forbidden")
    if above:
        await world.policy(None, category_overrides=overrides)
    await world.add(top, upper, expires_at=_soon())
    auth = {"Authorization": f"Bearer {create_access_token(subject=str(world.admin.id))}"}
    url = f"/v1/license-policies/teams/{low.id}"
    for spdx_id in (kept, dropped):
        body = {"spdx_id": spdx_id, "reason": "r", "expires_at": _soon().isoformat()}
        added = await client.post(f"{url}/exceptions", headers=auth, json=body)
        assert added.status_code == 200, added.text

    read = await client.get(url, headers=auth)
    assert read.status_code == 200, read.text
    assert read.json() == added.json()
    assert read.json()["policy_in_effect"] is above
    # What comes from above is not among those to write back.
    assert [e["spdx_id"] for e in read.json()["license_exceptions"]] == [kept, dropped]
    assert {e["spdx_id"] for e in read.json()["applied_exceptions"]} == {kept, dropped, upper}
    if above:
        assert await world.forbidden() == set()

    replaced = {
        "category_overrides": overrides,
        "license_exceptions": read.json()["license_exceptions"][:1],
    }
    written = await client.put(url, headers=auth, json=replaced)
    assert written.status_code == 200, written.text
    assert await world.rows(low) == []
    assert len(await world.rows(top)) == 1
    # With a policy of its own the group no longer takes those from above.
    assert await world.forbidden() == {"Dropped", "Upper"}
    after = (await client.get(url, headers=auth)).json()
    assert [(e["spdx_id"], e["source"]) for e in after["applied_exceptions"]] == [
        (kept, "policy")
    ]


async def test_a_change_after_the_policy_leaves_no_older_exception(session: AsyncSession) -> None:
    """A row beside a policy, as a portal of an earlier version leaves it during an
    upgrade."""
    world = await _world(session)
    (group,) = world.groups
    lic = await world.license("Lic")
    await world.add(group, lic, expires_at=_soon(60))
    row = await world.policy(group, category_overrides={lic: "forbidden"})
    # The policy replaced them, so one that is left does not apply.
    assert await world.forbidden() == {"Lic"}
    listed = await list_license_exceptions(session, world.actor(group), team_id=group.id)
    assert listed.license_exceptions == []
    await world.add(group, lic, expires_at=_soon(5))
    assert await world.rows(group) == []
    assert len(row.license_exceptions) == 1


@pytest.mark.parametrize("enabled", [True, False], ids=["enabled", "disabled"])
async def test_exceptions_left_beside_a_policy_of_an_earlier_version_do_not_apply(
    session: AsyncSession, enabled: bool
) -> None:
    """During an upgrade the earlier version writes a policy (its ``POST`` of an
    exception makes one too) and does not know the exceptions beside it."""
    world = await _world(session, depth=3)
    top, group, low = world.groups
    old, new, upper = [await world.license(n) for n in ("Old", "New", "Upper")]
    overrides = dict.fromkeys((old, new, upper), "forbidden")
    await world.policy(None, category_overrides=overrides)
    await world.add(top, upper, expires_at=_soon())
    await world.add(group, old, expires_at=_soon())
    assert await world.forbidden() == {"New"}

    entry = {"spdx_id": new, "reason": "r", "expires_at": _soon().isoformat()}
    await world.policy(
        group, enabled=enabled, category_overrides=overrides, license_exceptions=[entry]
    )
    # A disabled one leaves the group under the policy above, with its exceptions.
    assert await world.forbidden() == ({"Old", "Upper"} if enabled else {"Old", "New"})
    for reader in (group, low):
        listed = await list_license_exceptions(session, world.actor(reader), team_id=reader.id)
        assert [e.spdx_id for e in listed.license_exceptions] == [new if enabled else upper]

    # Without the policy, what it replaced does not come back.
    await delete_team_policy(session, world.actor(group), team_id=group.id)
    assert await world.rows(group) == []
    assert await world.forbidden() == {"Old", "New"}


async def test_removing_takes_it_out_of_both_places(session: AsyncSession) -> None:
    world = await _world(session)
    (group,) = world.groups
    lic = await world.license("Lic", "forbidden")
    await world.add(group, lic, expires_at=_soon())
    await world.policy(group, license_exceptions=[{"spdx_id": lic, "reason": "r"}])
    answer = await world.remove(group, lic)
    assert answer.license_exceptions == answer.applied_exceptions == []
    assert await world.rows(group) == []
    # Nothing left to remove is no error.
    assert (await world.remove(group, lic)).applied_exceptions == []


async def test_a_disabled_policy_of_the_group_takes_no_exception(session: AsyncSession) -> None:
    world = await _world(session, depth=2)
    top, low = world.groups
    lic = await world.license("Lic")
    await world.add(low, lic)
    await world.policy(low, enabled=False)
    with pytest.raises(LicensePolicyConflict, match="disabled"):
        await world.add(low, world.ids["Lic"], reason="changed")
    assert [r.reason for r in await world.rows(low)] == ["cleared"]
    # Removing is possible, and a disabled one above does not matter.
    await world.remove(low, lic)
    assert await world.rows(low) == []
    await session.execute(delete(LicensePolicy).where(LicensePolicy.group_id == low.id))
    await session.commit()
    await world.policy(top, enabled=False)
    await world.add(low, lic)
    assert len(await world.rows(low)) == 1


# ---------------------------------------------------------------------------
# Writing and reading
# ---------------------------------------------------------------------------


async def test_a_repeat_changes_the_exception_it_names(session: AsyncSession) -> None:
    world = await _world(session)
    (group,) = world.groups
    lic = await world.license("Lic")
    await world.add(group, lic)
    await world.add(group, lic, component_purl="pkg:npm/a@1")
    listed = await world.add(group, lic, reason="again", expires_at=_soon())
    assert [(e.component_purl, e.reason) for e in listed.applied_exceptions] == [
        (None, "again"),
        ("pkg:npm/a@1", "cleared"),
    ]
    row = next(r for r in await world.rows(group) if r.component_purl is None)
    assert row.time_limited and row.created_by_user_id == world.admin.id
    await world.remove(group, lic)
    assert [r.component_purl for r in await world.rows(group)] == ["pkg:npm/a@1"]


@pytest.mark.parametrize("change", ["add", "remove", "put", "delete"])
async def test_changes_of_a_group_at_the_same_time_follow_each_other(
    session: AsyncSession, change: str
) -> None:
    world = await _world(session)
    (group,) = world.groups
    if change == "delete":
        await world.policy(group)
    actor, group_id = world.actor(group), group.id
    payload = LicensePolicyUpsertIn()
    calls: dict[str, Callable[[AsyncSession], Awaitable[Any]]] = {
        "add": lambda s: add_license_exception(
            s, actor, team_id=group_id, exception=LicenseException(spdx_id="B", reason="r")
        ),
        "remove": lambda s: remove_license_exception(s, actor, team_id=group_id, spdx_id="A"),
        "put": lambda s: upsert_team_policy(s, actor, team_id=group_id, payload=payload),
        "delete": lambda s: delete_team_policy(s, actor, team_id=group_id),
    }
    other_engine = create_async_engine(database_url(), future=True)
    try:
        async with AsyncSession(other_engine, expire_on_commit=False) as other:
            # A change that has not committed yet.
            await license_policy_service._lock_group(session, group_id)
            session.add(
                GroupLicenseException(
                    group_id=group_id, spdx_id="A", reason="r", time_limited=False
                )
            )
            await session.flush()
            waiting = asyncio.ensure_future(calls[change](other))
            done, _ = await asyncio.wait({waiting}, timeout=1)
            assert not done
            await session.commit()
            await asyncio.wait_for(waiting, timeout=20)
    finally:
        await other_engine.dispose()
    left = {row.spdx_id for row in await world.rows(group)}
    assert left == ({"A", "B"} if change == "add" else set())


async def test_a_policy_waits_for_the_organization_before_it_holds_the_group(
    session: AsyncSession,
) -> None:
    """A move of the group locks both in this order. A policy that held the group
    first and then waited for the organization would stop both for good."""
    world = await _world(session)
    (group,) = world.groups
    actor, group_id = world.actor(group), group.id
    organization_id = group.organization_id
    other_engine = create_async_engine(database_url(), future=True)
    try:
        async with AsyncSession(other_engine, expire_on_commit=False) as other:
            await session.execute(
                select(Organization.id).where(Organization.id == organization_id).with_for_update()
            )
            waiting = asyncio.ensure_future(
                upsert_team_policy(
                    other, actor, team_id=group_id, payload=LicensePolicyUpsertIn(name="new")
                )
            )
            done, _ = await asyncio.wait({waiting}, timeout=1)
            assert not done
            # Free, as the policy does not hold it yet.
            await session.execute(
                select(Team.id).where(Team.id == group_id).with_for_update(nowait=True)
            )
            await session.commit()
            assert (await asyncio.wait_for(waiting, timeout=20)).name == "new"
    finally:
        await other_engine.dispose()


async def test_a_policy_that_waits_too_long_answers_as_a_move_does(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(license_policy_service, "_LOCK_TIMEOUT_SECONDS", 0.2)
    world = await _world(session)
    (group,) = world.groups
    actor, group_id = world.actor(group), group.id
    organization_id = group.organization_id
    other_engine = create_async_engine(database_url(), future=True)
    try:
        async with AsyncSession(other_engine, expire_on_commit=False) as other:
            await session.execute(
                select(Organization.id).where(Organization.id == organization_id).with_for_update()
            )
            save = upsert_team_policy(
                other, actor, team_id=group_id, payload=LicensePolicyUpsertIn(name="new")
            )
            with pytest.raises(LicensePolicyBusy) as busy:
                await asyncio.wait_for(save, timeout=20)
            assert busy.value.status_code == GroupHierarchyBusy.status_code == 503
            await session.rollback()
            # Nothing was written, and the session is usable again.
            assert not list(
                await other.scalars(select(LicensePolicy).where(LicensePolicy.team_id == group_id))
            )
    finally:
        await other_engine.dispose()


async def test_a_disabled_policy_shows_the_malicious_exceptions_it_would_bring_back(
    session: AsyncSession,
) -> None:
    def entry(name: str, days: float) -> dict[str, str]:
        ends = _soon(days).isoformat()
        return {"component_purl": f"pkg:npm/{name}", "reason": "r", "expires_at": ends}

    world = await _world(session)
    (group,) = world.groups
    # One entry is not of the form the API writes; it is left out.
    kept = [entry("ended", -1), "broken", entry("live", 2)]
    row = await world.policy(group, enabled=False, malicious_exceptions=kept)

    async def shown() -> TeamLicensePolicyOut:
        return await get_policy(session, world.actor(group), team_id=group.id)

    def names(entries: list[dict[str, Any]]) -> list[str]:
        return [e["component_purl"] for e in entries]

    # No policy applies, yet there is an answer.
    found = await shown()
    assert not found.policy_in_effect
    assert names(found.own_malicious_exceptions) == ["pkg:npm/live"]
    # Under the organization's policy: that one's are not the team's.
    await world.policy(None, malicious_exceptions=[entry("above", 2)])
    found = await shown()
    assert names(found.malicious_exceptions) == ["pkg:npm/above"]
    assert names(found.own_malicious_exceptions) == ["pkg:npm/live"]
    row.enabled, row.malicious_exceptions = True, [entry("live", 2)]
    await session.commit()
    assert names((await shown()).own_malicious_exceptions) == ["pkg:npm/live"]
    # Without any that still apply, no policy is no answer, as before.
    row.enabled, row.malicious_exceptions = False, [entry("ended", -1)]
    await session.execute(
        delete(LicensePolicy).where(
            LicensePolicy.team_id.is_(None), LicensePolicy.organization_id == world.org_id
        )
    )
    await session.commit()
    with pytest.raises(LicensePolicyNotFound):
        await shown()


@pytest.mark.parametrize(
    ("expression", "excepted", "category"),
    [
        ("Named", "Named", "allowed"),
        ("Named AND Unnamed", "Named", "unknown"),
        ("Named WITH Unnamed", "Named", "unknown"),
        ("Named AND MIT", "Named", "allowed"),
        ("Named OR Unnamed", "Named", "allowed"),
        ("Named WITH Some-exception", "Named", "allowed"),
        ("GPL-3.0-only AND Named", "Named", "unknown"),
    ],
)
def test_an_unknown_part_keeps_an_unknown_expression_unknown(
    expression: str, excepted: str, category: str
) -> None:
    applied = AppliedPolicy(
        id=None,
        has_policy=False,
        category_overrides={},
        license_exceptions=[{"spdx_id": excepted, "reason": "r"}],
        malicious_exceptions=[],
        unknown_license_category="unknown",
        compound_operator_strategy={},
    )
    assert _with_exceptions(expression, None, "unknown", applied) == category


async def test_a_change_of_the_organizations_policy_keeps_what_the_one_before_wrote(
    session: AsyncSession,
) -> None:
    def entry(name: str, days: float) -> dict[str, str]:
        ends = _soon(days).isoformat()
        return {"component_purl": f"pkg:npm/{name}", "reason": "r", "expires_at": ends}

    world = await _world(session)
    policy = await world.policy(None, malicious_exceptions=[entry("ended", -1)])
    actor, organization_id = principal_for(world.admin, role="super_admin"), world.org_id
    payload = LicensePolicyUpsertIn(name="later")
    other_engine = create_async_engine(database_url(), future=True)
    try:
        async with AsyncSession(other_engine, expire_on_commit=False) as other:
            policy.malicious_exceptions = [entry("ended", -1), entry("new", 2)]
            await session.flush()
            waiting = asyncio.ensure_future(
                upsert_org_policy(other, actor, organization_id=organization_id, payload=payload)
            )
            done, _ = await asyncio.wait({waiting}, timeout=1)
            assert not done
            await session.commit()
            kept = (await asyncio.wait_for(waiting, timeout=20)).malicious_exceptions
    finally:
        await other_engine.dispose()
    assert [item["component_purl"] for item in kept] == ["pkg:npm/new"]


async def test_the_same_exception_added_twice_at_once_is_a_conflict(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = await _world(session)
    (group,) = world.groups
    await world.add(group, "A")

    async def before_the_other(*_: Any) -> None:
        return None

    monkeypatch.setattr(license_policy_service, "_own_exception", before_the_other)
    with pytest.raises(LicensePolicyConflict, match="at the same time"):
        await world.add(group, "A", reason="b")


async def test_the_number_of_exceptions_is_bounded(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(license_policy_service, "_MAX_EXCEPTIONS", 2)
    world = await _world(session)
    (group,) = world.groups
    await world.add(group, "A")
    await world.add(group, "B")
    with pytest.raises(license_policy_service.LicensePolicyError, match="exceeds 2"):
        await world.add(group, "C")
    await world.add(group, "B", reason="again")
    assert len(await world.rows(group)) == 2


async def test_only_an_admin_of_the_group_writes_and_nothing_above_is_removed(
    session: AsyncSession,
) -> None:
    world = await _world(session, depth=2)
    top, low = world.groups
    lic = await world.license("Lic", "forbidden")
    await world.add(top, lic, expires_at=_soon())
    listed = await world.remove(low, lic)
    assert [(e.group_id, e.in_force) for e in listed.applied_exceptions] == [(top.id, True)]
    # Read, changed and written back, a policy takes nothing from above with it.
    assert listed.license_exceptions == []
    assert await world.forbidden() == set()
    developer = principal_for(world.admin, team_ids=[low.id], role="developer")
    with pytest.raises(LicensePolicyForbidden):
        await remove_license_exception(session, developer, team_id=low.id, spdx_id=lic)
    exception = LicenseException(spdx_id=lic, reason="r")
    with pytest.raises(LicensePolicyForbidden):
        await add_license_exception(session, developer, team_id=low.id, exception=exception)
    with pytest.raises(LicensePolicyForbidden):
        await list_license_exceptions(session, principal_for(world.admin), team_id=low.id)


async def test_each_write_is_audited_for_the_group(session: AsyncSession) -> None:
    world = await _world(session)
    (group,) = world.groups
    await world.add(group, "A")
    await world.add(group, "A", reason="again")
    await world.remove(group, "A")
    rows = await session.scalars(
        select(AuditLog)
        .where(
            AuditLog.target_table == "group_license_exceptions", AuditLog.team_id == group.id
        )
        .order_by(AuditLog.created_at)
    )
    assert [row.action.rsplit(".", 1)[-1] for row in rows] == ["create", "update", "delete"]


def test_each_write_asks_for_the_gate_of_the_groups_projects() -> None:
    from services.gate_verdict_triggers import WATCHED_TABLES, _reach_of

    group_id = uuid.uuid4()
    row = GroupLicenseException(group_id=group_id, spdx_id="A", reason="r", time_limited=False)
    reach = _reach_of(row, WATCHED_TABLES["group_license_exceptions"])
    assert reach.groups == {group_id} and not reach.everything


async def test_the_answer_without_a_policy_has_every_field_of_one(session: AsyncSession) -> None:
    world = await _world(session)
    (group,) = world.groups
    await world.add(group, "A")
    answer = await world.add(group, "B")
    first, last = await world.rows(group)
    assert (answer.id, answer.organization_id, answer.team_id) == (group.id, world.org_id, group.id)
    assert (answer.created_at, answer.updated_at) == (first.created_at, last.updated_at)
    assert not answer.policy_in_effect and answer.enabled
    assert [e["spdx_id"] for e in answer.license_exceptions] == ["A", "B"]
    await world.remove(group, "A")
    actor = world.actor(group)
    left = await get_policy(session, actor, team_id=group.id)
    assert [e["spdx_id"] for e in left.license_exceptions] == ["B"]
    empty = await world.remove(group, "B")
    assert empty.license_exceptions == [] and empty.created_at is not None
    with pytest.raises(LicensePolicyNotFound):
        await get_policy(session, actor, team_id=group.id)


async def test_exceptions_of_a_group_above_are_no_policy_of_the_team(
    session: AsyncSession,
) -> None:
    world = await _world(session, depth=2)
    top, low = world.groups
    await world.add(top, "A")
    with pytest.raises(LicensePolicyNotFound):
        await get_policy(session, world.actor(low), team_id=low.id)


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as found:
        yield found


async def test_the_routes(session: AsyncSession, client: AsyncClient) -> None:
    world = await _world(session)
    (group,) = world.groups
    await make_membership(session, user=world.admin, team=group, role="group_admin")
    lic = await world.license("Lic")
    policy = await world.policy(None, category_overrides={lic: "forbidden"})
    url = f"/v1/license-policies/teams/{group.id}/exceptions"
    auth = {"Authorization": f"Bearer {create_access_token(subject=str(world.admin.id))}"}

    call: Callable[..., Any] = client.request
    assert (await call("GET", url)).status_code == 401
    stranger = await make_user(session)
    token = create_access_token(subject=str(stranger.id))
    refused = await call("GET", url, headers={"Authorization": f"Bearer {token}"})
    assert refused.status_code == 403

    body = {"spdx_id": lic, "reason": "cleared"}
    assert (await call("POST", url, headers=auth, json=body)).status_code == 422
    body["expires_at"] = _soon().isoformat()
    added = await call("POST", url, headers=auth, json=body)
    assert added.status_code == 200, added.text
    # The answer is the policy the group is under, with the group's exception.
    under = added.json()
    assert (under["id"], under["team_id"]) == (str(policy.id), None)
    assert under["category_overrides"] == {lic: "forbidden"} and under["policy_in_effect"]
    assert [e["spdx_id"] for e in under["license_exceptions"]] == [lic]
    (item,) = under["applied_exceptions"]
    assert (item["group_id"], item["source"], item["in_force"]) == (str(group.id), "group", True)
    assert (await call("GET", url.removesuffix("/exceptions"), headers=auth)).json() == under
    listed = await call("GET", url, headers=auth)
    assert listed.json() == {"team_id": str(group.id), "license_exceptions": [item]}
    removed = await call("DELETE", url, headers=auth, params={"spdx_id": lic})
    assert removed.status_code == 200
    assert removed.json() == {**under, "license_exceptions": [], "applied_exceptions": []}

    await world.policy(group, enabled=False)
    conflict = await call("POST", url, headers=auth, json=body)
    assert conflict.status_code == 409
    assert conflict.headers["content-type"].startswith("application/problem+json")


# ---------------------------------------------------------------------------
# An exception names one license, not an expression
# ---------------------------------------------------------------------------

EXPRESSION = "GPL-2.0-only AND MIT"


def _beside(group: Team, spdx_id: str) -> GroupLicenseException:
    return GroupLicenseException(
        group_id=group.id, spdx_id=spdx_id, reason="r", time_limited=False
    )


def _entry(spdx_id: str, purl: str | None = None, days: float = 30) -> dict[str, Any]:
    ends = _soon(days).isoformat()
    return {"spdx_id": spdx_id, "reason": "r", "expires_at": ends, "component_purl": purl}


@pytest.mark.parametrize(
    ("spdx_id", "names"),
    [
        (EXPRESSION, ("GPL-2.0-only", "MIT")),
        ("GPL-2.0-only OR MIT", ("GPL-2.0-only", "MIT")),
        (
            "GPL-2.0-only WITH Classpath-exception-2.0",
            ("GPL-2.0-only", "Classpath-exception-2.0"),
        ),
        ("(MIT)", ("MIT",)),
        ("MIT", None),
        ("MIT/X11", None),
        ("Apache License 2.0", None),
    ],
)
async def test_a_new_exception_names_one_license(
    session: AsyncSession, spdx_id: str, names: tuple[str, ...] | None
) -> None:
    world = await _world(session)
    (group,) = world.groups
    root = principal_for(await make_user(session, is_superuser=True))
    entry = _entry(spdx_id)

    async def org(values: dict[str, Any]) -> Any:
        return await upsert_org_policy(
            session, root, organization_id=world.org_id,
            payload=LicensePolicyUpsertIn(license_exceptions=[LicenseException(**values)]),
        )  # fmt: skip

    async def team(values: dict[str, Any]) -> Any:
        return await upsert_team_policy(
            session, world.actor(group), team_id=group.id,
            payload=LicensePolicyUpsertIn(license_exceptions=[LicenseException(**values)]),
        )  # fmt: skip

    async def one(values: dict[str, Any]) -> Any:
        return await world.add(group, **values)

    for write in (one, team, org):
        if names is None:
            assert await write(entry)
            continue
        with pytest.raises(LicenseExceptionNotOneLicense) as refused:
            await write(entry)
        assert refused.value.status_code == 422
        assert refused.value.licenses == names
        assert ", ".join(names) in str(refused.value)


@pytest.mark.parametrize("place", ["own policy", "beside it", "the policy above", "disabled"])
async def test_a_save_takes_an_expression_that_is_stored(session: AsyncSession, place: str) -> None:
    """The editor sends back what the team is shown, also from the policy above."""
    world = await _world(session)
    (group,) = world.groups
    stored = _entry(EXPRESSION)
    if place == "beside it":
        session.add(_beside(group, EXPRESSION))
        await session.commit()
    else:
        await world.policy(
            None if place == "the policy above" else group,
            license_exceptions=[stored],
            enabled=place != "disabled",
        )

    async def save(*entries: dict[str, Any]) -> LicensePolicy:
        return await upsert_team_policy(
            session, world.actor(group), team_id=group.id,
            payload=LicensePolicyUpsertIn(name="n", license_exceptions=list(entries)),
        )  # fmt: skip

    for new in (_entry("MIT AND ISC"), _entry(EXPRESSION, "pkg:npm/a@1")):
        with pytest.raises(LicenseExceptionNotOneLicense):
            await save(stored, new)
    # Another expiry is still the same entry.
    later = _entry(EXPRESSION, days=40)
    row = await save(later, _entry("MIT"))
    assert [e["spdx_id"] for e in row.license_exceptions] == [EXPRESSION, "MIT"]
    # Added on its own it is refused, stored or not, and it can be removed.
    with pytest.raises(LicenseExceptionNotOneLicense):
        await world.add(group, EXPRESSION)
    await world.remove(group, EXPRESSION)
    with pytest.raises(LicenseExceptionNotOneLicense):
        await save(later)


async def test_a_stored_expression_is_that_of_its_component(session: AsyncSession) -> None:
    world = await _world(session)
    (group,) = world.groups
    stored, bracketed = _entry(EXPRESSION, "pkg:npm/a@1"), _entry("(MIT)")
    await world.policy(group, license_exceptions=[stored, bracketed])
    actor = world.actor(group)
    group_id = group.id

    async def save(*entries: dict[str, Any]) -> LicensePolicy:
        given = [LicenseException(**entry) for entry in entries]
        payload = LicensePolicyUpsertIn(license_exceptions=given)
        return await upsert_team_policy(session, actor, team_id=group_id, payload=payload)

    with pytest.raises(LicenseExceptionNotOneLicense):
        await save(_entry(EXPRESSION))
    assert len((await save(stored, bracketed)).license_exceptions) == 2


async def test_a_stored_expression_is_shown_as_not_in_force(session: AsyncSession) -> None:
    world = await _world(session, depth=2)
    above, below = world.groups
    stored = [_entry(name) for name in (EXPRESSION, "MIT", "GPL, MIT")]
    await world.policy(None, license_exceptions=stored)
    session.add(_beside(above, "MIT OR ISC"))
    session.add(_beside(below, "ISC"))
    session.add(_beside(below, "Apache License 2.0"))
    await session.commit()
    found = await list_license_exceptions(session, world.actor(below), team_id=below.id)
    assert {e.spdx_id: (e.in_force, e.not_in_force_reason) for e in found.license_exceptions} == {
        EXPRESSION: (False, "expression"),
        "MIT": (True, None),
        "MIT OR ISC": (False, "expression"),
        "ISC": (True, None),
        "GPL, MIT": (False, "unreadable"),
        "Apache License 2.0": (False, "unreadable"),
    }


async def test_the_route_names_the_licenses_after_it_checks_the_permission(
    session: AsyncSession, client: AsyncClient
) -> None:
    world = await _world(session)
    (group,) = world.groups
    admin, member = world.admin, await make_user(session)
    await make_membership(session, user=admin, team=group, role="group_admin")
    await make_membership(session, user=member, team=group, role="developer")
    outsider = await make_user(session)
    body = {"spdx_id": EXPRESSION, "reason": "r"}
    exceptions = f"/v1/license-policies/teams/{group.id}/exceptions"
    policy = f"/v1/license-policies/teams/{group.id}"

    async def codes(user: User) -> list[int]:
        headers = {"Authorization": f"Bearer {create_access_token(subject=str(user.id))}"}
        added = await client.post(exceptions, json=body, headers=headers)
        saved = await client.put(policy, json={"license_exceptions": [body]}, headers=headers)
        if added.status_code == 422:
            for answer in (added, saved):
                assert answer.json()["exception_licenses"] == ["GPL-2.0-only", "MIT"]
        return [added.status_code, saved.status_code]

    assert await codes(admin) == [422, 422]
    assert await codes(member) == [403, 403]
    assert await codes(outsider) == [403, 403]
    gone = f"/v1/license-policies/teams/{uuid.uuid4()}/exceptions"
    headers = {"Authorization": f"Bearer {create_access_token(subject=str(admin.id))}"}
    assert (await client.post(gone, json=body, headers=headers)).status_code == 404
