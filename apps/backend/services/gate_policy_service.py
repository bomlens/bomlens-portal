# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Resolving a build-gate policy for a project.

Sources, most specific first: every group between the project and the root of
its group tree (nearest first), then the organization default, then the
environment variable, then the built-in default. Each field falls through
independently, so a group that pins one threshold does not inherit the rest
from itself; it inherits them from its parent group (or, with no ancestor
row, the organization) exactly as if it had written no row at all.

Group-hierarchy generalisation (Phase 3): groups nest without limit
(migrations 0090/0091). What used to be a fixed two-tier fall-through (team,
then organization) is now a walk of the group's own ancestor chain, with the
organization default as the chain's fixed last stop rather than a
special-cased second tier. A deployment that never nests a group below the
root sees byte-for-byte the old two-tier behaviour, because a root group's
chain has exactly one entry.

The reason every field is nullable rather than defaulted lives here. A policy
row with defaults filled in would mean "this group has decided everything",
which is almost never true: a group writes a row to change one thing. Storing
NULL for the rest keeps an ancestor's later change flowing through to it,
which is what inheritance is for.

Nothing in this module fails a lookup. A deployment with no rows, an
unreachable organization, a malformed value that the database somehow admitted
all resolve to the environment answer, because a gate that cannot read its
policy must fall back to the behaviour it had before the policy existed rather
than open or close on its own.
"""

from __future__ import annotations

import uuid
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import ARRAY, func, literal, or_, select
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from core.authz import can_access_group, super_admin_reaches
from core.security import _ROLE_PRIORITY, CurrentUser
from models import GatePolicy, Organization, Project, Team
from schemas.gate_policy import GatePolicyUpsertIn
from services.approval_core import is_lock_busy
from services.gate_policy_judgment import (
    GateRowValues,
    deployment_fallback,
    judge_gate,
)
from services.policy_change_gate import (
    OFF,
    REQUESTED,
    CheckPolicyBusy,
    CheckPolicyForbidden,
    Judgment,
    WriteResult,
    administers_every,
    lock_organization,
    needs_request,
    raise_revision,
    recheck_revision,
    refuse_unless_requests_enabled,
)

log = structlog.get_logger("services.gate_policy")

_BUSY_MESSAGE = "another policy change holds the organization; try again"


class GatePolicyError(Exception):
    """Base for the failures the router turns into Problem Details."""


class GatePolicyForbidden(GatePolicyError):
    """Caller may not write at this scope."""


class GatePolicyScopeNotFound(GatePolicyError):
    """The team or organization does not exist, or is hidden from the caller."""


#: Problem ``type`` for a visible team that has written no row of its own.
#: Separate from the plain 404 the scope check answers, because the two ask
#: for opposite reactions: "no row" means render the inherited values, while a
#: missing or hidden team means the caller has the wrong id. A client that
#: read every 404 as an empty policy would show a team as following its
#: organization when it was never allowed to see the team at all.
GATE_POLICY_NOT_SET_TYPE = "https://docs.trustedoss.io/errors/gate-policy-not-set"

#: Problem ``type`` for a write whose precondition no longer holds: the row
#: changed (or appeared) after the caller read it.
GATE_POLICY_CONFLICT_TYPE = "https://docs.trustedoss.io/errors/gate-policy-conflict"


class GatePolicyConflict(GatePolicyError):
    """The caller's ``If-Match`` / ``If-None-Match`` no longer describes the row."""

    type_uri = GATE_POLICY_CONFLICT_TYPE


@dataclass(frozen=True)
class WritePrecondition:
    """What the caller believed the row looked like when it started editing.

    Built from the request headers by the router. Both fields empty means the
    caller sent neither header, and the write goes through as it always has:
    clients written before the precondition existed keep working.

    ``if_match`` holds opaque entity tags with quotes and any ``W/`` prefix
    stripped; ``"*"`` stands for "any existing row". ``if_none_match_any`` is
    ``If-None-Match: *``, which is how a caller that read "no row yet" asks to
    create one without replacing a row somebody else created meanwhile.
    """

    if_match: tuple[str, ...] | None = None
    if_none_match_any: bool = False


def gate_policy_etag(row: GatePolicy) -> str:
    """The entity tag of one row, unquoted.

    Derived from ``updated_at`` in whole microseconds, which is the column's
    own resolution, so the tag round-trips exactly and needs no extra column.
    Every write moves ``updated_at`` forward (see ``_upsert``),
    so two saves never share a tag.
    """
    stamp = row.updated_at
    if stamp.tzinfo is None:  # pragma: no cover - the column is timestamptz
        stamp = stamp.replace(tzinfo=UTC)
    delta = stamp - datetime(1970, 1, 1, tzinfo=UTC)
    return str(delta // timedelta(microseconds=1))


def _check_precondition(existing: GatePolicy | None, precondition: WritePrecondition) -> None:
    if precondition.if_none_match_any and existing is not None:
        raise GatePolicyConflict(
            "a gate policy already exists at this scope; read it and retry with If-Match"
        )
    if precondition.if_match is None:
        return
    if existing is None:
        raise GatePolicyConflict(
            "the gate policy this write was based on no longer exists; read it again"
        )
    if "*" in precondition.if_match:
        return
    if gate_policy_etag(existing) not in precondition.if_match:
        raise GatePolicyConflict(
            "the gate policy changed after it was read; read it again and reapply the edit"
        )


async def _may_administer_team(
    session: AsyncSession, actor: CurrentUser, team_id: uuid.UUID
) -> bool:
    """Whether ``actor`` may write the policy of ``team_id``.

    Rank rather than equality. Asking "is this grade team_admin" would answer
    no for any grade added above it later, and the same phrasing elsewhere in
    the codebase had to be corrected once a grade was added below.
    """
    if await super_admin_reaches(session, actor, team_id):
        return True
    grade = actor.team_roles.get(team_id)
    if grade is None:
        return False
    return _ROLE_PRIORITY.get(grade, 0) >= _ROLE_PRIORITY["group_admin"]


@dataclass(frozen=True)
class GateFieldSource:
    """Where one resolved field's value came from, service-layer / name-free.

    ``group_ids`` lists the CONTRIBUTING groups, nearest-to-the-project first.
    A fall-through field (``epss_threshold``, ``reachable_critical_only``,
    ``malicious_blocks``) has at most one entry: the single nearest ancestor
    whose row set it, exactly the group whose row an operator would edit to
    change it. ``approval_required_statuses`` is a union, so it may have more
    than one when several ancestors at different depths each added at least
    one status name.

    ``organization_contributed`` is meaningful only for the union field: True
    when the org-default row ALSO added a status name beyond whatever
    ``group_ids`` contributed. It is always False for a fall-through field,
    because a fall-through field with any group contributor never consults
    the organization at all (the nearest non-null wins outright); an
    organization-only fall-through value is represented by this dataclass
    being ABSENT from ``ResolvedGatePolicy.sources`` (see that field's own
    docstring: "group" vs "organization" vs "deployment" is a presence/shape
    test, not a stored enum, at this layer).
    """

    group_ids: tuple[uuid.UUID, ...] = ()
    organization_contributed: bool = False


@dataclass(frozen=True)
class ResolvedGatePolicy:
    """What the gate should apply, after the fall-through.

    ``None`` on a field means "no policy decided this", and the caller uses its
    environment answer. Keeping the distinction here rather than resolving it
    to a value lets the caller's existing defaults stay the single place those
    defaults are written.
    """

    epss_threshold: float | None = None
    reachable_critical_only: bool | None = None
    malicious_blocks: bool | None = None
    #: Statuses one person may not reach alone. Empty and None both mean the
    #: same thing to the caller, but the field stays optional so the fall
    #: through works the way the others do.
    approval_required_statuses: list[str] | None = None
    #: Field name -> where it came from. A field no policy decided (fell all
    #: the way through to the environment answer) is ABSENT from this dict,
    #: callers report that case as "deployment" themselves (see
    #: ``api.v1.gate_policies.effective_policy_endpoint``), rather than this
    #: dataclass inventing a group-less, org-less sentinel value for it.
    sources: Mapping[str, GateFieldSource] = field(default_factory=dict)
    #: The project's own group's ancestor chain, nearest first, AS RESOLVED
    #: (i.e. exactly the ids ``pick()``/the union walked, not every group
    #: that exists, just the ones between the project and the root). Absent
    #: (empty) when the project itself could not be resolved. Exists so a
    #: caller building a UI breadcrumb for ``sources`` (which only names the
    #: groups that CONTRIBUTED a value) can still place them within the full
    #: chain without a second lookup of "what is this project's group tree".
    chain: tuple[uuid.UUID, ...] = ()

    @property
    def is_empty(self) -> bool:
        return (
            self.epss_threshold is None
            and self.reachable_critical_only is None
            and self.malicious_blocks is None
            and self.approval_required_statuses is None
        )


_EMPTY = ResolvedGatePolicy()


async def resolve_for_project(
    session: AsyncSession, project_id: uuid.UUID
) -> ResolvedGatePolicy:
    """Return the policy that applies to ``project_id``."""
    return (await resolve_for_projects(session, [project_id]))[project_id]


async def resolve_for_projects(
    session: AsyncSession, project_ids: Collection[uuid.UUID]
) -> dict[uuid.UUID, ResolvedGatePolicy]:
    """The policy that applies to each of ``project_ids``.

    One query for the projects' group chains (their own group's id + ancestor
    ``path`` + organization), one for every candidate row (every ancestor's +
    the organization defaults). The gate runs on every CI poll and the
    dashboard judges a whole portfolio, so this stays at two round trips
    regardless of how deep the group tree is and how many projects are asked
    for. The ids go as one array: a portfolio can hold more projects than a
    statement may have parameters.
    """
    scopes = {
        project_id: (group_id, path, organization_id)
        for project_id, group_id, path, organization_id in (
            await session.execute(
                select(Project.id, Team.id, Team.path, Team.organization_id)
                .join(Project, Project.team_id == Team.id)
                .where(Project.id == func.any(_ids(project_ids)))
            )
        ).all()
    }
    # A project that vanished between the caller's check and here has no
    # policy to apply, and the caller's environment answer stands.
    resolved = dict.fromkeys(project_ids, _EMPTY)
    if not scopes:
        return resolved

    # Nearest first: the project's own group, then its parent, ... up to (not
    # including) the root. ``path`` is root-first (the DB trigger's
    # convention), so nearest-first is the reverse. The organization default
    # is not in this list; it is the chain's fixed last stop, handled
    # separately (its ``group_id`` is NULL, never a member of a group chain).
    chains = {
        project_id: (group_id, *reversed(list(path)))
        for project_id, (group_id, path, _) in scopes.items()
    }
    rows = (
        await session.execute(
            select(GatePolicy).where(
                GatePolicy.organization_id == func.any(_ids({o for _, _, o in scopes.values()})),
                # The organization default has a NULL group, which no list of
                # ids matches; left out, the fall-through would silently stop
                # at the nearest ancestor row.
                or_(
                    GatePolicy.team_id == func.any(_ids({g for c in chains.values() for g in c})),
                    GatePolicy.team_id.is_(None),
                ),
            )
        )
    ).scalars().all()
    by_organization: dict[uuid.UUID, list[GatePolicy]] = {}
    for row in rows:
        by_organization.setdefault(row.organization_id, []).append(row)
    for project_id, chain in chains.items():
        resolved[project_id] = _resolve_chain(
            chain, by_organization.get(scopes[project_id][2], [])
        )
    return resolved


def _ids(values: Collection[uuid.UUID]) -> Any:
    return literal(list(values), ARRAY(PG_UUID(as_uuid=True)))


def _resolve_chain(chain: tuple[uuid.UUID, ...], rows: Sequence[GatePolicy]) -> ResolvedGatePolicy:
    """The policy of one group chain, out of its organization's ``rows``."""
    if not rows:
        return ResolvedGatePolicy(chain=chain)

    by_group_id = {row.team_id: row for row in rows if row.team_id is not None}
    org_row = next((row for row in rows if row.team_id is None), None)

    sources: dict[str, GateFieldSource] = {}

    def pick(name: str) -> object:
        for group_id_in_chain in chain:
            row = by_group_id.get(group_id_in_chain)
            if row is None:
                continue
            value = getattr(row, name)
            if value is not None:
                sources[name] = GateFieldSource(group_ids=(group_id_in_chain,))
                return value
        if org_row is not None:
            value = getattr(org_row, name)
            if value is not None:
                sources[name] = GateFieldSource()
                return value
        return None

    return ResolvedGatePolicy(
        epss_threshold=pick("epss_threshold"),  # type: ignore[arg-type]
        reachable_critical_only=pick("reachable_critical_only"),  # type: ignore[arg-type]
        malicious_blocks=pick("malicious_blocks"),  # type: ignore[arg-type]
        approval_required_statuses=_union_approval_statuses(chain, by_group_id, org_row, sources),
        sources=sources,
        chain=chain,
    )


def _union_approval_statuses(
    chain: tuple[uuid.UUID, ...],
    by_group_id: Mapping[uuid.UUID, GatePolicy],
    org_row: GatePolicy | None,
    sources: dict[str, GateFieldSource],
) -> list[str] | None:
    """Every ancestor's list plus the organization's, never less.

    This one field does not fall through the way the thresholds do, and the
    difference is the point. The thresholds are settings a group tunes for its
    own work; this is a control, and a control a descendant can switch off
    protects nobody. Fall-through would make it switchable: a child group's
    row storing an empty list is not None, so a plain ``pick()`` would let it
    win and erase everything an ancestor named, the exact CWE-863-shaped gap
    this table exists to close, sharpened rather than softened by unlimited
    nesting, because the deeper the tree the more ancestors a single override
    would silently erase.

    A union lets any group in the chain be stricter than its ancestors and
    never looser, which is the direction that is safe to delegate, and it
    generalises the old two-tier "team+organization" union to however many
    ancestors the project's group actually has.
    """
    contributing_group_ids: list[uuid.UUID] = []
    all_named: set[str] = set()
    # Nearest first, matching ``chain`` / ``pick()``'s order: the order
    # ``GateFieldSource.group_ids`` promises its callers.
    for group_id_in_chain in chain:
        row = by_group_id.get(group_id_in_chain)
        named = set(row.approval_required_statuses or []) if row is not None else set()
        if named:
            contributing_group_ids.append(group_id_in_chain)
            all_named |= named

    org_named = set(org_row.approval_required_statuses or []) if org_row else set()
    all_named |= org_named

    if not all_named:
        return None

    sources["approval_required_statuses"] = GateFieldSource(
        group_ids=tuple(contributing_group_ids),
        organization_contributed=bool(org_named),
    )
    return sorted(all_named)


# ---------------------------------------------------------------------------
# Writes
# ---------------------------------------------------------------------------
#
# Stage 4 (unit 4-05b). Every write takes the organization row first
# (``policy_change_gate.lock_organization``) and, when it changes a value or
# the row's name, raises its ``policy_revision`` in the same transaction: a
# save that changes neither leaves the approvals waiting on that revision
# valid. What else happens depends on ``organizations.policy_change_approval``:
#
# * ``off`` (organizations created before 0.32.0): nothing else. The
#   response and the audit rows are the ones the path produced before.
# * ``loosening_only``: the write is judged (``services.gate_policy_judgment``);
#   one that loosens the build gate of any group it reaches opens a
#   ``gate_policy`` change request instead and changes nothing (202).
# * ``all``: every write opens a change request.
#
# Outside ``off`` the caller is authorized again under the lock, read from
# the database, and must administer every group whose resolved policy the
# write changes (403 ``not_group_admin``), as for the check policies (4-05a).


async def _resolve_team_org(session: AsyncSession, team_id: uuid.UUID) -> uuid.UUID:
    row = (
        await session.execute(select(Team.organization_id).where(Team.id == team_id))
    ).scalar_one_or_none()
    if row is None:
        raise GatePolicyScopeNotFound(f"team {team_id} not found")
    return row


async def upsert_team_policy(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    team_id: uuid.UUID,
    payload: GatePolicyUpsertIn,
    precondition: WritePrecondition | None = None,
) -> GatePolicy | WriteResult:
    """Create or replace the gate policy for one team.

    Idempotent on the scope: a second PUT updates the row rather than adding
    one, which the unique constraint would refuse anyway. A field the payload
    omits is stored as NULL, so omitting is how a team stops overriding and
    goes back to following its organization.

    The precondition is checked only after the caller is known to be allowed
    to write here, so a caller who may not write learns nothing from whether
    their entity tag was current. Returns the row, or the change request
    the write opened instead (see the section comment above).
    """
    organization_id = await _resolve_team_org(session, team_id)
    if not await _may_administer_team(session, actor, team_id):
        # Existence is not hidden here: the caller already knows the team, and
        # writing a policy for a team you can see but not administer is an
        # authorization answer rather than a discovery one.
        raise GatePolicyForbidden(f"actor may not write the gate policy for team {team_id}")

    return await _upsert(
        session,
        actor,
        organization_id=organization_id,
        team_id=team_id,
        payload=payload,
        precondition=precondition or WritePrecondition(),
    )


async def upsert_org_policy(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    organization_id: uuid.UUID,
    payload: GatePolicyUpsertIn,
    precondition: WritePrecondition | None = None,
) -> GatePolicy | WriteResult:
    """Create or replace the organization default.

    Super-admin only, because the grade that sets a deployment-wide default is
    the one that answers for the deployment.

    "Default" means different things per field, and the difference matters.
    The thresholds are a starting point a team may override in either
    direction. ``approval_required_statuses`` is a floor: a team's list is
    added to this one and cannot shrink it, because a control the people it
    applies to can switch off is not a control.
    """
    exists = (
        await session.execute(
            select(Organization.id).where(Organization.id == organization_id)
        )
    ).scalar_one_or_none()
    if exists is None:
        raise GatePolicyScopeNotFound(f"organization {organization_id} not found")
    if not await super_admin_reaches(session, actor, None):
        raise GatePolicyForbidden("only a super admin may write the organization gate policy")

    return await _upsert(
        session,
        actor,
        organization_id=organization_id,
        team_id=None,
        payload=payload,
        precondition=precondition or WritePrecondition(),
    )


def _scope_clause(team_id: uuid.UUID | None) -> Any:
    return GatePolicy.team_id == team_id if team_id is not None else GatePolicy.team_id.is_(None)


async def _reauthorize_under_lock(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    organization_id: uuid.UUID,
    team_id: uuid.UUID | None,
) -> CurrentUser:
    """The caller as the database has them once the organization is held:
    a team deleted or moved out, a membership removed or a super admin
    demoted while the write waited answers as it would now."""
    from services.change_request_service import principal_of

    fresh = await principal_of(session, actor.id)
    if team_id is None:
        if fresh is None or not await super_admin_reaches(session, fresh, None):
            raise GatePolicyForbidden("only a super admin may write the organization gate policy")
        return fresh
    still_here = (
        await session.execute(
            select(Team.id).where(Team.id == team_id, Team.organization_id == organization_id)
        )
    ).scalar_one_or_none()
    if still_here is None:
        raise GatePolicyScopeNotFound(f"team {team_id} not found")
    if fresh is None or not await _may_administer_team(session, fresh, team_id):
        raise GatePolicyForbidden(f"actor may not write the gate policy for team {team_id}")
    return fresh


async def _gate_rows(
    session: AsyncSession, organization_id: uuid.UUID
) -> dict[uuid.UUID | None, GateRowValues]:
    # Plain columns: an entity already in the identity map would answer with
    # the values it was loaded with.
    rows = await session.execute(
        select(
            GatePolicy.team_id,
            GatePolicy.epss_threshold,
            GatePolicy.reachable_critical_only,
            GatePolicy.malicious_blocks,
            GatePolicy.approval_required_statuses,
        ).where(GatePolicy.organization_id == organization_id)
    )
    return {row.team_id: GateRowValues.of(row) for row in rows}


def values_of(payload: GatePolicyUpsertIn) -> GateRowValues:
    return GateRowValues.of(payload)


async def judge_gate_write(
    session: AsyncSession,
    *,
    organization_id: uuid.UUID,
    team_id: uuid.UUID | None,
    values: GateRowValues | None,
) -> tuple[Judgment, GateRowValues | None]:
    """The judgment of writing ``values`` (None: deleting) to the row of
    ``team_id`` (None: the organization default), and the row before."""
    from services.check_policy_service import _organization_groups, _projects_by_group

    before = await _gate_rows(session, organization_id)
    after = dict(before)
    if values is None:
        after.pop(team_id, None)
    else:
        after[team_id] = values
    judgment = judge_gate(
        await _organization_groups(session, organization_id),
        await _projects_by_group(session, organization_id),
        before,
        after,
        target_group_id=team_id,
        fallback=deployment_fallback(),
    )
    return judgment, before.get(team_id)


async def _judge_and_authorize(
    session: AsyncSession,
    fresh: CurrentUser,
    organization: Organization,
    *,
    team_id: uuid.UUID | None,
    values: GateRowValues | None,
) -> tuple[Judgment, GateRowValues | None]:
    """Outside ``off``: what the write does, after refusing a caller who does
    not administer every group it changes. Runs before the If-Match
    comparison, so a caller without the right learns nothing about the row."""
    judgment, previous = await judge_gate_write(
        session, organization_id=organization.id, team_id=team_id, values=values
    )
    if team_id is not None and not await administers_every(
        session, fresh, judgment.changed_groups
    ):
        raise CheckPolicyForbidden(
            "this change reaches groups you do not administer; an administrator "
            "of every group it changes writes it"
        )
    return judgment, previous


async def _request_if_asked(
    session: AsyncSession,
    actor: CurrentUser,
    organization: Organization,
    judgment: Judgment,
    previous: GateRowValues | None,
    *,
    team_id: uuid.UUID | None,
    values: GateRowValues | None,
    name: str | None,
    justification: str | None,
) -> WriteResult | None:
    """Open a request when the setting asks for one (committed; the result to
    return). None: apply the write directly."""
    from services import change_request_service as crs

    if not needs_request(organization.policy_change_approval, judgment.is_loosening):
        return None
    refuse_unless_requests_enabled()
    revision = organization.policy_revision
    request = await crs.create_request(
        session,
        actor,
        organization_id=organization.id,
        group_id=team_id,
        target_kind="gate_policy",
        target_id=team_id if team_id is not None else organization.id,
        payload={
            "scope": "group" if team_id is not None else "organization",
            "operation": "delete" if values is None else "upsert",
            "name": name,
            "values": values.as_dict() if values is not None else None,
            "previous": previous.as_dict() if previous is not None else None,
            **judgment.payload(),
        },
        classification=judgment.classification,
        base_revision=revision,
        justification=justification,
    )
    log.info(
        "gate_policy.requested",
        change_request_id=str(request.id),
        classification=judgment.classification,
    )
    return WriteResult(
        outcome=REQUESTED, judgment=judgment, policy_revision=revision, change_request=request
    )


def _content(row: GatePolicy | None) -> tuple[str | None, GateRowValues]:
    """What a row says: its name and its values. No row says what a row that
    names nothing and inherits everything says. The approval statuses are a
    set: a row stored in another order than a save writes says the same."""
    if row is None:
        return None, GateRowValues()
    values = GateRowValues.of(row)
    if values.approval_required_statuses is not None:
        ordered = tuple(sorted(set(values.approval_required_statuses)))
        values = replace(values, approval_required_statuses=ordered)
    return row.name, values


def _write_values(row: GatePolicy, name: str | None, values: GateRowValues) -> None:
    stamp = datetime.now(UTC)
    if row.updated_at is not None and stamp <= row.updated_at:
        # The tag must change on every save, and two clocks (this
        # process's and whichever wrote the previous stamp) need not
        # agree. Stepping past the stored value keeps the tag moving even
        # when this clock is behind.
        stamp = row.updated_at + timedelta(microseconds=1)
    row.name = name
    row.epss_threshold = values.epss_threshold
    row.reachable_critical_only = values.reachable_critical_only
    row.malicious_blocks = values.malicious_blocks
    statuses = values.approval_required_statuses
    row.approval_required_statuses = list(statuses) if statuses is not None else None
    # The column has a server default and nothing else maintains it, so
    # without this every row kept its creation time and the entity tag
    # derived from it would never change.
    row.updated_at = stamp


async def _upsert(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    organization_id: uuid.UUID,
    team_id: uuid.UUID | None,
    payload: GatePolicyUpsertIn,
    precondition: WritePrecondition,
) -> GatePolicy | WriteResult:
    """Write the row under a lock, after checking what the caller read.

    ``FOR UPDATE`` is what makes the precondition worth having: without it two
    saves carrying the same tag could both pass the comparison and the second
    would still erase the first. With it the second waits, then sees the tag
    the first one wrote and is refused.

    Two first saves at once cannot lock a row that does not exist yet. One of
    them loses the unique constraint instead, and is retried once as if it had
    arrived second, so it gets the answer a sequential caller would get rather
    than a 500.
    """
    for attempt in (1, 2):
        try:
            organization = await lock_organization(session, organization_id)
            gated = organization.policy_change_approval != OFF
            fresh = (
                await _reauthorize_under_lock(
                    session, actor, organization_id=organization_id, team_id=team_id
                )
                if gated
                else actor
            )
            existing = (
                await session.execute(
                    select(GatePolicy)
                    .where(GatePolicy.organization_id == organization_id, _scope_clause(team_id))
                    .with_for_update()
                )
            ).scalar_one_or_none()

            judged = (
                await _judge_and_authorize(
                    session, fresh, organization, team_id=team_id, values=values_of(payload)
                )
                if gated
                else None
            )

            _check_precondition(existing, precondition)

            if judged is not None:
                requested = await _request_if_asked(
                    session,
                    actor,
                    organization,
                    *judged,
                    team_id=team_id,
                    values=values_of(payload),
                    name=payload.name,
                    justification=payload.justification,
                )
                if requested is not None:
                    return requested

            before = _content(existing)
            if existing is None:
                existing = GatePolicy(organization_id=organization_id, team_id=team_id)
                session.add(existing)
            _write_values(existing, payload.name, values_of(payload))
            if _content(existing) != before:
                await raise_revision(session, organization_id)
            await session.commit()
        except IntegrityError:
            await session.rollback()
            if attempt == 2:
                raise
            log.info(
                "gate_policy.upsert_create_race",
                organization_id=str(organization_id),
                team_id=str(team_id) if team_id is not None else None,
            )
            continue
        except DBAPIError as exc:
            await session.rollback()
            if is_lock_busy(exc):
                raise CheckPolicyBusy(_BUSY_MESSAGE) from exc
            raise
        await session.refresh(existing)
        return existing
    raise AssertionError("unreachable")  # pragma: no cover


async def delete_team_policy(
    session: AsyncSession,
    actor: CurrentUser,
    *,
    team_id: uuid.UUID,
    justification: str | None = None,
) -> bool | WriteResult:
    """Drop a team's row so it follows its organization again.

    Returns whether a row was removed, so the router can answer 404 for a team
    that never had one rather than reporting a delete that deleted nothing;
    or the change request the delete opened instead.
    """
    organization_id = await _resolve_team_org(session, team_id)
    if not await _may_administer_team(session, actor, team_id):
        raise GatePolicyForbidden(f"actor may not write the gate policy for team {team_id}")

    try:
        organization = await lock_organization(session, organization_id)
        gated = organization.policy_change_approval != OFF
        fresh = (
            await _reauthorize_under_lock(
                session, actor, organization_id=organization_id, team_id=team_id
            )
            if gated
            else actor
        )
        row = (
            await session.execute(
                select(GatePolicy).where(
                    GatePolicy.organization_id == organization_id,
                    GatePolicy.team_id == team_id,
                )
            )
        ).scalar_one_or_none()
        if row is None:
            await session.rollback()
            return False
        if gated:
            judgment, previous = await _judge_and_authorize(
                session, fresh, organization, team_id=team_id, values=None
            )
            requested = await _request_if_asked(
                session,
                actor,
                organization,
                judgment,
                previous,
                team_id=team_id,
                values=None,
                name=None,
                justification=justification,
            )
            if requested is not None:
                return requested
        changed = _content(row) != _content(None)
        await session.delete(row)
        if changed:
            await raise_revision(session, organization_id)
        await session.commit()
    except DBAPIError as exc:
        await session.rollback()
        if is_lock_busy(exc):
            raise CheckPolicyBusy(_BUSY_MESSAGE) from exc
        raise
    return True


# ---------------------------------------------------------------------------
# Applier (change request registry, unit 4-05b)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _GateChange:
    team_id: uuid.UUID | None
    name: str | None
    values: GateRowValues | None


def _gate_change(request: Any) -> _GateChange:
    """What a ``gate_policy`` request writes, or 409 when it does not say."""
    from services import change_request_service as crs

    def unappliable(message: str) -> Exception:
        return crs.ChangeRequestApplyUnavailable(message)

    payload = request.payload if isinstance(request.payload, dict) else {}
    scope = payload.get("scope")
    if scope == "group":
        if request.group_id is None or request.group_id != request.target_id:
            raise unappliable("the request does not name the group it changes")
        team_id: uuid.UUID | None = request.group_id
    elif scope == "organization":
        if request.group_id is not None or request.target_id != request.organization_id:
            raise unappliable("the request does not name the organization it changes")
        team_id = None
    else:
        raise unappliable("the request does not say what it changes")
    operation = payload.get("operation")
    if operation == "delete":
        if team_id is None:
            raise unappliable("the organization default is replaced, not deleted")
        return _GateChange(team_id, None, None)
    raw = payload.get("values")
    if operation != "upsert" or not isinstance(raw, dict):
        raise unappliable("the request does not say what to write")
    try:
        parsed = GatePolicyUpsertIn.model_validate({**raw, "name": payload.get("name")})
    except ValueError as exc:
        raise unappliable("the request's values are not a gate policy") from exc
    return _GateChange(team_id, parsed.name, values_of(parsed))


async def gate_policy_authority(
    session: AsyncSession, principal: CurrentUser, request: Any
) -> bool:
    """A super admin for the organization default; for a team's row an
    administrator of that team and of every group whose resolved policy it
    changes, judged on the rows as they are now."""
    change = _gate_change(request)
    if change.team_id is None:
        return await super_admin_reaches(session, principal, None)
    judgment, _previous = await judge_gate_write(
        session,
        organization_id=request.organization_id,
        team_id=change.team_id,
        values=change.values,
    )
    return await administers_every(session, principal, (change.team_id, *judgment.changed_groups))


async def apply_gate_policy_request(
    session: AsyncSession, actor: CurrentUser, request: Any
) -> None:
    """Make the row write a ``gate_policy`` request asked for. Does not commit."""
    from services import change_request_service as crs

    await recheck_revision(session, request)
    change = _gate_change(request)
    row = (
        await session.execute(
            select(GatePolicy)
            .where(
                GatePolicy.organization_id == request.organization_id,
                _scope_clause(change.team_id),
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if change.values is None:
        if row is None:
            raise crs.ChangeRequestApplyUnavailable("the team has no gate policy to remove")
        await session.delete(row)
        await session.flush()
        return
    if row is None:
        row = GatePolicy(organization_id=request.organization_id, team_id=change.team_id)
        session.add(row)
    _write_values(row, change.name, change.values)
    await session.flush()


def _register() -> None:
    from services import change_request_service as crs

    crs.register_target_handler(
        "gate_policy",
        crs.TargetHandler(apply=apply_gate_policy_request, authority=gate_policy_authority),
    )


_register()

# ---------------------------------------------------------------------------
# Reads
# ---------------------------------------------------------------------------


async def get_team_policy(
    session: AsyncSession, actor: CurrentUser, *, team_id: uuid.UUID
) -> GatePolicy | None:
    """The team's own row, or None when it has not written one."""
    organization_id = await _resolve_team_org(session, team_id)
    if not await can_access_group(session, actor, team_id):
        # Hidden rather than refused: a caller outside the team has no business
        # learning which teams exist from this endpoint.
        raise GatePolicyScopeNotFound(f"team {team_id} not found")

    return (
        await session.execute(
            select(GatePolicy).where(
                GatePolicy.organization_id == organization_id,
                GatePolicy.team_id == team_id,
            )
        )
    ).scalar_one_or_none()


async def statuses_requiring_approval(
    session: AsyncSession, project_id: uuid.UUID
) -> frozenset[str]:
    """Which finding statuses this project may not reach by one person alone.

    Empty when no policy names any, which is the default: every transition
    stays a single action until an organization decides otherwise.
    """
    policy = await resolve_for_project(session, project_id)
    named = policy.approval_required_statuses
    if not named:
        return frozenset()
    return frozenset(status for status in named if isinstance(status, str))
