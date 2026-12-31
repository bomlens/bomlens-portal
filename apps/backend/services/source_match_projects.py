# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Turn source matching on and off for a project, and release what it left.

Turning it off, for the project or for the deployment, stops what is sent at
once. It does not stop the block: components an earlier match found are still
judged until somebody releases them, which a group administrator can only do
while matching is off. ``organizations.policy_change_approval`` decides whether
a second one has to agree: a release weakens the gate, so ``loosening_only``
and ``all`` open a change request (kind ``source_match``).

Answers come in this order, the last three again under the locks: 404 for a
project the caller cannot reach, 403 below group admin or for an API key, 409
for the state, 412 for an outdated tag, 422 for the input.

Importing this module registers how a release request is applied.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from collections import defaultdict
from collections.abc import Collection, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final

import structlog
from sqlalchemy import (
    ARRAY,
    Text,
    cast,
    func,
    select,
    update,
)
from sqlalchemy.ext.asyncio import AsyncSession

from core.audit import bind_audit_team, get_audit_context
from core.config import demo_read_only
from core.security import CurrentUser, _has_at_least
from models import ComponentVersion, Project, Scan, Team
from models.auth import AuditLog
from models.change_request import ChangeRequest
from models.source_match import (
    BUNDLE_EFFECTIVE,
    BUNDLE_SUPERSEDED,
    OPEN_BUNDLE_STATES,
    SourceMatchBundle,
    SourceMatchEvidence,
    SourceMatchResult,
)
from models.source_match_registration import (
    PROJECT_ENABLED,
    PROJECT_EXCLUDED,
    SourceMatchProject,
    SourceMatchRegistration,
)
from schemas.scan import _validate_default_branch
from services import approval_core
from services import change_request_service as crs
from services.baseline_scan import main_line_ref
from services.check_policy_service import CheckPolicyRequestsDisabled
from services.gate_verdict_triggers import request_reevaluation_after_commit
from services.license_policy_service import get_applied_policy
from services.malicious import malicious_catalog
from services.policy_change_gate import (
    lock_organization,
    needs_request,
    refuse_unless_requests_enabled,
)
from services.policy_gate import (
    active_malicious_waivers,
    forbidden_pairs,
    stored_license_categories,
)
from services.project_check_changes import (
    locked_project,
    project_authority,
    project_group,
    unappliable,
)
from services.project_service import main_line_changed
from services.source_match import copied, digest_of, evidence_held, excluded_of, last_fetched_branch
from services.source_match_access import (
    SourceMatchConflict,
    SourceMatchForbidden,
    SourceMatchInvalid,
    SourceMatchProjectNotFound,
    SourceMatchStale,
    reachable_project,
    require_role,
    writing,
)
from services.source_match_registration import (
    NO_REGISTRATION,
    engine_matches,
    live_registration,
)
from services.source_match_switch import (
    follow_switch,
    lock_project,
    lock_registration,
    matching_on,
)

log = structlog.get_logger("source_match.projects")

READ_MIN_ROLE: Final = "developer"
MANAGE_MIN_ROLE: Final = "group_admin"
SOURCE_MATCH: Final = "source_match"
#: Components a release request and its audit row name. The count is of all.
MAX_NAMED_COMPONENTS: Final = 50
#: Copies a request and an audit row name, by digest. Again with the count of all.
MAX_NAMED_COPIES: Final = 200
#: Critical CVEs named for one of them, again with the count of all.
MAX_NAMED_CVES: Final = 20
MAX_JUSTIFICATION: Final = 2000


@dataclass(frozen=True)
class EvidenceSummary:
    id: uuid.UUID
    ref: str | None
    origin: str
    state: str
    scan_id: uuid.UUID
    scan_created_at: datetime
    generation: int
    component_count: int


@dataclass(frozen=True)
class ProjectMatchView:
    #: What the project chose in this generation: ``enabled``, ``excluded`` or
    #: ``None`` when nobody has decided.
    choice: str | None
    #: Whether the next scan is matched, as far as the switches say.
    active: bool
    etag: str
    engine_supported: bool
    #: Whether the caller may turn it on and off and release the evidence.
    may_change: bool
    #: Of the registered service, for a person who may turn the match on: they
    #: agree to what is sent there. ``None`` for anybody else.
    host: str | None
    registration_enabled: bool
    default_branch: str | None
    #: The branch git last gave a scan that asked for none, to propose.
    fetched_branch: str | None
    confirmed_branch: str | None
    #: The default branch is another one than was confirmed. Until the new one
    #: has been matched, scans are judged on what the old one held.
    default_branch_changed: bool
    #: The default branch is not the one the code host has.
    default_branch_differs_from_host: bool
    evidence: tuple[EvidenceSummary, ...]
    #: Finished scans still judged on a copy of evidence, whose original may be
    #: gone. While matching is off a release lets go of these too.
    scans_with_a_copy: int
    release_request_id: uuid.UUID | None


@dataclass(frozen=True)
class ReleaseResult:
    """``change_request`` is set when a second person has to agree first."""

    released: int
    change_request: ChangeRequest | None = None


def _etag(registration: SourceMatchRegistration | None, choice: SourceMatchProject | None) -> str:
    if registration is None:
        return NO_REGISTRATION
    return f"{registration.generation}.{0 if choice is None else choice.revision}"


async def _reach_as(
    session: AsyncSession, actor: CurrentUser, project_id: uuid.UUID, least: str
) -> tuple[Project, str]:
    project, role = await reachable_project(
        session,
        actor,
        project_id,
        resource="source_match_project",
        resource_id=project_id,
        deny=SourceMatchProjectNotFound,
    )
    require_role(role, least)
    return project, role


async def _reach(
    session: AsyncSession, actor: CurrentUser, project_id: uuid.UUID, least: str
) -> Project:
    project, _ = await _reach_as(session, actor, project_id, least)
    return project


async def _reach_to_change(
    session: AsyncSession, actor: CurrentUser, project_id: uuid.UUID
) -> Project:
    project = await _reach(session, actor, project_id, MANAGE_MIN_ROLE)
    if actor.via_api_key:
        raise SourceMatchForbidden("an API key cannot change source matching")
    return project


async def _reach_again(session: AsyncSession, actor: CurrentUser, project_id: uuid.UUID) -> Project:
    """The caller as the database has them after the wait for a lock."""
    fresh = await crs.principal_of(session, actor.id)
    if fresh is None:
        raise SourceMatchProjectNotFound()
    return await _reach(session, fresh, project_id, MANAGE_MIN_ROLE)


async def _choice(
    session: AsyncSession, project_id: uuid.UUID, registration: SourceMatchRegistration | None
) -> SourceMatchProject | None:
    if registration is None:
        return None
    return (
        await session.execute(
            select(SourceMatchProject)
            .where(
                SourceMatchProject.project_id == project_id,
                SourceMatchProject.generation == registration.generation,
            )
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()


async def _evidence(session: AsyncSession, project_id: uuid.UUID) -> tuple[EvidenceSummary, ...]:
    row = SourceMatchEvidence
    rows = await session.execute(
        select(
            row.id,
            row.ref,
            row.origin,
            row.state,
            row.scan_id,
            row.scan_created_at,
            row.generation,
            func.jsonb_array_length(evidence_held),
        )
        .where(row.project_id == project_id)
        .order_by(row.scan_created_at.desc(), row.id)
    )
    return tuple(EvidenceSummary(*values) for values in rows)


async def _open_release_request(session: AsyncSession, project_id: uuid.UUID) -> uuid.UUID | None:
    found: uuid.UUID | None = await session.scalar(
        select(ChangeRequest.id).where(
            ChangeRequest.target_kind == SOURCE_MATCH,
            ChangeRequest.target_id == project_id,
            # One that releases the evidence. Those for decisions have a key.
            ChangeRequest.target_key == "",
            ChangeRequest.state == approval_core.PENDING,
            ChangeRequest.expires_at > func.now(),
        )
    )
    return found


async def project_view(
    session: AsyncSession, actor: CurrentUser, project_id: uuid.UUID
) -> ProjectMatchView:
    project, role = await _reach_as(session, actor, project_id, READ_MIN_ROLE)
    manages = _has_at_least(role, MANAGE_MIN_ROLE) and not actor.via_api_key
    registration = await live_registration(session)
    choice = await _choice(session, project_id, registration)
    active, fetched = (
        await session.execute(select(matching_on(project_id), last_fetched_branch(project_id)))
    ).one()
    configured = (project.default_branch or "").strip() or None
    confirmed = choice.confirmed_branch if choice is not None else None
    return ProjectMatchView(
        choice=choice.state if choice is not None else None,
        active=bool(active) and engine_matches() and not demo_read_only(),
        etag=_etag(registration, choice),
        engine_supported=engine_matches(),
        may_change=manages,
        host=registration.host if registration is not None and manages else None,
        registration_enabled=registration is not None and registration.enabled,
        default_branch=configured,
        fetched_branch=fetched,
        confirmed_branch=confirmed,
        default_branch_changed=confirmed is not None
        and main_line_ref(configured) != main_line_ref(confirmed),
        default_branch_differs_from_host=configured is not None
        and fetched is not None
        and main_line_ref(configured) != main_line_ref(fetched),
        evidence=await _evidence(session, project_id),
        scans_with_a_copy=await session.scalar(
            select(func.count())
            .select_from(SourceMatchResult)
            .where(*_judged_on_a_copy(project_id))
        )
        or 0,
        release_request_id=await _open_release_request(session, project_id),
    )


def _branch(value: str | None) -> str:
    try:
        branch = _validate_default_branch(value)
    except ValueError as exc:
        raise SourceMatchInvalid("default_branch", str(exc)) from None
    if branch is None:
        raise SourceMatchInvalid("default_branch", "confirm the project's default branch")
    return branch


async def set_project(
    session: AsyncSession,
    actor: CurrentUser,
    project_id: uuid.UUID,
    *,
    enabled: bool,
    expected: str | None,
    default_branch: str | None = None,
    agreed: bool = False,
) -> ProjectMatchView:
    """Turn the match on or off for the project, and commit.

    Turning it on needs the default branch, which is stored on the project when
    it is another one: what new branches are judged on depends on it. Turning it
    off works without a registration too, when there is nothing left to turn off.
    """
    await _reach_to_change(session, actor, project_id)
    if enabled and demo_read_only():
        raise SourceMatchForbidden("a public demo does not send scanned code anywhere")
    async with writing(session):
        await session.execute(lock_registration(exclusive=False))
        await session.execute(lock_project(project_id, exclusive=True))
        project = await _reach_again(session, actor, project_id)
        bind_audit_team(project.team_id)
        registration = await live_registration(session)
        choice = await _choice(session, project_id, registration)
        if enabled and project.archived_at is not None:
            raise SourceMatchConflict(
                "project_archived", "the project is archived; restore it before turning this on"
            )
        if enabled and not engine_matches():
            raise SourceMatchConflict(
                "engine_unsupported",
                "source scans of this deployment do not run on the BomLens engine",
            )
        if enabled and registration is None:
            raise SourceMatchConflict("not_registered", "no match service is registered")
        current = _etag(registration, choice)
        if (expected or NO_REGISTRATION) != current:
            raise SourceMatchStale(current)
        branch: str | None = None
        if enabled:
            branch = _branch(default_branch)
            if not agreed:
                raise SourceMatchInvalid("agreed", "agree to what is sent to the service first")
            if (project.default_branch or "").strip() != branch:
                before = main_line_ref(project.default_branch)
                project.default_branch = branch
                if main_line_ref(branch) != before:
                    await main_line_changed(session, project_id)
        if registration is not None:
            if choice is None:
                choice = SourceMatchProject(
                    project_id=project_id, generation=registration.generation, revision=1
                )
                session.add(choice)
            else:
                choice.revision += 1
            choice.state = PROJECT_ENABLED if enabled else PROJECT_EXCLUDED
            choice.confirmed_branch = branch
            choice.changed_by_user_id = actor.id
        await session.flush()
        for statement in follow_switch(project_id):
            await session.execute(statement)
        await session.commit()
    log.info("source_match_project_set", project_id=str(project_id), enabled=enabled)
    return await project_view(session, actor, project_id)


# ---------------------------------------------------------------------------
# Release
# ---------------------------------------------------------------------------


def _judged_on_a_copy(project_id: uuid.UUID) -> tuple[Any, ...]:
    """Of ``source_match_results``: the project's scans with a copy that was not
    released. The copies themselves are not read."""
    return (
        SourceMatchResult.scan_id.in_(select(Scan.id).where(Scan.project_id == project_id)),
        SourceMatchResult.copy_sha256.is_not(None),
        ~SourceMatchResult.copy_released,
    )


@dataclass(frozen=True)
class _Copy:
    """Copies with the same content, by one of the scans that have it."""

    scan_id: uuid.UUID
    digest: str


async def _copies(session: AsyncSession, project_id: uuid.UUID) -> list[_Copy]:
    """The copies the project's scans are judged on, each content once."""
    digest = SourceMatchResult.copy_sha256
    rows = await session.execute(
        select(func.min(cast(SourceMatchResult.scan_id, Text)), digest)
        .where(*_judged_on_a_copy(project_id))
        .group_by(digest)
        .order_by(digest)
    )
    return [_Copy(uuid.UUID(scan_id), str(found)) for scan_id, found in rows]


async def _only_in_copies(
    session: AsyncSession, project_id: uuid.UUID, copies: list[_Copy]
) -> list[_Copy]:
    """Those whose content is in no evidence row."""
    if not copies:
        return []
    in_rows = set(
        await session.scalars(
            select(digest_of(evidence_held)).where(
                SourceMatchEvidence.project_id == project_id
            )
        )
    )
    return [copy for copy in copies if copy.digest not in in_rows]


class _Released:
    """The libraries a release lets go of, each once."""

    def __init__(self) -> None:
        self.named: dict[str, tuple[str, str | None]] = {}
        self.licenses: dict[str, set[str]] = defaultdict(set)
        self.cves: dict[str, set[str]] = defaultdict(set)

    def add(self, components: Iterable[dict[str, Any]]) -> None:
        for item in components:
            purl = str(item["purl"])
            self.named[purl] = (item["name"], item["version"])
            self.licenses[purl].update(item["licenses"])
            self.cves[purl].update(item["critical_cves"])


@dataclass(frozen=True)
class _Read:
    """What copies hold, by the digests of those read."""

    digests: frozenset[str]
    libraries: _Released


async def _read(session: AsyncSession, copies: list[_Copy]) -> _Read:
    libraries = _Released()
    # One at a time, so the memory held does not grow with the scans.
    for copy in copies:
        found = await session.scalar(
            select(copied).where(SourceMatchResult.scan_id == copy.scan_id)
        )
        libraries.add(found or [])
    return _Read(frozenset(copy.digest for copy in copies), libraries)


async def _read_ahead(session: AsyncSession, project_id: uuid.UUID) -> _Read:
    """The copies a release has to name, before it takes the locks: scans that
    finish wait for those, and a copy can be 2 MiB."""
    copies = await _copies(session, project_id)
    return await _read(session, await _only_in_copies(session, project_id, copies))


@dataclass(frozen=True)
class _Held:
    """What there is to release. The caller has the project's lock."""

    rows: list[SourceMatchEvidence]
    copies: list[_Copy]
    #: Of the copies, those whose content is in no row.
    only_copies: list[_Copy]


async def _to_release(session: AsyncSession, project_id: uuid.UUID) -> _Held:
    rows = await _evidence_to_release(session, project_id)
    copies = await _copies(session, project_id)
    return _Held(rows, copies, await _only_in_copies(session, project_id, copies))


def _digest_of_all(copies: list[_Copy]) -> str:
    """One digest of all copies, for those a request does not name."""
    return hashlib.sha256("\n".join(sorted(c.digest for c in copies)).encode()).hexdigest()


def _identity(row: SourceMatchEvidence) -> dict[str, Any]:
    """What a request was made about. A later scan of the ref changes it, and so
    does a CVE added to what an earlier one found."""
    libraries = [*row.components, *excluded_of(row)]
    content = json.dumps(libraries, sort_keys=True, ensure_ascii=False)
    return {
        "id": str(row.id),
        "ref": row.ref,
        "origin": row.origin,
        "scan_id": str(row.scan_id),
        "scan_created_at": row.scan_created_at.astimezone(UTC).isoformat(),
        "generation": row.generation,
        "components_sha256": hashlib.sha256(content.encode()).hexdigest(),
    }


async def _malicious(session: AsyncSession, purls: Collection[str]) -> set[str]:
    """Those on the malicious-package list now. A waiver is for the policy to
    apply (:func:`_describe`)."""
    return set(
        await session.scalars(
            select(ComponentVersion.purl_with_version).where(
                ComponentVersion.purl_with_version == func.any(cast(list(purls), ARRAY(Text))),
                ComponentVersion.malicious_state == "flagged",
            )
        )
    )


async def _describe(
    session: AsyncSession, project: Project, held: _Held, read: _Read
) -> dict[str, Any]:
    """What is released, what blocks a build first: past the limit the rest is
    only counted, and nobody may agree to a blocking one without a sign of it.

    A finished scan can be judged on a library that is in no evidence row any
    more. The release reaches it, so it is said like the others."""
    if read.digests != {copy.digest for copy in held.only_copies}:
        # A scan finished, or went, since they were read.
        read = await _read(session, held.only_copies)
    released = read.libraries
    for row in held.rows:
        released.add([*row.components, *excluded_of(row)])
    named, licenses, cves = released.named, released.licenses, released.cves
    pairs = {(name, purl) for purl, names in licenses.items() for name in names}
    policy = await get_applied_policy(session, project.team_id)
    stored = await stored_license_categories(session, {name for name, _ in pairs})
    forbidden: dict[str, list[str]] = defaultdict(list)
    # Thousands of license expressions can take a while: not on the event loop.
    for name, purl in sorted(await asyncio.to_thread(forbidden_pairs, pairs, policy, stored)):
        forbidden[purl].append(name)
    waived = active_malicious_waivers(policy, datetime.now(UTC))
    malicious = {
        purl
        for purl in await _malicious(session, named)
        if malicious_catalog.base_purl(purl) not in waived
    }
    blocking = {purl for purl in named if forbidden[purl] or cves[purl] or purl in malicious}
    first = sorted(named, key=lambda purl: (purl not in blocking, purl))
    return {
        "evidence": [_identity(row) for row in held.rows],
        "copies": [copy.digest for copy in held.copies[:MAX_NAMED_COPIES]],
        "copy_count": len(held.copies),
        "copies_sha256": _digest_of_all(held.copies),
        "component_count": len(named),
        "blocking_count": len(blocking),
        "components": [
            {
                "purl": purl,
                "name": named[purl][0],
                "version": named[purl][1],
                "licenses": sorted(licenses[purl]),
                "forbidden_licenses": forbidden[purl],
                "critical_cves": sorted(cves[purl])[:MAX_NAMED_CVES],
                "critical_cve_count": len(cves[purl]),
                "malicious": purl in malicious,
            }
            for purl in first[:MAX_NAMED_COMPONENTS]
        ],
    }


async def _evidence_to_release(
    session: AsyncSession, project_id: uuid.UUID
) -> list[SourceMatchEvidence]:
    """The project's evidence, held. The caller has the project's lock."""
    return list(
        (
            await session.execute(
                select(SourceMatchEvidence)
                .where(SourceMatchEvidence.project_id == project_id)
                .order_by(SourceMatchEvidence.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        )
        .scalars()
        .all()
    )


async def _lock_for_release(session: AsyncSession, project_id: uuid.UUID) -> bool:
    """Take the locks; whether the project is matched now."""
    await session.execute(lock_registration(exclusive=False))
    await session.execute(lock_project(project_id, exclusive=True))
    return bool(await session.scalar(select(matching_on(project_id))))


async def _release(
    session: AsyncSession,
    project: Project,
    held: _Held,
    read: _Read,
    *,
    justification: str | None,
    change_request_id: uuid.UUID | None,
) -> None:
    """Drop the evidence, and stop judging finished scans on their copies of it."""
    described = await _describe(session, project, held, read)
    for row in held.rows:
        await session.delete(row)
    reached = await session.execute(
        update(SourceMatchResult)
        .where(*_judged_on_a_copy(project.id))
        # The copy itself is left as it is: writing to it would unpack every one.
        .values(copy_released=True)
        .execution_options(synchronize_session=False)
    )
    # Decisions are not taken up again by a match that is turned on later.
    bundle = SourceMatchBundle
    await session.execute(
        update(bundle)
        .where(
            bundle.project_id == project.id,
            bundle.state.in_((*OPEN_BUNDLE_STATES, BUNDLE_EFFECTIVE)),
        )
        .values(state=BUNDLE_SUPERSEDED)
        .execution_options(synchronize_session=False)
    )
    # A deleted evidence row asks for this by itself (gate_verdict_triggers); a
    # release of nothing but copies deletes none.
    if not held.rows:
        request_reevaluation_after_commit(session, [project.id], cause="source_match_release")
    # The evidence is the worker's and has no audit rows of its own.
    context = get_audit_context()
    actor_id = context.get("user_id")
    session.add(
        AuditLog(
            actor_user_id=uuid.UUID(str(actor_id)) if actor_id else None,
            group_id=project.team_id,
            action="source_match.evidence_released",
            target_table=SourceMatchEvidence.__tablename__,
            target_id=str(project.id),
            request_id=context.get("request_id"),
            ip=context.get("ip"),
            user_agent=context.get("user_agent"),
            diff={
                **described,
                # Finished scans that are not judged on their copy any more.
                "scans_with_a_copy": int(getattr(reached, "rowcount", 0) or 0),
                "justification": justification,
                "change_request_id": str(change_request_id) if change_request_id else None,
            },
        )
    )
    await session.flush()


async def release_evidence(
    session: AsyncSession, actor: CurrentUser, project_id: uuid.UUID, *, justification: str
) -> ReleaseResult:
    """Release the project's evidence, or ask for it when a second person has to
    agree. Commits."""
    seen = await _reach_to_change(session, actor, project_id)
    read = await _read_ahead(session, project_id)
    organization_id = (
        await session.execute(select(Team.organization_id).where(Team.id == seen.team_id))
    ).scalar_one()
    async with writing(session):
        organization = await lock_organization(session, organization_id)
        matched = await _lock_for_release(session, project_id)
        project = await _reach_again(session, actor, project_id)
        bind_audit_team(project.team_id)
        if matched:
            raise SourceMatchConflict(
                "matching_on", "turn source matching off before releasing its evidence"
            )
        held = await _to_release(session, project_id)
        if not held.rows and not held.copies:
            raise SourceMatchConflict("no_evidence", "there is no evidence to release")
        if await _open_release_request(session, project_id) is not None:
            raise SourceMatchConflict("already_open", "a request to release it is already open")
        reason = justification.strip()
        if not reason or len(reason) > MAX_JUSTIFICATION:
            raise SourceMatchInvalid(
                "justification", f"say why, in {MAX_JUSTIFICATION} characters or fewer"
            )
        if needs_request(organization.policy_change_approval, True):
            try:
                refuse_unless_requests_enabled()
            except CheckPolicyRequestsDisabled as exc:
                raise SourceMatchConflict(exc.reason, str(exc)) from None
            request = await crs.create_request(
                session,
                actor,
                organization_id=organization.id,
                group_id=project.team_id,
                target_kind=SOURCE_MATCH,
                target_id=project_id,
                payload={
                    "project_id": str(project_id),
                    **await _describe(session, project, held, read),
                },
                classification="loosening",
                base_revision=organization.policy_revision,
                justification=reason,
            )
            return ReleaseResult(released=0, change_request=request)
        await _release(
            session, project, held, read, justification=reason, change_request_id=None
        )
        await session.commit()
    log.info("source_match_evidence_released", project_id=str(project_id), rows=len(held.rows))
    return ReleaseResult(released=len(held.rows))


async def apply_release_request(
    session: AsyncSession, actor: CurrentUser, request: ChangeRequest
) -> None:
    """Release what the request was made about, when it is still all there is."""
    payload = request.payload if isinstance(request.payload, dict) else {}
    asked, asked_copies = payload.get("evidence"), payload.get("copies")
    if (
        payload.get("project_id") != str(request.target_id)
        or not isinstance(asked, list)
        or not isinstance(asked_copies, list)
    ):
        raise unappliable("the request does not say what to release")
    read = await _read_ahead(session, request.target_id)
    if await _lock_for_release(session, request.target_id):
        raise unappliable("source matching is on for the project again")
    project = await locked_project(session, request)
    held = await _to_release(session, project.id)
    if not held.rows and not held.copies:
        raise unappliable("there is no evidence to release any more")
    if payload.get("copy_count") == len(asked_copies):
        # Some may have been cleaned up with their branch. Nothing may have come,
        # but a copy a scan was given since of what the request is about.
        new = any(copy.digest not in asked_copies for copy in held.only_copies)
    else:
        # The request does not name them all, so they have to be the same ones.
        new = payload.get("copies_sha256") != _digest_of_all(held.copies)
    if new or any(_identity(row) not in asked for row in held.rows):
        raise unappliable("the evidence changed after this request was made; ask again")
    await _release(
        session,
        project,
        held,
        read,
        justification=request.justification,
        change_request_id=request.id,
    )


crs.register_target_handler(
    SOURCE_MATCH,
    crs.TargetHandler(
        apply=apply_release_request,
        current_group=project_group,
        authority=project_authority,
        changes_policy=False,
    ),
)


__all__ = [
    "MANAGE_MIN_ROLE",
    "READ_MIN_ROLE",
    "SOURCE_MATCH",
    "EvidenceSummary",
    "ProjectMatchView",
    "ReleaseResult",
    "apply_release_request",
    "project_view",
    "release_evidence",
    "set_project",
]
