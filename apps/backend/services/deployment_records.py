# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Deployment records: report and read which scan a service runs in an
environment (DevSecOps stage 3, unit 3-14, D3-11).

A record is a reported value (D3-8). A person with a session or CI with an
API key says "service S runs project P's scan X (or release R) in
production"; the portal keeps that, who said it and when, and shows it as
reported. Nothing checks that the scan is what runs.

Writes (:func:`report_deployment`), in this order of refusals:

1. the project: missing, not readable by the caller, or outside the key's
   scope is 404; a role below ``developer`` on it is 403 (the SARIF upload's
   rule, ``services.security_check_access``);
2. the rate limit, the SARIF upload's budget in its own bucket (429);
3. the body (422);
4. the service, by id or by name: one the caller cannot see is 404, a name
   that matches two linked services is 409;
5. the state: an archived project, a service the project is not linked to
   (or whose link is stale for the caller: outside the owner group's tree
   now), 409; a reported scan that is not one of this project's, 422.

The row is added through the ORM with the project's group bound for the audit
row (:func:`core.audit.bind_audit_team`); ``tests/unit/
test_deployment_records_write_guard.py`` refuses Core writes to the table
outside the migrations and the retention prune.

Reads (:func:`list_service_deployments`): a service's records for the linked
projects the caller sees (:func:`services.service_catalog.linked_project_scope`),
newest first, either every record or only the current one of each
``(project, environment)``.

Priority (:func:`deployed_finding_ids`, sync, for
``services.finding_priority_store``): model p2 gives ``deployed_production``
to the findings of a pair that a current production record's scan saw. The
scans of a record are the reported scan when it is one of the project's, and
the project's live succeeded scans carrying the reported release label (the
label's snapshot: never superseded, never pruned while live). A record names
either or both; both count.
"""

from __future__ import annotations

import asyncio
import math
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import structlog
from limits import parse as parse_limit
from sqlalchemy import String, and_, any_, cast, func, or_, select, union
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ColumnElement

from core.audit import bind_audit_team
from core.config import security_check_upload_rate_limit
from core.ratelimit import limiter
from core.security import CurrentUser, _has_at_least
from models import APIKey, Project, Scan, VulnerabilityFinding
from models.auth import Group
from models.deployment_record import (
    DEPLOYMENT_PRODUCTION,
    DEPLOYMENT_SOURCE_CI,
    DEPLOYMENT_SOURCE_HUMAN,
    DeploymentRecord,
)
from models.security_finding_vocab import PRIORITY_MODEL_DEPLOYMENT
from models.service import Service, ServiceProject
from services import service_catalog as catalog
from services.priority_debt import deployment_inputs_changed
from services.security_check_access import (
    UPLOAD_MIN_ROLE,
    Uploader,
    effective_project_role,
    key_scope_covers,
    principal_key,
)

log = structlog.get_logger("deployment_records")

DR = DeploymentRecord
VF = VulnerabilityFinding

PROBLEM_BASE = "https://docs.trustedoss.io/errors/"

#: The limiter bucket. Its own, so reporting deployments never spends a
#: pipeline's upload budget; the budget itself is the upload's
#: (``SECURITY_CHECK_UPLOAD_RATE_LIMIT``).
_RATE_SCOPE = "deployment_record"


# ---------------------------------------------------------------------------
# Refusals
# ---------------------------------------------------------------------------


class DeploymentRecordError(Exception):
    status_code = 400
    title = "Bad Request"
    type_ = "about:blank"
    headers: dict[str, str] = {}

    def __init__(self, message: str, *, extensions: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.extensions = extensions or {}


class DeploymentProjectNotFound(DeploymentRecordError):
    """One answer for: no such project, a project the caller may not read,
    and a project outside the API key's scope."""

    status_code = 404
    title = "Project Not Found"


class DeploymentServiceNotFound(DeploymentRecordError):
    """One answer for: no such service, a service the caller cannot see, and
    a name no service linked to the project carries for this caller."""

    status_code = 404
    title = "Service Not Found"


class DeploymentForbidden(DeploymentRecordError):
    status_code = 403
    title = "Forbidden"


class DeploymentRateLimited(DeploymentRecordError):
    status_code = 429
    title = "Too Many Requests"
    type_ = PROBLEM_BASE + "deployment-record-rate-limited"

    def __init__(self, retry_after_seconds: int) -> None:
        super().__init__("deployment report rate limit exceeded")
        self.headers = {"Retry-After": str(retry_after_seconds)}


class DeploymentInvalid(DeploymentRecordError):
    status_code = 422
    title = "Unprocessable Entity"
    type_ = PROBLEM_BASE + "deployment-record-invalid"


class DeploymentScanNotFound(DeploymentRecordError):
    status_code = 422
    title = "Unprocessable Entity"
    type_ = PROBLEM_BASE + "deployment-scan-not-found"


class DeploymentConflict(DeploymentRecordError):
    status_code = 409
    title = "Conflict"

    def __init__(self, message: str, *, type_: str) -> None:
        super().__init__(message)
        self.type_ = type_


CONFLICT_PROJECT_ARCHIVED = PROBLEM_BASE + "deployment-project-archived"
CONFLICT_NOT_LINKED = PROBLEM_BASE + "deployment-service-not-linked"
CONFLICT_SERVICE_AMBIGUOUS = PROBLEM_BASE + "deployment-service-name-ambiguous"


# ---------------------------------------------------------------------------
# Views
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DeploymentView:
    record: DeploymentRecord
    service_name: str
    project_name: str
    api_key_prefix: str | None
    #: The scans the record resolves to now, newest first.
    resolved_scan_ids: list[uuid.UUID]
    #: The newest record of its (service, project, environment).
    current: bool


# ---------------------------------------------------------------------------
# Scan resolution (sync and async callers build the same statements)
# ---------------------------------------------------------------------------


def _label_matches(label: Any) -> ColumnElement[bool]:
    release = Scan.scan_metadata["release"]
    return and_(
        func.jsonb_typeof(release) == "string",
        func.btrim(release.astext) == func.btrim(label),
        cast(Scan.status, String) == "succeeded",
        Scan.superseded_at.is_(None),
    )


def _linked_now() -> ColumnElement[bool]:
    """The record's project is linked to its service now, and the link is not
    stale: the project's group is the owner group or below it, in the same
    organization (the rule of ``service_catalog._in_structural_tree``). A
    record of an unlinked project raises nothing, so no raise outlives the
    link that every read already drops."""
    project_group = (
        select(Group.id)
        .join(Project, Project.group_id == Group.id)
        .join(Service, Service.id == DR.service_id)
        .where(
            Project.id == DR.project_id,
            Group.organization_id == Service.organization_id,
            or_(Group.id == Service.owner_group_id, Service.owner_group_id == any_(Group.path)),
        )
    )
    link = select(ServiceProject.id).where(
        ServiceProject.service_id == DR.service_id,
        ServiceProject.project_id == DR.project_id,
    )
    return and_(link.exists(), project_group.exists())


def _current_production(project_id: uuid.UUID) -> Any:
    """The current production record of each service still linked to one
    project."""
    return (
        select(DR.service_id, DR.scan_id, DR.release_label)
        .where(
            DR.project_id == project_id,
            DR.environment == DEPLOYMENT_PRODUCTION,
            _linked_now(),
        )
        .distinct(DR.service_id)
        .order_by(DR.service_id, DR.reported_at.desc(), DR.id.desc())
        .subquery("current_production")
    )


def deployed_scan_ids(session: Session, project_id: uuid.UUID) -> set[uuid.UUID]:
    """The project's scans its current production records name, now."""
    current = _current_production(project_id)
    by_id = (
        select(Scan.id.label("id"))
        .join(current, current.c.scan_id == Scan.id)
        .where(Scan.project_id == project_id)
    )
    by_label = (
        select(Scan.id.label("id"))
        .join(current, current.c.release_label.is_not(None))
        .where(Scan.project_id == project_id, _label_matches(current.c.release_label))
    )
    return set(session.execute(union(by_id, by_label)).scalars())


def deployed_finding_ids(
    session: Session,
    project_id: uuid.UUID,
    check_type: str,
    finding_ids: Sequence[uuid.UUID] | None,
) -> set[uuid.UUID]:
    """The findings of one ``(project, gate)`` pair that a scan of a current
    production record saw (model p2's ``deployed_production``). Two
    statements; none past the first when nothing is deployed."""
    scans = deployed_scan_ids(session, project_id)
    if not scans:
        return set()
    from models import SecurityFinding as F

    query = (
        select(VF.security_finding_id)
        .join(F, F.id == VF.security_finding_id)
        .where(
            VF.scan_id.in_(sorted(scans)),
            F.project_id == project_id,
            F.check_type == check_type,
        )
        .distinct()
    )
    if finding_ids is not None:
        query = query.where(VF.security_finding_id.in_(list(finding_ids)))
    return {row for row in session.execute(query).scalars() if row is not None}


async def _resolved_scans(
    session: AsyncSession, records: Sequence[DeploymentRecord]
) -> dict[uuid.UUID, list[uuid.UUID]]:
    """The scans each record resolves to now, newest first. Two statements
    for a page whatever its size."""
    out: dict[uuid.UUID, list[uuid.UUID]] = {r.id: [] for r in records}
    if not records:
        return out
    by_id: dict[tuple[uuid.UUID, uuid.UUID], datetime] = {}
    ids = {(r.project_id, r.scan_id) for r in records if r.scan_id is not None}
    if ids:
        rows = await session.execute(
            select(Scan.id, Scan.project_id, Scan.created_at).where(
                Scan.id.in_([scan for _project, scan in ids])
            )
        )
        by_id = {(row.project_id, row.id): row.created_at for row in rows}
    labelled: dict[tuple[uuid.UUID, str], list[tuple[datetime, uuid.UUID]]] = {}
    labels = {(r.project_id, r.release_label.strip()) for r in records if r.release_label}
    if labels:
        release = func.btrim(Scan.scan_metadata["release"].astext)
        rows = await session.execute(
            select(Scan.id, Scan.project_id, Scan.created_at, release.label("release")).where(
                Scan.project_id.in_({project for project, _label in labels}),
                func.jsonb_typeof(Scan.scan_metadata["release"]) == "string",
                release.in_({label for _project, label in labels}),
                cast(Scan.status, String) == "succeeded",
                Scan.superseded_at.is_(None),
            )
        )
        for row in rows:
            labelled.setdefault((row.project_id, row.release), []).append((row.created_at, row.id))
    for r in records:
        found: dict[uuid.UUID, datetime] = {}
        if r.scan_id is not None and (r.project_id, r.scan_id) in by_id:
            found[r.scan_id] = by_id[(r.project_id, r.scan_id)]
        if r.release_label:
            for created, scan in labelled.get((r.project_id, r.release_label.strip()), []):
                found[scan] = created
        out[r.id] = [
            s for s, _c in sorted(found.items(), key=lambda kv: (kv[1], kv[0]), reverse=True)
        ]
    return out


async def counted_production_links(
    session: AsyncSession, group_ids: Sequence[uuid.UUID]
) -> set[tuple[uuid.UUID, uuid.UUID]]:
    """``(project, service)`` of the production records that count now, for
    the projects of these groups. Read before and after a group move: a link
    whose project the move takes out of, or back into, the service's owner
    tree is the one input of a priority it changes."""
    rows = await session.execute(
        select(DR.project_id, DR.service_id)
        .join(Project, Project.id == DR.project_id)
        .where(
            Project.group_id.in_(list(group_ids)),
            DR.environment == DEPLOYMENT_PRODUCTION,
            _linked_now(),
        )
        .distinct()
    )
    return {(row[0], row[1]) for row in rows}


async def request_recompute_after_link_change(
    session: AsyncSession, project_ids: Sequence[uuid.UUID]
) -> None:
    """After a link comes or goes, recompute the projects' priorities once the
    transaction commits, so a ``deployed_production`` raise from that
    service's records neither stays with no link to explain it nor is missing
    beside one. The pairs owe the computation from that commit on (unit
    4-23). Asked for only under model p2: under p1 a link changes no stored
    value."""
    from services.finding_priority_store import (
        current_priority_model,
        request_recompute_after_commit,
    )

    if not project_ids:
        return
    await session.flush()
    await session.run_sync(lambda sync: deployment_inputs_changed(sync, project_ids))
    if current_priority_model() != PRIORITY_MODEL_DEPLOYMENT:
        return
    request_recompute_after_commit(
        session.sync_session, project_ids=list(project_ids), cause="service_link"
    )


# ---------------------------------------------------------------------------
# Write
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DeploymentReport:
    """A report after its shape was checked (``schemas.deployment_record``)."""

    environment: str
    service_id: uuid.UUID | None = None
    service_name: str | None = None
    scan_id: uuid.UUID | None = None
    release_label: str | None = None


async def authorize_project(
    session: AsyncSession, caller: Uploader, project_id: uuid.UUID
) -> Project:
    """Refusals 1: 404 for a project the caller may not see, then 403."""
    project = (
        await session.execute(select(Project).where(Project.id == project_id))
    ).scalar_one_or_none()
    role: str | None = None
    if project is not None and (
        caller.key is None or await key_scope_covers(session, caller.key, project)
    ):
        role = await effective_project_role(session, caller.user, project.team_id)
    if project is None or role is None:
        log.warning(
            "deployment_record.project_not_visible",
            actor_id=str(caller.user.id),
            api_key_id=str(caller.key.id) if caller.key else None,
        )
        raise DeploymentProjectNotFound(f"project {project_id} not found")
    if not _has_at_least(role, UPLOAD_MIN_ROLE):
        log.warning(
            "deployment_record.role_insufficient",
            actor_id=str(caller.user.id),
            project_id=str(project_id),
        )
        raise DeploymentForbidden("reporting a deployment needs the developer role on the project")
    return project


def _hit_rate_limit(key: str) -> int | None:
    """None when allowed, else the seconds to wait."""
    item = parse_limit(security_check_upload_rate_limit())
    if limiter.limiter.hit(item, _RATE_SCOPE, key):
        return None
    reset_at = limiter.limiter.get_window_stats(item, _RATE_SCOPE, key).reset_time
    return max(1, math.ceil(reset_at - time.time()))


async def enforce_rate_limit(caller: Uploader) -> None:
    """Refusal 2. Like every limit here it fails open when Redis is down."""
    if not limiter.enabled:
        return
    retry_after = await asyncio.to_thread(_hit_rate_limit, principal_key(caller))
    if retry_after is not None:
        raise DeploymentRateLimited(retry_after)


async def _resolve_service(
    session: AsyncSession, caller: Uploader, project: Project, report: DeploymentReport
) -> tuple[Service, bool]:
    """Refusal 4: the service, and whether it is linked to the project for
    this caller now."""
    linked = await catalog.visible_services_of_project(session, caller.user, project.id)
    if report.service_id is not None:
        service = (
            await session.execute(
                catalog._visible_services(caller.user).where(Service.id == report.service_id)
            )
        ).scalar_one_or_none()
        if service is None:
            raise DeploymentServiceNotFound(f"service {report.service_id} not found")
        return service, any(s.id == service.id for s in linked)
    matches = [s for s in linked if s.name == report.service_name]
    if not matches:
        raise DeploymentServiceNotFound("no service of that name is linked to the project")
    if len(matches) > 1:
        raise DeploymentConflict(
            "two services linked to the project carry that name; report service_id",
            type_=CONFLICT_SERVICE_AMBIGUOUS,
        )
    return matches[0], True


async def report_deployment(
    session: AsyncSession,
    caller: Uploader,
    project: Project,
    report: DeploymentReport,
) -> DeploymentView:
    """Refusals 4 and 5, then the row. The caller has passed 1 to 3."""
    service, linked = await _resolve_service(session, caller, project, report)
    if project.archived_at is not None:
        raise DeploymentConflict("the project is archived", type_=CONFLICT_PROJECT_ARCHIVED)
    if not linked:
        raise DeploymentConflict(
            "the project is not linked to this service", type_=CONFLICT_NOT_LINKED
        )
    if report.scan_id is not None:
        own = (
            await session.execute(
                select(Scan.id).where(Scan.id == report.scan_id, Scan.project_id == project.id)
            )
        ).scalar_one_or_none()
        if own is None:
            raise DeploymentScanNotFound("the scan is not one of this project's scans")

    record = DeploymentRecord(
        service_id=service.id,
        project_id=project.id,
        environment=report.environment,
        scan_id=report.scan_id,
        release_label=report.release_label,
        source=DEPLOYMENT_SOURCE_CI if caller.key is not None else DEPLOYMENT_SOURCE_HUMAN,
        reported_by_user_id=None if caller.key is not None else caller.user.id,
        reported_by_api_key_id=caller.key.id if caller.key is not None else None,
    )
    bind_audit_team(project.team_id)
    session.add(record)
    await session.flush()
    await session.refresh(record)
    if report.environment == DEPLOYMENT_PRODUCTION:
        await session.run_sync(lambda sync: deployment_inputs_changed(sync, [project.id]))
    await session.commit()
    log.info(
        "deployment_record.reported",
        project_id=str(project.id),
        service_id=str(service.id),
        environment=report.environment,
        source=record.source,
    )
    if report.environment == DEPLOYMENT_PRODUCTION:
        # Model p2 reads the current production records; the task does
        # nothing while priorities or the model are off.
        from services.finding_priority_store import request_recompute

        request_recompute(project_ids=[project.id], cause="deployment_record")
    resolved = await _resolved_scans(session, [record])
    return DeploymentView(
        record=record,
        service_name=service.name,
        project_name=project.name,
        api_key_prefix=caller.key.prefix if caller.key is not None else None,
        resolved_scan_ids=resolved[record.id],
        current=True,
    )


# ---------------------------------------------------------------------------
# Read
# ---------------------------------------------------------------------------


async def list_service_deployments(
    session: AsyncSession,
    actor: CurrentUser,
    service_id: uuid.UUID,
    *,
    environment: str | None,
    project_id: uuid.UUID | None,
    current_only: bool,
    limit: int,
    offset: int,
) -> tuple[list[DeploymentView], int]:
    """A service's records for the linked projects *actor* sees, newest
    first. With *current_only* the newest record of each (project,
    environment) only. 404 for a service the caller cannot see."""
    try:
        service = await catalog._visible_service(session, actor, service_id)
    except catalog.ServiceNotFound:
        raise DeploymentServiceNotFound(f"service {service_id} not found") from None
    scope = catalog.linked_project_scope(
        actor, owner_group_id=service.owner_group_id, organization_id=service.organization_id
    )
    conditions: list[ColumnElement[bool]] = [
        DR.service_id == service.id,
        DR.project_id.in_(
            select(Project.id)
            .join(ServiceProject, ServiceProject.project_id == Project.id)
            .where(ServiceProject.service_id == service.id, scope)
        ),
    ]
    if environment is not None:
        conditions.append(DR.environment == environment)
    if project_id is not None:
        conditions.append(DR.project_id == project_id)
    rank = (
        func.row_number()
        .over(
            partition_by=(DR.project_id, DR.environment),
            order_by=(DR.reported_at.desc(), DR.id.desc()),
        )
        .label("rank")
    )
    ranked = select(DR.id.label("id"), rank).where(*conditions).subquery("ranked")
    base = select(DR, ranked.c.rank).join(ranked, ranked.c.id == DR.id)
    if current_only:
        base = base.where(ranked.c.rank == 1)
    total = int(
        (await session.execute(select(func.count()).select_from(base.subquery()))).scalar_one()
    )
    rows = (
        await session.execute(
            base.order_by(DR.reported_at.desc(), DR.id.desc()).limit(limit).offset(offset)
        )
    ).all()
    records = [row[0] for row in rows]
    current = {row[0].id for row in rows if row[1] == 1}
    names = {
        row.id: row.name
        for row in await session.execute(
            select(Project.id, Project.name).where(Project.id.in_({r.project_id for r in records}))
        )
    }
    key_ids = {r.reported_by_api_key_id for r in records if r.reported_by_api_key_id}
    prefixes: dict[uuid.UUID, str] = {}
    if key_ids:
        prefixes = {
            row.id: row.key_prefix
            for row in await session.execute(
                select(APIKey.id, APIKey.key_prefix).where(APIKey.id.in_(key_ids))
            )
        }
    resolved = await _resolved_scans(session, records)
    return (
        [
            DeploymentView(
                record=r,
                service_name=service.name,
                project_name=names.get(r.project_id, ""),
                api_key_prefix=(
                    prefixes.get(r.reported_by_api_key_id) if r.reported_by_api_key_id else None
                ),
                resolved_scan_ids=resolved[r.id],
                current=r.id in current,
            )
            for r in records
        ],
        total,
    )


__all__ = [
    "CONFLICT_NOT_LINKED",
    "CONFLICT_PROJECT_ARCHIVED",
    "CONFLICT_SERVICE_AMBIGUOUS",
    "DeploymentConflict",
    "DeploymentForbidden",
    "DeploymentInvalid",
    "DeploymentProjectNotFound",
    "DeploymentRateLimited",
    "DeploymentRecordError",
    "DeploymentReport",
    "DeploymentScanNotFound",
    "DeploymentServiceNotFound",
    "DeploymentView",
    "authorize_project",
    "deployed_finding_ids",
    "deployed_scan_ids",
    "enforce_rate_limit",
    "list_service_deployments",
    "report_deployment",
]
