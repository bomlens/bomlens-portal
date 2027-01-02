# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What a person of the project's group may read about its source match.

It reads and never changes anything. A project the caller cannot reach answers
404 before anything is said about its scans. The match service's host is for a
super admin who is signed in, not for an API key.
"""

from __future__ import annotations

import uuid
from typing import Any, Final

from sqlalchemy import ColumnElement, and_, case, exists, func, literal, or_, select
from sqlalchemy.dialects.postgresql import JSONPATH
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from core.security import CurrentUser
from models import ComponentVersion, LicenseFinding, Scan, ScanComponent
from models.source_match import (
    EVIDENCE_ACTIVE,
    EVIDENCE_RELEASE_PENDING,
    EVIDENCE_RELEASED,
    MATCH_VERIFIED,
    SourceMatchEvidence,
    SourceMatchResult,
)
from schemas.source_match import (
    MAX_EVIDENCE_ROWS,
    MAX_LISTED,
    ProjectSourceMatch,
    SourceMatchBranchEvidence,
    SourceMatchDiffers,
    SourceMatchLeftOut,
    SourceMatchLibrary,
    SourceMatchScanResult,
)
from services.scan_resolution import resolve_snapshot_scan_id
from services.source_match import copied, evidence_held
from services.source_match_access import (
    SourceMatchProjectNotFound,
    reachable_project,
)
from services.source_match_gate import EXCLUDED_BY_DECISION
from services.source_match_switch import matching_on

#: As the component API.
READ_MIN_ROLE: Final = "viewer"
_FIRST: Final = literal(f"$[0 to {MAX_LISTED - 1}]", JSONPATH)
#: All but what a decision left in another version and no licence of the old one
#: behind: the library is there, and the gate counts nothing of the entry. One
#: whose ``allowed`` is null has no approval, and the gate counts its CVEs.
_LISTABLE: Final = literal(
    '$[*] ? (!(@.allowed.type() == "array" && @.licenses.size() == 0'
    ' && exists(@.decisions[*]) && !exists(@.decisions[*] ? (@.decision != "version"))))',
    JSONPATH,
)


async def _role(session: AsyncSession, actor: CurrentUser, project_id: uuid.UUID) -> str:
    """Every role in the project's group may read it: viewer is the least one."""
    _, role = await reachable_project(
        session,
        actor,
        project_id,
        resource="source_match",
        resource_id=project_id,
        deny=SourceMatchProjectNotFound,
    )
    return role


def _listed(items: Any) -> tuple[Any, Any]:
    """The first items of a stored list and the count of all; it can hold thousands."""
    return (
        func.coalesce(func.jsonb_path_query_array(items, _FIRST), func.jsonb_build_array()),
        func.coalesce(func.jsonb_array_length(items), 0),
    )


async def _result(
    session: AsyncSession, project_id: uuid.UUID, scan_id: uuid.UUID, *, with_host: bool
) -> SourceMatchScanResult | None:
    row = SourceMatchResult
    stored = row.evidence
    # A confirmed match is judged on what it found again and did not count. Both
    # on what decisions took out.
    copy = case((row.status == MATCH_VERIFIED, stored["carried"]), else_=stored["components"])
    # What was allowed for another ref allows nothing here, so all of it is judged.
    listable = case(
        (stored["borrowed"].is_not(None), copied),
        else_=func.jsonb_path_query_array(copied, _LISTABLE),
    )
    found = (
        await session.execute(
            select(
                row.status,
                row.reason,
                row.included_count,
                row.review_count,
                row.host,
                row.copy_released,
                stored["ref"].astext.label("ref"),
                stored["scan_id"].astext.label("evidence_scan_id"),
                stored["scan_created_at"].astext.label("evidence_scan_created_at"),
                or_(copy.is_not(None), stored["excluded"].is_not(None)).label("has_evidence"),
                select(Scan.created_at)
                .where(Scan.id == scan_id)
                .scalar_subquery()
                .label("of_scan_at"),
                matching_on(project_id).label("on"),
                *(
                    column.label(name)
                    for names, items in (
                        (("libraries", "library_count"), listable),
                        (("left_out", "left_out_count"), stored["left_out"]),
                        (("differs", "differs_count"), stored["differs"]),
                    )
                    for name, column in zip(names, _listed(items), strict=True)
                ),
            ).where(row.scan_id == scan_id)
        )
    ).one_or_none()
    if found is None:
        return None
    state = None
    # With matching off, evidence without a library has nothing to release.
    if found.has_evidence and (found.on or found.library_count):
        if found.copy_released:
            state = EVIDENCE_RELEASED
        else:
            state = EVIDENCE_ACTIVE if found.on else EVIDENCE_RELEASE_PENDING

    def library(item: dict[str, Any]) -> SourceMatchLibrary:
        carried = item.get("carried") or {}
        # What decisions took out of this scan's own match was found by this scan.
        own = "allowed" in item and found.status == MATCH_VERIFIED
        return SourceMatchLibrary(
            purl=item["purl"],
            name=item["name"],
            version=item["version"],
            licenses=item["licenses"],
            hidden_by=EXCLUDED_BY_DECISION if "allowed" in item else carried.get("why"),
            scan_id=carried.get("scan_id")
            or found.evidence_scan_id
            or (scan_id if own else None),
            scan_created_at=carried.get("scan_created_at")
            or found.evidence_scan_created_at
            or (found.of_scan_at if own else None),
        )

    return SourceMatchScanResult(
        status=found.status,
        reason=found.reason,
        included_count=found.included_count,
        review_count=found.review_count,
        evidence_state=state,  # type: ignore[arg-type]
        evidence_ref=found.ref,
        evidence_scan_id=found.evidence_scan_id,
        evidence_scan_created_at=found.evidence_scan_created_at,
        library_count=found.library_count,
        libraries=[library(item) for item in found.libraries],
        left_out_count=found.left_out_count,
        left_out=[SourceMatchLeftOut.model_validate(item) for item in found.left_out],
        differs_count=found.differs_count,
        differs=[SourceMatchDiffers.model_validate(item) for item in found.differs],
        host=found.host if with_host else None,
    )


async def project_source_match(
    session: AsyncSession,
    actor: CurrentUser,
    project_id: uuid.UUID,
    scan_id: uuid.UUID | None = None,
) -> ProjectSourceMatch:
    """The match of ``scan_id``, or of the project's current scan, and the
    evidence the project has now. Raises ``SnapshotScanNotFound`` for a scan that
    is not a succeeded one of the project."""
    role = await _role(session, actor, project_id)
    resolved = await resolve_snapshot_scan_id(session, project_id, scan_id)
    row, named = SourceMatchEvidence, aliased(SourceMatchEvidence)
    evidence = (
        await session.execute(
            select(
                row.ref,
                row.origin,
                row.state,
                row.scan_id,
                row.scan_created_at,
                func.jsonb_array_length(evidence_held).label("library_count"),
                func.count().over().label("total"),
            )
            .where(
                row.project_id == project_id,
                # A scan of the default branch keeps its evidence without a name
                # too. Listed once.
                or_(
                    row.ref.is_not(None),
                    ~exists().where(
                        named.project_id == project_id,
                        named.scan_id == row.scan_id,
                        named.origin == row.origin,
                        named.ref.is_not(None),
                    ),
                ),
            )
            .order_by(row.scan_created_at.desc(), row.ref.asc().nulls_last(), row.id)
            .limit(MAX_EVIDENCE_ROWS)
        )
    ).all()
    return ProjectSourceMatch(
        scan_id=resolved,
        result=None
        if resolved is None
        else await _result(
            session,
            project_id,
            resolved,
            with_host=role == "super_admin" and not actor.via_api_key,
        ),
        release_pending=any(item.state == EVIDENCE_RELEASE_PENDING for item in evidence),
        evidence_count=evidence[0].total if evidence else 0,
        evidence=[SourceMatchBranchEvidence.model_validate(item) for item in evidence],
    )


def scan_was_matched(scan_id: uuid.UUID) -> ColumnElement[bool]:
    return exists().where(SourceMatchResult.scan_id == scan_id)


def found_by_match(scan_id: uuid.UUID) -> ColumnElement[bool]:
    """Whether only the source match says that the component has the license, for
    a query that groups or partitions license findings by both. False for a scan
    that was not matched: the in-process pipeline marks its findings the same way.
    """
    source = func.coalesce(LicenseFinding.raw_data["source"].astext, "")
    return and_(func.bool_and(source == "scanoss"), scan_was_matched(scan_id))


def match_was_reviewed(raw_data: Any) -> ColumnElement[bool]:
    """Whether a person has said that the library of this ``scan_components`` row is
    there: one the match added, or a declared one it also found."""
    return or_(
        func.coalesce(raw_data["reviewed"].astext, "") == "true",
        func.coalesce(raw_data["fingerprint_match"]["reviewed"].astext, "") == "true",
    )


def reviewed_in_scan(scan_id: uuid.UUID) -> ColumnElement[bool]:
    """:func:`match_was_reviewed` for a query with one row of ``ComponentVersion``."""
    return (
        exists()
        .where(
            ScanComponent.scan_id == scan_id,
            ScanComponent.component_version_id == ComponentVersion.id,
            match_was_reviewed(ScanComponent.raw_data),
        )
        .correlate(ComponentVersion)
    )


async def has_source_match(session: AsyncSession, project_id: uuid.UUID) -> bool:
    """Whether :func:`project_source_match` has anything to show, of any scan.
    For a caller who may read the project, which is who may read its match."""
    result, evidence = SourceMatchResult, SourceMatchEvidence
    found = await session.scalar(
        select(
            or_(
                select(evidence.id).where(evidence.project_id == project_id).exists(),
                select(result.scan_id)
                .join(Scan, Scan.id == result.scan_id)
                .where(and_(Scan.project_id == project_id, Scan.status == "succeeded"))
                .exists(),
            )
        )
    )
    return bool(found)


__all__ = [
    "READ_MIN_ROLE",
    "found_by_match",
    "has_source_match",
    "match_was_reviewed",
    "project_source_match",
    "reviewed_in_scan",
    "scan_was_matched",
]
