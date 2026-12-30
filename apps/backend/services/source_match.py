# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Store what a source match said about a scan.

Two steps, both on the worker's session and committed by its caller:

1. :func:`record_result`, in the transaction that saves the scan's components.
2. :func:`settle_on_success`, in the transaction that marks the scan succeeded.
   A confirmed match then replaces the evidence of its ref and origin
   (:func:`scan_origin`); any other result
   gets a copy of the evidence it is judged on. A scan that fails or is
   cancelled reaches neither, so it changes no evidence.

A scan that was not matched has no result row, and both steps leave it alone.

What evidence is judged by is decided when it is read, not here. The one part
that would go stale is the list of critical CVEs. A re-match of the scan the evidence
came from brings it up to date (:func:`refresh_critical_cves`). Once that scan is
no longer re-matched the last list stands, and so does the copy a scan was given.
"""

from __future__ import annotations

import json
import uuid
from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Final

import structlog
from sqlalchemy import String, cast, delete, func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from integrations.bomlens.contract import EngineResult, storable_text
from models import ComponentVersion, Project, Scan, Vulnerability, VulnerabilityFinding
from models.source_match import (
    EVIDENCE_ACTIVE,
    MATCH_UNVERIFIED,
    MATCH_VERIFIED,
    MATCH_WITHDRAWN,
    ORIGIN_BRANCH,
    ORIGIN_FALLBACK,
    ORIGIN_OTHER_REF,
    ORIGIN_UNREADABLE,
    ORIGIN_UPLOAD,
    REASON_EVIDENCE_TOO_LARGE,
    UNVERIFIED_REASONS,
    WITHDRAWN_REASONS,
    SourceMatchEvidence,
    SourceMatchResult,
    SourceMatchReview,
)
from services.baseline_scan import is_baseline_scan, is_uploaded_archive, main_line_ref
from services.source_match_files import KeptReview

log = structlog.get_logger("source_match")

#: Evidence over either limit is not cut: the match counts as not confirmed and
#: the evidence there is stays.
MAX_EVIDENCE_COMPONENTS: Final = 5_000
MAX_EVIDENCE_BYTES: Final = 2 * 1024 * 1024

#: How long the files of a review stay after a newer one took its place.
REPLACED_REVIEW_DAYS: Final = 30

_REASONS: Final[Mapping[str, tuple[str | None, ...]]] = {
    MATCH_VERIFIED: (None,),
    MATCH_UNVERIFIED: UNVERIFIED_REASONS,
    MATCH_WITHDRAWN: WITHDRAWN_REASONS,
}


class EvidenceTooLarge(Exception):
    """The components do not fit the limits above."""


@dataclass(frozen=True)
class MatchedComponent:
    """A component the match put into the SBOM, as the scan stores it.

    ``purl`` carries the version. ``licenses`` all apply; they are not a choice.
    """

    purl: str
    name: str
    version: str | None = None
    licenses: tuple[str, ...] = ()


@dataclass(frozen=True)
class SourceMatchOutcome:
    """What was decided about one scan's source match, for :func:`record_result`."""

    status: str
    generation: int
    host: str
    reason: str | None = None
    #: Of a confirmed match only. Empty when nothing was put into the SBOM.
    components: tuple[MatchedComponent, ...] = ()
    #: Items in the review queue, or ``None`` when the engine wrote none.
    review_count: int | None = None

    def __post_init__(self) -> None:
        if self.reason not in _REASONS.get(self.status, ()):
            raise ValueError(f"not a source match status and reason: {self.status}, {self.reason}")
        if self.status != MATCH_VERIFIED and (self.components or self.review_count is not None):
            raise ValueError("only a confirmed source match has components or a review")


def scan_origin(scan: Scan) -> str:
    """What ``scan.ref`` stands for, one of ``models.source_match.SCAN_ORIGINS``.

    A ``branch`` scan is one :mod:`services.baseline_scan` would count if its ref
    were the default branch. Its rule for a pinned commit is left out: that is
    about the scan's age, and only a ref's current result leaves evidence.
    """
    metadata = scan.scan_metadata or {}
    if metadata.get("ref") is not None and scan.ref is None:
        return ORIGIN_UNREADABLE
    if is_uploaded_archive(kind=scan.kind, metadata=metadata):
        return ORIGIN_UPLOAD
    if metadata.get("ref_fallback") is not None:
        return ORIGIN_FALLBACK
    names_its_branch = is_baseline_scan(
        kind=scan.kind,
        metadata=metadata,
        scan_ref=scan.ref,
        default_branch=scan.ref,
        requested_sha=None,
        scanned_sha=None,
        ref_tip_sha=None,
    )
    return ORIGIN_BRANCH if names_its_branch else ORIGIN_OTHER_REF


def on_default_branch(origin: str, ref: str | None, default_branch: str | None) -> bool:
    """Whether scans of this origin and ref are the project's baseline scans, with
    the default branch it has now."""
    return origin == ORIGIN_BRANCH and (ref is None or ref == main_line_ref(default_branch))


def _component(
    purl: str, name: str, version: str | None, licenses: Iterable[str]
) -> dict[str, Any]:
    return {
        "purl": storable_text(purl),
        "name": storable_text(name),
        "version": None if version is None else storable_text(version),
        "licenses": [storable_text(item) for item in licenses],
        "critical_cves": [],
    }


def _within_limits(components: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if len(components) > MAX_EVIDENCE_COMPONENTS:
        raise EvidenceTooLarge
    if len(json.dumps(components, ensure_ascii=False).encode()) > MAX_EVIDENCE_BYTES:
        raise EvidenceTooLarge
    return components


def record_result(
    session: Session,
    *,
    scan_id: uuid.UUID,
    outcome: SourceMatchOutcome,
    result: EngineResult,
    kept: KeptReview | None,
) -> None:
    """Write the scan's result row, and its review when files were kept.

    A scan that runs again replaces both.
    """
    clear_result(session, scan_id)
    scan = session.get(Scan, scan_id)
    if scan is None:
        return
    status, reason = outcome.status, outcome.reason
    evidence: dict[str, Any] | None = None
    if status == MATCH_VERIFIED:
        try:
            evidence = {
                "components": _within_limits(
                    [_component(c.purl, c.name, c.version, c.licenses) for c in outcome.components]
                )
            }
        except EvidenceTooLarge:
            status, reason = MATCH_UNVERIFIED, REASON_EVIDENCE_TOO_LARGE
            log.warning(
                "source_match_evidence_too_large",
                scan_id=str(scan_id),
                components=len(outcome.components),
            )
    reviewable = status == MATCH_VERIFIED and kept is not None
    session.add(
        SourceMatchResult(
            scan_id=scan_id,
            status=status,
            reason=reason,
            generation=outcome.generation,
            host=outcome.host,
            included_count=len(outcome.components) if status == MATCH_VERIFIED else None,
            review_count=outcome.review_count if reviewable else None,
            evidence=evidence,
        )
    )
    if reviewable:
        assert kept is not None
        session.add(
            SourceMatchReview(
                id=kept.review_id,
                project_id=scan.project_id,
                scan_id=scan_id,
                ref=scan.ref,
                origin=scan_origin(scan),
                commit_sha=scan.scanned_sha,
                engine_version=storable_text(result.engine_version or "")[:200] or None,
                files=kept.files,
                total_bytes=kept.total_bytes,
                # It becomes the ref's latest review when the scan succeeds.
                expires_at=datetime.now(UTC) + timedelta(days=REPLACED_REVIEW_DAYS),
            )
        )
    session.flush()


def clear_result(session: Session, scan_id: uuid.UUID) -> None:
    """Forget what an earlier run of the same scan stored. Its files go with
    the next clean-up, which finds no row for them."""
    session.execute(delete(SourceMatchReview).where(SourceMatchReview.scan_id == scan_id))
    session.execute(delete(SourceMatchResult).where(SourceMatchResult.scan_id == scan_id))


def settle_on_success(session: Session, scan: Scan, *, current: Callable[[], bool]) -> None:
    """Finish the source match of a scan that has just succeeded.

    ``current`` says whether the scan becomes its ref's current result
    (``tasks._scan_pipeline.replaces_ref_result``). A re-scan of an older commit
    does not, however late it runs, and leaves the evidence and the latest
    review as they are.
    """
    result = session.get(SourceMatchResult, scan.id)
    if result is None:
        return
    if result.status == MATCH_VERIFIED:
        components = list((result.evidence or {}).get("components") or [])
        try:
            components = _with_critical_cves(session, scan.id, components)
        except EvidenceTooLarge:
            log.warning(
                "source_match_evidence_too_large",
                scan_id=str(scan.id),
                components=len(components),
            )
            result.status, result.reason = MATCH_UNVERIFIED, REASON_EVIDENCE_TOO_LARGE
            result.included_count = result.review_count = None
        else:
            result.evidence = None
            if current() and _replace_evidence(session, scan, result.generation, components):
                _make_latest_review(session, scan)
    if result.status != MATCH_VERIFIED:
        result.evidence = _evidence_copy(evidence_for(session, scan))
    session.flush()


def _with_critical_cves(
    session: Session, scan_id: uuid.UUID, components: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """``components`` with the critical CVEs the scan has for each of them,
    whatever a person has decided about those: that is read with the evidence."""
    found: dict[str, set[str]] = defaultdict(set)
    if components:
        rows = session.execute(
            select(ComponentVersion.purl_with_version, Vulnerability.external_id)
            .join(
                VulnerabilityFinding,
                VulnerabilityFinding.component_version_id == ComponentVersion.id,
            )
            .join(Vulnerability, Vulnerability.id == VulnerabilityFinding.vulnerability_id)
            .where(
                VulnerabilityFinding.scan_id == scan_id,
                cast(Vulnerability.severity, String) == "critical",
            )
        )
        for purl, external_id in rows:
            found[purl].add(external_id)
    return _within_limits(
        [{**item, "critical_cves": sorted(found.get(item["purl"], ()))} for item in components]
    )


def _replace_evidence(
    session: Session, scan: Scan, generation: int, components: list[dict[str, Any]]
) -> bool:
    """Whether the evidence of the scan's ref is now this scan's."""
    values = {
        "components": components,
        "scan_id": scan.id,
        "scan_created_at": scan.created_at,
        "generation": generation,
        "state": EVIDENCE_ACTIVE,
        "updated_at": func.now(),
    }
    statement = insert(SourceMatchEvidence).values(
        project_id=scan.project_id, ref=scan.ref, origin=scan_origin(scan), **values
    )
    replaced = session.execute(
        statement.on_conflict_do_update(
            index_elements=["project_id", "ref", "origin"],
            set_=values,
            where=SourceMatchEvidence.scan_created_at <= scan.created_at,
        ).returning(SourceMatchEvidence.id)
    ).first()
    if replaced is None:
        log.info("source_match_evidence_kept_newer", scan_id=str(scan.id))
    return replaced is not None


def _make_latest_review(session: Session, scan: Scan) -> None:
    """The scan's review, if it has one, is the latest of its ref and origin from
    now on. The ones before it keep their files for a while."""
    review_id = session.scalar(
        select(SourceMatchReview.id).where(SourceMatchReview.scan_id == scan.id)
    )
    if review_id is None:
        return
    session.execute(
        update(SourceMatchReview)
        .where(SourceMatchReview.id == review_id)
        .values(expires_at=None)
        .execution_options(synchronize_session=False)
    )
    session.execute(
        update(SourceMatchReview)
        .where(
            SourceMatchReview.project_id == scan.project_id,
            SourceMatchReview.ref.is_not_distinct_from(scan.ref),
            SourceMatchReview.origin == scan_origin(scan),
            SourceMatchReview.id != review_id,
            SourceMatchReview.expires_at.is_(None),
        )
        .values(expires_at=func.now() + timedelta(days=REPLACED_REVIEW_DAYS))
        .execution_options(synchronize_session=False)
    )


def evidence_for(session: Session, scan: Scan) -> SourceMatchEvidence | None:
    """The evidence ``scan`` is judged on when its own match is not confirmed.

    * A scan of the default branch: the newest any scan of it left, whether that
      one named the branch or not.
    * Another scan: that of its own ref and origin, else the default branch's. The
      ref of an ``unreadable`` scan is not known, so it has none of its own.

    An upload falls back on the default branch too. ``services.baseline_scan`` only
    says that an upload cannot speak for that branch, and so what it leaves is
    never another scan's evidence; how the source came in is no reason to judge
    it on nothing.

    The components can be 2 MiB a row, so only those of the row chosen are read.
    """
    default_branch = session.scalar(
        select(Project.default_branch).where(Project.id == scan.project_id)
    )
    rows = session.execute(
        select(SourceMatchEvidence.id, SourceMatchEvidence.ref, SourceMatchEvidence.origin)
        .where(SourceMatchEvidence.project_id == scan.project_id)
        .order_by(SourceMatchEvidence.scan_created_at.desc(), SourceMatchEvidence.scan_id.desc())
    ).all()
    baseline = [row.id for row in rows if on_default_branch(row.origin, row.ref, default_branch)]
    origin = scan_origin(scan)
    own = [
        row.id
        for row in rows
        if (row.ref, row.origin) == (scan.ref, origin) and origin != ORIGIN_UNREADABLE
    ]
    chosen = baseline if on_default_branch(origin, scan.ref, default_branch) else own or baseline
    if not chosen:
        return None
    return session.get(SourceMatchEvidence, chosen[0], populate_existing=True)


def _evidence_copy(evidence: SourceMatchEvidence | None) -> dict[str, Any] | None:
    if evidence is None:
        return None
    return {
        "ref": evidence.ref,
        "origin": evidence.origin,
        "scan_id": str(evidence.scan_id),
        "scan_created_at": evidence.scan_created_at.isoformat(),
        "generation": evidence.generation,
        "state": evidence.state,
        "components": evidence.components,
    }


def refresh_critical_cves(session: Session, scan_id: uuid.UUID) -> None:
    """After a re-match of a scan, in its transaction: the evidence that came
    from it lists the critical CVEs it has now.

    Evidence somebody else holds is left alone. A newer scan of the ref is
    replacing it, and waiting would deadlock: that scan goes on to supersede the
    one whose row the re-match holds.
    """
    evidence = session.scalars(
        select(SourceMatchEvidence)
        .where(SourceMatchEvidence.scan_id == scan_id)
        .with_for_update(skip_locked=True)
    ).first()
    if evidence is None:
        return
    try:
        components = _with_critical_cves(session, scan_id, evidence.components)
    except EvidenceTooLarge:
        log.warning("source_match_evidence_not_refreshed", scan_id=str(scan_id))
        return
    if components != evidence.components:
        evidence.components = components
        evidence.updated_at = datetime.now(UTC)


__all__ = [
    "MAX_EVIDENCE_BYTES",
    "MAX_EVIDENCE_COMPONENTS",
    "REPLACED_REVIEW_DAYS",
    "EvidenceTooLarge",
    "MatchedComponent",
    "SourceMatchOutcome",
    "clear_result",
    "evidence_for",
    "on_default_branch",
    "record_result",
    "refresh_critical_cves",
    "scan_origin",
    "settle_on_success",
]
