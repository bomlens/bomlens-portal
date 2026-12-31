# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Policy gate + SCA PR-comment HTTP surface — Phase 5 PR #17.

Endpoints:

  - GET  /v1/projects/{project_id}/gate-result
        Return the build-blocking verdict for the project's most recent
        successful scan. Accepts either a JWT (web UI) or an API key (CI
        runners) bearer token.

  - POST /v1/scans/{scan_id}/post-pr-comment
        Render the SCA Markdown report and (optionally) post it as a
        comment on a GitHub PR. ``dry_run=true`` returns the body without
        touching api.github.com — that is the default contract used by CI
        rehearsal flows and by the integration tests.

All 4xx / 5xx responses are RFC 7807 ``application/problem+json``. Cross-team
attempts are existence-hidden as 404 (matching the pattern PR #11 introduced
for vulnerabilities and license findings) so probing the gate surface cannot
enumerate other teams' projects.

Auth dispatch
-------------
Both endpoints accept JWT *or* API key bearer tokens via
:func:`_principal_from_jwt_or_api_key`. The dispatcher resolves the
Authorization header by prefix — ``tos_*`` tokens go through
:func:`get_api_key_principal`, JWT-shaped tokens through
:func:`get_optional_current_user`. Either path returns a ``CurrentUser`` with
identical downstream contract; neither path elevates privilege beyond what
the bearer's owner has at request time.
"""

from __future__ import annotations

import json
import os
import typing
import uuid
from collections.abc import AsyncGenerator, Callable, Coroutine
from contextlib import aclosing
from dataclasses import replace
from typing import Any, Literal

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from sqlalchemy import String, cast, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql.selectable import Subquery

from api.v1._snapshot_anchor import _principal_for_anchor, snapshot_anchor
from core.api_key_auth import get_api_key_principal
from core.audit import bind_audit_team, get_audit_context, mask_sensitive_columns
from core.authz import assert_team_access
from core.config import (
    gate_checks_enabled,
    gate_verdicts_enabled,
    host_text_language,
    slsa_builder_version,
)
from core.db import get_db
from core.errors import problem_response
from core.security import CurrentUser, get_optional_current_user
from models import (
    AuditLog,
    Component,
    ComponentVersion,
    LicenseFinding,
    Project,
    Scan,
    ScanComponent,
    VulnerabilityFinding,
)
from models import (
    License as LicenseModel,
)
from models import (
    Vulnerability as VulnerabilityModel,
)
from models.gate_verdict import GateVerdict
from schemas.policy_gate import (
    MAX_BLOCKING_LIBRARIES,
    GateBlockingLibrary,
    GateCheck,
    GateCheckCounts,
    GateCheckPolicy,
    GateCheckPolicySource,
    GateResultResponse,
    GateSourceMatch,
    PostPRCommentRequest,
    PostPRCommentResponse,
)
from services.comment_repositories import CommentRepositoryNotAllowed, assert_comment_allowed
from services.gate_checks import (
    CheckResult,
    ChecksScanNotFound,
    SeverityCounts,
    checks_snapshot,
    evaluate_checks_in_snapshot,
    newest_scan_of_commit,
    normalize_commit_sha,
    overall_verdict,
    top_violations,
)
from services.gate_sarif import SarifVerdict, build_sarif
from services.gate_verdict_posting import pinned_scan_id
from services.gate_verdict_service import ref_key
from services.group_role import assert_may_write_project
from services.host_text import TOP_VIOLATIONS, verdict_links
from services.policy_gate import (
    _CLOSED_FINDING_STATUSES,
)
from services.project_service import ProjectError, ProjectForbidden, ProjectNotFound
from services.sca_comment import (
    CommentSummary,
    CommitStatusNote,
    RecommendedUpgrade,
    SCACommentError,
    SCACommentRepositoryMismatch,
    assert_comment_repository,
    post_pr_comment,
)
from services.sca_verdict import verdict_view
from services.scan_resolution import (
    SnapshotScanNotFound,
    gate_fallback_scan_id,
    latest_succeeded_scan_id,
    resolve_snapshot_scan_id,
)
from services.scan_service import normalize_ref
from services.source_match_gate import EvidenceVerdict, origin_named
from services.stated_gate import StatedVerdict, reads_exceptions, stated_verdict, verdict_snapshot
from services.upgrade_recommendation import (
    FindingSignal,
    priority_rank,
    recommend_for_component,
)

# Severity / license category buckets we always emit in the SCA-comment
# summary. Mirrors ``services.project_detail_service._ALL_SEVERITY_KEYS`` /
# ``_ALL_LICENSE_KEYS`` — duplicated locally rather than imported through a
# private symbol to keep the module boundary clean.
_SEVERITY_KEYS = ("critical", "high", "medium", "low", "info", "none")
_LICENSE_KEYS = ("forbidden", "conditional", "allowed", "unknown")

# Cap on how many "upgrade to X" rows the PR comment surfaces (v2.2 2.2-a3) so
# the comment stays scannable even for a large dependency tree. The highest-
# priority (direct, high-severity, high-EPSS) upgrades win the slots.
_MAX_COMMENT_RECOMMENDATIONS = 10
# Cap on how many CVE ids we list per recommended upgrade row.
_MAX_CVES_PER_RECOMMENDATION = 5

router = APIRouter(prefix="/v1", tags=["policy-gate"])
log = structlog.get_logger("policy_gate.api")


# ---------------------------------------------------------------------------
# JWT-or-API-Key auth dispatcher
# ---------------------------------------------------------------------------


async def _principal_from_jwt_or_api_key(
    request: Request,
    session: AsyncSession = Depends(get_db),
) -> CurrentUser:
    """Resolve the bearer token to a :class:`CurrentUser`.

    Tries API-key auth first (cheap prefix check + bcrypt verify), falls
    back to JWT. Raises 401 with an RFC 7807 envelope when neither path
    yields an active principal.

    The two helpers we delegate to (``get_api_key_principal`` /
    ``get_optional_current_user``) each carry their own session dependency,
    but FastAPI deduplicates Depends-of-the-same-callable within a request,
    so the actual DB hits are: 1 authenticate_api_key (if it looks like a
    key) + 1 user lookup. JWT path only does the user lookup.
    """
    # First, try API key — the helper returns None if the token is not a
    # tos_-shaped key, so JWTs fall straight through to the next branch.
    principal = await get_api_key_principal(request, session)
    if principal is not None and principal.is_active:
        return principal

    principal = await get_optional_current_user(request, session)
    if principal is not None and principal.is_active:
        return principal

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required",
    )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _problem_for_project_error(request: Request, exc: ProjectError) -> Response:
    return problem_response(
        status_code=exc.status_code,
        title=exc.title,
        detail=str(exc) or exc.title,
        instance=request.url.path,
    )


def _problem_for_sca_comment_error(request: Request, exc: SCACommentError) -> Response:
    return problem_response(
        status_code=exc.status_code,
        title=exc.title,
        detail=str(exc) or exc.title,
        instance=request.url.path,
    )


async def _load_project_for_gate(
    session: AsyncSession,
    project_id: uuid.UUID,
    actor: CurrentUser,
) -> Project:
    """Project lookup with **existence-hide** cross-team behaviour.

    Unlike ``services.project_service.get_project`` (which raises 403 for
    cross-team callers because the rest of the project surface treats team
    membership as non-secret), the gate result endpoint is reachable by API
    keys whose owners may not even know the project exists. We hide
    existence with a 404 so a stolen key cannot enumerate every project_id
    the platform has ever issued.
    """
    result = await session.execute(select(Project).where(Project.id == project_id))
    project = result.scalar_one_or_none()
    if project is None:
        raise ProjectNotFound(f"project {project_id} not found")

    await assert_team_access(
        session,
        actor,
        project.team_id,
        log=log,
        resource="policy_gate",
        resource_id=str(project_id),
        deny=lambda: ProjectNotFound(f"project {project_id} not found"),
    )

    # M-2 — a project-scoped API key is bounded to ITS project. The gate-result
    # and post-pr-comment endpoints accept API keys, so the team gate alone let
    # a single-project CI key read a SIBLING project's gate data / SCA report
    # (and, with dry_run=false, exfiltrate it to an arbitrary PR). Hide
    # existence with the same 404 the cross-team branch uses.
    if actor.api_key_project_id is not None and actor.api_key_project_id != project.id:
        raise ProjectNotFound(f"project {project_id} not found")
    return project


def _source_match(match: EvidenceVerdict | None) -> GateSourceMatch | None:
    if match is None:
        return None
    return GateSourceMatch(
        state=match.state,
        reason=match.reason,  # type: ignore[arg-type]
        evidence_ref=match.evidence_ref,
        evidence_scan_id=match.evidence_scan_id,
        evidence_scan_created_at=match.evidence_scan_created_at,
        blocking_count=match.blocking_count,
        blocking=[
            GateBlockingLibrary.model_validate(library)
            for library in match.blocking[:MAX_BLOCKING_LIBRARIES]
        ],
        how_to_resolve=match.how_to_resolve if match.blocking else None,
    )


def _build_response_body(verdict: StatedVerdict) -> GateResultResponse:
    result = verdict.result
    return GateResultResponse(
        gate=result.gate,
        reason=result.reason,
        excluded_component_count=result.excluded_component_count,
        critical_cve_count=result.critical_cve_count,
        released_by_exception=verdict.released_by_exception,
        source_match=_source_match(result.source_match),
        matched_eol_count=result.matched_eol_count,
        forbidden_license_count=result.forbidden_license_count,
        epss_gate_count=result.epss_gate_count,
        epss_threshold=result.epss_threshold,
        reachable_critical_cve_count=result.reachable_critical_cve_count,
        reachable_gate_enforced=result.reachable_gate_enforced,
        malicious_component_count=result.malicious_component_count,
        malicious_gate_enforced=result.malicious_gate_enforced,
        malicious_scan_assessed=result.malicious_scan_assessed,
        component_outcome=result.component_outcome,
        epss_outcome=result.epss_outcome,
        epss_on_missing_data=result.epss_on_missing_data,
        kev_gate_count=result.kev_gate_count,
        kev_gate_enabled=result.kev_gate_enabled,
        kev_outcome=result.kev_outcome,
        kev_on_missing_data=result.kev_on_missing_data,
        eol_gate_count=result.eol_gate_count,
        eol_gate_enabled=result.eol_gate_enabled,
        eol_outcome=result.eol_outcome,
        eol_on_missing_data=result.eol_on_missing_data,
        incomplete_scan_gate_enabled=result.incomplete_scan_gate_enabled,
        incomplete_scan_outcome=result.incomplete_scan_outcome,
        incomplete_scan_basis=result.incomplete_scan_basis,
        incomplete_scan_on_unknown=result.incomplete_scan_on_unknown,
        project_id=result.project_id,
        scan_id=result.scan_id,
        evaluated_at=result.evaluated_at,
    )


# ---------------------------------------------------------------------------
# Per-gate checks (unit 4-09, behind GATE_CHECKS_ENABLED)
# ---------------------------------------------------------------------------

#: A ``commit_sha`` that is not a full hex commit id.
INVALID_COMMIT_SHA_TYPE = "https://docs.trustedoss.io/errors/invalid-commit-sha"
#: A pinned ``scan_id`` (or ``release``) that is neither the current result nor
#: a scan of the given commit.
GATE_SCAN_NOT_SELECTABLE_TYPE = "https://docs.trustedoss.io/errors/gate-scan-not-selectable"


def _counts(counts: SeverityCounts) -> GateCheckCounts:
    return GateCheckCounts(
        critical=counts.critical,
        high=counts.high,
        medium=counts.medium,
        low=counts.low,
        info=counts.info,
        unknown=counts.unknown,
    )


def _gate_check(check: CheckResult) -> GateCheck:
    policy = check.policy
    return GateCheck(
        check_type=check.check_type,
        state=check.state,
        verdict=check.verdict,
        decides_overall=policy.enforcement_mode == "block",
        counts=_counts(check.counts),
        excepted_counts=_counts(check.excepted_counts),
        excepted_count=check.excepted_count,
        blocking_count=check.blocking_count,
        priority_blocking_count=check.priority_blocking_count,
        priority_unjudged_count=check.priority_unjudged_count,
        policy=GateCheckPolicy(
            block_severity=policy.block_severity,
            block_priority=policy.block_priority,
            enforcement_mode=policy.enforcement_mode,  # type: ignore[arg-type]
            missing_run_mode=policy.missing_run_mode,
            commit_status_enforcement_mode=policy.commit_status_enforcement_mode,
            commit_status_observe_reason=policy.commit_status_observe_reason,
            sources={
                name: GateCheckPolicySource(
                    origin=source.origin,
                    group_id=source.group_id,
                    floored_group_id=source.floored_group_id,
                )
                for name, source in policy.sources.items()
            },
        ),
        scan_id=check.scan_id,
        run_ids=list(check.run_ids),
        commit_sha=check.commit_sha,
        sha_source=check.sha_source,
        reason_codes=check.reason_codes,
        excluded_component_count=check.excluded_component_count,
    )


async def _scan_selectable(
    session: AsyncSession,
    project_id: uuid.UUID,
    scan_id: uuid.UUID,
    *,
    commit_sha: str | None,
    ref: str | None,
) -> bool:
    """Whether a caller may pin ``scan_id`` (a succeeded scan of the project).

    Only the current result (the project's, or the named ref's) or the
    newest succeeded scan of the given commit, which is the scan the SCA
    gate would judge that commit on. Any other succeeded scan is an older
    result, and judging it would let a caller pick a past passing result
    for today's build, including an older scan of the same commit.

    This prevents mistakes; it is not a security boundary. A caller who may
    read the project can read every scan of it anyway."""
    if commit_sha is not None and scan_id == await newest_scan_of_commit(
        session, project_id, commit_sha
    ):
        return True
    return await _is_current_result(session, project_id, scan_id, ref=ref)


#: ``view``: show an older result to a person, never judge a build on it.
VIEW_SNAPSHOT: Literal["snapshot"] = "snapshot"


async def _is_current_result(
    session: AsyncSession, project_id: uuid.UUID, scan_id: uuid.UUID | None, *, ref: str | None
) -> bool:
    """Whether ``scan_id`` is the project's current result, or ``ref``'s."""
    if scan_id is None:
        return False
    if scan_id == await latest_succeeded_scan_id(session, project_id):
        return True
    return ref is not None and scan_id == await latest_succeeded_scan_id(
        session, project_id, ref=ref
    )


async def _gate_result_with_checks(
    request: Request,
    session: AsyncSession,
    project_id: uuid.UUID,
    *,
    scan_id: uuid.UUID | None,
    ref: str | None,
    origin: str | None,
    commit_sha: str | None,
    viewing: bool,
) -> Response:
    """The gate result with ``checks``, ``overall`` and ``excepted_count``.

    Order of answers: the project check has already run (404 for a caller
    who may not read it), then a malformed commit (422), then a pinned scan
    that does not exist here (404, as before), then a pinned scan that may
    not be chosen (422). ``viewing`` (``view=snapshot`` from a signed-in
    person) skips only that last one: the answer then says which view it is
    and whether the scan is the current result.

    The scan resolution, the pin check, the legacy fields and ``checks``
    all read one REPEATABLE READ snapshot, so a scan finishing meanwhile
    cannot let a stale pin through or make ``gate`` and ``checks`` read
    different scans. The legacy fields are computed by the same call as
    without the switch (D4-10).

    The access checks wrote nothing; the commit below ends their
    transaction, and no statement runs between it and the snapshot, so
    ``SnapshotNotFresh`` cannot be raised here (the snapshot test holds
    that the session has no transaction when the snapshot starts)."""
    try:
        commit = normalize_commit_sha(commit_sha)
    except ValueError:
        return problem_response(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            title="Invalid Commit",
            detail="commit_sha must be a full 40 or 64 character hex commit id.",
            instance=request.url.path,
            type_=INVALID_COMMIT_SHA_TYPE,
        )
    await session.commit()
    async with checks_snapshot(session):
        try:
            resolved_scan_id = await resolve_snapshot_scan_id(session, project_id, scan_id, ref=ref)
        except SnapshotScanNotFound:
            return _scan_snapshot_not_found(request)
        if (
            scan_id is not None
            and not viewing
            and not await _scan_selectable(
                session, project_id, scan_id, commit_sha=commit, ref=ref
            )
        ):
            return problem_response(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                title="Scan Not Selectable",
                detail=(
                    "A pinned scan must be the project's current result, the current "
                    "result of the given ref, or the newest scan of the given commit_sha."
                ),
                instance=request.url.path,
                type_=GATE_SCAN_NOT_SELECTABLE_TYPE,
            )
        gate_verdict = await stated_verdict(
            session, project_id, scan_id=resolved_scan_id, ref=ref, origin=origin
        )
        current = viewing and await _is_current_result(
            session, project_id, gate_verdict.result.scan_id, ref=ref
        )
        # The pinned scan was found in this snapshot by the same predicates,
        # so evaluating it cannot raise ChecksScanNotFound.
        evaluation = await evaluate_checks_in_snapshot(
            session,
            project_id,
            commit_sha=commit,
            scan_id=scan_id,
            ref=ref,
            origin=origin,
            evaluated=gate_verdict.evaluated,
        )

    body = _build_response_body(gate_verdict)
    if viewing:
        body.view = VIEW_SNAPSHOT
        body.current = current
    body.checks = [_gate_check(c) for c in evaluation.checks]
    body.overall = overall_verdict(evaluation.checks)
    body.excepted_count = sum(c.excepted_count for c in evaluation.checks)
    return Response(
        content=body.model_dump_json(),
        status_code=status.HTTP_200_OK,
        media_type="application/json",
    )


def _scan_snapshot_not_found(request: Request) -> Response:
    return problem_response(
        status_code=status.HTTP_404_NOT_FOUND,
        title="Scan Snapshot Not Found",
        detail="No succeeded scan with that id exists for this project.",
        instance=request.url.path,
    )


#: The fields only the per-gate checks add; left out of the body while
#: ``GATE_CHECKS_ENABLED`` is off, so the answer is what it was before.
_CHECKS_FIELDS = frozenset({"checks", "overall", "excepted_count"})


# ---------------------------------------------------------------------------
# GET /v1/projects/{project_id}/gate-result
# ---------------------------------------------------------------------------


class _AccessBeforeValidationRoute(APIRoute):
    """The gate-result route, answering access before parameter validation.

    FastAPI refuses a malformed ``scan_id`` or an overlong ``ref`` or
    ``release`` with 422 before the handler runs, so a caller who may not
    read the project learned that its parameters were judged, not hidden.
    While ``GATE_CHECKS_ENABLED`` is on, such a refusal first runs the
    project check, and a caller it denies gets the project's 404 instead.
    While it is off the 422 stays as it was (pre-existing behaviour)."""

    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        handler = super().get_route_handler()

        async def access_first(request: Request) -> Response:
            try:
                return await handler(request)
            except RequestValidationError:
                if not gate_checks_enabled():
                    raise
                hidden = await _project_hidden(request)
                if hidden is not None:
                    return hidden
                raise

        return access_first


async def _project_hidden(request: Request) -> Response | None:
    """The project's 404 for a caller who may not read it, else None."""
    try:
        project_id = uuid.UUID(str(request.path_params.get("project_id")))
    except ValueError:
        return None
    # get_db is an async generator, typed as an iterator.
    sessions = typing.cast(AsyncGenerator[AsyncSession, None], get_db(request))
    async with aclosing(sessions):
        session = await anext(sessions)
        principal = await _principal_for_anchor(request, session)
        if principal is None or not principal.is_active:
            return None
        try:
            await _load_project_for_gate(session, project_id, principal)
        except ProjectError as exc:
            return _problem_for_project_error(request, exc)
    return None


async def get_gate_result_endpoint(
    request: Request,
    project_id: uuid.UUID,
    scan_id: uuid.UUID | None = Depends(snapshot_anchor),
    ref: str | None = Query(
        default=None,
        max_length=255,
        description=(
            "Optional branch anchor: evaluate against the newest succeeded scan "
            "of this normalized git ref (``main``, ``pr-12``) instead of the "
            "project's main line. A CI job should pass its own ref so its verdict "
            "cannot be decided by a scan of a different branch. Exact: a ref with "
            "no succeeded scan yields the no-signal pass, never another branch's "
            "findings. Ignored when ``scan_id`` is given, which is more specific. A "
            "branch and a tag can share a name, so give the full one "
            "(``refs/heads/main``): with ``commit_sha``, only then do decisions on "
            "the source match that were approved for the ref count."
        ),
    ),
    commit_sha: str | None = Query(
        default=None,
        description=(
            "Optional commit the build is for: the full 40 or 64 character hex "
            "id. ``checks`` then judges the SCA gate on the scan that checked out "
            "exactly this commit and the upload gates on the SARIF runs reported "
            "for it. A malformed value is a 422. Does not change ``gate`` or the "
            "other legacy fields."
        ),
    ),
    view: str | None = Query(
        default=None,
        json_schema_extra={"enum": [VIEW_SNAPSHOT]},
        description=(
            "``snapshot`` shows any succeeded scan of the project given as "
            "``scan_id`` or ``release``, for a person looking at an older "
            "release while ``GATE_CHECKS_ENABLED`` is on. The answer carries "
            "``view`` and ``current``. It has no effect for an API key, which "
            "still gets 422 for an older scan, so a build cannot be judged on "
            "one. Any other value is a 422. Ignored while ``GATE_CHECKS_ENABLED`` is off."
        ),
    ),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(_principal_from_jwt_or_api_key),
) -> Response:
    try:
        await _load_project_for_gate(session, project_id, actor)
    except ProjectError as exc:
        return _problem_for_project_error(request, exc)

    if gate_checks_enabled():
        if view not in (None, VIEW_SNAPSHOT):
            return problem_response(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                title="Invalid View",
                detail="view must be snapshot, or left out.",
                instance=request.url.path,
            )
        return await _gate_result_with_checks(
            request,
            session,
            project_id,
            scan_id=scan_id,
            ref=normalize_ref(ref),
            origin=origin_named(ref),
            commit_sha=commit_sha,
            viewing=view == VIEW_SNAPSHOT and not actor.via_api_key,
        )

    # D4-10: where ``gate`` reads exceptions, which scan is current, the
    # counts and the exceptions have to come from one snapshot: a scan finishing between
    # two reads could renew a path exception for a finding of this older scan.
    async with verdict_snapshot(session):
        # Resolve the snapshot anchor AFTER the project access check so a
        # cross-team caller is rejected by the project guard before any scan
        # lookup. An invalid pinned scan_id (cross-project / non-succeeded /
        # nonexistent) → existence-hide 404. ``None`` → latest succeeded
        # (unchanged CI default).
        try:
            resolved_scan_id = await resolve_snapshot_scan_id(
                session, project_id, scan_id, ref=normalize_ref(ref)
            )
        except SnapshotScanNotFound:
            return _scan_snapshot_not_found(request)

        # Pass the ref as well: `resolved_scan_id` is None both when nothing was
        # pinned and when the named branch has no succeeded scan, and only the ref
        # tells evaluate_gate which of the two it is.
        gate_verdict = await stated_verdict(
            session,
            project_id,
            scan_id=resolved_scan_id,
            ref=normalize_ref(ref),
            origin=origin_named(ref),
        )
    body = _build_response_body(gate_verdict)
    return Response(
        content=body.model_dump_json(exclude=set(_CHECKS_FIELDS)),
        status_code=status.HTTP_200_OK,
        media_type="application/json",
    )


router.add_api_route(
    "/projects/{project_id}/gate-result",
    get_gate_result_endpoint,
    methods=["GET"],
    response_model=GateResultResponse,
    summary="Evaluate the build-gate verdict for the project's current-state scan",
    route_class_override=_AccessBeforeValidationRoute,
)


#: Finding statuses kept OUT of the SARIF document.
#:
#: The first three are the gate's own closed set (``services.policy_gate.
#: _CLOSED_FINDING_STATUSES``): a triager has said the code is not affected,
#: the report was wrong, or it is already fixed. ``suppressed`` is added here
#: and NOT there, which is the one deliberate divergence between the two
#: surfaces: the gate counts a suppression because "may this build proceed" is
#: not answered by a local decision to look away, while code scanning must not
#: re-raise an alert a team already triaged, because a scanner that does that
#: teaches reviewers to ignore it. Anything else, including ``new`` and
#: ``analyzing``, is reported.
_SARIF_EXCLUDED_STATUSES: tuple[str, ...] = (
    "not_affected",
    "false_positive",
    "fixed",
    "suppressed",
)


def _scan_verdict() -> Subquery:
    """Each snapshot row's verdict as the gate reads it: the verdict accessor
    in ``scan_pinned`` mode (stage 2b, unit 2b-06), the same view
    ``services.policy_gate`` counts with. The PR comment and the SARIF
    document describe one scan, so they read a person's verdict and never the
    automatic resolution of the finding layer; a row nobody decided on, or
    not linked, reads ``new`` (never NULL, so ``NOT IN`` keeps it)."""
    return verdict_view("scan_pinned", name="gate_verdict")


# ---------------------------------------------------------------------------
# GET /v1/projects/{project_id}/gate-result/sarif
# ---------------------------------------------------------------------------


async def _open_findings_for_sarif(
    session: AsyncSession,
    *,
    scan_id: uuid.UUID,
    left_out: frozenset[uuid.UUID] = frozenset(),
) -> list[dict[str, Any]]:
    """Open findings on a scan, flattened for the SARIF mapper.

    The same join and the same ``_CLOSED_FINDING_STATUSES`` filter the gate
    counts with, so the two surfaces cannot disagree about what "open" means.
    Suppressed findings are excluded here even though the gate counts them:
    see the module docstring of ``services.gate_sarif`` for why the two answers
    differ on purpose. ``left_out`` are the findings the gate does not count
    because of an exception.
    """
    verdict = _scan_verdict()
    rows = (
        await session.execute(
            select(
                VulnerabilityFinding.id.label("finding_id"),
                VulnerabilityModel.external_id.label("cve_id"),
                cast(VulnerabilityModel.severity, String).label("severity"),
                VulnerabilityModel.summary.label("title"),
                VulnerabilityModel.details.label("description"),
                Component.name.label("component_name"),
                ComponentVersion.version.label("component_version"),
                VulnerabilityFinding.fixed_version.label("fixed_version"),
            )
            .select_from(VulnerabilityFinding)
            .join(verdict, verdict.c.vulnerability_finding_id == VulnerabilityFinding.id)
            .join(
                VulnerabilityModel,
                VulnerabilityModel.id == VulnerabilityFinding.vulnerability_id,
            )
            .join(
                ComponentVersion,
                ComponentVersion.id == VulnerabilityFinding.component_version_id,
            )
            .join(Component, Component.id == ComponentVersion.component_id)
            .where(VulnerabilityFinding.scan_id == scan_id)
            .where(cast(verdict.c.status, String).notin_(_SARIF_EXCLUDED_STATUSES))
            .order_by(VulnerabilityModel.external_id, Component.name)
        )
    ).all()
    return [dict(row._mapping) for row in rows if row.finding_id not in left_out]


@router.get(
    "/projects/{project_id}/gate-result/sarif",
    summary="The project's open findings as a SARIF 2.1.0 document",
    response_class=Response,
    responses={200: {"content": {"application/sarif+json": {}}}},
)
async def get_gate_result_sarif_endpoint(
    request: Request,
    project_id: uuid.UUID,
    scan_id: uuid.UUID | None = Depends(snapshot_anchor),
    ref: str | None = Query(
        default=None,
        max_length=255,
        description=(
            "Optional branch anchor, resolved exactly as for the gate verdict: "
            "a CI job should pass its own ref so the document it uploads "
            "describes its own branch rather than the project's main line."
        ),
    ),
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(_principal_from_jwt_or_api_key),
) -> Response:
    """Emit the scan's open findings in the format code-scanning tools ingest.

    Access control, snapshot anchoring and ref normalisation are the gate
    endpoint's, deliberately: this is the same data in another representation,
    so a caller who may read the verdict may read this, and a caller who may
    not gets the same existence-hiding 404.

    A project with no succeeded scan returns an empty-but-valid document rather
    than a 404. That is what a CI job must be able to upload: an empty run is
    how code scanning learns that previously-reported alerts are gone, and a
    404 here would either fail the job or leave stale alerts standing forever.

    Where the gate does not count findings an approved exception released,
    the document leaves them out too, and the run's ``properties`` carry the
    gate's verdict and how many critical findings it does not count for that
    reason. That can be more than the document lost: a suppressed finding was
    never in it, but the gate counts it.
    """
    try:
        await _load_project_for_gate(session, project_id, actor)
    except ProjectError as exc:
        return _problem_for_project_error(request, exc)

    if await reads_exceptions(session, project_id):
        return await _sarif_of_the_verdict(
            request,
            session,
            project_id,
            scan_id=scan_id,
            ref=normalize_ref(ref),
            origin=origin_named(ref),
        )

    try:
        resolved_scan_id = await resolve_snapshot_scan_id(
            session, project_id, scan_id, ref=normalize_ref(ref)
        )
    except SnapshotScanNotFound:
        return problem_response(
            status_code=status.HTTP_404_NOT_FOUND,
            title="Scan Snapshot Not Found",
            detail="No succeeded scan with that id exists for this project.",
            instance=request.url.path,
        )

    project = await session.get(Project, project_id)
    project_name = project.slug if project is not None else str(project_id)

    named_ref = normalize_ref(ref)
    if resolved_scan_id is None and scan_id is None and named_ref is not None:
        # Same fallback as the gate result (services.policy_gate.evaluate_gate):
        # the newest pinned scan of a ref that has no current result.
        resolved_scan_id = await gate_fallback_scan_id(session, project_id, named_ref)
    findings: list[dict[str, Any]] = []
    if resolved_scan_id is not None:
        findings = await _open_findings_for_sarif(session, scan_id=resolved_scan_id)
    return _sarif_response(findings, project_name)


async def _sarif_of_the_verdict(
    request: Request,
    session: AsyncSession,
    project_id: uuid.UUID,
    *,
    scan_id: uuid.UUID | None,
    ref: str | None,
    origin: str | None,
) -> Response:
    """The SARIF document of the scan and verdict ``gate-result`` answers for
    the same anchors. All of it reads one snapshot, as the gate does: a scan
    finishing between two reads could renew an exception for an older one."""
    # Ends the access checks' transaction, which wrote nothing.
    await session.commit()
    async with checks_snapshot(session):
        try:
            resolved_scan_id = await resolve_snapshot_scan_id(session, project_id, scan_id, ref=ref)
        except SnapshotScanNotFound:
            return _scan_snapshot_not_found(request)
        # The caller chose this document because exceptions are read; the
        # verdict in it follows that answer, not a change made since.
        verdict = await stated_verdict(
            session,
            project_id,
            scan_id=resolved_scan_id,
            ref=ref,
            origin=origin,
            listed=True,
            reflects=True,
        )
        left_out = verdict.left_out or frozenset()
        slug = (
            await session.execute(select(Project.slug).where(Project.id == project_id))
        ).scalar_one_or_none()
        findings: list[dict[str, Any]] = []
        if verdict.result.scan_id is not None:
            findings = await _open_findings_for_sarif(
                session, scan_id=verdict.result.scan_id, left_out=left_out
            )
        current = await _is_current_result(session, project_id, verdict.result.scan_id, ref=ref)
    return _sarif_response(
        findings,
        slug if slug is not None else str(project_id),
        verdict=SarifVerdict(
            gate=verdict.result.gate,
            released_count=len(left_out),
            scan_id=str(verdict.result.scan_id) if verdict.result.scan_id is not None else None,
            current=current,
        ),
    )


def _sarif_response(
    findings: list[dict[str, Any]], project_name: str, *, verdict: SarifVerdict | None = None
) -> Response:
    document = build_sarif(
        findings=findings,
        project_name=project_name,
        tool_version=slsa_builder_version(),
        verdict=verdict,
    )
    return Response(
        content=json.dumps(document),
        status_code=status.HTTP_200_OK,
        # The registered media type. GitHub accepts either this or
        # application/json; naming it correctly is what lets any other consumer
        # content-negotiate.
        media_type="application/sarif+json",
    )


async def _commit_status_note(
    session: AsyncSession, project_id: uuid.UUID, commit_sha: str
) -> CommitStatusNote | None:
    """The verdict in force for the commit, for the comment (unit 4-19).

    The findings named are read now, from the caller's snapshot, so an
    exception granted since the verdict was stored already releases them. They
    are those of the scan the verdict stands on, judged for its ref: a newer scan
    of the commit is not what the status says. With that scan gone, or none, the
    SCA gate names nothing."""
    verdict = (
        await session.execute(
            select(GateVerdict)
            .where(
                GateVerdict.project_id == project_id,
                GateVerdict.commit_sha == commit_sha,
                GateVerdict.is_head.is_(True),
            )
            .order_by(GateVerdict.created_at.desc(), GateVerdict.id.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    if verdict is None:
        return None
    ref, origin = ref_key(verdict.ref)
    judged_on = pinned_scan_id(verdict)
    try:
        evaluation = await evaluate_checks_in_snapshot(
            session, project_id, commit_sha=commit_sha, scan_id=judged_on, ref=ref, origin=origin
        )
    except ChecksScanNotFound:
        judged_on = None
        evaluation = await evaluate_checks_in_snapshot(session, project_id, commit_sha=commit_sha)
    checks = [c for c in evaluation.checks if judged_on is not None or c.check_type != "sca"]
    violations, remaining = await top_violations(session, project_id, checks, limit=TOP_VIOLATIONS)
    links = verdict_links(project_id, verdict.id, checks, violations)
    return CommitStatusNote(
        target_state=verdict.target_state,
        description=verdict.delivery_description or "",
        delivery_state=verdict.delivery_state,
        verdict_url=links.verdict,
        violations=violations,
        remaining=remaining,
        exception_url=links.exception,
        exception_check=links.exception_check,
    )


# ---------------------------------------------------------------------------
# POST /v1/scans/{scan_id}/post-pr-comment
# ---------------------------------------------------------------------------


def _project_view_url(project_id: uuid.UUID) -> str | None:
    """Return the human-facing project URL for the comment, if configured.

    ``PORTAL_PUBLIC_URL`` is read at request time per CLAUDE.md core rule
    #11. If unset, the comment skips the trailing "View full report" link.
    """
    base = os.getenv("PORTAL_PUBLIC_URL")
    if not base:
        return None
    return f"{base.rstrip('/')}/projects/{project_id}"


def _resolve_github_token() -> str | None:
    """Read the GitHub bearer token from the environment at request time."""
    return os.getenv("GITHUB_TOKEN") or os.getenv("TRUSTEDOSS_GITHUB_TOKEN")


def _resolve_gitlab_token() -> str | None:
    """The GitLab counterpart, read at request time for the same reason.

    Deployment-wide like the GitHub one, so the portal comments as a single
    identity everywhere. That is a limit rather than a design: a company whose
    teams live in separate GitLab groups needs one token per group and cannot
    express it. It predates this and is not made worse by having two providers
    instead of one, but it is now visible in two places.
    """
    return os.getenv("GITLAB_TOKEN") or os.getenv("TRUSTEDOSS_GITLAB_TOKEN")


def _resolve_comment_token(provider: str) -> str | None:
    return _resolve_gitlab_token() if provider == "gitlab" else _resolve_github_token()


async def _build_recommended_upgrades(
    session: AsyncSession,
    *,
    scan_id: uuid.UUID,
    left_out: frozenset[uuid.UUID] = frozenset(),
) -> tuple[RecommendedUpgrade, ...]:
    """Compute the scan's highest-priority "upgrade to X" rows (v2.2 2.2-a3).

    One query pulls every open finding on the scan with its component identity
    (name + current version), the per-finding ``fixed_version``, severity, EPSS,
    and the ``direct`` graph signal. We group by ``component_version`` and run
    the upgrade engine per component, keep only the components with an
    actionable recommendation, sort by :func:`priority_rank` (direct → severity
    → EPSS), and cap the list. Pure stored-data read — never touches DT.

    ``left_out`` are findings an exception released: the comment does not ask
    for an upgrade its verdict no longer wants.
    """
    verdict = _scan_verdict()
    rows = (
        await session.execute(
            select(
                VulnerabilityFinding.id.label("finding_id"),
                VulnerabilityFinding.component_version_id.label("cv_id"),
                Component.name.label("component_name"),
                ComponentVersion.version.label("current_version"),
                VulnerabilityFinding.fixed_version.label("fixed_version"),
                cast(VulnerabilityModel.severity, String).label("severity"),
                VulnerabilityModel.epss_score.label("epss_score"),
                VulnerabilityModel.external_id.label("cve_id"),
                func.coalesce(ScanComponent.direct, False).label("direct"),
                ScanComponent.depth.label("depth"),
            )
            .select_from(VulnerabilityFinding)
            .join(verdict, verdict.c.vulnerability_finding_id == VulnerabilityFinding.id)
            .join(
                VulnerabilityModel,
                VulnerabilityModel.id == VulnerabilityFinding.vulnerability_id,
            )
            .join(
                ComponentVersion,
                ComponentVersion.id == VulnerabilityFinding.component_version_id,
            )
            .join(Component, Component.id == ComponentVersion.component_id)
            .outerjoin(
                ScanComponent,
                (ScanComponent.scan_id == VulnerabilityFinding.scan_id)
                & (ScanComponent.component_version_id == VulnerabilityFinding.component_version_id),
            )
            .where(VulnerabilityFinding.scan_id == scan_id)
            .where(cast(verdict.c.status, String).notin_(_CLOSED_FINDING_STATUSES))
        )
    ).all()

    # Group by component_version. A diamond dep can produce multiple
    # ScanComponent rows (different paths), so dedupe (cv_id, cve_id) for the
    # signal list and OR the direct flag.
    grouped: dict[uuid.UUID, dict[str, Any]] = {}
    for row in rows:
        if row.finding_id in left_out:
            continue
        bucket = grouped.setdefault(
            row.cv_id,
            {
                "name": row.component_name,
                "current_version": row.current_version,
                "direct": False,
                "min_depth": None,
                "signals": {},  # cve_id -> FindingSignal
            },
        )
        if bool(row.direct):
            bucket["direct"] = True
        if row.depth is not None:
            prev = bucket["min_depth"]
            bucket["min_depth"] = row.depth if prev is None else min(prev, row.depth)
        bucket["signals"][row.cve_id] = FindingSignal(
            fixed_version=row.fixed_version,
            severity=str(row.severity),
            epss_score=float(row.epss_score) if row.epss_score is not None else None,
        )

    scored: list[tuple[tuple[int, int, float], RecommendedUpgrade]] = []
    for bucket in grouped.values():
        signals = list(bucket["signals"].values())
        is_direct = bool(bucket["direct"]) or (
            bucket["min_depth"] is not None and int(bucket["min_depth"]) == 1
        )
        rec = recommend_for_component(signals, direct=is_direct)
        if rec.recommended_version is None:
            continue  # only surface actionable upgrades in the comment.
        cve_ids = tuple(sorted(bucket["signals"].keys()))[:_MAX_CVES_PER_RECOMMENDATION]
        scored.append(
            (
                priority_rank(rec),
                RecommendedUpgrade(
                    component_name=str(bucket["name"]),
                    current_version=str(bucket["current_version"]),
                    recommended_version=rec.recommended_version,
                    max_severity=rec.max_severity or "unknown",
                    direct=rec.direct,
                    cve_ids=cve_ids,
                ),
            )
        )

    # Most urgent first; stable tie-break on component name keeps output
    # deterministic across runs.
    scored.sort(key=lambda item: (item[0], item[1].component_name), reverse=True)
    return tuple(rec for _, rec in scored[:_MAX_COMMENT_RECOMMENDATIONS])


async def _build_summary_for_scan(
    session: AsyncSession,
    *,
    project_id: uuid.UUID,
    scan_id: uuid.UUID | None,
    left_out: frozenset[uuid.UUID] = frozenset(),
) -> CommentSummary:
    """Compose the per-scan numbers the Markdown body shows.

    The comment must reflect the SAME scan the gate verdict was computed
    against — using ``Project.latest_scan_id`` (which the Overview tab
    relies on) would produce a comment whose component count disagrees
    with the gate decision when the most recent scan is failed/queued.
    Aggregating directly against ``scan_id`` keeps the two in lock-step.

    When ``scan_id`` is ``None`` (project never had a successful scan), we
    return zero buckets and a zero component count — the comment then
    surfaces a clean "no signal" report rather than crashing.

    ``left_out`` are the critical findings the same verdict does not count
    because of an exception: they leave the critical count and are reported
    as one number.
    """
    sev: dict[str, int] = dict.fromkeys(_SEVERITY_KEYS, 0)
    lic: dict[str, int] = dict.fromkeys(_LICENSE_KEYS, 0)
    components_count = 0

    if scan_id is not None:
        # Component count for this scan.
        components_stmt = (
            select(func.count()).select_from(ScanComponent).where(ScanComponent.scan_id == scan_id)
        )
        components_count = int((await session.execute(components_stmt)).scalar_one())

        # Severity buckets — count vulnerability_findings grouped by the
        # joined Vulnerability.severity. Status filtering matches the gate
        # logic so suppressed/open findings are counted but
        # not_affected/fixed/false_positive are not. The status is the
        # scan's own verdict, read as the gate reads it.
        verdict = _scan_verdict()
        sev_stmt = (
            select(
                cast(VulnerabilityModel.severity, String).label("severity"),
                func.count().label("n"),
            )
            .select_from(VulnerabilityFinding)
            .join(verdict, verdict.c.vulnerability_finding_id == VulnerabilityFinding.id)
            .join(
                VulnerabilityModel,
                VulnerabilityModel.id == VulnerabilityFinding.vulnerability_id,
            )
            .where(VulnerabilityFinding.scan_id == scan_id)
            .where(cast(verdict.c.status, String).notin_(_CLOSED_FINDING_STATUSES))
            .group_by(cast(VulnerabilityModel.severity, String))
        )
        for row in (await session.execute(sev_stmt)).all():
            key = str(row.severity)
            if key == "unknown":
                key = "info"
            if key in sev:
                sev[key] = int(row.n)
        # ``left_out`` holds open critical rows of this scan only.
        sev["critical"] -= len(left_out)

        # License buckets — DISTINCT component_versions per category so the
        # numbers match the Overview tab's bucketing convention.
        lic_stmt = (
            select(
                cast(LicenseModel.category, String).label("category"),
                func.count(func.distinct(LicenseFinding.component_version_id)).label("n"),
            )
            .select_from(LicenseFinding)
            .join(LicenseModel, LicenseModel.id == LicenseFinding.license_id)
            .where(LicenseFinding.scan_id == scan_id)
            .group_by(cast(LicenseModel.category, String))
        )
        for row in (await session.execute(lic_stmt)).all():
            key = str(row.category)
            if key in lic:
                lic[key] = int(row.n)

    recommended_upgrades: tuple[RecommendedUpgrade, ...] = ()
    if scan_id is not None:
        recommended_upgrades = await _build_recommended_upgrades(
            session, scan_id=scan_id, left_out=left_out
        )

    return CommentSummary(
        components_count=components_count,
        severity_distribution=sev,
        license_distribution=lic,
        project_url=_project_view_url(project_id),
        recommended_upgrades=recommended_upgrades,
        released_count=len(left_out),
    )


@router.post(
    "/scans/{scan_id}/post-pr-comment",
    response_model=PostPRCommentResponse,
    summary="Render an SCA Markdown report and (optionally) post it to a GitHub PR",
)
async def post_pr_comment_endpoint(
    request: Request,
    scan_id: uuid.UUID,
    payload: PostPRCommentRequest,
    session: AsyncSession = Depends(get_db),
    actor: CurrentUser = Depends(_principal_from_jwt_or_api_key),
) -> Response:
    # Resolve the scan -> project so we authorize against the project's
    # owning team, not against the scan id directly. A scan_id that the
    # caller cannot read is existence-hidden as 404.
    scan_not_found = problem_response(
        status_code=status.HTTP_404_NOT_FOUND,
        title="Scan Not Found",
        detail=f"scan {scan_id} not found",
        instance=request.url.path,
    )
    scan_row = (await session.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
    if scan_row is None:
        return scan_not_found

    try:
        project = await _load_project_for_gate(session, scan_row.project_id, actor)
    except ProjectError:
        # Any refusal of the project (today only ProjectNotFound) gets the
        # same answer as a scan that does not exist. The project's own
        # problem would tell a caller outside the team that the scan exists
        # and name the project it belongs to.
        return scan_not_found
    # Posting writes to the forge; a dry run only reads.
    if not payload.dry_run:
        try:
            await assert_may_write_project(session, actor, project.team_id, refuse=ProjectForbidden)
        except ProjectForbidden as exc:
            return _problem_for_project_error(request, exc)
        try:
            assert_comment_repository(
                project.git_url,
                provider=payload.provider,
                repo_full_name=payload.repo_full_name,
            )
            await assert_comment_allowed(
                session,
                group_id=project.team_id,
                provider=payload.provider,
                repo_full_name=payload.repo_full_name,
            )
        except (SCACommentRepositoryMismatch, CommentRepositoryNotAllowed) as exc:
            return _problem_for_sca_comment_error(request, exc)

    # Comment on the scan the caller named, when that scan actually carries a
    # verdict. CI posts this immediately after polling its own scan to
    # `succeeded`, so pinning removes a race the "latest signal" reading could
    # not: between the poll and this call another branch's scan can finish, and
    # the project-wide resolver prefers the MAIN LINE over recency — so a
    # pull_request comment reported `main`'s findings, upgrade advice and counts
    # under the PR's own scan id.
    #
    # A non-succeeded scan id has no snapshot to read, so those keep the previous
    # project-wide resolution rather than degrading to a no-signal pass. That
    # also preserves the behaviour of a caller that passes a still-running scan
    # id and expects the last known verdict.
    #
    # The gate and the comment's tables (severity counts, upgrade advice) are
    # separate statements; a rematch, cutover or verdict write committing
    # between them posted a passing gate next to a critical (unit 2b-13a).
    # They read one snapshot: the access checks above end their transaction
    # (nothing was written) and the reads below run in a REPEATABLE READ one,
    # which can only be chosen before its first statement.
    await session.commit()
    await session.connection(execution_options={"isolation_level": "REPEATABLE READ"})
    verdict = await stated_verdict(
        session,
        scan_row.project_id,
        scan_id=scan_row.id if scan_row.status == "succeeded" else None,
        listed=True,
    )
    gate_result = verdict.result
    summary = await _build_summary_for_scan(
        session,
        project_id=scan_row.project_id,
        scan_id=gate_result.scan_id,
        left_out=verdict.left_out or frozenset(),
    )
    summary = replace(summary, language=host_text_language())
    if gate_verdicts_enabled() and scan_row.status == "succeeded" and scan_row.scanned_sha:
        summary = replace(
            summary,
            commit_status=await _commit_status_note(
                session, scan_row.project_id, scan_row.scanned_sha
            ),
        )
    # End the snapshot here: the forge call and the audit row below run in a
    # fresh transaction at the default isolation, not in one held open across
    # a network call. The rollback expires the loaded rows, so the team is
    # read first.
    team_id = project.team_id
    await session.rollback()

    # Whether the caller named a provider, as opposed to which one applies.
    # `model_fields_set` is what separates "said github" from "said nothing and
    # got github", and the response reports the difference.
    provider_assumed = "provider" not in payload.model_fields_set
    token = None if payload.dry_run else _resolve_comment_token(payload.provider)
    try:
        posted = await post_pr_comment(
            repo_full_name=payload.repo_full_name,
            pr_number=payload.pr_number,
            gate_result=gate_result,
            summary=summary,
            github_token=token,
            provider=payload.provider,
            dry_run=payload.dry_run,
        )
    except SCACommentError as exc:
        return _problem_for_sca_comment_error(request, exc)

    # The comment is an EXTERNAL side effect (a write to GitHub) that no DB
    # row records, so the automatic audit listener never sees it — write the
    # audit row explicitly. dry_run produces no side effect and is not
    # audited. Never put the token or the full comment body in the diff.
    if posted.status in ("posted", "updated"):
        bind_audit_team(team_id)
        ctx = get_audit_context()
        session.add(
            AuditLog(
                action=(
                    "sca_pr_comment.posted"
                    if posted.status == "posted"
                    else "sca_pr_comment.updated"
                ),
                target_table="scans",
                target_id=str(gate_result.scan_id),
                actor_user_id=actor.id,
                team_id=team_id,
                request_id=ctx.get("request_id"),
                ip=ctx.get("ip"),
                user_agent=ctx.get("user_agent"),
                # Explicit rows bypass the listener's masking — run the diff
                # through the same masker so a future sensitive key is caught.
                diff=mask_sensitive_columns(
                    {
                        "repo_full_name": payload.repo_full_name,
                        "pr_number": payload.pr_number,
                        "gate": gate_result.gate,
                        "comment_id": posted.comment_id,
                        "comment_url": posted.comment_url,
                    }
                ),
            )
        )
        await session.commit()

    body = PostPRCommentResponse(
        status=posted.status,
        comment_id=posted.comment_id,
        comment_url=posted.comment_url,
        body_preview=posted.body_preview,
        gate=gate_result.gate,
        provider=payload.provider,
        provider_assumed=provider_assumed,
    )
    return Response(
        content=body.model_dump_json(),
        status_code=status.HTTP_200_OK,
        media_type="application/json",
    )


# Re-export so the test suite can monkey-patch a stable symbol without
# reaching into a ``_``-prefixed helper.
resolve_github_token = _resolve_github_token


__all__ = ["router"]
