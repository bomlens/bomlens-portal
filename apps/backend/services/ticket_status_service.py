# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Read a finding's external ticket back on demand (#385).

User-triggered, not polled: a person looking at a finding clicks "refresh
ticket status", this makes ONE outbound call to the tracker named in
`ticket_url`, and the finding's `ticket_status` / `ticket_resolved` /
`ticket_checked_at` / `ticket_check_error` columns are updated with the
answer. There is no background sweep; see the module docstring on
`integrations.ticket_status` for why an unattended poller would need more
hardening (IP-pinning) than this on-demand path ships with.

Failure is data, not an HTTP error, past the caller-side checks (finding
missing, not this actor's team, nothing to check). Whatever went wrong
talking to the tracker (no credential configured, the URL failed the SSRF
guard, Jira rejected the token, the issue does not exist) lands in
`ticket_check_error` and the call still returns 200: the ATTEMPT succeeded
(the finding's ticket-check state is now current), even when the ANSWER is
"could not find out why". A previously-known status is left in place on
failure; `ticket_status` / `ticket_resolved` are never cleared just
because the most recent check failed, matching the changed-value-guarded
"verdict=None leaves the row untouched" idiom `eol_catalog.
stamp_component_version` already uses for the same reason: losing the
tracker for one check must not silently un-know an answer that was
already there.

Where the answer is written (unit 2b-08a): the ticket and its last check
move with the verdict, so the finding's ticket is read and the answer
written through the verdict accessor (``services.sca_verdict``): on the scan
snapshot row of a pair not cut over, on the identity row of one that is. The
outbound call holds no lock; the answer is written under the pair's judgment
lock, and only if the ticket is still the one that was asked about (409
otherwise, as the findings layer's own ticket check answers).
"""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core.authz import assert_team_access
from core.security import CurrentUser, _has_at_least
from core.url_guard import TicketUrlValidationError, validate_http_url
from integrations.ticket_status import TicketStatusError, fetch_ticket_status
from models import Project, Scan, SecurityCheckJudgmentState, Team, VulnerabilityFinding
from models.security_check_vocab import CHECK_TYPE_BY_SCAN_KIND
from models.security_finding_vocab import VERDICT_READ_CURRENT
from services.sca_verdict import (
    VerdictSubjectNotFound,
    VerdictUnlinked,
    locked_pair,
    scan_gate,
    verdict_select,
)
from services.security_check_project_errors import FindingBusy
from services.ticket_credential_service import credential_for_host

log = structlog.get_logger("services.ticket_status")


class TicketStatusServiceError(Exception):
    """Base class for caller-side failures (never a tracker-side one).

    Carries an HTTP status + title, matching ``services.project_service.
    ProjectError`` / ``services.vulnerability_service.VulnerabilityError``'s
    shape, so the API layer maps every one of these the same small way.
    """

    status_code: int = 400
    title: str = "Ticket Status Error"


class FindingNotFound(TicketStatusServiceError):
    """No finding with this id, or it belongs to another team.

    One exception for both: existence-hiding, matching every other
    finding-scoped lookup in this codebase (a cross-team id 404s rather
    than 403ing).
    """

    status_code = 404
    title = "Vulnerability Finding Not Found"


class NoTicketConfigured(TicketStatusServiceError):
    """The finding has no `ticket_url` to check."""

    status_code = 422
    title = "No Ticket Configured"


class TicketForbidden(TicketStatusServiceError):
    """The caller's role on the finding's group is below developer: a check
    spends the organization's tracker credential and records the answer."""

    status_code = 403
    title = "Forbidden"


#: Lowest role on the project's group that refreshes a ticket, the same as
#: every other change of a finding.
REFRESH_MIN_ROLE = "developer"


async def _assert_may_refresh(
    session: AsyncSession, actor: CurrentUser, team_id: uuid.UUID, hidden: Any
) -> None:
    """403 for a role below developer on the project's group (cascade-aware,
    :func:`services.security_check_access.effective_project_role`), after
    the existence check. The route's ``require_role`` reads the principal's
    highest role across all groups, which is not this one's."""
    from services.security_check_access import effective_project_role

    role = await effective_project_role(session, actor, team_id)
    if role is None:
        raise hidden()
    if not _has_at_least(role, REFRESH_MIN_ROLE):
        raise TicketForbidden(
            f"refreshing a ticket requires role >= {REFRESH_MIN_ROLE} on the finding's project"
        )


class TicketProjectArchived(TicketStatusServiceError):
    """The project is archived; on a pair cut over to the findings layer its
    findings take no change (the stage 2a rule)."""

    status_code = 409
    title = "Project Archived"


class TicketChanged(TicketStatusServiceError):
    """The finding's ticket changed while the tracker was asked about the
    old one; the answer is not recorded."""

    status_code = 409
    title = "Ticket Changed"


class TicketCheckBusy(TicketStatusServiceError):
    """The judgment lock of the finding's pair was not free in time."""

    status_code = 503
    title = "Service Unavailable"
    retry_after_seconds = 5


class TicketCheckFailed(TicketStatusServiceError):
    """The answer could not be recorded; nothing was changed."""

    status_code = 500
    title = "Internal Server Error"


@dataclass(frozen=True)
class TicketStatusRefreshResult:
    """The finding's ticket-check state after one refresh attempt."""

    finding_id: uuid.UUID
    ticket_status: str | None
    ticket_resolved: bool | None
    ticket_checked_at: datetime
    ticket_check_error: str | None


@dataclass(frozen=True)
class _Subject:
    """What a refresh needs of a finding, read without a lock."""

    project_id: uuid.UUID
    team_id: uuid.UUID
    organization_id: uuid.UUID
    archived: bool
    check_type: str | None
    cut_over: bool
    ticket_url: str | None
    ticket_key: str | None


async def _load_subject(session: AsyncSession, finding_id: uuid.UUID) -> _Subject | None:
    """The finding's project, pair and ticket, or ``None`` if not found. The
    ticket is the accessor's ``current`` reading: the snapshot row's of a
    pair not cut over, the identity row's of one that is."""
    J = SecurityCheckJudgmentState
    verdict = (
        verdict_select(VERDICT_READ_CURRENT)
        .where(VulnerabilityFinding.id == finding_id)
        .subquery("ticket_verdict")
    )
    row = (
        await session.execute(
            select(
                Project.id,
                Project.team_id,
                Team.organization_id,
                Project.archived_at,
                Scan.kind,
                J.sca_verdict_cutover_at,
                verdict.c.ticket_url,
                verdict.c.ticket_key,
            )
            .select_from(VulnerabilityFinding)
            .join(verdict, verdict.c.vulnerability_finding_id == VulnerabilityFinding.id)
            .join(Scan, Scan.id == VulnerabilityFinding.scan_id)
            .join(Project, Project.id == Scan.project_id)
            .join(Team, Team.id == Project.team_id)
            .outerjoin(
                J, (J.project_id == Project.id) & (J.check_type == scan_gate(Scan.kind))
            )
            .where(VulnerabilityFinding.id == finding_id)
        )
    ).first()
    if row is None:
        return None
    return _Subject(
        project_id=row[0],
        team_id=row[1],
        organization_id=row[2],
        archived=row[3] is not None,
        check_type=CHECK_TYPE_BY_SCAN_KIND.get(str(row[4])),
        cut_over=row[5] is not None,
        ticket_url=row[6],
        ticket_key=row[7],
    )


def _ticket_key_from(stored_key: str | None, url_path: str) -> str | None:
    """Prefer the URL's last path segment; fall back to the stored `ticket_key`.

    The URL is what the SSRF guard just validated, and its final path
    segment is Jira's own convention for a browser link
    (``.../browse/PROJ-123``). `ticket_key` is free text the caller may or
    may not have filled in independently of that URL (neither field is
    validated against a tracker's key format at storage time), so it is
    used only when the URL carries no path segment to derive a key from.
    Trusting free text over the URL would let the two fields diverge and
    turn this into a lookup for an arbitrary key, unrelated to the ticket
    the URL actually names, against the org's shared tracker credential.
    """
    segment = url_path.rstrip("/").rsplit("/", 1)[-1]
    if segment:
        return segment
    if stored_key and stored_key.strip():
        return stored_key.strip()
    return None


@dataclass(frozen=True)
class TicketCheck:
    """One outbound check's answer: a status, or why there is none."""

    status_name: str | None
    resolved: bool | None
    error: str | None


async def check_ticket(
    session: AsyncSession,
    *,
    organization_id: uuid.UUID,
    ticket_url: str,
    ticket_key: str | None,
    log_id: str,
) -> TicketCheck:
    """Ask the tracker named in ``ticket_url`` once; write nothing.

    The outbound safety lives here, so every finding kind gets the same: the
    SSRF guard on the URL (:func:`core.url_guard.validate_http_url`), a key
    taken from the URL rather than free text, the organization's credential
    for exactly that host, and the adapter's own timeouts. Every failure is
    an answer (``error``), never an exception. Holds no lock: the caller
    writes the answer afterwards.
    """
    try:
        # The guard resolves the host (``getaddrinfo`` blocks); off the event
        # loop, as the tracker call below.
        normalized_url = await asyncio.to_thread(validate_http_url, ticket_url)
    except TicketUrlValidationError as exc:
        log.warning("ticket_status_url_rejected", finding_id=log_id, reason=str(exc))
        return TicketCheck(None, None, "ticket_url is not reachable from this deployment")

    parts = urlsplit(normalized_url)
    host = (parts.hostname or "").lower()
    key = _ticket_key_from(ticket_key, parts.path)
    if not key:
        return TicketCheck(None, None, "could not determine a ticket key from ticket_url")

    credential = await credential_for_host(session, organization_id=organization_id, host=host)
    if credential is None:
        return TicketCheck(None, None, f"no ticket-tracker credential configured for {host!r}")
    auth_scheme, username, api_token = credential

    try:
        # The adapter is a blocking HTTP client; off the event loop so one slow
        # tracker does not stall every other request of this worker.
        status_result = await asyncio.to_thread(
            fetch_ticket_status,
            auth_scheme=auth_scheme,
            host=host,
            ticket_key=key,
            username=username,
            api_token=api_token,
        )
    except TicketStatusError as exc:
        return TicketCheck(None, None, str(exc))
    log.info(
        "ticket_status_refreshed", finding_id=log_id, host=host, resolved=status_result.resolved
    )
    return TicketCheck(status_result.status_name, status_result.resolved, None)


async def refresh_ticket_status(
    session: AsyncSession,
    *,
    finding_id: uuid.UUID,
    actor: CurrentUser,
) -> TicketStatusRefreshResult:
    """Make one outbound call to the finding's ticket and record the answer.

    Raises :class:`FindingNotFound` (caller error → 404) and
    :class:`NoTicketConfigured` (caller error → 422, nothing to check).
    Every OTHER failure (no credential, SSRF-rejected URL, tracker auth
    rejected, issue not found, network error) is recorded on the finding
    and returned as data (see the module docstring).

    Through the verdict accessor (unit 2b-08a): :class:`TicketChanged` (409)
    when the ticket changed during the call, :class:`TicketCheckBusy` (503)
    when the pair's judgment lock is not free in time, and on a pair cut over
    to the findings layer :class:`TicketProjectArchived` (409) for an
    archived project, after the team check.
    """
    subject = await _load_subject(session, finding_id)
    if subject is None:
        raise FindingNotFound(f"vulnerability finding {finding_id} not found")

    def hidden() -> Exception:
        return FindingNotFound(f"vulnerability finding {finding_id} not found")

    await assert_team_access(
        session,
        actor,
        subject.team_id,
        log=log,
        resource="vulnerability_finding_ticket_status",
        resource_id=str(finding_id),
        deny=hidden,
    )
    await _assert_may_refresh(session, actor, subject.team_id, hidden)
    if subject.check_type is None:  # pragma: no cover - only portal scans have findings
        raise hidden()
    if subject.cut_over and subject.archived:
        raise TicketProjectArchived("the project is archived; its findings cannot be changed")

    ticket_url = (subject.ticket_url or "").strip()
    if not ticket_url:
        raise NoTicketConfigured(f"finding {finding_id} has no ticket_url set")
    # End the read transaction: nothing is held while the tracker answers.
    await session.commit()

    now = datetime.now(tz=UTC)
    answer = await check_ticket(
        session,
        organization_id=subject.organization_id,
        ticket_url=ticket_url,
        ticket_key=subject.ticket_key,
        log_id=str(finding_id),
    )
    try:
        async with locked_pair(
            session, project_id=subject.project_id, check_type=subject.check_type
        ) as pair:
            if pair.group_id != subject.team_id:
                await assert_team_access(
                    session,
                    actor,
                    pair.group_id,
                    log=log,
                    resource="vulnerability_finding_ticket_status",
                    resource_id=str(finding_id),
                    deny=hidden,
                )
                await _assert_may_refresh(session, actor, pair.group_id, hidden)
            if pair.cut_over and pair.archived_at is not None:
                raise TicketProjectArchived(
                    "the project is archived; its findings cannot be changed"
                )
            row = (await pair.load([finding_id])).get(finding_id)
            if row is None:
                raise hidden()
            if (row.ownership["ticket_url"] or "").strip() != ticket_url or (
                row.ownership["ticket_key"] != subject.ticket_key
            ):
                raise TicketChanged(
                    "the finding's ticket changed while it was being checked; check again"
                )
            values: dict[str, object] = {
                "ticket_checked_at": now,
                "ticket_check_error": answer.error,
            }
            if answer.error is None:
                values["ticket_status"] = answer.status_name
                values["ticket_resolved"] = answer.resolved
            await pair.write_ownership(
                [row], values, actor_id=actor.id, reason="ticket_check", touch=False
            )
            await session.commit()
    except FindingBusy as exc:
        raise TicketCheckBusy("a scan of the same check is being saved; try again shortly") from exc
    except VerdictUnlinked as exc:
        log.error("ticket_status_unlinked", finding_id=str(finding_id), error=str(exc))
        await session.rollback()
        raise TicketCheckBusy("a scan of the same check is being saved; try again shortly") from exc
    except VerdictSubjectNotFound as exc:
        raise hidden() from exc
    except RuntimeError as exc:
        log.error("ticket_status_write_failed", finding_id=str(finding_id), error=str(exc))
        await session.rollback()
        raise TicketCheckFailed("the answer could not be recorded; nothing was changed") from exc
    # A failed check leaves a known status in place.
    known = answer.error is None
    return TicketStatusRefreshResult(
        finding_id=finding_id,
        ticket_status=answer.status_name if known else row.ownership["ticket_status"],
        ticket_resolved=answer.resolved if known else row.ownership["ticket_resolved"],
        ticket_checked_at=now,
        ticket_check_error=answer.error,
    )


__all__ = [
    "FindingNotFound",
    "NoTicketConfigured",
    "TicketChanged",
    "TicketCheckBusy",
    "TicketCheckFailed",
    "TicketForbidden",
    "TicketProjectArchived",
    "TicketStatusRefreshResult",
    "TicketCheck",
    "TicketStatusServiceError",
    "check_ticket",
    "refresh_ticket_status",
]
