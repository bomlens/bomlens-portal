# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Admin API sub-router aggregator — Phase 4 PR #13 + PR #14.

Mounts under ``/v1/admin`` and gates every nested route through
``require_super_admin_or_404`` (existence-hide: non-super-admin = 404,
anonymous = 401).

Sub-routers:
  - ``users``  — ``/v1/admin/users/*``   (PR #13)
  - ``teams``  — ``/v1/admin/teams/*``   (PR #13)
  - ``organizations``: ``/v1/admin/organizations`` (§6-5, read-only list, so a
    super_admin can find the organization_id POST /v1/admin/teams now needs
    once a deployment has more than one)
  - ``scans``  — ``/v1/admin/scans/*``   (PR #14: cross-team queue + cancel)
  - ``notifications``: ``/v1/admin/notifications/deliveries`` (what each
    notification did on each channel)
  - ``report_downloads``: ``/v1/admin/report-downloads`` (SBOM and report
    downloads across the installation)
  - ``tasks``: ``/v1/admin/tasks/*`` (scheduled tasks: state and run history)
  - ``disk``   — ``/v1/admin/disk``      (PR #14: workspace + DB telemetry)
  - ``usage``: ``/v1/admin/usage``    (AM-9: monthly scans, stages, storage)
  - ``database``: ``/v1/admin/database`` (read-only database diagnostics)
  - ``audit``  — ``/v1/admin/audit/*``   (PR #14: search + CSV export)
  - ``health`` — ``/v1/admin/health``    (PR #14: aggregated component status)
  - ``backup`` — ``/v1/admin/backup/*``  (chore PR #19: list/trigger/download/restore/delete)
  - ``trivy``  — ``/v1/admin/trivy/*``   (W6-#43e: vulnerability DB status panel)
  - ``kev``    — ``/v1/admin/kev/*``     (Phase C: CISA KEV feed sync status panel)
  - ``eol``    — ``/v1/admin/eol/*``     (Phase M: endoflife.date snapshot status panel)
  - ``malicious`` — ``/v1/admin/malicious/*`` (#26: malicious-snapshot status panel)
  - ``api_keys`` (``/v1/admin/api-keys/*``, A5: bcrypt-to-HMAC hash migration status)
  - ``ticket_credentials`` (``/v1/admin/organizations/{id}/ticket-credentials/*``,
    #385: per-organization ticket-tracker logins for the ticket-status read-back)
  - ``sca_verdict_cutover`` (``/v1/admin/sca-verdict-cutover``, stage 2b-10a:
    the SCA verdict cutover's pairs by state and the default branches to set)
  - ``commit_status_hooks`` (``/v1/admin/commit-status-hooks``, unit 4-14:
    pending webhooks that stopped arriving, check runs the host refused)
  - ``webhook_deliveries`` (``/v1/admin/webhook-deliveries``, inbound
    Git webhook history)
  - ``diagnostics``: ``/v1/admin/diagnostics`` (one JSON file with the
    installation's state, fit to hand on)
  - ``sign_in_failures``: ``/v1/admin/sign-in-failures`` (counts by period,
    client address and account)
  - ``vcs_connections`` (``/v1/admin/vcs-connections/*`` and the app
    credential commit-status switch, stage 4-07, behind
    ``VCS_CONNECTIONS_ENABLED``)

W6-#43a (ADR-0001): the ``dt`` sub-router was removed when DT was replaced
by Trivy; previously-issued DT audit-log rows are preserved as
historical fact, but the live endpoints are gone.
W6-#43e: the new ``trivy`` sub-router exposes the Trivy DB lifecycle state
to the admin/health panel — read-only; the W6-#44 weekly refresh beat is a
separate follow-up.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends

from core.security import require_super_admin_or_404

from . import (
    api_keys,
    audit,
    backup,
    commit_status_hooks,
    database,
    diagnostics,
    disk,
    eol,
    health,
    kev,
    malicious,
    notifications,
    organizations,
    registry_credentials,
    report_downloads,
    sca_verdict_cutover,
    scans,
    sign_in_failures,
    source_match,
    tasks,
    teams,
    ticket_credentials,
    trivy,
    usage,
    users,
    vcs_connections,
    webhook_deliveries,
)

# Apply the super-admin gate at the parent-router level so individual route
# signatures stay clean — each route still gets the resolved CurrentUser
# via its own ``Depends(require_super_admin_or_404())`` injection where it
# needs the actor.
router = APIRouter(
    prefix="/v1/admin",
    tags=["admin"],
    dependencies=[Depends(require_super_admin_or_404())],
)

router.include_router(users.router)
router.include_router(teams.router)
router.include_router(organizations.router)
router.include_router(api_keys.router)
router.include_router(scans.router)
router.include_router(notifications.router)
router.include_router(disk.router)
router.include_router(usage.router)
router.include_router(database.router)
router.include_router(audit.router)
router.include_router(health.router)
router.include_router(registry_credentials.router)
router.include_router(ticket_credentials.router)
router.include_router(backup.router)
router.include_router(trivy.router)
router.include_router(kev.router)
router.include_router(eol.router)
router.include_router(malicious.router)
router.include_router(sca_verdict_cutover.router)
router.include_router(vcs_connections.router)
router.include_router(commit_status_hooks.router)
router.include_router(webhook_deliveries.router)
router.include_router(tasks.router)
router.include_router(report_downloads.router)
router.include_router(diagnostics.router)
router.include_router(sign_in_failures.router)
router.include_router(source_match.router)


__all__ = ["router"]
