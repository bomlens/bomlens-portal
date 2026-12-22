# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Security check run records for the portal's own scans.

A succeeded scan leaves one ``security_check_runs`` row: source and SBOM scans
for the ``sca`` check, container scans for ``container``. The row holds the
open finding counts at that moment and nothing else. The findings themselves
stay in ``vulnerability_findings``. The row is never a baseline run of an
upload's verdict unit (``baseline_eligible`` is false); a pair the portal
judges (stage 2b-09a) uses it as the run of the portal's own verdict unit,
and :mod:`services.sca_portal_judgment` then sets its ``tool_family`` and
``scan_target``. Failed and cancelled scans leave none.

Writing the same scan twice is a no-op (partial unique index on ``scan_id``).

Who started the scan is pinned on the run (unit 2b-11b): ``scan_starter``
``user`` with ``scan_requester_id``, or ``system`` for a scan the server
started on its own (``scans.started_by_system``). A run recorded before that
column existed is pinned when it is first given its portal unit
(:func:`pin_scan_starter`). The hold release reads the pin, never the scan:
retention deletes the scan row and the requester column is ``ON DELETE SET
NULL``, either of which would lift the exclusion of contract 4.5.

"Open" is the verdict accessor's (``services.sca_verdict``), read
``scan_pinned`` with the gate of the scan's kind: the record keeps that scan's
counts, and the default branch resolving a finding automatically does not
make a scan that still has it count less.
"""

from __future__ import annotations

import uuid
from typing import Any

import structlog
from sqlalchemy import String, case, cast, func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import set_committed_value

from models import Scan, SecurityCheckRun, Vulnerability, VulnerabilityFinding
from models.scan import VULN_SEVERITY_VALUES, current_result_candidate
from models.security_check_vocab import CHECK_TYPE_BY_SCAN_KIND
from models.security_finding_vocab import VERDICT_READ_SCAN_PINNED
from services.sca_verdict import open_condition, verdict_view

log = structlog.get_logger("services.security_check_self_scan")

#: Both the ``source`` of the row and its one ineligibility reason code.
SELF_SCAN = "self_scan"

#: ``security_check_runs.scan_starter`` values (0113).
STARTER_USER = "user"
STARTER_SYSTEM = "system"
SCAN_STARTER_VALUES = (STARTER_USER, STARTER_SYSTEM)


def starter_columns(
    requested_by_user_id: uuid.UUID | None, started_by_system: bool
) -> dict[str, Any]:
    """The run's ``scan_starter`` and ``scan_requester_id`` for a scan.

    A person's id wins; a scan with none is the system's only when the server
    marked it so. Anything else (the requester's account went before the run
    was recorded) pins nothing, which leaves a release to a super admin."""
    if requested_by_user_id is not None:
        return {"scan_starter": STARTER_USER, "scan_requester_id": requested_by_user_id}
    if started_by_system:
        return {"scan_starter": STARTER_SYSTEM, "scan_requester_id": None}
    return {"scan_starter": None, "scan_requester_id": None}


def pin_scan_starter(session: Session, run: SecurityCheckRun) -> bool:
    """Pin who started the scan on a run that has nothing pinned yet; ``True``
    when it wrote. A run with no scan row left, or whose scan names nobody,
    stays unpinned. The caller owns the transaction."""
    if run.scan_starter is not None or run.scan_id is None:
        return False
    row = session.execute(
        select(Scan.requested_by_user_id, Scan.started_by_system).where(Scan.id == run.scan_id)
    ).first()
    if row is None:
        return False
    values = starter_columns(row[0], bool(row[1]))
    if values["scan_starter"] is None:
        return False
    written = session.execute(
        update(SecurityCheckRun)
        .where(SecurityCheckRun.id == run.id, SecurityCheckRun.scan_starter.is_(None))
        .values(**values, updated_at=func.now())
        .returning(SecurityCheckRun.id),
        execution_options={"synchronize_session": False},
    ).first()
    if written is None:
        return False
    for name, value in values.items():
        set_committed_value(run, name, value)  # type: ignore[no-untyped-call]
    _log_pinned(run.id, run.scan_id, values, at="mark")
    return True


def _log_pinned(
    run_id: uuid.UUID, scan_id: uuid.UUID | None, values: dict[str, Any], *, at: str
) -> None:
    """One event per pin, ids only."""
    requester = values["scan_requester_id"]
    log.info(
        "security_check_run.scan_starter_pinned",
        run_id=str(run_id),
        scan_id=str(scan_id) if scan_id else None,
        scan_starter=values["scan_starter"],
        scan_requester_id=str(requester) if requester else None,
        pinned_at=at,
    )


def _open_finding_counts(session: Session, scan: Scan) -> dict[str, int]:
    verdict = verdict_view(VERDICT_READ_SCAN_PINNED)
    rows = session.execute(
        select(cast(Vulnerability.severity, String), func.count())
        .select_from(VulnerabilityFinding)
        .join(Vulnerability, Vulnerability.id == VulnerabilityFinding.vulnerability_id)
        .join(verdict, verdict.c.vulnerability_finding_id == VulnerabilityFinding.id)
        .where(
            VulnerabilityFinding.scan_id == scan.id,
            open_condition(verdict, CHECK_TYPE_BY_SCAN_KIND[scan.kind]),
        )
        .group_by(Vulnerability.severity)
    ).all()
    return {str(severity): int(count) for severity, count in rows}


def record_self_scan_run(session: Session, scan: Scan) -> bool:
    """Write the run for a succeeded ``scan``; ``False`` when it already has one.

    The caller passes only succeeded scans and owns the transaction.
    """
    check_type = CHECK_TYPE_BY_SCAN_KIND[scan.kind]
    counts = _open_finding_counts(session, scan)
    starter = starter_columns(scan.requested_by_user_id, scan.started_by_system)
    statement = (
        insert(SecurityCheckRun)
        .values(
            project_id=scan.project_id,
            check_type=check_type,
            source=SELF_SCAN,
            scan_id=scan.id,
            ref=scan.ref,
            # The scan's own times, so a record written later for an old scan
            # does not read as a recent run.
            executed_at=scan.created_at,
            received_at=scan.completed_at or scan.created_at,
            processing_status="completed",
            baseline_eligible=False,
            baseline_ineligible_reasons=[SELF_SCAN],
            result_count=sum(counts.values()),
            uploaded_by_user_id=scan.requested_by_user_id,
            **starter,
            **{f"{severity}_count": counts.get(severity, 0) for severity in VULN_SEVERITY_VALUES},
        )
        .on_conflict_do_nothing(
            index_elements=[SecurityCheckRun.scan_id],
            index_where=SecurityCheckRun.scan_id.is_not(None),
        )
        .returning(SecurityCheckRun.id)
    )
    written = session.execute(statement).first()
    if written is None:
        return False
    if starter["scan_starter"] is not None:
        _log_pinned(written[0], scan.id, starter, at="record")
    return True


def _latest_succeeded_scan_ids(session: Session) -> list[uuid.UUID]:
    """The newest succeeded scan of every project, one per check type."""
    check_type = case((cast(Scan.kind, String) == "container", "container"), else_="sca")
    statement = (
        select(Scan.id)
        .where(
            Scan.status == "succeeded",
            current_result_candidate(),
            cast(Scan.kind, String).in_(tuple(CHECK_TYPE_BY_SCAN_KIND)),
        )
        .distinct(Scan.project_id, check_type)
        .order_by(
            Scan.project_id,
            check_type,
            Scan.completed_at.desc().nulls_last(),
            Scan.created_at.desc(),
        )
    )
    return list(session.execute(statement).scalars())


def backfill_self_scan_runs(session: Session) -> int:
    """Record the latest succeeded scans that have no run yet; return how many.

    Older history is not filled in. Commits after each row, so an interrupted
    run keeps what it wrote and the next one writes the rest.
    """
    written = 0
    for scan_id in _latest_succeeded_scan_ids(session):
        scan = session.get(Scan, scan_id)
        if scan is not None and record_self_scan_run(session, scan):
            written += 1
        session.commit()
    return written


__all__ = [
    "CHECK_TYPE_BY_SCAN_KIND",
    "SCAN_STARTER_VALUES",
    "SELF_SCAN",
    "STARTER_SYSTEM",
    "STARTER_USER",
    "backfill_self_scan_runs",
    "pin_scan_starter",
    "record_self_scan_run",
    "starter_columns",
]
