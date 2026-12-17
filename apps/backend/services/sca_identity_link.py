# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Identity rows for the portal's own scan findings (stage 2b, unit 2b-02).

Every ``vulnerability_findings`` row (a scan's snapshot of one package and one
vulnerability) belongs to one finding identity in the finding layer,
``security_findings (project_id, check_type, fingerprint)``. This module makes
sure the identity row exists and points the snapshot row at it
(``vulnerability_findings.security_finding_id``). The scan save calls it at
the end of the transaction that wrote the snapshot rows
(:meth:`services.vulnerability_matching.FindingReconciler.finish`), and so
does the rematch, which goes through the same reconciler.

The identity (D2b-1):

* the gate is the scan kind's (``source`` and ``sbom`` scans are ``sca``,
  ``container`` scans ``container``);
* the fingerprint is :func:`integrations.sarif.portal_package_fingerprint` of
  the component version's purl and the catalog vulnerability id, the same
  formula a grype upload uses, with a non-zero ``epoch`` kept in the version.
  A container scan stores its purls without qualifiers, so the epoch Trivy
  reported for the package (``PkgIdentifier.PURL``) is put back first, when
  that purl names the same package;
* a purl that cannot be read falls back to a ``ref`` fingerprint of the
  component's ecosystem, namespace, name and version.

The image (or SBOM document) a finding came from is not part of the
identity, as it is not for a grype upload: it is part of the judgment unit,
which is unit 2b-09a's.

What the identity row gets (D2b-22): a new row has no status, no verdict,
``fingerprint_basis = package``, ``observed_by = {portal}`` and the
observation times of now. A row that exists keeps everything but
``observed_by`` (``portal`` added), ``portal_last_seen_at`` and
``portal_last_seen_scan_id``; its severity and rule follow the portal only
when the portal judges the pair or no upload has seen the row. No verdict
column is written here.

Locking (D2b-20): the upsert runs under the pair's judgment lock, the lock a
SARIF upload of the same pair holds while it writes the same rows, with the
ingest's ``lock_timeout``. The save takes it before it writes or locks any
snapshot row (:func:`acquire_pair_lock`), the order every writer of a pair
keeps (lock, then rows), so a verdict write holding the lock never waits for
a row the save holds. When the wait runs out (``lock_timeout`` or a
deadlock):

* a pair whose verdict is not cut over keeps its snapshot rows and leaves them
  unlinked for this transaction: the savepoint is rolled back, and after the
  commit :data:`tasks.sca_identity_link` links them, retrying through Celery.
  Nothing reads the link of such a pair yet (an unlinked row reads as
  ``new``);
* a cut-over pair must not commit unlinked rows (plan 4.3, L3), so
  :class:`ScanIdentityLinkBusy` is raised and the save rolls back;
* so is a pair whose cutover is running (its cutover lock is taken), which
  will be cut over the moment it commits.

Tenant safety: every read is scoped to the scan's project, the upsert writes
the scan's project and gate, and the link statement names the scan. The
database triggers of 0110 are the last line, not the only one.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

import structlog
from sqlalchemy import (
    String,
    case,
    column,
    event,
    func,
    literal,
    literal_column,
    or_,
    select,
    text,
    update,
)
from sqlalchemy import values as sql_values
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session, load_only
from sqlalchemy.orm.attributes import set_committed_value

from integrations.sarif.fingerprint import (
    BASIS_PACKAGE,
    PACKAGE_FINGERPRINT_VERSION,
    portal_package_fingerprint,
    portal_package_purl,
    portal_package_ref,
    portal_package_ref_fingerprint,
    portal_vulnerability_ref,
    purl_epoch,
)
from models import (
    Component,
    ComponentVersion,
    Scan,
    SecurityFinding,
    Vulnerability,
    VulnerabilityFinding,
)
from models.security_finding_vocab import OBSERVED_BY_PORTAL, OBSERVED_BY_SARIF
from services.purl_build import purl_without_qualifiers
from services.security_check_baseline_source import cut_over_condition, portal_judged_condition
from services.security_check_ingest_service import (
    _JUDGMENT_LOCK_SQL,
    _judgment_lock_params,
    acquire_judgment_lock,
)
from services.security_check_self_scan import CHECK_TYPE_BY_SCAN_KIND

log = structlog.get_logger("services.sca_identity_link")

#: Rows per statement: the input reads, the upsert and the link.
BATCH_SIZE = 1000
#: ``rule_id`` is ``String(255)``; catalog ids are at most 64 characters.
_RULE_ID_MAX = 255
#: SQLSTATEs of a lock wait that gave up: ``lock_timeout`` and a deadlock.
BUSY_SQLSTATES = frozenset({"55P03", "40P01"})
#: The trigger (migration 0114) that refuses a write of a moved verdict,
#: assignment, ticket or first detection column on a snapshot row of a
#: cut-over pair, and the SQLSTATE it raises (``check_violation``).
CUTOVER_WRITE_BAN = "trg_vulnerability_findings_cutover_verdict_write"
_CHECK_VIOLATION = "23514"

LinkStatus = Literal["linked", "deferred", "skipped"]


class ScanIdentityLinkBusy(Exception):
    """The judgment lock of a cut-over pair was not free in time.

    The scan save must not commit unlinked rows for such a pair; the caller
    rolls back and runs the save step again.
    """

    def __init__(self, scan_id: uuid.UUID, project_id: uuid.UUID, check_type: str) -> None:
        super().__init__(f"judgment lock busy for {project_id}:{check_type} (scan {scan_id})")
        self.scan_id = scan_id
        self.project_id = project_id
        self.check_type = check_type

    def __reduce__(self) -> tuple[Any, ...]:
        # Rebuild from the three fields, not from args: a pickled copy (a
        # result backend, a retry) would otherwise call __init__ with one arg.
        return (type(self), (self.scan_id, self.project_id, self.check_type))


@dataclass(frozen=True)
class PortalIdentity:
    """The identity of one snapshot row, in the columns the row stores."""

    fingerprint: str
    package_purl: str | None
    package_ref: str | None
    vulnerability_ref: str


@dataclass
class LinkResult:
    status: LinkStatus
    reason: str | None = None
    #: Distinct identities this pass wrote.
    identities: int = 0
    #: Of those, rows that did not exist before.
    created: int = 0
    #: Snapshot rows whose link this pass set or changed.
    linked: int = 0
    #: Snapshot rows that share an identity with another row of the scan
    #: (two qualifier variants of one version, for example).
    merged: int = 0
    #: Snapshot rows identified by the ``ref`` fallback.
    fallback: int = 0
    finding_ids: dict[uuid.UUID, uuid.UUID] = field(default_factory=dict, repr=False)

    def as_log(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "reason": self.reason,
            "identities": self.identities,
            "created": self.created,
            "linked": self.linked,
            "merged": self.merged,
            "fallback": self.fallback,
        }


# ---------------------------------------------------------------------------
# The identity of one row
# ---------------------------------------------------------------------------


def reported_purl(analysis_response: Any) -> str | None:
    """``PkgIdentifier.PURL`` of a stored Trivy entry, as Trivy wrote it."""
    if not isinstance(analysis_response, dict):
        return None
    identifier = analysis_response.get("PkgIdentifier")
    if not isinstance(identifier, dict):
        return None
    value = identifier.get("PURL")
    return value if isinstance(value, str) else None


def identity_purl(stored: str, reported: str | None) -> str:
    """The stored purl with the epoch Trivy reported, when the stored one lost it.

    The container scan stores purls without qualifiers, which drops
    ``epoch=1``. The reported purl's epoch is taken only when, without
    qualifiers, it names exactly the stored package and version: an epoch is
    never moved from one package to another.
    """
    if purl_epoch(stored) is not None or not reported:
        return stored
    epoch = purl_epoch(reported)
    if epoch is None:
        return stored
    if purl_without_qualifiers(reported.strip()) != purl_without_qualifiers(stored):
        return stored
    head, hash_mark, subpath = stored.partition("#")
    separator = "&" if "?" in head else "?"
    return f"{head}{separator}epoch={epoch}{hash_mark}{subpath}"


def portal_identity(
    check_type: str,
    *,
    purl_with_version: str,
    reported: str | None,
    package_type: str,
    namespace: str | None,
    name: str,
    version: str,
    vulnerability_id: str,
) -> PortalIdentity:
    """The identity of one snapshot row (module docstring, D2b-1)."""
    purl = identity_purl(purl_with_version, reported)
    fingerprint = portal_package_fingerprint(check_type, purl, vulnerability_id)
    vulnerability_ref = portal_vulnerability_ref(vulnerability_id)
    if fingerprint is not None:
        return PortalIdentity(fingerprint, portal_package_purl(purl), None, vulnerability_ref)
    ref = portal_package_ref(package_type, namespace, name, version)
    return PortalIdentity(
        portal_package_ref_fingerprint(check_type, ref, vulnerability_id),
        None,
        ref,
        vulnerability_ref,
    )


# ---------------------------------------------------------------------------
# Reads (before the lock)
# ---------------------------------------------------------------------------


def _chunks(items: Sequence[Any]) -> Iterable[list[Any]]:
    for start in range(0, len(items), BATCH_SIZE):
        yield list(items[start : start + BATCH_SIZE])


def _scan_scope(session: Session, scan_uuid: uuid.UUID) -> tuple[uuid.UUID, str] | None:
    scan = session.execute(
        select(Scan).options(load_only(Scan.project_id, Scan.kind)).where(Scan.id == scan_uuid)
    ).scalar_one_or_none()
    if scan is None:
        return None
    check_type = CHECK_TYPE_BY_SCAN_KIND.get(str(scan.kind))
    if check_type is None:
        return None
    return scan.project_id, check_type


def _component_inputs(
    session: Session, version_ids: Sequence[uuid.UUID]
) -> dict[uuid.UUID, tuple[str, str, str | None, str, str]]:
    found: dict[uuid.UUID, tuple[str, str, str | None, str, str]] = {}
    for batch in _chunks(sorted(set(version_ids))):
        for row in session.execute(
            select(
                ComponentVersion.id,
                ComponentVersion.purl_with_version,
                ComponentVersion.version,
                Component.package_type,
                Component.namespace,
                Component.name,
            )
            .join(Component, Component.id == ComponentVersion.component_id)
            .where(ComponentVersion.id.in_(batch))
        ).all():
            found[row[0]] = (row[1], row[3], row[4], row[5], row[2])
    return found


def _vulnerability_inputs(
    session: Session, vulnerability_ids: Sequence[uuid.UUID]
) -> dict[uuid.UUID, tuple[str, str]]:
    found: dict[uuid.UUID, tuple[str, str]] = {}
    for batch in _chunks(sorted(set(vulnerability_ids))):
        for row in session.execute(
            select(Vulnerability.id, Vulnerability.external_id, Vulnerability.severity).where(
                Vulnerability.id.in_(batch)
            )
        ).all():
            found[row[0]] = (str(row[1]), str(row[2]))
    return found


def identities_of(
    session: Session,
    check_type: str,
    inputs: Iterable[tuple[uuid.UUID, uuid.UUID, str | None]],
) -> dict[tuple[uuid.UUID, uuid.UUID, str | None], PortalIdentity]:
    """The identity of each ``(component_version_id, vulnerability_id,
    reported purl)``, as a save would compute it today (the recompute of unit
    2b-03 compares it with the row a snapshot row is linked to)."""
    wanted = list(dict.fromkeys(inputs))
    components = _component_inputs(session, [item[0] for item in wanted])
    vulnerabilities = _vulnerability_inputs(session, [item[1] for item in wanted])
    found: dict[tuple[uuid.UUID, uuid.UUID, str | None], PortalIdentity] = {}
    for item in wanted:
        component = components.get(item[0])
        vulnerability = vulnerabilities.get(item[1])
        if component is None or vulnerability is None:  # pragma: no cover - FKs
            continue
        purl, package_type, namespace, name, version = component
        found[item] = portal_identity(
            check_type,
            purl_with_version=purl,
            reported=item[2],
            package_type=package_type,
            namespace=namespace,
            name=name,
            version=version,
            vulnerability_id=vulnerability[0],
        )
    return found


@dataclass
class _Planned:
    identities: dict[str, dict[str, Any]]
    #: snapshot row id -> fingerprint
    rows: dict[uuid.UUID, str]
    merged: int
    fallback: int


def _plan(
    session: Session,
    *,
    scan_uuid: uuid.UUID,
    project_id: uuid.UUID,
    check_type: str,
    rows: Sequence[Any],
) -> _Planned:
    components = _component_inputs(session, [r.component_version_id for r in rows])
    vulnerabilities = _vulnerability_inputs(session, [r.vulnerability_id for r in rows])
    identities: dict[str, dict[str, Any]] = {}
    by_row: dict[uuid.UUID, str] = {}
    merged = fallback = 0
    for row in rows:
        component = components.get(row.component_version_id)
        vulnerability = vulnerabilities.get(row.vulnerability_id)
        if component is None or vulnerability is None:  # pragma: no cover - FKs
            continue
        purl, package_type, namespace, name, version = component
        external_id, severity = vulnerability
        identity = portal_identity(
            check_type,
            purl_with_version=purl,
            reported=reported_purl(row.analysis_response),
            package_type=package_type,
            namespace=namespace,
            name=name,
            version=version,
            vulnerability_id=external_id,
        )
        if identity.package_purl is None:
            fallback += 1
        by_row[row.id] = identity.fingerprint
        if identity.fingerprint in identities:
            merged += 1
            continue
        identities[identity.fingerprint] = {
            "project_id": project_id,
            "check_type": check_type,
            "fingerprint": identity.fingerprint,
            "fingerprint_version": PACKAGE_FINGERPRINT_VERSION,
            "tool_family": None,
            "rule_id": external_id[:_RULE_ID_MAX],
            "package_purl": identity.package_purl,
            "package_ref": identity.package_ref,
            "vulnerability_ref": identity.vulnerability_ref,
            "fingerprint_basis": BASIS_PACKAGE,
            "secret_category": False,
            "severity": severity,
            "seen_run_count": 1,
            "observed_by": [OBSERVED_BY_PORTAL],
            "portal_last_seen_scan_id": scan_uuid,
        }
    return _Planned(identities, by_row, merged, fallback)


# ---------------------------------------------------------------------------
# Writes (under the lock)
# ---------------------------------------------------------------------------


def _identity_upsert(*, portal_judged: bool) -> Any:
    """One ``INSERT ... ON CONFLICT DO UPDATE`` for a batch of identities."""
    table = SecurityFinding.__table__
    statement = pg_insert(SecurityFinding)
    new = statement.excluded
    current = table.c
    portal_seen = current.observed_by.contains([OBSERVED_BY_PORTAL])
    # D2b-22: the severity, rule, package and advisory belong to the path
    # that judges the row.
    # The upload's stay while it judges; a row no upload has seen has no
    # other value to keep.
    owned = or_(literal(portal_judged), ~current.observed_by.contains([OBSERVED_BY_SARIF]))
    newer = or_(
        current.portal_last_seen_at.is_(None),
        new.portal_last_seen_at >= current.portal_last_seen_at,
    )
    return statement.on_conflict_do_update(
        constraint="uq_security_findings_identity",
        set_={
            "observed_by": case(
                (portal_seen, current.observed_by),
                else_=func.array_append(
                    current.observed_by, literal(OBSERVED_BY_PORTAL, String(16))
                ),
            ),
            # Never back in time: the backfill links scans older than the
            # one the row last saw (unit 2b-03). A save passes the current
            # time, which is never older.
            "portal_last_seen_at": func.greatest(
                current.portal_last_seen_at, new.portal_last_seen_at
            ),
            "portal_last_seen_scan_id": case(
                (newer, new.portal_last_seen_scan_id), else_=current.portal_last_seen_scan_id
            ),
            "severity": case((owned, new.severity), else_=current.severity),
            "rule_id": case((owned, new.rule_id), else_=current.rule_id),
            # Unit 2b-11: so are the package and advisory the list shows.
            "package_purl": case((owned, new.package_purl), else_=current.package_purl),
            "package_ref": case((owned, new.package_ref), else_=current.package_ref),
            "vulnerability_ref": case(
                (owned, new.vulnerability_ref), else_=current.vulnerability_ref
            ),
            "updated_at": func.now(),
        },
    ).returning(current.id, current.fingerprint, literal_column("xmax = 0"))


def _write(
    session: Session,
    *,
    scan_uuid: uuid.UUID,
    project_id: uuid.UUID,
    check_type: str,
    planned: _Planned,
    rows: Sequence[Any],
    result: LinkResult,
    observed_at: datetime | None = None,
) -> None:
    state = session.execute(
        select(portal_judged_condition(project_id, check_type), func.now())
    ).one()
    portal_judged, now = bool(state[0]), state[1]
    if observed_at is not None:
        now = min(now, observed_at)
    upsert = _identity_upsert(portal_judged=portal_judged)
    ids: dict[str, uuid.UUID] = {}
    values = [
        {
            **planned.identities[fingerprint],
            "id": uuid.uuid4(),
            "first_seen_at": now,
            "last_seen_at": now,
            "portal_last_seen_at": now,
        }
        for fingerprint in sorted(planned.identities)
    ]
    for batch in _chunks(values):
        for finding_id, fingerprint, inserted in session.execute(upsert, batch).all():
            ids[str(fingerprint)] = finding_id
            result.created += 1 if inserted else 0
    result.identities = len(ids)

    links = [
        (row.id, ids[planned.rows[row.id]])
        for row in rows
        if row.id in planned.rows
        and planned.rows[row.id] in ids
        and row.security_finding_id != ids[planned.rows[row.id]]
    ]
    snapshot = VulnerabilityFinding
    for batch in _chunks(links):
        pairs = sql_values(
            column("snapshot_id", PG_UUID(as_uuid=True)),
            column("finding_id", PG_UUID(as_uuid=True)),
            name="link",
        ).data(batch)
        session.execute(
            update(snapshot)
            .where(
                snapshot.id == pairs.c.snapshot_id,
                # Only rows of this scan, whatever the ids say.
                snapshot.scan_id == scan_uuid,
                snapshot.security_finding_id.is_distinct_from(pairs.c.finding_id),
            )
            .values(security_finding_id=pairs.c.finding_id),
            execution_options={"synchronize_session": False},
        )
    for row in rows:
        fingerprint = planned.rows.get(row.id)
        if fingerprint is not None and fingerprint in ids:
            result.finding_ids[row.id] = ids[fingerprint]
            if row in session:
                set_committed_value(row, "security_finding_id", ids[fingerprint])  # type: ignore[no-untyped-call]
    result.linked = len(links)


def _is_busy(exc: DBAPIError) -> bool:
    orig = getattr(exc, "orig", None)
    # psycopg2 (the worker's sync driver) names it pgcode, asyncpg sqlstate.
    code = getattr(orig, "pgcode", None) or getattr(orig, "sqlstate", None)
    return code in BUSY_SQLSTATES


def is_cutover_write_refused(exc: BaseException) -> bool:
    """Whether ``exc`` is the cutover write ban (:data:`CUTOVER_WRITE_BAN`)
    refusing a snapshot write, and not another check constraint."""
    orig = getattr(exc, "orig", None)
    code = getattr(orig, "pgcode", None) or getattr(orig, "sqlstate", None)
    if code != _CHECK_VIOLATION:
        return False
    # psycopg2 names the constraint in ``diag``, asyncpg on the error itself.
    diag = getattr(orig, "diag", None)
    name = getattr(diag, "constraint_name", None) or getattr(orig, "constraint_name", None)
    return name == CUTOVER_WRITE_BAN


def _after_commit(session: Session, scan_uuid: uuid.UUID) -> None:
    """Send the link task once this transaction commits (and only then)."""

    def send(_session: Session) -> None:
        try:
            from tasks.sca_identity_link import enqueue_link

            enqueue_link(scan_uuid)
        except Exception:  # pragma: no cover - broker down; 2b-03 links it later
            log.warning("sca_identity_link.enqueue_failed", scan_id=str(scan_uuid), exc_info=True)

    event.listen(session, "after_commit", send, once=True)


def link_after_commit(session: Session, scan_uuid: uuid.UUID) -> None:
    """Send the link task for ``scan_uuid`` once this transaction commits.

    Also how a scan's success hands its judgment (unit 2b-09a) to the task
    when the pair's judgment lock was busy: the task links what is left and
    judges the succeeded scan under the lock."""
    _after_commit(session, scan_uuid)


@dataclass(frozen=True)
class PairLock:
    """The pair's judgment lock as a save holds it, or the decision to defer."""

    scan_id: uuid.UUID
    project_id: uuid.UUID
    check_type: str
    #: ``held``: taken, until the transaction ends. ``deferred``: busy, the
    #: link task runs after the commit.
    status: Literal["held", "deferred"]


#: The "cutover in progress" lock of a pair: the cutover
#: (:mod:`services.sca_verdict_cutover`) holds it exclusively for its whole
#: transaction, after the judgment lock; a save whose wait for the judgment
#: lock ran out asks for it shared without waiting (:func:`acquire_pair_lock`).
_CUTOVER_LOCK_SQL = text("SELECT pg_advisory_xact_lock(:class_id, hashtext(:key))")
_CUTOVER_TRY_SHARED_SQL = text("SELECT pg_try_advisory_xact_lock_shared(:class_id, hashtext(:key))")


def cutover_lock_params(project_id: uuid.UUID, check_type: str) -> dict[str, object]:
    """The pair's cutover lock: the judgment lock's class, its own key."""
    params = _judgment_lock_params(project_id, check_type)
    return {**params, "key": f"{params['key']}:cutover"}


def acquire_cutover_lock(session: Session, project_id: uuid.UUID, check_type: str) -> None:
    """Take the pair's cutover lock until the transaction ends (the caller
    holds the judgment lock and has set its ``lock_timeout``)."""
    session.execute(_CUTOVER_LOCK_SQL, cutover_lock_params(project_id, check_type))


def acquire_pair_lock(
    session: Session,
    scan_uuid: uuid.UUID,
    *,
    defer_on_busy: bool = True,
    timeout_seconds: int | None = None,
) -> PairLock | None:
    """Take the judgment lock of the scan's pair, before any snapshot row is
    written or locked in this transaction.

    Lock order (2b-04 review): every writer of a pair takes the judgment lock
    first and the ``vulnerability_findings`` rows after it, as the verdict
    accessor does. A save that updated its snapshot rows (an autoflush does,
    at any query) and only then waited for the lock could deadlock with a
    verdict write holding the lock and waiting for those rows. So the
    reconciler calls this before it touches a row.

    ``None`` for a scan with no gate. On a busy wait (``lock_timeout`` or a
    deadlock): a pair that is not cut over gets ``deferred`` and the link
    task is sent after the commit; a cut-over pair, or ``defer_on_busy``
    False, raises :class:`ScanIdentityLinkBusy` so the save step is retried.

    ``timeout_seconds`` replaces the ingest's wait: the link task gives up
    after a couple of seconds and lets Celery's backoff do the waiting, so a
    busy pair never holds a worker.
    """
    scope = _scan_scope(session, scan_uuid)
    if scope is None:
        return None
    project_id, check_type = scope
    savepoint = session.begin_nested()
    try:
        # The lock sets the ingest's ``lock_timeout`` for the transaction;
        # the rest of the save gets its own value back at once.
        previous = session.execute(select(func.current_setting("lock_timeout"))).scalar_one()
        if timeout_seconds is None:
            acquire_judgment_lock(session, project_id, check_type)
        else:
            session.execute(
                select(func.set_config("lock_timeout", f"{timeout_seconds * 1000}ms", True))
            )
            session.execute(_JUDGMENT_LOCK_SQL, _judgment_lock_params(project_id, check_type))
        session.execute(select(func.set_config("lock_timeout", str(previous), True)))
        # A released savepoint hands its locks to the transaction.
        savepoint.commit()
    except DBAPIError as exc:
        savepoint.rollback()
        if not _is_busy(exc):
            raise
        # A cutover of the pair holds its "cutover in progress" lock for as
        # long as it runs: the lock that timed out may be the cutover's, and
        # a save that deferred now would commit carried, unlinked rows next
        # to a pair that is cut over the moment the cutover commits. Taken
        # shared here (and kept to the end of this transaction, so no cutover
        # of the pair starts under this save), it says whether one runs; it
        # is asked before the cutover state is read, so a cutover that
        # committed in between is seen as cut over.
        cutover_running = not session.execute(
            _CUTOVER_TRY_SHARED_SQL, cutover_lock_params(project_id, check_type)
        ).scalar()
        cut_over = bool(
            session.execute(select(cut_over_condition(project_id, check_type))).scalar()
        )
        log.warning(
            "sca_identity_link.lock_busy",
            scan_id=str(scan_uuid),
            project_id=str(project_id),
            check_type=check_type,
            cut_over=cut_over,
            cutover_running=cutover_running,
            deferred=defer_on_busy and not cut_over and not cutover_running,
        )
        if cut_over or cutover_running or not defer_on_busy:
            raise ScanIdentityLinkBusy(scan_uuid, project_id, check_type) from exc
        _after_commit(session, scan_uuid)
        return PairLock(scan_uuid, project_id, check_type, "deferred")
    return PairLock(scan_uuid, project_id, check_type, "held")


def link_scan_findings(
    session: Session,
    *,
    scan_uuid: uuid.UUID,
    rows: Sequence[Any] | None = None,
    lock: PairLock | None = None,
    defer_on_busy: bool = True,
    lock_timeout_seconds: int | None = None,
    observed_at: datetime | None = None,
) -> LinkResult:
    """Create the identity rows of a scan's snapshot rows and link them.

    ``lock`` is what :func:`acquire_pair_lock` returned when the caller took
    the lock before writing its rows (the reconciler); without it the lock is
    taken here, before the rows are read. ``rows`` are the scan's
    ``VulnerabilityFinding`` objects when the caller has them; otherwise they
    are read. The caller owns the transaction and commits.

    ``observed_at`` is when the scan saw its rows, for a link made later than
    the scan (the backfill of unit 2b-03): a new identity row is first seen
    then, and a row that a newer scan already saw keeps that scan as its
    last portal observation. A save leaves it out: now.
    """
    if lock is None:
        lock = acquire_pair_lock(
            session,
            scan_uuid,
            defer_on_busy=defer_on_busy,
            timeout_seconds=lock_timeout_seconds,
        )
    if lock is None:
        return LinkResult("skipped", reason="no_gate")
    if lock.status == "deferred":
        return LinkResult("deferred", reason="lock_busy")
    project_id, check_type = lock.project_id, lock.check_type
    # The rows a save just added need their ids and must exist for the link.
    session.flush()
    if rows is None:
        rows = list(
            session.execute(
                select(VulnerabilityFinding).where(VulnerabilityFinding.scan_id == scan_uuid)
            ).scalars()
        )
    rows = [row for row in rows if row.scan_id == scan_uuid]
    if not rows:
        return LinkResult("skipped", reason="no_findings")
    planned = _plan(
        session, scan_uuid=scan_uuid, project_id=project_id, check_type=check_type, rows=rows
    )
    result = LinkResult("linked", merged=planned.merged, fallback=planned.fallback)
    _write(
        session,
        scan_uuid=scan_uuid,
        project_id=project_id,
        check_type=check_type,
        planned=planned,
        rows=rows,
        result=result,
        observed_at=observed_at,
    )
    log.info(
        "sca_identity_link.linked",
        scan_id=str(scan_uuid),
        project_id=str(project_id),
        check_type=check_type,
        **{k: v for k, v in result.as_log().items() if k != "status"},
    )
    return result


def scan_link_state(session: Session, scan_uuid: uuid.UUID) -> tuple[int, int]:
    """``(snapshot rows, unlinked rows)`` of one scan."""
    snapshot = VulnerabilityFinding
    row = session.execute(
        select(
            func.count(),
            func.count().filter(snapshot.security_finding_id.is_(None)),
        ).where(snapshot.scan_id == scan_uuid)
    ).one()
    return int(row[0]), int(row[1])


__all__ = [
    "BATCH_SIZE",
    "BUSY_SQLSTATES",
    "CUTOVER_WRITE_BAN",
    "LinkResult",
    "PairLock",
    "PortalIdentity",
    "ScanIdentityLinkBusy",
    "acquire_cutover_lock",
    "acquire_pair_lock",
    "cutover_lock_params",
    "identities_of",
    "identity_purl",
    "is_cutover_write_refused",
    "link_after_commit",
    "link_scan_findings",
    "portal_identity",
    "reported_purl",
    "scan_link_state",
]
