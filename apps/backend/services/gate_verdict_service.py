# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Stored gate verdicts (stage 4, unit 4-10): write a head, read it, list
the history, and the status name a project posts under. Async SQLAlchemy,
for the API (unit 4-11) and re-evaluation (unit 4-13). No route uses this
yet.

Writing a verdict replaces the head of ``(project_id, commit_sha,
status_name)`` in one transaction. Locks are taken in one order, here and
nowhere else in the opposite order:

1. the repository's status name lock, only while the project has no
   reserved name yet (:func:`_claim_status_name`);
2. the head lock: a transaction-level advisory lock on the key, so two
   writers of the same commit and status name take turns even when no head
   exists yet, then ``SELECT ... FOR UPDATE`` of the current head, which
   4-11 and 4-13 re-read before posting;
3. ``FOR KEY SHARE`` of the scans (the evidence and those of the other refs
   asked for, in id order), then of the evidence runs (in id order). A retention
   sweep locks the rows it removes ``FOR UPDATE SKIP LOCKED``, so it passes over
   evidence a verdict is being written on, and a verdict that comes second finds
   the row gone.

Retention takes none of the first two locks, so the order cannot be crossed.

The previous head is demoted and the new row inserted through the ORM so the
audit listener records them under the project's group (``bind_audit_team``).
The caller owns the commit.

Evidence must belong to the project. A ``success`` needs evidence that still
exists (:class:`EvidenceMissing`), and at least some unless every gate is
``not_applicable`` (:class:`EvidenceRequired`; :func:`lacks_evidence` tells a
caller beforehand). Any other state is stored
whatever is gone: the ids stay in ``checks`` and the gone ones are left out
of the evidence columns.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from collections.abc import AsyncIterator, Iterable, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from core.audit import (
    audit_listeners_installed,
    bind_audit_team,
    get_audit_context,
    set_audit_extras,
)
from core.config import block_priority_enabled
from models import AuditLog, Project, Scan, SecurityCheckRun
from models.gate_verdict import (
    DELIVERY_DESCRIPTION_MAX_LENGTH,
    GATE_VERDICT_DELIVERY_REASONS,
    GATE_VERDICT_DELIVERY_STATES,
    GATE_VERDICT_OVERALL_VALUES,
    GATE_VERDICT_SHA_SOURCES,
    GATE_VERDICT_TARGET_STATES,
    MAX_ASKED,
    MAX_CHECKS,
    MAX_CHECKS_BYTES,
    MAX_EVIDENCE_RUN_IDS,
    MAX_EXCEPTION_IDS,
    STATUS_NAME_MAX_LENGTH,
    STATUS_NAME_PATTERN,
    STATUS_NAME_PREFIX,
    GateVerdict,
    GateVerdictStatusName,
)
from services.gate_checks import CheckResult, SeverityCounts, normalize_commit_sha
from services.scan_service import normalize_ref
from services.source_match_gate import origin_named

#: ``pg_advisory_xact_lock`` class of the head and status name locks
#: ("GVDT"); distinct from the security check judgment lock class.
HEAD_LOCK_CLASS = 0x47564454
_ADVISORY_LOCK_SQL = text("SELECT pg_advisory_xact_lock(:class_id, hashtext(:key))")
#: How long a writer waits for one of its locks before failing (seconds).
HEAD_LOCK_TIMEOUT_SECONDS = 10
#: Lengths of the project id suffix tried, in order, on a name collision.
SUFFIX_LENGTHS: tuple[int, ...] = (8, 12, 16, 32)
SUFFIX_LENGTH = SUFFIX_LENGTHS[0]
#: Status in which a verdict needs its evidence to exist.
SUCCESS = "success"
NOT_APPLICABLE = "not_applicable"
#: Default and largest page of :func:`verdict_history`.
HISTORY_LIMIT = 50
HISTORY_MAX_LIMIT = 500
#: Longest ``gate_verdict_status_names.repository_key``.
REPOSITORY_KEY_MAX_LENGTH = 2048
#: ``audit_logs.request_id`` of the row a project deletion writes.
PROJECT_DELETION_REQUEST_ID = "gate_verdict_project_deleted"

_STATUS_NAME = re.compile(STATUS_NAME_PATTERN)
_NOT_SLUG = re.compile(r"[^a-z0-9._-]+")
_EDGE = re.compile(r"^[._-]+|[._-]+$")
_SCP_URL = re.compile(r"^(?:[^@/\s]+@)?(?P<host>[^:/\s]+):(?P<path>[^/].*)$")


class EvidenceMissing(Exception):
    """A ``success`` verdict named a scan or run that no longer exists, or a
    run whose results retention removed."""

    def __init__(
        self,
        missing_scan: bool,
        missing_run_ids: Sequence[uuid.UUID],
        pruned_run_ids: Sequence[uuid.UUID] = (),
    ) -> None:
        super().__init__("the evidence of a success verdict is gone")
        self.missing_scan = missing_scan
        self.missing_run_ids = tuple(missing_run_ids)
        self.pruned_run_ids = tuple(pruned_run_ids)


class EvidenceRequired(Exception):
    """A ``success`` verdict named no evidence while a gate was applicable."""


class EvidenceForeign(Exception):
    """A verdict named a scan or run of another project."""


class ProjectMissing(Exception):
    """The project a verdict is for does not exist."""


class StatusNameTaken(Exception):
    """The status name is another project's, or not the one this project
    posts under."""


class StatusNameUnavailable(Exception):
    """No candidate status name was free (every suffix length was taken)."""


# ---------------------------------------------------------------------------
# Locks
# ---------------------------------------------------------------------------


@asynccontextmanager
async def _lock_timeout(session: AsyncSession) -> AsyncIterator[None]:
    """Bound the lock waits inside the block, then give the caller's
    transaction back its own ``lock_timeout``.

    A lock or statement error aborts the transaction, which drops the local
    setting with it; any other exception and a normal exit restore it.
    """
    previous = await session.scalar(select(func.current_setting("lock_timeout")))
    await session.execute(
        select(func.set_config("lock_timeout", f"{HEAD_LOCK_TIMEOUT_SECONDS * 1000}ms", True))
    )
    try:
        yield
    except DBAPIError:
        raise
    except BaseException:
        await session.execute(select(func.set_config("lock_timeout", previous, True)))
        raise
    await session.execute(select(func.set_config("lock_timeout", previous, True)))


async def _advisory_lock(session: AsyncSession, key: str) -> None:
    await session.execute(_ADVISORY_LOCK_SQL, {"class_id": HEAD_LOCK_CLASS, "key": key})


async def _lock_head_row(
    session: AsyncSession, project_id: uuid.UUID, commit_sha: str, status_name: str
) -> GateVerdict | None:
    await _advisory_lock(session, f"{project_id}:{commit_sha}:{status_name}")
    head: GateVerdict | None = await session.scalar(
        select(GateVerdict)
        .where(
            GateVerdict.project_id == project_id,
            GateVerdict.commit_sha == commit_sha,
            GateVerdict.status_name == status_name,
            GateVerdict.is_head.is_(True),
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    return head


_SESSION_LOCK_SQL = text("SELECT pg_advisory_lock(:class_id, hashtext(:key))")
_TRY_SESSION_LOCK_SQL = text("SELECT pg_try_advisory_lock(:class_id, hashtext(:key))")
#: ``pg_try_advisory_lock`` class of the write slots of a project ("GVSW").
SLOT_LOCK_CLASS = 0x47565357


def head_key(project_id: uuid.UUID, commit_sha: str, status_name: str) -> str:
    """The advisory lock key of a head (``hashtext`` of this, class
    :data:`HEAD_LOCK_CLASS`)."""
    return f"{project_id}:{commit_sha}:{status_name}"


async def hold_head_lock(
    session: AsyncSession, project_id: uuid.UUID, commit_sha: str, status_name: str
) -> None:
    """Take the head lock of the key at session level: it outlives the
    transaction, so one connection can read in a fresh snapshot, commit the
    verdict and post while still holding it. Same lock space as
    :func:`lock_head`, which a session holding this takes at once.

    The caller must hold one connection for the whole time (a session bound
    to a connection, not to the engine) and release with
    :func:`release_session_locks`. Waits at most
    :data:`HEAD_LOCK_TIMEOUT_SECONDS` (``lock_timeout``, SQLSTATE 55P03)."""
    sha = normalize_commit_sha(commit_sha)
    assert sha is not None
    async with _lock_timeout(session):
        await session.execute(
            _SESSION_LOCK_SQL,
            {"class_id": HEAD_LOCK_CLASS, "key": head_key(project_id, sha, status_name)},
        )


async def try_hold_slot(session: AsyncSession, project_id: uuid.UUID, slots: int) -> int | None:
    """Take one of the project's ``slots`` write slots at session level
    without waiting; the slot number, or None when all are held."""
    for slot in range(slots):
        taken = await session.scalar(
            _TRY_SESSION_LOCK_SQL, {"class_id": SLOT_LOCK_CLASS, "key": f"{project_id}:{slot}"}
        )
        if taken:
            return slot
    return None


async def release_session_locks(session: AsyncSession) -> None:
    """Give back every session-level advisory lock the session's connection
    holds and commit. A caller that cannot run this must close the
    connection instead (closing releases them)."""
    if session.in_transaction():
        await session.rollback()
    await session.execute(text("SELECT pg_advisory_unlock_all()"))
    await session.commit()


async def lock_head(
    session: AsyncSession, project_id: uuid.UUID, commit_sha: str, status_name: str
) -> GateVerdict | None:
    """Take the head lock of the key and return its head ``FOR UPDATE``.

    Held until the transaction ends. 4-11 and 4-13 call this to re-read the
    head before posting. The commit is normalised as everywhere else.
    """
    sha = normalize_commit_sha(commit_sha)
    assert sha is not None
    async with _lock_timeout(session):
        return await _lock_head_row(session, project_id, sha, status_name)


# ---------------------------------------------------------------------------
# Status name (D4-9)
# ---------------------------------------------------------------------------


def status_slug(slug: str) -> str:
    """An ASCII slug for a status name: lower case, runs of anything but
    letters, digits, ``.``, ``_`` and ``-`` become one ``-``, and the edges
    are letters or digits. ``project`` when nothing is left."""
    value = slug.encode("ascii", "ignore").decode("ascii").lower()
    value = _EDGE.sub("", _NOT_SLUG.sub("-", value))
    return value or "project"


def status_name_of(
    slug: str, project_id: uuid.UUID | None = None, suffix_length: int = SUFFIX_LENGTH
) -> str:
    """``bomlens-portal/<slug>``, with ``-<first suffix_length hex of the
    project id>`` when ``project_id`` is given; at most 255 characters."""
    suffix = f"-{project_id.hex[:suffix_length]}" if project_id is not None else ""
    room = STATUS_NAME_MAX_LENGTH - len(STATUS_NAME_PREFIX) - len(suffix)
    body = _EDGE.sub("", status_slug(slug)[:room]) or "project"
    name = f"{STATUS_NAME_PREFIX}{body}{suffix}"
    assert _STATUS_NAME.match(name), name
    return name


def repository_key(git_url: str | None) -> str | None:
    """``host/path`` of a clone URL, lower case, without credentials, port,
    ``.git`` or slashes at the ends. SCP-style ``git@host:path`` included.
    None when there is no URL or no path."""
    if not git_url or not git_url.strip():
        return None
    raw = git_url.strip()
    scp = _SCP_URL.match(raw) if "://" not in raw else None
    if scp is not None:
        host, path = scp.group("host"), scp.group("path")
    else:
        parts = urlsplit(raw)
        host, path = parts.hostname or "", parts.path
    path = path.strip("/")
    if path.endswith(".git"):
        path = path[: -len(".git")].rstrip("/")
    if not host or not path:
        return None
    return f"{host.lower()}/{path.lower()}"


def validate_status_name(status_name: str) -> str:
    if len(status_name) > STATUS_NAME_MAX_LENGTH or not _STATUS_NAME.match(status_name):
        raise ValueError("status_name must be bomlens-portal/<ascii slug>, at most 255 characters")
    return status_name


async def _reservation(
    session: AsyncSession, project_id: uuid.UUID
) -> GateVerdictStatusName | None:
    """The project's live reservation (not released), if any."""
    row: GateVerdictStatusName | None = await session.scalar(
        select(GateVerdictStatusName).where(
            GateVerdictStatusName.project_id == project_id,
            GateVerdictStatusName.released_at.is_(None),
        )
    )
    return row


async def _same_repository(session: AsyncSession, project: Project, key: str) -> list[Any]:
    """Other projects whose clone URL is the same repository."""
    path = key.split("/", 1)[1]
    others = (
        await session.execute(
            select(Project.id, Project.slug, Project.git_url, Project.created_at).where(
                Project.id != project.id,
                # Narrowed in SQL by the repository path, compared exactly below.
                func.lower(Project.git_url).contains(path, autoescape=True),
            )
        )
    ).all()
    return [row for row in others if repository_key(row.git_url) == key]


async def _name_free(session: AsyncSession, key: str, name: str) -> bool:
    """Not reserved by another project of the repository."""
    holder = await session.scalar(
        select(GateVerdictStatusName.project_id).where(
            GateVerdictStatusName.repository_key == key,
            GateVerdictStatusName.status_name == name,
            GateVerdictStatusName.released_at.is_(None),
        )
    )
    return holder is None


def reservation_key(git_url: str | None, project_id: uuid.UUID) -> str:
    """The key a project's name is reserved under: its repository key, a
    hash of it past the column's length, or ``project/<id>`` when the
    project has no repository URL (a repository of its own)."""
    key = repository_key(git_url)
    if key is None:
        return f"project/{project_id}"
    if len(key) > REPOSITORY_KEY_MAX_LENGTH:
        return "sha256/" + hashlib.sha256(key.encode()).hexdigest()
    return key


async def _claim_status_name(session: AsyncSession, project: Project, wanted: str | None) -> str:
    """Reserve a name for the project on its current repository; the caller
    holds no head lock yet (lock order). With ``wanted`` that name or
    :class:`StatusNameTaken`; without, the first free candidate.

    A live reservation on the current repository is the answer and never
    changes. One on another repository (the clone URL changed) is released,
    kept as history, and the project reserves again here: its old name first
    when that is free on this repository, else the usual candidates.
    """
    key = reservation_key(project.git_url, project.id)
    # A live reservation is never changed, so one already on this repository
    # is read without the lock; only claiming one serialises the repository.
    current = await _reservation(session, project.id)
    if current is None or current.repository_key != key:
        await _advisory_lock(session, f"repository:{key}")
        current = await _reservation(session, project.id)
    if current is not None and current.repository_key == key:
        if wanted is not None and wanted != current.status_name:
            raise StatusNameTaken(current.status_name)
        return current.status_name
    shared = repository_key(project.git_url)
    same_repo = await _same_repository(session, project, shared) if shared else []
    if wanted is not None:
        candidates = [wanted]
    else:
        plain = status_name_of(project.slug)
        earlier = any(
            status_name_of(row.slug) == plain
            and (row.created_at, row.id) < (project.created_at, project.id)
            for row in same_repo
        )
        candidates = [current.status_name] if current is not None else []
        if not earlier:
            candidates.append(plain)
        candidates.extend(status_name_of(project.slug, project.id, n) for n in SUFFIX_LENGTHS)
    for name in dict.fromkeys(candidates):
        if await _name_free(session, key, name):
            if current is not None:
                current.released_at = await session.scalar(select(func.now()))
                # Out of the live unique index before the new row goes in.
                await session.flush()
            session.add(
                GateVerdictStatusName(project_id=project.id, repository_key=key, status_name=name)
            )
            await session.flush()
            return name
    if wanted is not None:
        raise StatusNameTaken(wanted)
    raise StatusNameUnavailable()


async def reserved_status_name(session: AsyncSession, project: Project) -> str | None:
    """The name the project already posts under on its current repository,
    or None when it has never posted there (unit 4-14). Reads only: a
    project that never wrote a verdict reserves nothing here."""
    current = await _reservation(session, project.id)
    if current is None or current.repository_key != reservation_key(project.git_url, project.id):
        return None
    return current.status_name


async def status_name_for(session: AsyncSession, project: Project) -> str:
    """The status name the project posts under (D4-9), reserved for it.

    A project with a reserved name on its current repository keeps it, so a
    name the host requires never changes under it (a slug change included);
    after its clone URL moved to another repository it reserves again there,
    its old name first when free. Otherwise it is
    ``bomlens-portal/<slug>``, unless a project of the same repository was
    created earlier with the same slug or holds that name: then the id
    suffix is added, 8 hex digits first and longer while that is taken too.

    Takes the repository lock: call it before :func:`record_verdict` in a
    transaction, never after it (lock order).
    """
    current = await _reservation(session, project.id)
    if current is not None and current.repository_key == reservation_key(
        project.git_url, project.id
    ):
        return current.status_name
    bind_audit_team(project.group_id)
    async with _lock_timeout(session):
        return await _claim_status_name(session, project, None)


# ---------------------------------------------------------------------------
# The per-gate JSON
# ---------------------------------------------------------------------------


def _counts(counts: SeverityCounts) -> dict[str, int]:
    return {
        "critical": counts.critical,
        "high": counts.high,
        "medium": counts.medium,
        "low": counts.low,
        "info": counts.info,
        "unknown": counts.unknown,
    }


def check_record(check: CheckResult) -> dict[str, Any]:
    """One gate's result as stored in ``gate_verdicts.checks``: the fields of
    the 4-09 ``GateCheck`` answer, JSON-ready."""
    policy = check.policy
    # Only there when something was left out, so other records are unchanged.
    excluded = (
        {"excluded_component_count": check.excluded_component_count}
        if check.excluded_component_count
        else {}
    )
    record: dict[str, Any] = {
        "check_type": check.check_type,
        "state": check.state,
        "verdict": check.verdict,
        "decides_overall": policy.enforcement_mode == "block",
        "counts": _counts(check.counts),
        "excepted_counts": _counts(check.excepted_counts),
        "excepted_count": check.excepted_count,
        "blocking_count": check.blocking_count,
        "policy": {
            "block_severity": policy.block_severity,
            "enforcement_mode": policy.enforcement_mode,
            "missing_run_mode": policy.missing_run_mode,
            "commit_status_enforcement_mode": policy.commit_status_enforcement_mode,
            "commit_status_observe_reason": policy.commit_status_observe_reason,
        },
        "scan_id": str(check.scan_id) if check.scan_id is not None else None,
        "run_ids": [str(run_id) for run_id in check.run_ids],
        "commit_sha": check.commit_sha,
        "sha_source": check.sha_source,
        "reason_codes": check.reason_codes,
        **excluded,
    }
    if block_priority_enabled():
        # Unit 4-23, as the GateCheck answer: absent while the switch is off.
        record["priority_blocking_count"] = check.priority_blocking_count
        record["priority_unjudged_count"] = check.priority_unjudged_count
        record["policy"]["block_priority"] = policy.block_priority
    return record


def evidence_of(checks: Iterable[CheckResult]) -> tuple[uuid.UUID | None, list[uuid.UUID]]:
    """The scan and the runs a set of results stands on."""
    scan_id: uuid.UUID | None = None
    run_ids: list[uuid.UUID] = []
    for check in checks:
        scan_id = scan_id or check.scan_id
        run_ids.extend(r for r in check.run_ids if r not in run_ids)
    return scan_id, run_ids


# ---------------------------------------------------------------------------
# Input checks
# ---------------------------------------------------------------------------


def _one_of(value: str, allowed: tuple[str, ...], field: str) -> str:
    if value not in allowed:
        raise ValueError(f"{field} must be one of {', '.join(allowed)}")
    return value


def _uuid(value: Any, field: str) -> uuid.UUID:
    """A UUID, or one written as a string; anything else (None included) is
    refused."""
    if isinstance(value, uuid.UUID):
        return value
    if isinstance(value, str):
        try:
            return uuid.UUID(value)
        except ValueError:
            pass
    raise ValueError(f"{field} must hold UUIDs only")


def _uuid_list(values: Iterable[Any], field: str, limit: int) -> list[uuid.UUID]:
    if isinstance(values, str | bytes):
        raise ValueError(f"{field} must be a list of UUIDs")
    ids = list(dict.fromkeys(_uuid(value, field) for value in values))
    if len(ids) > limit:
        raise ValueError(f"{field} holds at most {limit} ids")
    return ids


def _check_records(checks: Sequence[CheckResult | dict[str, Any]]) -> list[dict[str, Any]]:
    """The per-gate JSON, each entry validated where the evidence and the
    state are read from it; bounded in entries and bytes."""
    if isinstance(checks, str | bytes | dict):
        raise ValueError("checks must be a list of per-gate results")
    if len(checks) > MAX_CHECKS:
        raise ValueError(f"checks holds at most {MAX_CHECKS} entries")
    records: list[dict[str, Any]] = []
    for check in checks:
        record = check_record(check) if isinstance(check, CheckResult) else check
        if not isinstance(record, dict):
            raise ValueError("each check must be a CheckResult or an object")
        scan_id = record.get("scan_id")
        if scan_id is not None:
            _uuid(scan_id, "checks[].scan_id")
        run_ids = record.get("run_ids", [])
        if not isinstance(run_ids, list):
            raise ValueError("checks[].run_ids must be a list")
        for run_id in run_ids:
            _uuid(run_id, "checks[].run_ids")
        records.append(record)
    try:
        size = checks_size(records)
    except (TypeError, ValueError) as exc:
        raise ValueError("checks must be JSON") from exc
    if size > MAX_CHECKS_BYTES:
        raise ValueError(f"checks is at most {MAX_CHECKS_BYTES} bytes of JSON")
    return records


def checks_size(records: Sequence[dict[str, Any]]) -> int:
    """Bytes of the per-gate JSON as ``json.dumps`` writes it, a lower bound of
    what the ``ck_gate_verdicts_checks_size`` CHECK measures
    (``octet_length(checks::text)``). Postgres writes ``jsonb`` with ``", "``
    and ``": "`` between items, and so does ``json.dumps`` by default; key
    order differs, the length does not. Numbers are where the two part:
    Python writes ``1e+100`` in 6 bytes, Postgres writes all 101 digits. So
    this only refuses early; :func:`stored_checks_size` decides."""
    return len(json.dumps(list(records), ensure_ascii=False, allow_nan=False).encode())


_STORED_SIZE = text("SELECT octet_length(CAST(CAST(:payload AS text) AS jsonb)::text)")


async def stored_checks_size(session: AsyncSession, records: Sequence[dict[str, Any]]) -> int:
    """Bytes of the per-gate JSON as Postgres stores it, measured by Postgres
    the way the CHECK does. In its own savepoint: JSON Postgres will not take
    (a ``\\u0000`` in a string) raises ``ValueError`` and leaves the caller's
    transaction usable."""
    payload = json.dumps(list(records), ensure_ascii=False, allow_nan=False)
    try:
        async with session.begin_nested():
            size = await session.scalar(_STORED_SIZE, {"payload": payload})
    except DBAPIError as exc:
        raise ValueError("checks must be JSON Postgres can store") from exc
    assert size is not None
    return int(size)


def _evidence_in(records: Sequence[dict[str, Any]]) -> tuple[list[uuid.UUID], list[uuid.UUID]]:
    """Every scan and every run the per-gate JSON names, each once, in
    order."""
    scan_ids: list[uuid.UUID] = []
    run_ids: list[uuid.UUID] = []
    for record in records:
        if record.get("scan_id") is not None:
            value = _uuid(record["scan_id"], "checks[].scan_id")
            if value not in scan_ids:
                scan_ids.append(value)
        for run_id in record.get("run_ids", []):
            value = _uuid(run_id, "checks[].run_ids")
            if value not in run_ids:
                run_ids.append(value)
    return scan_ids, run_ids


def _all_not_applicable(records: Sequence[dict[str, Any]]) -> bool:
    return bool(records) and all(r.get("state") == NOT_APPLICABLE for r in records)


def lacks_evidence(checks: Sequence[CheckResult]) -> bool:
    """Whether a ``success`` on ``checks`` would be refused
    (:class:`EvidenceRequired`): no gate read a scan or a run, and a gate
    applies. A caller that plans a status asks this first."""
    scans, runs = _evidence_in([check_record(check) for check in checks])
    if scans or runs:
        return False
    return any(c.state != NOT_APPLICABLE for c in checks) or not checks


# ---------------------------------------------------------------------------
# Write and read
# ---------------------------------------------------------------------------


async def _lock_evidence(
    session: AsyncSession,
    project_id: uuid.UUID,
    scan_id: uuid.UUID | None,
    run_ids: Sequence[uuid.UUID],
    other_scan_ids: Sequence[uuid.UUID] = (),
) -> tuple[uuid.UUID | None, list[uuid.UUID], bool, list[uuid.UUID], list[uuid.UUID]]:
    """``FOR KEY SHARE`` the evidence, scans first, both in id order, and
    return what exists: ``(scan or None, runs, a scan gone, runs gone, runs
    whose content retention removed)``. ``other_scan_ids`` are the scans of the
    other refs the commit was asked for.

    A sweep holding a row ``FOR UPDATE`` makes this wait until it commits;
    the row is then gone, or (the content step) read again with its
    ``content_pruned_at`` set. Evidence of another project is refused.
    """
    found_scan: uuid.UUID | None = None
    scan_gone = False
    scan_ids = {*other_scan_ids, *([] if scan_id is None else [scan_id])}
    if scan_ids:
        scans = (
            await session.execute(
                select(Scan.id, Scan.project_id)
                .where(Scan.id.in_(scan_ids))
                .order_by(Scan.id)
                .with_for_update(key_share=True)
            )
        ).all()
        if any(row.project_id != project_id for row in scans):
            raise EvidenceForeign()
        found = {row.id for row in scans}
        scan_gone = found != scan_ids
        found_scan = scan_id if scan_id in found else None
    found_runs: dict[uuid.UUID, uuid.UUID] = {}
    pruned: set[uuid.UUID] = set()
    if run_ids:
        rows = (
            await session.execute(
                select(
                    SecurityCheckRun.id,
                    SecurityCheckRun.project_id,
                    SecurityCheckRun.content_pruned_at,
                )
                .where(SecurityCheckRun.id.in_(list(run_ids)))
                .order_by(SecurityCheckRun.id)
                .with_for_update(key_share=True)
            )
        ).all()
        found_runs = {row.id: row.project_id for row in rows}
        if any(owner != project_id for owner in found_runs.values()):
            raise EvidenceForeign()
        pruned = {row.id for row in rows if row.content_pruned_at is not None}
    kept = [r for r in run_ids if r in found_runs]
    gone = [r for r in run_ids if r not in found_runs]
    return found_scan, kept, scan_gone, gone, [r for r in kept if r in pruned]


#: The refs a verdict can be asked for. A branch and a tag can share a bare name.
_REF_KINDS = ("refs/heads/", "refs/tags/", "refs/pull/", "refs/merge-requests/")


def full_ref(raw: str | None) -> str | None:
    """``raw`` when it is the full name of a ref by the rule for a scan's ref
    (:func:`services.scan_service.normalize_ref`), else ``None``."""
    name = (raw or "").strip()
    return name if name.startswith(_REF_KINDS) and normalize_ref(name) is not None else None


def ref_key(ref: str | None) -> tuple[str | None, str | None]:
    """The ``ref`` and ``origin`` that ``services.gate_checks`` takes, for a
    verdict's stored ref. Without one, nothing approved for a ref counts."""
    name = full_ref(ref)
    return (None, None) if name is None else (normalize_ref(name), origin_named(name))


@dataclass(frozen=True)
class AskedEntry:
    """A ref a commit was asked for, and its result."""

    #: ``None``: a request without one.
    ref: str | None
    #: The scan the commit was judged on for it.
    scan_id: uuid.UUID | None = None
    #: The status the commit would have for it alone (``target_state``). ``None`` in a
    #: verdict of before it was stored.
    state: str | None = None
    #: Whether the next verdict of the commit takes it over
    #: (``services.gate_verdict_refs``).
    kept: bool = True
    #: On the entry without a ref: the refs without a scan of the commit that it is
    #: judged for as well, because there was no room for them.
    waiting: tuple[AskedEntry, ...] = ()
    #: When the commit was last asked for as this ref.
    asked_at: datetime | None = field(default=None, compare=False)


def asked_entries(verdict: GateVerdict) -> list[AskedEntry]:
    """Every ref the verdict's commit was judged for, in the order they first asked.
    A verdict that lists none was judged for its own ref, on the scan its checks
    name."""
    if verdict.asked_refs is None:
        scans, _runs = _evidence_in(verdict.checks or [])
        scan_id = scans[0] if scans else None
        return [
            AskedEntry(verdict.ref, scan_id, verdict.target_state, asked_at=verdict.created_at)
        ]

    def asked_at(one: dict[str, Any]) -> datetime | None:
        at = one.get("asked_at")
        # Before it was stored: the verdict is the latest it can have been.
        return verdict.created_at if at is None else datetime.fromisoformat(at)

    return [
        AskedEntry(
            one["ref"],
            None if one["scan_id"] is None else uuid.UUID(one["scan_id"]),
            one.get("state"),
            kept=not one.get("once"),
            waiting=tuple(
                AskedEntry(name["ref"], kept=False, asked_at=asked_at(name))
                for name in one.get("waiting") or ()
            ),
            asked_at=asked_at(one),
        )
        for one in verdict.asked_refs
    ]


def asked_of(verdict: GateVerdict) -> list[tuple[str | None, uuid.UUID | None]]:
    """The ref and the scan of each of :func:`asked_entries`."""
    return [(one.ref, one.scan_id) for one in asked_entries(verdict)]


def asked_more(verdict: GateVerdict) -> bool:
    """Whether the commit was asked for as more refs than the verdict lists. It does
    not pass then (``services.gate_checks.not_every_ref``)."""
    return any(one.get("more") for one in verdict.asked_refs or ())


def _asked_records(
    asked: Sequence[AskedEntry], ref: str | None, more: bool
) -> list[dict[str, Any]] | None:
    """``asked_refs`` as stored, checked against the verdict's own ``ref``."""
    refs = [one.ref for one in asked]
    if more and None not in refs:
        raise ValueError("asked needs an entry without a ref when there are more refs")
    if not asked:
        return None
    if len(asked) > MAX_ASKED or len(set(refs)) != len(refs):
        raise ValueError(f"asked holds at most {MAX_ASKED} refs, each once")
    if ref not in refs or any(one != full_ref(one) for one in refs):
        raise ValueError("asked must hold full names of refs, the verdict's own among them")
    if any(
        (one.waiting and one.ref is not None)
        or any(name.ref is None or name.ref != full_ref(name.ref) for name in one.waiting)
        for one in asked
    ):
        raise ValueError("asked[].waiting must hold full names of refs, for the one without a ref")
    return [
        {
            "ref": one.ref,
            "scan_id": (
                None if one.scan_id is None else str(_uuid(one.scan_id, "asked[].scan_id"))
            ),
            "state": (
                None
                if one.state is None
                else _one_of(one.state, GATE_VERDICT_TARGET_STATES, "asked[].state")
            ),
            **({} if one.kept else {"once": True}),
            **({"more": True} if more and one.ref is None else {}),
            **_asked_at(one),
            **(
                {"waiting": [{"ref": name.ref, **_asked_at(name)} for name in one.waiting]}
                if one.waiting
                else {}
            ),
        }
        for one in asked
    ]


def _asked_at(one: AskedEntry) -> dict[str, str]:
    return {} if one.asked_at is None else {"asked_at": one.asked_at.isoformat()}


async def record_verdict(
    session: AsyncSession,
    *,
    project_id: uuid.UUID,
    commit_sha: str,
    status_name: str,
    checks: Sequence[CheckResult | dict[str, Any]],
    overall: str,
    target_state: str,
    ref: str | None = None,
    asked: Sequence[AskedEntry] = (),
    more_asked: bool = False,
    evidence_scan_id: uuid.UUID | None = None,
    evidence_run_ids: Sequence[uuid.UUID] = (),
    sha_source: str | None = None,
    exception_ids: Sequence[uuid.UUID] = (),
    created_by_user_id: uuid.UUID | None = None,
    created_by_api_key_id: uuid.UUID | None = None,
    delivery_connection_id: uuid.UUID | None = None,
    delivery_app_credential_id: uuid.UUID | None = None,
    delivery_pipeline_id: int | None = None,
    delivery_description: str | None = None,
    audit_extras: dict[str, Any] | None = None,
) -> GateVerdict:
    """Insert a verdict as the new head and demote the previous one.

    ``checks`` is the 4-09 results (or their stored JSON). The evidence is
    every scan and run they name, with any ids the caller passes added; a
    verdict stands on one scan at most. ``asked`` is every ref the commit was
    asked for, ``ref`` among them, and ``more_asked`` says that there were more; a
    ``success`` needs the scan of each. Raises
    ``ValueError`` for malformed or oversized input or two scans, :class:`ProjectMissing`,
    :class:`StatusNameTaken` when the project posts under another name or
    the name is another project's, :class:`EvidenceForeign`, and for a
    ``success`` :class:`EvidenceMissing` (a scan or run is gone, or a run's
    results were removed by retention) or :class:`EvidenceRequired` (no
    evidence while a gate applies). Nothing is written when it raises, the
    status name reservation included (one savepoint). The caller commits.
    """
    sha = normalize_commit_sha(commit_sha)
    assert sha is not None
    validate_status_name(status_name)
    if ref != full_ref(ref):
        raise ValueError("ref must be the full name of a ref")
    asked_refs = _asked_records(asked, ref, more_asked)
    _one_of(overall, GATE_VERDICT_OVERALL_VALUES, "overall")
    _one_of(target_state, GATE_VERDICT_TARGET_STATES, "target_state")
    if sha_source is not None:
        _one_of(sha_source, GATE_VERDICT_SHA_SOURCES, "sha_source")
    if created_by_user_id is not None and created_by_api_key_id is not None:
        raise ValueError("a verdict is created by a user or an API key, not both")
    if delivery_connection_id is not None and delivery_app_credential_id is not None:
        raise ValueError("a verdict is delivered through a connection or a credential, not both")
    if delivery_pipeline_id is not None and not 0 < delivery_pipeline_id < 2**63:
        raise ValueError("delivery_pipeline_id must be a positive 64-bit integer")
    records = _check_records(checks)
    named_scan = (
        [_uuid(evidence_scan_id, "evidence_scan_id")] if evidence_scan_id is not None else []
    )
    named_runs = _uuid_list(evidence_run_ids, "evidence_run_ids", MAX_EVIDENCE_RUN_IDS)
    exceptions = _uuid_list(exception_ids, "exception_ids", MAX_EXCEPTION_IDS)
    check_scans, check_runs = _evidence_in(records)
    scans = list(dict.fromkeys([*named_scan, *check_scans]))
    if len(scans) > 1:
        raise ValueError("a verdict stands on one scan; its checks and evidence name several")
    scan_id = scans[0] if scans else None
    run_ids = list(dict.fromkeys([*named_runs, *check_runs]))
    if len(run_ids) > MAX_EVIDENCE_RUN_IDS:
        raise ValueError(f"evidence_run_ids holds at most {MAX_EVIDENCE_RUN_IDS} ids")
    if (
        target_state == SUCCESS
        and scan_id is None
        and not run_ids
        and not _all_not_applicable(records)
    ):
        raise EvidenceRequired()

    project = await session.get(Project, project_id)
    if project is None:
        raise ProjectMissing()
    if await stored_checks_size(session, records) > MAX_CHECKS_BYTES:
        raise ValueError(f"checks is at most {MAX_CHECKS_BYTES} bytes of JSON")
    bind_audit_team(project.group_id)
    # One savepoint around everything written: a refusal (or a lock error)
    # rolls the reservation and the demotion back with it, so a caller that
    # catches the exception and commits keeps nothing of a refused verdict.
    # The lock_timeout set inside goes with the savepoint on an error.
    async with session.begin_nested():
        return await _write_verdict(
            session,
            project=project,
            sha=sha,
            ref=ref,
            asked_refs=asked_refs,
            other_scan_ids=[one.scan_id for one in asked if one.scan_id is not None],
            status_name=status_name,
            records=records,
            overall=overall,
            target_state=target_state,
            scan_id=scan_id,
            run_ids=run_ids,
            sha_source=sha_source,
            exceptions=exceptions,
            created_by_user_id=created_by_user_id,
            created_by_api_key_id=created_by_api_key_id,
            delivery_connection_id=delivery_connection_id,
            delivery_app_credential_id=delivery_app_credential_id,
            delivery_pipeline_id=delivery_pipeline_id,
            delivery_description=delivery_description,
            audit_extras=audit_extras,
        )


async def _write_verdict(
    session: AsyncSession,
    *,
    project: Project,
    sha: str,
    ref: str | None,
    asked_refs: list[dict[str, Any]] | None,
    other_scan_ids: list[uuid.UUID],
    status_name: str,
    records: list[dict[str, Any]],
    overall: str,
    target_state: str,
    scan_id: uuid.UUID | None,
    run_ids: list[uuid.UUID],
    sha_source: str | None,
    exceptions: list[uuid.UUID],
    created_by_user_id: uuid.UUID | None,
    created_by_api_key_id: uuid.UUID | None,
    delivery_connection_id: uuid.UUID | None,
    delivery_app_credential_id: uuid.UUID | None,
    delivery_pipeline_id: int | None = None,
    delivery_description: str | None = None,
    audit_extras: dict[str, Any] | None = None,
) -> GateVerdict:
    project_id = project.id
    async with _lock_timeout(session):
        await _claim_status_name(session, project, status_name)
        previous = await _lock_head_row(session, project_id, sha, status_name)
        scan_id, kept_runs, scan_gone, gone_runs, pruned_runs = await _lock_evidence(
            session, project_id, scan_id, run_ids, other_scan_ids
        )
    if target_state == SUCCESS and (scan_gone or gone_runs or pruned_runs):
        raise EvidenceMissing(scan_gone, gone_runs, pruned_runs)
    if previous is not None:
        previous.is_head = False
        # The demotion reaches the partial unique index before the insert.
        await session.flush()
    verdict = GateVerdict(
        project_id=project_id,
        commit_sha=sha,
        ref=ref,
        asked_refs=asked_refs,
        status_name=status_name,
        is_head=True,
        checks=records,
        overall=overall,
        target_state=target_state,
        evidence_scan_id=scan_id,
        evidence_run_ids=kept_runs,
        sha_source=sha_source,
        exception_ids=exceptions,
        created_by_user_id=created_by_user_id,
        created_by_api_key_id=created_by_api_key_id,
        delivery_connection_id=delivery_connection_id,
        delivery_app_credential_id=delivery_app_credential_id,
        delivery_pipeline_id=delivery_pipeline_id,
        delivery_description=(
            delivery_description[:DELIVERY_DESCRIPTION_MAX_LENGTH]
            if delivery_description is not None
            else None
        ),
    )
    if audit_extras:
        # Facts the row's columns do not hold, such as why a verdict nobody
        # requested was written (unit 4-13).
        set_audit_extras(verdict, audit_extras)
    session.add(verdict)
    await session.flush()
    if audit_extras and not audit_listeners_installed():
        # A Celery worker has no audit listener: the creation of a verdict
        # is in the audit log all the same.
        session.add(
            AuditLog(
                action="create",
                target_table="gate_verdicts",
                target_id=str(verdict.id),
                actor_user_id=None,
                team_id=project.group_id,
                request_id=(get_audit_context().get("request_id") or None),
                diff={
                    **audit_extras,
                    "id": str(verdict.id),
                    "project_id": str(project_id),
                    "commit_sha": sha,
                    "status_name": status_name,
                    "target_state": target_state,
                    "overall": overall,
                },
            )
        )
        await session.flush()
    return verdict


async def mark_sending(session: AsyncSession, verdict: GateVerdict) -> datetime | None:
    """Before a post is sent: the verdict's state becomes ``unknown`` with
    the time, and the caller commits, so a process that stops mid-post
    leaves a row the next write or 4-13 posts again. The request may reach
    the host from then on, so ``delivery_maybe_sent_at`` becomes that time
    too (unit 4-13): a process that stops before :func:`record_delivery`
    leaves it set, and the settle check of the key waits for it. Returns
    the value it had, for :func:`record_delivery` to put back when the post
    gets an answer."""
    previous = verdict.delivery_maybe_sent_at
    now = await session.scalar(select(func.now()))
    verdict.delivery_state = "unknown"
    verdict.delivery_reason = None
    verdict.delivery_attempted_at = now
    verdict.delivery_maybe_sent_at = now
    await session.flush()
    return previous


#: What a verdict that is not posted itself takes from the one it replaces.
_CARRIED_DELIVERY = (
    "delivery_connection_id",
    "delivery_app_credential_id",
    "delivery_posted",
    "delivery_posted_at",
    "delivery_response_code",
    "delivery_attempts",
    "delivery_poster_user_id",
    "delivery_state",
    "delivery_reason",
    "delivery_attempted_at",
    "delivery_maybe_sent_at",
    "authorship_checked_at",
)


async def carry_delivery(
    session: AsyncSession, previous_id: uuid.UUID, verdict: GateVerdict
) -> None:
    """Give ``verdict`` the delivery of the verdict it replaced (unit 4-22a).

    For a new head whose state and description the host already shows: the
    status on the host is the previous one's post. A post that failed or is
    ``unknown`` stays so on the new head, and the repost sends it. Under the
    head lock of the write; the caller commits."""
    previous = await session.get(GateVerdict, previous_id, populate_existing=True)
    if previous is None:  # pragma: no cover - the head lock holds it
        return
    for name in _CARRIED_DELIVERY:
        setattr(verdict, name, getattr(previous, name))
    await session.flush()


async def carry_window(
    session: AsyncSession, previous_id: uuid.UUID, verdict: GateVerdict
) -> None:
    """Give ``verdict`` the repost window of the verdict it replaced (unit
    4-22a).

    For a new head that differs in counts and reasons only, not in state,
    text, ``overall`` or exceptions. A commit whose counts keep changing then
    closes, stops pinning its evidence and leaves the rematch
    ``GATE_VERDICT_REPOST_WINDOW_DAYS`` after the last other change, however
    many heads were written since. Under the head lock of the write; the
    caller commits."""
    previous = await session.get(GateVerdict, previous_id, populate_existing=True)
    if previous is None:  # pragma: no cover - the head lock holds it
        return
    verdict.window_started_at = previous.window_start
    await session.flush()


class _Keep:
    """Default of ``record_delivery(previous_maybe_sent_at=...)``."""


_KEEP = _Keep()


async def record_delivery(
    session: AsyncSession,
    verdict: GateVerdict,
    *,
    state: str,
    reason: str | None,
    posted: bool,
    attempted: bool,
    response_code: int | None,
    poster_user_id: str | None,
    maybe_sent: bool = False,
    previous_maybe_sent_at: datetime | None | _Keep = _KEEP,
) -> None:
    """Write the outcome of one post of ``verdict`` (unit 4-11).

    Called while the head lock taken for the verdict is still held, so the
    row records the post that reached the host for it and no later one.
    ``state`` is one of :data:`GATE_VERDICT_DELIVERY_STATES`; ``posted`` is
    whether the host accepted this request (a post can be accepted while
    its state stays ``unknown``: an earlier post may still land).
    ``delivery_posted_at`` is set only when it was accepted (CHECK
    ``ck_gate_verdicts_delivery_posted``), and ``delivery_poster_user_id``
    only then: it is the host account the status was posted as.
    ``maybe_sent`` says the request may have reached the host without an
    answer: ``delivery_maybe_sent_at`` becomes the attempt's time and stays
    through later posts of the row, so the settle check of the key sees it.
    Otherwise ``previous_maybe_sent_at`` (what :func:`mark_sending`
    returned) is put back: the answer came, so this attempt cannot land
    late. The caller commits."""
    if response_code is not None and not 100 <= response_code <= 599:
        raise ValueError("response_code must be an HTTP status")
    _one_of(state, GATE_VERDICT_DELIVERY_STATES, "state")
    if reason is not None:
        _one_of(reason, GATE_VERDICT_DELIVERY_REASONS, "reason")
    if state == "posted" and (not posted or reason is not None):
        raise ValueError("a posted state needs an accepted post and no reason")
    if maybe_sent and (state != "unknown" or verdict.delivery_attempted_at is None):
        raise ValueError("a request that may have been sent is unknown, after mark_sending")
    group_id = await session.scalar(
        select(Project.group_id).where(Project.id == verdict.project_id)
    )
    if group_id is not None:
        bind_audit_team(group_id)
    if attempted:
        verdict.delivery_attempts = (verdict.delivery_attempts or 0) + 1
    verdict.delivery_state = state
    verdict.delivery_reason = reason
    verdict.delivery_posted = posted
    verdict.delivery_posted_at = await session.scalar(select(func.now())) if posted else None
    verdict.delivery_response_code = response_code
    verdict.delivery_poster_user_id = poster_user_id[:64] if posted and poster_user_id else None
    if maybe_sent:
        verdict.delivery_maybe_sent_at = verdict.delivery_attempted_at
    elif not isinstance(previous_maybe_sent_at, _Keep):
        verdict.delivery_maybe_sent_at = previous_maybe_sent_at
    await session.flush()


async def record_project_deletion(session: AsyncSession, project: Project) -> int:
    """Before a project is deleted: one audit row with the number of its
    verdicts, which go with it on CASCADE (no row of their own is written).
    Returns the number; writes nothing when it is 0."""
    count = int(
        await session.scalar(
            select(func.count())
            .select_from(GateVerdict)
            .where(GateVerdict.project_id == project.id)
        )
        or 0
    )
    if count:
        session.add(
            AuditLog(
                action="delete",
                target_table="gate_verdicts",
                target_id=str(project.id),
                actor_user_id=None,
                team_id=project.group_id,
                request_id=PROJECT_DELETION_REQUEST_ID,
                # team_id goes NULL when the group goes in the same delete.
                diff={
                    "reason": "project_deleted",
                    "project_id": str(project.id),
                    "group_id": str(project.group_id),
                    "count": count,
                },
            )
        )
        await session.flush()
    return count


async def head_verdict(
    session: AsyncSession, project_id: uuid.UUID, commit_sha: str, status_name: str
) -> GateVerdict | None:
    """The verdict in force for the commit and status name, without locking."""
    sha = normalize_commit_sha(commit_sha)
    head: GateVerdict | None = await session.scalar(
        select(GateVerdict).where(
            GateVerdict.project_id == project_id,
            GateVerdict.commit_sha == sha,
            GateVerdict.status_name == status_name,
            GateVerdict.is_head.is_(True),
        )
    )
    return head


async def verdict_history(
    session: AsyncSession,
    project_id: uuid.UUID,
    *,
    commit_sha: str | None = None,
    status_name: str | None = None,
    limit: int = HISTORY_LIMIT,
) -> list[GateVerdict]:
    """A project's verdicts, newest first, head and demoted alike; optionally
    of one commit and one status name."""
    statement = select(GateVerdict).where(GateVerdict.project_id == project_id)
    if commit_sha is not None:
        statement = statement.where(GateVerdict.commit_sha == normalize_commit_sha(commit_sha))
    if status_name is not None:
        statement = statement.where(GateVerdict.status_name == status_name)
    statement = statement.order_by(GateVerdict.created_at.desc(), GateVerdict.id.desc()).limit(
        max(1, min(limit, HISTORY_MAX_LIMIT))
    )
    return list((await session.execute(statement)).scalars())


async def verdict_page(
    session: AsyncSession,
    project_id: uuid.UUID,
    *,
    commit_sha: str | None = None,
    heads_only: bool = False,
    limit: int,
    offset: int,
) -> tuple[list[GateVerdict], int]:
    """One page of a project's verdicts, newest first, and how many match."""
    conditions = [GateVerdict.project_id == project_id]
    if commit_sha is not None:
        conditions.append(GateVerdict.commit_sha == normalize_commit_sha(commit_sha))
    if heads_only:
        conditions.append(GateVerdict.is_head.is_(True))
    total = await session.scalar(select(func.count()).select_from(GateVerdict).where(*conditions))
    rows = await session.execute(
        select(GateVerdict)
        .where(*conditions)
        .order_by(GateVerdict.created_at.desc(), GateVerdict.id.desc())
        .limit(limit)
        .offset(offset)
    )
    return list(rows.scalars()), int(total or 0)


async def project_verdict(
    session: AsyncSession, project_id: uuid.UUID, verdict_id: uuid.UUID
) -> GateVerdict | None:
    """The verdict with that id, only if it is this project's."""
    verdict: GateVerdict | None = await session.scalar(
        select(GateVerdict).where(
            GateVerdict.id == verdict_id, GateVerdict.project_id == project_id
        )
    )
    return verdict


__all__ = [
    "HEAD_LOCK_CLASS",
    "SLOT_LOCK_CLASS",
    "PROJECT_DELETION_REQUEST_ID",
    "EvidenceForeign",
    "EvidenceMissing",
    "EvidenceRequired",
    "lacks_evidence",
    "ProjectMissing",
    "StatusNameTaken",
    "StatusNameUnavailable",
    "carry_delivery",
    "carry_window",
    "check_record",
    "checks_size",
    "stored_checks_size",
    "evidence_of",
    "head_key",
    "AskedEntry",
    "asked_entries",
    "asked_more",
    "asked_of",
    "head_verdict",
    "hold_head_lock",
    "lock_head",
    "mark_sending",
    "record_delivery",
    "project_verdict",
    "verdict_page",
    "release_session_locks",
    "try_hold_slot",
    "record_project_deletion",
    "record_verdict",
    "repository_key",
    "reservation_key",
    "reserved_status_name",
    "status_name_for",
    "status_name_of",
    "status_slug",
    "validate_status_name",
    "verdict_history",
]
