# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Stored gate verdicts (stage 4, unit 4-10): write a head, read it, list
the history. Async SQLAlchemy, for the API (unit 4-11) and re-evaluation
(unit 4-13). No route uses this yet.

Writing a verdict replaces the head of ``(project_id, commit_sha,
status_name)`` in one transaction:

1. a transaction-level advisory lock on that key, so two writers of the same
   commit and status name take turns even when no head exists yet (a row
   lock has nothing to lock then, and the second insert would fail on the
   partial unique index instead of waiting);
2. ``SELECT ... FOR UPDATE`` of the current head, which 4-11 and 4-13 re-read
   before posting so a slower writer cannot post an older answer last;
3. the previous head is demoted and the new row inserted, both through the
   ORM so the audit listener records them under the project's group
   (``bind_audit_team``).

The caller owns the commit. A verdict whose evidence is gone is never
written as ``success``: :class:`EvidenceMissing` is raised and the head keeps
its last state (closed).
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterable, Sequence
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from core.audit import bind_audit_team
from models import Project, Scan, SecurityCheckRun
from models.gate_verdict import (
    GATE_VERDICT_OVERALL_VALUES,
    GATE_VERDICT_SHA_SOURCES,
    GATE_VERDICT_TARGET_STATES,
    STATUS_NAME_MAX_LENGTH,
    STATUS_NAME_PATTERN,
    STATUS_NAME_PREFIX,
    GateVerdict,
)
from services.gate_checks import CheckResult, SeverityCounts, normalize_commit_sha

#: ``pg_advisory_xact_lock`` class of the head lock ("GVDT"); distinct from
#: the security check judgment lock class.
HEAD_LOCK_CLASS = 0x47564454
_HEAD_LOCK_SQL = text("SELECT pg_advisory_xact_lock(:class_id, hashtext(:key))")
#: How long a writer waits for the head lock before failing (seconds).
HEAD_LOCK_TIMEOUT_SECONDS = 10
#: Length of the project id suffix added on a status name collision.
SUFFIX_LENGTH = 8
#: Status in which a verdict needs its evidence to exist.
SUCCESS = "success"
#: Default and largest page of :func:`verdict_history`.
HISTORY_LIMIT = 50
HISTORY_MAX_LIMIT = 500

_STATUS_NAME = re.compile(STATUS_NAME_PATTERN)
_NOT_SLUG = re.compile(r"[^a-z0-9._-]+")
_EDGE = re.compile(r"^[._-]+|[._-]+$")
_SCP_URL = re.compile(r"^(?:[^@/\s]+@)?(?P<host>[^:/\s]+):(?P<path>[^/].*)$")


class EvidenceMissing(Exception):
    """A ``success`` verdict named a scan or run that no longer exists."""

    def __init__(self, missing_scan: bool, missing_run_ids: Sequence[uuid.UUID]) -> None:
        super().__init__("the evidence of a success verdict is gone")
        self.missing_scan = missing_scan
        self.missing_run_ids = tuple(missing_run_ids)


class ProjectMissing(Exception):
    """The project a verdict is for does not exist."""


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


def status_name_of(slug: str, project_id: uuid.UUID | None = None) -> str:
    """``bomlens-portal/<slug>``, with ``-<first 8 hex of the project id>``
    when ``project_id`` is given; at most 255 characters."""
    suffix = f"-{project_id.hex[:SUFFIX_LENGTH]}" if project_id is not None else ""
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


async def status_name_for(session: AsyncSession, project: Project) -> str:
    """The status name the project posts under (D4-9).

    A project that already has a verdict keeps the name of its newest one,
    so a name the host requires never changes under it. Otherwise it is
    ``bomlens-portal/<slug>``, unless a project of the same repository was
    created earlier with the same slug or already posts under that name: then
    the short id suffix is added.
    """
    used = await session.scalar(
        select(GateVerdict.status_name)
        .where(GateVerdict.project_id == project.id)
        .order_by(GateVerdict.created_at.desc(), GateVerdict.id.desc())
        .limit(1)
    )
    if used is not None:
        return used
    plain = status_name_of(project.slug)
    key = repository_key(project.git_url)
    if key is None:
        return plain
    # Narrowed in SQL by the repository path, compared exactly below.
    path = key.split("/", 1)[1]
    others = (
        await session.execute(
            select(Project.id, Project.slug, Project.git_url, Project.created_at).where(
                Project.id != project.id,
                func.lower(Project.git_url).contains(path, autoescape=True),
            )
        )
    ).all()
    same_repo = [row for row in others if repository_key(row.git_url) == key]
    earlier = any(
        status_name_of(row.slug) == plain
        and (row.created_at, row.id) < (project.created_at, project.id)
        for row in same_repo
    )
    taken = bool(same_repo) and (
        await session.scalar(
            select(func.count())
            .select_from(GateVerdict)
            .where(
                GateVerdict.project_id.in_([row.id for row in same_repo]),
                GateVerdict.status_name == plain,
            )
        )
    )
    return status_name_of(project.slug, project.id) if earlier or taken else plain


def validate_status_name(status_name: str) -> str:
    if len(status_name) > STATUS_NAME_MAX_LENGTH or not _STATUS_NAME.match(status_name):
        raise ValueError("status_name must be bomlens-portal/<ascii slug>, at most 255 characters")
    return status_name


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
    reason_codes = [check.reason] if check.reason is not None else []
    if check.evidence_truncated and "evidence_truncated" not in reason_codes:
        reason_codes.append("evidence_truncated")
    reason_codes.extend(check.blocked_by)
    return {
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
        "reason_codes": reason_codes,
    }


def evidence_of(checks: Iterable[CheckResult]) -> tuple[uuid.UUID | None, list[uuid.UUID]]:
    """The scan and the runs a set of results stands on."""
    scan_id: uuid.UUID | None = None
    run_ids: list[uuid.UUID] = []
    for check in checks:
        scan_id = scan_id or check.scan_id
        run_ids.extend(r for r in check.run_ids if r not in run_ids)
    return scan_id, run_ids


# ---------------------------------------------------------------------------
# Write and read
# ---------------------------------------------------------------------------


def _one_of(value: str, allowed: tuple[str, ...], field: str) -> str:
    if value not in allowed:
        raise ValueError(f"{field} must be one of {', '.join(allowed)}")
    return value


async def _missing_evidence(
    session: AsyncSession, scan_id: uuid.UUID | None, run_ids: Sequence[uuid.UUID]
) -> tuple[bool, list[uuid.UUID]]:
    missing_scan = False
    if scan_id is not None:
        missing_scan = await session.scalar(select(Scan.id).where(Scan.id == scan_id)) is None
    found: set[uuid.UUID] = set()
    if run_ids:
        found = set(
            (
                await session.execute(
                    select(SecurityCheckRun.id).where(SecurityCheckRun.id.in_(list(run_ids)))
                )
            ).scalars()
        )
    return missing_scan, [r for r in run_ids if r not in found]


async def lock_head(
    session: AsyncSession, project_id: uuid.UUID, commit_sha: str, status_name: str
) -> GateVerdict | None:
    """Take the head lock of the key and return its head ``FOR UPDATE``.

    Held until the transaction ends. 4-11 and 4-13 call this to re-read the
    head before posting.
    """
    await session.execute(
        select(func.set_config("lock_timeout", f"{HEAD_LOCK_TIMEOUT_SECONDS * 1000}ms", True))
    )
    await session.execute(
        _HEAD_LOCK_SQL,
        {"class_id": HEAD_LOCK_CLASS, "key": f"{project_id}:{commit_sha}:{status_name}"},
    )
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


async def record_verdict(
    session: AsyncSession,
    *,
    project_id: uuid.UUID,
    commit_sha: str,
    status_name: str,
    checks: Sequence[dict[str, Any]],
    overall: str,
    target_state: str,
    evidence_scan_id: uuid.UUID | None = None,
    evidence_run_ids: Sequence[uuid.UUID] = (),
    sha_source: str | None = None,
    exception_ids: Sequence[uuid.UUID] = (),
    created_by_user_id: uuid.UUID | None = None,
    created_by_api_key_id: uuid.UUID | None = None,
    delivery_connection_id: uuid.UUID | None = None,
    delivery_app_credential_id: uuid.UUID | None = None,
) -> GateVerdict:
    """Insert a verdict as the new head and demote the previous one.

    Raises ``ValueError`` for a malformed commit, status name or vocabulary
    value, :class:`ProjectMissing`, and :class:`EvidenceMissing` for a
    ``success`` whose scan or runs are gone (nothing is written then). The
    caller commits.
    """
    sha = normalize_commit_sha(commit_sha)
    assert sha is not None
    validate_status_name(status_name)
    _one_of(overall, GATE_VERDICT_OVERALL_VALUES, "overall")
    _one_of(target_state, GATE_VERDICT_TARGET_STATES, "target_state")
    if sha_source is not None:
        _one_of(sha_source, GATE_VERDICT_SHA_SOURCES, "sha_source")
    if created_by_user_id is not None and created_by_api_key_id is not None:
        raise ValueError("a verdict is created by a user or an API key, not both")
    if delivery_connection_id is not None and delivery_app_credential_id is not None:
        raise ValueError("a verdict is delivered through a connection or a credential, not both")
    team_id = await session.scalar(select(Project.group_id).where(Project.id == project_id))
    if team_id is None:
        raise ProjectMissing()
    bind_audit_team(team_id)

    previous = await lock_head(session, project_id, sha, status_name)
    run_ids = list(dict.fromkeys(evidence_run_ids))
    if target_state == SUCCESS:
        missing_scan, missing_runs = await _missing_evidence(session, evidence_scan_id, run_ids)
        if missing_scan or missing_runs:
            raise EvidenceMissing(missing_scan, missing_runs)
    if previous is not None:
        previous.is_head = False
        # The demotion reaches the partial unique index before the insert.
        await session.flush()
    verdict = GateVerdict(
        project_id=project_id,
        commit_sha=sha,
        status_name=status_name,
        is_head=True,
        checks=list(checks),
        overall=overall,
        target_state=target_state,
        evidence_scan_id=evidence_scan_id,
        evidence_run_ids=run_ids,
        sha_source=sha_source,
        exception_ids=list(dict.fromkeys(exception_ids)),
        created_by_user_id=created_by_user_id,
        created_by_api_key_id=created_by_api_key_id,
        delivery_connection_id=delivery_connection_id,
        delivery_app_credential_id=delivery_app_credential_id,
    )
    session.add(verdict)
    await session.flush()
    return verdict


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


__all__ = [
    "HEAD_LOCK_CLASS",
    "EvidenceMissing",
    "ProjectMissing",
    "check_record",
    "evidence_of",
    "head_verdict",
    "lock_head",
    "record_verdict",
    "repository_key",
    "status_name_for",
    "status_name_of",
    "status_slug",
    "validate_status_name",
    "verdict_history",
]
