# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Project domain services — Phase 2 PR #7.

The router (`api/v1/projects.py`) is a thin shell: it only translates HTTP
into service calls and turns these domain exceptions into RFC 7807. All DB
I/O — including IDOR / RBAC enforcement — lives here.

Cross-team data isolation is the most important contract in this module:
  - `list_projects` always restricts the returned rows to the actor's team
    set unless the actor is a super_admin.
  - `get_project`, `update_project`, `archive_project` re-check team membership
    at read time. Even if the caller crafts a UUID belonging to another team,
    the service raises `ProjectForbidden` (mapped to 403 in the router).

Phase 3+ TODO: when organization-wide visibility is enabled in the API,
`list_projects` will also include projects with visibility='organization'
that share the actor's organization_id. For PR #7 only visibility='team' is
writable so the additional clause is intentionally absent.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime

import structlog
from sqlalchemy import func, or_, select
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql.elements import ColumnElement

from core.audit import bind_audit_team as _bind_audit_team
from core.crypto import SecretEncryptionError, encrypt_secret
from core.pii_mask import mask_git_url, url_userinfo_is_redacted
from core.security import CurrentUser
from core.sql_safety import escape_like, git_url_without_credentials
from core.url_guard import git_url_server
from models import Project
from schemas.scan import ProjectCreate, ProjectUpdate

log = structlog.get_logger("project.service")

#: The filter value that means "has not said how it ships". A sentinel rather
#: than an empty parameter, because an empty parameter already means "do not
#: filter", and the two questions are opposites: one asks for everything, the
#: other asks for the projects still to be filled in.
UNSET_DISTRIBUTION_MODEL = "unset"


# ---------------------------------------------------------------------------
# Domain exceptions
# ---------------------------------------------------------------------------


class ProjectError(Exception):
    """Base class for project-domain errors. Each carries an HTTP status."""

    status_code: int = 400
    title: str = "Project Error"
    #: The machine-readable ``reason`` of the problem response, if it has one.
    reason: str | None = None


class ProjectNotFound(ProjectError):
    status_code = 404
    title = "Project Not Found"


class ProjectSlugConflict(ProjectError):
    status_code = 409
    title = "Project Slug Conflict"


class ProjectForbidden(ProjectError):
    status_code = 403
    title = "Forbidden"


class ProjectArchiveNotAccepted(ProjectError):
    """``archived: true`` in an update, which only restores."""

    status_code = 422
    title = "Archive Not Accepted Here"


class ProjectGitCredentialRequired(ProjectError):
    """The address moves to another server and the request does not say what
    becomes of the stored git credential."""

    status_code = 422
    title = "Git Credential Required"
    reason = "git_credential_required"


class ProjectGitUrlMasked(ProjectError):
    """An address with ``***`` for its sign-in part that is not the stored one."""

    status_code = 422
    title = "Masked Repository Address"
    reason = "git_url_masked"


class ProjectBusy(ProjectError):
    """A restore could not get its locks in time: an upload is being judged,
    or the project's group is being moved or deleted. Nothing was changed."""

    status_code = 503
    title = "Project Busy"


class ProjectCredentialEncryptionError(ProjectError):
    """The git credential could not be encrypted (misconfigured encryption key).

    Maps to 503: this is an operational / deployment misconfiguration
    (``GITHUB_APP_ENCRYPTION_KEY`` unset in prod, or malformed), not a client
    error. The RFC 7807 detail is credential-free — it never echoes the plaintext.
    """

    status_code = 503
    title = "Credential Encryption Unavailable"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


from core.authz import (  # noqa: E402
    assert_team_access,
    can_access_group,
    super_admin_reaches,
    team_scope_filter,
)
from services.approval_core import is_lock_busy  # noqa: E402
from services.baseline_scan import main_line_ref  # noqa: E402
from services.finding_priority_store import request_recompute_after_commit  # noqa: E402
from services.group_role import assert_may_write_project  # noqa: E402
from services.priority_debt import project_inputs_changed  # noqa: E402
from services.source_match_switch import (  # noqa: E402
    follow_switch,
    lock_project,
    lock_registration,
)

# All cross-team guards in this module flow through `assert_team_access`
# so the `authz.cross_team_attempt` log shape is centralized.
#
# Phase 2 PR 2-C: the local `_can_access_team` reimplementation this module
# used to carry (mirroring `scan_service._can_access_team`) is gone; the
# create / archive gate (M-10) now calls `core.authz.can_access_group`
# directly, which is cascade-aware when `group_cascade_enabled()` is on and
# reduces to the same flat membership check when it is off.


async def _can_write_project(session: AsyncSession, actor: CurrentUser, project: Project) -> bool:
    """
    Mutating ops require role >= team_admin within the project's *own* team.

    Cross-team role escalation guard (CWE-863): we look up the actor's role
    in `actor.team_roles[project.team_id]`, not in `actor.role`. The latter
    is the highest role across all memberships and would let a user who is
    team_admin in team_a and developer in team_b mutate team_b projects.
    super_admin bypasses the team check wherever their reach covers the
    project's team (everywhere, off the public demo). The caller runs no
    access check before this one, so the reach is decided here.
    """
    if await super_admin_reaches(session, actor, project.team_id):
        return True
    role_in_team = actor.team_roles.get(project.team_id)
    return role_in_team == "group_admin"


# ---------------------------------------------------------------------------
# Create
# ---------------------------------------------------------------------------


async def create_project(
    session: AsyncSession,
    *,
    payload: ProjectCreate,
    actor: CurrentUser,
) -> Project:
    """
    Insert a new project owned by `payload.team_id`.

    - 403 unless the actor is a developer or above in the target team.
    - 409 if (team_id, slug) already exists — caught from the unique constraint.
    """
    await assert_team_access(
        session,
        actor,
        payload.team_id,
        log=log,
        resource="project",
        resource_id=str(payload.team_id),
        deny=lambda: ProjectForbidden(
            f"actor is not a member of team {payload.team_id}",
        ),
    )
    await assert_may_write_project(session, actor, payload.team_id, refuse=ProjectForbidden)

    _bind_audit_team(payload.team_id)

    # Capture inputs into locals so the except branch never has to read off
    # the ORM instance (which is expired after rollback on the async engine
    # and would trip MissingGreenlet on attribute access).
    target_slug = payload.slug

    project = Project(
        team_id=payload.team_id,
        name=payload.name,
        slug=payload.slug,
        description=payload.description,
        git_url=payload.git_url,
        default_branch=payload.default_branch,
        visibility=payload.visibility,
        declared_license=payload.declared_license,
        ai_usage_context=payload.ai_usage_context,
        business_unit=payload.business_unit,
        owner_contact=payload.owner_contact,
        distribution_model=payload.distribution_model,
        created_by_user_id=actor.id,
    )
    session.add(project)
    try:
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        # The unique constraint is uq_projects_team_slug. If a future
        # constraint is added we still want to surface a clean 409 — leave
        # the message generic.
        raise ProjectSlugConflict(
            f"a project with slug {target_slug!r} already exists in this team",
        ) from exc

    await session.refresh(project)
    log.info(
        "project_created",
        project_id=str(project.id),
        team_id=str(project.team_id),
        slug=project.slug,
    )
    return project


# ---------------------------------------------------------------------------
# List (paginated, team-scoped)
# ---------------------------------------------------------------------------


async def list_projects(
    session: AsyncSession,
    *,
    actor: CurrentUser,
    team_id: uuid.UUID | None = None,
    include_archived: bool = False,
    q: str | None = None,
    business_unit: str | None = None,
    distribution_model: str | None = None,
    gate: str | None = None,
    kev_due: bool = False,
    stale: bool = False,
    page: int = 1,
    size: int = 20,
    now: datetime | None = None,
) -> tuple[list[Project], int]:
    """
    Return (rows, total) for the projects visible to `actor`.

    - super_admin sees every team unless `team_id` is supplied.
    - everyone else is hard-clamped to `actor.team_ids`. If `team_id` is
      supplied it must be in `actor.team_ids`, otherwise 403.
    - Phase 3+ TODO: include organization-wide projects sharing the actor's
      organization. Not enabled in PR #7.
    - ``gate="blocked"``, ``kev_due`` and ``stale`` keep only the projects in
      the matching action-queue bucket, decided by the queue's own functions
      (``action_queue_service.filter_queue_projects``) over the rows the
      filters above already scoped, and before paging, so ``total`` is the
      number the dashboard shows. ``now`` pins the clock for tests.
    """
    page = max(page, 1)
    size = max(min(size, 100), 1)

    # On the public read-only demo the super-admin bypass does not apply
    # here: the scoped branches below go through can_access_group /
    # team_scope_filter, which bound a super admin to the demo organisation.
    is_super = await super_admin_reaches(session, actor, None)

    conds: list[ColumnElement[bool]] = []

    # Build the WHERE clause for team scoping.
    #
    # Phase 2 PR 2-C: an explicit `team_id` filter is checked through
    # `can_access_group` (cascade-aware: a caller reaching a descendant
    # group only via inherited membership may now pass here when the flag is
    # on) but still filters the result set to EXACTLY that one team, matching
    # the pre-PR-2-C behaviour of "which team's projects", not "which teams
    # can I see". The no-`team_id` fan-out branch goes through
    # `team_scope_filter`, the mandated choke-point for exactly this shape of
    # query (see that function's docstring) instead of hand-rolling
    # `Project.team_id.in_(actor.team_ids)` locally.
    if team_id is not None:
        if not is_super and not await can_access_group(session, actor, team_id):
            raise ProjectForbidden(
                f"actor is not a member of team {team_id}",
            )
        conds.append(Project.team_id == team_id)
    elif not is_super:
        if not actor.team_ids and not actor.is_superuser:
            return [], 0
        conds.append(team_scope_filter(actor))

    if not include_archived:
        conds.append(Project.archived_at.is_(None))

    # N16 portfolio filters. Applied only when asked for: a filter that
    # narrowed by default would drop every project that has not set the
    # attribute, which is most of them on the day this ships, and the list
    # would look like projects had gone missing rather than like a filter was
    # on. An empty string is treated as "not asked for" for the same reason.
    if business_unit and business_unit.strip():
        predicate = Project.business_unit == business_unit.strip()
        conds.append(predicate)

    if distribution_model and distribution_model.strip():
        wanted = distribution_model.strip()
        if wanted == UNSET_DISTRIBUTION_MODEL:
            # The one filter that has to name NULL explicitly. "Which projects
            # have not said how they ship" is the question an operator asks
            # when they are trying to finish the exercise, and equality never
            # matches NULL.
            predicate = Project.distribution_model.is_(None)
        else:
            predicate = Project.distribution_model == wanted
        conds.append(predicate)

    if q and q.strip():
        # Substring match across the three identifiers a user actually types
        # to find a project: display name, slug, and clone URL. git_url is
        # here because the list page's search box has always advertised it
        # ("search by name or git URL") while the server only matched name and
        # slug — the client-side filter was carrying it, which meant the axis
        # silently disappeared once the list outgrew one page (S1-3).
        #
        # Wildcards in the user's input are escaped so a literal '%' matches a
        # percent sign instead of collapsing the ILIKE into "match everything"
        # (S1-2). ix_projects_name_trgm serves the leading wildcard on name;
        # slug and git_url ride the team-scoped row set.
        like = f"%{escape_like(q.strip())}%"
        predicate = or_(
            Project.name.ilike(like, escape="\\"),
            Project.slug.ilike(like, escape="\\"),
            git_url_without_credentials(Project.git_url).ilike(like, escape="\\"),
        )
        conds.append(predicate)

    if gate == "blocked" or kev_due or stale:
        from services.action_queue_service import filter_queue_projects
        from services.dashboard_service import _among

        # The queue buckets are not columns: the gate verdict is computed from
        # the project's current scan under the policies in force. So the
        # scoped ids are resolved first and narrowed by the same functions
        # the dashboard counts with, then fed back as one more predicate, and
        # paging and the total below run over the narrowed set.
        scoped = list((await session.execute(select(Project.id).where(*conds))).scalars())
        kept = await filter_queue_projects(
            session,
            project_ids=scoped,
            gate_blocked=gate == "blocked",
            kev_due=kev_due,
            stale=stale,
            now=now,
        )
        if not kept:
            return [], 0
        conds.append(_among(Project.id, kept))

    base = select(Project).where(*conds)
    count_base = select(func.count()).select_from(Project).where(*conds)
    total_result = await session.execute(count_base)
    total = int(total_result.scalar_one())

    rows_stmt = (
        base.order_by(Project.updated_at.desc(), Project.id.desc())
        .limit(size)
        .offset((page - 1) * size)
    )
    rows_result = await session.execute(rows_stmt)
    rows = list(rows_result.scalars().all())
    return rows, total


# ---------------------------------------------------------------------------
# Get / Update / Archive
# ---------------------------------------------------------------------------


async def _load_project(session: AsyncSession, project_id: uuid.UUID) -> Project:
    result = await session.execute(select(Project).where(Project.id == project_id))
    project = result.scalar_one_or_none()
    if project is None:
        raise ProjectNotFound(f"project {project_id} not found")
    return project


async def _lock_project(session: AsyncSession, project_id: uuid.UUID) -> Project:
    """The project as it is now, held until the transaction ends."""
    locked = await session.execute(
        select(Project)
        .where(Project.id == project_id)
        .with_for_update(key_share=True)
        .execution_options(populate_existing=True)
    )
    project = locked.scalar_one_or_none()
    if project is None:
        raise ProjectNotFound(f"project {project_id} not found")
    return project


async def get_project(
    session: AsyncSession,
    *,
    project_id: uuid.UUID,
    actor: CurrentUser,
) -> Project:
    """Return the project, or raise ProjectForbidden / ProjectNotFound."""
    project = await _load_project(session, project_id)
    # IDOR guard: returning 404 vs 403 leaks existence — we deliberately
    # raise 403 because team membership is itself a privileged signal in
    # this product (collaborators know who is on which team). 404-on-
    # forbidden would be safer if existence were secret; it is not here.
    await assert_team_access(
        session,
        actor,
        project.team_id,
        log=log,
        resource="project",
        resource_id=str(project_id),
        deny=lambda: ProjectForbidden(
            f"actor is not a member of team {project.team_id}",
        ),
    )
    return project


@dataclass(frozen=True)
class RestoreSteps:
    """What a restore does beyond clearing ``archived_at``. Given by
    :mod:`services.project_restore`, not imported here: the build gate imports
    this module, and nothing on its path may reach the exceptions."""

    #: Takes the project's judgment locks, before every other lock.
    lock_judgments: Callable[[AsyncSession, uuid.UUID], Awaitable[None]]
    #: Locks the rows the restore changes and reads the project again.
    lock_rows: Callable[[AsyncSession, Project], Awaitable[None]]
    #: After ``archived_at`` is cleared, before the commit.
    after: Callable[[AsyncSession, uuid.UUID, CurrentUser], Awaitable[None]]


async def main_line_changed(session: AsyncSession, project_id: uuid.UUID) -> None:
    """Another branch's scans give the stored priorities their facts now. Called
    after the project's default branch was changed, before the commit."""
    await session.flush()
    await session.run_sync(lambda sync: project_inputs_changed(sync, [project_id]))
    request_recompute_after_commit(
        session.sync_session, project_ids=[project_id], cause="default_branch"
    )


#: How long a change of the default branch waits for each lock.
LOCK_TIMEOUT_SECONDS = 10


async def _busy_or_reraise(session: AsyncSession, exc: DBAPIError) -> ProjectBusy:
    """Roll back, and answer a lock that did not come in time as busy."""
    await session.rollback()
    if not is_lock_busy(exc):
        raise exc
    return ProjectBusy("another change of the project is in progress; try again shortly")


async def _lock_for_update(
    session: AsyncSession,
    project: Project,
    actor: CurrentUser,
    *,
    restore: bool,
    restore_steps: RestoreSteps | None,
    moves_branch: bool,
) -> Project:
    """Take every lock of a restore, a change of the default branch or both, and
    return the project as it is under them.

    The order is the one of a scan that is finishing: the judgment locks, source
    matching's, then rows. The wait can be long, so the actor's right to write
    and the group the change is recorded under are read again after it.
    """
    # Imported here: the build gate imports this module, and that one leads to
    # the finding exceptions.
    from services.change_request_service import principal_of

    project_id = project.id
    if restore:
        if restore_steps is None:
            raise RuntimeError("a restore goes through services.project_restore")
        await restore_steps.lock_judgments(session, project_id)
    try:
        if moves_branch:
            # Whether the project is matched can depend on the branch.
            wait = f"{LOCK_TIMEOUT_SECONDS * 1000}ms"
            await session.execute(select(func.set_config("lock_timeout", wait, True)))
            await session.execute(lock_registration(exclusive=False))
            await session.execute(lock_project(project_id, exclusive=True))
        if restore_steps is not None:
            # Under the group it is in now: it may have moved during the wait.
            session.expire(project)
            project = await _load_project(session, project_id)
            await restore_steps.lock_rows(session, project)
        else:
            project = await _lock_project(session, project_id)
    except DBAPIError as exc:
        raise await _busy_or_reraise(session, exc) from exc
    now = await principal_of(session, actor.id)
    if now is None or not await _can_write_project(session, now, project):
        await session.rollback()
        raise ProjectForbidden("requires role >= team_admin within the project's team")
    _bind_audit_team(project.team_id)
    return project


async def update_project(
    session: AsyncSession,
    *,
    project_id: uuid.UUID,
    payload: ProjectUpdate,
    actor: CurrentUser,
    restore_steps: RestoreSteps | None = None,
) -> Project:
    """Patch updatable fields. Requires role >= team_admin in the target team.

    ``archived=False`` restores an archived project and does nothing to an
    active one: sent alone, it writes nothing, not even an audit row. Callers
    that may restore go through :func:`services.project_restore.update_project`.
    """
    project = await _load_project(session, project_id)
    if not await _can_write_project(session, actor, project):
        raise ProjectForbidden("requires role >= team_admin within the project's team")

    _bind_audit_team(project.team_id)

    # Pydantic v2: exclude_unset means we only touch fields the caller sent.
    # That matters for `description`/`git_url`/`default_branch` whose `None`
    # is a legitimate "clear this field" value — distinguishing "unset" from
    # "explicit null" is what gives us PATCH semantics.
    updates = payload.model_dump(exclude_unset=True)

    archived = updates.pop("archived", None)
    if archived:
        raise ProjectArchiveNotAccepted(
            "archived accepts only false, which restores the project;"
            " archive it with DELETE /v1/projects/{project_id}"
        )
    # The settings form sends the branch with every save. One that is stored
    # already is not written, so nothing below has to wait for it.
    if "default_branch" in updates and updates["default_branch"] == project.default_branch:
        del updates["default_branch"]
    restore = archived is False and project.archived_at is not None
    if restore or "default_branch" in updates:
        project = await _lock_for_update(
            session,
            project,
            actor,
            restore_steps=restore_steps if restore else None,
            restore=restore,
            moves_branch="default_branch" in updates,
        )
    restore = restore and project.archived_at is not None
    if not restore and not updates and "archived" in payload.model_fields_set:
        return project

    # The address and the credential are judged together, so neither may change
    # between the check below and the commit.
    if updates.keys() & {"git_url", "git_credential", "clear_git_credential"}:
        project = await _lock_project(session, project_id)

    # C-2 round-trip guard — a git_url read back from the API has its userinfo
    # redacted to ``https://***@host/...``. The settings form prefills git_url
    # from that masked read, so an unchanged save re-submits the mask. Persisting
    # it would overwrite the real inline credential with ``***@`` and break future
    # clones. Drop the field so the stored value is preserved; a genuine edit
    # supplies a fresh URL (no ``***`` userinfo) and flows through normally.
    incoming_git_url = updates.get("git_url")
    if isinstance(incoming_git_url, str) and url_userinfo_is_redacted(incoming_git_url):
        if incoming_git_url != mask_git_url(project.git_url):
            raise ProjectGitUrlMasked(
                "git_url holds *** in place of a user name or password and is not the"
                " stored address; send the whole address"
            )
        updates.pop("git_url")
        log.info("project_update_ignored_redacted_git_url", project_id=str(project.id))

    # Feature #18 Part B — the git credential is handled SEPARATELY from the
    # generic setattr loop because (a) the inbound `git_credential` /
    # `clear_git_credential` are NOT ORM columns (the column is
    # `git_credential_encrypted`), and (b) the plaintext must be encrypted before
    # it touches the row and must NEVER be logged. We pop both keys out of
    # `updates` so the generic loop below never sees them.
    raw_credential = updates.pop("git_credential", None)
    clear_credential = updates.pop("clear_git_credential", False)

    sets_credential = isinstance(raw_credential, str) and raw_credential.strip() != ""
    # A stored credential belongs to the server it was stored for.
    if (
        "git_url" in updates
        and project.git_credential_encrypted is not None
        and not sets_credential
        and not clear_credential
        and git_url_server(updates["git_url"]) != git_url_server(project.git_url)
    ):
        raise ProjectGitCredentialRequired(
            "git_url names another server than the one the stored git credential is for;"
            " send git_credential for the new server, or clear_git_credential=true"
        )

    # `audit_fields` is the credential-free list we log + record (we log the
    # *fact* a credential changed, never the value).
    audit_fields = list(updates.keys())
    credential_changed = False
    main_line_before = main_line_ref(project.default_branch)

    for field, value in updates.items():
        setattr(project, field, value)

    # Credential set/rotate takes precedence is impossible here — the schema's
    # model_validator already rejected "set AND clear" in one request, so at most
    # one of these branches runs.
    if isinstance(raw_credential, str) and raw_credential.strip() != "":
        # Encrypt the plaintext BEFORE assigning to the row. encrypt_secret never
        # logs the plaintext; we never log `raw_credential` here either. On a
        # misconfigured key we surface a clean 503 with NO plaintext in the message.
        try:
            project.git_credential_encrypted = encrypt_secret(raw_credential)
        except SecretEncryptionError as exc:
            # The exception message from core.crypto is credential-free (it talks
            # about the KEY, never the plaintext) — but we deliberately do NOT
            # interpolate the secret regardless. Log without any credential bytes.
            log.error(
                "project_credential_encrypt_failed",
                project_id=str(project.id),
                error=str(exc),
            )
            raise ProjectCredentialEncryptionError(
                "the git credential could not be encrypted; the deployment's "
                "credential encryption key is unset or misconfigured",
            ) from exc
        credential_changed = True
        audit_fields.append("git_credential")
    elif clear_credential:
        project.git_credential_encrypted = None
        credential_changed = True
        audit_fields.append("git_credential")

    project.updated_at = datetime.now(tz=UTC)
    if restore:
        project.archived_at = None
        audit_fields.append("archived_at")

    try:
        if restore and restore_steps is not None:
            await session.flush()
            await restore_steps.after(session, project_id, actor)
        if main_line_ref(project.default_branch) != main_line_before:
            await main_line_changed(session, project_id)
        if "default_branch" in updates:
            await session.flush()
            for statement in follow_switch(project_id):
                await session.execute(statement)
        await session.commit()
    except IntegrityError as exc:
        # Currently no updatable field is unique-constrained, but `name` could
        # become so in a future revision. Translate any constraint violation
        # to 409 so callers get a stable error envelope.
        await session.rollback()
        raise ProjectSlugConflict("project update violated a uniqueness constraint") from exc
    except DBAPIError as exc:
        raise await _busy_or_reraise(session, exc) from exc

    await session.refresh(project)
    # NEVER log the plaintext or the ciphertext — only that a credential changed.
    # `fields` carries the non-secret field names; `credential_changed` is a bool.
    log.info(
        "project_updated",
        project_id=str(project.id),
        restored=restore,
        fields=audit_fields,
        credential_changed=credential_changed,
    )
    return project


async def archive_project(
    session: AsyncSession,
    *,
    project_id: uuid.UUID,
    actor: CurrentUser,
) -> Project:
    """Soft-delete: stamps archived_at. Idempotent on already-archived rows.

    M-10: archiving is a *developer*-level action, mirroring create — the
    user guide states "developer and above can create and archive projects".
    The role is the one held in the project's own team, checked after the
    reach check and before any state; it is NOT the ``team_admin`` write gate
    that update/settings use.
    """
    project = await _load_project(session, project_id)
    if not await can_access_group(session, actor, project.team_id):
        raise ProjectForbidden("requires membership of the project's team")
    await assert_may_write_project(session, actor, project.team_id, refuse=ProjectForbidden)

    _bind_audit_team(project.team_id)

    if project.archived_at is None:
        project.archived_at = datetime.now(tz=UTC)
        project.updated_at = project.archived_at
        await session.commit()
        await session.refresh(project)
        log.info("project_archived", project_id=str(project.id))
    return project


__all__ = [
    "ProjectArchiveNotAccepted",
    "ProjectGitCredentialRequired",
    "ProjectGitUrlMasked",
    "ProjectBusy",
    "ProjectCredentialEncryptionError",
    "ProjectError",
    "ProjectForbidden",
    "ProjectNotFound",
    "ProjectSlugConflict",
    "RestoreSteps",
    "archive_project",
    "create_project",
    "get_project",
    "list_projects",
    "update_project",
]
