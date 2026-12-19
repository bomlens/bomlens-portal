# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Code host connections: storage, token checks and per-project resolution (4-07).

Who manages them
----------------
Only a super_admin creates, changes, rotates or deletes a token connection
(``api.v1.admin.vcs_connections``). A broad host token attached by a group
admin would let that admin write to every repository the token reaches (plan
risk G5-1); binding a connection to groups is the super_admin's decision.

What a connection serves
------------------------
A project uses a connection only when all of these hold:

- ``VCS_CONNECTIONS_ENABLED`` is on;
- the connection is bound to the project's group, or with the group cascade
  on to the nearest ancestor that has a binding;
- the host of the project's ``git_url`` is the connection's host
  (:func:`integrations.vcs.repo.repo_full_name_from_git_url`), which also
  derives the repository. A repository name is never taken from input.

A group is bound to at most one connection per ``base_url``, so the nearest
binding is never ambiguous. Writes take one transaction-scoped advisory lock,
so two super_admins cannot bind the same group twice.

Secrets
-------
The token is encrypted with ``core.crypto`` before it is stored, decrypted
only in :func:`resolve_status_publisher` for one adapter, never returned by
any view, never logged and never in an exception message. Errors from the
host are reported by status code only. The audit listener masks
``token_encrypted`` (``core.audit._SENSITIVE_COLUMNS``).

App installations (D4-7, plan revision 1)
-----------------------------------------
An app credential may post commit statuses only after a super_admin turns
``post_commit_statuses`` on. A new registration starts off, and a change of
key, app or revocation turns it off (``models.github_app``). The repository
comes from the project's ``git_url`` and must be the installation's.
"""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlsplit

import httpx
import structlog
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import app_env, github_api_url, vcs_connections_enabled
from core.crypto import (
    SecretDecryptionError,
    SecretEncryptionError,
    decrypt_secret,
    encrypt_secret,
)
from core.url_guard import CodeHostValidationError, screen_code_host
from integrations.vcs import VcsCredential, VcsError, adapter_for
from integrations.vcs.repo import (
    HostMismatch,
    RepoAddressError,
    derive_api_base,
    normalize_base_url,
    repo_full_name_from_git_url,
)
from models import (
    VCS_HOST_KINDS,
    GitHubAppCredential,
    GitHubAppInstallation,
    Project,
    VcsConnection,
    VcsConnectionGroup,
)
from models.auth import Group
from services.group_inheritance import ancestors

log = structlog.get_logger("services.vcs_connection")

#: One lock for every connection write. Connection writes are rare and done
#: by a super_admin; one lock keeps the name and binding checks honest
#: without reasoning about lock order across base URLs.
_WRITE_LOCK_KEY = 4_07_0001

_NAME_MAX = 255


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class VcsConnectionError(Exception):
    status_code: int = 422
    title: str = "Invalid Code Host Connection"


class VcsConnectionNotFound(VcsConnectionError):
    status_code = 404
    title = "Code Host Connection Not Found"


class VcsConnectionConflict(VcsConnectionError):
    status_code = 409
    title = "Code Host Connection Conflict"


class VcsTokenRejected(VcsConnectionError):
    """The host did not accept the token, or could not be reached to ask."""

    status_code = 422
    title = "Code Host Token Not Verified"


class AppCredentialNotFound(VcsConnectionError):
    status_code = 404
    title = "GitHub App Credential Not Found"


# ---------------------------------------------------------------------------
# Views
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class VcsConnectionView:
    """A connection as an operator sees it. Never carries the token."""

    id: uuid.UUID
    host_kind: str
    name: str
    base_url: str
    api_base_url: str
    token_user_id: str
    token_username: str | None
    token_rotated_at: datetime
    group_ids: tuple[uuid.UUID, ...]
    created_by_user_id: uuid.UUID | None
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True)
class ResolvedPublisher:
    """What a status post for one project would use.

    ``credential`` carries the plaintext token for the one adapter the caller
    builds; nothing here persists it.
    """

    credential: VcsCredential
    repo_full_name: str
    project_id: uuid.UUID


async def _view(session: AsyncSession, row: VcsConnection) -> VcsConnectionView:
    group_ids = (
        (
            await session.execute(
                select(VcsConnectionGroup.group_id)
                .where(VcsConnectionGroup.connection_id == row.id)
                .order_by(VcsConnectionGroup.group_id)
            )
        )
        .scalars()
        .all()
    )
    return VcsConnectionView(
        id=row.id,
        host_kind=row.host_kind,
        name=row.name,
        base_url=row.base_url,
        api_base_url=row.api_base_url,
        token_user_id=row.token_user_id,
        token_username=row.token_username,
        token_rotated_at=row.token_rotated_at,
        group_ids=tuple(group_ids),
        created_by_user_id=row.created_by_user_id,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


# ---------------------------------------------------------------------------
# Input checks
# ---------------------------------------------------------------------------


def _clean_name(name: str) -> str:
    cleaned = (name or "").strip()
    if not cleaned or len(cleaned) > _NAME_MAX:
        raise VcsConnectionError(f"name must be 1 to {_NAME_MAX} characters")
    return cleaned


def _addresses(host_kind: str, base_url: str) -> tuple[str, str]:
    if host_kind not in VCS_HOST_KINDS:
        raise VcsConnectionError(f"host_kind must be one of {list(VCS_HOST_KINDS)}")
    try:
        normalized = normalize_base_url(base_url, allow_http=app_env() != "prod")
        api_base = derive_api_base(host_kind, normalized)
    except RepoAddressError as exc:
        raise VcsConnectionError(str(exc)) from exc
    return normalized, api_base


async def _screen(api_base_url: str) -> None:
    host = urlsplit(api_base_url).hostname or ""
    try:
        # getaddrinfo blocks; off the event loop.
        await asyncio.to_thread(screen_code_host, host)
    except CodeHostValidationError as exc:
        raise VcsConnectionError(str(exc)) from exc


async def _verify_token(
    host_kind: str,
    api_base_url: str,
    token: str,
    *,
    http_client: httpx.AsyncClient | None,
) -> tuple[str, str | None]:
    """Ask the host who the token is. The answer is the posting account."""
    if not token or not token.strip():
        raise VcsConnectionError("token is required")
    credential = VcsCredential(
        host_kind=host_kind,  # type: ignore[arg-type]
        api_base_url=api_base_url,
        token=token.strip(),
    )
    try:
        async with adapter_for(credential, http_client=http_client) as adapter:
            user = await adapter.get_token_user()
    except VcsError as exc:
        # Only the class and status-bearing message: no token, no body.
        log.warning(
            "vcs_connection.token_not_verified", host_kind=host_kind, reason=type(exc).__name__
        )
        raise VcsTokenRejected(
            "the code host did not accept the token, or could not be reached to check it"
        ) from exc
    return user.id, user.username


def _encrypt(token: str) -> str:
    try:
        return encrypt_secret(token.strip())
    except SecretEncryptionError as exc:
        raise VcsConnectionError(
            "connections cannot be stored because secret encryption is not "
            "configured on this deployment"
        ) from exc


async def _lock(session: AsyncSession) -> None:
    await session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _WRITE_LOCK_KEY})


async def _check_groups(session: AsyncSession, group_ids: list[uuid.UUID]) -> list[uuid.UUID]:
    unique = list(dict.fromkeys(group_ids))
    if not unique:
        return []
    found = set(
        (await session.execute(select(Group.id).where(Group.id.in_(unique)))).scalars().all()
    )
    if len(found) != len(unique):
        raise VcsConnectionError("every group_id must name an existing group")
    return unique


async def _check_bindings(
    session: AsyncSession,
    *,
    base_url: str,
    group_ids: list[uuid.UUID],
    exclude_connection_id: uuid.UUID | None,
) -> None:
    if not group_ids:
        return
    query = (
        select(VcsConnectionGroup.group_id)
        .join(VcsConnection, VcsConnection.id == VcsConnectionGroup.connection_id)
        .where(VcsConnection.base_url == base_url)
        .where(VcsConnectionGroup.group_id.in_(group_ids))
    )
    if exclude_connection_id is not None:
        query = query.where(VcsConnection.id != exclude_connection_id)
    taken = (await session.execute(query.limit(1))).scalar_one_or_none()
    if taken is not None:
        raise VcsConnectionConflict(
            f"group {taken} is already bound to another connection for this base_url"
        )


async def _check_name(
    session: AsyncSession, name: str, *, exclude_connection_id: uuid.UUID | None
) -> None:
    query = select(VcsConnection.id).where(VcsConnection.name == name)
    if exclude_connection_id is not None:
        query = query.where(VcsConnection.id != exclude_connection_id)
    if (await session.execute(query)).scalar_one_or_none() is not None:
        raise VcsConnectionConflict("a connection with this name already exists")


async def _commit(session: AsyncSession) -> None:
    try:
        await session.commit()
    except IntegrityError:
        # The text of an IntegrityError carries the bound parameters, which
        # include the ciphertext; it is neither chained nor logged.
        await session.rollback()
        raise VcsConnectionConflict("the connection conflicts with an existing one") from None


async def _replace_groups(
    session: AsyncSession, connection_id: uuid.UUID, group_ids: list[uuid.UUID]
) -> None:
    existing = (
        (
            await session.execute(
                select(VcsConnectionGroup).where(VcsConnectionGroup.connection_id == connection_id)
            )
        )
        .scalars()
        .all()
    )
    wanted = set(group_ids)
    for row in existing:
        if row.group_id not in wanted:
            # ORM delete, so the audit listener records the unbinding.
            await session.delete(row)
    have = {row.group_id for row in existing}
    for group_id in group_ids:
        if group_id not in have:
            session.add(VcsConnectionGroup(connection_id=connection_id, group_id=group_id))


async def _load(session: AsyncSession, connection_id: uuid.UUID, *, lock: bool) -> VcsConnection:
    query = select(VcsConnection).where(VcsConnection.id == connection_id)
    if lock:
        query = query.with_for_update()
    row = (await session.execute(query)).scalar_one_or_none()
    if row is None:
        raise VcsConnectionNotFound("no such code host connection")
    return row


# ---------------------------------------------------------------------------
# CRUD
# ---------------------------------------------------------------------------


async def list_connections(session: AsyncSession) -> list[VcsConnectionView]:
    rows = (
        (await session.execute(select(VcsConnection).order_by(VcsConnection.name))).scalars().all()
    )
    return [await _view(session, row) for row in rows]


async def get_connection(session: AsyncSession, connection_id: uuid.UUID) -> VcsConnectionView:
    return await _view(session, await _load(session, connection_id, lock=False))


async def create_connection(
    session: AsyncSession,
    *,
    host_kind: str,
    name: str,
    base_url: str,
    token: str,
    group_ids: list[uuid.UUID],
    created_by_user_id: uuid.UUID | None,
    http_client: httpx.AsyncClient | None = None,
) -> VcsConnectionView:
    clean_name = _clean_name(name)
    normalized, api_base = _addresses(host_kind, base_url)
    await _screen(api_base)
    # The host call happens before the lock and outside any transaction that
    # writes: a slow host must not hold the lock.
    user_id, username = await _verify_token(host_kind, api_base, token, http_client=http_client)
    ciphertext = _encrypt(token)

    await _lock(session)
    groups = await _check_groups(session, group_ids)
    await _check_name(session, clean_name, exclude_connection_id=None)
    await _check_bindings(
        session, base_url=normalized, group_ids=groups, exclude_connection_id=None
    )
    row = VcsConnection(
        host_kind=host_kind,
        name=clean_name,
        base_url=normalized,
        api_base_url=api_base,
        token_encrypted=ciphertext,
        token_user_id=user_id,
        token_username=username,
        created_by_user_id=created_by_user_id,
    )
    session.add(row)
    await session.flush()
    await _replace_groups(session, row.id, groups)
    await _commit(session)
    await session.refresh(row)
    log.info(
        "vcs_connection.created",
        connection_id=str(row.id),
        host_kind=host_kind,
        base_url=normalized,
        groups=len(groups),
    )
    return await _view(session, row)


async def update_connection(
    session: AsyncSession,
    connection_id: uuid.UUID,
    *,
    name: str | None = None,
    group_ids: list[uuid.UUID] | None = None,
) -> VcsConnectionView:
    """Rename a connection or replace its groups. The token is not touched."""
    await _lock(session)
    row = await _load(session, connection_id, lock=True)
    if name is not None:
        clean_name = _clean_name(name)
        await _check_name(session, clean_name, exclude_connection_id=row.id)
        row.name = clean_name
    if group_ids is not None:
        groups = await _check_groups(session, group_ids)
        await _check_bindings(
            session, base_url=row.base_url, group_ids=groups, exclude_connection_id=row.id
        )
        await _replace_groups(session, row.id, groups)
    await _commit(session)
    await session.refresh(row)
    log.info("vcs_connection.updated", connection_id=str(row.id))
    return await _view(session, row)


async def rotate_token(
    session: AsyncSession,
    connection_id: uuid.UUID,
    *,
    token: str,
    http_client: httpx.AsyncClient | None = None,
) -> VcsConnectionView:
    """Replace the token after the host confirms it, and record its account."""
    current = await _load(session, connection_id, lock=False)
    host_kind, api_base = current.host_kind, current.api_base_url
    # End the read transaction before the host call.
    await session.rollback()
    await _screen(api_base)
    user_id, username = await _verify_token(host_kind, api_base, token, http_client=http_client)
    ciphertext = _encrypt(token)

    await _lock(session)
    row = await _load(session, connection_id, lock=True)
    if row.api_base_url != api_base:  # pragma: no cover - the address is never edited
        raise VcsConnectionConflict("the connection changed during the rotation; try again")
    row.token_encrypted = ciphertext
    row.token_user_id = user_id
    row.token_username = username
    row.token_rotated_at = datetime.now(tz=UTC)
    await _commit(session)
    await session.refresh(row)
    log.info("vcs_connection.token_rotated", connection_id=str(row.id))
    return await _view(session, row)


async def delete_connection(session: AsyncSession, connection_id: uuid.UUID) -> None:
    await _lock(session)
    row = await _load(session, connection_id, lock=True)
    bindings = (
        (
            await session.execute(
                select(VcsConnectionGroup).where(VcsConnectionGroup.connection_id == row.id)
            )
        )
        .scalars()
        .all()
    )
    # ORM deletes, so each unbinding and the connection get an audit row.
    for binding in bindings:
        await session.delete(binding)
    await session.flush()
    await session.delete(row)
    await _commit(session)
    log.info("vcs_connection.deleted", connection_id=str(connection_id))


# ---------------------------------------------------------------------------
# App credential switch (D4-7)
# ---------------------------------------------------------------------------


async def set_app_commit_statuses(
    session: AsyncSession, credential_id: uuid.UUID, *, enabled: bool
) -> GitHubAppCredential:
    row = (
        await session.execute(
            select(GitHubAppCredential)
            .where(GitHubAppCredential.id == credential_id)
            .where(GitHubAppCredential.revoked_at.is_(None))
            .with_for_update()
        )
    ).scalar_one_or_none()
    if row is None:
        raise AppCredentialNotFound("no such live GitHub App credential")
    row.post_commit_statuses = enabled
    await session.commit()
    await session.refresh(row)
    log.info("vcs_connection.app_commit_statuses_set", credential_id=str(row.id), enabled=enabled)
    return row


# ---------------------------------------------------------------------------
# Resolution
# ---------------------------------------------------------------------------


def _github_web_base() -> str | None:
    """The web address that goes with ``GITHUB_API_URL``, for app installations."""
    api = github_api_url().rstrip("/")
    if api == "https://api.github.com":
        return "https://github.com"
    if api.endswith("/api/v3"):
        return api[: -len("/api/v3")]
    return None


async def _project(session: AsyncSession, project_id: uuid.UUID) -> Project | None:
    return (
        await session.execute(select(Project).where(Project.id == project_id))
    ).scalar_one_or_none()


async def _app_publisher(
    session: AsyncSession, project: Project, *, http_client: httpx.AsyncClient | None
) -> ResolvedPublisher | None:
    from services.github_app_service import GitHubAppError, mint_installation_token

    web_base = _github_web_base()
    if web_base is None:
        return None
    try:
        repo = repo_full_name_from_git_url(project.git_url, host_kind="github", base_url=web_base)
    except RepoAddressError:
        return None
    rows = (
        await session.execute(
            select(GitHubAppInstallation, GitHubAppCredential)
            .join(
                GitHubAppCredential, GitHubAppCredential.id == GitHubAppInstallation.credential_id
            )
            .where(GitHubAppInstallation.project_id == project.id)
            .where(GitHubAppCredential.revoked_at.is_(None))
            .where(GitHubAppCredential.post_commit_statuses.is_(True))
            .order_by(GitHubAppInstallation.created_at)
        )
    ).all()
    owner = repo.split("/", 1)[0].lower()
    for installation, credential in rows:
        if installation.repository_full_name is not None:
            if installation.repository_full_name.lower() != repo.lower():
                continue
        elif (installation.account_login or "").lower() != owner:
            continue
        try:
            minted = await mint_installation_token(
                session, credential.id, installation.installation_id, http_client=http_client
            )
        except GitHubAppError as exc:
            log.warning(
                "vcs_connection.app_token_unavailable",
                credential_id=str(credential.id),
                reason=type(exc).__name__,
            )
            return None
        return ResolvedPublisher(
            credential=VcsCredential(
                host_kind="github",
                api_base_url=github_api_url().rstrip("/"),
                token=str(minted["token"]),
                source="app_installation",
            ),
            repo_full_name=repo,
            project_id=project.id,
        )
    return None


async def _connection_publisher(
    session: AsyncSession, project: Project
) -> ResolvedPublisher | None:
    chain = [project.group_id, *reversed(await ancestors(session, project.group_id))]
    rows = (
        await session.execute(
            select(VcsConnection, VcsConnectionGroup.group_id)
            .join(VcsConnectionGroup, VcsConnectionGroup.connection_id == VcsConnection.id)
            .where(VcsConnectionGroup.group_id.in_(chain))
        )
    ).all()
    by_group: dict[uuid.UUID, list[VcsConnection]] = {}
    for connection, group_id in rows:
        by_group.setdefault(group_id, []).append(connection)
    for group_id in chain:
        for connection in sorted(by_group.get(group_id, []), key=lambda c: c.base_url):
            try:
                repo = repo_full_name_from_git_url(
                    project.git_url, host_kind=connection.host_kind, base_url=connection.base_url
                )
            except HostMismatch:
                continue
            except RepoAddressError:
                return None
            try:
                await _screen(connection.api_base_url)
            except VcsConnectionError:
                log.warning("vcs_connection.host_refused", connection_id=str(connection.id))
                return None
            try:
                token = decrypt_secret(connection.token_encrypted)
            except (SecretDecryptionError, SecretEncryptionError):
                log.warning("vcs_connection.token_undecryptable", connection_id=str(connection.id))
                return None
            return ResolvedPublisher(
                credential=VcsCredential(
                    host_kind=connection.host_kind,
                    api_base_url=connection.api_base_url,
                    token=token,
                    source="connection",
                    connection_id=connection.id,
                    token_user_id=connection.token_user_id,
                ),
                repo_full_name=repo,
                project_id=project.id,
            )
    return None


async def resolve_status_publisher(
    session: AsyncSession,
    project_id: uuid.UUID,
    *,
    http_client: httpx.AsyncClient | None = None,
) -> ResolvedPublisher | None:
    """The credential and repository a status post for ``project_id`` uses.

    ``None`` when the switch is off, the project has no usable ``git_url``,
    or nothing serves its host. Order: an app installation a super_admin
    allowed to post (D4-7), then the nearest group's token connection. The
    deployment default connection is not used for statuses: it has no
    recorded posting account, which forgery detection (4-14) needs.
    """
    if not vcs_connections_enabled():
        return None
    project = await _project(session, project_id)
    if project is None or not project.git_url:
        return None
    publisher = await _app_publisher(session, project, http_client=http_client)
    if publisher is not None:
        return publisher
    return await _connection_publisher(session, project)


__all__ = [
    "AppCredentialNotFound",
    "ResolvedPublisher",
    "VcsConnectionConflict",
    "VcsConnectionError",
    "VcsConnectionNotFound",
    "VcsConnectionView",
    "VcsTokenRejected",
    "create_connection",
    "delete_connection",
    "get_connection",
    "list_connections",
    "resolve_status_publisher",
    "rotate_token",
    "set_app_commit_statuses",
    "update_connection",
]
