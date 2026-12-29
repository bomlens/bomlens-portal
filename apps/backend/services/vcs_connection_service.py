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
  derives the repository. A repository name is never taken from input;
- the binding's ``allowed_namespaces`` is empty, or the derived repository
  equals one of them or sits under one (:func:`namespace_covers`). The nearest
  binding for the host decides: when its list does not cover the repository,
  nothing resolves, and a broader binding further up is not consulted.

A group is bound to at most one connection per code host (host name, whatever
the scheme, port or path), so the nearest binding is never ambiguous and an
http and an https connection to one host cannot both serve a group. http base
URLs are accepted only when ``APP_ENV`` is ``dev`` or ``test``. Writes take one
transaction-scoped advisory lock, so two super_admins cannot bind the same
group twice.

Outbound calls
--------------
The host name is resolved and screened once per use; the adapter dials that
address and never resolves the name again (``integrations.vcs.pinning``).
When the environment proxy applies to the host, the request goes through the
proxy unpinned and only the checks that need no DNS run.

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
comes from the project's ``git_url`` and must be the installation's: a
repository installation must name it, and an account-wide installation
serves it only when it is in the installation's repository list (the
repositories linked to the same installation by name) or under one of the
credential's ``commit_status_namespaces``. An account-wide installation with
neither serves nothing, because the whole account is not a scope a
super_admin looked at.
"""

from __future__ import annotations

import asyncio
import re
import uuid
from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal, cast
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
from core.url_guard import CodeHostValidationError, screen_code_host, screen_code_host_name
from integrations.vcs import VcsCredential, VcsError, adapter_for
from integrations.vcs.pinning import environment_proxy_for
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

#: Namespace rules: whole path segments in the characters a repository path
#: allows, at most eight deep (GitLab's limit in ``REPO_PATTERNS``), at most
#: this many per list.
_NAMESPACE_SEGMENT_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]*\Z")
_NAMESPACE_DEPTH_MAX = 8
_NAMESPACES_MAX = 100

#: ``APP_ENV`` values where an http base URL is accepted. Not staging.
_HTTP_ENVS = ("dev", "test")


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
class Binding:
    """One group a connection serves, and the namespaces it serves there."""

    group_id: uuid.UUID
    allowed_namespaces: tuple[str, ...] = ()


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
    bindings: tuple[Binding, ...]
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
    #: The app credential an installation token was minted from, for the
    #: verdict's delivery record; None on a token connection.
    app_credential_id: uuid.UUID | None = None


async def _view(session: AsyncSession, row: VcsConnection) -> VcsConnectionView:
    rows = (
        (
            await session.execute(
                select(VcsConnectionGroup)
                .where(VcsConnectionGroup.connection_id == row.id)
                .order_by(VcsConnectionGroup.group_id)
            )
        )
        .scalars()
        .all()
    )
    bindings = tuple(
        Binding(group_id=b.group_id, allowed_namespaces=tuple(b.allowed_namespaces or ()))
        for b in rows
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
        group_ids=tuple(b.group_id for b in bindings),
        bindings=bindings,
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


def clean_namespaces(raw: Iterable[str]) -> tuple[str, ...]:
    """Trim, check and de-duplicate (case-insensitively) a namespace list."""
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        namespace = (item if isinstance(item, str) else "").strip().strip("/")
        segments = namespace.split("/")
        if (
            not namespace
            or len(segments) > _NAMESPACE_DEPTH_MAX
            or not all(_NAMESPACE_SEGMENT_RE.match(segment) for segment in segments)
        ):
            raise VcsConnectionError(
                "each namespace must be one to eight path segments of letters, "
                "digits, '.', '_' or '-', such as 'platform' or 'platform/api'"
            )
        key = namespace.lower()
        if key not in seen:
            seen.add(key)
            out.append(namespace)
    if len(out) > _NAMESPACES_MAX:
        raise VcsConnectionError(f"at most {_NAMESPACES_MAX} namespaces per list")
    return tuple(out)


def in_namespaces(namespaces: Sequence[str], repo_full_name: str) -> bool:
    """Whether the repository equals a namespace or sits under one.

    Case-insensitive and by whole segments: ``team-a`` covers ``team-a/api``
    and ``team-a/sub/api`` but not ``team-ab/api``. An empty list covers
    nothing.
    """
    repo = repo_full_name.lower()
    for namespace in namespaces:
        key = namespace.lower().strip("/")
        if key and (repo == key or repo.startswith(key + "/")):
            return True
    return False


def namespace_covers(namespaces: Sequence[str], repo_full_name: str) -> bool:
    """A binding's rule: an empty list serves every repository."""
    return not namespaces or in_namespaces(namespaces, repo_full_name)


def _host_of(base_url: str) -> str:
    return (urlsplit(base_url).hostname or "").lower()


def _git_url_host(git_url: str | None) -> str:
    """The host name of a ``git_url`` in URL or SCP form, lower case, or ""."""
    candidate = (git_url or "").strip()
    if "://" in candidate:
        try:
            return (urlsplit(candidate).hostname or "").lower()
        except ValueError:
            return ""
    head = candidate.partition(":")[0]
    return head.rpartition("@")[2].lower()


def _addresses(host_kind: str, base_url: str) -> tuple[str, str]:
    if host_kind not in VCS_HOST_KINDS:
        raise VcsConnectionError(f"host_kind must be one of {list(VCS_HOST_KINDS)}")
    try:
        normalized = normalize_base_url(base_url, allow_http=app_env() in _HTTP_ENVS)
        api_base = derive_api_base(host_kind, normalized)
    except RepoAddressError as exc:
        raise VcsConnectionError(str(exc)) from exc
    return normalized, api_base


async def _screen(api_base_url: str) -> str | None:
    """Resolve and screen the API host once; the address is what gets dialled.

    ``None`` when the environment proxy applies to the host: the request goes
    through the proxy unpinned, so only the checks that need no DNS run
    (``integrations.vcs.pinning.environment_proxy_for``).
    """
    host = urlsplit(api_base_url).hostname or ""
    try:
        if environment_proxy_for(api_base_url) is not None:
            screen_code_host_name(host)
            return None
        # getaddrinfo blocks; off the event loop.
        return await asyncio.to_thread(screen_code_host, host)
    except CodeHostValidationError as exc:
        raise VcsConnectionError(str(exc)) from exc


async def _verify_token(
    host_kind: str,
    api_base_url: str,
    token: str,
    *,
    address: str | None,
    http_client: httpx.AsyncClient | None,
) -> tuple[str, str | None]:
    """Ask the host who the token is. The answer is the posting account."""
    if not token or not token.strip():
        raise VcsConnectionError("token is required")
    credential = VcsCredential(
        host_kind=host_kind,  # type: ignore[arg-type]
        api_base_url=api_base_url,
        token=token.strip(),
        pinned_address=address,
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
            "connections cannot be stored because GITHUB_APP_ENCRYPTION_KEY "
            "is not set on this deployment or is not a valid key"
        ) from exc


async def _lock(session: AsyncSession) -> None:
    await session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _WRITE_LOCK_KEY})


def clean_bindings(bindings: Iterable[Binding]) -> list[Binding]:
    """Check each namespace list; a group may appear once."""
    out: list[Binding] = []
    seen: set[uuid.UUID] = set()
    for binding in bindings:
        if binding.group_id in seen:
            raise VcsConnectionError("each group may be bound once per connection")
        seen.add(binding.group_id)
        out.append(
            Binding(
                group_id=binding.group_id,
                allowed_namespaces=clean_namespaces(binding.allowed_namespaces),
            )
        )
    return out


async def _check_groups(session: AsyncSession, bindings: list[Binding]) -> list[Binding]:
    unique = clean_bindings(bindings)
    if not unique:
        return []
    ids = [b.group_id for b in unique]
    found = set((await session.execute(select(Group.id).where(Group.id.in_(ids)))).scalars().all())
    if len(found) != len(ids):
        raise VcsConnectionError("every group_id must name an existing group")
    return unique


async def _check_bindings(
    session: AsyncSession,
    *,
    base_url: str,
    group_ids: list[uuid.UUID],
    exclude_connection_id: uuid.UUID | None,
) -> None:
    """One connection per code host per group, whatever the scheme or port."""
    if not group_ids:
        return
    query = (
        select(VcsConnectionGroup.group_id, VcsConnection.base_url)
        .join(VcsConnection, VcsConnection.id == VcsConnectionGroup.connection_id)
        .where(VcsConnectionGroup.group_id.in_(group_ids))
    )
    if exclude_connection_id is not None:
        query = query.where(VcsConnection.id != exclude_connection_id)
    host = _host_of(base_url)
    for group_id, other_base in (await session.execute(query)).all():
        if _host_of(other_base) == host:
            raise VcsConnectionConflict(
                f"group {group_id} is already bound to another connection for this host"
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


async def _replace_bindings(
    session: AsyncSession, connection_id: uuid.UUID, bindings: list[Binding]
) -> None:
    """Make the stored bindings these, through ORM writes the audit records."""
    existing = (
        (
            await session.execute(
                select(VcsConnectionGroup).where(VcsConnectionGroup.connection_id == connection_id)
            )
        )
        .scalars()
        .all()
    )
    wanted = {b.group_id: list(b.allowed_namespaces) for b in bindings}
    have: dict[uuid.UUID, VcsConnectionGroup] = {}
    for row in existing:
        if row.group_id not in wanted:
            # ORM delete, so the audit listener records the unbinding.
            await session.delete(row)
        else:
            have[row.group_id] = row
    for binding in bindings:
        current = have.get(binding.group_id)
        if current is None:
            session.add(
                VcsConnectionGroup(
                    connection_id=connection_id,
                    group_id=binding.group_id,
                    allowed_namespaces=list(binding.allowed_namespaces),
                )
            )
        elif list(current.allowed_namespaces or ()) != list(binding.allowed_namespaces):
            # Attribute assignment, so the change is an audited UPDATE.
            current.allowed_namespaces = list(binding.allowed_namespaces)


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
    bindings: list[Binding],
    created_by_user_id: uuid.UUID | None,
    http_client: httpx.AsyncClient | None = None,
) -> VcsConnectionView:
    clean_name = _clean_name(name)
    normalized, api_base = _addresses(host_kind, base_url)
    clean_bindings(bindings)
    address = await _screen(api_base)
    # Before the host call: a token that cannot be stored is not sent.
    ciphertext = _encrypt(token)
    # The host call happens before the lock and outside any transaction that
    # writes: a slow host must not hold the lock.
    user_id, username = await _verify_token(
        host_kind, api_base, token, address=address, http_client=http_client
    )

    await _lock(session)
    groups = await _check_groups(session, bindings)
    await _check_name(session, clean_name, exclude_connection_id=None)
    await _check_bindings(
        session,
        base_url=normalized,
        group_ids=[b.group_id for b in groups],
        exclude_connection_id=None,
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
    await _replace_bindings(session, row.id, groups)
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
    bindings: list[Binding] | None = None,
) -> VcsConnectionView:
    """Rename a connection or replace its bindings. The token is not touched."""
    await _lock(session)
    row = await _load(session, connection_id, lock=True)
    if name is not None:
        clean_name = _clean_name(name)
        await _check_name(session, clean_name, exclude_connection_id=row.id)
        row.name = clean_name
    if bindings is not None:
        groups = await _check_groups(session, bindings)
        await _check_bindings(
            session,
            base_url=row.base_url,
            group_ids=[b.group_id for b in groups],
            exclude_connection_id=row.id,
        )
        await _replace_bindings(session, row.id, groups)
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
    address = await _screen(api_base)
    # Before the host call: a token that cannot be stored is not sent.
    ciphertext = _encrypt(token)
    user_id, username = await _verify_token(
        host_kind, api_base, token, address=address, http_client=http_client
    )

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
    session: AsyncSession,
    credential_id: uuid.UUID,
    *,
    enabled: bool,
    namespaces: list[str] | None = None,
) -> GitHubAppCredential:
    """Allow or stop a credential posting, and set its account-wide namespaces.

    ``namespaces`` ``None`` keeps the stored list. Both are ORM writes, so
    the audit listener records them.
    """
    clean = clean_namespaces(namespaces) if namespaces is not None else None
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
    if clean is not None and list(row.commit_status_namespaces or ()) != list(clean):
        row.commit_status_namespaces = list(clean)
    await session.commit()
    await session.refresh(row)
    log.info(
        "vcs_connection.app_commit_statuses_set",
        credential_id=str(row.id),
        enabled=enabled,
        namespaces=len(row.commit_status_namespaces or ()),
    )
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


async def _account_installation_covers(
    session: AsyncSession,
    installation: GitHubAppInstallation,
    credential: GitHubAppCredential,
    repo: str,
) -> bool:
    """An account-wide installation serves only a listed repository.

    Listed means linked to the same installation by name (its repository
    list) or under one of the credential's ``commit_status_namespaces``.
    """
    if in_namespaces(credential.commit_status_namespaces or (), repo):
        return True
    linked = (
        (
            await session.execute(
                select(GitHubAppInstallation.repository_full_name)
                .where(GitHubAppInstallation.credential_id == installation.credential_id)
                .where(GitHubAppInstallation.installation_id == installation.installation_id)
                .where(GitHubAppInstallation.repository_full_name.is_not(None))
            )
        )
        .scalars()
        .all()
    )
    return repo.lower() in {name.lower() for name in linked if name}


async def _matching_installation(
    session: AsyncSession, project: Project
) -> tuple[GitHubAppInstallation, GitHubAppCredential, str] | None:
    """The allowed app installation that covers the project's repository."""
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
        else:
            if (installation.account_login or "").lower() != owner:
                continue
            if not await _account_installation_covers(session, installation, credential, repo):
                log.warning(
                    "vcs_connection.app_repository_not_listed",
                    credential_id=str(credential.id),
                )
                continue
        return installation, credential, repo
    return None


async def _app_publisher(
    session: AsyncSession, project: Project, *, http_client: httpx.AsyncClient | None
) -> ResolvedPublisher | None:
    from services.github_app_service import GitHubAppError, mint_installation_token

    match = await _matching_installation(session, project)
    if match is None:
        return None
    installation, credential, repo = match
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
        app_credential_id=credential.id,
    )


async def _select_binding(
    session: AsyncSession, project: Project
) -> tuple[VcsConnection, str] | str:
    """The token connection that serves the project, or why none does.

    Returns ``(connection, repo_full_name)`` or one of
    :data:`NO_PUBLISHER_REASONS`. Reads the database only.
    """
    chain = [project.group_id, *reversed(await ancestors(session, project.group_id))]
    rows = (
        await session.execute(
            select(VcsConnection, VcsConnectionGroup)
            .join(VcsConnectionGroup, VcsConnectionGroup.connection_id == VcsConnection.id)
            .where(VcsConnectionGroup.group_id.in_(chain))
        )
    ).all()
    by_group: dict[uuid.UUID, list[tuple[VcsConnection, VcsConnectionGroup]]] = {}
    for connection, binding in rows:
        by_group.setdefault(binding.group_id, []).append((connection, binding))
    if not by_group:
        return "no_binding"
    for group_id in chain:
        for connection, binding in sorted(by_group.get(group_id, []), key=lambda c: c[0].base_url):
            try:
                repo = repo_full_name_from_git_url(
                    project.git_url, host_kind=connection.host_kind, base_url=connection.base_url
                )
            except HostMismatch:
                if _host_of(connection.base_url) == _git_url_host(project.git_url):
                    # Same host name, other port or path prefix: this is still
                    # the nearest binding for the host, so it decides and a
                    # broader one further up is not consulted.
                    log.warning(
                        "vcs_connection.address_mismatch_on_bound_host",
                        connection_id=str(connection.id),
                    )
                    return "host_mismatch"
                continue
            except RepoAddressError:
                return "git_url_unsupported"
            if not namespace_covers(binding.allowed_namespaces or (), repo):
                # The nearest binding for this host decides; a broader one
                # further up does not widen it.
                log.warning(
                    "vcs_connection.repository_outside_namespaces",
                    connection_id=str(connection.id),
                )
                return "namespace_not_allowed"
            return connection, repo
    return "host_mismatch"


async def _connection_publisher(
    session: AsyncSession, project: Project
) -> ResolvedPublisher | None:
    selected = await _select_binding(session, project)
    if isinstance(selected, str):
        return None
    connection, repo = selected
    try:
        address = await _screen(connection.api_base_url)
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
            host_kind=cast('Literal["github", "gitlab"]', connection.host_kind),
            api_base_url=connection.api_base_url,
            token=token,
            source="connection",
            connection_id=connection.id,
            token_user_id=connection.token_user_id,
            pinned_address=address,
        ),
        repo_full_name=repo,
        project_id=project.id,
    )


class PublisherUnavailable(Exception):
    """The target's credential could not be opened for this post: a token
    that could not be minted or decrypted (``credential_unavailable``), or a
    host the address screen refused (``host_refused``). The target stays;
    the next post tries again."""

    def __init__(self, reason: Literal["credential_unavailable", "host_refused"]) -> None:
        super().__init__(reason)
        self.reason = reason


PublisherOpener = Callable[
    ["AsyncSession | None", "httpx.AsyncClient | None"], Awaitable[ResolvedPublisher]
]


@dataclass(frozen=True)
class PublisherTarget:
    """Where a status post for one project goes, chosen from the database
    alone (no host call, no token). :meth:`open` then makes the credential:
    it mints an installation token or screens the connection's address and
    decrypts its token, and raises :class:`PublisherUnavailable` when that
    fails, so a caller can bound it with its own deadline and keep the
    target for a later attempt."""

    host_kind: Literal["github", "gitlab"]
    repo_full_name: str
    project_id: uuid.UUID
    source: str
    opener: PublisherOpener
    connection_id: uuid.UUID | None = None
    app_credential_id: uuid.UUID | None = None
    #: The host account the status is posted as, when the target records one.
    token_user_id: str | None = None

    async def open(
        self, session: AsyncSession | None, *, http_client: httpx.AsyncClient | None = None
    ) -> ResolvedPublisher:
        return await self.opener(session, http_client)

    @classmethod
    def fixed(cls, publisher: ResolvedPublisher) -> PublisherTarget:
        """A target whose credential is already open."""

        async def opener(
            _session: AsyncSession | None, _client: httpx.AsyncClient | None
        ) -> ResolvedPublisher:
            return publisher

        credential = publisher.credential
        return cls(
            host_kind=credential.host_kind,
            repo_full_name=publisher.repo_full_name,
            project_id=publisher.project_id,
            source=credential.source,
            opener=opener,
            connection_id=credential.connection_id,
            app_credential_id=publisher.app_credential_id,
            token_user_id=credential.token_user_id,
        )


def _app_target(
    project: Project,
    installation: GitHubAppInstallation,
    credential: GitHubAppCredential,
    repo: str,
) -> PublisherTarget:
    credential_id = credential.id
    installation_id = installation.installation_id

    async def opener(
        session: AsyncSession | None, http_client: httpx.AsyncClient | None
    ) -> ResolvedPublisher:
        import jwt

        from services.github_app_service import GitHubAppError, mint_installation_token

        assert session is not None, "an installation token is minted on the caller's session"

        try:
            minted = await mint_installation_token(
                session, credential_id, installation_id, http_client=http_client
            )
        except (GitHubAppError, SecretEncryptionError, jwt.PyJWTError, ValueError) as exc:
            # Nothing was sent: a refused or unreachable token endpoint, an
            # encryption key that is missing or malformed, or a private key
            # the JWT signer cannot use (PyJWT or cryptography errors).
            log.warning(
                "vcs_connection.app_token_unavailable",
                credential_id=str(credential_id),
                reason=type(exc).__name__,
            )
            raise PublisherUnavailable("credential_unavailable") from exc
        return ResolvedPublisher(
            credential=VcsCredential(
                host_kind="github",
                api_base_url=github_api_url().rstrip("/"),
                token=str(minted["token"]),
                source="app_installation",
            ),
            repo_full_name=repo,
            project_id=project.id,
            app_credential_id=credential_id,
        )

    return PublisherTarget(
        host_kind="github",
        repo_full_name=repo,
        project_id=project.id,
        source="app_installation",
        opener=opener,
        app_credential_id=credential_id,
    )


def _connection_target(project: Project, connection: VcsConnection, repo: str) -> PublisherTarget:
    connection_id = connection.id
    api_base_url = connection.api_base_url
    token_encrypted = connection.token_encrypted
    host_kind = cast('Literal["github", "gitlab"]', connection.host_kind)
    token_user_id = connection.token_user_id

    async def opener(
        _session: AsyncSession | None, _client: httpx.AsyncClient | None
    ) -> ResolvedPublisher:
        try:
            address = await _screen(api_base_url)
        except VcsConnectionError as exc:
            log.warning("vcs_connection.host_refused", connection_id=str(connection_id))
            raise PublisherUnavailable("host_refused") from exc
        try:
            token = decrypt_secret(token_encrypted)
        except (SecretDecryptionError, SecretEncryptionError) as exc:
            log.warning("vcs_connection.token_undecryptable", connection_id=str(connection_id))
            raise PublisherUnavailable("credential_unavailable") from exc
        return ResolvedPublisher(
            credential=VcsCredential(
                host_kind=host_kind,
                api_base_url=api_base_url,
                token=token,
                source="connection",
                connection_id=connection_id,
                token_user_id=token_user_id,
                pinned_address=address,
            ),
            repo_full_name=repo,
            project_id=project.id,
        )

    return PublisherTarget(
        host_kind=host_kind,
        repo_full_name=repo,
        project_id=project.id,
        source="connection",
        opener=opener,
        connection_id=connection_id,
        token_user_id=token_user_id,
    )


async def resolve_status_target(
    session: AsyncSession, project_id: uuid.UUID
) -> PublisherTarget | None:
    """Where a status post for ``project_id`` goes, from configuration alone:
    the same choice as :func:`preview_status_publisher` (an allowed app
    installation, else the nearest group's token connection). ``None`` when
    the switch is off, the project has no usable ``git_url`` or nothing
    serves its host. A credential that fails to open later does not move
    the target to another one."""
    if not vcs_connections_enabled():
        return None
    project = await _project(session, project_id)
    if project is None or not project.git_url:
        return None
    match = await _matching_installation(session, project)
    if match is not None:
        installation, credential, repo = match
        return _app_target(project, installation, credential, repo)
    selected = await _select_binding(session, project)
    if isinstance(selected, str):
        return None
    connection, repo = selected
    return _connection_target(project, connection, repo)


@dataclass(frozen=True)
class PublisherPreview:
    """Which credential a status post would use, from configuration alone.

    Carries no secret. ``source`` is ``None`` when nothing would post, and
    ``reason`` then says why.
    """

    source: str | None
    reason: str | None
    repo_full_name: str | None = None
    host_kind: str | None = None
    base_url: str | None = None
    name: str | None = None
    posting_account: str | None = None


async def preview_status_publisher(session: AsyncSession, project: Project) -> PublisherPreview:
    """:func:`resolve_status_publisher`'s choice without its side effects.

    Same selection, but it never calls the host, mints no token and decrypts
    nothing, so a host that refuses, a name that no longer resolves or a token
    that cannot be decrypted do not show here.
    """
    if not project.git_url:
        return PublisherPreview(source=None, reason="no_git_url")
    match = await _matching_installation(session, project)
    if match is not None:
        _installation, credential, repo = match
        return PublisherPreview(
            source="app_installation",
            reason=None,
            repo_full_name=repo,
            host_kind="github",
            base_url=_github_web_base(),
            name=credential.app_slug or credential.app_id,
        )
    selected = await _select_binding(session, project)
    if isinstance(selected, str):
        return PublisherPreview(source=None, reason=selected)
    connection, repo = selected
    return PublisherPreview(
        source="connection",
        reason=None,
        repo_full_name=repo,
        host_kind=connection.host_kind,
        base_url=connection.base_url,
        name=connection.name,
        posting_account=connection.token_username,
    )


async def list_app_commit_statuses(
    session: AsyncSession,
) -> list[tuple[GitHubAppCredential, str]]:
    """Live app credentials with their posting switch and the owning group's name."""
    rows = (
        await session.execute(
            select(GitHubAppCredential, Group.name)
            .join(Group, Group.id == GitHubAppCredential.team_id)
            .where(GitHubAppCredential.revoked_at.is_(None))
            .order_by(Group.name, GitHubAppCredential.created_at)
        )
    ).all()
    return [(credential, name) for credential, name in rows]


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
    "Binding",
    "PublisherOpener",
    "PublisherPreview",
    "PublisherTarget",
    "PublisherUnavailable",
    "ResolvedPublisher",
    "VcsConnectionConflict",
    "VcsConnectionError",
    "VcsConnectionNotFound",
    "VcsConnectionView",
    "VcsTokenRejected",
    "clean_namespaces",
    "create_connection",
    "delete_connection",
    "get_connection",
    "in_namespaces",
    "list_app_commit_statuses",
    "list_connections",
    "namespace_covers",
    "preview_status_publisher",
    "resolve_status_publisher",
    "resolve_status_target",
    "rotate_token",
    "set_app_commit_statuses",
    "update_connection",
]
