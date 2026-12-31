# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Register the match service of the deployment.

For super admins signed in as themselves; to anybody else, an API key included,
there is nothing here (404). Then the state (409), the version (412) and the
input (422) are looked at, in that order.

A row's address never changes. Saving another address closes the row, with its
key, and opens the next generation: the key has to be entered again, and what is
sent has to be agreed to again. Projects that were turned on have to be turned on
again; those that were turned off stay off, also under ``all`` and after a
deletion.
"""

from __future__ import annotations

import asyncio
import re
import socket
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Final
from urllib.parse import urlsplit

import structlog
from bomlens_runner.masking import MAX_VALUE_LENGTH
from sqlalchemy import ColumnElement, distinct, exists, func, insert, literal, select
from sqlalchemy.ext.asyncio import AsyncSession

from core.authz import is_super_admin
from core.config import demo_read_only, scan_engine, scan_engine_backend
from core.crypto import SecretEncryptionError, encrypt_secret
from core.security import CurrentUser
from core.url_guard import CodeHostValidationError, screen_code_host, screen_code_host_name
from integrations.bomlens.source_match import MatchAddressRefused, match_origin, match_proxy
from models import Project, Scan
from models.source_match import SourceMatchEvidence, SourceMatchResult
from models.source_match_registration import (
    APPLY_TO_ALL,
    PROJECT_ENABLED,
    PROJECT_EXCLUDED,
    SOURCE_MATCH_SCOPES,
    SourceMatchProject,
    SourceMatchRegistration,
)
from services.change_request_service import principal_of
from services.source_match_access import (
    SourceMatchConflict,
    SourceMatchError,
    SourceMatchForbidden,
    SourceMatchInvalid,
    SourceMatchStale,
    writing,
)
from services.source_match_switch import follow_switch, lock_registration

log = structlog.get_logger("source_match.registration")

_LOOKUP_SECONDS: Final = 10.0
_SECRET_NAME = re.compile(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*")
#: What an HTTP header takes as it is.
_API_KEY = re.compile(r"[\x21-\x7e]+")
#: A shorter one would be hidden from the engine's output in unrelated words.
MIN_KEY_LENGTH: Final = 8

#: The tag of a deployment without a registration.
NO_REGISTRATION: Final = "none"
MAX_NAMED_PROJECTS: Final = 100


class KeepKey(Enum):
    """The request does not say anything about the key."""

    KEEP = "keep"


KEEP: Final = KeepKey.KEEP


class SourceMatchAdminNotFound(SourceMatchError):
    status_code = 404
    title = "Not Found"
    type_uri = "https://docs.trustedoss.io/errors/not-found"

    def __init__(self) -> None:
        super().__init__("not found")


@dataclass(frozen=True)
class RegistrationInput:
    url: str
    enabled: bool = True
    apply_to: str = "selected"
    #: Docker: a new key, ``None`` for a service without one.
    api_key: str | None | KeepKey = field(default=KEEP, repr=False)
    #: Kubernetes: the Secret with the address, and whether it has a key too.
    secret_name: str | None = None
    secret_has_key: bool = False
    #: The person has read what is sent, and the service's terms.
    agreed: bool = False


def registration_etag(row: SourceMatchRegistration | None) -> str:
    return NO_REGISTRATION if row is None else f"{row.generation}.{row.revision}"


def engine_matches() -> bool:
    """Whether source scans of this deployment run on an engine that can match."""
    return scan_engine() == "bomlens"


async def live_registration(session: AsyncSession) -> SourceMatchRegistration | None:
    return (
        await session.execute(
            select(SourceMatchRegistration)
            .where(SourceMatchRegistration.deleted_at.is_(None))
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()


@dataclass(frozen=True)
class ProjectsWithoutBranch:
    """Projects that have no default branch."""

    count: int
    #: The first ones by name: id and name.
    named: tuple[tuple[uuid.UUID, str], ...]


async def projects_without_branch(
    session: AsyncSession, actor: CurrentUser
) -> ProjectsWithoutBranch:
    """Those left out under ``all`` because nobody named their default branch,
    neither on the project nor here. None under ``selected``."""
    _assert_super_admin(actor)
    row = await live_registration(session)
    if row is None or row.apply_to != APPLY_TO_ALL:
        return ProjectsWithoutBranch(0, ())
    return await _without_branch(session, ~_chosen(row.generation))


async def projects_matched_without_branch(
    session: AsyncSession, actor: CurrentUser
) -> ProjectsWithoutBranch:
    """Those turned on by themselves whose default branch was taken away since.
    They go on being matched."""
    _assert_super_admin(actor)
    row = await live_registration(session)
    if row is None:
        return ProjectsWithoutBranch(0, ())
    return await _without_branch(
        session, _chosen(row.generation, SourceMatchProject.state == PROJECT_ENABLED)
    )


def _chosen(generation: int, *conditions: ColumnElement[bool]) -> ColumnElement[bool]:
    return exists().where(
        SourceMatchProject.project_id == Project.id,
        SourceMatchProject.generation == generation,
        *conditions,
    )


async def _without_branch(
    session: AsyncSession, condition: ColumnElement[bool]
) -> ProjectsWithoutBranch:
    rows = (
        await session.execute(
            select(Project.id, Project.name, func.count().over())
            .where(
                Project.archived_at.is_(None),
                func.btrim(func.coalesce(Project.default_branch, "")) == "",
                condition,
            )
            .order_by(Project.name, Project.id)
            .limit(MAX_NAMED_PROJECTS)
        )
    ).all()
    return ProjectsWithoutBranch(
        count=rows[0][2] if rows else 0, named=tuple((r[0], r[1]) for r in rows)
    )


@dataclass(frozen=True)
class LastMatch:
    """The newest scan with a result under the registration."""

    project_id: uuid.UUID
    project_name: str
    scan_id: uuid.UUID
    at: datetime
    status: str
    reason: str | None


async def last_match(session: AsyncSession, actor: CurrentUser) -> LastMatch | None:
    _assert_super_admin(actor)
    row = await live_registration(session)
    if row is None:
        return None
    result = SourceMatchResult
    found = (
        await session.execute(
            select(
                Project.id,
                Project.name,
                result.scan_id,
                result.created_at,
                result.status,
                result.reason,
            )
            .join(Scan, Scan.id == result.scan_id)
            .join(Project, Project.id == Scan.project_id)
            .where(result.generation == row.generation)
            .order_by(result.created_at.desc(), result.scan_id)
            .limit(1)
        )
    ).first()
    return None if found is None else LastMatch(*found)


def _assert_super_admin(actor: CurrentUser | None) -> None:
    if actor is None or actor.via_api_key or not is_super_admin(actor):
        raise SourceMatchAdminNotFound()


async def get_registration(
    session: AsyncSession, actor: CurrentUser
) -> SourceMatchRegistration | None:
    _assert_super_admin(actor)
    return await live_registration(session)


async def _open_change(session: AsyncSession, actor: CurrentUser) -> SourceMatchRegistration | None:
    """The live row, with nobody else changing it or finishing a scan by it."""
    await session.execute(lock_registration(exclusive=True))
    _assert_super_admin(await principal_of(session, actor.id))
    return await live_registration(session)


def refuse_in_demo() -> None:
    if demo_read_only():
        raise SourceMatchForbidden("a public demo does not send scanned code anywhere")


def _refuse_unless_current(row: SourceMatchRegistration | None, expected: str | None) -> None:
    current = registration_etag(row)
    if (expected or NO_REGISTRATION) != current:
        raise SourceMatchStale(current)


def _origin(url: str) -> str:
    try:
        return match_origin(url)
    except MatchAddressRefused as exc:
        raise SourceMatchInvalid("url", str(exc)) from None


def _screen(origin: str) -> None:
    host = urlsplit(origin).hostname or ""
    screen_code_host_name(host, what="match service")
    if match_proxy(origin) is not None:
        return
    try:
        socket.getaddrinfo(host, None)
    except OSError:
        # The engine worker may be in another network than this process, and it
        # looks the name up and screens the address before every match.
        return
    screen_code_host(host, what="match service")


async def _refuse_forbidden_address(origin: str) -> None:
    try:
        await asyncio.wait_for(asyncio.to_thread(_screen, origin), _LOOKUP_SECONDS)
    except TimeoutError:
        log.warning("source_match_address_not_looked_up")
    except CodeHostValidationError as exc:
        raise SourceMatchInvalid("url", str(exc)) from None
    except UnicodeError:
        raise SourceMatchInvalid("url", "the address does not name a valid host") from None


def _clean_key(key: str | None) -> str | None:
    if key is None:
        return None
    if len(key) > MAX_VALUE_LENGTH or not _API_KEY.fullmatch(key):
        raise SourceMatchInvalid("api_key", "the key must be plain text without spaces")
    if len(key) < MIN_KEY_LENGTH:
        raise SourceMatchInvalid(
            "api_key", f"the key must be {MIN_KEY_LENGTH} characters or longer"
        )
    return key


def _check_input(data: RegistrationInput) -> None:
    if data.apply_to not in SOURCE_MATCH_SCOPES:
        raise SourceMatchInvalid("apply_to", "must be selected or all")
    if scan_engine_backend() == "kubernetes":
        if data.api_key is not KEEP and data.api_key is not None:
            raise SourceMatchInvalid("api_key", "on Kubernetes the key is kept in a Secret")
        name = data.secret_name or ""
        if len(name) > 253 or not _SECRET_NAME.fullmatch(name):
            raise SourceMatchInvalid("secret_name", "must be the name of a Secret")
    elif data.secret_name is not None or data.secret_has_key:
        raise SourceMatchInvalid("secret_name", "a Secret is used on Kubernetes only")
    if data.api_key is not KEEP:
        _clean_key(data.api_key)


async def _refuse_reused_secret(session: AsyncSession, name: str, origin: str) -> None:
    """The Secret holds the address too, and nobody here can read it. One that
    was used with another address would send to that one."""
    used = await session.scalar(
        select(SourceMatchRegistration.id)
        .where(SourceMatchRegistration.secret_name == name, SourceMatchRegistration.url != origin)
        .limit(1)
    )
    if used is not None:
        raise SourceMatchInvalid(
            "secret_name", "this Secret was used with another address; make one with a new name"
        )


def _encrypt(key: str) -> str:
    try:
        return encrypt_secret(key)
    except SecretEncryptionError:
        raise SourceMatchConflict(
            "encryption_key_missing",
            "a key cannot be stored because GITHUB_APP_ENCRYPTION_KEY is not set on this "
            "deployment or is not a valid key",
        ) from None


def _close(row: SourceMatchRegistration) -> None:
    row.deleted_at = datetime.now(UTC)
    row.api_key_encrypted = None
    row.enabled = False
    row.revision += 1


async def _keep_excluded(session: AsyncSession, before: int, now: int) -> int:
    """Carry the projects that were turned off over to the next generation. A
    choice not to send anything holds for any address, one to send does not.
    Returns how many there were."""
    choice = SourceMatchProject
    kept = select(
        choice.project_id,
        literal(now),
        choice.state,
        choice.changed_by_user_id,
    ).where(choice.generation == before, choice.state == PROJECT_EXCLUDED)
    rows = await session.scalars(
        insert(choice)
        .from_select(
            ["project_id", "generation", "state", "changed_by_user_id"],
            kept,
            include_defaults=False,
        )
        .returning(choice.id)
    )
    return len(rows.all())


async def _follow(session: AsyncSession) -> None:
    await session.flush()
    for statement in follow_switch():
        await session.execute(statement)


async def save_registration(
    session: AsyncSession, actor: CurrentUser, data: RegistrationInput, *, expected: str | None
) -> SourceMatchRegistration:
    """Register the service or change its registration, and commit.

    ``expected`` is the tag the caller read (:func:`registration_etag`).
    """
    _assert_super_admin(actor)
    refuse_in_demo()
    if not engine_matches():
        raise SourceMatchConflict(
            "engine_unsupported", "source scans of this deployment do not run on the BomLens engine"
        )
    # Before the lock, as a name lookup can take a while. An answer that may not
    # be shown yet (412 comes first) is kept for later.
    refused: SourceMatchInvalid | None = None
    origin = ""
    try:
        _check_input(data)
        origin = _origin(data.url)
        await _refuse_forbidden_address(origin)
    except SourceMatchInvalid as exc:
        refused = exc

    async with writing(session):
        row = await _open_change(session, actor)
        _refuse_unless_current(row, expected)
        if refused is not None:
            raise refused
        if data.secret_name is not None:
            await _refuse_reused_secret(session, data.secret_name, origin)
        new_address = row is None or row.url != origin
        wider = row is not None and row.apply_to != data.apply_to == APPLY_TO_ALL
        if (new_address or wider) and not data.agreed:
            raise SourceMatchInvalid("agreed", "agree to what is sent to this address first")
        if row is not None and new_address:
            if row.api_key_encrypted is not None and data.api_key is KEEP:
                raise SourceMatchInvalid(
                    "api_key", "the address changed; enter the key for the new address"
                )
            _close(row)
            # Out of the one-live index before the next generation goes in.
            await session.flush()
        before: int | None = None
        kept_off = 0
        if row is None or new_address:
            before = await session.scalar(select(func.max(SourceMatchRegistration.generation)))
            row = SourceMatchRegistration(
                generation=(before or 0) + 1,
                revision=1,
                url=origin,
                host=urlsplit(origin).netloc,
            )
            session.add(row)
        else:
            row.revision += 1
        if new_address or wider:
            row.agreed_by_user_id = actor.id
            row.agreed_at = datetime.now(UTC)
        row.enabled = data.enabled
        row.apply_to = data.apply_to
        row.secret_name = data.secret_name
        row.secret_has_key = data.secret_has_key
        if data.secret_name is not None:
            row.api_key_encrypted = None
        elif data.api_key is not KEEP:
            key = _clean_key(data.api_key)
            row.api_key_encrypted = None if key is None else _encrypt(key)
        if before is not None:
            await session.flush()
            kept_off = await _keep_excluded(session, before, row.generation)
        await _follow(session)
        await session.commit()
    await session.refresh(row)
    log.info(
        "source_match_registration_saved",
        generation=row.generation,
        revision=row.revision,
        enabled=row.enabled,
        apply_to=row.apply_to,
        projects_kept_off=kept_off,
    )
    return row


async def delete_registration(
    session: AsyncSession, actor: CurrentUser, *, expected: str | None
) -> int:
    """Close the registration. Returns how many projects still have evidence to
    release. Allowed whatever the engine is: it only stops things."""
    _assert_super_admin(actor)
    async with writing(session):
        row = await _open_change(session, actor)
        _refuse_unless_current(row, expected)
        if row is not None:
            _close(row)
            await _follow(session)
        left = await session.scalar(select(func.count(distinct(SourceMatchEvidence.project_id))))
        await session.commit()
    log.info("source_match_registration_deleted", projects_with_evidence=left)
    return int(left or 0)


__all__ = [
    "KEEP",
    "KeepKey",
    "LastMatch",
    "NO_REGISTRATION",
    "ProjectsWithoutBranch",
    "RegistrationInput",
    "SourceMatchAdminNotFound",
    "delete_registration",
    "engine_matches",
    "get_registration",
    "last_match",
    "live_registration",
    "projects_matched_without_branch",
    "projects_without_branch",
    "refuse_in_demo",
    "registration_etag",
    "save_registration",
]
