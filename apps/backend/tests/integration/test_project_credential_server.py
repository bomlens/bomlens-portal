# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A stored git credential stays with the server it was stored for."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from core.crypto import decrypt_secret, encrypt_secret
from core.security import create_access_token
from models import Project
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_team,
    make_user,
)

pytestmark = pytest.mark.integration

# Literal public addresses: the address check resolves a name.
_STORED = "https://8.8.8.8/acme/api.git"
_OTHER = "https://1.1.1.1/acme/api.git"
_OLD, _NEW = "old-credential", "new-credential"


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def db_session() -> AsyncIterator[AsyncSession]:
    from core.config import database_url

    engine = create_async_engine(database_url(), pool_pre_ping=True, future=True)
    async with async_sessionmaker(engine, expire_on_commit=False)() as session:
        yield session
    await engine.dispose()


class _Api:
    def __init__(self, client: AsyncClient, session: AsyncSession, project: Project, token: str):
        self.client, self.session, self.project = client, session, project
        self.headers = {"Authorization": f"Bearer {token}"}

    async def patch(self, **body: Any) -> Response:
        return await self.client.patch(
            f"/v1/projects/{self.project.id}", json=body, headers=self.headers
        )

    async def stored(self) -> tuple[str | None, str | None]:
        await self.session.rollback()
        await self.session.refresh(self.project)
        encrypted = self.project.git_credential_encrypted
        return self.project.git_url, decrypt_secret(encrypted) if encrypted else None


async def _api(session: AsyncSession, *, git_url: str | None, credential: str | None) -> _Api:
    from main import app

    organization = await make_organization(session)
    team = await make_team(session, organization=organization)
    user = await make_user(session)
    await make_membership(session, user=user, team=team, role="group_admin")
    project = await make_project(session, team=team, git_url=git_url)
    if credential is not None:
        project.git_credential_encrypted = encrypt_secret(credential)
        await session.commit()
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    client = AsyncClient(transport=transport, base_url="http://testserver")
    return _Api(client, session, project, create_access_token(subject=str(user.id)))


@pytest.mark.parametrize(
    ("stored", "sent"),
    [
        (_STORED, _OTHER),
        (_STORED, "http://8.8.8.8/acme/api.git"),
        (_STORED, "https://8.8.8.8:8443/acme/api.git"),
        (_STORED, "ssh://git@8.8.8.8/acme/api.git"),
        (_STORED, None),
        (_STORED, ""),
        (None, _STORED),
        ("https://user:tok@8.8.8.8/acme/api.git", _OTHER),
    ],
)
async def test_another_server_needs_a_word_about_the_credential(
    db_session: AsyncSession, stored: str | None, sent: str | None
) -> None:
    api = await _api(db_session, git_url=stored, credential=_OLD)
    for extra in ({}, {"git_credential": "  "}, {"clear_git_credential": False}):
        refused = await api.patch(git_url=sent, name="renamed", **extra)
        assert refused.status_code == 422, refused.text
        assert refused.headers["content-type"].startswith("application/problem+json")
        assert refused.json()["reason"] == "git_credential_required"
        assert _OLD not in refused.text and "tok" not in refused.text
    assert await api.stored() == (stored, _OLD)
    assert api.project.name != "renamed"


@pytest.mark.parametrize("sent", [_OTHER, None])
async def test_a_new_credential_or_its_removal_goes_with_the_address(
    db_session: AsyncSession, sent: str | None
) -> None:
    api = await _api(db_session, git_url=_STORED, credential=_OLD)
    assert (await api.patch(git_url=sent, git_credential=_NEW)).status_code == 200
    assert await api.stored() == (sent, _NEW)

    api = await _api(db_session, git_url=_STORED, credential=_OLD)
    assert (await api.patch(git_url=sent, clear_git_credential=True)).status_code == 200
    assert await api.stored() == (sent, None)


async def test_two_steps_do_not_carry_the_credential_over(db_session: AsyncSession) -> None:
    api = await _api(db_session, git_url=_STORED, credential=_OLD)
    assert (await api.patch(git_url=None)).status_code == 422
    # Removing it with the address leaves nothing for the next one.
    assert (await api.patch(git_url=None, clear_git_credential=True)).status_code == 200
    assert (await api.patch(git_url=_OTHER)).status_code == 200
    assert await api.stored() == (_OTHER, None)


@pytest.mark.parametrize(
    "sent",
    [
        "https://8.8.8.8/acme/other.git",
        "https://8.8.8.8:443/acme/api.git",
        "https://bot:tok@8.8.8.8/acme/api.git",
    ],
)
async def test_another_path_on_the_server_keeps_the_credential(
    db_session: AsyncSession, sent: str
) -> None:
    api = await _api(db_session, git_url=_STORED, credential=_OLD)
    assert (await api.patch(git_url=sent)).status_code == 200
    assert await api.stored() == (sent, _OLD)


async def test_without_a_credential_any_address_is_taken(db_session: AsyncSession) -> None:
    api = await _api(db_session, git_url=_STORED, credential=None)
    for sent in (_OTHER, None, _STORED):
        assert (await api.patch(git_url=sent)).status_code == 200
        assert await api.stored() == (sent, None)


async def test_the_shown_address_sent_back_changes_nothing(db_session: AsyncSession) -> None:
    stored = "https://user:tok@8.8.8.8/acme/api.git"
    api = await _api(db_session, git_url=stored, credential=_OLD)
    shown = (await api.patch(description="d")).json()["git_url"]
    assert shown == "https://***@8.8.8.8/acme/api.git"
    assert (await api.patch(git_url=shown, name="renamed")).status_code == 200
    assert await api.stored() == (stored, _OLD)
    assert api.project.name == "renamed"


@pytest.mark.parametrize(
    "sent", ["https://***@1.1.1.1/acme/api.git", "https://***@8.8.8.8/acme/other.git"]
)
async def test_a_masked_address_that_is_not_the_stored_one_is_refused(
    db_session: AsyncSession, sent: str
) -> None:
    """The change would be dropped, and the credential sent for it kept."""
    stored = "https://user:tok@8.8.8.8/acme/api.git"
    api = await _api(db_session, git_url=stored, credential=_OLD)
    for extra in ({}, {"git_credential": _NEW}):
        refused = await api.patch(git_url=sent, **extra)
        assert refused.status_code == 422, refused.text
        assert refused.json()["reason"] == "git_url_masked"
        assert "tok" not in refused.text
    assert await api.stored() == (stored, _OLD)


async def test_a_credential_saved_meanwhile_is_seen(db_session: AsyncSession) -> None:
    """The address is judged with the credential as it is at the write."""
    api = await _api(db_session, git_url=_STORED, credential=None)
    async with AsyncSession(db_session.bind, expire_on_commit=False) as holder:
        held = await holder.get(Project, api.project.id, with_for_update={"key_share": True})
        assert held is not None
        held.git_credential_encrypted = encrypt_secret(_OLD)
        await holder.flush()
        moving = asyncio.create_task(api.patch(git_url=_OTHER))
        await asyncio.sleep(1)
        assert not moving.done()
        await holder.commit()
    assert (await moving).json().get("reason") == "git_credential_required"
    assert await api.stored() == (_STORED, _OLD)
