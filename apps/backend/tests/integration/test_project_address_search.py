# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Project search shows and compares the repository address without its sign-in part."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import Text, literal, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from core.pii_mask import mask_git_url
from core.security import create_access_token
from core.sql_safety import git_url_without_credentials
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_team,
    make_user,
)

pytestmark = pytest.mark.integration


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


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


#: The address as stored, and as it is compared: what the project page shows,
#: with the mask itself taken out.
_ADDRESSES = [
    ("https://tok@github.com/o/r.git", "https://github.com/o/r.git"),
    ("https://user:tok@github.com:8443/o/r", "https://github.com:8443/o/r"),
    ("HTTPS://user:a@tok@github.com/o/r", "HTTPS://github.com/o/r"),
    ("http://tok@git.example.com/o/r?x=a@b", "http://git.example.com/o/r?x=a@b"),
    ("https://us\ter:t\nok@github.com/o/r", "https://github.com/o/r"),
    # An @ after the host is part of the address.
    ("https://github.com/o/r@v1", "https://github.com/o/r@v1"),
    ("https://github.com?x=a@b", "https://github.com?x=a@b"),
    ("https://github.com#a@b", "https://github.com#a@b"),
    ("ssh://git@github.com/o/r", "ssh://git@github.com/o/r"),
    ("ssh://git@github.com:22/o/r@v1", "ssh://git@github.com:22/o/r@v1"),
    ("ssh://git:tok@github.com/o/r", "ssh://git@github.com/o/r"),
    ("ssh://:tok@github.com/o/r", "ssh://@github.com/o/r"),
    ("ssh://me@corp.com:tok@host/o", "ssh://me@corp.com@host/o"),
    ("SSH://git:tok@[2001:db8::1]:22/o", "SSH://git@[2001:db8::1]:22/o"),
    ("ssh://git@[2001:db8::1]:22/o", "ssh://git@[2001:db8::1]:22/o"),
    ("git+ssh://git:a:b@tok@github.com/o/r", "git+ssh://git@github.com/o/r"),
    ("git://git:tok@github.com/o/r", "git://git@github.com/o/r"),
    ("git@github.com:o/r.git", "git@github.com:o/r.git"),
]


@pytest.mark.parametrize(("stored", "compared"), _ADDRESSES)
async def test_the_compared_address_is_the_shown_one(
    db_session: AsyncSession, stored: str, compared: str
) -> None:
    shown = mask_git_url(stored)
    assert shown is not None
    assert shown.replace(":***@", "@").replace("***@", "") == compared
    for address in (stored, shown):
        statement = select(git_url_without_credentials(literal(address, Text)))
        assert await db_session.scalar(statement) == compared


async def test_no_address_compares_as_none(db_session: AsyncSession) -> None:
    statement = select(git_url_without_credentials(literal(None, Text)))
    assert await db_session.scalar(statement) is None


@pytest.mark.parametrize(
    "path", ["/v1/search/results?kind=projects&q={q}", "/v1/projects?q={q}"]
)
async def test_the_sign_in_part_is_neither_shown_nor_found(
    client: AsyncClient, db_session: AsyncSession, path: str
) -> None:
    secret, repository = "ghp" + uuid.uuid4().hex, "r" + uuid.uuid4().hex[:12]
    organization = await make_organization(db_session)
    team = await make_team(db_session, organization=organization)
    user = await make_user(db_session)
    await make_membership(db_session, user=user, team=team, role="developer")
    await make_project(
        db_session, team=team, git_url=f"https://bot:{secret}@github.com/acme/{repository}.git"
    )
    headers = {"Authorization": f"Bearer {create_access_token(subject=str(user.id))}"}

    for wanted in (repository, f"https://github.com/acme/{repository}"):
        found = await client.get(path.format(q=wanted), headers=headers)
        assert found.status_code == 200, found.text
        assert found.json()["total"] == 1, wanted
        assert f"https://***@github.com/acme/{repository}.git" in found.text
        assert secret not in found.text

    for guess in (secret, secret[:6], f"bot:{secret[:4]}", f"{secret[-6:]}@github.com"):
        response = await client.get(path.format(q=guess), headers=headers)
        assert response.status_code == 200, response.text
        assert response.json()["total"] == 0, "part of the sign-in was matched"
