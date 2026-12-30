# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Helpers for the tests of the match service's registration and its projects."""

from __future__ import annotations

import socket
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import delete, select

from core.db import sync_session_scope
from core.security import CurrentUser
from models import Organization, Project, Team, User
from models.source_match import SourceMatchEvidence
from models.source_match_registration import SourceMatchProject, SourceMatchRegistration
from services.source_match_registration import (
    RegistrationInput,
    get_registration,
    registration_etag,
    save_registration,
)
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_team,
    make_user,
    principal_for,
)

URL = "https://match.example.com"


def forget_registrations() -> None:
    """There is one registration for the whole database."""
    with sync_session_scope() as session:
        session.execute(delete(SourceMatchProject))
        session.execute(delete(SourceMatchRegistration))
        session.commit()


@pytest.fixture
def one_registration(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """An installation that can match, starting without a registration. Names
    are not looked up: ``bad.example.com`` is a loopback address, any other one a
    company address."""
    monkeypatch.setenv("SCAN_ENGINE", "bomlens")
    monkeypatch.setenv("CHANGE_REQUESTS_ENABLED", "true")
    monkeypatch.delenv("SCAN_ENGINE_BACKEND", raising=False)
    monkeypatch.delenv("DEMO_READ_ONLY", raising=False)
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    real = socket.getaddrinfo

    def lookup(host: Any, *args: Any, **kwargs: Any) -> Any:
        if not str(host).endswith(".example.com"):
            return real(host, *args, **kwargs)
        if host == "unknown.example.com":
            raise socket.gaierror("no such name")
        address = "127.0.0.1" if host == "bad.example.com" else "10.1.2.3"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0))]

    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    forget_registrations()
    yield
    forget_registrations()


class People:
    """An organization with one project, and principals by the role they hold."""

    organization: Organization
    team: Team
    project: Project
    #: A refusal rolls the session back, and the rows above cannot be read then.
    project_id: uuid.UUID
    team_id: uuid.UUID
    organization_id: uuid.UUID

    def __init__(self, session: Any) -> None:
        self.s = session

    @classmethod
    async def make(cls, session: Any, *, approval: str = "off") -> People:
        self = cls(session)
        self.organization = await make_organization(session, policy_change_approval=approval)
        self.team = await make_team(session, organization=self.organization)
        self.project = await make_project(session, team=self.team)
        self.project_id, self.team_id = self.project.id, self.team.id
        self.organization_id = self.organization.id
        return self

    async def user(self, role: str | None) -> User:
        user = await make_user(self.s, is_superuser=role == "super_admin")
        if role not in (None, "super_admin"):
            await make_membership(self.s, user=user, team=self.team, role=role)
        return user

    async def actor(self, role: str | None) -> CurrentUser:
        user = await self.user(role)
        roles = {} if role in (None, "super_admin") else {self.team_id: str(role)}
        return principal_for(user, team_ids=list(roles), team_roles=roles)


async def register(
    session: Any, admin: CurrentUser, url: str = URL, **changes: Any
) -> SourceMatchRegistration:
    return await save_registration(
        session,
        admin,
        RegistrationInput(url=url, **{"agreed": True, **changes}),
        expected=registration_etag(await get_registration(session, admin)),
    )


def add_evidence(
    project_id: uuid.UUID, *names: str, ref: str | None = "main", generation: int = 1
) -> uuid.UUID:
    with sync_session_scope() as session:
        row = SourceMatchEvidence(
            project_id=project_id,
            ref=ref,
            origin="branch",
            components=[
                {
                    "purl": f"pkg:github/x/{name}@1",
                    "name": name,
                    "version": "1",
                    "licenses": ["GPL-3.0-only"],
                    "critical_cves": [],
                }
                for name in names
            ],
            scan_id=uuid.uuid4(),
            scan_created_at=datetime.now(UTC),
            generation=generation,
        )
        session.add(row)
        session.commit()
        return row.id


def evidence_states(project_id: uuid.UUID) -> dict[str | None, str]:
    with sync_session_scope() as session:
        rows = session.scalars(
            select(SourceMatchEvidence).where(SourceMatchEvidence.project_id == project_id)
        )
        return {row.ref: row.state for row in rows}


__all__ = [
    "URL",
    "People",
    "add_evidence",
    "evidence_states",
    "forget_registrations",
    "one_registration",
    "register",
]
