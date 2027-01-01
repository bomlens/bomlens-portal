# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Commit-pinned scans through the API, on real Postgres (unit 4-06).

  - With ``COMMIT_PINNED_SCANS_ENABLED`` off (the default) a request that
    names ``commit_sha`` is a 422 and creates nothing, and a request that
    does not is answered exactly as before (golden on the response keys and
    the row).
  - With it on, a full hex commit is stored lowercased in
    ``scans.requested_sha``; anything else is an RFC 7807 422 naming the
    field, as is a commit on a container or upload scan.
  - The in-progress 409 names the active scan only when the commits match,
    and a caller without a commit keeps today's answer.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from core.security import create_access_token
from models import Scan, User
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_membership,
    make_organization,
    make_project,
    make_team,
    make_user,
)

pytestmark = pytest.mark.integration

PROBLEM_JSON = "application/problem+json"
SHA = "0123456789abcdef0123456789abcdef01234567"
OTHER_SHA = "fedcba9876543210fedcba9876543210fedcba98"

#: The ScanPublic keys a trigger returned before unit 4-06. The response
#: model is unchanged; the new columns are not exposed.
_SCAN_PUBLIC_KEYS = {
    "registry_login_withheld",
    "id",
    "project_id",
    "kind",
    "status",
    "progress_percent",
    "current_step",
    "started_at",
    "completed_at",
    "error_message",
    "requested_by_user_id",
    "celery_task_id",
    "commit_sha",
    "metadata",
    "release",
    "project_name",
    "project_slug",
    "ref",
    "fetched_branch",
    "created_at",
    "updated_at",
    "superseded_at",
}


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


def _bearer(user: User) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token(subject=str(user.id), role=None)}"}


async def _factory(client: AsyncClient) -> Any:
    app = client._transport.app  # type: ignore[attr-defined]
    factory = getattr(app.state, "session_factory", None)
    if factory is None:
        from core.db import _ensure_state

        factory = _ensure_state(app)
    return factory


async def _seed(client: AsyncClient) -> tuple[User, uuid.UUID]:
    factory = await _factory(client)
    async with factory() as session:
        org = await make_organization(session)
        team = await make_team(session, organization=org)
        user = await make_user(session)
        await make_membership(session, user=user, team=team, role="developer")
        project = await make_project(session, team=team)
        return user, project.id


async def _scan_row(client: AsyncClient, scan_id: str) -> Scan:
    factory = await _factory(client)
    async with factory() as session:
        scan: Scan = (
            await session.execute(select(Scan).where(Scan.id == uuid.UUID(scan_id)))
        ).scalar_one()
        return scan


async def _scan_count(client: AsyncClient, project_id: uuid.UUID) -> int:
    factory = await _factory(client)
    async with factory() as session:
        rows = (await session.execute(select(Scan.id).where(Scan.project_id == project_id))).all()
        return len(rows)


async def _trigger(client: AsyncClient, user: User, project_id: uuid.UUID, **body: Any) -> Any:
    return await client.post(f"/v1/projects/{project_id}/scans", headers=_bearer(user), json=body)


@pytest.fixture
def pinned_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("COMMIT_PINNED_SCANS_ENABLED", "true")


@pytest.fixture
def pinned_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("COMMIT_PINNED_SCANS_ENABLED", raising=False)


# ---------------------------------------------------------------------------
# Switch off: nothing changes
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("pinned_off")
@pytest.mark.parametrize("value", [SHA, None])
async def test_commit_sha_is_refused_while_the_switch_is_off(
    client: AsyncClient, value: str | None
) -> None:
    """Golden against main: the same problem document an unknown field gets,
    ``null`` included (before 0126 the field did not exist)."""
    user, project_id = await _seed(client)
    response = await _trigger(client, user, project_id, kind="source", commit_sha=value)
    unknown = await _trigger(client, user, project_id, kind="source", not_a_field=value)
    assert response.status_code == unknown.status_code == 422, response.text
    assert response.headers["content-type"].startswith(PROBLEM_JSON)
    # Messages are redacted on the wire (CWE-209); which validator refused
    # is pinned on the schema in tests/unit/schemas/test_scan_commit_sha.py.
    errors = response.json()["errors"]
    assert [(e["loc"], e["type"]) for e in errors] == [(["body", "commit_sha"], "extra_forbidden")]
    renamed = [{**e, "loc": ["body", "commit_sha"]} for e in unknown.json()["errors"]]
    assert errors == renamed
    assert {k: v for k, v in response.json().items() if k not in ("errors", "instance")} == {
        k: v for k, v in unknown.json().items() if k not in ("errors", "instance")
    }
    assert await _scan_count(client, project_id) == 0


@pytest.mark.usefixtures("pinned_off")
async def test_a_call_without_a_commit_is_answered_as_before(client: AsyncClient) -> None:
    """Golden for old calls: the same response shape, the same row, nothing
    pinned."""
    user, project_id = await _seed(client)
    response = await _trigger(
        client, user, project_id, kind="source", metadata={"ref": "refs/heads/main"}
    )
    assert response.status_code == 202, response.text
    body = response.json()
    assert set(body) == _SCAN_PUBLIC_KEYS
    assert body["commit_sha"] is None
    assert body["fetched_branch"] is None
    assert body["metadata"] == {"ref": "refs/heads/main"}
    row = await _scan_row(client, body["id"])
    assert (row.ref, row.requested_sha, row.scanned_sha, row.sha_source) == (
        "main",
        None,
        None,
        None,
    )


@pytest.mark.usefixtures("pinned_off")
async def test_the_409_is_unchanged_while_the_switch_is_off(client: AsyncClient) -> None:
    user, project_id = await _seed(client)
    first = await _trigger(client, user, project_id, kind="source", metadata={"ref": "main"})
    second = await _trigger(client, user, project_id, kind="source", metadata={"ref": "main"})
    assert second.status_code == 409, second.text
    body = second.json()
    assert body["active_scan_id"] == first.json()["id"]
    assert "active_scan_commit_differs" not in body


# ---------------------------------------------------------------------------
# Switch on: the request
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("pinned_on")
async def test_a_full_commit_is_stored_lowercased(client: AsyncClient) -> None:
    user, project_id = await _seed(client)
    response = await _trigger(
        client, user, project_id, kind="source", commit_sha=SHA.upper(), metadata={"ref": "main"}
    )
    assert response.status_code == 202, response.text
    assert set(response.json()) == _SCAN_PUBLIC_KEYS
    assert response.json()["commit_sha"] == SHA
    assert response.json()["fetched_branch"] is None
    row = await _scan_row(client, response.json()["id"])
    assert row.requested_sha == SHA
    assert row.scanned_sha is None
    assert row.sha_source is None


@pytest.mark.usefixtures("pinned_on")
async def test_a_sha256_commit_is_accepted(client: AsyncClient) -> None:
    user, project_id = await _seed(client)
    sha256 = "ab" * 32
    response = await _trigger(client, user, project_id, kind="source", commit_sha=sha256)
    assert response.status_code == 202, response.text
    assert (await _scan_row(client, response.json()["id"])).requested_sha == sha256


@pytest.mark.usefixtures("pinned_on")
@pytest.mark.parametrize(
    "value",
    [
        "--upload-pack=touch /tmp/pwned",
        "-" + "a" * 39,
        "a" * 20 + " " + "a" * 19,
        " " + "a" * 40,
        "a" * 40 + "\n",
        "a" * 19 + ".." + "a" * 19,
        "refs/heads/main",
        "HEAD",
        "a" * 7,
        "a" * 39,
        "a" * 41,
        "g" * 40,
        "",
    ],
)
async def test_anything_but_a_full_hex_commit_is_a_422(client: AsyncClient, value: str) -> None:
    user, project_id = await _seed(client)
    response = await _trigger(client, user, project_id, kind="source", commit_sha=value)
    assert response.status_code == 422, response.text
    assert response.headers["content-type"].startswith(PROBLEM_JSON)
    errors = response.json()["errors"]
    assert [(e["loc"], e["type"]) for e in errors] == [(["body", "commit_sha"], "value_error")]
    assert await _scan_count(client, project_id) == 0


@pytest.mark.usefixtures("pinned_on")
@pytest.mark.parametrize(
    "body",
    [
        {"kind": "container", "metadata": {"image_ref": "ghcr.io/acme/api:1.0"}},
        {"kind": "source", "metadata": {"source_type": "upload", "archive_id": "abc"}},
    ],
)
async def test_a_commit_needs_a_git_source(client: AsyncClient, body: dict[str, Any]) -> None:
    user, project_id = await _seed(client)
    response = await _trigger(client, user, project_id, commit_sha=SHA, **body)
    assert response.status_code == 422, response.text
    assert response.headers["content-type"].startswith(PROBLEM_JSON)
    errors = response.json()["errors"]
    assert [(e["loc"], e["type"]) for e in errors] == [(["body"], "value_error")]
    assert await _scan_count(client, project_id) == 0


# ---------------------------------------------------------------------------
# Switch on: the in-progress 409
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("pinned_on")
@pytest.mark.parametrize(
    ("active_sha", "caller_sha", "joins"),
    [
        (SHA, SHA, True),
        (SHA, OTHER_SHA, False),
        (None, SHA, False),
        # A caller without a commit keeps today's answer, whatever is active.
        (SHA, None, True),
        (None, None, True),
    ],
)
async def test_the_409_names_the_active_scan_only_for_the_same_commit(
    client: AsyncClient,
    active_sha: str | None,
    caller_sha: str | None,
    joins: bool,
) -> None:
    user, project_id = await _seed(client)
    first_body: dict[str, Any] = {"kind": "source", "metadata": {"ref": "refs/heads/main"}}
    if active_sha is not None:
        first_body["commit_sha"] = active_sha
    first = await _trigger(client, user, project_id, **first_body)
    assert first.status_code == 202, first.text

    second_body: dict[str, Any] = {"kind": "source", "metadata": {"ref": "refs/heads/main"}}
    if caller_sha is not None:
        second_body["commit_sha"] = caller_sha
    second = await _trigger(client, user, project_id, **second_body)
    assert second.status_code == 409, second.text
    assert second.headers["content-type"].startswith(PROBLEM_JSON)
    body = second.json()
    assert body["scan_already_in_progress"] is True
    if joins:
        assert body["active_scan_id"] == first.json()["id"]
        assert "active_scan_commit_differs" not in body
    else:
        assert "active_scan_id" not in body
        assert body["active_scan_commit_differs"] is True
    assert await _scan_count(client, project_id) == 1


@pytest.mark.usefixtures("pinned_on")
async def test_a_finished_racer_is_not_reported_as_another_commit(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When the scan holding the slot ends between the rejected insert and
    the lookup, the 409 says nothing about commits: there is nothing left to
    compare with, and the caller can simply trigger again."""
    from services import scan_service

    async def _gone(*_args: Any, **_kwargs: Any) -> None:
        return None

    user, project_id = await _seed(client)
    await _trigger(client, user, project_id, kind="source", commit_sha=SHA)
    monkeypatch.setattr(scan_service, "_active_scan_for_ref", _gone)
    second = await _trigger(client, user, project_id, kind="source", commit_sha=OTHER_SHA)
    assert second.status_code == 409, second.text
    body = second.json()
    assert "active_scan_id" not in body
    assert "active_scan_commit_differs" not in body


# ---------------------------------------------------------------------------
# The constraints hold on their own (hardening rule 8)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("column", "value", "constraint"),
    [
        ("requested_sha", "--upload-pack=x", "ck_scans_requested_sha"),
        ("requested_sha", SHA.upper(), "ck_scans_requested_sha"),
        ("scanned_sha", "a" * 39, "ck_scans_scanned_sha"),
        ("sha_source", "caller", "ck_scans_sha_source"),
    ],
)
async def test_the_database_refuses_what_the_schema_refuses(
    client: AsyncClient, column: str, value: str, constraint: str
) -> None:
    from sqlalchemy.exc import IntegrityError

    _user, project_id = await _seed(client)
    factory = await _factory(client)
    async with factory() as session:
        session.add(
            Scan(project_id=project_id, kind="source", status="succeeded", **{column: value})
        )
        with pytest.raises(IntegrityError) as caught:
            await session.commit()
    assert constraint in str(caught.value)


async def test_a_pinned_scan_cannot_record_another_commit(client: AsyncClient) -> None:
    from sqlalchemy.exc import IntegrityError

    _user, project_id = await _seed(client)
    factory = await _factory(client)
    async with factory() as session:
        session.add(
            Scan(
                project_id=project_id,
                kind="source",
                status="succeeded",
                requested_sha=SHA,
                scanned_sha=OTHER_SHA,
                sha_source="pinned",
            )
        )
        with pytest.raises(IntegrityError) as caught:
            await session.commit()
    assert "ck_scans_pinned_sha_matches" in str(caught.value)
