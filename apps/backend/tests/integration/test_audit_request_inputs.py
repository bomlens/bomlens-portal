# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What a client sends must neither leak into an audit row nor fail the write.

Account names of the registry and ticket-tracker logins are kept as hashes, and
the three request headers that become audit columns are checked before the
write. Code host connections and obligation evidence links are covered next to
their own fixtures (``test_vcs_connections.py``, ``test_obligations_api.py``).
"""

from __future__ import annotations

import hashlib
import re
import uuid
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text

from core.security import create_access_token
from models import AuditLog, User
from tests._db_required import migrate_to_head
from tests._helpers import make_organization, make_user

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
async def app():  # noqa: ANN201
    from main import app as fastapi_app

    return fastapi_app


@pytest.fixture
async def client(app) -> AsyncIterator[AsyncClient]:  # noqa: ANN001
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


def _bearer(user: User) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {create_access_token(subject=str(user.id), role='super_admin')}"
    }


async def _factory(client: AsyncClient):  # noqa: ANN202
    app = client._transport.app  # type: ignore[attr-defined]
    factory = getattr(app.state, "session_factory", None)
    if factory is None:
        from core.db import _ensure_state

        factory = _ensure_state(app)
    return factory


async def _seed(client: AsyncClient):  # noqa: ANN202
    factory = await _factory(client)
    async with factory() as session:
        org = await make_organization(session)
        admin = await make_user(session, is_superuser=True)
    return org, admin


async def _rows(client: AsyncClient, target_table: str, target_id: str) -> list[Any]:
    factory = await _factory(client)
    async with factory() as session:
        result = await session.execute(
            text(
                "SELECT action, request_id, host(ip) AS ip, user_agent, a::text AS whole "
                "FROM audit_logs a WHERE target_table = :t AND target_id = :i "
                "ORDER BY created_at"
            ),
            {"t": target_table, "i": target_id},
        )
        return list(result.all())


async def _rows_containing(client: AsyncClient, value: str) -> int:
    factory = await _factory(client)
    async with factory() as session:
        result = await session.execute(
            text("SELECT count(*) FROM audit_logs a WHERE strpos(a::text, :v) > 0"),
            {"v": value},
        )
        return int(result.scalar_one())


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


@pytest.mark.parametrize(
    ("table", "segment", "body"),
    [
        (
            "ticket_credentials",
            "ticket-credentials",
            {"host": "example.atlassian.net", "api_token": "s3cr3t-token"},
        ),
        (
            "registry_credentials",
            "registry-credentials",
            {"registry_host": "ghcr.io", "password": "s3cr3t-token"},
        ),
    ],
)
async def test_the_account_name_is_hashed_on_create_change_and_delete(
    client, monkeypatch, table: str, segment: str, body: dict[str, str]
) -> None:
    monkeypatch.delenv("CONTAINER_SCAN_ALLOWED_REGISTRIES", raising=False)
    org, admin = await _seed(client)
    url = f"/v1/admin/organizations/{org.id}/{segment}"
    first = f"first-{uuid.uuid4().hex}@planted.example"
    second = f"second-{uuid.uuid4().hex}@planted.example"

    created = await client.put(url, headers=_bearer(admin), json={**body, "username": first})
    assert created.status_code == 200, created.text
    changed = await client.put(url, headers=_bearer(admin), json={**body, "username": second})
    assert changed.status_code == 200, changed.text
    row_id = created.json()["id"]
    deleted = await client.delete(f"{url}/{row_id}", headers=_bearer(admin))
    assert deleted.status_code == 204, deleted.text

    rows = await _rows(client, table, row_id)
    assert [r.action for r in rows] == ["create", "update", "delete"]
    assert await _rows_containing(client, first) == 0
    assert await _rows_containing(client, second) == 0
    assert _sha(first) in rows[0].whole
    assert _sha(second) in rows[1].whole
    assert _sha(second) in rows[2].whole


async def _write(client: AsyncClient, headers: dict[str, Any]):  # noqa: ANN202
    """One audited write through the real app; returns (response, audit row)."""
    org, admin = await _seed(client)
    response = await client.put(
        f"/v1/admin/organizations/{org.id}/ticket-credentials",
        headers={**_bearer(admin), **headers},
        json={"host": "example.atlassian.net", "username": "bot", "api_token": "t"},
    )
    assert response.status_code == 200, response.text
    rows = await _rows(client, "ticket_credentials", response.json()["id"])
    assert len(rows) == 1
    return response, rows[0]


def _is_uuid(value: str) -> bool:
    try:
        uuid.UUID(value)
    except ValueError:
        return False
    return True


@pytest.mark.parametrize("sent", ["r", "r" * 64, "trace 1/a:b~"])
async def test_a_usable_request_id_is_kept(client, sent: str) -> None:
    response, row = await _write(client, {"X-Request-ID": sent})
    assert response.headers["x-request-id"] == sent
    assert row.request_id == sent


@pytest.mark.parametrize(
    "sent",
    [b"r" * 65, b"r" * 4000, b"abc\tdef", b"caf\xe9", b"del\x7f"],
    ids=["65", "4000", "tab", "latin1", "delete"],
)
async def test_an_unusable_request_id_is_replaced(client, sent: bytes) -> None:
    response, row = await _write(client, {"X-Request-ID": sent})
    assert _is_uuid(response.headers["x-request-id"])
    assert row.request_id == response.headers["x-request-id"]


@pytest.mark.parametrize("length", [512, 513, 5000])
async def test_the_user_agent_is_cut_to_the_column(client, length: int) -> None:
    sent = ("agent/" + "x" * length)[:length]
    _, row = await _write(client, {"User-Agent": sent})
    assert row.user_agent == sent[:512]


@pytest.mark.parametrize(
    ("sent", "stored"),
    [
        ("203.0.113.7", "203.0.113.7"),
        ("203.0.113.7, 10.0.0.1", "203.0.113.7"),
        ("2001:db8::7", "2001:db8::7"),
        ("203.0.113.7:51234", "203.0.113.7"),
        ("[2001:db8::7]:443", "2001:db8::7"),
        ("[2001:db8::7]", "2001:db8::7"),
        ("fe80::7%eth0", "fe80::7"),
        # The ASGI test transport's own client address.
        ("unknown", "127.0.0.1"),
        ("unknown, 203.0.113.7", "127.0.0.1"),
        ("203.0.113.7:port", "127.0.0.1"),
        ("999.1.1.1", "127.0.0.1"),
    ],
)
async def test_the_address_column_gets_an_address(client, sent: str, stored: str) -> None:
    _, row = await _write(client, {"X-Forwarded-For": sent})
    assert row.ip == stored


async def test_with_none_of_the_headers_the_row_is_as_before(client) -> None:
    del client.headers["user-agent"]
    response, row = await _write(client, {})
    assert _is_uuid(response.headers["x-request-id"])
    assert row.request_id == response.headers["x-request-id"]
    assert row.ip == "127.0.0.1"
    assert row.user_agent is None


# -- the query the guide gives for rows written before the masking ----------

_GUIDES = (
    "docs-site/docs/admin-guide/audit-log.md",
    "docs-site/i18n/ko/docusaurus-plugin-content-docs/current/admin-guide/audit-log.md",
)


def _guide_query(path: str) -> str:
    text_ = (Path(__file__).resolve().parents[4] / path).read_text(encoding="utf-8")
    found = re.search(
        r"<!-- docs-uat: id=audit-plaintext-before-masking [^\n]*-->\n```sql\n(.*?)\n```",
        text_,
        re.DOTALL,
    )
    assert found, path
    return found.group(1)


@pytest.mark.parametrize("guide", _GUIDES, ids=["en", "ko"])
async def test_the_guide_query_counts_exactly_the_plaintext_rows(client, guide: str) -> None:
    query = text(_guide_query(guide))
    hashed = {"sha256": "0" * 64}
    plaintext = [
        ("registry_credentials", {"username": "a@planted.example"}),
        ("ticket_credentials", {"username": "a@planted.example"}),
        ("vcs_connections", {"token_username": "bot"}),
        ("oauth_identities", {"avatar_url": "https://example.test/a.png"}),
        ("obligation_fulfilments", {"evidence_url": "https://tok@example.test/x"}),
        ("obligation_fulfilments", {"evidence_url": " HTTP://a:b@example.test"}),
        ("obligation_fulfilments", {"evidence_url": "tok@example.test/x"}),
        ("obligation_fulfilments", {"evidence_url": "ssh://a:b@example.test/x"}),
        ("obligation_fulfilments", {"evidence_url": "https://example.test/x?sig=tok"}),
        ("obligation_fulfilments", {"evidence_url": "https://a:b#c@example.test/x"}),
        ("oauth_identities", {"provider_user_id": "12345"}),
    ]
    clean = [
        ("registry_credentials", {"username": hashed}),
        ("ticket_credentials", {"username": None}),
        ("vcs_connections", {"token_username": hashed}),
        ("oauth_identities", {"avatar_url": None}),
        ("oauth_identities", {"avatar_url": "***"}),
        ("obligation_fulfilments", {"evidence_url": "https://***@example.test/x"}),
        ("obligation_fulfilments", {"evidence_url": "***@example.test/x"}),
        ("obligation_fulfilments", {"evidence_url": "https://example.test/@user/x"}),
        ("oauth_identities", {"provider_user_id": "***"}),
        ("obligation_fulfilments", {"status": "done"}),
        ("projects", {"username": "not one of the tables"}),
    ]
    factory = await _factory(client)
    async with factory() as session:
        before = (await session.execute(query)).scalar_one()
        for table, diff in plaintext + clean:
            session.add(AuditLog(action="update", target_table=table, diff=diff))
        await session.flush()
        after = (await session.execute(query)).scalar_one()
        # audit_logs refuses DELETE, so the planted rows are never committed.
        await session.rollback()
    assert after - before == len(plaintext)
