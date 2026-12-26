# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``POST /v1/admin/users/{id}/password-reset`` emails a working link.

Every request goes over HTTP against PostgreSQL. The broker is replaced at the
call that queues the task; the queued arguments are then run through the real task
against an SMTP server on this machine.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import socketserver
import threading
import uuid
from collections.abc import AsyncIterator, Callable, Iterator
from datetime import UTC, datetime, timedelta
from email import message_from_string
from typing import Any

import pytest
import structlog
from httpx import ASGITransport, AsyncClient, Response
from kombu.exceptions import OperationalError
from sqlalchemy import select, text, update

from models import AuditLog, Membership, PasswordResetToken, TaskRun, User
from tests._db_required import migrate_to_head
from tests._helpers import (
    ask_for_reset,
    make_membership,
    make_organization,
    make_team,
    make_user,
    strong_password,
    unique_suffix,
)
from tests.integration.admin.test_admin_users_api import _bearer_for, _factory

PROBLEM_JSON = "application/problem+json"
ERRORS = "https://docs.trustedoss.io/errors/password-reset-"

pytestmark = pytest.mark.integration


class _Queue:
    """What reached the broker. ``fail`` makes the broker unreachable."""

    def __init__(self) -> None:
        self.calls: list[tuple[Any, ...]] = []
        self.fail: Exception | None = None

    def delay(self, *args: Any) -> None:
        if self.fail is not None:
            raise self.fail
        self.calls.append(args)

    def token(self, index: int = -1) -> str:
        url: str = self.calls[index][1]["reset_url"]
        return url.partition("#token=")[2]


def _replace_broker(monkeypatch: pytest.MonkeyPatch, receive: Callable[..., None]) -> None:
    from tasks.notify import send_notification_task

    def _publish(task: Any, *args: Any) -> None:
        assert task is send_notification_task
        receive(*args)

    monkeypatch.setattr("tasks.publish.publish_within_limits", _publish)


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RATELIMIT_DISABLED", "1")
    monkeypatch.setenv("SMTP_HOST", "127.0.0.1")
    monkeypatch.setenv("PASSWORD_RESET_BASE_URL", "https://portal.example")
    monkeypatch.setenv("PASSWORD_RESET_EMAIL_COOLDOWN_SECONDS", "300")


@pytest.fixture
def queue(monkeypatch: pytest.MonkeyPatch) -> _Queue:
    seen = _Queue()
    _replace_broker(monkeypatch, seen.delay)
    return seen


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


@pytest.fixture
async def factory(client: AsyncClient) -> Any:
    return await _factory(client)


async def _people(factory: Any, **fields: Any) -> tuple[User, User]:
    """The person being helped, and the administrator."""
    async with factory() as session:
        target = await make_user(session)
        admin = await make_user(session, is_superuser=True)
        if fields:
            await session.execute(update(User).where(User.id == target.id).values(**fields))
            await session.commit()
    return target, admin


async def _send(client: AsyncClient, target_id: uuid.UUID, admin: User) -> Response:
    return await client.post(
        f"/v1/admin/users/{target_id}/password-reset", headers=_bearer_for(admin)
    )


async def _consume(client: AsyncClient, token: str) -> int:
    response = await client.post(
        "/auth/reset-password", json={"token": token, "new_password": strong_password()}
    )
    return response.status_code


async def _tokens(factory: Any, user_id: uuid.UUID) -> list[PasswordResetToken]:
    async with factory() as session:
        stmt = (
            select(PasswordResetToken)
            .where(PasswordResetToken.user_id == user_id)
            .order_by(PasswordResetToken.created_at)
        )
        return list((await session.execute(stmt)).scalars())


async def _own_link(
    client: AsyncClient, factory: Any, queue: _Queue, target: User, *, age: timedelta
) -> str:
    """A link the person asked for themselves, issued ``age`` ago."""
    response = await ask_for_reset(client, target.email)
    assert response.status_code == 204
    token = queue.token()
    queue.calls.clear()
    async with factory() as session:
        await session.execute(
            update(PasswordResetToken)
            .where(PasswordResetToken.user_id == target.id)
            .values(created_at=PasswordResetToken.created_at - age)
        )
        await session.commit()
    return token


# ---------------------------------------------------------------------------
# Sent
# ---------------------------------------------------------------------------


async def test_the_queued_link_resets_the_password(
    client: AsyncClient, factory: Any, queue: _Queue
) -> None:
    target, admin = await _people(factory)

    response = await _send(client, target.id, admin)

    assert response.status_code == 204
    assert response.content == b""
    assert len(queue.calls) == 1
    kind, context, channels, recipients = queue.calls[0]
    assert (kind, channels, recipients) == ("password_reset", ["email"], [target.email])
    assert context["reset_url"].startswith("https://portal.example/reset-password#token=")
    assert context["expires_minutes"] == "60"
    [row] = await _tokens(factory, target.id)
    assert row.token_hash.startswith("$2")
    assert abs(row.expires_at - row.created_at - timedelta(hours=1)) < timedelta(minutes=1)
    assert await _consume(client, queue.token()) == 204
    assert await _consume(client, queue.token()) == 422


async def test_the_administrators_link_is_the_one_the_public_page_sends(
    client: AsyncClient, factory: Any, queue: _Queue
) -> None:
    """Same kind, channel, recipient, context keys, URL shape and lifetime."""
    target, admin = await _people(factory)
    await ask_for_reset(client, target.email)
    async with factory() as session:
        await session.execute(
            update(PasswordResetToken)
            .where(PasswordResetToken.user_id == target.id)
            .values(created_at=PasswordResetToken.created_at - timedelta(minutes=6))
        )
        await session.commit()
    assert (await _send(client, target.id, admin)).status_code == 204

    public, sent = queue.calls
    token = re.compile(r"token=[0-9a-f]{32}\.[\w-]{43}$")
    shape = [
        (kind, {**context, "reset_url": token.sub("token=", context["reset_url"])}, channels, to)
        for kind, context, channels, to in (public, sent)
    ]
    assert shape[0] == shape[1]
    assert shape[0][1]["reset_url"].endswith("token=")
    assert queue.token(0) != queue.token(1)


async def test_a_new_link_replaces_the_one_the_person_had(
    client: AsyncClient, factory: Any, queue: _Queue
) -> None:
    target, admin = await _people(factory)
    old = await _own_link(client, factory, queue, target, age=timedelta(minutes=6))

    assert (await _send(client, target.id, admin)).status_code == 204

    assert await _consume(client, old) == 422
    assert await _consume(client, queue.token()) == 204


async def test_the_audit_rows_name_the_administrator_and_not_the_link(
    client: AsyncClient, factory: Any, queue: _Queue
) -> None:
    target, admin = await _people(factory)
    await _own_link(client, factory, queue, target, age=timedelta(minutes=6))
    assert (await _send(client, target.id, admin)).status_code == 204

    async with factory() as session:
        rows = list(
            (
                await session.execute(select(AuditLog).where(AuditLog.actor_user_id == admin.id))
            ).scalars()
        )
    # The new token, and the earlier link retired.
    assert sorted((row.target_table, row.action) for row in rows) == [
        ("password_reset_tokens", "create"),
        ("password_reset_tokens", "update"),
    ]
    [created] = [row for row in rows if row.action == "create"]
    assert created.diff["user_id"] == str(target.id)
    assert created.diff["token_hash"] == "***"
    recorded = json.dumps([row.diff for row in rows])
    for secret in (queue.token(), "reset-password", target.email):
        assert secret not in recorded


# ---------------------------------------------------------------------------
# Delivered: the real task and an SMTP server
# ---------------------------------------------------------------------------


class _Smtp(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self) -> None:
        self.received: list[tuple[list[str], str]] = []
        super().__init__(("127.0.0.1", 0), _SmtpSession)


class _SmtpSession(socketserver.StreamRequestHandler):
    server: _Smtp

    def _reply(self, line: str) -> None:
        self.wfile.write(f"{line}\r\n".encode())

    def handle(self) -> None:
        self._reply("220 localhost")
        recipients: list[str] = []
        while raw := self.rfile.readline():
            line = raw.decode().strip()
            verb = line[:4].upper()
            if verb == "RCPT":
                recipients.append(line.partition("<")[2].partition(">")[0])
                self._reply("250 ok")
            elif verb == "DATA":
                self._reply("354 go ahead")
                body = b""
                while (chunk := self.rfile.readline()) != b".\r\n":
                    body += chunk
                self.server.received.append((recipients, body.decode()))
                recipients = []
                self._reply("250 ok")
            elif verb == "QUIT":
                self._reply("221 bye")
                return
            else:
                self._reply("250 ok")


@pytest.fixture
def smtp(monkeypatch: pytest.MonkeyPatch) -> Iterator[_Smtp]:
    server = _Smtp()
    monkeypatch.setenv("SMTP_PORT", str(server.server_address[1]))
    monkeypatch.setenv("SMTP_USE_STARTTLS", "false")
    for name in ("SMTP_USER", "SMTP_PASSWORD"):
        monkeypatch.delenv(name, raising=False)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


async def test_the_mail_goes_to_the_account_and_leaves_no_trace_of_the_link(
    client: AsyncClient,
    factory: Any,
    queue: _Queue,
    smtp: _Smtp,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    capfd: pytest.CaptureFixture[str],
) -> None:
    import services.notification_routing_service as routing
    from tasks import ticket_webhook
    from tasks.notify import send_notification_task

    # A tracker that takes every event, and a rule that matches every event.
    tickets: list[Any] = []
    monkeypatch.setenv("TICKET_WEBHOOK_URL", "https://tracker.example/hook")
    monkeypatch.setenv("TICKET_WEBHOOK_EVENTS", "password_reset")
    monkeypatch.setattr(
        ticket_webhook.post_ticket_event_task, "delay", lambda *a: tickets.append(a)
    )
    monkeypatch.setattr(
        routing,
        "resolve_extra_delivery_sync",
        lambda *_a, **_k: routing.ExtraDelivery(
            channels=["slack", "teams"], recipients=["someone-else@example.com"]
        ),
    )
    caplog.set_level(logging.DEBUG)
    # Replaced rather than configured: every event, before anything masks it.
    events: list[Any] = []

    def _keep(_logger: Any, _name: str, event: Any) -> Any:
        events.append(dict(event))
        raise structlog.DropEvent

    before = structlog.get_config()["processors"]
    kept = list(before)
    before[:] = [_keep]
    task_id = f"reset-{unique_suffix()}"
    try:
        target, admin = await _people(factory)
        assert (await _send(client, target.id, admin)).status_code == 204
        [args] = queue.calls
        assert args[1].get("project_id") is None
        # Through Celery's own runner, so the run history is written too.
        outcome = await asyncio.to_thread(
            lambda: send_notification_task.apply(args=args, task_id=task_id)
        )
        assert outcome.successful(), outcome.result
    finally:
        before[:] = kept

    [(recipients, raw)] = smtp.received
    assert recipients == [target.email]
    message = message_from_string(raw)
    assert message["To"] == target.email
    bodies = [
        part.get_payload(decode=True).decode()  # type: ignore[union-attr]
        for part in message.walk()
        if not part.is_multipart()
    ]
    assert any(args[1]["reset_url"] in body for body in bodies)
    assert tickets == []

    async with factory() as session:
        runs = list(
            (
                await session.execute(select(TaskRun).where(TaskRun.celery_task_id == task_id))
            ).scalars()
        )
        history = [
            (run.task_name, run.outcome, run.skipped_reason, run.result, run.error)
            for run in runs
        ]
    assert [entry[:2] for entry in history] == [("trustedoss.send_notification", "succeeded")]

    # The logs that prove the run was seen at all, then what they must not hold.
    names = {event.get("event") for event in events}
    assert "admin.user.password_reset_email_queued" in names
    assert "email_batch_connect" in names
    out, err = capfd.readouterr()
    written = "\n".join([repr(events), repr(history), repr(outcome.result), caplog.text, out, err])
    for secret in (queue.token(), "reset-password#token", target.email):
        assert secret not in written

    assert await _consume(client, queue.token()) == 204


# ---------------------------------------------------------------------------
# Not sent
# ---------------------------------------------------------------------------


async def _make_external_account(session: Any) -> User:
    """An account made by its first external sign-in, by the code that makes it."""
    from integrations.oauth.base import OAuthUserInfo
    from services.oauth_service import _resolve_or_create_user

    suffix = unique_suffix()
    user, _identity = await _resolve_or_create_user(
        session,
        info=OAuthUserInfo(
            provider="github",
            provider_user_id=f"gh-{suffix}",
            email=f"external-{suffix}@example.com",
            full_name=None,
            avatar_url=None,
        ),
    )
    await session.commit()
    return user


REFUSALS = {
    "inactive": (409, "account-inactive", "password_reset_account_inactive"),
    "no_password": (409, "external-sign-in", "password_reset_external_sign_in"),
    "external": (409, "external-sign-in", "password_reset_external_sign_in"),
    "no_mail": (503, "mail-not-configured", "password_reset_mail_not_configured"),
    "recent": (429, "recently-sent", "password_reset_recently_sent"),
}


async def _arrange(
    case: str,
    client: AsyncClient,
    factory: Any,
    queue: _Queue,
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[User, User, str]:
    """A user in the given state who already has a working link."""
    target, admin = await _people(factory)
    if case == "external":
        async with factory() as session:
            target = await _make_external_account(session)
    age = timedelta(minutes=1 if case == "recent" else 6)
    link = await _own_link(client, factory, queue, target, age=age)
    states: dict[str, dict[str, Any]] = {
        "inactive": {"is_active": False},
        "no_password": {"hashed_password": "!"},
    }
    changes = states.get(case, {})
    if changes:
        async with factory() as session:
            await session.execute(update(User).where(User.id == target.id).values(**changes))
            await session.commit()
    if case == "no_mail":
        monkeypatch.setenv("SMTP_HOST", "")
    return target, admin, link


@pytest.mark.parametrize("case", sorted(REFUSALS))
async def test_a_refusal_says_why_and_leaves_the_existing_link(
    client: AsyncClient,
    factory: Any,
    queue: _Queue,
    monkeypatch: pytest.MonkeyPatch,
    case: str,
) -> None:
    target, admin, link = await _arrange(case, client, factory, queue, monkeypatch)
    status, type_suffix, reason = REFUSALS[case]

    response = await _send(client, target.id, admin)

    assert response.status_code == status, response.text
    assert response.headers["content-type"].startswith(PROBLEM_JSON)
    body = response.json()
    assert body["type"] == ERRORS + type_suffix
    assert body["reason"] == reason
    assert body["status"] == status and body["instance"].endswith("/password-reset")
    assert target.email not in response.text
    if case == "recent":
        # One of the five minutes has passed.
        assert 200 < body["retry_after_seconds"] <= 240
        assert response.headers["Retry-After"] == str(body["retry_after_seconds"])
    else:
        assert "Retry-After" not in response.headers
    assert queue.calls == []
    assert len(await _tokens(factory, target.id)) == 1

    if case == "inactive":
        async with factory() as session:
            await session.execute(update(User).where(User.id == target.id).values(is_active=True))
            await session.commit()
    assert await _consume(client, link) == 204


async def test_an_account_with_both_a_password_and_a_provider_is_sent_a_link(
    client: AsyncClient, factory: Any, queue: _Queue
) -> None:
    """A provider linked later, and an external account that chose a password."""
    from models import OAuthIdentity

    linked, admin = await _people(factory)
    async with factory() as session:
        session.add(
            OAuthIdentity(
                user_id=linked.id,
                provider="github",
                provider_user_id=f"gh-{unique_suffix()}",
                email=linked.email,
            )
        )
        await session.commit()
        external = await _make_external_account(session)
    own = await _own_link(client, factory, queue, external, age=timedelta(minutes=6))
    assert await _consume(client, own) == 204

    for person in (linked, external):
        assert (await _send(client, person.id, admin)).status_code == 204
    assert [call[3] for call in queue.calls] == [[linked.email], [external.email]]


async def test_the_public_page_still_sends_to_an_external_account(
    client: AsyncClient, factory: Any, queue: _Queue
) -> None:
    async with factory() as session:
        external = await _make_external_account(session)
    await ask_for_reset(client, external.email)
    assert [call[3] for call in queue.calls] == [[external.email]]


async def test_a_service_account_is_the_same_404_as_an_unknown_user(
    client: AsyncClient, factory: Any, queue: _Queue
) -> None:
    target, admin = await _people(factory, is_service_account=True)
    unknown = uuid.uuid4()

    answers = []
    for user_id in (target.id, unknown):
        response = await _send(client, user_id, admin)
        lookup = await client.get(f"/v1/admin/users/{user_id}", headers=_bearer_for(admin))
        assert response.status_code == lookup.status_code == 404
        body, looked_up = response.json(), lookup.json()
        body.pop("instance"), looked_up.pop("instance")
        assert body == looked_up
        answers.append({**body, "detail": body["detail"].replace(str(user_id), "")})
    assert answers[0] == answers[1]
    assert queue.calls == []
    assert await _tokens(factory, target.id) == []


@pytest.mark.parametrize("case", ["sendable", "queue_down", *sorted(REFUSALS)])
async def test_nobody_else_learns_the_state_of_an_account(
    client: AsyncClient,
    factory: Any,
    queue: _Queue,
    monkeypatch: pytest.MonkeyPatch,
    case: str,
) -> None:
    """The refusal comes first, and is the one an unknown user gets."""
    target, _admin, _link = await _arrange(case, client, factory, queue, monkeypatch)
    if case == "queue_down":
        queue.fail = OperationalError("connection refused")
    async with factory() as session:
        team = await make_team(session, organization=await make_organization(session))
        callers = []
        for role in ("viewer", "developer", "group_admin"):
            caller = await make_user(session)
            await make_membership(session, user=caller, team=team, role=role)
            session.add(Membership(user_id=target.id, team_id=team.id, role="developer"))
            callers.append(caller)
            await session.commit()
            team = await make_team(session, organization=await make_organization(session))

    for caller in callers:
        seen = await _send(client, target.id, caller)
        unknown = await _send(client, uuid.uuid4(), caller)
        assert seen.status_code == unknown.status_code == 404
        assert {**seen.json(), "instance": ""} == {**unknown.json(), "instance": ""}
        assert "reason" not in seen.json()
    anonymous = await client.post(f"/v1/admin/users/{target.id}/password-reset")
    assert anonymous.status_code == 401
    assert queue.calls == []


# ---------------------------------------------------------------------------
# The queue is down
# ---------------------------------------------------------------------------


async def test_an_unreachable_queue_is_not_reported_as_sent(
    client: AsyncClient, factory: Any, queue: _Queue
) -> None:
    target, admin = await _people(factory)
    link = await _own_link(client, factory, queue, target, age=timedelta(minutes=6))
    queue.fail = OperationalError(f"could not publish to {target.email}")

    with structlog.testing.capture_logs() as events:
        response = await _send(client, target.id, admin)

    assert response.status_code == 503
    assert response.headers["content-type"].startswith(PROBLEM_JSON)
    assert response.json()["type"] == ERRORS + "queue-unavailable"
    assert response.json()["reason"] == "password_reset_queue_unavailable"
    assert target.email not in response.text
    assert target.email not in repr(events)
    own, failed = await _tokens(factory, target.id)
    assert own.invalidated_at is None
    assert failed.invalidated_at is not None

    # The failed attempt does not count as a recent link.
    queue.fail = None
    assert (await _send(client, target.id, admin)).status_code == 204
    assert await _consume(client, link) == 422
    assert await _consume(client, queue.token()) == 204


async def test_the_existing_link_works_after_a_failed_request(
    client: AsyncClient, factory: Any, queue: _Queue
) -> None:
    target, admin = await _people(factory)
    link = await _own_link(client, factory, queue, target, age=timedelta(minutes=6))
    queue.fail = OperationalError("connection refused")
    assert (await _send(client, target.id, admin)).status_code == 503
    assert await _consume(client, link) == 204


# ---------------------------------------------------------------------------
# Two requests at once
# ---------------------------------------------------------------------------


async def test_two_requests_at_once_send_one_link(
    client: AsyncClient, factory: Any, queue: _Queue
) -> None:
    target, admin = await _people(factory)
    link = await _own_link(client, factory, queue, target, age=timedelta(minutes=6))

    responses = await asyncio.gather(*(_send(client, target.id, admin) for _ in range(2)))

    assert sorted(response.status_code for response in responses) == [204, 429]
    assert len(queue.calls) == 1
    assert await _consume(client, link) == 422
    assert await _consume(client, queue.token()) == 204


@pytest.mark.parametrize("second_is_queued", [True, False])
async def test_overlapping_requests_leave_the_newest_queued_link(
    client: AsyncClient,
    factory: Any,
    queue: _Queue,
    monkeypatch: pytest.MonkeyPatch,
    second_is_queued: bool,
) -> None:
    """The first request is held at the broker until the second has finished."""
    monkeypatch.setenv("PASSWORD_RESET_EMAIL_COOLDOWN_SECONDS", "0")
    target, admin = await _people(factory)
    own = await _own_link(client, factory, queue, target, age=timedelta(minutes=6))
    first_is_waiting, release = threading.Event(), threading.Event()

    def _delay(*args: Any) -> None:
        if not first_is_waiting.is_set():
            queue.calls.append(args)
            first_is_waiting.set()
            assert release.wait(30)
        elif second_is_queued:
            queue.calls.append(args)
        else:
            raise OperationalError("connection refused")

    _replace_broker(monkeypatch, _delay)
    first = asyncio.create_task(_send(client, target.id, admin))
    try:
        assert await asyncio.to_thread(first_is_waiting.wait, 30)
        second = await _send(client, target.id, admin)
    finally:
        release.set()
    assert (await first).status_code == 204
    assert second.status_code == (204 if second_is_queued else 503)

    live = [row for row in await _tokens(factory, target.id) if row.invalidated_at is None]
    assert len(live) == 1
    assert await _consume(client, own) == 422
    if second_is_queued:
        assert await _consume(client, queue.token(0)) == 422
    assert await _consume(client, queue.token(-1)) == 204


async def test_two_live_links_do_not_break_the_public_request(
    client: AsyncClient, factory: Any, queue: _Queue
) -> None:
    """Between queueing the new link and retiring the old one there are two."""
    target, _admin = await _people(factory)
    async with factory() as session:
        for _ in range(2):
            session.add(
                PasswordResetToken(
                    user_id=target.id,
                    token_hash="$2b$12$" + "x" * 53,
                    expires_at=datetime.now(tz=UTC) + timedelta(hours=1),
                )
            )
        await session.commit()
    response = await ask_for_reset(client, target.email)
    assert response.status_code == 204
    assert response.headers["Retry-After"] == "300"
    assert queue.calls == []


async def test_the_lock_is_not_held_while_the_mail_is_queued(
    client: AsyncClient, factory: Any, queue: _Queue, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Signing in takes the same row lock; a slow broker must not block it."""
    target, admin = await _people(factory)
    waiting, release = threading.Event(), threading.Event()

    def _delay(*args: Any) -> None:
        waiting.set()
        assert release.wait(30)

    _replace_broker(monkeypatch, _delay)
    request = asyncio.create_task(_send(client, target.id, admin))
    try:
        assert await asyncio.to_thread(waiting.wait, 30)
        async with factory() as session:
            await session.execute(
                text("SELECT id FROM users WHERE id = :id FOR UPDATE NOWAIT"), {"id": target.id}
            )
    finally:
        release.set()
    assert (await request).status_code == 204
