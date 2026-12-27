# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``POST /auth/forgot-password`` answers first and handles the request after.

Every request gets the same answer, no answer waits for the queue, and what
the request leaves behind is right once it has been handled. The broker is
replaced at the call that queues the email; that call itself is tested in
``test_publish_within_limits.py``.
"""

from __future__ import annotations

import ast
import asyncio
import threading
import uuid
from collections.abc import AsyncIterator, Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
import structlog
from httpx import ASGITransport, AsyncClient, Response
from kombu.exceptions import OperationalError
from sqlalchemy import select, text, update

from core.security import verify_password_async
from models import AuditLog, PasswordResetToken, User
from services import password_reset_requests
from services.password_reset_requests import ResetRequests, reset_requests
from services.password_reset_service import new_reset_link
from tests._db_required import migrate_to_head
from tests._helpers import ask_for_reset, make_user, strong_password, unique_suffix
from tests.integration.admin.test_admin_password_reset_mail import _make_external_account
from tests.integration.admin.test_admin_users_api import _factory

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _environment(monkeypatch: pytest.MonkeyPatch) -> None:
    from core.ratelimit import limiter

    # The environment switch is read once, when the module is first imported.
    monkeypatch.setattr(limiter, "enabled", False)
    monkeypatch.setenv("PASSWORD_RESET_EMAIL_COOLDOWN_SECONDS", "300")


class _Broker:
    """Records what was queued. ``receive`` may be replaced to fail or wait."""

    def __init__(self) -> None:
        self.calls: list[tuple[Any, ...]] = []
        self.contexts: list[dict[str, Any]] = []
        self.receive: Callable[[], None] = lambda: None

    def publish(self, _task: Any, *args: Any) -> None:
        self.receive()
        self.contexts.append(dict(structlog.contextvars.get_contextvars()))
        self.calls.append(args)

    def token(self, index: int = -1) -> str:
        url: str = self.calls[index][1]["reset_url"]
        return url.partition("#token=")[2]


@pytest.fixture
def broker(monkeypatch: pytest.MonkeyPatch) -> _Broker:
    seen = _Broker()
    monkeypatch.setattr("tasks.publish.publish_within_limits", seen.publish)
    return seen


class _Held:
    """A broker that does not answer until ``release`` is set."""

    def __init__(self, broker: _Broker) -> None:
        self.release = threading.Event()
        self.waiting = threading.Semaphore(0)
        broker.receive = self._wait

    def _wait(self) -> None:
        self.waiting.release()
        assert self.release.wait(30)

    async def reached(self, count: int = 1) -> None:
        for _ in range(count):
            async with asyncio.timeout(15):
                while not self.waiting.acquire(blocking=False):
                    await asyncio.sleep(0.01)


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


@pytest.fixture
async def factory(client: AsyncClient) -> Any:
    return await _factory(client)


async def _person(factory: Any, **fields: Any) -> User:
    async with factory() as session:
        user = await make_user(session)
        if fields:
            await session.execute(update(User).where(User.id == user.id).values(**fields))
            await session.commit()
    return user


async def _links(factory: Any, user: User, count: int) -> list[str]:
    links = []
    async with factory() as session:
        for _ in range(count):
            link = await new_reset_link()
            session.add(link.row(user_id=user.id))
            links.append(link.token)
        await session.commit()
    return links


async def _tokens(factory: Any, user: User) -> list[PasswordResetToken]:
    async with factory() as session:
        stmt = (
            select(PasswordResetToken)
            .where(PasswordResetToken.user_id == user.id)
            .order_by(PasswordResetToken.created_at)
        )
        return list((await session.execute(stmt)).scalars())


async def _age_links(factory: Any, user: User) -> None:
    async with factory() as session:
        await session.execute(
            update(PasswordResetToken)
            .where(PasswordResetToken.user_id == user.id)
            .values(created_at=PasswordResetToken.created_at - timedelta(minutes=6))
        )
        await session.commit()


async def _consume(client: AsyncClient, link: str) -> int:
    response = await client.post(
        "/auth/reset-password", json={"token": link, "new_password": strong_password()}
    )
    return response.status_code


def _post(client: AsyncClient, email: str) -> Any:
    return client.post("/auth/forgot-password", json={"email": email})


# ---------------------------------------------------------------------------
# One answer
# ---------------------------------------------------------------------------


def _whole(response: Response) -> tuple[int, bytes, list[tuple[str, str]]]:
    """Status, body and every header, in order.

    ``X-Request-ID`` is left out: it names the request, so it differs between
    any two of them.
    """
    headers = [(k, v) for k, v in response.headers.multi_items() if k != "x-request-id"]
    return response.status_code, response.content, headers


@pytest.mark.parametrize("cooldown", ["300", "0"])
async def test_every_request_gets_the_same_answer(
    client: AsyncClient,
    factory: Any,
    broker: _Broker,
    monkeypatch: pytest.MonkeyPatch,
    cooldown: str,
) -> None:
    monkeypatch.setenv("PASSWORD_RESET_EMAIL_COOLDOWN_SECONDS", cooldown)
    person = await _person(factory)
    async with factory() as session:
        external = await _make_external_account(session)
    unreachable = await _person(factory)
    addresses = {
        "unknown": f"nobody-{unique_suffix()}@example.com",
        "first": person.email,
        "again": person.email,
        "inactive": (await _person(factory, is_active=False)).email,
        "service account": (await _person(factory, is_service_account=True)).email,
        "external sign-in": external.email,
        "made without a password": (await _person(factory, hashed_password="!")).email,
    }

    answers = {case: _whole(await ask_for_reset(client, to)) for case, to in addresses.items()}
    sent = len(broker.calls)

    def _refuse() -> None:
        raise OperationalError("connection refused")

    broker.receive = _refuse
    answers["queue unreachable"] = _whole(await ask_for_reset(client, unreachable.email))

    expected = answers["unknown"]
    assert expected[:2] == (204, b"")
    assert dict(expected[2]).get("retry-after") == ("300" if cooldown == "300" else None)
    assert answers == dict.fromkeys(answers, expected)
    # The states really were different: these are the ones that get an email.
    assert sent == (3 if cooldown == "300" else 4)


async def test_the_answer_does_not_wait_for_the_queue(
    client: AsyncClient, factory: Any, broker: _Broker
) -> None:
    held = _Held(broker)
    person = await _person(factory)
    try:
        response = await asyncio.wait_for(_post(client, person.email), 10)
        assert response.status_code == 204
        await held.reached()
        # Nor does anything else, while the queue has still not answered.
        assert (await asyncio.wait_for(client.get("/health"), 10)).status_code == 200
        assert broker.calls == []
    finally:
        held.release.set()
    await reset_requests(client._transport.app).settle()  # type: ignore[attr-defined]
    assert [call[3] for call in broker.calls] == [[person.email]]


async def test_the_answer_does_not_wait_for_the_database(
    client: AsyncClient, factory: Any, broker: _Broker
) -> None:
    person = await _person(factory)
    async with factory() as other:
        await other.execute(
            text("SELECT id FROM users WHERE id = :id FOR UPDATE"), {"id": person.id}
        )
        response = await asyncio.wait_for(_post(client, person.email), 10)
        assert response.status_code == 204
        assert broker.calls == []
    await reset_requests(client._transport.app).settle()  # type: ignore[attr-defined]
    assert len(broker.calls) == 1


async def test_waiting_for_the_queue_leaves_the_shared_threads_free(
    client: AsyncClient, factory: Any, broker: _Broker
) -> None:
    """Password checks run in the loop's own threads. Here there is one."""
    asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(1))
    held = _Held(broker)
    people = [await _person(factory) for _ in range(password_reset_requests._RUNNING + 2)]
    for person in people:
        assert (await _post(client, person.email)).status_code == 204
    try:
        await held.reached(password_reset_requests._RUNNING)
        assert not await asyncio.wait_for(verify_password_async("x", "$2b$04$" + "a" * 53), 10)
        # And no more than that many are being handled.
        assert not held.waiting.acquire(blocking=False)
    finally:
        held.release.set()
    await reset_requests(client._transport.app).settle()  # type: ignore[attr-defined]
    assert sorted(call[3][0] for call in broker.calls) == sorted(p.email for p in people)


async def test_requests_beyond_the_limit_are_dropped_with_the_same_answer(
    client: AsyncClient, factory: Any, broker: _Broker, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(password_reset_requests, "_WAITING", 1)
    held = _Held(broker)
    people = [await _person(factory) for _ in range(password_reset_requests._RUNNING + 2)]
    try:
        answers = [_whole(await _post(client, person.email)) for person in people]
        assert len(set(map(repr, answers))) == 1
    finally:
        held.release.set()
    await reset_requests(client._transport.app).settle()  # type: ignore[attr-defined]
    assert sorted(c[3][0] for c in broker.calls) == sorted(p.email for p in people[:-1])


# ---------------------------------------------------------------------------
# What the request leaves behind
# ---------------------------------------------------------------------------


async def test_the_email_is_queued_once_and_its_link_works(
    client: AsyncClient, factory: Any, broker: _Broker
) -> None:
    person = await _person(factory)
    await ask_for_reset(client, person.email)

    [(kind, _context, channels, recipients)] = broker.calls
    assert (kind, channels, recipients) == ("password_reset", ["email"], [person.email])
    assert await _consume(client, broker.token()) == 204


async def test_two_requests_at_once_queue_one_email(
    client: AsyncClient, factory: Any, broker: _Broker
) -> None:
    person = await _person(factory)
    await asyncio.gather(*(ask_for_reset(client, person.email) for _ in range(2)))

    assert len(broker.calls) == 1
    assert len(await _tokens(factory, person)) == 1
    assert await _consume(client, broker.token()) == 204


async def test_a_failed_queue_keeps_the_earlier_link_and_the_next_request_is_sent(
    client: AsyncClient, factory: Any, broker: _Broker
) -> None:
    person = await _person(factory)
    await ask_for_reset(client, person.email)
    earlier = broker.token()
    await _age_links(factory, person)

    def _refuse() -> None:
        raise OperationalError(f"could not publish to {person.email}")

    broker.receive = _refuse
    with structlog.testing.capture_logs() as logs:
        await ask_for_reset(client, person.email)
    [failed] = [e for e in logs if e["event"] == "password_reset_email_enqueue_failed"]
    assert failed["error_type"] == "OperationalError"
    assert person.email not in str(logs)
    first, second = await _tokens(factory, person)
    assert first.invalidated_at is None and second.invalidated_at is not None

    broker.receive = lambda: None
    broker.calls.clear()
    await ask_for_reset(client, person.email)
    assert len(broker.calls) == 1
    # The earlier link worked until this one was queued.
    assert (await _tokens(factory, person))[0].invalidated_at is not None
    assert await _consume(client, earlier) == 422
    assert await _consume(client, broker.token()) == 204


async def test_a_failed_queue_leaves_the_earlier_link_usable(
    client: AsyncClient, factory: Any, broker: _Broker
) -> None:
    person = await _person(factory)
    await ask_for_reset(client, person.email)
    earlier = broker.token()
    await _age_links(factory, person)

    def _refuse() -> None:
        raise OperationalError("connection refused")

    broker.receive = _refuse
    await ask_for_reset(client, person.email)
    assert await _consume(client, earlier) == 204


async def test_the_audit_and_log_context_is_that_of_the_request(
    client: AsyncClient, factory: Any, broker: _Broker
) -> None:
    person = await _person(factory)
    request_id = str(uuid.uuid4())
    response = await client.post(
        "/auth/forgot-password",
        json={"email": person.email},
        headers={"User-Agent": "reset-test/1", "X-Request-ID": request_id},
    )
    # Another request in between must not lend its own.
    await client.get("/health", headers={"User-Agent": "other/1"})
    await reset_requests(client._transport.app).settle()  # type: ignore[attr-defined]

    [token] = await _tokens(factory, person)
    async with factory() as session:
        stmt = select(AuditLog).where(
            AuditLog.target_table == "password_reset_tokens",
            AuditLog.target_id == str(token.id),
        )
        [row] = (await session.execute(stmt)).scalars().all()
    assert row.actor_user_id is None
    assert row.user_agent == "reset-test/1"
    assert row.ip is not None
    assert str(row.request_id) == response.headers["x-request-id"] == request_id
    assert broker.contexts[0]["request_id"] == request_id


async def test_an_unexpected_error_is_logged_by_type_only(client: AsyncClient) -> None:
    def _broken() -> Any:
        raise RuntimeError("someone@example.com")

    requests = ResetRequests(_broken)  # type: ignore[arg-type]
    with structlog.testing.capture_logs() as logs:
        requests.submit("someone@example.com")
        await requests.settle()
    [entry] = logs
    assert entry["event"] == "password_reset_request_failed"
    assert entry["error_type"] == "RuntimeError"
    assert "someone" not in str(entry)
    await requests.close()


async def test_closing_finishes_what_was_started_and_drops_the_rest(
    client: AsyncClient, factory: Any, broker: _Broker
) -> None:
    held = _Held(broker)
    people = [await _person(factory) for _ in range(password_reset_requests._RUNNING + 2)]
    requests = ResetRequests(factory)
    for person in people:
        requests.submit(person.email)
    await held.reached(password_reset_requests._RUNNING)
    with structlog.testing.capture_logs() as logs:
        closing = asyncio.create_task(requests.close())
        await asyncio.sleep(0)
        assert not closing.done()
        held.release.set()
        await closing
        requests.submit(people[-1].email)
    assert len(broker.calls) == password_reset_requests._RUNNING
    [left] = [e for e in logs if e["event"] == "password_reset_requests_left_at_shutdown"]
    assert (left["dropped"], left["unfinished"]) == (2, 0)
    assert [e["event"] for e in logs][-1] == "password_reset_request_dropped"


async def test_the_application_closes_its_requests_before_the_database(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from main import app, lifespan

    seen: list[str] = []
    async with lifespan(app):
        dispose = type(app.state.engine).dispose

        async def _dispose(engine: Any, *args: Any, **kwargs: Any) -> None:
            seen.append("database")
            await dispose(engine, *args, **kwargs)

        async def _close() -> None:
            seen.append("requests")

        monkeypatch.setattr(type(app.state.engine), "dispose", _dispose)
        monkeypatch.setattr(reset_requests(app), "close", _close)
    assert seen[:2] == ["requests", "database"]


# ---------------------------------------------------------------------------
# Links end with the password
# ---------------------------------------------------------------------------


async def test_using_one_link_ends_the_others(client: AsyncClient, factory: Any) -> None:
    person, somebody = await _person(factory), await _person(factory)
    used, left = await _links(factory, person, 2)
    [unrelated] = await _links(factory, somebody, 1)

    assert await _consume(client, used) == 204
    assert await _consume(client, left) == 422
    assert await _consume(client, unrelated) == 204

    ended = [row for row in await _tokens(factory, person) if row.used_at is None]
    assert len(ended) == 1 and ended[0].invalidated_at is not None
    async with factory() as session:
        stmt = select(AuditLog).where(
            AuditLog.target_table == "password_reset_tokens",
            AuditLog.target_id == str(ended[0].id),
            AuditLog.action == "update",
        )
        [row] = (await session.execute(stmt)).scalars().all()
    assert set(row.diff) >= {"invalidated_at"}


async def test_two_links_used_at_once_change_the_password_once(
    client: AsyncClient, factory: Any
) -> None:
    person = await _person(factory)
    links = await _links(factory, person, 2)
    assert sorted(await asyncio.gather(*(_consume(client, link) for link in links))) == [204, 422]


def test_every_password_change_ends_the_links() -> None:
    """The callers of ``set_password``, or its async form, and where each one ends the links.

    A new caller has to end them too, in the same transaction, and be added.
    """
    root = Path(__file__).resolve().parents[2]
    callers = set()
    for path in root.rglob("*.py"):
        relative = path.relative_to(root).as_posix()
        if relative.startswith(("tests/", ".venv/")):
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call):
                name = getattr(node.func, "id", getattr(node.func, "attr", None))
                if name in {"set_password", "set_password_async"}:
                    callers.add(relative)
    assert callers == {
        "services/password_reset_service.py",  # test_using_one_link_ends_the_others
        # Deletes them: test_anonymise_user_command.py
        "scripts/anonymise_user.py",
    }
