# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
The delivery history after a real worker has run the notification tasks
against local HTTP and SMTP servers, read back from ``task_runs`` and from
``GET /v1/admin/notifications/deliveries``.

Addresses, URLs, context values and the servers' replies all carry a marker,
and no column of any row and no API response may hold it.
"""

from __future__ import annotations

import http.server
import json
import os
import socket
import socketserver
import subprocess
import threading
import time
import uuid
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
import redis
import sqlalchemy as sa
from celery import Celery
from httpx import ASGITransport, AsyncClient

from core.config import database_url_sync
from core.security import create_access_token
from models.task_run import TaskRun
from tests._celery_worker import celery_command
from tests._db_required import migrate_to_head
from tests._helpers import make_user

pytestmark = pytest.mark.integration

BACKEND_ROOT = Path(__file__).resolve().parents[2]
QUEUE = "test.delivery-probe"
MARK = "zzmarkzz"
NOTIFY = "trustedoss.send_notification"
TICKET = "trustedoss.post_ticket_event"
URL = "/v1/admin/notifications/deliveries"
_COLUMNS = TaskRun.__table__.columns


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


# --- the other side -----------------------------------------------------------


class Servers:
    """``http[path]`` is a list of statuses, used up in order; the last stays."""

    def __init__(self) -> None:
        self.http: dict[str, list[int]] = {}
        self.hits: dict[str, int] = {}
        self.deferred: set[str] = set()
        outer = self

        class Http(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                path = self.path.rsplit("/", 1)[-1]
                outer.hits[path] = outer.hits.get(path, 0) + 1
                script = outer.http.get(path) or [200]
                status = script.pop(0) if len(script) > 1 else script[0]
                body = f"{MARK}-reply".encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: Any) -> None:
                pass

        class Smtp(socketserver.StreamRequestHandler):
            def say(self, line: str) -> None:
                self.wfile.write(f"{line}\r\n".encode())

            def handle(self) -> None:
                self.say("220 local")
                while line := self.rfile.readline().decode(errors="replace").strip():
                    verb = line[:4].upper()
                    if verb == "RCPT":
                        if "reject" in line:
                            self.say(f"550 5.1.1 {MARK}-smtp no such user")
                        elif "later" in line and line not in outer.deferred:
                            outer.deferred.add(line)
                            self.say(f"451 4.7.1 {MARK}-smtp try later")
                        else:
                            self.say("250 ok")
                    elif verb == "DATA":
                        self.say("354 go")
                        while self.rfile.readline().strip() != b".":
                            pass
                        self.say("250 ok")
                    elif verb == "QUIT":
                        self.say("221 bye")
                        return
                    else:
                        self.say("250 ok")

        socketserver.ThreadingTCPServer.daemon_threads = True
        self.web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Http)
        self.mail = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Smtp)
        for server in (self.web, self.mail):
            threading.Thread(target=server.serve_forever, daemon=True).start()

    def url(self, name: str) -> str:
        return f"http://127.0.0.1:{self.web.server_address[1]}/{MARK}-secret/{name}"

    def env(self) -> dict[str, str]:
        return {
            "SLACK_WEBHOOK_URL": self.url("slack"),
            "TEAMS_WEBHOOK_URL": self.url("teams"),
            "TICKET_WEBHOOK_URL": self.url("ticket"),
            "TICKET_WEBHOOK_EVENTS": "new_critical_cve",
            "SMTP_HOST": "127.0.0.1",
            "SMTP_PORT": str(self.mail.server_address[1]),
            "SMTP_USE_STARTTLS": "false",
            "SMTP_USER": "",
        }

    def reset(self) -> None:
        self.http.clear()
        self.hits.clear()
        self.deferred.clear()

    def close(self) -> None:
        for server in (self.web, self.mail):
            server.shutdown()
            server.server_close()


class Worker:
    def __init__(self, prefix: str, log: Path) -> None:
        url = os.environ["REDIS_URL"]
        self.prefix = prefix
        self.log = log
        self.engine = sa.create_engine(database_url_sync())
        self.sender = Celery("delivery-probe-sender", broker=url, set_as_current=False)
        self.sender.conf.broker_transport_options = {"global_keyprefix": prefix}

    def send(self, name: str, *args: Any, task_id: str | None = None) -> str:
        task_id = task_id or str(uuid.uuid4())
        self.sender.send_task(name, args=args, task_id=task_id, queue=QUEUE)
        return task_id

    def rows(self, where: Any, *, closed: int) -> list[Any]:
        statement = sa.select(*_COLUMNS).where(where).order_by(_COLUMNS.started_at)
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            with self.engine.connect() as conn:
                found = list(conn.execute(statement))
            if len(found) >= closed and all(r.outcome is not None for r in found):
                return found
            time.sleep(0.2)
        pytest.fail(f"timed out waiting for {closed} rows\n{self.log.read_text()[-4000:]}")

    def runs(self, task_id: str, *, closed: int) -> list[Any]:
        return self.rows(_COLUMNS.celery_task_id == task_id, closed=closed)


@contextmanager
def running_worker(tmp: Path, env: dict[str, str]) -> Iterator[Worker]:
    if not os.getenv("REDIS_URL"):
        pytest.skip("REDIS_URL not set: skip real-worker delivery tests")
    prefix = f"delivery-probe:{uuid.uuid4().hex}:"
    log = tmp / "worker.log"
    full = {**os.environ, **env, "DELIVERY_PROBE_PREFIX": prefix, "PYTHONUNBUFFERED": "1"}
    full.pop("DOCKER_HOST", None)
    with log.open("w") as out:
        proc = subprocess.Popen(
            celery_command(
                "-A",
                "tests.integration._delivery_probe_app:celery_app",
                "worker",
                "--loglevel=info",
                "--concurrency=2",
                "--pool=prefork",
                "--without-mingle",
                "--without-gossip",
                "-Q",
                QUEUE,
            ),
            cwd=BACKEND_ROOT,
            env=full,
            stdout=out,
            stderr=subprocess.STDOUT,
        )
    worker = Worker(prefix, log)
    try:
        deadline = time.monotonic() + 90
        while " ready." not in log.read_text():
            assert proc.poll() is None and time.monotonic() < deadline, log.read_text()[-3000:]
            time.sleep(0.2)
        yield worker
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        store = redis.Redis.from_url(os.environ["REDIS_URL"])
        keys = list(store.scan_iter(f"{prefix}*"))
        if keys:
            store.delete(*keys)
        store.close()
        worker.sender.close()
        worker.engine.dispose()


@pytest.fixture(scope="module")
def servers() -> Iterator[Servers]:
    value = Servers()
    yield value
    value.close()


@pytest.fixture(scope="module")
def shared(servers: Servers, tmp_path_factory: pytest.TempPathFactory) -> Iterator[Worker]:
    with running_worker(tmp_path_factory.mktemp("delivery"), servers.env()) as worker:
        yield worker


@pytest.fixture(autouse=True)
def _clean(servers: Servers) -> Iterator[None]:
    engine = sa.create_engine(database_url_sync())

    def wipe() -> None:
        with engine.begin() as conn:
            conn.execute(sa.delete(TaskRun))

    def forget_deliveries() -> None:
        """The ledger keys of this test's events, which carry no probe prefix."""
        with engine.connect() as conn:
            task_ids = set(conn.scalars(sa.select(_COLUMNS.celery_task_id)))
        store = redis.Redis.from_url(os.environ["REDIS_URL"])
        for task_id in task_ids:
            units = list(store.scan_iter(f"bomlens_portal:notify:delivery:{task_id}:*"))
            store.delete(f"bomlens_portal:notify:summary:{task_id}", *units)
        store.close()

    wipe()
    servers.reset()
    yield
    forget_deliveries()
    wipe()
    engine.dispose()


@pytest.fixture
async def client() -> AsyncIterator[AsyncClient]:
    from main import app

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


async def _deliveries(client: AsyncClient, **params: str) -> list[dict[str, Any]]:
    from core.db import _ensure_state

    app = client._transport.app  # type: ignore[attr-defined]
    factory = getattr(app.state, "session_factory", None) or _ensure_state(app)
    async with factory() as session:
        user = await make_user(session, is_superuser=True)
    token = create_access_token(subject=str(user.id), role="super_admin")
    response = await client.get(URL, params=params, headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200, response.text
    assert MARK not in response.text
    items: list[dict[str, Any]] = response.json()["items"]
    return items


def _no_marker(rows: list[Any]) -> None:
    for row in rows:
        assert MARK not in json.dumps(dict(row._mapping), default=str), row


def _channels(item: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {c["channel"]: c for c in item["channels"]}


def _args(channels: list[str], recipients: list[str] | None = None) -> tuple[Any, ...]:
    return ("scan_completed", {"project_name": f"{MARK}-project"}, channels, recipients or [])


# --- scenarios ----------------------------------------------------------------


async def test_a_transient_failure_that_later_works(
    shared: Worker, servers: Servers, client: AsyncClient
) -> None:
    servers.http["slack"] = [500, 200]
    rows = shared.runs(shared.send(NOTIFY, *_args(["slack"])), closed=2)

    assert [r.outcome for r in rows] == ["retrying", "succeeded"]
    assert rows[0].result["detail_params"]["channels"]["slack"]["codes"] == {
        "temporary": ["http_5xx"]
    }
    (item,) = await _deliveries(client)
    assert (item["status"], item["run_outcome"], item["attempt"]) == ("sent", "succeeded", 2)
    assert await _deliveries(client, status="failed") == []
    _no_marker(rows)


async def test_a_transient_failure_to_the_end(
    shared: Worker, servers: Servers, client: AsyncClient
) -> None:
    servers.http["teams"] = [503]
    rows = shared.runs(shared.send(NOTIFY, *_args(["teams"])), closed=3)

    assert [r.outcome for r in rows] == ["retrying", "retrying", "failed"]
    assert all(r.result["detail_params"]["status"] == "temporary" for r in rows)
    (item,) = await _deliveries(client, status="failed")
    assert (item["status"], item["run_outcome"]) == ("temporary", "failed")
    assert _channels(item)["teams"]["statuses"] == {"http_5xx": [503]}
    _no_marker(rows)


async def test_a_permanent_failure(shared: Worker, servers: Servers, client: AsyncClient) -> None:
    servers.http["slack"] = [404]
    rows = shared.runs(shared.send(NOTIFY, *_args(["slack"])), closed=1)

    assert rows[0].outcome == "succeeded"
    (item,) = await _deliveries(client, status="permanent", channel="slack")
    assert item["kind"] == "scan_completed"
    assert _channels(item)["slack"]["codes"] == ["http_4xx"]
    assert _channels(item)["slack"]["statuses"] == {"http_4xx": [404]}
    assert await _deliveries(client, status="permanent", channel="teams") == []
    assert await _deliveries(client, kind="scan_failed") == []
    _no_marker(rows)


async def test_a_permanent_and_a_transient_that_later_works(
    shared: Worker, servers: Servers, client: AsyncClient
) -> None:
    servers.http["slack"] = [403]
    servers.http["teams"] = [500, 200]
    rows = shared.runs(shared.send(NOTIFY, *_args(["slack", "teams"])), closed=2)

    assert rows[-1].outcome == "succeeded"
    # A rejected webhook is not marked done, so a retry asks it again.
    assert servers.hits["slack"] == 2
    (item,) = await _deliveries(client, status="failed")
    assert item["status"] == "permanent"
    assert _channels(item)["slack"]["codes"] == ["auth_rejected"]
    assert _channels(item)["teams"]["state"] == "sent"
    _no_marker(rows)


async def test_partly_refused_email_stays_visible_after_the_retry(
    shared: Worker, client: AsyncClient
) -> None:
    recipients = [
        f"{MARK}-ok@example.test",
        f"{MARK}-reject@example.test",
        f"{MARK}-later@example.test",
    ]
    rows = shared.runs(shared.send(NOTIFY, *_args(["email"], recipients)), closed=2)

    assert [r.outcome for r in rows] == ["retrying", "succeeded"]
    (item,) = await _deliveries(client, status="permanent", channel="email")
    email = _channels(item)["email"]
    assert (email["sent"], email["permanent"], email["temporary"]) == (2, 1, 0)
    assert (email["codes"], email["statuses"]) == (
        ["recipient_rejected"],
        {"recipient_rejected": [550]},
    )
    _no_marker(rows)


async def test_the_same_message_delivered_twice_is_one_line(
    shared: Worker, servers: Servers, client: AsyncClient
) -> None:
    task_id = shared.send(NOTIFY, *_args(["slack"]))
    shared.runs(task_id, closed=1)
    shared.send(NOTIFY, *_args(["slack"]), task_id=task_id)
    rows = shared.runs(task_id, closed=2)

    assert [r.attempt for r in rows] == [1, 1]
    assert servers.hits["slack"] == 1
    (item,) = await _deliveries(client)
    assert (item["status"], _channels(item)["slack"]["sent"]) == ("sent", 1)


async def test_nothing_configured_and_nothing_listening(
    client: AsyncClient, tmp_path: Path
) -> None:
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        closed_port = taken.getsockname()[1]
    env = {
        "SLACK_WEBHOOK_URL": "",
        "TEAMS_WEBHOOK_URL": "",
        "SMTP_HOST": "",
        "TICKET_WEBHOOK_URL": "",
    }
    with running_worker(tmp_path, env) as worker:
        off = worker.send(NOTIFY, *_args(["email", "slack", "teams"], [f"{MARK}@example.test"]))
        rows = worker.runs(off, closed=1)
    assert rows[0].outcome == "succeeded"
    (item,) = await _deliveries(client)
    assert item["status"] == "not_configured"
    assert await _deliveries(client, status="failed") == []
    _no_marker(rows)

    env["SLACK_WEBHOOK_URL"] = f"http://127.0.0.1:{closed_port}/{MARK}-secret"
    second = tmp_path / "second"
    second.mkdir()
    with running_worker(second, env) as worker:
        rows = worker.runs(worker.send(NOTIFY, *_args(["slack"])), closed=3)
    (item,) = await _deliveries(client, status="temporary")
    assert _channels(item)["slack"]["codes"] == ["connect_failed"]
    _no_marker(rows)


async def test_a_rejected_ticket(shared: Worker, servers: Servers, client: AsyncClient) -> None:
    servers.http["ticket"] = [422]
    context = {"project_name": f"{MARK}-project"}
    rows = shared.runs(shared.send(TICKET, "new_critical_cve", context), closed=1)

    # The task still succeeds and is not retried.
    assert (rows[0].outcome, servers.hits["ticket"]) == ("succeeded", 1)
    (item,) = await _deliveries(client, status="failed", channel="ticket")
    assert (item["source"], item["status"]) == ("ticket", "permanent")
    assert _channels(item)["ticket"]["statuses"] == {"http_4xx": [422]}
    _no_marker(rows)


async def test_a_ticket_that_keeps_failing(
    shared: Worker, servers: Servers, client: AsyncClient
) -> None:
    servers.http["ticket"] = [502]
    rows = shared.runs(shared.send(TICKET, "new_critical_cve", {}), closed=3)

    assert [r.outcome for r in rows] == ["retrying", "retrying", "failed"]
    (item,) = await _deliveries(client)
    assert (item["status"], item["run_outcome"]) == ("temporary", "failed")
    _no_marker(rows)


async def test_a_notification_queues_its_ticket_on_a_line_of_its_own(
    shared: Worker, client: AsyncClient
) -> None:
    shared.send(NOTIFY, "new_critical_cve", {"project_name": f"{MARK}-project"}, ["slack"], [])
    shared.rows(_COLUMNS.task_name.in_([NOTIFY, TICKET]), closed=2)

    items = await _deliveries(client)
    assert sorted((i["source"], i["status"]) for i in items) == [
        ("notification", "sent"),
        ("ticket", "sent"),
    ]
