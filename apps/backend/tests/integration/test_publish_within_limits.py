# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``publish_within_limits`` against sockets on this machine and a real Redis."""

from __future__ import annotations

import gc
import socket
import socketserver
import threading
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from celery import Celery
from kombu.exceptions import OperationalError
from redis import Redis

from core.config import redis_url
from tasks.publish import publish_within_limits

pytestmark = pytest.mark.integration


@pytest.fixture
def silent_port() -> Iterator[int]:
    """Accepts a connection and never answers on it."""
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen(16)
        yield server.getsockname()[1]


@pytest.fixture
def closed_port() -> int:
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        port: int = server.getsockname()[1]
        return port


class _StopsAnswering(socketserver.StreamRequestHandler):
    """A Redis that accepts a connection and then goes quiet once the publish begins."""

    def handle(self) -> None:
        while line := self.rfile.readline():
            parts = []
            for _ in range(int(line[1:])):
                size = int(self.rfile.readline()[1:])
                parts.append(self.rfile.read(size + 2)[:-2])
            if parts[0].upper() not in (b"PING", b"CLIENT", b"SELECT", b"HELLO"):
                self.rfile.read()
                return
            self.wfile.write(b"+PONG\r\n" if parts[0].upper() == b"PING" else b"+OK\r\n")


@pytest.fixture
def stalling_port() -> Iterator[int]:
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _StopsAnswering)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1]
    server.shutdown()
    # Not server_close(): it would wait for a client that is still connected.
    server.socket.close()


def _publish(task: Any, *args: Any, within: float) -> Exception | None:
    """In a thread, so that a publish without a limit fails here and not hangs."""
    raised: list[Exception | None] = []

    def _run() -> None:
        try:
            publish_within_limits(task, *args)
        except Exception as exc:  # noqa: BLE001
            raised.append(exc)
        else:
            gc.collect()
            raised.append(None)

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    thread.join(within)
    assert not thread.is_alive(), f"still publishing after {within} seconds"
    return raised[0]


def _task(broker: str, backend: str) -> Any:
    app = Celery("limits", broker=broker, backend=backend, set_as_current=False)
    app.conf.task_default_queue = f"limits-{uuid.uuid4().hex}"
    app.conf.broker_transport_options = {"visibility_timeout": 4321}

    @app.task(name="limits.probe")
    def probe(*_args: Any) -> None: ...

    return probe


@pytest.mark.parametrize("broker", ["silent_port", "stalling_port", "closed_port"])
def test_an_unavailable_broker_raises_within_ten_seconds(
    broker: str, request: pytest.FixtureRequest
) -> None:
    url = f"redis://127.0.0.1:{request.getfixturevalue(broker)}/0"
    task = _task(url, url)
    assert isinstance(_publish(task, "a", within=10), OperationalError)


def test_one_message_is_sent_without_the_result_connection(silent_port: int) -> None:
    """The result store here never answers, and nothing waits for it."""
    task = _task(redis_url(), f"redis://127.0.0.1:{silent_port}/0")
    queue = task.app.conf.task_default_queue
    ended: list[str] = []
    task.app.backend.result_consumer.cancel_for = ended.append
    redis = Redis.from_url(redis_url())
    try:
        assert _publish(task, "a", 1, within=5) is None
        assert redis.llen(queue) == 1
    finally:
        redis.delete(queue, f"_kombu.binding.{queue}")
    assert ended == []


def test_the_shared_connection_settings_are_untouched(closed_port: int) -> None:
    url = f"redis://127.0.0.1:{closed_port}/0"
    task = _task(url, url)
    with pytest.raises(OperationalError):
        publish_within_limits(task)
    assert task.app.conf.broker_transport_options == {"visibility_timeout": 4321}
