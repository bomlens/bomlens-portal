# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
The delivery history across attempts whose recipient list or settings differ,
through the real tasks, a real Redis ledger and a local SMTP or HTTP server.

The recipient list is worked out on every attempt, so an address that failed
can be gone at the next one. Its failure must not go with it.
"""

from __future__ import annotations

import http.server
import json
import os
import socketserver
import threading
import uuid
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest
import redis

from notifications.delivery_ledger import email_unit, ledger_for_event
from notifications.outcome import attached_result
from services import notification_routing_service as routing
from tasks import notify, ticket_webhook

pytestmark = pytest.mark.integration


class _Smtp(socketserver.StreamRequestHandler):
    def say(self, line: str) -> None:
        self.wfile.write(f"{line}\r\n".encode())

    def handle(self) -> None:
        self.say("220 local")
        while line := self.rfile.readline().decode(errors="replace").strip():
            verb = line[:4].upper()
            if verb == "RCPT" and any(name in line for name in self.server.refusing):  # type: ignore[attr-defined]
                self.say("451 4.7.1 later")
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


class _Http(http.server.BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        answers = self.server.answers  # type: ignore[attr-defined]
        self.send_response(answers.get(self.path.strip("/"), 503))
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args: Any) -> None:
        pass


@pytest.fixture(scope="module")
def smtp() -> Iterator[Any]:
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Smtp)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


class Notification:
    """One message, attempted as often as the test asks."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.task_id = str(uuid.uuid4())
        self.attempts = 0
        self.extra: list[str] | None = []
        monkeypatch.setattr(routing, "resolve_extra_delivery_sync", self._route)

    def _route(self, *args: Any, **kwargs: Any) -> Any:
        if self.extra is None:
            raise RuntimeError("routing table unreadable")
        return routing.ExtraDelivery(recipients=list(self.extra))

    def ledger(self) -> Any:
        return ledger_for_event(self.task_id)

    def store(self) -> Any:
        return redis.Redis.from_url(os.environ["REDIS_URL"])

    def forget(self) -> None:
        store = self.store()
        units = list(store.scan_iter(f"bomlens_portal:notify:delivery:{self.task_id}:*"))
        store.delete(f"bomlens_portal:notify:summary:{self.task_id}", *units)
        store.close()

    def attempt(self, recipients: list[str]) -> dict[str, Any]:
        email: dict[str, Any] = self.run(["email"], recipients)["channels"]["email"]
        return email

    def run(self, channels: list[str], recipients: list[str]) -> dict[str, Any]:
        task = SimpleNamespace(request=SimpleNamespace(id=self.task_id, retries=self.attempts))
        self.attempts += 1
        try:
            result = notify._run_notification(
                task, "scan_completed", {"project_id": str(uuid.uuid4())}, channels, recipients
            )
        except Exception as exc:  # noqa: BLE001 - the task fails with these
            result = attached_result(exc) or {}
        # Which recipients are waiting stays in Redis.
        assert "email:" not in json.dumps(result["detail_params"])
        self.last: dict[str, Any] = result["detail_params"]
        return self.last


@pytest.fixture
def message(smtp: Any, monkeypatch: pytest.MonkeyPatch) -> Iterator[Notification]:
    if not os.getenv("REDIS_URL"):
        pytest.skip("REDIS_URL not set: skip ledger tests")
    for key, value in {
        "SMTP_HOST": "127.0.0.1",
        "SMTP_PORT": str(smtp.server_address[1]),
        "SMTP_USE_STARTTLS": "false",
        "SMTP_USER": "",
        "TICKET_WEBHOOK_URL": "",
    }.items():
        monkeypatch.setenv(key, value)
    smtp.refusing = {"waits"}
    sent = Notification(monkeypatch)
    url = os.environ["REDIS_URL"]
    yield sent
    # A test may have pointed the ledger away.
    monkeypatch.setenv("REDIS_URL", url)
    sent.forget()


OK, WAITS, OTHER = "ok@example.test", "waits@example.test", "other@example.test"


def _counts(email: dict[str, Any]) -> tuple[str, int, int]:
    return email["state"], email["sent"], email["temporary"]


@pytest.mark.parametrize(
    ("extra", "sent"),
    [
        pytest.param([], 1, id="taken off the rule"),
        pytest.param(None, 1, id="rule lookup failed"),
        pytest.param([OTHER], 2, id="address replaced"),
    ],
)
def test_a_waiting_recipient_that_leaves_the_list_stays_failed(
    message: Notification, extra: list[str] | None, sent: int
) -> None:
    message.extra = [WAITS]
    assert _counts(message.attempt([OK])) == ("temporary", 1, 1)

    message.extra = extra
    email = message.attempt([OK])
    assert _counts(email) == ("temporary", sent, 1)
    assert email["codes"] == {"temporary": ["recipient_deferred"]}
    assert email["statuses"] == {"recipient_deferred": [451]}


def test_every_recipient_gone(message: Notification) -> None:
    message.extra = [WAITS]
    message.attempt([])
    message.extra = []
    assert _counts(message.attempt([])) == ("temporary", 0, 1)


def test_two_failures_then_delivery(message: Notification, smtp: Any) -> None:
    for _ in range(2):
        assert _counts(message.attempt([OK, WAITS])) == ("temporary", 1, 1)
    smtp.refusing = set()
    email = message.attempt([OK, WAITS])
    assert _counts(email) == ("sent", 2, 0)
    assert (email["already_sent"], email["codes"]) == (0, {})


def test_a_ticket_keeps_its_failure_when_the_url_is_taken_away(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if not os.getenv("REDIS_URL"):
        pytest.skip("REDIS_URL not set: skip ledger tests")
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Http)
    server.answers = {}  # type: ignore[attr-defined]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    task_id = str(uuid.uuid4())
    task = SimpleNamespace(request=SimpleNamespace(id=task_id, retries=0))
    try:
        monkeypatch.setenv("TICKET_WEBHOOK_URL", f"http://127.0.0.1:{server.server_address[1]}/t")
        with pytest.raises(Exception, match="503"):
            ticket_webhook._run(task, "new_critical_cve", {})
        monkeypatch.setenv("TICKET_WEBHOOK_URL", "")
        result = ticket_webhook._run(task, "new_critical_cve", {})
    finally:
        server.shutdown()
        server.server_close()
        store = redis.Redis.from_url(os.environ["REDIS_URL"])
        store.delete(f"bomlens_portal:notify:summary:{task_id}")
        store.close()

    assert result["detail_params"]["status"] == "temporary"
    assert result["detail_params"]["channels"]["ticket"]["statuses"] == {"http_5xx": [503]}


# --- channels after an error that stops the task --------------------------------


@pytest.fixture
def web(monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    """``answers[path]`` is the status that path answers with (503 unset)."""
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Http)
    server.answers = {}  # type: ignore[attr-defined]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    for name in ("slack", "teams", "ticket"):
        url = f"http://127.0.0.1:{server.server_address[1]}/{name}"
        monkeypatch.setenv(f"{name.upper()}_WEBHOOK_URL", url)
    yield server
    server.shutdown()
    server.server_close()


ALL = ["slack", "teams", "email"]


def _channels(message: Notification, recipients: list[str]) -> dict[str, Any]:
    channels: dict[str, Any] = message.run(ALL, recipients)["channels"]
    return channels


def _then_slack_breaks(monkeypatch: pytest.MonkeyPatch) -> None:
    # An address the client cannot use raises outside the handled errors.
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "ftp://127.0.0.1/x")


def test_an_unexpected_error_leaves_what_was_already_sent(
    message: Notification, web: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    web.answers = {"teams": 200, "slack": 500}
    _channels(message, [OK])
    _then_slack_breaks(monkeypatch)

    channels = _channels(message, [OK])

    assert (channels["teams"]["state"], channels["email"]["state"]) == ("sent", "sent")
    assert channels["slack"]["state"] == "permanent"


def test_an_unexpected_error_does_not_fail_what_is_not_set_up(
    message: Notification, web: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TEAMS_WEBHOOK_URL", "")
    monkeypatch.setenv("SMTP_HOST", "")
    _then_slack_breaks(monkeypatch)

    channels = _channels(message, [OK])

    assert (channels["teams"]["state"], channels["email"]["state"]) == (
        "not_configured",
        "not_configured",
    )


def test_an_unexpected_error_keeps_an_earlier_refusal(
    message: Notification, web: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    web.answers = {"teams": 404, "slack": 500}
    _channels(message, [OK])
    _then_slack_breaks(monkeypatch)

    teams = _channels(message, [OK])["teams"]

    assert teams["codes"] == {"permanent": ["http_4xx"]}
    assert teams["statuses"] == {"http_4xx": [404]}


def test_an_untried_channel_the_ledger_has_is_not_called_not_tried(
    message: Notification, web: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    message.ledger().mark_done("teams")
    _then_slack_breaks(monkeypatch)

    teams = _channels(message, [OK])["teams"]

    assert (teams["state"], teams["permanent"]) == ("no_record", 0)


# --- a retry that cannot find what came before -----------------------------------


def _status(message: Notification) -> str:
    status: str = message.last["status"]
    return status


def test_the_summary_is_gone_and_the_address_replaced(message: Notification) -> None:
    message.extra = [WAITS]
    message.attempt([])
    message.store().delete(f"bomlens_portal:notify:summary:{message.task_id}")
    message.extra = [OTHER]

    message.attempt([])

    assert _status(message) == "no_record"


def test_summary_and_ledger_are_gone_and_the_address_removed(message: Notification) -> None:
    message.extra = [WAITS]
    message.attempt([OK])
    message.forget()
    message.extra = []

    email = message.attempt([OK])

    assert (_status(message), email["state"], email["sent"]) == ("no_record", "no_record", 1)


def test_redis_stops_for_the_second_attempt(
    message: Notification, monkeypatch: pytest.MonkeyPatch
) -> None:
    message.extra = [WAITS]
    message.attempt([OK])
    monkeypatch.setenv("REDIS_URL", "redis://127.0.0.1:1/0")
    message.extra = []

    message.attempt([OK])

    assert _status(message) == "no_record"


# --- finished elsewhere while off the list ---------------------------------------


@pytest.mark.parametrize(
    ("refused", "state", "sent", "permanent"),
    [(False, "sent", 2, 0), (True, "permanent", 1, 1)],
)
def test_a_waiting_recipient_finished_elsewhere(
    message: Notification, refused: bool, state: str, sent: int, permanent: int
) -> None:
    message.extra = [WAITS]
    message.attempt([OK])
    # Another worker on this message finished it and its summary was not kept.
    unit = email_unit(WAITS)
    value = "refused|recipient_rejected|550" if refused else "sent"
    message.store().set(f"bomlens_portal:notify:delivery:{message.task_id}:{unit}", value, ex=60)
    message.extra = []

    email = message.attempt([OK])

    assert (email["state"], email["sent"], email["permanent"], email["temporary"]) == (
        state,
        sent,
        permanent,
        0,
    )


def test_a_ticket_that_was_sent_is_not_turned_into_a_refusal(web: Any) -> None:
    if not os.getenv("REDIS_URL"):
        pytest.skip("REDIS_URL not set: skip ledger tests")
    task = SimpleNamespace(request=SimpleNamespace(id=str(uuid.uuid4()), retries=0))
    web.answers = {"ticket": 200}
    ticket_webhook._run(task, "new_critical_cve", {})
    web.answers = {"ticket": 409}

    result = ticket_webhook._run(task, "new_critical_cve", {})

    redis.Redis.from_url(os.environ["REDIS_URL"]).delete(
        f"bomlens_portal:notify:summary:{task.request.id}"
    )
    assert result["detail_params"]["status"] == "sent"
