# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Password reset messages go only to the account's email address.

The tasks run whole here. Only the edges that leave the process are replaced:
the ticket task's ``delay``, the HTTP client, the routing lookup and the
dispatcher.
"""

from __future__ import annotations

import typing
from contextlib import contextmanager
from typing import Any

import httpx
import pytest

from tasks import notify, ticket_webhook

_URL = "https://portal.example/reset-password?token=one-time-value"
_CONTEXT = {
    "reset_url": _URL,
    "expires_minutes": "60",
    "user_email_hint": "a***@example.com",
    # A rule can only match an event that names a project. The producer names
    # none today; it is here so that a rule matching everything does match.
    "project_id": "00000000-0000-0000-0000-000000000001",
}

#: Empty, listed, and listed among others.
_EVENT_LISTS = ["", "password_reset", "new_critical_cve, password_reset"]


class _Outside:
    def __init__(self) -> None:
        self.tickets: list[tuple[Any, ...]] = []
        self.dispatched: list[dict[str, Any]] = []


@pytest.fixture
def outside(monkeypatch: pytest.MonkeyPatch) -> _Outside:
    import core.db as core_db
    import services.notification_routing_service as routing

    seen = _Outside()
    monkeypatch.setenv("TICKET_WEBHOOK_URL", "https://tracker.example/hook")
    monkeypatch.delenv("TICKET_WEBHOOK_EVENTS", raising=False)
    monkeypatch.setattr(
        ticket_webhook.post_ticket_event_task, "delay", lambda *a: seen.tickets.append(a)
    )

    @contextmanager
    def _scope():
        yield object()

    monkeypatch.setattr(core_db, "sync_session_scope", _scope)
    # A rule that matches every event.
    monkeypatch.setattr(
        routing,
        "resolve_extra_delivery_sync",
        lambda *_a, **_k: routing.ExtraDelivery(
            channels=["email", "slack", "teams"], recipients=["someone-else@example.com"]
        ),
    )

    async def _dispatch(**kwargs: Any) -> dict[str, Any]:
        seen.dispatched.append(kwargs)
        return {"kind": kwargs["kind"], "channels": [], "retryable_failures": False}

    monkeypatch.setattr(notify, "dispatch", _dispatch)
    return seen


def _notify(kind: str, channels: list[str]) -> None:
    notify._run_notification(None, kind, dict(_CONTEXT), channels, ["alice@example.com"])


@pytest.mark.parametrize("events", _EVENT_LISTS)
def test_a_password_reset_is_never_queued_as_a_ticket(
    outside: _Outside, monkeypatch: pytest.MonkeyPatch, events: str
) -> None:
    monkeypatch.setenv("TICKET_WEBHOOK_EVENTS", events)
    _notify("password_reset", ["email"])
    assert outside.tickets == []
    # The person who asked still gets the message.
    assert [d["recipients"] for d in outside.dispatched] == [["alice@example.com"]]


def test_a_rule_matching_everything_adds_nobody_to_a_password_reset(
    outside: _Outside,
) -> None:
    _notify("password_reset", ["email"])
    (sent,) = outside.dispatched
    assert sent["channels"] == ["email"]
    assert sent["recipients"] == ["alice@example.com"]


def test_a_password_reset_queued_for_other_channels_goes_by_email_only(
    outside: _Outside,
) -> None:
    _notify("password_reset", ["slack", "email", "teams"])
    (sent,) = outside.dispatched
    assert sent["channels"] == ["email"]


def test_another_kind_still_reaches_the_ticket_and_the_rule(outside: _Outside) -> None:
    """The counterpart: the fixture does let an event out."""
    _notify("new_critical_cve", ["email"])
    assert [t[0] for t in outside.tickets] == ["new_critical_cve"]
    (sent,) = outside.dispatched
    assert sent["channels"] == ["email", "slack", "teams"]
    assert sent["recipients"] == ["alice@example.com", "someone-else@example.com"]


@pytest.mark.parametrize("events", _EVENT_LISTS)
def test_the_ticket_side_refuses_it_on_its_own(
    outside: _Outside, monkeypatch: pytest.MonkeyPatch, events: str
) -> None:
    """Asked directly, so the check in the notification task cannot hide it."""
    monkeypatch.setenv("TICKET_WEBHOOK_EVENTS", events)
    queued = ticket_webhook.enqueue_ticket_event(event="password_reset", context=dict(_CONTEXT))
    assert queued is False
    assert outside.tickets == []


@pytest.mark.parametrize("events", _EVENT_LISTS)
def test_the_ticket_task_itself_does_not_post_it(
    monkeypatch: pytest.MonkeyPatch, events: str
) -> None:
    """Run directly, without the check made when it is queued."""
    requests: list[Any] = []

    async def _post(self: Any, url: str, **kwargs: Any) -> httpx.Response:
        requests.append(kwargs.get("json"))
        return httpx.Response(200)

    monkeypatch.setattr(httpx.AsyncClient, "post", _post)
    monkeypatch.setenv("TICKET_WEBHOOK_URL", "https://tracker.example/hook")
    monkeypatch.setenv("TICKET_WEBHOOK_EVENTS", events)

    result = ticket_webhook._run(None, "password_reset", dict(_CONTEXT))
    assert requests == []
    assert result == {"status": "skipped", "reason": "not_shareable"}

    ticket_webhook._run(None, "new_critical_cve", {"cve_id": "CVE-2026-1"})
    assert [r["event"] for r in requests] == ["new_critical_cve"]


def test_the_link_is_in_no_log_line_and_no_result(
    outside: _Outside, capsys: pytest.CaptureFixture[str]
) -> None:
    import json

    import structlog

    with structlog.testing.capture_logs() as lines:
        result = notify._run_notification(
            None, "password_reset", dict(_CONTEXT), ["email"], ["alice@example.com"]
        )
        ticket = ticket_webhook._run(None, "password_reset", dict(_CONTEXT))
    assert lines, "nothing was logged, so this proves nothing"
    recorded = json.dumps([lines, result, ticket], default=str) + capsys.readouterr().out
    assert "one-time-value" not in recorded


def test_every_kind_is_declared_shareable_or_recipient_only() -> None:
    """A new kind has to be put on one side; undeclared ones stay inside."""
    from notifications.audience import RECIPIENT_ONLY_KINDS, SHAREABLE_KINDS
    from notifications.dispatcher import NotificationKind as DispatcherKind
    from schemas.notification import NotificationKind as InAppKind

    known = {k.value for k in DispatcherKind} | set(typing.get_args(InAppKind))
    assert SHAREABLE_KINDS | RECIPIENT_ONLY_KINDS == known
    assert not SHAREABLE_KINDS & RECIPIENT_ONLY_KINDS
    assert "password_reset" in RECIPIENT_ONLY_KINDS
