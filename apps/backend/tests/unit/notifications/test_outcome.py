# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The delivery summary: closed vocabulary, and how attempts add up."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

import pytest

from models.notification import NOTIFICATION_KIND_VALUES
from notifications import NotificationDeliveryError
from notifications.delivery_ledger import LEDGER_TTL_SECONDS, NullLedger, RedisDeliveryLedger
from notifications.dispatcher import NotificationKind, dispatch
from notifications.outcome import (
    DETAIL_CODE,
    KINDS,
    MAX_COUNT,
    ChannelTally,
    DeliverySummary,
    attach_summary,
    attached_result,
    roll_up,
)
from tasks import log_context, notify

MARK = "zzmarkzz"


def _tally(**counts: Any) -> ChannelTally:
    return ChannelTally(**counts)


def _failed(kind: str, code: str, status: int | None = None) -> ChannelTally:
    tally = ChannelTally()
    tally.fail(kind, code, status)
    return tally


def _after(earlier: DeliverySummary, now: DeliverySummary) -> dict[str, Any]:
    return now.merged_onto(earlier.params()).params()


def test_every_kind_the_portal_sends_is_known() -> None:
    assert {k.value for k in NotificationKind} <= KINDS
    assert set(NOTIFICATION_KIND_VALUES) <= KINDS


def test_text_from_outside_has_nowhere_to_go() -> None:
    tally = ChannelTally(
        codes={"permanent": {MARK}, MARK: {"timeout"}},
        statuses={"permanent": {MARK}},  # type: ignore[arg-type]
        permanent=1,
    )
    summary = DeliverySummary(kind=MARK, channels={"slack": tally, MARK: _tally(sent=1)})
    tally.fail("temporary", MARK, MARK)  # type: ignore[arg-type]

    assert MARK not in repr(summary.to_result())
    # The same when it comes back from the ledger.
    stored = {"channels": {"slack": {"codes": {"permanent": [MARK]}, "sent": MARK}, MARK: {}}}
    assert MARK not in repr(DeliverySummary(kind=None).merged_onto(stored).to_result())


def test_only_a_summary_is_read_from_an_exception() -> None:
    error = RuntimeError("x")
    error._delivery_summary = {"detail_code": MARK}  # type: ignore[attr-defined]
    assert attached_result(error) is None

    class Pretender(DeliverySummary):
        def to_result(self) -> dict[str, Any]:
            return {"detail_code": MARK}

    attach_summary(error, Pretender(kind=None))
    assert attached_result(error) is None

    attach_summary(error, DeliverySummary(kind="scan_completed"))
    result = attached_result(error)
    assert result is not None and result["detail_code"] == DETAIL_CODE


def test_an_ordinary_task_that_raises_records_nothing_more(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[dict[str, Any]] = []
    monkeypatch.setattr(log_context, "record_finish", lambda **kw: seen.append(kw))
    monkeypatch.setattr(log_context, "_run_id_of", lambda task: "run")

    log_context.close_task_run(task_id="1", retval=ValueError("x"), state="FAILURE")
    assert seen.pop()["retval"] is None

    error = NotificationDeliveryError("x")
    attach_summary(error, DeliverySummary(kind=None, channels={"slack": _tally(temporary=1)}))
    log_context.close_task_run(task_id="1", retval=error, state="FAILURE")
    assert seen[-1]["retval"]["detail_code"] == DETAIL_CODE


@pytest.mark.parametrize(
    ("states", "overall"),
    [
        ({}, "none"),
        ({"slack": _tally(not_configured=1)}, "not_configured"),
        ({"slack": _tally(not_configured=1), "teams": _tally(sent=1)}, "sent"),
        ({"slack": _tally(temporary=1), "teams": _tally(sent=1)}, "temporary"),
        ({"slack": _tally(temporary=1), "teams": _tally(permanent=1)}, "permanent"),
    ],
)
def test_the_whole_takes_the_worst(states: dict[str, ChannelTally], overall: str) -> None:
    assert DeliverySummary(channels=states).status == overall


def test_a_webhook_stands_as_its_latest_attempt_left_it() -> None:
    first = DeliverySummary(channels={"slack": _failed("permanent", "http_4xx", 404)})
    fixed = DeliverySummary(channels={"slack": _tally(sent=1)})
    assert _after(first, fixed)["channels"]["slack"]["state"] == "sent"

    sent = DeliverySummary(channels={"slack": _tally(sent=1)})
    again = DeliverySummary(channels={"slack": _tally(already_sent=1)})
    assert _after(sent, again)["channels"]["slack"]["sent"] == 1


def test_a_channel_the_retry_did_not_reach_is_kept() -> None:
    first = DeliverySummary(channels={"teams": _failed("permanent", "http_4xx", 400)})
    second = DeliverySummary(channels={"slack": _tally(sent=1)})
    assert _after(first, second)["status"] == "permanent"


def _email(**recipients: str) -> ChannelTally:
    """``name="sent"`` and so on, one delivery unit per name."""
    tally = ChannelTally()
    for name, outcome in recipients.items():
        code = {"refused": "recipient_rejected", "waiting": "smtp_4xx"}.get(outcome)
        status = {"refused": 550, "waiting": 451}.get(outcome)
        tally.record(f"email:{name}", outcome, code, status)
    return tally


def _email_after(*attempts: ChannelTally) -> dict[str, Any]:
    state: dict[str, Any] = {}
    for tally in attempts:
        total = DeliverySummary(channels={"email": tally}).merged_onto(state)
        state = total.ledger_state()
    channel: dict[str, Any] = total.params()["channels"]["email"]
    return channel


def test_email_recipients_add_up_across_attempts() -> None:
    email = _email_after(
        _email(a="sent", b="refused", c="waiting"),
        _email(a="unrecorded", b="unrecorded", c="sent"),
    )

    assert (email["sent"], email["permanent"], email["temporary"], email["already_sent"]) == (
        2,
        1,
        0,
        0,
    )
    assert email["codes"] == {"permanent": ["recipient_rejected"]}
    assert email["statuses"] == {"recipient_rejected": [550]}
    assert "units" not in email


def test_two_workers_on_one_message_count_each_recipient_once() -> None:
    both = _email(a="sent", b="sent")
    assert _email_after(both, _email(a="sent", b="sent"))["sent"] == 2
    # Delivered by one and refused to the other: it was delivered.
    assert _email_after(_email(a="sent"), _email(a="refused"))["state"] == "sent"
    assert _email_after(_email(a="refused"), _email(a="waiting"))["state"] == "permanent"


def test_a_redis_failure_costs_the_history_and_nothing_else(
    capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    class Broken:
        def get(self, *args: Any, **kwargs: Any) -> None:
            raise ConnectionError(f"redis://:{MARK}@host")

        set = get

    ledger = RedisDeliveryLedger(event_id="e", client=Broken())
    assert ledger.load_summary() is None  # and nothing was raised
    ledger.save_summary({"status": "sent"})
    assert MARK not in capsys.readouterr().out + caplog.text


# --- what a later attempt may and may not overwrite ---------------------------


def _channel(earlier: ChannelTally, now: ChannelTally, name: str = "slack") -> dict[str, Any]:
    after = _after(
        DeliverySummary(channels={name: earlier}), DeliverySummary(channels={name: now})
    )
    channel: dict[str, Any] = after["channels"][name]
    return channel


@pytest.mark.parametrize("name", ["slack", "email"])
@pytest.mark.parametrize("kind", ["permanent", "temporary"])
def test_a_channel_turned_off_later_keeps_its_failure(name: str, kind: str) -> None:
    after = _channel(
        _failed(kind, "http_4xx", 404), _failed("not_configured", "not_configured"), name
    )
    assert (after["state"], after["statuses"]) == (kind, {"http_4xx": [404]})


def test_a_skip_with_no_earlier_result_is_not_counted_as_sent() -> None:
    skipped = _tally(already_sent=1)
    assert skipped.state == "no_record"
    assert DeliverySummary(channels={"slack": skipped}).status == "no_record"
    # Nor after a temporary failure: the send that finished it left nothing.
    assert _channel(_failed("temporary", "timeout"), _tally(already_sent=1))["state"] == "no_record"


def test_a_skip_keeps_an_earlier_odd_answer() -> None:
    odd = _failed("permanent", "invalid_response", 302)
    assert _channel(odd, _tally(already_sent=1))["state"] == "permanent"


def test_email_recipients_nobody_accounts_for_are_unrecorded() -> None:
    # One result kept for one recipient; three are finished now.
    email = _email_after(_email(a="sent"), _email(a="unrecorded", b="unrecorded", c="unrecorded"))
    assert (email["state"], email["sent"], email["already_sent"]) == ("no_record", 1, 2)
    # Waiting, then finished by an attempt that left nothing.
    assert _email_after(_email(a="waiting"), _email(a="unrecorded"))["state"] == "no_record"


def test_a_failure_of_the_email_channel_itself_is_kept() -> None:
    broke = _email(a="sent")
    broke.fail("permanent", "unexpected")
    after = _email_after(broke, _email(a="unrecorded"))
    assert (after["permanent"], after["codes"]) == (1, {"permanent": ["unexpected"]})


def test_a_webhook_skipped_as_finished_is_not_reported_as_sent_now() -> None:
    class Done(NullLedger):
        def is_done(self, unit: str) -> bool:
            return True

    summary = DeliverySummary(kind="scan_completed")
    asyncio.run(
        dispatch(
            kind="scan_completed",
            context={},
            channels=["slack"],
            ledger=Done(),
            summary=summary,
        )
    )
    assert summary.params()["channels"]["slack"]["state"] == "no_record"


def test_a_number_no_receiver_can_answer_is_dropped() -> None:
    stored = {"statuses": {"http_4xx": [99, 100, 999, 1000]}, "permanent": 1}
    assert ChannelTally.from_dict(stored).statuses == {"http_4xx": {100, 999}}


def test_each_reply_number_stays_with_its_code() -> None:
    tally = ChannelTally()
    tally.fail("permanent", "recipient_rejected", 550)
    tally.fail("permanent", "smtp_5xx", 554)
    stored = DeliverySummary(channels={"email": tally}).params()
    assert stored["channels"]["email"]["statuses"] == {
        "recipient_rejected": [550],
        "smtp_5xx": [554],
    }


def test_damaged_counts_are_capped() -> None:
    assert ChannelTally.from_dict({"sent": 10**30}).sent == MAX_COUNT


def test_no_exception_can_stop_the_row_being_closed() -> None:
    class Hostile(Exception):
        @property
        def _delivery_summary(self) -> Any:
            raise RuntimeError("no")

    assert attached_result(Hostile()) is None
    broken = DeliverySummary(kind=None)
    broken.channels = None  # type: ignore[assignment]
    error = ValueError()
    attach_summary(error, broken)
    assert attached_result(error) is None


# --- the ledger ---------------------------------------------------------------


class _Store:
    def __init__(self, *, fail: bool = False) -> None:
        self.data: dict[str, str] = {}
        self.calls: list[str] = []
        self.ttl: int | None = None
        self.fail = fail

    def _call(self, name: str) -> None:
        self.calls.append(name)
        if self.fail:
            raise TimeoutError("unresponsive")

    def get(self, key: str) -> str | None:
        self._call("get")
        return self.data.get(key)

    def set(self, key: str, value: str, *, ex: int, nx: bool = False) -> bool:
        self._call("set")
        self.data[key], self.ttl = value, ex
        return True

    def delete(self, *keys: str) -> None:
        self._call("delete")

    def exists(self, *keys: str) -> int:
        self._call("exists")
        return 0


def test_the_summary_is_saved_and_loaded_for_its_event() -> None:
    store = _Store()
    params = DeliverySummary(channels={"slack": _tally(sent=1)}).params()
    RedisDeliveryLedger(event_id="a", client=store).save_summary(params)

    assert RedisDeliveryLedger(event_id="a", client=store).load_summary() == params
    assert RedisDeliveryLedger(event_id="b", client=store).load_summary() is None
    assert store.ttl == LEDGER_TTL_SECONDS


def test_an_unresponsive_redis_is_not_asked_again_for_the_history() -> None:
    store = _Store(fail=True)
    ledger = RedisDeliveryLedger(event_id="e", client=store)
    assert ledger.is_done("slack") is False
    ledger.load_summary()
    ledger.save_summary({})
    assert store.calls == ["exists"]
    # The delivery's own calls are made as before.
    ledger.mark_done("slack")
    assert store.calls == ["exists", "set"]


@pytest.mark.parametrize("fails", [True, False])
def test_the_task_keeps_the_result_for_the_next_attempt(
    monkeypatch: pytest.MonkeyPatch, fails: bool
) -> None:
    store = _Store()

    async def dispatch(*, summary: DeliverySummary, **_: Any) -> dict[str, Any]:
        summary.channel("slack").fail("temporary", "timeout")
        if fails:
            error = RuntimeError("x")
            attach_summary(error, summary)
            raise error
        return {"retryable_failures": True}

    monkeypatch.setattr(notify, "dispatch", dispatch)
    monkeypatch.setattr(
        notify,
        "ledger_for_event",
        lambda event: RedisDeliveryLedger(event_id=str(event), client=store),
    )
    task = SimpleNamespace(request=SimpleNamespace(id="t", retries=0))

    with pytest.raises((RuntimeError, NotificationDeliveryError)) as raised:
        notify._run_notification(task, "scan_completed", {}, ["slack"])

    result = attached_result(raised.value)
    assert result is not None
    saved = RedisDeliveryLedger(event_id="t", client=store).load_summary()
    assert saved == result["detail_params"]


def test_an_unresponsive_redis_costs_one_call_however_many_channels(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name in ("SLACK", "TEAMS"):
        monkeypatch.setenv(f"{name}_WEBHOOK_URL", "ftp://127.0.0.1/x")
    monkeypatch.setenv("SMTP_HOST", "127.0.0.1")
    store = _Store(fail=True)
    summary = DeliverySummary(kind="scan_completed")
    ledger = RedisDeliveryLedger(event_id="e", client=store)

    with pytest.raises(Exception):  # noqa: B017 - the channel's own error
        asyncio.run(
            dispatch(
                kind="scan_completed",
                context={},
                channels=["slack", "teams", "email"],
                recipients=["a@example.test", "b@example.test"],
                ledger=ledger,
                summary=summary,
            )
        )
    roll_up(ledger, summary, retry=False)

    # The delivery's own look at the first channel; nothing for the history.
    assert store.calls == ["exists"]
    assert summary.channels["teams"].codes == {"permanent": {"not_tried"}}


def test_a_retry_without_the_earlier_result_does_not_call_a_channel_untried() -> None:
    broke, untried = ChannelTally(), ChannelTally()
    broke.fail("permanent", "unexpected")
    untried.fail("permanent", "not_tried")
    summary = DeliverySummary(channels={"slack": broke, "teams": untried})

    total = roll_up(NullLedger(), summary, retry=True).params()

    assert total["channels"]["slack"]["state"] == "permanent"
    assert total["channels"]["teams"]["state"] == "no_record"


def test_a_lost_result_stays_unknown_through_later_attempts() -> None:
    first = DeliverySummary(channels={"slack": ChannelTally(sent=1)}, partial=True)

    later = DeliverySummary(channels={"slack": ChannelTally(sent=1)}).merged_onto(
        first.ledger_state()
    )

    assert later.params()["status"] == "no_record"


def test_a_lost_result_is_not_hidden_when_no_channel_is_left() -> None:
    assert roll_up(NullLedger(), DeliverySummary(), retry=True).params()["status"] == "no_record"
    assert roll_up(NullLedger(), DeliverySummary(), retry=False).params()["status"] == "none"


def test_not_tried_after_a_lost_result_names_no_failure() -> None:
    untried = ChannelTally()
    untried.fail("permanent", "not_tried")

    total = roll_up(NullLedger(), DeliverySummary(channels={"email": untried}), retry=True)

    email = total.params()["channels"]["email"]
    assert (email["state"], email["permanent"], email["codes"]) == ("no_record", 0, {})
