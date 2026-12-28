# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
What one notification did on each channel, as closed vocabulary and numbers.

``services.task_run_recorder`` stores it in ``task_runs.result``, and
``GET /v1/admin/notifications/deliveries`` reads it back. Nothing here can hold
text from outside: a kind, a channel and a failure code are each one of a fixed
set, a status is an HTTP or SMTP reply number, everything else is a count.
Addresses, URLs, subjects, bodies, project names and the other side's replies
have no field to go in.

A run that ends by raising has no return value for the recorder to read, so the
summary rides on the exception (:func:`attach_summary`). Only an instance of
:class:`DeliverySummary` is ever taken from there.
"""

from __future__ import annotations

import ssl
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any, Final

from models.notification import NOTIFICATION_KIND_VALUES

#: ``result.detail_code`` of a row that carries a delivery summary.
DETAIL_CODE: Final = "notification.delivery"

CHANNELS: Final = ("email", "slack", "teams", "ticket")

#: Worst first. A channel, and the notification as a whole, takes the first that
#: applies. ``none`` is a notification with no channel outside the portal.
STATUS_PERMANENT: Final = "permanent"
STATUS_TEMPORARY: Final = "temporary"
#: Finished by an earlier attempt that left no result, so nobody knows whether
#: it got through.
STATUS_UNRECORDED: Final = "no_record"
STATUS_SENT: Final = "sent"
STATUS_NOT_CONFIGURED: Final = "not_configured"
STATUS_NONE: Final = "none"
STATUS_VALUES: Final = (
    STATUS_PERMANENT,
    STATUS_TEMPORARY,
    STATUS_UNRECORDED,
    STATUS_SENT,
    STATUS_NOT_CONFIGURED,
    STATUS_NONE,
)

#: Why a channel did not send. ``unexpected`` is an error none of the others
#: describes; the worker log names it.
CODES: Final = (
    "connect_failed",
    "connection_lost",
    "timeout",
    "tls_failed",
    "auth_rejected",
    "sender_rejected",
    "recipient_rejected",
    "recipient_deferred",
    "smtp_4xx",
    "smtp_5xx",
    "http_4xx",
    "http_5xx",
    "rate_limited",
    "invalid_response",
    "invalid_config",
    "invalid_message",
    "not_configured",
    "no_recipients",
    "no_builder",
    "not_tried",
    "unexpected",
)

#: Kinds sent outward that are not in the in-app enum.
_DISPATCH_ONLY_KINDS: Final = (
    "new_critical_cve",
    "user_deactivated",
    "password_reset",
    "queue_backlog_alert",
    "webhook_capacity_retry_exhausted",
)
KINDS: Final = frozenset(NOTIFICATION_KIND_VALUES) | frozenset(_DISPATCH_ONLY_KINDS)

_CODE_CLASSES: Final = (STATUS_PERMANENT, STATUS_TEMPORARY, STATUS_NOT_CONFIGURED)

#: How one email recipient stands, under its delivery ledger unit. Kept in the
#: Redis summary only, never in the row, the API or a log.
UNIT_SENT: Final = "sent"
UNIT_REFUSED: Final = "refused"
UNIT_WAITING: Final = "waiting"
UNIT_UNRECORDED: Final = "unrecorded"
_UNIT_FINISHED: Final = (UNIT_SENT, UNIT_REFUSED)
_UNIT_OUTCOMES: Final = (UNIT_SENT, UNIT_REFUSED, UNIT_WAITING, UNIT_UNRECORDED)
_UNIT_PREFIX: Final = "email:"
_ATTRIBUTE: Final = "_delivery_summary"
#: No notification has this many recipients; a larger count is damaged data.
MAX_COUNT: Final = 1_000_000


def known_kind(kind: object) -> str | None:
    return kind if isinstance(kind, str) and kind in KINDS else None


def _count(value: object) -> int:
    return min(value, MAX_COUNT) if type(value) is int and value > 0 else 0


def _codes(values: object) -> set[str]:
    if not isinstance(values, list | set):
        return set()
    return {v for v in values if isinstance(v, str) and v in CODES}


def _statuses(values: object) -> set[int]:
    if not isinstance(values, list | set):
        return set()
    return {v for v in values if type(v) is int and 100 <= v <= 999}


@dataclass
class ChannelTally:
    """One channel. Counts are email recipients, or 0/1 for a webhook."""

    sent: int = 0
    #: Finished by an earlier attempt with no result on record, so not sent
    #: again and not known to have been delivered.
    already_sent: int = 0
    not_configured: int = 0
    temporary: int = 0
    permanent: int = 0
    #: Failure codes by ``permanent``, ``temporary`` or ``not_configured``.
    codes: dict[str, set[str]] = field(default_factory=dict)
    #: Reply numbers by failure code.
    statuses: dict[str, set[int]] = field(default_factory=dict)
    #: Email only: ``unit -> (outcome, code, reply number)``. The counts above
    #: include them.
    units: dict[str, tuple[str, str | None, int | None]] = field(default_factory=dict)

    def record(
        self, unit: str, outcome: str, code: str | None = None, status: int | None = None
    ) -> None:
        """One recipient's outcome, one of the ``UNIT_*`` values."""
        self.units[unit] = (outcome, code, status)
        if outcome == UNIT_SENT:
            self.sent += 1
        elif outcome == UNIT_UNRECORDED:
            self.already_sent += 1
        else:
            kind = STATUS_PERMANENT if outcome == UNIT_REFUSED else STATUS_TEMPORARY
            self.fail(kind, code or "unexpected", status)

    def _without_unit(self, kind: str, outcome: str) -> int:
        """Failures of ``kind`` that no recipient stands for: the channel's own."""
        total: int = getattr(self, kind)
        return max(0, total - sum(u[0] == outcome for u in self.units.values()))

    def fail(self, kind_of_failure: str, code: str, status: int | None = None) -> None:
        """``kind_of_failure`` is ``permanent``, ``temporary`` or ``not_configured``."""
        setattr(self, kind_of_failure, getattr(self, kind_of_failure) + 1)
        code = code if code in CODES else "unexpected"
        self.codes.setdefault(kind_of_failure, set()).add(code)
        if _statuses([status]):
            self.statuses.setdefault(code, set()).update(_statuses([status]))

    @property
    def attempted(self) -> bool:
        """Whether anything was, or had been, sent or tried."""
        return bool(self.sent or self.already_sent or self.temporary or self.permanent)

    @property
    def state(self) -> str:
        if self.permanent:
            return STATUS_PERMANENT
        if self.temporary:
            return STATUS_TEMPORARY
        if self.already_sent:
            return STATUS_UNRECORDED
        if self.sent:
            return STATUS_SENT
        return STATUS_NOT_CONFIGURED

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "sent": _count(self.sent),
            "already_sent": _count(self.already_sent),
            "not_configured": _count(self.not_configured),
            "temporary": _count(self.temporary),
            "permanent": _count(self.permanent),
            "codes": {
                k: sorted(_codes(v)) for k, v in self.codes.items() if k in _CODE_CLASSES and v
            },
            "statuses": {
                k: sorted(_statuses(v))
                for k, v in self.statuses.items()
                if k in CODES and _statuses(v)
            },
        }

    @classmethod
    def from_dict(cls, data: object) -> ChannelTally:
        """The counts of a stored :meth:`to_dict`, with its ``units`` if any."""
        if not isinstance(data, Mapping):
            return cls()
        codes = data.get("codes")
        statuses = data.get("statuses")
        units = data.get("units")
        return cls(
            units={
                unit: parsed
                for unit, value in (units.items() if isinstance(units, Mapping) else ())
                if (parsed := _unit(unit, value)) is not None
            },
            sent=_count(data.get("sent")),
            already_sent=_count(data.get("already_sent")),
            not_configured=_count(data.get("not_configured")),
            temporary=_count(data.get("temporary")),
            permanent=_count(data.get("permanent")),
            codes={
                k: _codes(v)
                for k, v in (codes.items() if isinstance(codes, Mapping) else ())
                if k in _CODE_CLASSES
            },
            statuses={
                k: _statuses(v)
                for k, v in (statuses.items() if isinstance(statuses, Mapping) else ())
                if k in CODES
            },
        )


def _unit(unit: object, value: object) -> tuple[str, str | None, int | None] | None:
    if not (isinstance(unit, str) and unit.startswith(_UNIT_PREFIX)):
        return None
    if not (isinstance(value, list | tuple) and len(value) == 3 and value[0] in _UNIT_OUTCOMES):
        return None
    outcome, code, status = value
    return (
        outcome,
        code if code in CODES else None,
        status if _statuses([status]) else None,
    )


def finished_mark(outcome: str, code: str | None = None, status: int | None = None) -> str:
    """What the delivery ledger keeps for a finished email recipient."""
    return outcome if outcome == UNIT_SENT else f"{outcome}|{code or ''}|{status or ''}"


def _from_mark(mark: str) -> tuple[str, str | None, int | None]:
    """A mark that says neither (an older one) leaves the outcome unrecorded."""
    outcome, _, rest = mark.partition("|")
    code, _, status = rest.partition("|")
    if outcome not in _UNIT_FINISHED:
        return (UNIT_UNRECORDED, None, None)
    number = int(status) if status.isdecimal() else None
    return (outcome, code if code in CODES else None, number if _statuses([number]) else None)


def _merge_email(before: ChannelTally, now: ChannelTally) -> ChannelTally:
    """Recipient by recipient: each is counted once, and one this attempt did
    not have (taken off the list, or the list could not be read) stands as it
    did."""
    units = dict(before.units)
    for unit, new in now.units.items():
        old = units.get(unit)
        # A finished recipient is not tried again, whatever a later or a
        # concurrent attempt says; delivered beats refused.
        if old and old[0] in _UNIT_FINISHED and new[0] not in _UNIT_FINISHED:
            continue
        if old and old[0] == UNIT_SENT:
            continue
        units[unit] = new
    return _rebuilt(units, permanent_from=(before, now), temporary_from=(now,))


def _rebuilt(
    units: Mapping[str, tuple[str, str | None, int | None]],
    *,
    permanent_from: tuple[ChannelTally, ...],
    temporary_from: tuple[ChannelTally, ...],
) -> ChannelTally:
    merged = ChannelTally()
    for unit, (outcome, code, status) in units.items():
        merged.record(unit, outcome, code, status)
    # Failures of the channel as a whole, which no recipient stands for.
    for name, outcome, sources in (
        (STATUS_PERMANENT, UNIT_REFUSED, permanent_from),
        (STATUS_TEMPORARY, UNIT_WAITING, temporary_from),
    ):
        extra = max(source._without_unit(name, outcome) for source in sources)
        if not extra:
            continue
        setattr(merged, name, getattr(merged, name) + extra)
        for source in sources:
            if not source._without_unit(name, outcome):
                continue
            for code in source.codes.get(name, set()):
                merged.codes.setdefault(name, set()).add(code)
                if code in source.statuses:
                    merged.statuses.setdefault(code, set()).update(source.statuses[code])
    return merged


def _merge(channel: str, before: ChannelTally, now: ChannelTally) -> ChannelTally:
    """``before`` is the channel as of the earlier attempts, ``now`` this one.

    An attempt that did not try the channel (turned off since, no recipients
    left) says nothing about it. A webhook is one unit, so otherwise the latest
    attempt says how it stands. Email is kept per recipient.
    """
    if not now.attempted:
        return before if before.attempted else now
    # An earlier result stands over a channel merely left untried.
    if before.attempted and "not_tried" in now.codes.get(STATUS_PERMANENT, set()):
        return before
    if channel == "email":
        return _merge_email(before, now)
    # Delivered stands, whatever a later or a concurrent attempt is told.
    if before.sent and not now.sent:
        return before
    # Skipped as finished: the earlier result stands, if it was a finishing one
    # (delivered, or answered with something other than 2xx, 4xx, 5xx).
    finished = before.sent or before.already_sent or (
        "invalid_response" in before.codes.get(STATUS_PERMANENT, set())
    )
    return before if now.already_sent and finished else now


@dataclass
class DeliverySummary:
    kind: str | None = None
    channels: dict[str, ChannelTally] = field(default_factory=dict)
    #: An earlier attempt's result could not be read, so nothing that looks
    #: complete is claimed.
    partial: bool = False

    def __post_init__(self) -> None:
        self.kind = known_kind(self.kind)

    def channel(self, name: str) -> ChannelTally:
        return self.channels.setdefault(name, ChannelTally())

    def _known(self, tally: ChannelTally) -> ChannelTally:
        """"Not tried" is not a failure when an earlier attempt, whose result
        was lost, may have sent it."""
        untried = tally.permanent == 1 and tally.codes.get(STATUS_PERMANENT) == {"not_tried"}
        return ChannelTally() if self.partial and untried else tally

    def _state(self, tally: ChannelTally) -> str:
        state = self._known(tally).state
        if self.partial and state in (STATUS_SENT, STATUS_NOT_CONFIGURED):
            return STATUS_UNRECORDED
        return state

    @property
    def status(self) -> str:
        states = {self._state(t) for name, t in self.channels.items() if name in CHANNELS}
        nothing = STATUS_UNRECORDED if self.partial else STATUS_NONE
        return next((s for s in STATUS_VALUES if s in states), nothing)

    def merged_onto(self, earlier: object) -> DeliverySummary:
        """This attempt on top of ``earlier``, a stored :meth:`params`."""
        stored = earlier.get("channels") if isinstance(earlier, Mapping) else None
        channels = {
            name: ChannelTally.from_dict(data)
            for name, data in (stored.items() if isinstance(stored, Mapping) else ())
            if name in CHANNELS
        }
        for name, tally in self.channels.items():
            channels[name] = _merge(name, channels[name], tally) if name in channels else tally
        partial = isinstance(earlier, Mapping) and earlier.get("partial") is True
        return DeliverySummary(kind=self.kind, channels=channels, partial=self.partial or partial)

    def ask_ledger(self, ledger: Any, attempt: DeliverySummary) -> None:
        """A recipient finished elsewhere: unrecorded, or waiting and not on
        this attempt's list."""
        email = self.channels.get("email")
        if email is None:
            return
        listed = attempt.channels["email"].units if "email" in attempt.channels else {}
        units = dict(email.units)
        for unit, (outcome, _code, _status) in email.units.items():
            if outcome == UNIT_UNRECORDED or (outcome == UNIT_WAITING and unit not in listed):
                mark = ledger.finished(unit)
                if mark is not None:
                    units[unit] = _from_mark(mark)
        if units != email.units:
            self.channels["email"] = _rebuilt(
                units, permanent_from=(email,), temporary_from=(email,)
            )

    def params(self) -> dict[str, Any]:
        return {
            "kind": known_kind(self.kind),
            "status": self.status,
            "channels": {
                name: {**self._known(tally).to_dict(), "state": self._state(tally)}
                for name, tally in self.channels.items()
                if name in CHANNELS
            },
        }

    def ledger_state(self) -> dict[str, Any]:
        """:meth:`params` plus the recipients, for the next attempt. Redis only."""
        state = self.params()
        if self.partial:
            state["partial"] = True
        email = self.channels.get("email")
        if email is not None:
            state["channels"]["email"]["units"] = {u: list(v) for u, v in email.units.items()}
        return state

    def to_result(self) -> dict[str, Any]:
        """The two keys ``services.task_run_recorder`` reads."""
        return {"detail_code": DETAIL_CODE, "detail_params": self.params()}


def roll_up(ledger: Any, attempt: DeliverySummary, *, retry: bool) -> DeliverySummary:
    """The notification as it stands after this attempt, kept for the next one.

    Called before the task raises, so it is saved before a retry can start.
    """
    earlier = ledger.load_summary()
    total = attempt.merged_onto(earlier)
    total.partial = total.partial or (retry and earlier is None)
    total.ask_ledger(ledger, attempt)
    ledger.save_summary(total.ledger_state())
    return total


def attach_summary(exc: BaseException, summary: DeliverySummary) -> None:
    try:
        setattr(exc, _ATTRIBUTE, summary)
    except AttributeError:
        pass


def attached_result(exc: BaseException | None) -> dict[str, Any] | None:
    """The result carried by ``exc``, if it is a summary and nothing else.

    Never raises: the history row is closed whatever the exception is like.
    """
    try:
        summary = getattr(exc, _ATTRIBUTE, None)
        if type(summary) is not DeliverySummary:
            return None
        return summary.to_result()
    except Exception:  # noqa: BLE001
        return None


def causes(exc: BaseException) -> Iterator[BaseException]:
    """``exc`` and what it was raised from."""
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        yield current
        current = current.__cause__ or current.__context__


def is_tls_failure(exc: BaseException) -> bool:
    return any(isinstance(c, ssl.SSLError | ssl.CertificateError) for c in causes(exc))


__all__ = [
    "CHANNELS",
    "CODES",
    "DETAIL_CODE",
    "KINDS",
    "STATUS_VALUES",
    "ChannelTally",
    "DeliverySummary",
    "attach_summary",
    "attached_result",
    "causes",
    "finished_mark",
    "is_tls_failure",
    "known_kind",
    "roll_up",
]
