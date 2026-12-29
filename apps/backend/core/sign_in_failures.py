# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Counts of failed sign-ins, kept in this process until they are saved.

``/auth/login`` and ``/auth/mfa/verify`` call :func:`record` where an attempt
ends. That adds one to a few dictionaries and nothing else: no query, no Redis
call and no account lookup, so an attempt costs the same whether or not its
address belongs to anybody, and a database that is down does not change the
answer. ``services.sign_in_failure_store`` saves the counts every few seconds
and finds the accounts then.

What is counted is decided by where the attempt ended, not by its status code:

* ``wrong_password``: the address and password did not match an account that
  can sign in.
* ``wrong_code``: the password was right and the code was not.
* ``account_paused``: refused before it was tried, because too many attempts
  on the same address had failed.
* ``rate_limited``: refused before it was read, because too many requests came
  from the same client address. Which account it was for is not known.

The failure that starts a pause is a ``wrong_password`` or a ``wrong_code``,
once.

The hour is the one the attempt failed in (UTC), so a late save does not move
it. Two limits bound the memory: :data:`MAX_ADDRESSES` and
:data:`MAX_ACCOUNTS`, over all hours together. At a limit the oldest key that
was seen once makes room for a new one; when every key was seen more often,
the new one is not kept. The totals count every attempt either way, and an
attempt whose account was not kept is counted as ``unresolved``.
"""

from __future__ import annotations

import ipaddress
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Final, Literal

import structlog
from starlette.requests import Request

from core.client_ip import resolve_client_ip
from core.security import normalize_email

log = structlog.get_logger("auth.sign_in_failures")

Outcome = Literal["wrong_password", "wrong_code", "account_paused", "rate_limited"]
OUTCOMES: Final[tuple[Outcome, ...]] = (
    "wrong_password",
    "wrong_code",
    "account_paused",
    "rate_limited",
)

#: The routes whose per-address limit counts as a failed sign-in. The handler
#: that answers it serves every limited route.
SIGN_IN_ROUTES: Final = frozenset({"/auth/login", "/auth/mfa/verify"})

MAX_ADDRESSES: Final = 1_000
MAX_ACCOUNTS: Final = 1_000
#: Keys in use at which a save is asked for before its turn.
WAKE_AT: Final = 0.8
#: How long counts are kept while they cannot be saved.
KEEP_UNSAVED: Final = timedelta(hours=24)

#: How many attempts ended in each way, in the order of :data:`OUTCOMES`.
Counts = list[int]
#: The start of the hour, and the address or the account.
Key = tuple[datetime, str]


def _none() -> Counts:
    return [0] * len(OUTCOMES)


def hour_of(moment: datetime) -> datetime:
    return moment.astimezone(UTC).replace(minute=0, second=0, microsecond=0)


def group_address(address: str) -> str:
    """The address as it is counted: an IPv6 one stands for its /64.

    One subscriber usually holds a whole /64 and can use any address in it. An
    IPv4 address written as an IPv6 one (``::ffff:203.0.113.7``) is the IPv4 one.
    """
    parsed = ipaddress.ip_address(address)
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        parsed = parsed.ipv4_mapped
    if parsed.version == 4:
        return str(parsed)
    return str(ipaddress.ip_network((parsed, 64), strict=False))


class KeyedCounts:
    """Counts per key, at most ``limit`` keys."""

    def __init__(self, limit: int) -> None:
        self._limit = limit
        self.counts: dict[Key, Counts] = {}
        #: The keys seen once, oldest first, so that making room needs no scan.
        self._once: dict[Key, None] = {}

    def add(self, key: Key, counts: Counts) -> tuple[Key, int] | None:
        """Add ``counts``. The key that was not kept for it, and its attempts."""
        lost: tuple[Key, int] | None = None
        known = self.counts.get(key)
        if known is None:
            if len(self.counts) >= self._limit:
                oldest = next(iter(self._once), None)
                if oldest is None:
                    return key, sum(counts)
                del self._once[oldest], self.counts[oldest]
                lost = oldest, 1
            known = self.counts[key] = _none()
        for index, count in enumerate(counts):
            known[index] += count
        if sum(known) == 1:
            self._once[key] = None
        else:
            self._once.pop(key, None)
        return lost

    def forget(self, before: datetime) -> None:
        for key in [key for key in self.counts if key[0] < before]:
            del self.counts[key]
            self._once.pop(key, None)

    @property
    def filling(self) -> bool:
        return len(self.counts) >= self._limit * WAKE_AT


@dataclass
class Batch:
    """What was counted since the last save."""

    totals: dict[datetime, Counts] = field(default_factory=dict)
    #: Attempts per hour that named an account which was not kept.
    unresolved: dict[datetime, int] = field(default_factory=dict)
    addresses: KeyedCounts = field(default_factory=lambda: KeyedCounts(MAX_ADDRESSES))
    accounts: KeyedCounts = field(default_factory=lambda: KeyedCounts(MAX_ACCOUNTS))

    def __bool__(self) -> bool:
        return bool(self.totals)

    def add_address(self, key: Key, counts: Counts) -> None:
        self.addresses.add(key, counts)

    def add_account(self, key: Key, counts: Counts) -> None:
        lost = self.accounts.add(key, counts)
        if lost is not None:
            (hour, _email), attempts = lost
            self.unresolved[hour] = self.unresolved.get(hour, 0) + attempts

    def add_total(self, hour: datetime, counts: Counts) -> None:
        known = self.totals.setdefault(hour, _none())
        for index, count in enumerate(counts):
            known[index] += count

    def absorb(self, newer: Batch) -> None:
        for hour, counts in newer.totals.items():
            self.add_total(hour, counts)
        for hour, attempts in newer.unresolved.items():
            self.unresolved[hour] = self.unresolved.get(hour, 0) + attempts
        for key, counts in newer.addresses.counts.items():
            self.add_address(key, counts)
        for key, counts in newer.accounts.counts.items():
            self.add_account(key, counts)

    def forget(self, before: datetime) -> int:
        """Drop the hours that start before ``before``; how many attempts."""
        old = [hour for hour in self.totals if hour < before]
        dropped = sum(sum(self.totals.pop(hour)) for hour in old)
        for hour in old:
            self.unresolved.pop(hour, None)
        self.addresses.forget(before)
        self.accounts.forget(before)
        return dropped


class SignInFailures:
    """The counts of one process. Any thread may add to them.

    The rate limit's handler runs in a thread of the pool and the two routes
    run on the event loop, so this is a ``threading.Lock``, held only while
    dictionaries change.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._pending = Batch()
        self._wake: Callable[[], object] | None = None
        #: Asked for a save that has not begun, or the last one failed and the
        #: next is on its own time.
        self._quiet = False

    def note(
        self,
        outcome: Outcome,
        *,
        address: str | None,
        email: str | None = None,
        at: datetime | None = None,
    ) -> None:
        """Count one attempt. Never raises and never waits for anything."""
        try:
            hour = hour_of(at or datetime.now(UTC))
            one = [int(name == outcome) for name in OUTCOMES]
            grouped = None if address is None else group_address(address)
            account = None if email is None else normalize_email(email)
            wake = None
            with self._lock:
                pending = self._pending
                pending.add_total(hour, one)
                if grouped is not None:
                    pending.add_address((hour, grouped), one)
                if account is not None:
                    pending.add_account((hour, account), one)
                if not self._quiet and (pending.addresses.filling or pending.accounts.filling):
                    self._quiet, wake = True, self._wake
            if wake is not None:
                wake()
        except Exception as exc:  # noqa: BLE001 - a count must not fail a sign-in
            log.warning("sign_in_failure_not_counted", error_type=type(exc).__name__)

    def on_filling(self, wake: Callable[[], object] | None) -> None:
        """Call ``wake`` when a limit comes near. From any thread."""
        with self._lock:
            self._wake = wake

    def take(self) -> Batch:
        """Everything counted so far, which the caller now has to save."""
        with self._lock:
            taken, self._pending = self._pending, Batch()
            self._quiet = False
        return taken

    def put_back(self, batch: Batch) -> None:
        """Keep what could not be saved, together with what came since."""
        with self._lock:
            batch.absorb(self._pending)
            self._pending = batch
            self._quiet = True

    def forget_unsaved(self, now: datetime) -> int:
        """Drop the hours that ended :data:`KEEP_UNSAVED` ago or earlier."""
        with self._lock:
            return self._pending.forget(hour_of(now - KEEP_UNSAVED))

    def clear(self) -> None:
        with self._lock:
            self._pending = Batch()
            self._quiet = False


#: This process's counts.
failures = SignInFailures()


def record(request: Request, outcome: Outcome, *, email: str | None = None) -> None:
    """Count an attempt of ``request``, under the address the audit log uses."""
    client = request.client
    address = resolve_client_ip(
        request.headers.get("x-forwarded-for"), client.host if client else None
    )
    failures.note(outcome, address=address, email=email)


def record_rate_limited(request: Request) -> None:
    """Count a request the per-address limit refused, if it was a sign-in."""
    route = getattr(request, "scope", {}).get("route")
    if getattr(route, "path", None) in SIGN_IN_ROUTES:
        record(request, "rate_limited")


__all__ = [
    "KEEP_UNSAVED",
    "MAX_ACCOUNTS",
    "MAX_ADDRESSES",
    "OUTCOMES",
    "SIGN_IN_ROUTES",
    "Batch",
    "Counts",
    "Outcome",
    "SignInFailures",
    "failures",
    "group_address",
    "hour_of",
    "record",
    "record_rate_limited",
]
