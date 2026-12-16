# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Which deadline governs a finding: the policy's or the person's (ER28a).

A finding can carry two deadlines. ``vuln_sla_days`` derives one from the
severity, and ER28a lets a person write one down in ``due_on``. They disagree,
and something has to say which is the deadline.

The rule: the EARLIEST of the two. A person may commit to a date sooner than
the policy, never later.

Why that and not either alternative
-----------------------------------
1. A person who writes an earlier date is making a commitment. If the policy
   date kept winning, that commitment would be recorded and then quietly
   ignored, and the person would believe a date was being tracked that was not.
2. A person who writes a later date is not entitled to relax the organization's
   policy on their own. If the later date won, one person could move an
   organization-wide deadline by editing a field.
3. A person's date must not become a way to stop the SLA clock without a
   record. A clock does stop, but only through an approved exception that
   pauses the SLA, which leaves an approval and an audit trail; a
   later-date-wins rule would stop it with none of that record.
4. It gives ``due_on`` force where the policy has none. ``info`` and
   ``unknown`` severities have no SLA window, so their ``sla_due`` is NULL and
   they can never be overdue. Under earliest-wins a person can put a real
   deadline on one. Under policy-always-wins the field would be decorative on
   exactly the rows most likely to need it.

Reason 3 holds whatever the closed set is: ``suppressed`` keeps the clock
running (it is absent from ``services.policy_gate._CLOSED_FINDING_STATUSES``),
and an exception that pauses the SLA is the recorded way to stop it. Reasons
1, 2 and 4 do not depend on either.

Which pairs this module's instants govern (stage 2b-09b)
--------------------------------------------------------
A package finding whose pair ``(project, gate)`` is cut over to the finding
layer has one deadline, ``security_findings.due_on``, which
``services.security_finding_sla.refresh_pair`` derives by the same
earliest-wins rule from the committed day (``committed_due_on``), in whole
UTC days (:func:`security_finding_due_on`). Reading a written date in the
organization's timezone (:func:`manual_due_instant`) remains only for the
pairs not cut over, and for the SCA sweep's hand-over boundary on a cut-over
pair (``services.security_finding_sla.legacy_due``).

A date is not an instant
------------------------
``due_on`` is a calendar date and the SLA due is a timestamp, so comparing them
needs a boundary. A deadline of the 7th is met by work finished during the 7th,
so it expires at the END of that day: the instant is the start of the 8th, in
UTC. Both the SQL and the Python side say that in those terms rather than each
rounding in its own direction.
"""

from __future__ import annotations

from datetime import UTC, date, datetime, time, timedelta, tzinfo
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import structlog

log = structlog.get_logger("services.due_date")

#: What ``due_source`` can say. ``None`` when the finding has no deadline at
#: all (no SLA window for its severity, and nobody wrote a date down).
DUE_SOURCE_SLA = "sla"
DUE_SOURCE_MANUAL = "manual"
DUE_SOURCE_VALUES = (DUE_SOURCE_SLA, DUE_SOURCE_MANUAL)


#: Used when an organization has no timezone, and when the one it has cannot
#: be loaded. Matches the column default, so a deployment that sets nothing
#: keeps the behaviour it had before 0083.
DEFAULT_TIMEZONE = "UTC"


def resolve_timezone(name: str | None, *, organization_id: object = None) -> tzinfo:
    """The zone to read calendar deadlines in, falling back to UTC.

    Falls back rather than raising, and that is a deliberate trade. The
    column takes any text because a CHECK constraint cannot consult
    ``pg_timezone_names``, so a value written straight to the database can be
    nonsense. This function is called from the SLA sweep and from list
    endpoints; raising there would take out an unrelated tenant's alerting
    over one organization's bad string. The input path (``schemas.admin``)
    rejects unloadable names, so this branch should be unreachable through
    the product.
    """
    if not name:
        return UTC
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        # The organization id travels with the value: without it the line
        # says a string could not be loaded and nobody can find whose setting
        # to fix, and that organization goes on believing its timezone
        # applies.
        log.warning(
            "due_date_timezone_unloadable",
            timezone=name,
            organization_id=None if organization_id is None else str(organization_id),
        )
        return UTC


def manual_due_instant(
    due_on: date | None,
    *,
    timezone: str | None = None,
    organization_id: object = None,
) -> datetime | None:
    """The instant a calendar deadline expires: the start of the NEXT day.

    Next day *in the organization's timezone*, not in UTC. A date somebody
    typed is a calendar date in the place they work: read in UTC, a deadline
    of the 7th expires at 19:00 on the 7th for someone at UTC-5, while it is
    still the day they were given. East of UTC the same reading hands out
    extra hours instead, which is why only half of this was ever reported.

    The SQL twin builds the same instant with
    ``timezone(<zone>, due_on::timestamp + interval '1 day')``, which reads the
    naive next-midnight AS that zone's wall clock and yields a timestamptz.
    Converting it back to a naive UTC value, or casting ``due_on`` to
    ``timestamptz`` directly, would let the session timezone move the instant
    and make the verdict depend on a connection setting. ``tests`` drives both
    against each other across zones east of, west of, and equal to UTC, under
    session timezones east of, west of, and equal to UTC as well.
    """
    if due_on is None:
        return None
    zone = resolve_timezone(timezone, organization_id=organization_id)
    return datetime.combine(due_on + timedelta(days=1), time.min, tzinfo=zone)


def effective_due(
    *,
    sla_due: datetime | None,
    due_on: date | None,
    timezone: str | None = None,
    organization_id: object = None,
) -> tuple[datetime | None, str | None]:
    """``(instant, source)`` for the deadline that actually governs.

    Returns ``(None, None)`` when there is no deadline of either kind. A tie
    resolves to the policy, which changes no verdict and keeps the source
    stable when a person writes down exactly the policy date.
    """
    manual = manual_due_instant(
        due_on, timezone=timezone, organization_id=organization_id
    )
    if manual is None and sla_due is None:
        return None, None
    if manual is None:
        return sla_due, DUE_SOURCE_SLA
    if sla_due is None:
        return manual, DUE_SOURCE_MANUAL
    if manual < sla_due:
        return manual, DUE_SOURCE_MANUAL
    return sla_due, DUE_SOURCE_SLA


def manual_due_is_ignored(
    *, sla_due: datetime | None, due_on: date | None
) -> bool:
    """Whether a written-down date is LATER than the policy's, by calendar day.

    The write path reports this so the person who just typed a date is told at
    that moment when the policy date still applies. Learning it later from a
    list nobody re-reads is the mirror of the failure this rule exists to
    prevent: believing a deadline is tracked when it is not.

    This compares calendar days while :func:`effective_due` compares instants,
    and the difference is deliberate rather than an oversight.

    ``sla_due`` carries a time of day, because it is the detection moment plus
    a window: 7 Sep 14:23, not 7 Sep. A date written as 7 Sep expires at the
    end of that day, 8 Sep 00:00, which is later, so the policy correctly keeps
    the verdict. But the screen shows that policy deadline as "7 Sep", so
    telling somebody who typed 7 Sep that their date was ignored would be
    reporting a disagreement they cannot see and did not cause. They asked for
    the day the policy already requires, and they got it.

    So the verdict is decided on instants, where the time of day matters, and
    the message is decided on days, which is the unit the person typed in and
    the unit the screen displays. Only a strictly later DAY is worth a warning.
    """
    if due_on is None or sla_due is None:
        # No competition: a written date with no policy date always governs.
        return False
    return due_on > sla_due.astimezone(UTC).date()


def security_finding_due_on(
    *,
    sla_started_at: datetime | None,
    days: int | None,
    paused_days: int = 0,
) -> date | None:
    """The last day of a security check finding's remediation window (2a-12).

    The UTC day the clock started, plus the gate's window for the severity,
    plus the days earlier exception pauses took. ``None`` when there is no
    start or no window. Nobody writes ``due_on`` by hand on this layer; a
    package finding's committed day (stage 2b, ``committed_due_on``) competes
    with this value in :func:`security_finding_committed_due_on`.

    The day is read in UTC, as an exception's ``expires_on`` is: both
    decide what the findings list shows on a given UTC day, and a deadline
    in one zone next to an exception end in another would let the two
    disagree for part of a day. ``services.security_finding_sla`` computes the
    same value in SQL; ``tests`` hold the two together.
    """
    if sla_started_at is None or days is None:
        return None
    started = sla_started_at.astimezone(UTC).date()
    return started + timedelta(days=days + paused_days)


def security_finding_committed_due_on(
    *, computed: date | None, committed_due_on: date | None
) -> date | None:
    """A package finding's deadline (stage 2b-09b, D2b-4): the earlier of the
    computed day (:func:`security_finding_due_on`) and the day a person
    committed to, whichever exists. ``None`` when neither does.

    The earliest-wins rule of this module, on whole UTC days: both values are
    calendar days of the same clock, so there is no instant to compare.
    ``services.security_finding_sla.refresh_pair`` computes the same value in
    SQL with ``LEAST``, which skips a NULL as this does.
    """
    if computed is None:
        return committed_due_on
    if committed_due_on is None:
        return computed
    return min(computed, committed_due_on)


def security_finding_overdue(
    *, due_on: date | None, open_status: bool, paused: bool, today: date
) -> bool:
    """A deadline of the 7th is met by work done during the 7th: overdue from
    the 8th (UTC), while the finding is open and its clock is not paused."""
    return due_on is not None and open_status and not paused and due_on < today


__all__ = [
    "security_finding_committed_due_on",
    "security_finding_due_on",
    "security_finding_overdue",
    "DUE_SOURCE_MANUAL",
    "DUE_SOURCE_SLA",
    "DUE_SOURCE_VALUES",
    "effective_due",
    "DEFAULT_TIMEZONE",
    "manual_due_instant",
    "resolve_timezone",
    "manual_due_is_ignored",
]
