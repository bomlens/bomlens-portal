# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What the failed sign-in counts add up to over some days.

The totals count every attempt, the rows per address and per account only the
largest of each hour. What the rows leave out is reported as "other", computed
from the totals, so all statements read one snapshot.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, Final

from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from core.sign_in_failures import OUTCOMES, hour_of
from core.sqlstate import sqlstate_of
from schemas.admin_sign_in_failures import (
    FailureAccount,
    FailureAddress,
    FailureCounts,
    FailurePeriod,
    SignInFailuresOut,
)
from services.sign_in_failure_store import RETENTION_DAYS

#: Rows in each of the two lists.
LIST_ROWS: Final = 20
#: Windows up to this many days are shown by the hour.
HOURLY_DAYS: Final = 2
STATEMENT_SECONDS: Final = 15

_SUMS: Final = ", ".join(f"sum({name}_count)::bigint AS {name}" for name in OUTCOMES)
_ATTEMPTS: Final = "sum(" + " + ".join(f"{name}_count" for name in OUTCOMES) + ")::bigint"

# Only the names in ``OUTCOMES``, a constant, go into the statements of this
# module as text. Every value is a bound parameter.
# nosemgrep: avoid-sqlalchemy-text
_PERIODS = text(
    f"SELECT date_trunc(:period, bucket_start, 'UTC') AS start, {_SUMS},"  # noqa: S608
    " sum(unknown_account_count)::bigint AS unknown_account,"
    " sum(unresolved_account_count)::bigint AS unresolved_account"
    " FROM sign_in_failure_counts"
    " WHERE kind = 'total' AND bucket_start >= :since GROUP BY 1"
)
# The window functions run after the grouping, over every address: how many
# there are, and all their attempts.
# nosemgrep: avoid-sqlalchemy-text
_ADDRESSES = text(
    f"SELECT abbrev(address) AS address, {_SUMS}, {_ATTEMPTS} AS total,"  # noqa: S608
    f" count(*) OVER () AS found, (sum({_ATTEMPTS}) OVER ())::bigint AS attempts"
    " FROM sign_in_failure_counts"
    " WHERE kind = 'address' AND bucket_start >= :since"
    " GROUP BY sign_in_failure_counts.address"
    " ORDER BY total DESC, sign_in_failure_counts.address LIMIT :rows"
)
# nosemgrep: avoid-sqlalchemy-text
_ACCOUNTS = text(
    "SELECT u.email, u.full_name, u.is_active, c.* FROM ("  # noqa: S608
    f" SELECT user_id, {_SUMS}, {_ATTEMPTS} AS total,"
    f" count(*) OVER () AS found, (sum({_ATTEMPTS}) OVER ())::bigint AS attempts"
    " FROM sign_in_failure_counts"
    " WHERE kind = 'user' AND bucket_start >= :since"
    " GROUP BY user_id ORDER BY total DESC, user_id LIMIT :rows) AS c"
    " JOIN users u ON u.id = c.user_id ORDER BY c.total DESC, c.user_id"
)


class ReportTooSlow(Exception):
    """The database ended a statement at :data:`STATEMENT_SECONDS`."""


def window(now: datetime, days: int) -> tuple[str, datetime, timedelta]:
    """The unit, the start and the step of a window of ``days``, today included."""
    if days <= HOURLY_DAYS:
        return "hour", hour_of(now) - timedelta(hours=24 * days - 1), timedelta(hours=1)
    today = hour_of(now).replace(hour=0)
    return "day", today - timedelta(days=days - 1), timedelta(days=1)


def _counts(row: Any) -> dict[str, int]:
    counts: dict[str, int] = {name: int(getattr(row, name)) for name in OUTCOMES}
    return {**counts, "total": sum(counts.values())}


async def read_sign_in_failures(session: AsyncSession, *, days: int) -> SignInFailuresOut:
    """The report. Ends the session's transaction before it starts its own."""
    now = datetime.now(UTC)
    period, since, step = window(now, days)
    await session.rollback()
    await session.connection(
        execution_options={"isolation_level": "REPEATABLE READ", "postgresql_readonly": True}
    )
    try:
        await session.execute(
            text("SELECT set_config('statement_timeout', :limit, true)"),
            {"limit": f"{STATEMENT_SECONDS}s"},
        )
        found = (await session.execute(_PERIODS, {"period": period, "since": since})).all()
        limits = {"since": since, "rows": LIST_ROWS}
        addresses = (await session.execute(_ADDRESSES, limits)).all()
        accounts = (await session.execute(_ACCOUNTS, limits)).all()
    except DBAPIError as exc:
        if sqlstate_of(exc) == "57014":
            raise ReportTooSlow from exc
        raise
    finally:
        await session.rollback()

    by_start = {row.start: _counts(row) for row in found}
    none = dict.fromkeys((*OUTCOMES, "total"), 0)
    periods: list[FailurePeriod] = []
    start = since
    while start <= now:
        periods.append(FailurePeriod(start=start, **by_start.get(start, none)))
        start += step
    # From every row, so that a save in the first moments of a new hour is in.
    totals = {name: sum(counts[name] for counts in by_start.values()) for name in none}
    unknown = sum(int(row.unknown_account) for row in found)
    unresolved = sum(int(row.unresolved_account) for row in found)
    on_accounts = totals["total"] - totals["rate_limited"] - unknown - unresolved
    return SignInFailuresOut(
        generated_at=now,
        days=days,
        period="hour" if period == "hour" else "day",
        window_start=since,
        retention_days=RETENTION_DAYS,
        totals=FailureCounts(**totals),
        unknown_account=unknown,
        unresolved_account=unresolved,
        periods=periods,
        addresses=[FailureAddress(address=row.address, **_counts(row)) for row in addresses],
        address_count=int(addresses[0].found) if addresses else 0,
        other_addresses=totals["total"] - (int(addresses[0].attempts) if addresses else 0),
        accounts=[
            FailureAccount(
                user_id=row.user_id,
                email=row.email,
                full_name=row.full_name,
                is_active=row.is_active,
                **_counts(row),
            )
            for row in accounts
        ],
        account_count=int(accounts[0].found) if accounts else 0,
        other_accounts=on_accounts - (int(accounts[0].attempts) if accounts else 0),
    )


async def last_full_hour(session: AsyncSession) -> dict[str, int]:
    """Failed sign-ins of the last hour that has ended, for ``/metrics``."""
    columns = ", ".join(f"{name}_count AS {name}" for name in OUTCOMES)
    row = (
        await session.execute(
            # nosemgrep: avoid-sqlalchemy-text
            text(
                f"SELECT {columns} FROM sign_in_failure_counts"  # noqa: S608
                " WHERE kind = 'total'"
                " AND bucket_start = date_trunc('hour', now(), 'UTC') - interval '1 hour'"
            )
        )
    ).one_or_none()
    return {name: 0 if row is None else int(getattr(row, name)) for name in OUTCOMES}


__all__ = ["ReportTooSlow", "last_full_hour", "read_sign_in_failures", "window"]
