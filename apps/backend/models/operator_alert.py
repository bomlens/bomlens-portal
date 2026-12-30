# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What the operator alert check remembers between runs, and what it has to send.

``operator_alert_states`` has one row per thing that is watched, so that a
problem is only told once it has lasted, once per problem, and once more when
it is over. ``operator_alert_notices`` is the outbox: a notice is committed
together with the state that decided it and sent afterwards, so a worker that
dies between the two neither loses it nor decides it twice.

Neither table names a person, a path, a host or a destination. The rules are in
``services.operator_alert_rules``, the one writer in ``tasks.operator_alert``.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Final

from sqlalchemy import Boolean, CheckConstraint, DateTime, String, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from . import Base

#: What is watched, by the page that shows it.
ALERT_GROUPS: Final = ("disk", "backup", "audit_export", "tasks", "source_match")
ALERT_SEVERITIES: Final = ("warning", "critical")
ALERT_EVENTS: Final = ("problem", "recovered")


def _one_of(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(value) for value in values)})"


class OperatorAlertState(Base):
    __tablename__ = "operator_alert_states"

    #: ``disk:<volume>``, ``backup``, ``audit_export``, ``source_match`` or
    #: ``task:<beat entry>``.
    subject: Mapped[str] = mapped_column(String(160), primary_key=True)
    #: Since when it has been bad, whatever the severity.
    bad_since: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    #: Since when it has been critical without a break.
    critical_since: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    good_since: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    #: What was last told about it; both NULL when nobody has been told, or
    #: when they were told it is over.
    notified_severity: Mapped[str | None] = mapped_column(String(16), nullable=True)
    notified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    #: The last check that also knew when the last restore was. A later restore
    #: means that this row came out of the backup.
    restore_checked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )

    __table_args__ = (
        CheckConstraint(
            f"notified_severity IS NULL OR {_one_of('notified_severity', ALERT_SEVERITIES)}",
            name="ck_operator_alert_states_severity",
        ),
        CheckConstraint(
            "(notified_severity IS NULL) = (notified_at IS NULL)",
            name="ck_operator_alert_states_notified",
        ),
    )


class OperatorAlertNotice(Base):
    __tablename__ = "operator_alert_notices"

    #: Set by the application: the ids of its messages are derived from it.
    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    alert_group: Mapped[str] = mapped_column(String(16), nullable=False)
    event: Mapped[str] = mapped_column(String(16), nullable=False)
    #: NULL for a recovery.
    severity: Mapped[str | None] = mapped_column(String(16), nullable=True)
    #: The subjects it tells about, so that a notice nobody got can be taken back.
    subjects: Mapped[list[str]] = mapped_column(JSONB, nullable=False)
    #: ``{subject: {"severity": ..., "at": ...}}``: what had been told about them
    #: before, for the same purpose. Without an entry, nothing had.
    told_before: Mapped[dict[str, dict[str, str]]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    message_key: Mapped[str] = mapped_column(String(64), nullable=False)
    params: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    #: False for a reminder and for a recovery.
    opens_ticket: Mapped[bool] = mapped_column(Boolean, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    #: When its first message was on the queue: somebody hears of it from then on.
    first_queued_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    #: When every message of it was on the queue.
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        CheckConstraint(
            _one_of("alert_group", ALERT_GROUPS), name="ck_operator_alert_notices_group"
        ),
        CheckConstraint(_one_of("event", ALERT_EVENTS), name="ck_operator_alert_notices_event"),
        CheckConstraint(
            f"severity IS NULL OR {_one_of('severity', ALERT_SEVERITIES)}",
            name="ck_operator_alert_notices_severity",
        ),
    )


__all__ = [
    "ALERT_EVENTS",
    "ALERT_GROUPS",
    "ALERT_SEVERITIES",
    "OperatorAlertNotice",
    "OperatorAlertState",
]
