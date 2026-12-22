# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Deadline outcomes: how each finding episode ended against its remediation
deadline (stage 5, unit 5-01b, migration 0142).

One row per episode at most, written once when the outcome is known and never
changed: a trigger of migration 0142 refuses every ``UPDATE``. A later change
of the SLA days, of the finding's severity or an exception approved after the
decision does not move a row, so a compliance ratio over a past period does
not move either (D5-8). Only the retention removes rows (the retention of the
episode record, ``FINDING_HISTORY_RETENTION_DAYS``, counted from
``decided_on``; an episode the retention removes takes its row with it).

Who writes: :mod:`services.finding_deadlines`, behind
``FINDING_HISTORY_ENABLED``: at an episode's close in the transaction of the
finding write, and from the hourly deadline refresh for an open episode whose
deadline passed. Nothing reads the table yet (unit 5-04); the reader rule is
:func:`services.finding_deadlines.counted_in_ratio`.

Columns:

* ``due_on``: the deadline judged against, the last UTC day; NULL only for
  ``paused``. For a reversal chain it is the chain's first deadline.
* ``overdue_at_start``: the episode opened (a recurrence, or the start of the
  record) when this deadline had already passed, so no time to fix was given.
  Such a row is always ``missed`` and is counted beside the ratio, not in it.
* ``decided_on``: the UTC day the row was written. A metric puts a row in a
  period by this day.

``project_id`` and ``group_id`` have no foreign key, as in the episode record;
the group is the project's at the decision. A row holds no name, path or
person.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    Index,
    String,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import ENUM as PG_ENUM
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from . import Base
from .scan import VULN_SEVERITY_VALUES
from .security_check_vocab import CHECK_TYPE_VALUES, sql_in_list
from .security_finding_vocab import DEADLINE_OUTCOMES

UUID_PK = UUID(as_uuid=True)
GEN_UUID = text("gen_random_uuid()")
NOW = text("now()")
FALSE = text("false")

TABLE = "security_finding_deadline_outcomes"


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN {sql_in_list(values)}"


#: CHECKs by name, the same text migration 0142 writes (held equal by
#: ``tests/unit/test_finding_deadlines_contract.py``).
OUTCOME_CHECKS: dict[str, str] = {
    f"ck_{TABLE}_check_type": _in("check_type", CHECK_TYPE_VALUES),
    f"ck_{TABLE}_outcome": _in("outcome", DEADLINE_OUTCOMES),
    # A paused close has no deadline; every other outcome was judged by one.
    f"ck_{TABLE}_due_on": "(due_on IS NULL) = (outcome = 'paused')",
    # No time was given, so the deadline was missed by construction.
    f"ck_{TABLE}_overdue_at_start": "NOT overdue_at_start OR outcome = 'missed'",
}


class SecurityFindingDeadlineOutcome(Base):
    """How one episode ended against its deadline (module docstring)."""

    __tablename__ = TABLE

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, default=uuid.uuid4, server_default=GEN_UUID
    )
    episode_id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK,
        ForeignKey("security_finding_episodes.id", ondelete="CASCADE", name=f"fk_{TABLE}_episode"),
        nullable=False,
    )
    #: No foreign key: the record outlives a deleted group's projects.
    project_id: Mapped[uuid.UUID] = mapped_column(UUID_PK, nullable=False)
    group_id: Mapped[uuid.UUID] = mapped_column(UUID_PK, nullable=False)
    check_type: Mapped[str] = mapped_column(String(32), nullable=False)
    severity: Mapped[str] = mapped_column(
        PG_ENUM(*VULN_SEVERITY_VALUES, name="vuln_severity", create_type=False), nullable=False
    )
    due_on: Mapped[date | None] = mapped_column(Date, nullable=True)
    outcome: Mapped[str] = mapped_column(String(24), nullable=False)
    overdue_at_start: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=FALSE)
    decided_on: Mapped[date] = mapped_column(Date, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )

    __table_args__ = (
        *(CheckConstraint(condition, name=name) for name, condition in OUTCOME_CHECKS.items()),
        # One row per episode: a second beat run, or a close racing the beat,
        # inserts nothing (ON CONFLICT DO NOTHING).
        UniqueConstraint("episode_id", name=f"uq_{TABLE}_episode"),
        Index(f"ix_{TABLE}_project_decided", "project_id", "decided_on"),
        Index(f"ix_{TABLE}_decided_on", "decided_on"),
    )


__all__ = ["OUTCOME_CHECKS", "TABLE", "SecurityFindingDeadlineOutcome"]
