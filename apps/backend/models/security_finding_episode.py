# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Finding episodes: each stretch of time a finding was open (stage 5, unit
5-01a, migration 0141).

The finding layer keeps only the current state: a recurrence clears
``resolved_at`` and ``resolution_context``, so the earlier resolution is gone
from ``security_findings``. An episode row keeps it. A finding has one row per
time it opened; the row is closed when the finding stops being open
(:data:`models.security_finding_vocab.SLA_OPEN_STATUSES_BY_GATE`) and is not
changed after that, except to mark it reversed (the close was taken back) or
its project deleted: a trigger of migration 0141 refuses any other change to a
closed row.

Who writes: :func:`services.finding_episodes.record_episodes`, in the
transaction of the finding write, behind ``FINDING_HISTORY_ENABLED``; the
seeding task opens ``seeded`` rows for findings that were open when the record
started; the group delete marks ``project_deleted_at``; the retention beat
removes old closed rows. Nothing reads the table yet (units 5-01b, 5-04).

No column has a foreign key. ``finding_id`` outlives the finding (the finding
layer removes a resolved finding after two years, the record keeps three);
``project_id`` and ``group_id`` outlive a deleted group, so the past of the
organization does not change when a group goes (plan section 4). A row holds
no name, path or person.

Times:

* ``opened_at``: when the episode opened (the run that showed the finding,
  or the person's change).
* ``measured_from``: where the time to remediate starts. The first episode
  starts where the SLA clock started; a recurrence at the recurrence; a
  reversal carries the reversed episode's value on. NULL when it cannot be
  known (a finding seeded after it had come back before), and such an
  episode is left out of time to remediate.
* ``resolved_at``: when the finding was resolved, which can be earlier than
  the record of it (a held resolution released later keeps its run's time).
* ``recorded_at``: when the close was written. A metric puts an episode in a
  period by this time, so a period already shown does not change.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    Index,
    Integer,
    SmallInteger,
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
from .security_finding_vocab import (
    EPISODE_CLOSE_KINDS,
    EPISODE_OPEN_CAUSES,
    EPISODE_REVERSIBLE_CLOSE_KINDS,
    RESOLUTION_CONTEXT_VALUES,
)

UUID_PK = UUID(as_uuid=True)
GEN_UUID = text("gen_random_uuid()")
NOW = text("now()")
FALSE = text("false")
ZERO = text("0")

TABLE = "security_finding_episodes"

#: The episode is open: its close is not recorded.
OPEN_CONDITION = "recorded_at IS NULL"


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN {sql_in_list(values)}"


#: CHECKs by name, the same text migration 0141 writes (held equal by
#: ``tests/unit/test_finding_episodes_contract.py``).
EPISODE_CHECKS: dict[str, str] = {
    f"ck_{TABLE}_check_type": _in("check_type", CHECK_TYPE_VALUES),
    f"ck_{TABLE}_open_cause": _in("open_cause", EPISODE_OPEN_CAUSES),
    f"ck_{TABLE}_close_kind": "close_kind IS NULL OR " + _in("close_kind", EPISODE_CLOSE_KINDS),
    f"ck_{TABLE}_resolution_context": (
        "resolution_context IS NULL OR " + _in("resolution_context", RESOLUTION_CONTEXT_VALUES)
    ),
    f"ck_{TABLE}_episode_no": "episode_no >= 1",
    # A close writes these together, and only a close writes them. A close
    # the record did not see (the finding is gone) may lack the severity.
    f"ck_{TABLE}_closed_together": (
        "(recorded_at IS NULL) = (resolved_at IS NULL) "
        "AND (recorded_at IS NULL) = (close_kind IS NULL) "
        "AND (recorded_at IS NULL) = (paused_days IS NULL) "
        "AND (severity_at_close IS NULL OR recorded_at IS NOT NULL) "
        "AND (severity_at_close IS NOT NULL OR recorded_at IS NULL "
        "OR close_kind = 'closed_unrecorded') "
        "AND (resolution_context IS NULL OR recorded_at IS NOT NULL)"
    ),
    # A close is never before its opening (a late event is clamped).
    f"ck_{TABLE}_resolved_after_open": "resolved_at IS NULL OR resolved_at >= opened_at",
    # Only a close a reopening takes back is reversed, and not before it.
    f"ck_{TABLE}_reversed_after_close": (
        "reversed_at IS NULL OR (recorded_at IS NOT NULL "
        "AND " + _in("close_kind", EPISODE_REVERSIBLE_CLOSE_KINDS) + " "
        "AND reversed_at >= resolved_at)"
    ),
    # Only a seeded or a reversal episode may start where nobody knows.
    f"ck_{TABLE}_measured_from": (
        "measured_from IS NOT NULL "
        "OR open_cause IN ('seeded', 'reversed_by_person', 'reversed_by_config')"
    ),
    f"ck_{TABLE}_paused_days": (
        "paused_days_at_open >= 0 AND (paused_days IS NULL OR paused_days >= 0)"
    ),
}


#: CHECKs migration 0142 adds (unit 5-01b), held equal by
#: ``tests/unit/test_finding_deadlines_contract.py``.
EPISODE_CHECKS_0142: dict[str, str] = {
    f"ck_{TABLE}_due_on_at_close": (
        "due_on_at_close IS NULL OR close_kind IS NOT DISTINCT FROM 'closed_by_config'"
    ),
}


class SecurityFindingEpisode(Base):
    """One time a finding was open (module docstring)."""

    __tablename__ = TABLE

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_PK, primary_key=True, default=uuid.uuid4, server_default=GEN_UUID
    )
    #: No foreign key: the record outlives the finding (module docstring).
    finding_id: Mapped[uuid.UUID] = mapped_column(UUID_PK, nullable=False)
    #: No foreign key: the record outlives a deleted group's projects.
    project_id: Mapped[uuid.UUID] = mapped_column(UUID_PK, nullable=False)
    #: The project's group when the episode closed (when it opened, while open).
    group_id: Mapped[uuid.UUID] = mapped_column(UUID_PK, nullable=False)
    check_type: Mapped[str] = mapped_column(String(32), nullable=False)
    #: 1 for the finding's first episode, then one more each time.
    episode_no: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    opened_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    open_cause: Mapped[str] = mapped_column(String(24), nullable=False)
    #: A rematch of a scan already judged found it (a new advisory).
    opened_by_rematch: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=FALSE)
    measured_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    #: The finding's paused SLA days when the episode opened; ``paused_days``
    #: is what was added to them before it closed.
    paused_days_at_open: Mapped[int] = mapped_column(Integer, nullable=False, server_default=ZERO)
    #: Days the SLA was paused within the episode, set when it closes.
    paused_days: Mapped[int | None] = mapped_column(Integer, nullable=True)
    severity_at_close: Mapped[str | None] = mapped_column(
        PG_ENUM(*VULN_SEVERITY_VALUES, name="vuln_severity", create_type=False), nullable=True
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    recorded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    close_kind: Mapped[str | None] = mapped_column(String(24), nullable=True)
    resolution_context: Mapped[str | None] = mapped_column(String(32), nullable=True)
    #: A person took the close back; the episode is left out of time to
    #: remediate and the next one carries its ``measured_from`` on.
    reversed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    #: The deadline in force when a baseline source switch closed the
    #: episode (``closed_by_config``), unit 5-01b: a switch back judges the
    #: reopened episode on it. Written by the close only.
    due_on_at_close: Mapped[date | None] = mapped_column(Date, nullable=True)
    #: The deadline in force when it passed while the finding waited for a
    #: held resolution and a refresh was about to move it (unit 5-01b): the
    #: dismissal or release of the hold judges the episode on it. Written
    #: once (trigger ``trg_security_finding_episodes_due_on_held_once``).
    due_on_held: Mapped[date | None] = mapped_column(Date, nullable=True)
    #: Written by the group delete that removed the project.
    project_deleted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )

    __table_args__ = (
        *(CheckConstraint(condition, name=name) for name, condition in EPISODE_CHECKS.items()),
        *(CheckConstraint(condition, name=name) for name, condition in EPISODE_CHECKS_0142.items()),
        UniqueConstraint("finding_id", "episode_no", name=f"uq_{TABLE}_finding_no"),
        # At most one open episode per finding; the seeding relies on it.
        Index(
            f"uq_{TABLE}_open_finding",
            "finding_id",
            unique=True,
            postgresql_where=text(OPEN_CONDITION),
        ),
        Index(f"ix_{TABLE}_project_recorded", "project_id", "recorded_at"),
        Index(f"ix_{TABLE}_recorded_at", "recorded_at"),
        Index(
            f"ix_{TABLE}_project_deleted_at",
            "project_deleted_at",
            postgresql_where=text("project_deleted_at IS NOT NULL"),
        ),
    )


__all__ = [
    "EPISODE_CHECKS",
    "EPISODE_CHECKS_0142",
    "OPEN_CONDITION",
    "TABLE",
    "SecurityFindingEpisode",
]
