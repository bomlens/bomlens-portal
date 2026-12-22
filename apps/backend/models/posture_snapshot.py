# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Daily posture snapshots: one row per project per UTC day (stage 5, unit
5-02, migration 0141).

A row records what the DevSecOps dashboard and the findings list said about
a project on that day: the maturity level, the state of each gate, and the
open, overdue, held and excepted findings by gate and severity. The values
come from the functions those screens read through
(:mod:`services.posture_snapshot_service`); nothing here computes them again.
Later metrics (unit 5-04) read these rows because the inputs do not last: run
rows, scans and occurrences go with retention, and a person's verdict
replaces the one before it.

Rules the writer keeps:

* ``day`` is the UTC date of ``measured_at``.
* The first ``measured`` row of a day stays. A ``failed`` row is replaced by a
  later ``measured`` one of the same day and by nothing else; a failure never
  replaces anything.
* Past days are never written: a day without a row stays without one.
* A ``failed`` row carries no values (every value column NULL).

There is no foreign key on ``project_id`` or ``group_id``. Deleting a group
removes its archived projects, and their rows stay so the organisation's past
figures do not change; the delete transaction writes ``project_deleted_at``
instead (:func:`services.posture_snapshot_service.mark_projects_deleted`).
A row holds no name, path or person.

Written only while ``POSTURE_SNAPSHOTS_ENABLED`` is on. Rows older than
``POSTURE_SNAPSHOT_RETENTION_DAYS`` go with the daily retention beat.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any, Final

from sqlalchemy import (
    CheckConstraint,
    Date,
    DateTime,
    Index,
    PrimaryKeyConstraint,
    SmallInteger,
    String,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from . import Base
from .security_check_vocab import sql_in_list

POSTURE_SNAPSHOT_STATE_MEASURED: Final = "measured"
POSTURE_SNAPSHOT_STATE_FAILED: Final = "failed"
#: ``posture_daily_snapshots.state``. Frozen in migration 0141.
POSTURE_SNAPSHOT_STATE_VALUES: tuple[str, ...] = (
    POSTURE_SNAPSHOT_STATE_MEASURED,
    POSTURE_SNAPSHOT_STATE_FAILED,
)
#: The shape of the JSON columns. A reader that meets a version it does not
#: know leaves the row out rather than guessing.
POSTURE_SNAPSHOT_SCHEMA_VERSION: Final = 1

#: The value columns: all NULL on a failed row, none NULL on a measured one
#: except ``maturity_level``, which the catalog may leave undecided.
POSTURE_SNAPSHOT_VALUE_COLUMNS: tuple[str, ...] = (
    "check_states",
    "open_counts",
    "overdue_counts",
    "held_counts",
    "exception_counts",
    "catalog_version",
)


class PostureDailySnapshot(Base):
    """One project's posture on one UTC day."""

    __tablename__ = "posture_daily_snapshots"

    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    day: Mapped[date] = mapped_column(Date, primary_key=True)
    #: The project's group when it was measured. No foreign key.
    group_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    measured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    state: Mapped[str] = mapped_column(String(8), nullable=False)
    maturity_level: Mapped[int | None] = mapped_column(SmallInteger, nullable=True)
    #: ``{check_type: state}`` over every gate, as the dashboard matrix shows it.
    check_states: Mapped[dict[str, str] | None] = mapped_column(JSONB, nullable=True)
    #: ``{check_type: {severity: count}}``. A pair left out is zero.
    open_counts: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    overdue_counts: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    held_counts: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    exception_counts: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    #: ``services/devsecops_maturity.json`` ``version`` the level was read under.
    catalog_version: Mapped[int | None] = mapped_column(SmallInteger, nullable=True)
    schema_version: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    #: Set in the transaction that deleted the project (with its group).
    project_deleted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    __table_args__ = (
        PrimaryKeyConstraint("project_id", "day", name="pk_posture_daily_snapshots"),
        CheckConstraint(
            f"state IN {sql_in_list(POSTURE_SNAPSHOT_STATE_VALUES)}",
            name="ck_posture_daily_snapshots_state",
        ),
        CheckConstraint(
            "state = 'measured' OR (maturity_level IS NULL AND check_states IS NULL "
            "AND open_counts IS NULL AND overdue_counts IS NULL AND held_counts IS NULL "
            "AND exception_counts IS NULL AND catalog_version IS NULL)",
            name="ck_posture_daily_snapshots_failed_has_no_values",
        ),
        CheckConstraint(
            "state = 'failed' OR (check_states IS NOT NULL AND open_counts IS NOT NULL "
            "AND overdue_counts IS NOT NULL AND held_counts IS NOT NULL "
            "AND exception_counts IS NOT NULL AND catalog_version IS NOT NULL)",
            name="ck_posture_daily_snapshots_measured_has_values",
        ),
        CheckConstraint(
            "day = (measured_at AT TIME ZONE 'UTC')::date",
            name="ck_posture_daily_snapshots_day_is_utc",
        ),
        # Range reads over every project (unit 5-04) and the retention prune.
        Index("ix_posture_daily_snapshots_day", "day"),
    )


__all__ = [
    "POSTURE_SNAPSHOT_SCHEMA_VERSION",
    "POSTURE_SNAPSHOT_STATE_FAILED",
    "POSTURE_SNAPSHOT_STATE_MEASURED",
    "POSTURE_SNAPSHOT_STATE_VALUES",
    "POSTURE_SNAPSHOT_VALUE_COLUMNS",
    "PostureDailySnapshot",
]
