# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Schemas for ``GET /v1/admin/database``.

Two kinds of missing value, kept apart on purpose:

* a whole section is ``null`` when its query failed or ran out of time;
* a field or list inside a section is ``null`` when the role the portal
  connects as is not allowed to see it (``pg_read_all_stats``).

Nothing here carries query text, client addresses, application names, role
names or the names of other databases.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field


class DatabaseConnections(BaseModel):
    running: int | None = Field(description="Sessions running a statement.")
    idle: int | None = Field(description="Sessions waiting for work.")
    idle_in_transaction: int | None = Field(
        description="Sessions that opened a transaction and are not running anything."
    )
    hidden: int = Field(description="Sessions whose state is not known.")
    this_database: int = Field(
        description=(
            "All sessions on this database. Includes another account's parallel "
            "workers when this account cannot tell them apart."
        )
    )
    other_databases: int = Field(
        description="All sessions on other databases, counted the same way."
    )
    max_connections: int
    reserved: int = Field(description="Slots kept for privileged accounts.")
    activity_tracking: bool = Field(description="False when track_activities is off.")


class DatabaseLongTransaction(BaseModel):
    pid: int
    state: str
    transaction_seconds: int
    statement_seconds: int | None = Field(
        description="Null when no statement is running."
    )
    wait_type: str | None = Field(description="Null when not waiting.")
    portal_account: bool


class DatabaseLongTransactions(BaseModel):
    threshold_seconds: int
    items: list[DatabaseLongTransaction] | None = Field(
        description=(
            "Null when nothing long is visible but some open transactions "
            "are hidden from this account, or when track_activities is off."
        )
    )
    hidden_open_transactions: int = Field(
        description="Open transactions whose start time is not known."
    )
    activity_tracking: bool = Field(description="False when track_activities is off.")


class DatabaseLockWait(BaseModel):
    waiting_pid: int
    blocking_pid: int = Field(description="0 for a prepared transaction.")
    table: str | None
    lock_type: str
    lock_mode: str
    waited_seconds: int | None


class DatabaseLockWaits(BaseModel):
    items: list[DatabaseLockWait]


class DatabaseTable(BaseModel):
    name: str
    total_bytes: int
    index_bytes: int
    estimated_rows: int | None = Field(description="Null before the first analyze.")
    dead_rows: int | None
    last_autovacuum: datetime | None
    last_analyze: datetime | None


class DatabaseTables(BaseModel):
    items: list[DatabaseTable]


class DatabaseDiagnosticsOut(BaseModel):
    read_at: datetime
    connections: DatabaseConnections | None
    long_transactions: DatabaseLongTransactions | None
    lock_waits: DatabaseLockWaits | None
    tables: DatabaseTables | None
