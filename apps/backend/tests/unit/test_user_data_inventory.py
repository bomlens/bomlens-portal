# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Every place a person can appear has an answer (``services.user_data_inventory``).

The download history kept a client address for each user and no list mentioned
it, so anonymising somebody left it behind without saying so. These tests fail
when a column that points at a user, or looks like an address, a browser, an
email or an account name, has no entry.

An id without a foreign key is flagged too, because nothing else says whether it
is a user's. What they cannot see is a person mentioned inside free text or JSON under an
unremarkable column name. Those entries are kept by hand.
"""

from __future__ import annotations

import re
from typing import Any

import pytest
from sqlalchemy import (
    ARRAY,
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    MetaData,
    String,
    Table,
    Uuid,
)
from sqlalchemy.dialects.postgresql import ARRAY as PG_ARRAY
from sqlalchemy.dialects.postgresql import CIDR, INET, JSONB, UUID

from models import User
from services.user_data_inventory import INVENTORY, ROW, Entry, Handling

METADATA = User.metadata

_PERSONAL_NAME = re.compile(
    r"(^|_)(ip|addr|address|author|sender|actor|phone|browser)($|_)"
    r"|user_agent|email|username|(^|_)login$|full_name|display_name|contact|user_id$"
)

#: Named like a person's data and not that.
_ONLY_THE_NAME = {
    "github_app_installations.repository_full_name": "a repository, as owner/name",
    "remediation_pull_requests.repository_full_name": "a repository, as owner/name",
}

#: Ids without a foreign key, so nothing in the schema says what they point at.
#: One that can be a user's belongs in the inventory instead.
_NOT_A_PERSON = {
    "audit_export_cursors.last_id": "an audit row",
    "change_requests.target_id": "a group, project or organization; see the model",
    "deployment_records.scan_id": "a scan",
    "gate_verdicts.delivery_app_credential_id": "a GitHub App credential",
    "gate_verdicts.delivery_connection_id": "a code host connection",
    "gate_verdicts.evidence_run_ids": "security check runs",
    "gate_verdicts.exception_ids": "finding exceptions",
    "groups.path": "the groups above this one",
    "posture_daily_snapshots.group_id": "a group",
    "security_finding_deadline_outcomes.group_id": "a group",
    "security_finding_deadline_outcomes.project_id": "a project",
    "security_finding_episodes.finding_id": "a finding",
    "security_finding_episodes.group_id": "a group",
    "security_finding_episodes.project_id": "a project",
    "source_match_evidence.excluded_scan_id": "a scan",
    "source_match_evidence.scan_id": "a scan",
    "vulnerability_finding_verdict_archive.component_version_id": "a component version",
    "vulnerability_finding_verdict_archive.scan_id": "a scan",
    "vulnerability_finding_verdict_archive.security_finding_id": "a finding",
    "vulnerability_finding_verdict_archive.vulnerability_id": "a vulnerability",
}


def _is_unexplained_id(column: Column) -> bool:  # type: ignore[type-arg]
    """An id, or a list of ids, that no foreign key gives a meaning to."""
    kind = column.type.item_type if isinstance(column.type, ARRAY) else column.type
    return isinstance(kind, Uuid) and not column.foreign_keys and not column.primary_key


def _is_personal(column: Column) -> bool:  # type: ignore[type-arg]
    if any(fk.target_fullname == "users.id" for fk in column.foreign_keys):
        return True
    if isinstance(column.type, INET | CIDR):
        return True
    if isinstance(column.type, Boolean | DateTime):
        # ``email_enabled`` and ``last_login_at`` name the subject, not a value.
        return False
    return bool(_PERSONAL_NAME.search(column.name))


def _missing(metadata: MetaData, inventory: dict[str, dict[str, Entry]]) -> list[str]:
    return sorted(
        f"{table.name}.{column.name}"
        for table in metadata.tables.values()
        for column in table.columns
        if (_is_personal(column) or _is_unexplained_id(column))
        and f"{table.name}.{column.name}" not in _ONLY_THE_NAME | _NOT_A_PERSON
        and ROW not in inventory.get(table.name, {})
        and column.name not in inventory.get(table.name, {})
    )


def test_every_personal_column_is_in_the_inventory() -> None:
    missing = _missing(METADATA, INVENTORY)
    assert not missing, (
        f"{missing} can identify a person and services.user_data_inventory does not "
        "say what anonymising them does there. Add an entry; if it is erased, make "
        "scripts.anonymise_user erase it, and update the user anonymisation guide. An "
        "id that is never a user's, or a name that only looks personal, goes in this "
        "module's two lists with what it is."
    )


def test_the_exceptions_are_needed_and_say_why() -> None:
    """An exception for a column that is gone would hide the next one of its name."""
    columns = {
        f"{table.name}.{column.name}": column
        for table in METADATA.tables.values()
        for column in table.columns
    }
    for listed, applies in ((_ONLY_THE_NAME, _is_personal), (_NOT_A_PERSON, _is_unexplained_id)):
        stale = sorted(n for n in listed if n not in columns or not applies(columns[n]))
        assert not stale, f"no longer an exception to anything: {stale}"
        assert all(reason.strip() for reason in listed.values())
    both = sorted(
        name
        for name in _ONLY_THE_NAME | _NOT_A_PERSON
        if name.split(".")[1] in INVENTORY.get(name.split(".")[0], {})
    )
    assert not both, f"listed as nobody's and in the inventory: {both}"


def test_the_inventory_names_only_tables_and_columns_that_exist() -> None:
    unknown = sorted(
        f"{table}.{column}"
        for table, columns in INVENTORY.items()
        for column in columns
        if table not in METADATA.tables
        or (column != ROW and column not in METADATA.tables[table].columns)
    )
    assert not unknown, f"the inventory names what the models do not have: {unknown}"


def test_a_retained_column_says_why() -> None:
    silent = sorted(
        f"{table}.{column}"
        for table, columns in INVENTORY.items()
        for column, entry in columns.items()
        if entry.handling is Handling.RETAINED and not entry.reason.strip()
    )
    assert not silent, f"kept without a reason: {silent}"


def test_a_deleted_row_is_written_as_the_whole_row() -> None:
    """A table is deleted as rows or handled by column, never half of each."""
    mixed = sorted(
        table
        for table, columns in INVENTORY.items()
        if not columns
        or (ROW in columns) != any(e.handling is Handling.ROW_DELETED for e in columns.values())
        or (ROW in columns and len(columns) > 1)
    )
    assert not mixed, mixed


@pytest.mark.parametrize(
    ("name", "definition"),
    [
        ("owner_id", ForeignKey("users.id")),
        ("source", INET()),
        ("remote_ip", String()),
        ("user_agent", String()),
        ("contact_email", String()),
        ("email_recipients", JSONB()),
        ("account_login", String()),
        ("poster_user_id", String()),
        ("remote_addr", String()),
        ("author", String()),
        ("commit_author", String()),
        ("sender", String()),
        ("actor_id", String()),
        ("display_name", String()),
        ("phone", String()),
        ("browser", String()),
        ("reviewer_id", UUID(as_uuid=True)),
        ("watchers", PG_ARRAY(UUID(as_uuid=True))),
        ("repository_full_name", String()),
    ],
)
def test_a_new_personal_column_is_noticed(name: str, definition: Any) -> None:
    """The detector itself: each shape in a table the inventory has never seen."""
    metadata = MetaData()
    Table("something_new", metadata, Column(name, definition))
    assert _missing(metadata, INVENTORY) == [f"something_new.{name}"]


def test_an_ordinary_column_is_not_flagged() -> None:
    metadata = MetaData()
    Table(
        "something_new",
        metadata,
        Column("description", String),
        Column("email_enabled", Boolean),
        Column("last_login_at", DateTime),
        Column("zip_path", String),
        Column("authorized_scopes", String),
        Column("factor", String),
        Column("id", UUID(as_uuid=True), primary_key=True),
        Column("project_id", UUID(as_uuid=True), ForeignKey("projects.id")),
    )
    assert _missing(metadata, INVENTORY) == []
