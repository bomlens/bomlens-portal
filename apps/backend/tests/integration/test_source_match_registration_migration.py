# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The registration tables on an empty database and on one in use, and their
constraints against the names the code uses."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
import sqlalchemy as sa

from models import Base
from models.change_request import CHANGE_REQUEST_TARGET_KINDS
from models.operator_alert import ALERT_GROUPS
from models.source_match_registration import SourceMatchProject, SourceMatchRegistration
from tests._db_required import migrate_to_head
from tests.integration.test_source_match_migration import _SEED, ORG, PROJECT, database_after

pytestmark = pytest.mark.integration

_REQUEST = f"""
INSERT INTO change_requests
    (organization_id, target_kind, target_id, payload, base_revision, classification,
     justification, state, expires_at)
VALUES ('{ORG}', :kind, gen_random_uuid(), '{{}}', 0, 'loosening', 'x', 'pending',
        now() + interval '1 day')
"""

_NOTICE = """
INSERT INTO operator_alert_notices
    (alert_group, event, subjects, message_key, params, opens_ticket, created_at)
VALUES (:group, 'recovered', '[]', 'k', '{}', false, now())
"""


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(params=["empty", "previous"])
def upgraded(request: pytest.FixtureRequest) -> Iterator[sa.Engine]:
    seed = _SEED + ";" + _REQUEST.replace(":kind", "'org_setting'")
    with database_after("_source_match_registration.py", request.param, seed) as engine:
        yield engine


def _registration(generation: int, **values: Any) -> Any:
    return sa.insert(SourceMatchRegistration).values(
        **{
            "generation": generation,
            "url": "https://h",
            "host": "h",
            "agreed_at": datetime.now(UTC),
            **values,
        }
    )


def _choice(**values: Any) -> Any:
    return sa.insert(SourceMatchProject).values(
        **{
            "project_id": PROJECT,
            "generation": 1,
            "state": "enabled",
            "confirmed_branch": "main",
            **values,
        }
    )


def test_what_the_tables_and_the_request_kind_take(upgraded: sa.Engine) -> None:
    closed = datetime.now(UTC)
    with upgraded.begin() as conn:
        # What was there is, and nothing is registered.
        assert conn.scalar(sa.text("SELECT count(*) FROM change_requests")) == 1
        for table in (SourceMatchRegistration, SourceMatchProject):
            assert conn.scalar(sa.select(sa.func.count()).select_from(table)) == 0
        for kind in CHANGE_REQUEST_TARGET_KINDS:
            conn.execute(sa.text(_REQUEST), {"kind": kind})
        for group in ALERT_GROUPS:
            conn.execute(sa.text(_NOTICE), {"group": group})
        conn.execute(_registration(1, deleted_at=closed, enabled=False))
        conn.execute(_registration(2, deleted_at=closed, enabled=False))
        conn.execute(_registration(3, api_key_encrypted="x"))
        conn.execute(_choice())
        conn.execute(_choice(generation=3, state="excluded", confirmed_branch=None))

    refused = {
        "uq_source_match_registrations_one_live": _registration(4),
        "uq_source_match_registrations_generation": _registration(
            3, deleted_at=closed, enabled=False
        ),
        "ck_source_match_registrations_numbers": _registration(0),
        "ck_source_match_registrations_apply_to": _registration(4, apply_to="some"),
        "ck_source_match_registrations_one_credential": _registration(
            4, secret_name="s", api_key_encrypted="x"
        ),
        "ck_source_match_registrations_secret_key": _registration(4, secret_has_key=True),
        # A closed registration keeps no key and does not match.
        "ck_source_match_registrations_closed": _registration(
            4, deleted_at=closed, enabled=False, api_key_encrypted="x"
        ),
        "uq_source_match_projects_project_generation": _choice(),
        "ck_source_match_projects_state": _choice(generation=2, state="on"),
        "ck_source_match_projects_branch": _choice(generation=2, confirmed_branch=None),
        "ck_source_match_projects_revision": _choice(generation=2, revision=0),
        "source_match_projects_generation_fkey": _choice(generation=9),
        "ck_operator_alert_notices_group": sa.text(_NOTICE.replace(":group", "'other'")),
        "ck_change_requests_target_kind": sa.text(_REQUEST.replace(":kind", "'other'")),
    }
    for name, statement in refused.items():
        with upgraded.connect() as conn, pytest.raises(sa.exc.IntegrityError, match=name):
            conn.execute(statement)

    with upgraded.begin() as conn:
        conn.execute(sa.text("DELETE FROM projects"))
        assert conn.scalar(sa.select(sa.func.count()).select_from(SourceMatchProject)) == 0


def test_the_models_declare_what_the_migration_creates(upgraded: sa.Engine) -> None:
    query = sa.text(
        "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint"
        " WHERE conrelid = to_regclass(:name) AND contype <> 'n'"
        " UNION ALL SELECT indexname, replace(indexdef, 'public.', '') FROM pg_indexes"
        " WHERE tablename = :name UNION ALL SELECT column_name, concat_ws(' ', data_type,"
        " character_maximum_length, is_nullable, column_default) FROM information_schema.columns"
        " WHERE table_name = :name"
    )
    tables = [
        Base.metadata.tables[model.__tablename__]
        for model in (SourceMatchRegistration, SourceMatchProject)
    ]

    def described(conn: sa.Connection) -> dict[str, set[tuple[str, str]]]:
        return {
            table.name: {(row[0], row[1]) for row in conn.execute(query, {"name": table.name})}
            for table in tables
        }

    with upgraded.begin() as conn:
        migrated = described(conn)
        assert all(migrated.values())
        for table in reversed(tables):
            conn.execute(sa.text(f'DROP TABLE "{table.name}"'))
        for table in tables:
            conn.execute(sa.text(str(sa.schema.CreateTable(table).compile(conn))))
            for index in table.indexes:
                conn.execute(sa.text(str(sa.schema.CreateIndex(index).compile(conn))))
        assert described(conn) == migrated
