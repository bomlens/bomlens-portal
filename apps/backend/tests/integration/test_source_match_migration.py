# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The source match tables on an empty database and on one that has a scan, and
their constraints against the names the code uses."""

from __future__ import annotations

import os
import subprocess
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy.engine import make_url

from alembic.config import Config
from alembic.script import ScriptDirectory
from models import Base
from models.source_match import (
    BUNDLE_STATES,
    EVIDENCE_STATES,
    ITEM_BLOCKS,
    ITEM_FIRST_STATES,
    ITEM_KINDS,
    ITEM_TIERS,
    REVIEW_OUTCOMES,
    REVIEW_PROBLEMS,
    SCAN_ORIGINS,
    SOURCE_MATCH_DECISIONS,
    SOURCE_MATCH_STATUSES,
    UNVERIFIED_REASONS,
    WITHDRAWN_REASONS,
    SourceMatchBundle,
    SourceMatchDecision,
    SourceMatchDeletedRef,
    SourceMatchEvidence,
    SourceMatchItem,
    SourceMatchResult,
    SourceMatchReview,
)
from tests._db_required import migrate_to_head

pytestmark = pytest.mark.integration

BACKEND_ROOT = Path(__file__).resolve().parents[2]
ORG, GROUP, PROJECT, SCAN = (uuid.UUID(int=n) for n in range(1, 5))
_SEED = f"""
INSERT INTO organizations (id, name, slug) VALUES ('{ORG}', 'o', 'o');
INSERT INTO groups (id, organization_id, name, slug) VALUES ('{GROUP}', '{ORG}', 'g', 'g');
INSERT INTO projects (id, group_id, name, slug) VALUES ('{PROJECT}', '{GROUP}', 'p', 'p');
INSERT INTO scans (id, project_id, kind, status)
VALUES ('{SCAN}', '{PROJECT}', 'source', 'succeeded')
"""


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


def _revisions(file: str) -> tuple[str, str]:
    """The migration of that file name and the one before it, whatever they are numbered."""
    config = Config(str(BACKEND_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(BACKEND_ROOT / "alembic"))
    for script in ScriptDirectory.from_config(config).walk_revisions():
        if script.path.endswith(file):
            assert isinstance(script.down_revision, str)
            return script.revision, script.down_revision
    raise AssertionError("the migration is gone")


@pytest.fixture(params=["empty", "previous"])
def upgraded(request: pytest.FixtureRequest) -> Iterator[sa.Engine]:
    # 0157 replaced one of the constraints, 0159 to 0161 added columns, 0164 a table.
    with database_after(
        "_source_match_storage.py",
        request.param,
        _SEED,
        through="_source_match_deleted_refs.py",
    ) as engine:
        yield engine


@contextmanager
def database_after(
    file: str, start: str, seed: str, *, through: str | None = None
) -> Iterator[sa.Engine]:
    """A database of its own upgraded to the migration of that file, with the
    seed put in at the migration before it (``previous``) or afterwards. ``through``
    is a later migration to go on to."""
    from core.config import database_url_sync

    url = make_url(database_url_sync())
    admin = sa.create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    name = f"bp_smatch_{uuid.uuid4().hex[:10]}"
    with admin.connect() as conn:
        conn.execute(sa.text(f'CREATE DATABASE "{name}"'))
    target = url.set(database=name)
    env = {
        **os.environ,
        "DATABASE_URL": target.set(drivername="postgresql+asyncpg").render_as_string(
            hide_password=False
        ),
    }
    env.pop("DATABASE_URL_OWNER", None)
    env.pop("DATABASE_URL_APP", None)

    def upgrade(to: str) -> None:
        result = subprocess.run(
            ["alembic", "upgrade", to],
            cwd=BACKEND_ROOT,
            capture_output=True,
            text=True,
            check=False,
            env=env,
            timeout=600,
        )
        assert result.returncode == 0, result.stderr[-2000:]

    revision, previous = _revisions(file)
    engine = sa.create_engine(target)
    try:
        if start == "previous":
            upgrade(previous)
            with engine.begin() as conn:
                conn.execute(sa.text(seed))
        upgrade(revision)
        if through is not None:
            upgrade(_revisions(through)[0])
        if start == "empty":
            with engine.begin() as conn:
                conn.execute(sa.text(seed))
        yield engine
    finally:
        engine.dispose()
        with admin.connect() as conn:
            conn.execute(sa.text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


def test_the_tables_can_be_used_and_go_with_what_they_belong_to(upgraded: sa.Engine) -> None:
    now = datetime.now(UTC)
    evidence = {
        "project_id": PROJECT,
        "components": [],
        "scan_id": SCAN,
        "scan_created_at": now,
        "generation": 1,
    }
    with upgraded.begin() as conn:
        for table in (SourceMatchResult, SourceMatchEvidence, SourceMatchReview):
            assert conn.scalar(sa.select(sa.func.count()).select_from(table)) == 0
        conn.execute(
            sa.insert(SourceMatchResult).values(
                scan_id=SCAN, status="verified", generation=1, host="h"
            )
        )
        conn.execute(
            sa.insert(SourceMatchReview).values(
                project_id=PROJECT, scan_id=SCAN, origin="branch", files={}, total_bytes=0
            )
        )
        for ref, origin in ((None, "branch"), (None, "upload"), ("main", "branch")):
            conn.execute(sa.insert(SourceMatchEvidence).values(ref=ref, origin=origin, **evidence))
        conn.execute(
            sa.insert(SourceMatchDeletedRef).values(
                project_id=PROJECT, ref="main", origin="branch", deleted_at=now
            )
        )
    # Scans of one origin without a ref share one row.
    with (
        upgraded.connect() as conn,
        pytest.raises(sa.exc.IntegrityError, match="uq_source_match_evidence_project_ref_origin"),
    ):
        conn.execute(sa.insert(SourceMatchEvidence).values(ref=None, origin="branch", **evidence))

    with upgraded.begin() as conn:
        conn.execute(sa.text("DELETE FROM scans"))
        assert conn.scalar(sa.select(sa.func.count()).select_from(SourceMatchResult)) == 0
        assert conn.scalars(sa.select(SourceMatchReview.scan_id)).all() == [None]
        assert conn.scalar(sa.select(sa.func.count()).select_from(SourceMatchEvidence)) == 3
        conn.execute(sa.text("DELETE FROM projects"))
        assert conn.scalar(sa.select(sa.func.count()).select_from(SourceMatchReview)) == 0
        assert conn.scalar(sa.select(sa.func.count()).select_from(SourceMatchEvidence)) == 0
        assert conn.scalar(sa.select(sa.func.count()).select_from(SourceMatchDeletedRef)) == 0


def test_the_constraints_take_exactly_the_names_the_code_uses(upgraded: sa.Engine) -> None:
    reasons = (None, "other", *UNVERIFIED_REASONS, *WITHDRAWN_REASONS)
    accepted = set()
    for status in (*SOURCE_MATCH_STATUSES, "other"):
        for reason in reasons:
            with upgraded.connect() as conn:
                try:
                    conn.execute(
                        sa.insert(SourceMatchResult).values(
                            scan_id=SCAN, status=status, reason=reason, generation=1, host="h"
                        )
                    )
                except sa.exc.IntegrityError as exc:
                    assert "ck_source_match_results_" in str(exc)
                else:
                    accepted.add((status, reason))
    assert accepted == (
        {("verified", None)}
        | {("unverified", reason) for reason in UNVERIFIED_REASONS}
        | {("withdrawn", reason) for reason in WITHDRAWN_REASONS}
    )
    for name, values in (
        ("ck_source_match_evidence_state", EVIDENCE_STATES),
        ("ck_source_match_evidence_origin", SCAN_ORIGINS),
        ("ck_source_match_reviews_origin", SCAN_ORIGINS),
        ("ck_source_match_reviews_problem", REVIEW_PROBLEMS),
        ("ck_source_match_results_review_outcome", REVIEW_OUTCOMES),
        ("ck_source_match_items_kind", ITEM_KINDS),
        ("ck_source_match_items_tier", ITEM_TIERS),
        ("ck_source_match_items_first_state", ITEM_FIRST_STATES),
        ("ck_source_match_items_blocked", ITEM_BLOCKS),
        ("ck_source_match_decisions_kind", ITEM_KINDS),
        ("ck_source_match_decisions_origin", SCAN_ORIGINS),
        ("ck_source_match_decisions_decision", SOURCE_MATCH_DECISIONS),
        ("ck_source_match_bundles_origin", SCAN_ORIGINS),
        ("ck_source_match_deleted_refs_origin", SCAN_ORIGINS),
        ("ck_source_match_bundles_state", BUNDLE_STATES),
    ):
        with upgraded.connect() as conn:
            definition = conn.scalar(
                sa.text(
                    "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = :name"
                ),
                {"name": name},
            )
        assert set(str(definition).split("'")[1::2]) == set(values), name


@pytest.mark.parametrize(
    ("digest", "count", "released", "fits"),
    [
        (None, None, False, True),
        ("a" * 64, 1, False, True),
        ("a" * 64, 1, True, True),
        (None, None, True, False),
        ("a" * 64, None, False, False),
        (None, 1, False, False),
        ("a" * 64, 0, False, False),
    ],
)
def test_a_copy_has_a_digest_and_a_size_or_neither(
    digest: str | None, count: int | None, released: bool, fits: bool
) -> None:
    from core.config import database_url_sync

    values = {"copy_sha256": digest, "copy_count": count, "copy_released": released}
    engine = sa.create_engine(database_url_sync())
    try:
        with engine.connect() as conn:
            conn.execute(sa.text("SET LOCAL session_replication_role = replica"))
            insert = sa.insert(SourceMatchResult).values(
                scan_id=uuid.uuid4(), status="verified", generation=1, host="h", **values
            )
            if fits:
                conn.execute(insert)
            else:
                with pytest.raises(sa.exc.IntegrityError, match="ck_source_match_results_copy"):
                    conn.execute(insert)
    finally:
        engine.dispose()


def test_the_models_declare_what_the_migration_creates(upgraded: sa.Engine) -> None:
    """Constraints, foreign keys, columns and indexes, as PostgreSQL prints them
    back for a table made from the model."""
    query = sa.text(
        "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint"
        " WHERE conrelid = to_regclass(:name) AND contype IN ('c', 'p')"
    )
    # Not by name: the model has none for them.
    keys = sa.text(
        "SELECT 'key', pg_get_constraintdef(oid) FROM pg_constraint"
        " WHERE conrelid = to_regclass(:name) AND contype = 'f'"
    )
    columns = sa.text(
        "SELECT attname, format_type(atttypid, atttypmod) || ' ' || attnotnull || ' '"
        " || coalesce(pg_get_expr(adbin, adrelid), '')"
        " FROM pg_attribute LEFT JOIN pg_attrdef ON adrelid = attrelid AND adnum = attnum"
        " WHERE attrelid = to_regclass(:name) AND attnum > 0 AND NOT attisdropped"
    )
    indexes = sa.text(
        "SELECT indexname, replace(indexdef, 'public.', '') FROM pg_indexes WHERE tablename = :name"
    )
    tables = [
        Base.metadata.tables[model.__tablename__]
        for model in (
            SourceMatchResult,
            SourceMatchEvidence,
            SourceMatchReview,
            SourceMatchItem,
            SourceMatchDecision,
            SourceMatchBundle,
        )
    ]

    def described(conn: sa.Connection) -> dict[str, set[tuple[str, str]]]:
        return {
            table.name: {
                (row[0], row[1])
                for text in (query, keys, columns, indexes)
                for row in conn.execute(text, {"name": table.name})
            }
            for table in tables
        }

    with upgraded.begin() as conn:
        migrated = described(conn)
        assert all(migrated.values())
        assert sum(kind == "key" for found in migrated.values() for kind, _ in found) == 15
        # All of them first: a dropped table takes the foreign keys to it along.
        for table in tables:
            conn.execute(sa.text(f'DROP TABLE "{table.name}" CASCADE'))
        for table in sorted(tables, key=Base.metadata.sorted_tables.index):
            conn.execute(sa.text(str(sa.schema.CreateTable(table).compile(conn))))
            for index in table.indexes:
                conn.execute(sa.text(str(sa.schema.CreateIndex(index).compile(conn))))
        assert described(conn) == migrated


_MATCHED = f"""
{_SEED};
INSERT INTO source_match_results
    (scan_id, status, generation, host, included_count, review_count, evidence)
VALUES ('{SCAN}', 'verified', 1, 'h', 1, 1, '{{"carried": [{{"purl": "pkg:a/b@1"}}]}}');
INSERT INTO source_match_evidence
    (project_id, ref, origin, components, scan_id, scan_created_at, generation)
VALUES ('{PROJECT}', 'main', 'branch', '[{{"purl": "pkg:a/b@1"}}]', '{SCAN}', now(), 1);
INSERT INTO source_match_reviews (project_id, scan_id, ref, origin, files, total_bytes)
VALUES ('{PROJECT}', '{SCAN}', 'main', 'branch', '{{}}', 5)
"""


def test_what_the_previous_release_stored_reads_as_not_decided() -> None:
    """Every row of 0159 is there afterwards, with the new columns saying nothing."""
    with database_after(
        "_source_match_decisions.py", "previous", _MATCHED, through="_source_match_applied.py"
    ) as engine:
        with engine.connect() as conn:
            result = conn.execute(sa.select(SourceMatchResult.__table__)).mappings().one()
            evidence = conn.execute(sa.select(SourceMatchEvidence.__table__)).mappings().one()
            review = conn.execute(sa.select(SourceMatchReview.__table__)).mappings().one()
        assert (result["bundle_id"], result["review_outcome"], result["review_detail"]) == (
            None,
            "none",
            None,
        )
        assert result["evidence"] == {"carried": [{"purl": "pkg:a/b@1"}]}
        assert evidence["excluded_scan_id"] is None
        assert (evidence["excluded"], evidence["components"]) == ([], [{"purl": "pkg:a/b@1"}])
        assert (review["problem"], review["total_bytes"]) == (None, 5)


_COMPUTED: dict[str, Any] = {
    name: []
    for name in (
        "before_libraries",
        "base_libraries",
        "after_libraries",
        "allowed",
        "newly_blocking",
        "recheck",
    )
}
_BUNDLE: dict[str, Any] = {
    "project_id": PROJECT,
    "ref": None,
    "origin": "branch",
    "generation": 1,
    "last_sequence": 1,
    "input_sha256": {},
    "document": [],
    "premises": {},
    "pinned_sha256": "a" * 64,
    "expires_at": datetime.now(UTC),
}


@pytest.mark.parametrize("state", BUNDLE_STATES)
def test_a_bundle_people_can_act_on_has_everything_it_is_judged_by(state: str) -> None:
    from core.config import database_url_sync

    needed = _COMPUTED if state in ("ready", "pending_approval", "effective") else {}
    computed = "ck_source_match_bundles_computed"
    cases = [(name, computed if name in needed else None) for name in _COMPUTED]
    confirmed = "ck_source_match_bundles_confirmed" if state == "effective" else None
    cases += [("approval_settings", confirmed), ("nothing", None)]
    whole = {**_BUNDLE, **_COMPUTED, "approval_settings": {}, "state": state}
    engine = sa.create_engine(database_url_sync())
    try:
        for missing, constraint in cases:
            with engine.connect() as conn:
                conn.execute(sa.text("SET LOCAL session_replication_role = replica"))
                values = {k: v for k, v in whole.items() if k != missing}
                insert = sa.insert(SourceMatchBundle).values(**values)
                if constraint is None:
                    conn.execute(insert)
                else:
                    with pytest.raises(sa.exc.IntegrityError, match=constraint):
                        conn.execute(insert)
    finally:
        engine.dispose()


@pytest.mark.parametrize("state", ["effective", "pending_approval"])
def test_one_bundle_of_a_kind_for_each_place(state: str) -> None:
    from core.config import database_url_sync

    values = {**_BUNDLE, **_COMPUTED, "approval_settings": {}, "state": state}
    engine = sa.create_engine(database_url_sync())
    try:
        with engine.connect() as conn:
            conn.execute(sa.text("SET LOCAL session_replication_role = replica"))
            insert = sa.insert(SourceMatchBundle)
            conn.execute(insert.values(**values))
            for other in ({"ref": "x"}, {"origin": "upload"}, {"generation": 2}):
                conn.execute(insert.values(**{**values, **other}))
            for _ in range(2):
                conn.execute(insert.values(**{**values, "state": "superseded"}))
            with pytest.raises(
                sa.exc.IntegrityError, match=f"uq_source_match_bundles_one_{state}"
            ):
                conn.execute(insert.values(**values))
    finally:
        engine.dispose()
