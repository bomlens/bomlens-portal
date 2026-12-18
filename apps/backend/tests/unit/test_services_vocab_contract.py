# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Migration 0119's frozen vocabularies vs ``models.security_finding_vocab``.

Hardening rule 2: the literal tuples migration 0119 writes into the CHECKs of
``services`` and the tuples the model and the services import are one
vocabulary in two places. The live-database half is
``tests/integration/test_services_schema.py``.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from types import ModuleType

import pytest
import sqlalchemy as sa

from core.audit import is_audited_table
from models import Base
from models import security_finding_vocab as vocab

_MIGRATION_PATH = Path(__file__).resolve().parents[2] / "alembic" / "versions" / "0119_services.py"

EXPECTED: dict[str, tuple[str, ...]] = {
    "ck_services_exposure": vocab.SERVICE_EXPOSURE_VALUES,
    "ck_services_environment": vocab.SERVICE_ENVIRONMENT_VALUES,
    "ck_services_data_classification": vocab.SERVICE_DATA_CLASSIFICATION_VALUES,
}


@pytest.fixture(scope="module")
def migration() -> ModuleType:
    spec = importlib.util.spec_from_file_location("services_0119", _MIGRATION_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_every_vocab_check_is_paired(migration: ModuleType) -> None:
    assert set(migration._VOCAB_CHECKS) == set(EXPECTED)


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_migration_literals_equal_the_module(migration: ModuleType, name: str) -> None:
    assert migration._VOCAB_CHECKS[name] == EXPECTED[name]


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_model_check_lists_the_module_values(name: str) -> None:
    checks = {
        c.name: str(c.sqltext)
        for c in Base.metadata.tables["services"].constraints
        if isinstance(c, sa.CheckConstraint)
    }
    assert set(re.findall(r"'([^']*)'", checks[name])) == set(EXPECTED[name])


def test_unknown_is_a_value_of_every_attribute() -> None:
    for values in EXPECTED.values():
        assert vocab.SERVICE_ATTRIBUTE_UNKNOWN in values


def test_migration_defaults_are_the_unknown_value(migration: ModuleType) -> None:
    assert migration.UNKNOWN.text == f"'{vocab.SERVICE_ATTRIBUTE_UNKNOWN}'"


@pytest.mark.parametrize("table", ["services", "service_projects"])
def test_service_writes_are_audited(table: str) -> None:
    """D3-9: a change of exposure or environment leaves an audit row; the ORM
    flush listener writes it for every table it does not skip."""
    assert is_audited_table(table)


def test_priority_reads_the_service_words() -> None:
    """The priority model takes exposure and environment from a service, so
    both vocabularies are one object, not two lists kept equal by hand."""
    from models import security_finding_vocab as vocab

    assert vocab.PRIORITY_EXPOSURE_VALUES is vocab.SERVICE_EXPOSURE_VALUES
    assert vocab.PRIORITY_ENVIRONMENT_VALUES is vocab.SERVICE_ENVIRONMENT_VALUES
