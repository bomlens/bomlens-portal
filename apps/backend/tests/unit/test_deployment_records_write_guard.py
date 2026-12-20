# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Writes to ``deployment_records`` go through ORM instances (unit 3-14).

A report's audit row comes from the ORM flush listener (``core.audit``) with
the project's group bound. A Core ``insert``, ``update`` or ``delete``, or
SQL text, skips the listener. The one exception is the retention prune,
which deletes in batches and writes a system audit row for each removed
record itself (``services.deployment_record_retention``).

The detector is the services guard's (``test_services_write_guard``), here
pointed at this table; it is shown to find the shapes for this model too.
"""

from __future__ import annotations

import re

import pytest

from tests.unit import test_services_write_guard as guard

ALLOWED = {"services/deployment_record_retention.py"}


@pytest.fixture(autouse=True)
def _point_at_deployment_records(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(guard, "MODELS", {"DeploymentRecord"})
    monkeypatch.setattr(guard, "TABLES", {"deployment_records"})
    monkeypatch.setattr(
        guard,
        "_SQL",
        re.compile(
            r"\b(?:INSERT\s+INTO|UPDATE|DELETE\s+FROM|TRUNCATE(?:\s+TABLE)?)\s+(?:ONLY\s+)?"
            r"(?:public\.)?\"?(deployment_records)\b",
            re.IGNORECASE,
        ),
    )


def test_the_detector_finds_writes_to_this_table() -> None:
    sample = """
from models.deployment_record import DeploymentRecord as DR
insert(DeploymentRecord).values(environment="production")
sa.update(DR).where(DR.id == 1)
delete(models.DeploymentRecord)
DR.__table__.delete()
text("UPDATE deployment_records SET scan_id = NULL")
session.query(DR).delete()
session.add(DeploymentRecord(environment="production"))
select(DR).where(DR.id == 1)
"""
    assert guard.writes_in(sample) == [3, 4, 5, 6, 7, 8]


def test_the_retention_prune_is_the_only_statement_level_writer() -> None:
    offenders = {
        name: lines
        for path in guard.application_modules()
        if (name := path.relative_to(guard.BACKEND).as_posix()) not in ALLOWED
        and (lines := guard.writes_in(path.read_text(encoding="utf-8")))
    }
    assert offenders == {}, (
        "write deployment_records through ORM instances so the audit listener "
        f"records them: {offenders}"
    )
    # The exception is real: the prune does delete with a statement.
    [allowed] = ALLOWED
    assert guard.writes_in((guard.BACKEND / allowed).read_text(encoding="utf-8"))
