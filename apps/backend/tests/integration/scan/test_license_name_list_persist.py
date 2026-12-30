# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A license name that lists several licenses, through the real persist path."""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from models import License, LicenseFinding
from tests._db_required import migrate_to_head
from tests.integration.scan.test_persist_sbom_bulk_catalog import _seed_queued_scan

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


def _persist(session: Session, purl: str, name: str) -> uuid.UUID:
    from tasks.scan_source import persist_sbom_components

    scan_id = _seed_queued_scan()
    component = {
        "type": "library",
        "name": purl.split("/")[-1].split("@")[0],
        "version": "1.0.0",
        "purl": purl,
        "bom-ref": purl,
        "licenses": [{"license": {"name": name}}],
    }
    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [component]}
    persist_sbom_components(session, scan_uuid=scan_id, sbom=sbom)
    session.commit()
    return scan_id


def _stored(session: Session, scan_id: uuid.UUID) -> dict[str | None, str]:
    rows = session.execute(
        select(License.spdx_id, License.category)
        .join(LicenseFinding, LicenseFinding.license_id == License.id)
        .where(LicenseFinding.scan_id == scan_id)
    ).all()
    return {spdx_id: category for spdx_id, category in rows}


def test_each_license_is_stored_and_an_earlier_scan_is_left_alone(
    sync_session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LICENSE_FETCH_ENABLED", "false")
    purl = f"pkg:pypi/name-list-{uuid.uuid4().hex[:8]}@1.0.0"
    earlier = _persist(sync_session, purl, "Apache-2.0")
    later = _persist(sync_session, purl, "GPL-2.0-only, Apache-2.0")

    assert _stored(sync_session, later) == {"GPL-2.0-only": "forbidden", "Apache-2.0": "allowed"}
    assert _stored(sync_session, earlier) == {"Apache-2.0": "allowed"}
