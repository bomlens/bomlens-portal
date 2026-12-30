# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""A project whose scans run through the real save and success steps with a
source match (``services.source_match``).

The engine folder is ``fixtures/bomlens/source-ok``, written by a real run
without matching. The review outputs are added to it here with contents of our
own: what is stored only copies them and checks their digests.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from core.db import sync_session_scope
from models import (
    ComponentVersion,
    Organization,
    Project,
    Scan,
    Team,
    Vulnerability,
    VulnerabilityFinding,
)
from models.source_match import SourceMatchEvidence, SourceMatchResult, SourceMatchReview
from services.scan_service import normalize_ref
from services.source_match import MatchedComponent, SourceMatchOutcome
from tasks._scan_pipeline import mark_succeeded
from tasks.bomlens_result import apply_bomlens_result

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "bomlens" / "source-ok"
LODASH = "pkg:npm/lodash@4.17.21"
#: Bytes that a decode and encode would change.
REVIEW_FILES = {
    "vendored.raw": ("demo_vendored_raw.json", b'{"a.c": [ ]}\r\n\xff'),
    "vendored.cyclonedx": ("demo_vendored.cdx.json", b'{ "components": [] }\n'),
    "match-review.queue": ("demo_vendored_review.json", b'{ "files": [] }\n'),
    "match-review.texts": ("demo_vendored_texts.json", b'{"a.c": "int main;"}'),
}


def verified(*purls: str, review_count: int | None = 2, generation: int = 1) -> SourceMatchOutcome:
    return SourceMatchOutcome(
        status="verified",
        generation=generation,
        host="match.example.com",
        components=tuple(
            MatchedComponent(
                purl=purl,
                name=purl.rpartition("/")[2].partition("@")[0],
                version=purl.rpartition("@")[2],
                licenses=("GPL-2.0-only",),
            )
            for purl in purls
        ),
        review_count=review_count,
    )


def unverified(
    reason: str = "service_unavailable", status: str = "unverified"
) -> SourceMatchOutcome:
    return SourceMatchOutcome(
        status=status, reason=reason, generation=1, host="match.example.com"
    )


def engine_folder(
    target: Path,
    *,
    without: tuple[str, ...] = (),
    change: Callable[[Path, dict[str, Any]], None] | None = None,
) -> Path:
    shutil.copytree(FIXTURE, target)
    path = target / "bomlens-result.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    example = next(o for o in manifest["outputs"] if o["role"] == "sbom.cyclonedx")
    for role, (name, content) in REVIEW_FILES.items():
        if role in without:
            continue
        (target / name).write_bytes(content)
        manifest["outputs"].append(
            {
                **example,
                "role": role,
                "path": name,
                "sha256": hashlib.sha256(content).hexdigest(),
                "bytes": len(content),
            }
        )
    if change is not None:
        change(target, manifest)
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return target


_CREATED: list[uuid.UUID] = []


def remove_worlds() -> None:
    """Delete the projects of this test. Their scans share the catalogue's lodash
    with other tests, which look it up across projects."""
    with sync_session_scope() as session:
        session.execute(delete(Project).where(Project.id.in_(_CREATED)))
        session.commit()
    _CREATED.clear()


class MatchWorld:
    def __init__(self, session: Session, folder: Path, default_branch: str | None = None) -> None:
        self.s = session
        self.folder = folder
        name = uuid.uuid4().hex[:10]
        org = Organization(name=name, slug=name)
        session.add(org)
        session.flush()
        team = Team(organization_id=org.id, name=name, slug=name)
        session.add(team)
        session.flush()
        project = Project(team_id=team.id, name=name, slug=name, default_branch=default_branch)
        session.add(project)
        session.commit()
        self.project_id = project.id
        _CREATED.append(project.id)
        self.start = datetime.now(UTC) - timedelta(hours=9)

    def start_scan(
        self,
        ref: str | None = "main",
        *,
        hour: int = 0,
        pin: tuple[str, str] | None = None,
        got: str | None = None,
        sha_source: str | None = None,
        **metadata: Any,
    ) -> uuid.UUID:
        """A running scan created ``hour`` hours after the project's first. ``ref``
        is what was asked for; the row gets the key made of it, as in the API.
        ``got`` is the branch git gave a scan that asked for none."""
        scan = Scan(
            project_id=self.project_id,
            kind="source",
            status="running",
            progress_percent=0,
            ref=normalize_ref(ref),
            scan_metadata={**metadata, **({"ref": ref} if ref else {})},
            created_at=self.start + timedelta(hours=hour),
            scanned_sha="c" * 40,
            fetched_branch=got,
            sha_source=sha_source,
        )
        if pin is not None:
            scan.requested_sha = scan.scanned_sha = pin[0]
            scan.sha_source, scan.ref_tip_sha = "pinned", pin[1]
        self.s.add(scan)
        self.s.commit()
        return scan.id

    def save(
        self, scan_id: uuid.UUID, outcome: SourceMatchOutcome | None, **folder: Any
    ) -> Path:
        """The worker's save step. ``None`` is a scan nobody asked to match."""
        output = engine_folder(self.folder / uuid.uuid4().hex, **folder)
        apply_bomlens_result(
            scan_uuid=scan_id,
            output_dir=output,
            judge_source_match=None if outcome is None else lambda _result, _dir, _matched: outcome,
        )
        return output

    def scan(
        self,
        outcome: SourceMatchOutcome | None,
        ref: str | None = "main",
        *,
        hour: int = 0,
        **metadata: Any,
    ) -> uuid.UUID:
        scan_id = self.start_scan(ref, hour=hour, **metadata)
        self.save(scan_id, outcome)
        mark_succeeded(scan_id)
        return scan_id

    def critical_cve(self, scan_id: uuid.UUID, purl: str = LODASH) -> str:
        """Give the scan a critical finding of its own on ``purl``."""
        cve = f"CVE-2099-{uuid.uuid4().int % 10**9}"
        with sync_session_scope() as session:
            version = session.scalars(
                select(ComponentVersion).where(ComponentVersion.purl_with_version == purl)
            ).one()
            vulnerability = Vulnerability(external_id=cve, source="NVD", severity="critical")
            session.add(vulnerability)
            session.flush()
            session.add(
                VulnerabilityFinding(
                    scan_id=scan_id,
                    component_version_id=version.id,
                    vulnerability_id=vulnerability.id,
                )
            )
            session.commit()
        return cve

    def rename_default_branch(self, name: str | None) -> None:
        self.s.execute(
            update(Project).where(Project.id == self.project_id).values(default_branch=name)
        )
        self.s.commit()

    # -- what a new session reads --------------------------------------------

    def result(self, scan_id: uuid.UUID) -> SourceMatchResult | None:
        with sync_session_scope() as session:
            row = session.get(SourceMatchResult, scan_id)
            session.expunge_all()
            return row

    def evidence(self) -> dict[str | None, SourceMatchEvidence]:
        with sync_session_scope() as session:
            rows = session.scalars(
                select(SourceMatchEvidence).where(
                    SourceMatchEvidence.project_id == self.project_id
                )
            ).all()
            session.expunge_all()
            found = {row.ref: row for row in rows}
            assert len(found) == len(rows), "two origins of one ref: use evidence_rows"
            return found

    def evidence_rows(self) -> dict[tuple[str | None, str], list[str]]:
        """The purls of every row, by ref and origin."""
        with sync_session_scope() as session:
            rows = session.scalars(
                select(SourceMatchEvidence).where(
                    SourceMatchEvidence.project_id == self.project_id
                )
            ).all()
            return {(row.ref, row.origin): purls(row) for row in rows}

    def judged_on(self, scan_id: uuid.UUID) -> list[str] | None:
        """The purls an unconfirmed scan was given to be judged on."""
        result = self.result(scan_id)
        assert result is not None and result.status != "verified"
        if result.evidence is None:
            return None
        return [item["purl"] for item in result.evidence["components"]]

    def review(self, scan_id: uuid.UUID) -> SourceMatchReview | None:
        with sync_session_scope() as session:
            row = session.scalars(
                select(SourceMatchReview).where(SourceMatchReview.scan_id == scan_id)
            ).one_or_none()
            session.expunge_all()
            return row


def purls(row: SourceMatchEvidence) -> list[str]:
    return [item["purl"] for item in row.components]
