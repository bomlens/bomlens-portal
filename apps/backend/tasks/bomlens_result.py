# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Persist a BomLens run's output folder as a BomLens Portal scan (``SCAN_ENGINE=bomlens``).

This is the adapter half of the BomLens scan engine: given the folder a
BomLens run wrote (result manifest, CycloneDX SBOM, Trivy's own JSON report),
it writes the scan through the same paths the in-process pipeline uses:
``persist_sbom_components`` for the inventory and declared licences, and
``persist_trivy_findings`` for vulnerabilities. Nothing here re-implements
either. Running the image is a later unit; its executor calls
:func:`apply_bomlens_result` once the run has ended and then continues with the
stages BomLens Portal keeps for itself (signing, approvals, preservation, finalize).

Order matters, and follows the in-process pipeline:

1. The manifest is read and validated first. A manifest BomLens Portal cannot trust
   (missing, malformed, a contract major other than 1, a file that does not
   match its recorded digest) writes nothing at all.
2. The run's stage records go to ``scan_metadata`` next, in their own
   transaction, so a scan that fails below still says which step failed.
3. A run the engine itself reports as failed or cancelled stops here.
4. Components are persisted and committed before the vulnerability verdict,
   as the in-process pipeline commits them before ``trivy sbom`` runs: a scan
   whose matching failed still shows its inventory. The licences scancode
   detected in the project's own files (``deep-license``) commit with them,
   through the in-process ``_persist_detected_licenses`` and its savepoint, and
   so do the records that say how complete the result is
   (:mod:`integrations.bomlens.records`).
5. A vulnerability scan that did not produce a trusted result fails the scan
   (:class:`~integrations.bomlens.contract.BomLensVulnerabilityScanFailed`).
   An empty report is never persisted as "no vulnerabilities" in its place.
6. What people decided about a source match is applied to the stored scan last, in
   one transaction (:mod:`tasks.source_match_apply`). When that fails the scan stays
   as it was stored.

The caller maps every :class:`~integrations.bomlens.contract.BomLensError` to a
terminal scan failure; ``tasks.scan_source`` already does.
"""

from __future__ import annotations

import copy
import errno
import hashlib
import json
import os
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from datetime import datetime
from functools import partial
from pathlib import Path
from typing import Any, Final

import structlog
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import update
from sqlalchemy.orm import Session

from core.config import scancode_max_detections, scancode_max_result_bytes
from core.db import sync_session_scope
from integrations import scancode as scancode_adapter
from integrations.bomlens import go_stdlib, records, scan_target, stages
from integrations.bomlens.contract import (
    ROLE_LICENSE_SCAN_SCANCODE,
    ROLE_SBOM_CYCLONEDX,
    ROLE_VULNERABILITIES_TRIVY,
    BomLensContractError,
    BomLensRunFailed,
    BomLensVulnerabilityScanFailed,
    EngineResult,
    OutputTooLarge,
    VerifiedOutput,
    clip,
    load_manifest,
    read_output,
    storable_text,
)
from integrations.bomlens.stage1_names import LicenseEntryNames
from models import Scan, ScanArtifact
from models.source_match import REVIEW_UNREADABLE
from services import sbom_component_walk, scan_outcome, source_match
from services.purl_build import purl_without_qualifiers
from services.source_match_files import KeptReview, PortalFile, keep_review_inputs
from services.source_match_items import ReviewItems
from services.vulnerability_matching import persist_trivy_findings
from tasks._scan_pipeline import record_stage_outcome, run_save_step
from tasks.scan_container import extract_os_metadata
from tasks.scan_source import (
    _persist_artifact,
    _persist_detected_licenses_or_skip,
    persist_sbom_components,
)
from tasks.source_match_before import portal_before
from tasks.source_match_result import (
    MatchedLibraries,
    declared_names,
    forget_matched_components,
    is_matched,
    persist_matched_components,
    read_matched,
    split_matched,
)
from tasks.stage1_license_names import restore_listed_names

log = structlog.get_logger("tasks.bomlens_result")

#: Where the run's provenance is kept in ``scan_metadata``.
ENGINE_METADATA_KEY: Final = "scan_engine"

#: The synthetic operating-system component BomLens adds so Trivy picks the
#: right distribution feed. It describes the scan, not a package, and is kept
#: out of the inventory (the OS is recorded from the Trivy report instead).
OS_CONTEXT_BOM_REF: Final = "bomlens-os-context"

#: Component types that name something other than a package. syft lists every
#: file it read as a ``file`` component and the image's distribution as an
#: ``operating-system`` component; neither has a PURL, and the in-process
#: pipeline never persisted either.
_NON_PACKAGE_TYPES: Final = ("file", "operating-system")

#: BomLens writes a component's missing version as this; BomLens Portal's persist path
#: has its own default for a missing version, which is what it should get.
_UNKNOWN_VERSION: Final = "UNKNOWN"

#: What the in-process pipeline records as ``raw_data.source`` for a component
#: found by its files (``tasks.scan_source._SCANOSS_SOURCE``).
_SCANOSS: Final = "scanoss"

#: The only Trivy JSON report schema this reader accepts.
_TRIVY_SCHEMA_VERSION: Final = 2

#: Bound on any manifest string copied into ``scan_metadata``.
_TEXT_MAX: Final = 200


@dataclass(frozen=True)
class AppliedBomLensResult:
    """What :func:`apply_bomlens_result` persisted."""

    result: EngineResult
    sbom_path: Path
    sbom: dict[str, Any]
    components_left_out: int
    findings_persisted: int
    #: Licences scancode detected in the project's own files and persisted.
    detections_persisted: int = 0
    #: BomLens found manifests that declare dependencies and no component
    #: came of them (``generate`` / ``no_components``).
    declared_but_empty: bool = False


def _clip(value: str | None) -> str | None:
    """A manifest string as stored in ``scan_metadata``: no control characters
    (:func:`storable_text`; a NUL would fail the JSONB write and the scan),
    at most :data:`_TEXT_MAX` characters. Cut once before cleaning so an
    oversized value is never walked whole, and again after."""
    if not isinstance(value, str):
        return None
    return storable_text(value[: _TEXT_MAX * 4])[:_TEXT_MAX]


def engine_record(result: EngineResult) -> dict[str, Any]:
    """The run's provenance, as kept in ``scan_metadata[ENGINE_METADATA_KEY]``.

    Every step is listed with its status and reason, including the ones that
    map to no BomLens Portal stage, so nothing the engine reported is lost in the
    translation. ``detail`` is left out: it carries tool messages (network
    addresses, file names) that do not belong in a row users can read. The
    detail of a step that became a BomLens Portal stage degradation is the exception,
    kept with that outcome once cut and scrubbed
    (``integrations.bomlens.stages.step_detail``), because without it a
    degraded ``generate`` does not say why. ``scan-security`` is never one, so
    Trivy's network messages stay out.
    """
    return {
        "name": "bomlens",
        "contract_version": _clip(result.contract_version),
        "engine_version": _clip(result.engine_version),
        "image": _clip(result.image),
        "image_digest": _clip(result.image_digest),
        "input_kind": _clip(result.input_kind),
        "run_status": result.run_status,
        "tools": {_clip(k): _clip(v) for k, v in list(result.tools.items())[:20]},
        "steps": [
            {"id": _clip(s.id), "status": s.status, "reason": _clip(s.reason)}
            for s in result.steps[:100]
        ],
    }


def engine_record_without_result(image_ref: str, image_digest: str) -> dict[str, Any]:
    """The engine record of a run whose result has not been read (yet).

    Written when the engine containers are done and before the manifest is
    read, so a scan whose engine wrote no result still says which engine and
    image ran it; :func:`engine_record` replaces it once a manifest is read.
    ``run_status`` stays ``None``: the engine reported none.
    """
    return {
        "name": "bomlens",
        "image": _clip(image_ref),
        "image_digest": _clip(image_digest),
        "run_status": None,
    }


def _scancode_skip_reason(result: EngineResult) -> str | None:
    """The ``scancode_skipped`` value for a licence scan that did not run.

    Only for a step that did not run at all (failed or skipped); a scan that ran
    and reported errors on some files is a degraded ``scancode`` stage, not a
    skipped one.
    """
    step = result.step(stages.DEEP_LICENSE_STEP)
    if step is None or step.status not in ("failed", "skipped"):
        return None
    if not stages.is_degradation(step):
        return None
    reason = step.reason or "failed"
    return reason if reason in scan_outcome.SCANCODE_SKIP_REASONS else "failed"


def _record_engine_run(
    scan_uuid: uuid.UUID,
    result: EngineResult,
    stage1_window: tuple[datetime, datetime] | None = None,
) -> None:
    """Write stage timings, stage outcomes and the engine record, and commit.

    ``stage1_window`` is when stage 1 really ran, from the runner. The manifest
    only has the ``generate`` step stamped by stage 2, so it replaces the
    manifest's window for the ``cdxgen`` slot.
    """
    outcomes = stages.stage_outcomes(result)
    windows = stages.stage_windows(result)
    if stage1_window is not None:
        windows[stages.TIMING_STAGE["generate"]] = stage1_window
    skip_reason = _scancode_skip_reason(result)
    with sync_session_scope() as session:
        scan = session.get(Scan, scan_uuid)
        if scan is None:
            return
        metadata = scan_outcome.add_stage_windows(scan.scan_metadata, windows)
        for outcome in outcomes:
            metadata = scan_outcome.add_stage_outcome(
                metadata,
                stage=outcome.stage,
                reason=outcome.reason,
                engine_reason=outcome.engine_reason,
                engine_detail=outcome.engine_detail,
            )
        # This run's answer replaces whatever an earlier run of the same scan
        # row left, in both directions.
        if skip_reason is not None:
            metadata[scan_outcome.SCANCODE_SKIP_KEY] = skip_reason
        else:
            metadata.pop(scan_outcome.SCANCODE_SKIP_KEY, None)
        # Written again with the components (_record_result_completeness);
        # an earlier run's record must not survive a run that has none.
        metadata.pop(scan_outcome.LICENSE_ENRICHMENT_KEY, None)
        metadata.pop(records.SCOPE_FILTER_KEY, None)
        metadata[ENGINE_METADATA_KEY] = engine_record(result)
        scan.scan_metadata = metadata
        session.commit()
    for outcome in outcomes:
        log.warning(
            "bomlens_stage_degraded",
            stage=outcome.stage,
            reason=outcome.reason,
            engine_reason=clip(outcome.engine_reason) if outcome.engine_reason else None,
            # Already cut, scrubbed and free of control characters (step_detail).
            engine_detail=outcome.engine_detail,
            step=clip(outcome.step),
            status=outcome.status,
        )


def _component_for_persistence(
    component: dict[str, Any], *, container_image: bool
) -> dict[str, Any] | None:
    """A copy of ``component`` in the shape the persist path expects, or ``None``.

    ``None`` drops it: the BomLens OS-context component and PURL-less file or
    operating-system entries. Nested ``components`` are filtered the same way.

    For a container image the PURL loses its qualifiers
    (:func:`services.purl_build.purl_without_qualifiers`), the identity the
    in-process container path stores. The ``bom-ref`` is left as it is, so
    the SBOM's dependency graph still resolves.
    """
    if component.get("bom-ref") == OS_CONTEXT_BOM_REF:
        return None
    if component.get("type") in _NON_PACKAGE_TYPES and not component.get("purl"):
        return None
    out = dict(component)
    if go_stdlib.is_stdlib_component(out):
        out["purl"] = go_stdlib.portal_purl(out["purl"])
    purl = out.get("purl")
    if container_image and isinstance(purl, str):
        out["purl"] = purl_without_qualifiers(purl)
    if out.get("version") == _UNKNOWN_VERSION:
        out.pop("version")
    if is_matched(out):
        out.setdefault("source", _SCANOSS)
    nested = out.get("components")
    if isinstance(nested, list):
        out["components"] = _filter_components(nested, container_image=container_image)[0]
    return out


def _filter_components(
    components: list[Any], *, container_image: bool
) -> tuple[list[Any], int]:
    kept: list[Any] = []
    dropped = 0
    for item in components:
        if not isinstance(item, dict):
            kept.append(item)
            continue
        converted = _component_for_persistence(item, container_image=container_image)
        if converted is None:
            dropped += 1
        else:
            kept.append(converted)
    return kept, dropped


def _without_scan_targets(
    sbom: dict[str, Any], components: list[Any]
) -> tuple[list[Any], Any, int]:
    """``components`` and the dependency graph without the scan target.

    The engine links the product root to the target and the target to what has
    no other parent. With both entries gone, the graph is the one the engine
    wrote before 1.15.13, so direct dependencies stay at depth 1.
    """
    targets = [c for c in components if scan_target.is_scan_target(c)]
    dependencies = sbom.get("dependencies")
    if not targets:
        return components, dependencies, 0
    kept = [c for c in components if not scan_target.is_scan_target(c)]
    refs = {c.get("bom-ref") for c in targets if c.get("bom-ref")}
    if not isinstance(dependencies, list):
        return kept, dependencies, len(targets)
    metadata = sbom.get("metadata")
    root = metadata.get("component") if isinstance(metadata, dict) else None
    root_ref = root.get("bom-ref") if isinstance(root, dict) else None
    pruned: list[Any] = []
    for entry in dependencies:
        if not isinstance(entry, dict):
            pruned.append(entry)
            continue
        depends_on = entry.get("dependsOn")
        if entry.get("ref") in refs:
            continue
        if isinstance(depends_on, list) and any(r in refs for r in depends_on):
            if entry.get("ref") == root_ref and all(r in refs for r in depends_on):
                continue
            entry = {**entry, "dependsOn": [r for r in depends_on if r not in refs]}
        pruned.append(entry)
    return kept, pruned, len(targets)


def sbom_for_persistence(
    sbom: dict[str, Any], *, container_image: bool = False
) -> tuple[dict[str, Any], int]:
    """The BomLens SBOM as the persist path should see it, and how many were left out.

    The file on disk is not changed; it stays the artifact exactly as BomLens
    wrote and hashed it. ``container_image`` stores the packages of an image
    without PURL qualifiers, as the in-process container path does; a source
    scan keeps them, as the in-process source path does.
    """
    document = copy.copy(sbom)
    components = sbom.get("components")
    if not isinstance(components, list):
        return document, 0
    components, dependencies, targets = _without_scan_targets(sbom, components)
    if targets:
        document["dependencies"] = dependencies
    kept, dropped = _filter_components(components, container_image=container_image)
    document["components"] = kept
    return document, dropped + targets


def trivy_report_problem(report: dict[str, Any], *, sbom_has_components: bool) -> str | None:
    """Why ``report`` is not a vulnerability result, or ``None`` when it is one.

    An empty ``Results`` list is a real answer ("Trivy matched nothing") only
    when the rest of the report says Trivy ran over this SBOM: schema 2, a
    ``Results`` list of objects, and ``ArtifactType`` ``cyclonedx`` whenever
    there were components to match. ``{}``, ``{"SchemaVersion": 2}`` or a
    report about some other artifact would otherwise persist as zero CVEs and
    pass the build gate.
    """
    # The engine reports a Trivy ScanError as a failed step; this is the same
    # check on the report itself, so a manifest that missed it still cannot
    # turn "the scan did not run" into "no findings".
    if report.get("ScanError"):
        return "the Trivy report carries a scan error"
    if report.get("SchemaVersion") != _TRIVY_SCHEMA_VERSION:
        return "the Trivy report is not schema version 2"
    results = report.get("Results")
    if not isinstance(results, list) or not all(isinstance(r, dict) for r in results):
        return "the Trivy report has no Results list"
    if sbom_has_components and report.get("ArtifactType") != "cyclonedx":
        return "the Trivy report is not about the CycloneDX SBOM"
    return None


def _keep_verified(artifact_dir: Path, verified: VerifiedOutput) -> Path:
    """Write the bytes that were checked to a file BomLens Portal owns, and return it.

    The artifact row then points at exactly what was hashed and parsed, never
    at the engine's folder, where a file could change after it was read.

    A file already at that path that is a symbolic link is refused, never
    followed: the copy must land where the artifact row says it is.

    So is an output the engine marked sensitive: a scan's artifacts can be
    downloaded, and such a file quotes or lists the scanned sources.
    """
    if verified.sensitive:
        raise BomLensContractError(f"{clip(verified.role)} is marked sensitive")
    artifact_dir.mkdir(parents=True, exist_ok=True)
    path = artifact_dir / verified.name
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise BomLensContractError(
                f"the kept copy of {clip(verified.role)} is a symbolic link"
            ) from exc
        raise
    with os.fdopen(fd, "wb") as fh:
        fh.write(verified.data)
    return path


def _keep_artifact(
    scan_uuid: uuid.UUID, artifact_dir: Path, kind: str, verified: VerifiedOutput
) -> Path:
    """Keep ``verified`` and record it as an artifact of the scan."""
    path = _keep_verified(artifact_dir, verified)
    _persist_artifact(scan_uuid, kind=kind, path=path, sha256=verified.sha256)
    return path


@dataclass(frozen=True)
class _LicenseScan:
    """What the ``deep-license`` step left for persistence."""

    verified: VerifiedOutput | None = None
    detections: tuple[scancode_adapter.DetectedLicense, ...] = ()
    #: Set when the step ran but its result cannot be used; recorded as the
    #: ``scancode`` stage's reason.
    problem: str | None = None


def _read_license_scan(result: EngineResult, output_dir: Path) -> _LicenseScan:
    """Read the scancode result of a ``deep-license`` step that ran.

    A step that did not run has nothing to read; ``_record_engine_run`` has
    already recorded why. A result that does not match its digest, or is not
    JSON, raises like any other output and fails the scan: integrity comes
    first here, where the in-process stage would only degrade. A result larger
    than the in-process ceiling (``SCANCODE_MAX_RESULT_BYTES``) is not read
    past that ceiling, whatever size the manifest declared, and the stage is
    recorded as ``too_large``.

    Only the detections and the checked bytes are kept; the decoded document
    is dropped once they are taken from it.
    """
    step = result.step(stages.DEEP_LICENSE_STEP)
    if step is None or step.status not in ("ok", "degraded"):
        return _LicenseScan()
    output = result.output(ROLE_LICENSE_SCAN_SCANCODE)
    if output is None:
        log.warning("bomlens_license_scan_missing", stage="persist", status=step.status)
        return _LicenseScan(problem="failed")
    limit = scancode_max_result_bytes()
    verified: VerifiedOutput | None = None
    if output.bytes <= limit:
        try:
            verified = read_output(output_dir, output, limit=limit)
        except OutputTooLarge:
            verified = None
    if verified is None:
        log.warning(
            "bomlens_license_scan_too_large",
            stage="persist",
            declared_bytes=output.bytes,
            limit_bytes=limit,
        )
        return _LicenseScan(problem="too_large")
    detections = scancode_adapter.parse_detections_document(
        verified.document, cap=scancode_max_detections()
    )
    return _LicenseScan(verified=replace(verified, document={}), detections=tuple(detections))


def _record_result_completeness(
    session: Session,
    *,
    scan_uuid: uuid.UUID,
    result: EngineResult,
    sbom: dict[str, Any],
    license_scan: _LicenseScan,
) -> None:
    """Licence lookups not made, folders left out, and an unusable licence scan.

    On the caller's session, so the records commit with the components they
    describe. The persist path may have written its own ``license_enrichment``
    a moment ago (BomLens Portal's registry lookups for what is still unlicensed);
    the engine's is merged into it rather than replacing it.
    """
    scan = session.get(Scan, scan_uuid)
    if scan is None:
        return
    metadata = dict(scan.scan_metadata or {})
    enrichment = records.merge_license_enrichment(
        metadata.get(scan_outcome.LICENSE_ENRICHMENT_KEY),
        records.license_enrichment_record(result),
    )
    if enrichment is not None:
        metadata[scan_outcome.LICENSE_ENRICHMENT_KEY] = enrichment
    if license_scan.problem is not None:
        metadata = scan_outcome.add_stage_outcome(
            metadata, stage="scancode", reason=license_scan.problem
        )
    scan.scan_metadata = metadata
    _record_scope(session, scan_uuid, sbom)


def _record_scope(session: Session, scan_uuid: uuid.UUID, sbom: dict[str, Any]) -> None:
    """The folders the engine left out, and how many components there are."""
    scan = session.get(Scan, scan_uuid)
    components = sbom.get("components")
    scope = records.scope_filter_record(
        sbom, kept=len(components) if isinstance(components, list) else 0
    )
    if scan is not None and scope is not None:
        scan.scan_metadata = {**(scan.scan_metadata or {}), records.SCOPE_FILTER_KEY: scope}


def _first_failed_step(result: EngineResult) -> str | None:
    return next((s.id for s in result.steps if s.status == "failed"), None)


#: Decides what a run's source match says, from the run's manifest, its output
#: folder and the libraries that are stored.
SourceMatchJudge = Callable[
    [EngineResult, Path, MatchedLibraries], source_match.SourceMatchOutcome
]


def _keep_review(
    scan_uuid: uuid.UUID,
    outcome: source_match.SourceMatchOutcome,
    result: EngineResult,
    folder: Path,
    review: ReviewItems,
    before: Callable[[], PortalFile | None],
    repository_sha256: str | None,
) -> KeptReview | None:
    """The files of a confirmed match's review, copied before the transaction
    that records them. What goes wrong with Portal's own file leaves a review that
    cannot be decided, and the scan as it is."""
    if outcome.review_count is None:
        return None
    with sync_session_scope() as session:
        scan = session.get(Scan, scan_uuid)
        project_id = scan.project_id if scan is not None else None
    if project_id is None:
        return None
    own_file = None
    if review.problem is None:
        try:
            own_file = before()
        except SoftTimeLimitExceeded:
            raise
        except Exception as exc:  # noqa: BLE001 - a review must not fail the scan
            log.warning("source_match_before_not_written", error=type(exc).__name__)
            review = ReviewItems(problem=REVIEW_UNREADABLE)
    return keep_review_inputs(
        project_id=project_id,
        output_dir=folder,
        result=result,
        review=review,
        before=own_file,
        repository_sha256=repository_sha256,
    )


def apply_bomlens_result(
    *,
    scan_uuid: uuid.UUID,
    output_dir: Path,
    source_dir: Path | None = None,
    artifact_dir: Path | None = None,
    container_image: bool = False,
    stage1_window: tuple[datetime, datetime] | None = None,
    stage1_names: LicenseEntryNames | None = None,
    judge_source_match: SourceMatchJudge | None = None,
    repository_sha256: str | None = None,
) -> AppliedBomLensResult:
    """Persist the BomLens run in ``output_dir`` as scan ``scan_uuid``.

    The caller must call this only after the engine container has exited, so
    nothing is still writing to ``output_dir`` (see
    ``integrations.bomlens.contract.read_output``).

    ``source_dir`` is the scanned project root, passed through to
    ``persist_sbom_components`` for its npm lockfile scope enrichment; ``None``
    for an input with no source tree. ``artifact_dir`` is where the verified
    bytes are kept for the scan's artifact rows; by default a sibling of
    ``output_dir`` (``<name>.verified``), outside the engine's folder.
    ``stage1_window`` is when the runner saw stage 1 run (source scans only).
    ``stage1_names`` are the license names stage 1 wrote. One that lists several
    licenses is stored in the place of the one license the engine kept of it.
    ``container_image`` is set by the container pipeline: the image's packages
    are stored without PURL qualifiers, the identity the in-process container
    path gives them (see :func:`sbom_for_persistence`). Findings still attach,
    because they are matched on the same qualifier-free form.
    ``judge_source_match`` is given for a scan that was to be matched. What it
    returns is stored in the transaction that saves the components; without it
    nothing about a source match is stored. ``repository_sha256`` says which
    repository was scanned (``services.source_match_files.repository_digest``).

    Raises a :class:`~integrations.bomlens.contract.BomLensError` subclass when
    the result cannot become a succeeded scan (see the module docstring for
    what has been written by then).
    """
    result = load_manifest(output_dir)
    log.info(
        "bomlens_result_loaded",
        stage="persist",
        contract_version=result.contract_version,
        engine_version=result.engine_version,
        image_digest=result.image_digest,
        run_status=result.run_status,
    )
    _record_engine_run(scan_uuid, result, stage1_window)

    if result.run_status in ("failed", "cancelled"):
        raise BomLensRunFailed(result.run_status, _first_failed_step(result))

    sbom_output = result.output(ROLE_SBOM_CYCLONEDX)
    if sbom_output is None:
        raise BomLensContractError("the BomLens run recorded no CycloneDX SBOM")
    keep_dir = artifact_dir or output_dir.with_name(f"{output_dir.name}.verified")
    sbom = read_output(output_dir, sbom_output)
    sbom_components = sbom.document.get("components")
    sbom_has_components = isinstance(sbom_components, list) and bool(sbom_components)

    # Read the vulnerability result before writing anything else, so a report
    # that does not match its digest fails the scan before half of it lands.
    problem = stages.vulnerability_failure(result)
    trivy: VerifiedOutput | None = None
    if problem is None:
        trivy_output = result.output(ROLE_VULNERABILITIES_TRIVY)
        if trivy_output is None:
            problem = "the run recorded no Trivy report"
        else:
            trivy = read_output(output_dir, trivy_output)
            problem = trivy_report_problem(trivy.document, sbom_has_components=sbom_has_components)
    license_scan = _read_license_scan(result, output_dir)

    persisted, left_out = sbom_for_persistence(sbom.document, container_image=container_image)
    persisted = restore_listed_names(persisted, stage1_names or {})
    declared, libraries = split_matched(persisted)
    matched = MatchedLibraries(libraries)
    names: list[Any] = []
    if judge_source_match is not None:
        names = declared_names(sbom.document)
        matched = read_matched(result, output_dir, libraries, declared, names, source_dir)
    match = None if judge_source_match is None else judge_source_match(result, output_dir, matched)
    kept_review = None
    if match is not None:
        kept_review = _keep_review(
            scan_uuid,
            match,
            result,
            output_dir,
            matched.review,
            partial(
                portal_before,
                stage1_names=stage1_names or {},
                declared=declared,
                names=names,
                matched=matched,
            ),
            repository_sha256,
        )
    detected_failed = False
    noted: dict[uuid.UUID, str | None] = {}
    with sync_session_scope() as session:
        persist_sbom_components(
            session,
            scan_uuid=scan_uuid,
            sbom=declared,
            source_dir=source_dir,
            engine_result=True,
        )
        if matched.libraries:
            noted = persist_matched_components(
                session, scan_uuid=scan_uuid, libraries=matched.libraries
            )
        if license_scan.detections:
            detected_failed = _persist_detected_licenses_or_skip(
                session,
                scan_uuid=scan_uuid,
                sbom=persisted,
                detections=list(license_scan.detections),
            )
        _record_result_completeness(
            session,
            scan_uuid=scan_uuid,
            result=result,
            sbom=persisted,
            license_scan=license_scan,
        )
        if match is not None:
            source_match.record_result(
                session, scan_id=scan_uuid, outcome=match, result=result, kept=kept_review
            )
        session.commit()
    if detected_failed:
        record_stage_outcome(scan_uuid, "detected_licenses")
    sbom_path = _keep_artifact(scan_uuid, keep_dir, "sbom_cyclonedx", sbom)
    if license_scan.verified is not None and license_scan.verified.sensitive:
        # The scan is complete without the file; its detections are stored.
        log.warning("bomlens_sensitive_output_not_kept", role=clip(license_scan.verified.role))
    elif license_scan.verified is not None:
        _keep_artifact(scan_uuid, keep_dir, "scancode_result", license_scan.verified)
    detections_persisted = 0 if detected_failed else len(license_scan.detections)
    log.info(
        "bomlens_components_persisted",
        stage="persist",
        left_out=left_out,
        detections=detections_persisted,
    )
    declared_but_empty = records.declared_but_empty(result, sbom.document)

    if problem is not None or trivy is None:
        log.error("bomlens_vulnerability_scan_failed", stage="persist", problem=problem)
        raise BomLensVulnerabilityScanFailed(problem or "the run recorded no Trivy report")

    trivy_report = go_stdlib.portal_trivy_report(trivy.document, sbom.document)
    trivy_path = _keep_artifact(scan_uuid, keep_dir, "trivy_sbom_report", trivy)

    def save_findings() -> int:
        with sync_session_scope() as session:
            inserted = persist_trivy_findings(
                session, scan_uuid=scan_uuid, trivy_report=trivy_report
            )
            os_meta = extract_os_metadata(trivy_report)
            if os_meta is not None:
                scan = session.get(Scan, scan_uuid)
                if scan is not None:
                    merged = dict(scan.scan_metadata or {})
                    merged["os"] = os_meta
                    scan.scan_metadata = merged
            session.commit()
        return inserted

    # A cut-over pair whose judgment lock is busy refuses the save; it runs
    # again from the start (stage 2b, plan 4.4).
    inserted = run_save_step(scan_uuid, save_findings)
    log.info("bomlens_findings_persisted", stage="persist", findings_persisted=inserted)

    if kept_review is not None and kept_review.review.problem is None:
        # They import this module.
        from tasks.source_match_apply import Chosen, apply_decisions

        def stored_as(chosen: Chosen) -> dict[str, Any]:
            document, _ = sbom_for_persistence(chosen.sbom, container_image=container_image)
            return restore_listed_names(document, stage1_names or {})

        replaced = 0

        def swap(session: Session, chosen: Chosen) -> None:
            """Put the scan with the decisions in the place of the one just stored."""
            forget_matched_components(session, scan_uuid=scan_uuid, noted=noted)
            persist_matched_components(
                session,
                scan_uuid=scan_uuid,
                libraries=chosen.applied.matched,
                reviewed=chosen.applied.changes.reviewed,
            )
            _record_scope(session, scan_uuid, stored_as(chosen))
            gone = _addresses(sbom.document) - _addresses(chosen.sbom)
            nonlocal replaced
            # By the package URL it was asked about, which the scan has. Without the
            # type it is not put together again from the name.
            new = [{k: v for k, v in x.items() if k != "Type"} for x in chosen.trivy]
            replaced = persist_trivy_findings(
                session,
                scan_uuid=scan_uuid,
                trivy_report=_with_results(_report_without(trivy_report, gone), new),
            )
            _replace_artifact(
                session,
                scan_uuid,
                "sbom_cyclonedx",
                sbom_path,
                chosen.data or _as_json(chosen.sbom),
            )
            _replace_artifact(
                session,
                scan_uuid,
                "trivy_sbom_report",
                trivy_path,
                _as_json(_with_results(_report_without(trivy.document, gone), chosen.trivy)),
            )

        chosen = apply_decisions(scan_uuid, swap)
        if chosen is None:
            # A transaction that failed can have left its files.
            _restore(sbom_path, sbom)
            _restore(trivy_path, trivy)
        else:
            persisted = stored_as(chosen)
            inserted = replaced
    return AppliedBomLensResult(
        result=result,
        sbom_path=sbom_path,
        sbom=persisted,
        components_left_out=left_out,
        findings_persisted=inserted,
        detections_persisted=detections_persisted,
        declared_but_empty=declared_but_empty,
    )


def _as_json(document: dict[str, Any]) -> bytes:
    return json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode()


def _address(purl: Any) -> str | None:
    return purl_without_qualifiers(purl.strip()) if isinstance(purl, str) and purl else None


def _addresses(sbom: dict[str, Any]) -> set[str]:
    return {
        address
        for component in sbom_component_walk.iter_components(sbom.get("components"))
        if (address := _address(component.get("purl"))) is not None
    }


def _report_without(report: dict[str, Any], gone: set[str]) -> dict[str, Any]:
    """The Trivy report as if the packages ``gone`` had not been in the SBOM."""

    def stays(entry: Any) -> bool:
        found = entry if isinstance(entry, dict) else {}
        # A finding names its package under one key, the package itself under another.
        identifier = found.get("PkgIdentifier") or found.get("Identifier")
        purl = identifier.get("PURL") if isinstance(identifier, dict) else None
        return _address(purl) not in gone

    def without(block: Any) -> Any:
        if not isinstance(block, dict):
            return block
        return {
            key: [entry for entry in value if stays(entry)]
            if key in ("Packages", "Vulnerabilities") and isinstance(value, list)
            else value
            for key, value in block.items()
        }

    results = report.get("Results")
    if not gone or not isinstance(results, list):
        return report
    return {**report, "Results": [without(block) for block in results]}


def _with_results(report: dict[str, Any], results: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """The Trivy report with what it says of packages the engine did not ask about."""
    if not results:
        return report
    return {**report, "Results": [*(report.get("Results") or ()), *results]}


def _replace_artifact(
    session: Session, scan_uuid: uuid.UUID, kind: str, path: Path, data: bytes
) -> None:
    """Give the kept file and its row the new content. The caller commits last."""
    session.execute(
        update(ScanArtifact)
        .where(ScanArtifact.scan_id == scan_uuid, ScanArtifact.kind == kind)
        .values(byte_size=len(data), sha256=hashlib.sha256(data).hexdigest())
        .execution_options(synchronize_session=False)
    )
    path.write_bytes(data)


def _restore(path: Path, verified: VerifiedOutput) -> None:
    if path.read_bytes() != verified.data:
        path.write_bytes(verified.data)


def bomlens_component_outcome(
    applied: AppliedBomLensResult, *, manifest_inventory: dict[str, Any] | None
) -> str:
    """``component_outcome`` for an applied run, for the executor's finalize step.

    Counts components the way the in-process ``_record_component_outcome``
    does (nested ones included) and lets the engine's ``no_components``
    finding decide an empty result
    (:func:`integrations.bomlens.records.component_outcome`).
    """
    count = sum(1 for _ in sbom_component_walk.iter_components(applied.sbom.get("components")))
    return records.component_outcome(
        component_count=count,
        manifest_inventory=manifest_inventory,
        engine_declared_but_empty=applied.declared_but_empty,
    )


__all__ = [
    "ENGINE_METADATA_KEY",
    "OS_CONTEXT_BOM_REF",
    "AppliedBomLensResult",
    "apply_bomlens_result",
    "bomlens_component_outcome",
    "engine_record",
    "engine_record_without_result",
    "sbom_for_persistence",
    "trivy_report_problem",
]
