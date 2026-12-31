# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The source-scan stages after fetch when ``SCAN_ENGINE=bomlens`` (preview).

``tasks.scan_source._run_pipeline`` fetches the source, detects the language
and records the input manifests as for any scan, then hands over here. BomLens
replaces build-prep, cdxgen, the CocoaPods fill-in, the scope filter, scancode
and Trivy as one unit (``integrations.bomlens.engine``); BomLens Portal keeps what it
governs: persisting through its own write paths (``tasks.bomlens_result``),
signing and attestation, the approval queue, source preservation, the
component outcome and the reachability follow-up.

Progress, in the order the in-process pipeline shows it: ``prep`` (the
execution plan), ``cdxgen`` (stage 1), ``scancode`` (stage 2, which also runs
the vulnerability match), ``sign`` without moving the percent, ``approvals``,
``finalize``.

Not done here yet: reusing the SBOM of an earlier scan with the same
dependency fingerprint. The fingerprint does not yet include the BomLens image
and contract version (plan unit T2-4), so a BomLens scan neither reuses an
earlier SBOM nor records a fingerprint a later scan could reuse.
"""

from __future__ import annotations

import shutil
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final

import structlog

from core.config import (
    cdxgen_fetch_license,
    scan_engine_backend,
    scan_scope_filter_enabled,
    scan_scope_filter_non_deployable_enabled,
    scancode_enabled,
)
from core.db import sync_session_scope
from integrations.bomlens import engine as bomlens_engine
from integrations.bomlens.source_match import MatchTarget
from models import Project, Scan
from services import engine_login, scan_outcome
from services.source_match_files import repository_digest
from services.source_match_plan import MatchLeftOut
from tasks import scan_source as pipeline
from tasks import source_match_run
from tasks._progress import make_line_callback, publish_log
from tasks._scan_pipeline import is_cancelled, set_stage
from tasks.bomlens_engine_reaper import remove_env_files
from tasks.bomlens_result import (
    ENGINE_METADATA_KEY,
    SourceMatchJudge,
    apply_bomlens_result,
    bomlens_component_outcome,
    engine_record_without_result,
)

log = structlog.get_logger("tasks.scan_source_bomlens")

#: Where the run's execution record is kept in ``scan_metadata``.
ENGINE_RUN_METADATA_KEY: Final = "scan_engine_run"


def _project_identity(scan_uuid: uuid.UUID, project_id: uuid.UUID) -> tuple[str, str]:
    """``PROJECT_NAME`` and ``PROJECT_VERSION`` for BomLens (it names the SBOM after them)."""
    with sync_session_scope() as session:
        project = session.get(Project, project_id)
        scan = session.get(Scan, scan_uuid)
        name = project.name if project is not None else "project"
        version = (scan.ref if scan is not None else None) or scan_uuid.hex[:12]
    return name, version


def _record_engine_run(scan_uuid: uuid.UUID, record: bomlens_engine.RunRecord) -> None:
    """Keep what the runner did (plan status, stage 1 exit, restore) on the scan.

    Its own transaction and best-effort: it runs in a ``finally`` and must not
    replace the error that ended the run.
    """
    try:
        with sync_session_scope() as session:
            scan = session.get(Scan, scan_uuid)
            if scan is None:
                return
            metadata: dict[str, Any] = dict(scan.scan_metadata or {})
            metadata[ENGINE_RUN_METADATA_KEY] = record.metadata or {}
            # Which engine and image ran, even when no result is read:
            # the manifest's own record replaces this one when there is.
            metadata[ENGINE_METADATA_KEY] = engine_record_without_result(
                record.image_ref, record.image_digest
            )
            scan.scan_metadata = metadata
            session.commit()
    except Exception:  # noqa: BLE001 - a record of the run must not fail it
        log.warning("bomlens_run_record_failed", exc_info=True)


#: What the scan log says, by ``engine_login.WITHHELD_REASONS``.
WITHHELD_LOG_LINES: Final[dict[str, str]] = {
    engine_login.UPLOADED_SOURCE: "the source was uploaded, so where it comes from is not known",
    engine_login.CHANGE_REQUEST: (
        "the scan is of a pull or merge request that was not confirmed to come from "
        "the registered repository"
    ),
    engine_login.REF_NOT_FOUND: (
        "the ref was not found, and the default branch was scanned in its place"
    ),
    engine_login.REF_UNKNOWN: "the ref is not a branch or a tag of the registered repository",
}


def _withhold_login(scan_uuid: uuid.UUID, source: Path) -> str | None:
    """Decide from the stored scan whether it may have the registry login.

    The engine asks right before it would copy the files. A scan that goes
    without them says so before its build starts, and not on a best-effort
    basis: a note that cannot be written fails the scan, because without it the
    result would look like one that had everything.
    """
    with sync_session_scope() as session:
        scan = session.get(Scan, scan_uuid)
        if scan is None:
            raise bomlens_engine.BomLensEngineError("the scan is gone")
        reason = engine_login.withheld_reason(scan)
    if reason is None:
        return None
    # Between the two sessions: the search can take a while.
    if engine_login.may_need_login(source):
        with sync_session_scope() as session:
            scan = session.get(Scan, scan_uuid)
            if scan is None:
                raise bomlens_engine.BomLensEngineError("the scan is gone")
            scan.scan_metadata = scan_outcome.add_stage_outcome(
                scan.scan_metadata,
                stage="prep",
                reason=scan_outcome.LOGIN_WITHHELD_REASON,
                cause=reason,
            )
            session.commit()
    log.warning("bomlens_registry_files_withheld", reason=reason)
    publish_log(
        scan_uuid,
        stage="prep",
        stream="stderr",
        line=(
            f"Package registry login not passed to this scan: {WITHHELD_LOG_LINES[reason]}. "
            "Dependencies that only a private Maven repository has may be missing."
        ),
    )
    return reason


def _require_running(scan_uuid: uuid.UUID) -> None:
    """Stop when the scan is no longer ``running`` (it was cancelled).

    worker-engine runs without Celery's remote control (security review on
    #522, N-L1), so a revoke does not reach this task. The engine-container
    reaper removes the containers of a cancelled scan; this check makes the
    task itself stop at the next stage instead of persisting over the
    cancellation.
    """
    with sync_session_scope() as session:
        scan = session.get(Scan, scan_uuid)
        status = scan.status if scan is not None else None
    if status != "running":
        raise bomlens_engine.EngineScanCancelled(f"scan is {status}")


def _advance(scan_uuid: uuid.UUID, stage: str) -> None:
    _require_running(scan_uuid)
    pipeline._set_stage(scan_uuid, stage)


def _record_component_outcome(scan_uuid: uuid.UUID, outcome: str) -> None:
    """Stamp ``scan_metadata['component_outcome']``; best-effort, like the in-process one."""
    log.info("scan_component_outcome", outcome=outcome)
    try:
        with sync_session_scope() as session:
            scan = session.get(Scan, scan_uuid)
            if scan is not None:
                merged = dict(scan.scan_metadata or {})
                merged[scan_outcome.METADATA_KEY] = outcome
                scan.scan_metadata = merged
                session.commit()
    except Exception:  # noqa: BLE001 - a scan must not die describing itself
        log.warning("scan_component_outcome_persist_failed", exc_info=True)


def run_bomlens_pipeline(
    *,
    scan_uuid: uuid.UUID,
    project_id: uuid.UUID,
    workspace: Path,
    source_dir: Path,
    project_root: Path,
    manifest_inventory: dict[str, Any] | None,
    match_target: MatchTarget | None = None,
    match_withdrawn: Callable[[], str | None] = lambda: None,
    match_left_out: MatchLeftOut | None = None,
    git_url: str | None = None,
) -> None:
    """Run the BomLens engine on ``project_root`` and finish the scan.

    ``match_target`` is the match service the scan was started with, and
    ``match_withdrawn`` whether it may still be asked (``tasks.source_match_run``).
    Without a target no source match happens, and nothing about one is stored but
    ``match_left_out``: the match is off and evidence of an earlier one is left.
    ``git_url`` is the project's repository address when the scan started.

    Raises a :class:`~integrations.bomlens.contract.BomLensError` when the
    engine cannot be run or its result cannot become a succeeded scan; the
    task body records that as a terminal failure.
    """
    # On Kubernetes the worker reaches the API with its service account token,
    # which the backend checks when it is built; there is no docker CLI.
    if scan_engine_backend() == "docker" and shutil.which("docker") is None:
        raise bomlens_engine.BomLensEngineError(
            "the BomLens engine needs the docker CLI and a Docker endpoint on the worker"
        )
    name, version = _project_identity(scan_uuid, project_id)
    log.info("bomlens_engine_start", stage="prep", deep_license=scancode_enabled())
    match = (
        None
        if match_target is None
        else source_match_run.prepare(scan_uuid, project_id, match_target, match_withdrawn)
    )
    judge_match: SourceMatchJudge | None = None
    if match is not None:
        judge_match = source_match_run.judge(match, project_id)
    elif match_left_out is not None:
        judge_match = source_match_run.left_out(match_left_out)
    reached: set[str] = set()

    def on_stage(stage: str) -> None:
        # A scan that starts over without its match does not move back.
        if stage in reached:
            _require_running(scan_uuid)
            return
        reached.add(stage)
        _advance(scan_uuid, stage)

    remove_env_files()
    try:
        run = bomlens_engine.run_source(
            scan_uuid=scan_uuid,
            scan_dir=workspace,
            source=project_root,
            project=name,
            version=version,
            fetch_license=cdxgen_fetch_license(),
            deep_license=scancode_enabled(),
            include_non_shipped=not (
                scan_scope_filter_enabled() and scan_scope_filter_non_deployable_enabled()
            ),
            withhold_login=lambda: _withhold_login(scan_uuid, project_root),
            on_stage=on_stage,
            line_sink=lambda stage: make_line_callback(scan_uuid, stage=stage),
            is_cancelled=lambda: is_cancelled(scan_uuid),
            on_finish=lambda record: _record_engine_run(scan_uuid, record),
            match=match,
        )
    except bomlens_engine.EngineWroteNoResult:
        # A run that left no result says why (its exit and last output lines);
        # checked after the cancellation, so a cancelled scan stays cancelled.
        _require_running(scan_uuid)
        raise
    _require_running(scan_uuid)
    # Every engine container has exited (the runner guarantees it), so nothing
    # writes to the output folder while the adapter reads it. The verified
    # copies go to a folder only the worker writes: outside every folder an
    # engine container mounted, created after the containers are gone.
    applied = apply_bomlens_result(
        scan_uuid=scan_uuid,
        output_dir=run.output_dir,
        source_dir=project_root,
        artifact_dir=run.verified_dir,
        stage1_window=run.stage1_window,
        stage1_names=run.stage1_names,
        judge_source_match=judge_match,
        repository_sha256=repository_digest(git_url),
    )
    if match is not None:
        source_match_run.tell(scan_uuid, match)

    # Signing follows generation, as in the in-process pipeline; its percent
    # (30) is below stage 2's, so the row keeps the percent it has.
    set_stage(scan_uuid, "sign", None)
    if pipeline._sign_sbom(scan_uuid=scan_uuid, sbom_path=applied.sbom_path, workspace=workspace):
        pipeline._attest_sbom(
            scan_uuid=scan_uuid,
            project_id=project_id,
            sbom_path=applied.sbom_path,
            workspace=workspace,
        )

    pipeline._set_stage(scan_uuid, "approvals")
    pipeline._auto_create_conditional_approvals(scan_uuid=scan_uuid, project_id=project_id)

    pipeline._preserve_source_tree(
        scan_uuid=scan_uuid,
        project_id=project_id,
        source_dir=source_dir,
        scancode_json_path=None,
        sbom_path=applied.sbom_path,
    )
    pipeline._preserve_signing_files(scan_uuid=scan_uuid, project_id=project_id)
    # The engine's own "declared dependencies but resolved none" finding
    # decides an empty result here, which the in-process count alone cannot.
    _record_component_outcome(
        scan_uuid,
        bomlens_component_outcome(applied, manifest_inventory=manifest_inventory),
    )
    _require_running(scan_uuid)
    pipeline._set_stage(scan_uuid, "finalize")
    pipeline._mark_succeeded(scan_uuid)
    pipeline._dispatch_reachability(scan_uuid)


__all__ = ["ENGINE_RUN_METADATA_KEY", "run_bomlens_pipeline"]
