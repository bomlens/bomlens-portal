# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
The document Trivy reads, prepared once for every path that calls it.

Three stages hand Trivy an SBOM file — the source scan (the cdxgen output),
the SBOM ingest (the upload), and the rematch beat (the preserved SBOM). All
three need the same preparation, and needing it in only some of them would be
worse than needing it in none: a project whose findings appeared on the first
scan and vanished on the weekly rematch has been told something false twice.

Preparation means two things:

* :mod:`services.os_context` adds the ``operating-system`` component that
  distro packages need in order to match at all.
* :mod:`services.trivy_component_types` renames the CycloneDX component types
  Trivy cannot read, so a firmware or device SBOM is matched at all.

The seam is here rather than inside ``integrations.trivy`` because the
adapter's job is to run a binary on a file, not to decide what that file
should say; and because the prepared copy has to land in a workspace the
calling stage already owns and cleans up.

The original file is never modified. When there is something to change, the
prepared document is written to a new path under the caller's workspace and
that path is returned; otherwise the original path comes back unchanged.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

import structlog

from integrations._line_streamer import LineCallback
from services import os_context, trivy_component_types
from services.os_context import OsContext
from services.sbom_conformance import FORMAT_CYCLONEDX, detect_format

log = structlog.get_logger("tasks.trivy_input")

#: Past this size the OS component is not inferred: a missed opportunity at
#: worst. Component types are still renamed, because without that Trivy fails
#: the whole scan or silently leaves components out.
_MAX_ENRICH_BYTES = 64 * 1024 * 1024

#: Subdirectory of the caller's workspace holding the enriched copy. Named so
#: that an operator looking at a scan workspace can see the copy is ours.
_ENRICHED_DIRNAME = "os-context"


def prepare_trivy_sbom(
    sbom_path: Path,
    *,
    workspace: Path,
    scan_uuid: uuid.UUID | None = None,
    line_callback: LineCallback | None = None,
) -> Path:
    """Return the path Trivy should scan: the original, or a prepared copy.

    ``workspace`` must be a directory the caller owns and removes; the copy is
    written under ``{workspace}/os-context/`` with the original file name, so
    Trivy's content-based format detection sees exactly what it would have.

    Never raises. Every failure mode (unreadable file, unparseable document,
    undecidable distro, a write that fails) falls back to the original path,
    which is what would have been scanned anyway.
    """
    try:
        prepared = _prepare(sbom_path)
    except OSError as exc:
        log.warning(
            "trivy_input_read_failed",
            scan_id=str(scan_uuid) if scan_uuid else None,
            error=str(exc)[:300],
        )
        return sbom_path
    except Exception:  # noqa: BLE001 - Trivy still gets the original
        log.warning("trivy_input_prepare_failed", exc_info=True)
        return sbom_path

    if prepared is None:
        return sbom_path
    document, context, retyped = prepared

    try:
        target_dir = workspace / _ENRICHED_DIRNAME
        target_dir.mkdir(parents=True, exist_ok=True)
        target = target_dir / sbom_path.name
        # Written as it is serialised: a large document is not held a second
        # time as one string and a third time as bytes.
        with target.open("w", encoding="utf-8") as handle:
            json.dump(document, handle, ensure_ascii=False)
    except (OSError, ValueError, RecursionError) as exc:
        log.warning(
            "trivy_input_write_failed",
            scan_id=str(scan_uuid) if scan_uuid else None,
            error=str(exc)[:300],
        )
        return sbom_path

    if context is not None:
        _announce(context, scan_uuid=scan_uuid, line_callback=line_callback)
    if retyped:
        log.info(
            "trivy_input_types_replaced",
            scan_id=str(scan_uuid) if scan_uuid else None,
            count=retyped,
        )
        _say(
            f"[trivy-input] renamed {retyped} component type(s) Trivy cannot "
            "read, in its copy only",
            line_callback,
        )
    return target


def _prepare(sbom_path: Path) -> tuple[dict[str, Any], OsContext | None, int] | None:
    """The changed document and what changed, or None to scan the original."""
    oversized = sbom_path.stat().st_size > _MAX_ENRICH_BYTES
    if oversized:
        log.info("trivy_input_too_large_to_enrich", size=sbom_path.stat().st_size)
    fmt, document = detect_format(sbom_path.read_bytes())
    if document is None:
        return None
    context = None if oversized else os_context.add_os_context(fmt, document)
    retyped = (
        trivy_component_types.replace_unreadable_types(document)
        if fmt == FORMAT_CYCLONEDX
        else 0
    )
    if context is None and not retyped:
        return None
    return document, context, retyped


def _announce(
    context: OsContext,
    *,
    scan_uuid: uuid.UUID | None,
    line_callback: LineCallback | None,
) -> None:
    """Say what was added, in the worker log and on the scan log.

    A user reading findings against packages their SBOM did not label with an
    operating system deserves to see where that label came from. The scan log
    is where they will look, so the line goes there too when the caller has
    one.
    """
    message = (
        f"[os-context] synthesized operating-system component "
        f"{context.name} {context.version} "
        f"({context.votes}/{context.total} distro packages) for CVE matching"
    )
    log.info(
        "trivy_input_os_synthesized",
        scan_id=str(scan_uuid) if scan_uuid else None,
        os_name=context.name,
        os_version=context.version,
        votes=context.votes,
        total=context.total,
    )
    _say(message, line_callback)


def _say(message: str, line_callback: LineCallback | None) -> None:
    if line_callback is not None:
        try:
            line_callback("stdout", message)
        except Exception:  # noqa: BLE001 — a log line must not fail a scan
            log.warning("trivy_input_announce_failed", exc_info=True)


__all__ = ["prepare_trivy_sbom"]
