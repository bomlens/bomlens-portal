# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
The document Trivy reads, prepared once for every path that calls it.

Three stages hand Trivy an SBOM file — the source scan (the cdxgen output),
the SBOM ingest (the upload), and the rematch beat (the preserved SBOM). All
three need the same preparation, and needing it in only some of them would be
worse than needing it in none: a project whose findings appeared on the first
scan and vanished on the weekly rematch has been told something false twice.

Preparation means three things:

* :mod:`services.os_context` adds the ``operating-system`` component that
  distro packages need in order to match at all.
* :mod:`services.trivy_component_types` renames the CycloneDX component types
  Trivy cannot read, so a firmware or device SBOM is matched at all, and gives the
  libraries of a source match the name of their package.
* :mod:`services.trivy_component_tree` lists nested components at the top
  level and removes what would hide or fail a match there.

SPDX, JSON and Tag-Value, gets the names and the removals from
:mod:`services.trivy_spdx`.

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
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

import structlog

from core.db import sync_session_scope
from integrations._line_streamer import LineCallback
from models import Scan
from services import (
    os_context,
    os_names,
    scan_outcome,
    trivy_component_tree,
    trivy_component_types,
    trivy_spdx,
)
from services.os_context import OsContext
from services.sbom_conformance import (
    FORMAT_CYCLONEDX,
    FORMAT_SPDX_JSON,
    FORMAT_SPDX_TV,
    detect_format,
)

log = structlog.get_logger("tasks.trivy_input")

#: Past this size the OS component is not inferred: a missed opportunity at
#: worst. Component types and nesting are still edited, because without that
#: Trivy fails the whole scan or silently leaves components out.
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
    on_left_out: Callable[[dict[str, int]], None] | None = None,
) -> Path:
    """Return the path Trivy should scan: the original, or a prepared copy.

    ``workspace`` must be a directory the caller owns and removes; the copy is
    written under ``{workspace}/os-context/`` with the original file name, so
    Trivy's content-based format detection sees exactly what it would have.

    ``on_left_out`` is told, by kind, how many distro packages the returned
    document leaves out of matching, an empty mapping when none. It is not
    called when preparation failed.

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
        if on_left_out is not None:
            on_left_out({})
        return sbom_path
    document, context, retyped, renamed_names, moved, left_out = prepared

    try:
        target_dir = workspace / _ENRICHED_DIRNAME
        target_dir.mkdir(parents=True, exist_ok=True)
        target = target_dir / sbom_path.name
        # Written as it is serialised: a large document is not held a second
        # time as one string and a third time as bytes.
        if isinstance(document, bytes):
            target.write_bytes(document)
        else:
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
    if renamed_names:
        log.info(
            "trivy_input_distro_names_replaced",
            scan_id=str(scan_uuid) if scan_uuid else None,
            count=renamed_names,
        )
        _say(
            f"[trivy-input] renamed {renamed_names} distribution name(s) to the ones "
            "Trivy knows, in its copy only",
            line_callback,
        )
    if moved:
        log.info(
            "trivy_input_components_flattened",
            scan_id=str(scan_uuid) if scan_uuid else None,
            count=moved,
        )
        _say(
            f"[trivy-input] listed {moved} nested component(s) at the top level, "
            "in its copy only",
            line_callback,
        )
    if left_out:
        log.warning(
            "trivy_input_packages_left_out",
            scan_id=str(scan_uuid) if scan_uuid else None,
            **left_out,
        )
        counts = ", ".join(f"{kind} {count}" for kind, count in sorted(left_out.items()))
        _say(
            f"[trivy-input] not matched: distribution packages ({counts}) with no "
            "operating system they can be matched under. One is matched per "
            "SBOM, and Red Hat and CentOS releases 6 to 9 only; upload one "
            "SBOM per image to match them all",
            line_callback,
        )
    if on_left_out is not None:
        on_left_out(dict(left_out))
    return target


def _prepare(
    sbom_path: Path,
) -> tuple[dict[str, Any] | bytes, OsContext | None, int, int, int, Counter[str]] | None:
    """The changed document and what changed, or None to scan the original.

    A JSON document comes back parsed, a Tag-Value one as its bytes.
    """
    oversized = sbom_path.stat().st_size > _MAX_ENRICH_BYTES
    if oversized:
        log.info("trivy_input_too_large_to_enrich", size=sbom_path.stat().st_size)
    raw = sbom_path.read_bytes()
    fmt, document = detect_format(raw)
    if fmt == FORMAT_SPDX_TV:
        edited = trivy_spdx.prepare_tag_value(raw)
        if edited is None:
            return None
        text, names, dropped = edited
        return text, None, 0, names, 0, dropped
    if document is None:
        return None
    cyclonedx = fmt == FORMAT_CYCLONEDX
    retyped = moved = renamed = names = hidden = libraries = 0
    left_out: Counter[str] = Counter()
    if cyclonedx:
        # Types first: the engine's scan target is recognised by its position,
        # which flattening changes.
        retyped = trivy_component_types.replace_unreadable_types(document)
        libraries = trivy_component_types.name_matched_libraries(document)
        # Before anything compares distributions, so two names of one are one.
        names = os_names.rename_distro_names(document)
        moved, left_out = trivy_component_tree.flatten_components(
            document, can_add_os=not oversized
        )
        renamed = trivy_component_tree.rename_duplicate_refs(document)
        # Before the OS is inferred, so the packages can still name one.
        hidden = trivy_component_tree.hide_unreadable_os(document)
    elif fmt == FORMAT_SPDX_JSON:
        names = trivy_spdx.rename_distro_names(document)
        hidden = trivy_spdx.hide_unreadable_os(document)
    context = None if oversized else os_context.add_os_context(fmt, document)
    if cyclonedx:
        left_out += trivy_component_tree.drop_unmatchable_os_packages(document)
    elif fmt == FORMAT_SPDX_JSON:
        left_out += trivy_spdx.drop_unmatchable_os_packages(document)
    edited_any = retyped or libraries or names or moved or renamed or hidden or left_out
    if context is None and not edited_any:
        return None
    return document, context, retyped, names, moved, left_out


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


def record_left_out(scan: Any, left_out: dict[str, int]) -> None:
    """Keep on the scan what matching left out (``services.scan_outcome``)."""
    scan.scan_metadata = scan_outcome.set_matching_gap(scan.scan_metadata, left_out)


def save_left_out(scan_uuid: uuid.UUID, left_out: dict[str, int]) -> None:
    """:func:`record_left_out` in its own committed session, for a running scan."""
    with sync_session_scope() as session:
        scan = session.get(Scan, scan_uuid)
        if scan is not None:
            record_left_out(scan, left_out)
            session.commit()


__all__ = ["prepare_trivy_sbom", "record_left_out", "save_left_out"]
