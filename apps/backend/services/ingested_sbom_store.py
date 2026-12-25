# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Where the original of an uploaded SBOM is kept.

``services.sbom_ingest_service`` writes the bytes a user uploaded to
``{workspace_root()}/sbom-ingest/{project_id}/{scan_id}.cdx.json`` (the suffix
is the same for SPDX, readers go by the content). The ingest task reads them
for the first match and ``tasks.vulnerability_rematch`` for every later one.

An original is kept as long as its scan row. ``tasks.scan_retention`` decides
when a row goes and ``tasks.scan_source_cleaner`` removes the file after it, so
the disk use is bounded by the scan retention settings. The directory is inside
the workspace, so a backup covers it.
"""

from __future__ import annotations

import os
import stat
import uuid
from pathlib import Path

from core.config import workspace_root

_SUFFIX = ".cdx.json"

#: The rematch reads at most this much, the cap of the preserved-SBOM extract.
#: The upload endpoint accepts far less (``SBOM_INGEST_MAX_BYTES``).
_COPY_MAX_BYTES = 128 * 1024 * 1024
_CHUNK_SIZE = 1024 * 1024


class IngestedSbomUnreadable(Exception):
    """The stored original is there but is not something to read."""


def ingested_sboms_root() -> Path:
    return Path(workspace_root()) / "sbom-ingest"


def sbom_ingest_dir_for_project(project_id: uuid.UUID) -> Path:
    """Directory holding a project's durably-stored ingested SBOMs.

    Lives under ``workspace_root()`` but OUTSIDE any per-scan workspace
    (``{workspace_root()}/{scan_id}``), which the Celery task rmtrees on
    completion.
    """
    return ingested_sboms_root() / str(project_id)


def sbom_ingest_path(project_id: uuid.UUID, scan_id: uuid.UUID) -> Path:
    """Resolve the on-disk path for one ingested SBOM (keyed by scan id)."""
    return sbom_ingest_dir_for_project(project_id) / f"{scan_id}{_SUFFIX}"


def scan_id_of(path: Path) -> uuid.UUID | None:
    """The scan a file in a project's directory belongs to, or None when the
    portal did not name it."""
    if not path.name.endswith(_SUFFIX):
        return None
    try:
        return uuid.UUID(path.name[: -len(_SUFFIX)])
    except ValueError:
        return None


def copy_ingested_sbom(*, scan_id: uuid.UUID, project_id: uuid.UUID, dest_dir: Path) -> Path:
    """Copy the original into ``dest_dir`` under its own name.

    The path comes from the two ids, not from ``scan_metadata``. A link is not
    followed and only a regular file is read: other scans' builds write to the
    same workspace.

    Raises ``FileNotFoundError`` when there is no original, and
    :class:`IngestedSbomUnreadable` for a link, another kind of file, or more
    than the cap.
    """
    source = sbom_ingest_path(project_id, scan_id)
    dest = dest_dir / source.name
    try:
        # O_NONBLOCK: opening a FIFO nobody writes to would wait forever.
        fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise IngestedSbomUnreadable(type(exc).__name__) from exc
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise IngestedSbomUnreadable("not a regular file")
    with os.fdopen(fd, "rb") as original:
        copied = 0
        with dest.open("wb") as out:
            while chunk := original.read(_CHUNK_SIZE):
                copied += len(chunk)
                if copied > _COPY_MAX_BYTES:
                    raise IngestedSbomUnreadable("over the size cap")
                out.write(chunk)
    return dest


__all__ = [
    "IngestedSbomUnreadable",
    "copy_ingested_sbom",
    "ingested_sboms_root",
    "sbom_ingest_dir_for_project",
    "sbom_ingest_path",
    "scan_id_of",
]
