# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Signed SBOM preservation.

The scan workspace is emptied when a scan ends, and with it the SBOM that was
signed, its signature and its attestation. The download endpoints
(``services.sbom_signature``) serve exactly those bytes: the SBOM export is
generated from the database and carries no signature. So a succeeded scan's
signing files are copied to
``{workspace_root()}/sbom-signatures/{project_id}/{scan_id}/`` first.

Retention follows the preserved source: one set per project, the scan the
download endpoints serve. ``tasks.scan_source_cleaner`` removes the rest,
including the sets of deleted scans and projects. The directory is inside the
workspace, so a backup covers it.
"""

from __future__ import annotations

import hashlib
import shutil
import uuid
from collections.abc import Mapping
from pathlib import Path

from core.config import sbom_download_max_bytes, workspace_root
from services.sbom_signature import (
    KIND_ATTEST_CERT,
    KIND_ATTESTATION,
    KIND_CERTIFICATE,
    KIND_PUBLIC_KEY,
    KIND_SBOM,
    KIND_SIGNATURE,
)

SIGNATURES_DIRNAME = "sbom-signatures"

#: File name per ``ScanArtifact.kind`` inside a scan's directory.
SIGNING_FILE_NAMES: dict[str, str] = {
    KIND_SBOM: "sbom.cdx.json",
    KIND_SIGNATURE: "sbom.cdx.json.sig",
    KIND_CERTIFICATE: "sbom.cdx.json.cert.pem",
    KIND_ATTESTATION: "sbom.intoto.jsonl",
    KIND_ATTEST_CERT: "sbom.attest.cert.pem",
    KIND_PUBLIC_KEY: "cosign.pub",
}


class SignaturePreservationError(Exception):
    """The signing files could not be kept. The scan itself is unaffected."""


def signatures_root() -> Path:
    return Path(workspace_root()) / SIGNATURES_DIRNAME


def signature_dir(project_id: uuid.UUID, scan_id: uuid.UUID) -> Path:
    """Directory holding one scan's signing files."""
    return signatures_root() / str(project_id) / str(scan_id)


def preserve_signing_files(
    *,
    project_id: uuid.UUID,
    scan_id: uuid.UUID,
    files: Mapping[str, Path],
    sbom_sha256: str | None,
    public_key: bytes | None,
) -> dict[str, Path]:
    """Copy *files* (by artifact kind) and return where each one now is.

    The set is written next to its final name and renamed into place, so a
    reader sees a whole set or none. A re-run of the same scan replaces it.

    Raises:
        SignaturePreservationError: the SBOM no longer has the digest that was
            signed, or the set is larger than the download endpoints serve.
        OSError: a file could not be read or written.
    """
    if hashlib.sha256(files[KIND_SBOM].read_bytes()).hexdigest() != sbom_sha256:
        raise SignaturePreservationError("the SBOM changed after it was signed")
    total = sum(path.stat().st_size for path in files.values()) + len(public_key or b"")
    if total > sbom_download_max_bytes():
        raise SignaturePreservationError(
            f"the signing files are {total} bytes, over the download limit"
        )

    dest = signature_dir(project_id, scan_id)
    staging = dest.with_name(f"{dest.name}.{uuid.uuid4().hex}.tmp")
    staging.mkdir(parents=True)
    try:
        for kind, source in files.items():
            shutil.copyfile(source, staging / SIGNING_FILE_NAMES[kind])
        kept = {kind: dest / SIGNING_FILE_NAMES[kind] for kind in files}
        if public_key is not None:
            (staging / SIGNING_FILE_NAMES[KIND_PUBLIC_KEY]).write_bytes(public_key)
            kept[KIND_PUBLIC_KEY] = dest / SIGNING_FILE_NAMES[KIND_PUBLIC_KEY]
        if dest.exists():
            shutil.rmtree(dest)
        staging.rename(dest)
    except OSError:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return kept


__all__ = [
    "SIGNATURES_DIRNAME",
    "SIGNING_FILE_NAMES",
    "SignaturePreservationError",
    "preserve_signing_files",
    "signature_dir",
    "signatures_root",
]
