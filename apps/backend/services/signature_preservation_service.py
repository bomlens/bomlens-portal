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
import os
import re
import shutil
import stat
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

#: A private key in PEM form. The words alone may stand in an SBOM's text.
_PRIVATE_KEY_PEM = re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")


class SignaturePreservationError(Exception):
    """The signing files could not be kept. The scan itself is unaffected."""


def signatures_root() -> Path:
    return Path(workspace_root()) / SIGNATURES_DIRNAME


def signature_dir(project_id: uuid.UUID, scan_id: uuid.UUID) -> Path:
    """Directory holding one scan's signing files."""
    return signatures_root() / str(project_id) / str(scan_id)


def _read_scan_file(path: Path, *, base: Path, limit: int) -> bytes:
    """Read a regular file under *base* without following a link anywhere below it.

    The scanned project's own build may have written to the workspace, so a path
    in it can be a link to a file only the worker may read. Every directory on
    the way is opened with ``O_NOFOLLOW`` relative to the one before it, so none
    can be swapped between a check and the read. The size is what was read, not
    ``st_size``, which is 0 for files such as those under ``/proc``.
    """
    try:
        parts = path.relative_to(base).parts
    except ValueError:
        parts = ()
    if not parts or ".." in parts:
        raise SignaturePreservationError(f"{path.name} is outside the scan's workspace")

    directory = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in parts[:-1]:
            child = os.open(
                part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory
            )
            os.close(directory)
            directory = child
        # O_NONBLOCK: opening a FIFO nobody writes to would wait forever.
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    finally:
        os.close(directory)
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise SignaturePreservationError(f"{path.name} is not a regular file")
        content = fh.read(limit + 1)
    if len(content) > limit:
        raise SignaturePreservationError("the signing files are over the download limit")
    return content


def preserve_signing_files(
    *,
    project_id: uuid.UUID,
    scan_id: uuid.UUID,
    files: Mapping[str, Path],
    sbom_sha256: str | None,
    public_key: bytes | None,
) -> dict[str, Path]:
    """Copy *files* (by artifact kind) and return where each one now is.

    Each file is read once and the same bytes are checked and written. The set
    is written next to its final name and renamed into place, so a reader sees
    a whole set or none. A re-run of the same scan replaces it.

    Raises:
        SignaturePreservationError: a file is not a regular file of this scan's
            workspace or holds a private key, the SBOM does not have the digest
            that was signed, or the set is larger than the endpoints serve.
        OSError: a file could not be read or written, or its path has a link.
    """
    base = Path(workspace_root()) / str(scan_id)
    remaining = sbom_download_max_bytes() - len(public_key or b"")
    contents: dict[str, bytes] = {}
    for kind, source in files.items():
        content = _read_scan_file(source, base=base, limit=max(remaining, 0))
        if _PRIVATE_KEY_PEM.search(content):
            raise SignaturePreservationError(f"the {kind} file holds a private key")
        remaining -= len(content)
        contents[kind] = content
    if hashlib.sha256(contents[KIND_SBOM]).hexdigest() != sbom_sha256:
        raise SignaturePreservationError("the SBOM is not the one that was signed")
    if public_key is not None:
        contents[KIND_PUBLIC_KEY] = public_key

    dest = signature_dir(project_id, scan_id)
    if dest.parent.is_symlink() or dest.parent.parent.is_symlink():
        raise SignaturePreservationError("the signature directory is a link")
    staging = dest.with_name(f"{dest.name}.{uuid.uuid4().hex}.tmp")
    try:
        staging.mkdir(parents=True)
        for kind, content in contents.items():
            (staging / SIGNING_FILE_NAMES[kind]).write_bytes(content)
        discard_signing_files(project_id=project_id, scan_id=scan_id)
        staging.rename(dest)
    except BaseException:  # also Celery's time limit: leave no half-written set
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return {kind: dest / SIGNING_FILE_NAMES[kind] for kind in contents}


def discard_signing_files(*, project_id: uuid.UUID, scan_id: uuid.UUID) -> None:
    """Remove one scan's kept files, if any."""
    dest = signature_dir(project_id, scan_id)
    if dest.is_symlink():
        dest.unlink()
    elif dest.exists():
        shutil.rmtree(dest)


__all__ = [
    "SIGNATURES_DIRNAME",
    "SIGNING_FILE_NAMES",
    "SignaturePreservationError",
    "discard_signing_files",
    "preserve_signing_files",
    "signature_dir",
    "signatures_root",
]
