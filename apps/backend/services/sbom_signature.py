# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
SBOM signature download service — v2.3-s3 (backend).

After a source scan generates the CycloneDX SBOM, the scan pipeline signs it with
cosign and (best-effort) builds an in-toto / SLSA provenance attestation, then
persists each artifact as a ``ScanArtifact`` row (``apps/backend/tasks/scan_source.py``):

  - ``sbom_cyclonedx``       — the original SBOM (CycloneDX JSON) the signature is over
  - ``sbom_cyclonedx_sig``   — the detached cosign signature (``sha256`` = SBOM digest)
  - ``sbom_cyclonedx_cert``  — (keyless only) the Fulcio signing certificate
  - ``sbom_attestation``     — the in-toto / DSSE SLSA provenance attestation
  - ``sbom_attest_cert``     — (keyless only) the attestation Fulcio certificate
  - ``cosign_public_key``    (key-based only) the public key it was signed with

A scan's workspace is emptied when the scan ends, so a succeeded scan's files are
copied to ``sbom-signatures/`` first (``services.signature_preservation_service``)
and the rows point there. A row whose file is gone belongs to a scan that ran
before that copy existed, or whose copy failed: :class:`SBOMSignatureFilesMissing`.

This service is the read side: it locates those artifacts for a project's *signed
scan* (:func:`signed_scan_stmt`: the current-state rule of the SBOM export, among
the signed scans whose files are stored), reads their bytes off disk under a strict trust
boundary, and also exposes the cosign **public key** so an external consumer can verify the
signature with ``cosign verify-blob --key cosign.pub`` without ever touching the
portal's private key.

The router (``api/v1/sbom.py``) is the thin HTTP adapter that wires auth + IDOR
+ Content-Disposition; all the file-locating / reading / trust-boundary logic
lives here so a background job (e.g. a scheduled compliance export) could reuse
it without booting FastAPI.

Trust boundary (security)
-------------------------
Every byte we serve is read via a ``ScanArtifact.storage_path`` value written by
the scan worker — never a request-derived path. As defense-in-depth we additionally
confine each read to the configured workspace root (``WORKSPACE_HOST_PATH``):
a ``storage_path`` that resolves outside the workspace, or that is a symlink
escaping it, is rejected as if the artifact did not exist (404). This means even
a corrupted / tampered ``storage_path`` row cannot turn the download endpoint
into an arbitrary-file-read primitive.

The cosign **public** key is read from ``COSIGN_PUBLIC_KEY_PATH`` (or the
``.pub`` derived from the private key path); the **private** key and its password
are NEVER read, returned, or logged by this module.

No-signature policy
-------------------
A scan that was never signed (signing skipped: no cosign binary, keyless cert
missing, key unconfigured, ...) simply has no ``sbom_cyclonedx_sig`` row. Each
locator returns ``None`` in that case and the router maps it to a 404 with an
RFC 7807 envelope. The bundle endpoint requires at least the SBOM + signature to
be present; a project with no signed scan yields a 404, not an empty zip.
"""

from __future__ import annotations

import io
import re
import uuid
import zipfile
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import structlog
from sqlalchemy import Select, select
from sqlalchemy.ext.asyncio import AsyncSession

from core.config import cosign_public_key_path, sbom_download_max_bytes, workspace_root
from models import Project, Scan, ScanArtifact
from services.scan_resolution import current_scan_with_artifact_stmt

log = structlog.get_logger("sbom_signature.service")


# ---------------------------------------------------------------------------
# Domain exceptions
# ---------------------------------------------------------------------------


class SBOMSignatureError(Exception):
    """Base — each subclass carries an HTTP status used by the router."""

    status_code: int = 400
    title: str = "SBOM Signature Error"


class SBOMSignatureNotFound(SBOMSignatureError):
    """The requested signing artifact does not exist for this project's latest scan."""

    status_code = 404
    title = "Signature Artifact Not Found"


class SBOMSignatureFilesMissing(SBOMSignatureNotFound):
    """The scan was signed, but the file the row names is not on disk."""


class SBOMSignatureStorageUnavailable(SBOMSignatureError):
    """The directory of the signing files cannot be read.

    503, as for ``SbomIngestStorageError``: a fault of the server's storage, not
    of the request, and not "there is no signature", which a 404 would say.
    """

    status_code = 503
    title = "SBOM Storage Unavailable"


class SBOMArtifactTooLarge(SBOMSignatureError):
    """A signing artifact (or the bundle total) exceeds the configured size cap.

    Raised by the read path when ``ScanArtifact.byte_size`` (or the actual bytes
    read, or the running bundle total) crosses :func:`config.sbom_download_max_bytes`.
    The router maps it to a 413 (Payload Too Large) RFC 7807 envelope rather than
    streaming a multi-GiB body that could OOM the API process.
    """

    status_code = 413
    title = "SBOM Artifact Too Large"


# ---------------------------------------------------------------------------
# ScanArtifact.kind constants (mirror tasks/scan_source.py — single source of
# truth is the producer, repeated here so the read side does not import a Celery
# task module, which would drag the scan pipeline into the HTTP import graph).
# ---------------------------------------------------------------------------

KIND_SBOM = "sbom_cyclonedx"
KIND_SIGNATURE = "sbom_cyclonedx_sig"
KIND_CERTIFICATE = "sbom_cyclonedx_cert"
KIND_ATTESTATION = "sbom_attestation"
KIND_ATTEST_CERT = "sbom_attest_cert"
KIND_PUBLIC_KEY = "cosign_public_key"

#: ``scan_metadata`` key: whether the scan's signature is in the public Rekor
#: log. Written with every signature. A signed scan without it was signed by a
#: version that always used the log.
PUBLIC_LOG_KEY = "signature_public_log"


# ---------------------------------------------------------------------------
# Where a scan's signing files are kept (written by
# ``services.signature_preservation_service``)
# ---------------------------------------------------------------------------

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


def signatures_root() -> Path:
    return Path(workspace_root()) / SIGNATURES_DIRNAME


def signature_dir(project_id: uuid.UUID, scan_id: uuid.UUID) -> Path:
    """Directory holding one scan's signing files."""
    return signatures_root() / str(project_id) / str(scan_id)


def scans_with_stored_files(project_id: uuid.UUID) -> set[uuid.UUID]:
    """The project's scans whose signed SBOM and signature are on disk.

    Read from the directory, not from the rows: a scan keeps its rows when its
    copy failed, when the cleanup removed its files, when a version that kept
    none ran it, and when a restore did not bring the files back.

    Raises:
        OSError: the directory cannot be read. That is not "no files": the
            sweep would remove the ones that are there.
    """
    found: set[uuid.UUID] = set()
    try:
        for entry in (signatures_root() / str(project_id)).iterdir():
            try:
                scan_id = uuid.UUID(entry.name)
            except ValueError:  # an unfinished copy, ``{scan_id}.{token}.tmp``
                continue
            files = [entry / SIGNING_FILE_NAMES[kind] for kind in (KIND_SBOM, KIND_SIGNATURE)]
            if not entry.is_symlink() and all(f.is_file() and not f.is_symlink() for f in files):
                found.add(scan_id)
    except FileNotFoundError:  # nothing was ever kept, or all of it is gone
        pass
    return found

# ---------------------------------------------------------------------------
# Artifact descriptor
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SignedScan:
    """Which scan a signing artifact belongs to."""

    id: uuid.UUID
    created_at: datetime
    ref: str | None


@dataclass(frozen=True)
class SignatureArtifact:
    """A signing artifact resolved to bytes, ready to stream as a download.

    ``content`` are the raw file bytes (read under the trust boundary).
    ``filename`` is an operator-friendly download name (``sbom-<slug>.<ext>``).
    ``media_type`` is the HTTP Content-Type. ``sha256`` carries the SBOM digest
    for the signature artifact (so a consumer can bind sig → exact bytes) and is
    ``None`` for the others. ``scan`` is ``None`` only for a configured public
    key served to a project with no signed scan.
    """

    content: bytes
    filename: str
    media_type: str
    sha256: str | None = None
    scan: SignedScan | None = None


# Per-kind download metadata: (file extension, media type). cosign signatures /
# certs / attestations are opaque text; we serve them as octet-stream so a
# browser offers "save as" rather than trying to render them.
_DOWNLOAD_META: dict[str, tuple[str, str]] = {
    KIND_SBOM: ("cdx.json", "application/json"),
    KIND_SIGNATURE: ("cdx.json.sig", "application/octet-stream"),
    KIND_CERTIFICATE: ("cdx.json.cert.pem", "application/x-pem-file"),
    KIND_ATTESTATION: ("intoto.jsonl", "application/octet-stream"),
    KIND_ATTEST_CERT: ("attest.cert.pem", "application/x-pem-file"),
}

_PUBLIC_KEY_MEDIA_TYPE = "application/x-pem-file"


# ---------------------------------------------------------------------------
# Loaders
# ---------------------------------------------------------------------------


async def _load_project(session: AsyncSession, project_id: uuid.UUID) -> Project | None:
    result = await session.execute(select(Project).where(Project.id == project_id))
    return result.scalar_one_or_none()


def signed_scan_stmt(project_id: uuid.UUID) -> Select[tuple[Scan]]:
    """The scan whose signature the endpoints serve and the sweep keeps.

    A signed scan with stored files always comes before one without, or the
    endpoints would answer 404 and the sweep would remove the files that are
    there. One without is chosen only to say that its files are missing.
    """
    return current_scan_with_artifact_stmt(
        project_id, KIND_SIGNATURE, prefer=scans_with_stored_files(project_id)
    )


async def _load_signed_scan(session: AsyncSession, *, project_id: uuid.UUID) -> Scan | None:
    try:
        stmt = signed_scan_stmt(project_id)
    except OSError as exc:
        # The path is in the log only. The query stays outside: asyncpg reports
        # an unreachable database as an OSError too.
        log.error(
            "sbom_signature_storage_unreadable", project_id=str(project_id), error=str(exc)[:300]
        )
        raise SBOMSignatureStorageUnavailable("the signing files cannot be read") from exc
    return (await session.execute(stmt)).scalar_one_or_none()


async def _load_artifact_path(
    session: AsyncSession, *, scan_id: uuid.UUID, kind: str
) -> tuple[str, str | None, int | None] | None:
    """Return ``(storage_path, sha256, byte_size)`` for the newest artifact of ``kind``.

    A re-run clears prior ``scan_artifacts`` before re-signing, so at most one row
    of each kind exists per scan; we still ``ORDER BY created_at DESC`` + ``LIMIT
    1`` defensively so a hypothetical duplicate resolves deterministically to the
    most recent. Returns ``None`` when the scan has no artifact of that kind
    (e.g. signing was skipped, or key-based signing emits no certificate).

    ``byte_size`` is the producer-persisted file size (may be ``None`` on older
    rows); the read path uses it as a cheap pre-read DoS guard.
    """
    stmt = (
        select(ScanArtifact.storage_path, ScanArtifact.sha256, ScanArtifact.byte_size)
        .where(ScanArtifact.scan_id == scan_id)
        .where(ScanArtifact.kind == kind)
        .order_by(ScanArtifact.created_at.desc())
        .limit(1)
    )
    result = await session.execute(stmt)
    row = result.first()
    if row is None:
        return None
    return row[0], row[1], row[2]


# ---------------------------------------------------------------------------
# Trust-boundary file read
# ---------------------------------------------------------------------------


def _read_within_workspace(storage_path: str, *, max_bytes: int) -> bytes | None:
    """Read ``storage_path`` iff it resolves to a regular file inside the workspace.

    Security: ``storage_path`` comes from a ``ScanArtifact`` row written by the
    scan worker, but we treat it as defense-in-depth-untrusted: a corrupted or
    tampered row must never let this endpoint read an arbitrary file. We resolve
    both the configured workspace root and the candidate path (following
    symlinks) and require the candidate to live *under* the workspace root.

    DoS guard: before reading, we ``stat`` the resolved file and reject anything
    larger than ``max_bytes`` by raising :class:`SBOMArtifactTooLarge` (mapped to
    413). This is the authoritative on-disk check; the DB ``byte_size`` pre-check
    in the caller is a cheaper short-circuit, but ``byte_size`` is an untrusted
    row so we never rely on it alone.

    Returns the file bytes, or ``None`` when the path escapes the workspace, is
    not a regular file, or cannot be read. ``None`` surfaces to the caller as a
    404 (treated identically to "artifact row absent"). Raises
    :class:`SBOMArtifactTooLarge` when the file exceeds the cap.
    """
    try:
        root = Path(workspace_root()).resolve()
        candidate = Path(storage_path).resolve()
    except OSError:
        return None

    # Path-traversal / workspace-escape guard. ``is_relative_to`` (3.9+) is the
    # canonical containment check; combined with ``.resolve()`` above it also
    # defeats a symlink that points outside the workspace (the resolved target is
    # what we compare).
    if not candidate.is_relative_to(root):
        log.warning(
            "sbom_signature_path_escape",
            # Log the resolved candidate (not the raw row value) so an operator
            # can see WHERE it pointed; never log file contents.
            resolved=str(candidate),
            workspace=str(root),
        )
        return None

    try:
        if not candidate.is_file():
            return None
        # On-disk size guard BEFORE reading bytes — never pull a multi-GiB file
        # into memory. stat() follows the (already-resolved) path.
        actual_size = candidate.stat().st_size
        if actual_size > max_bytes:
            log.error(
                "sbom_signature_artifact_too_large",
                resolved=str(candidate),
                actual_size=actual_size,
                max_bytes=max_bytes,
            )
            raise SBOMArtifactTooLarge(
                f"artifact is {actual_size} bytes, exceeding the {max_bytes}-byte cap"
            )
        return candidate.read_bytes()
    except OSError:
        return None


# ---------------------------------------------------------------------------
# Public locators (used by the router)
# ---------------------------------------------------------------------------


async def get_signature_artifact(
    session: AsyncSession, *, project: Project, kind: str
) -> SignatureArtifact | None:
    """Resolve a single signing artifact (by kind) of the project's signed scan.

    Returns ``None`` when the project has no signed scan or that scan has no
    artifact row of the requested kind. Raises :class:`SBOMSignatureFilesMissing` when the row
    exists but its file is missing / outside the workspace. The router maps both
    to a 404 RFC 7807 envelope, with a different reason.
    """
    scan = await _load_signed_scan(session, project_id=project.id)
    if scan is None:
        return None
    return await _load_artifact(session, project=project, scan=scan, kind=kind)


async def _load_artifact(
    session: AsyncSession, *, project: Project, scan: Scan, kind: str
) -> SignatureArtifact | None:
    if kind not in _DOWNLOAD_META:  # pragma: no cover - guarded by the router enum
        raise SBOMSignatureNotFound(f"unknown signing artifact kind {kind!r}")
    located = await _load_artifact_path(session, scan_id=scan.id, kind=kind)
    if located is None:
        return None
    storage_path, sha256, byte_size = located

    max_bytes = sbom_download_max_bytes()
    # Cheap pre-read short-circuit on the persisted size (untrusted row, so the
    # on-disk stat in _read_within_workspace is still the authoritative check).
    if byte_size is not None and byte_size > max_bytes:
        log.error(
            "sbom_signature_artifact_too_large",
            kind=kind,
            byte_size=byte_size,
            max_bytes=max_bytes,
            source="db",
        )
        raise SBOMArtifactTooLarge(
            f"artifact is {byte_size} bytes, exceeding the {max_bytes}-byte cap"
        )

    path = _stored_path(scan, kind, storage_path)
    content = _read_within_workspace(path, max_bytes=max_bytes)
    if content is None:
        raise SBOMSignatureFilesMissing(f"scan {scan.id} has no stored {kind} file")

    ext, media_type = _DOWNLOAD_META[kind]
    return SignatureArtifact(
        content=content,
        filename=f"sbom-{project.slug}.{ext}",
        media_type=media_type,
        sha256=sha256,
        scan=_signed_scan(scan),
    )


def _stored_path(scan: Scan, kind: str, recorded: str) -> str:
    """The kept copy, or the *recorded* path when there is none.

    The row holds an absolute path, which is wrong once the workspace moved.
    """
    kept = signature_dir(scan.project_id, scan.id) / SIGNING_FILE_NAMES[kind]
    return str(kept) if kept.is_file() else recorded


def _signed_scan(scan: Scan) -> SignedScan:
    return SignedScan(id=scan.id, created_at=scan.created_at, ref=scan.ref)


# Anywhere in a would-be public key file, in any case: refuse the whole file.
_PRIVATE_KEY_MARKERS: tuple[bytes, ...] = (
    b"PRIVATE KEY",  # "BEGIN PRIVATE KEY", "BEGIN RSA/EC/OPENSSH PRIVATE KEY"
    b"BEGIN ENCRYPTED",  # "BEGIN ENCRYPTED PRIVATE KEY"
)
#: The only parts of the file that are stored or served.
_PUBLIC_PEM_BLOCK = re.compile(
    rb"-----BEGIN (PUBLIC KEY|CERTIFICATE)-----\s[A-Za-z0-9+/=\s]+-----END \1-----"
)
#: A PEM key or certificate is a few KiB. More is not a key file.
_PUBLIC_KEY_MAX_BYTES = 64 * 1024


def read_public_key() -> bytes | None:
    """Read the cosign PUBLIC key bytes, or ``None`` when unavailable / unsafe.

    Resolves the path via :func:`core.config.cosign_public_key_path` (an explicit
    ``COSIGN_PUBLIC_KEY_PATH`` or the ``.pub`` derived from the private key path).
    The PRIVATE key is never *intended* to be read here — only the ``.pub``.

    Security (v2.3-s3 hardening): the resolved path is operator-configured, so a
    misconfiguration (``COSIGN_PUBLIC_KEY_PATH`` pointed at the private key, or a
    ``.pub`` symlink that targets the private key) would otherwise silently leak
    the private key to every developer with download access. So the whole file
    is searched, and only its PUBLIC KEY and CERTIFICATE blocks are returned
    (:func:`_public_material`). Anything else is an ERROR log and ``None`` -> 404.

    Returns ``None`` when no public key path is configured (keyless mode), the
    file is missing, or the content guard rejects it, so the router can advise
    certificate-based verification instead.

    No workspace confinement here: the public key is an operator-configured path
    (typically a mounted secret volume), exactly like ``cosign_key_path``. We do
    require it to be an existing regular file.
    """
    path_raw = cosign_public_key_path()
    if path_raw is None:
        return None
    try:
        path = Path(path_raw)
        if not path.is_file():
            return None
        with path.open("rb") as fh:
            content = fh.read(_PUBLIC_KEY_MAX_BYTES + 1)
    except OSError:
        return None

    return _public_material(content, path)


def _public_material(content: bytes, path: Path) -> bytes | None:
    """The PUBLIC KEY and CERTIFICATE blocks of *content*, or ``None``.

    A private key anywhere in the file refuses all of it, not only that block:
    the path then names the wrong file. Text around the blocks is dropped.
    """
    if len(content) > _PUBLIC_KEY_MAX_BYTES:
        reason = "sbom_public_key_too_large_refused"
    elif any(marker in content.upper() for marker in _PRIVATE_KEY_MARKERS):
        reason = "sbom_public_key_is_private_key_refused"
    else:
        blocks = [match.group(0) for match in _PUBLIC_PEM_BLOCK.finditer(content)]
        if blocks:
            return b"\n".join(blocks) + b"\n"
        reason = "sbom_public_key_not_public_material_refused"
    # Log loudly (no contents) so an operator notices the misconfiguration.
    log.error(reason, resolved=str(path.resolve()) if _safe_resolve(path) else str(path))
    return None


def _safe_resolve(path: Path) -> bool:
    """True iff ``path.resolve()`` does not raise (used only for safe logging)."""
    try:
        path.resolve()
    except OSError:
        return False
    return True


async def get_public_key(
    session: AsyncSession, *, project: Project
) -> SignatureArtifact | None:
    """Resolve the cosign public key as a downloadable artifact, or ``None``.

    The key kept with the signed scan comes first: it is the one
    that signed it, also after a key rotation, and the API service does not
    mount the key directory in the compose file. The configured key is the
    fallback. ``None`` (no key / keyless) maps to a 404 with a "use certificate
    verification" hint.
    """
    scan = await _load_signed_scan(session, project_id=project.id)
    return await _load_public_key(session, scan=scan)


async def _load_public_key(
    session: AsyncSession, *, scan: Scan | None
) -> SignatureArtifact | None:
    content = await _read_scan_public_key(session, scan=scan) if scan is not None else None
    content = content or read_public_key()
    if content is None:
        return None
    return SignatureArtifact(
        content=content,
        filename="cosign.pub",
        media_type=_PUBLIC_KEY_MEDIA_TYPE,
        scan=_signed_scan(scan) if scan is not None else None,
    )


async def _read_scan_public_key(session: AsyncSession, *, scan: Scan) -> bytes | None:
    located = await _load_artifact_path(session, scan_id=scan.id, kind=KIND_PUBLIC_KEY)
    if located is None:
        return None
    path = _stored_path(scan, KIND_PUBLIC_KEY, located[0])
    content = _read_within_workspace(path, max_bytes=sbom_download_max_bytes())
    return None if content is None else _public_material(content, Path(path))


# ---------------------------------------------------------------------------
# Verification README (shipped inside the bundle)
# ---------------------------------------------------------------------------


def _sanitize_inline(value: str) -> str:
    """Strip control characters / newlines from free text before interpolation.

    ``project.name`` is operator-provided free text interpolated into the plain
    VERIFY.md inside the zip. There is no XSS surface (it is a text file, not
    HTML), but a name with embedded newlines / control chars could forge extra
    "lines" in the README or corrupt a terminal that cats it — belt-and-braces.
    The filename logic uses ``project.slug`` (already a safe slug) so this only
    touches the human-readable heading.
    """
    return "".join(ch for ch in value if ch == " " or (ch.isprintable() and ch not in "\r\n"))


def _verification_readme(
    *,
    project: Project,
    scan: Scan,
    keyless: bool,
    has_public_key: bool,
    has_attestation: bool,
) -> str:
    """Plain-text instructions for verifying the bundle with cosign.

    Tailored to what the bundle actually contains: key-based vs certificate-based
    verification, and the attestation command when an attestation is present.
    No secrets — the bundle ships only public material.
    """
    logged = (scan.scan_metadata or {}).get(PUBLIC_LOG_KEY) is not False
    # cosign requires a log entry unless told otherwise.
    ignore_log = [] if logged else ["      --insecure-ignore-tlog=true \\"]
    lines = [
        f"# Verifying the SBOM signature for project: {_sanitize_inline(project.name)}",
        "",
        "This bundle lets you independently verify, with cosign, that the SBOM",
        "in this archive was produced and signed by this BomLens Portal deployment.",
        "",
        "Signed scan:",
        f"  id          {scan.id}",
        f"  created     {scan.created_at.isoformat(timespec='seconds')}",
        f"  branch/ref  {_sanitize_inline(scan.ref) if scan.ref else '(none)'}",
        "",
        "This is the signed scan whose files the portal stores. An SBOM export or a",
        "page of the project can show another scan.",
        "",
        "Files:",
        "  sbom-*.cdx.json        the CycloneDX SBOM (the signed bytes)",
        "  sbom-*.cdx.json.sig    the detached cosign signature over the SBOM",
    ]
    if has_public_key:
        lines.append("  cosign.pub             the cosign PUBLIC key (key-based verification)")
    if keyless:
        lines.append("  sbom-*.cdx.json.cert.pem  the Fulcio certificate (keyless verification)")
    if has_attestation:
        lines.append("  sbom-*.intoto.jsonl    the in-toto / SLSA provenance attestation")
        if keyless:
            # Keyless attestation also ships its Fulcio certificate so a consumer
            # can run `cosign verify-attestation` from the bundle alone.
            lines.append(
                "  sbom-*.attest.cert.pem the Fulcio cert for the attestation (keyless)"
            )
    lines += [
        "",
        "## Verify the signature",
        "",
    ]
    if not keyless:
        lines += [
            "Key-based (this scan was signed with a cosign key pair):",
            "",
            "    cosign verify-blob \\",
            "      --key cosign.pub \\",
            *ignore_log,
            "      --signature sbom-*.cdx.json.sig \\",
            "      sbom-*.cdx.json",
            "",
        ]
    else:
        lines += [
            "Keyless (this scan was signed through sigstore Fulcio/Rekor):",
            "",
            "    cosign verify-blob \\",
            "      --certificate sbom-*.cdx.json.cert.pem \\",
            "      --certificate-identity <expected-identity> \\",
            "      --certificate-oidc-issuer <expected-issuer> \\",
            "      --signature sbom-*.cdx.json.sig \\",
            "      sbom-*.cdx.json",
            "",
        ]
    if not keyless and logged:
        lines += [
            "cosign also looks the signature up in the public Rekor log. Without internet",
            "access, add --insecure-ignore-tlog=true to check it against cosign.pub alone.",
            "",
        ]
    elif not keyless:
        lines += [
            "This signature was not written to the public Rekor log, so the command needs",
            "--insecure-ignore-tlog=true. It checks the signature against the public key.",
            "Without a log entry nothing proves WHEN the signature was made: the dates in",
            "this file and in the attestation are what the deployment says.",
            "",
        ]
    if not keyless and not has_public_key:
        lines += [
            "This archive has no cosign.pub. Get the public key from the operator.",
            "",
        ]
    elif not keyless:
        lines += [
            "The cosign.pub in this archive only shows that the files belong together:",
            "whoever replaces the archive can replace the key too. To know who signed,",
            "pass the public key you received from the operator separately.",
            "",
        ]
    if has_attestation:
        lines += [
            "## Inspect the provenance attestation",
            "",
            "The attestation is an in-toto Statement (SLSA provenance) in a DSSE",
            "envelope. Decode its payload to inspect how the SBOM was produced:",
            "",
            "    jq -r '.payload' sbom-*.intoto.jsonl | base64 -d | jq .",
            "",
        ]
        if not keyless:
            lines += [
                "Verify the attestation with the cosign public key:",
                "",
                "    cosign verify-blob-attestation \\",
                "      --key cosign.pub \\",
                *ignore_log,
                "      --type slsaprovenance1 \\",
                "      --signature sbom-*.intoto.jsonl \\",
                "      sbom-*.cdx.json",
                "",
            ]
        else:
            lines += [
                "Verify the keyless attestation with its Fulcio certificate:",
                "",
                "    cosign verify-blob-attestation \\",
                "      --certificate sbom-*.attest.cert.pem \\",
                "      --certificate-identity <expected-identity> \\",
                "      --certificate-oidc-issuer <expected-issuer> \\",
                "      --type slsaprovenance1 \\",
                "      --signature sbom-*.intoto.jsonl \\",
                "      sbom-*.cdx.json",
                "",
            ]
    lines += [
        "A successful 'Verified OK' from cosign means the SBOM bytes are intact",
        "and were signed by the key or identity you passed to the command.",
        "",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Bundle (zip)
# ---------------------------------------------------------------------------


async def build_signature_bundle(
    session: AsyncSession, *, project: Project
) -> SignatureArtifact | None:
    """Assemble a zip of SBOM + signature + (cert | public key) + attestation + README.

    Every member comes from one scan, chosen once: a scan that succeeds while
    the bundle is built cannot put its files next to another scan's.

    Returns ``None`` when the project has no signed scan, or that scan has no
    SBOM. The bundle's whole purpose is external signature verification, so
    a bundle without the signed bytes + signature would be useless. With those
    two present we add whatever else exists (cert, public key, attestation) plus a
    verification README tailored to key-based vs keyless.

    The zip is built fully in memory (SBOM bodies are small — typically << 1 MB)
    so we never write a temp file or stream from disk in the request path.
    """
    scan = await _load_signed_scan(session, project_id=project.id)
    if scan is None:
        return None

    # The two mandatory members. Without both, a bundle cannot be verified.
    signature = await _load_artifact(session, project=project, scan=scan, kind=KIND_SIGNATURE)
    if signature is None:
        return None
    sbom = await _load_artifact(session, project=project, scan=scan, kind=KIND_SBOM)
    if sbom is None:
        return None

    certificate = await _load_artifact(session, project=project, scan=scan, kind=KIND_CERTIFICATE)
    attestation = await _load_artifact(session, project=project, scan=scan, kind=KIND_ATTESTATION)
    # The keyless attestation Fulcio certificate is only useful (and only exists)
    # when there is an attestation to verify; without it a keyless consumer cannot
    # run ``cosign verify-attestation`` from the bundle alone. Fetch it only when
    # an attestation is present so the bundle stays self-consistent.
    attest_cert = (
        await _load_artifact(session, project=project, scan=scan, kind=KIND_ATTEST_CERT)
        if attestation is not None
        else None
    )
    # A key configured since does not verify a keyless signature.
    public_key = await _load_public_key(session, scan=scan) if certificate is None else None

    readme = _verification_readme(
        project=project,
        scan=scan,
        keyless=certificate is not None,
        has_public_key=public_key is not None,
        has_attestation=attestation is not None,
    )

    # Cap the bundle's running total so a set of large (but individually
    # under-cap) members cannot buffer an unbounded zip into memory.
    max_bytes = sbom_download_max_bytes()
    members = [sbom, signature, certificate, public_key, attestation, attest_cert]
    total = sum(len(m.content) for m in members if m is not None)
    if total > max_bytes:
        log.error(
            "sbom_signature_bundle_too_large",
            project_id=str(project.id),
            scan_id=str(scan.id),
            total_bytes=total,
            max_bytes=max_bytes,
        )
        raise SBOMArtifactTooLarge(
            f"signature bundle is {total} bytes, exceeding the {max_bytes}-byte cap"
        )

    buffer = io.BytesIO()
    # ZIP_DEFLATED keeps the archive small; the members are mostly text.
    with zipfile.ZipFile(buffer, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(sbom.filename, sbom.content)
        zf.writestr(signature.filename, signature.content)
        if certificate is not None:
            zf.writestr(certificate.filename, certificate.content)
        if public_key is not None:
            zf.writestr(public_key.filename, public_key.content)
        if attestation is not None:
            zf.writestr(attestation.filename, attestation.content)
        if attest_cert is not None:
            zf.writestr(attest_cert.filename, attest_cert.content)
        zf.writestr("VERIFY.md", readme)

    log.info(
        "sbom_signature_bundle_built",
        project_id=str(project.id),
        scan_id=str(scan.id),
        has_certificate=certificate is not None,
        has_public_key=public_key is not None,
        has_attestation=attestation is not None,
        has_attest_cert=attest_cert is not None,
        bytes=buffer.tell(),
    )

    return SignatureArtifact(
        content=buffer.getvalue(),
        filename=f"sbom-signature-{project.slug}.zip",
        media_type="application/zip",
        scan=_signed_scan(scan),
    )


__all__ = [
    "KIND_ATTESTATION",
    "KIND_ATTEST_CERT",
    "KIND_CERTIFICATE",
    "KIND_PUBLIC_KEY",
    "KIND_SBOM",
    "KIND_SIGNATURE",
    "PUBLIC_LOG_KEY",
    "SBOMArtifactTooLarge",
    "SBOMSignatureError",
    "SBOMSignatureFilesMissing",
    "SIGNATURES_DIRNAME",
    "SIGNING_FILE_NAMES",
    "SBOMSignatureNotFound",
    "SBOMSignatureStorageUnavailable",
    "SignatureArtifact",
    "SignedScan",
    "build_signature_bundle",
    "get_public_key",
    "get_signature_artifact",
    "read_public_key",
    "scans_with_stored_files",
    "signature_dir",
    "signatures_root",
    "signed_scan_stmt",
]
