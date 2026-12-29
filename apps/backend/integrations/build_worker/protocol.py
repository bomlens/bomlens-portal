# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The request and the answer between the scan worker and worker-build.

A job is one HTTP POST. Its body is the source archive; its headers describe
the job and carry an Ed25519 signature over all of it. The private key is
derived from ``SECRET_KEY`` and never leaves the scan worker. worker-build has
the public key from its settings (``WORKER_BUILD_PUBLIC_KEY``), or is given it
once, before its first job, and keeps that one until it ends. The second way is
for a single worker-build only: no build has run then that could answer first.
What a build can see there does not let it send a request of its own.

The answer is a stream of frames: one type byte, a four byte length, the
payload. The scan worker treats it as untrusted: file names come from a fixed
list, every size and count is bounded, and nothing is unpacked.
"""

from __future__ import annotations

import base64
import hashlib
import json
import struct
from collections.abc import Callable
from typing import Any, Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PORT: Final = 8090
JOB_PATH: Final = "/v1/jobs"
STATUS_PATH: Final = "/v1/status"
KEY_PATH: Final = "/v1/key"
PROTOCOL_VERSION: Final = 1

HEADER_JOB: Final = "X-Build-Job"
HEADER_BODY_SHA256: Final = "X-Build-Body-Sha256"
HEADER_TIMESTAMP: Final = "X-Build-Timestamp"
HEADER_NONCE: Final = "X-Build-Nonce"
HEADER_INSTANCE: Final = "X-Build-Instance"
HEADER_SIGNATURE: Final = "X-Build-Signature"

#: How far the two clocks may differ.
MAX_CLOCK_SKEW_SECONDS: Final = 300

KIND_SBOM: Final = "sbom"
KIND_GOVULNCHECK: Final = "govulncheck"
JOB_KINDS: Final = frozenset({KIND_SBOM, KIND_GOVULNCHECK})

SBOM_NAME: Final = "cdxgen.cdx.json"
#: The files build preparation writes that a later step reads (npm scope,
#: govulncheck on the preserved source). Only in the project root.
LOCKFILE_NAMES: Final = (
    "Gemfile.lock",
    "Cargo.lock",
    "go.mod",
    "go.sum",
    "package-lock.json",
)
RESULT_NAMES: Final = frozenset({SBOM_NAME, *LOCKFILE_NAMES})

FRAME_HEARTBEAT: Final = b"H"
FRAME_LINE: Final = b"L"
FRAME_STAGE: Final = b"S"
FRAME_OUTCOME: Final = b"O"
FRAME_FILE: Final = b"F"
FRAME_DATA: Final = b"D"
FRAME_VERDICTS: Final = b"V"
FRAME_ERROR: Final = b"E"
FRAME_DONE: Final = b"Z"

HEARTBEAT_SECONDS: Final = 10
MAX_FRAME_BYTES: Final = 1024 * 1024
#: What the scan worker reads into memory. cdxgen writes about 1 KB and 70
#: marks for an npm component, and up to about 3.5 KB and 200 marks for a Maven
#: one with all its details. A kept SBOM of more than 128 MiB could not be
#: matched again later either (services/source_preservation_service.py).
MAX_SBOM_BYTES: Final = 128 * 1024 * 1024
MAX_SBOM_MARKS: Final = 12_000_000
MAX_COMPONENTS: Final = 250_000
#: As for an uploaded SBOM. A real one nests a handful of levels.
MAX_SBOM_DEPTH: Final = 64
MAX_LOCKFILE_BYTES: Final = 64 * 1024 * 1024
#: Everything that is not a file: log lines, stages, heartbeats.
MAX_EVENT_BYTES: Final = 256 * 1024 * 1024
MAX_VERDICTS: Final = 5000
MAX_MESSAGE_CHARS: Final = 2000
MAX_LINE_CHARS: Final = 16 * 1024

STAGES: Final = ("prep", "cdxgen")
OUTCOME_REASONS: Final = frozenset({"failed", "timeout", "not_installed"})

_KEY_INFO: Final = b"bomlens-portal worker-build request signing v1"
_FRAME_HEAD = struct.Struct(">cI")


class ProtocolError(Exception):
    """The other side sent something the protocol does not allow."""


class AnswerEnded(ProtocolError):
    """The connection closed before the answer was complete."""


def sbom_too_large(found: int, what: str, limit: int) -> str:
    return (
        f"the SBOM has {found:,} {what} and the limit is {limit:,}: "
        "register parts of the repository as projects of their own"
    )


def max_file_bytes(name: str) -> int:
    return MAX_SBOM_BYTES if name == SBOM_NAME else MAX_LOCKFILE_BYTES


# ---------------------------------------------------------------------------
# Signing
# ---------------------------------------------------------------------------


def signing_key(secret: str) -> Ed25519PrivateKey:
    seed = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_KEY_INFO).derive(
        secret.encode("utf-8")
    )
    return Ed25519PrivateKey.from_private_bytes(seed)


def signed_bytes(
    *, instance: str, timestamp: str, nonce: str, job: str, body_sha256: str, length: int
) -> bytes:
    return "\n".join(
        (
            f"bomlens-build-v{PROTOCOL_VERSION}",
            instance,
            timestamp,
            nonce,
            hashlib.sha256(job.encode("utf-8")).hexdigest(),
            body_sha256,
            str(length),
        )
    ).encode("utf-8")


def sign(key: Ed25519PrivateKey, message: bytes) -> str:
    return base64.b64encode(key.sign(message)).decode("ascii")


def verify(key: Ed25519PublicKey, message: bytes, signature: str) -> bool:
    try:
        key.verify(base64.b64decode(signature, validate=True), message)
    except (InvalidSignature, ValueError):
        return False
    return True


def public_key_text(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return base64.b64encode(raw).decode("ascii")


def public_key_from(text: str) -> Ed25519PublicKey:
    try:
        return Ed25519PublicKey.from_public_bytes(base64.b64decode(text, validate=True))
    except ValueError as exc:
        raise ProtocolError("not a public key") from exc


def fingerprint(text: str) -> str:
    """What names a public key in a status answer."""
    return hashlib.sha256(text.encode("ascii", "replace")).hexdigest()


# ---------------------------------------------------------------------------
# Job description
# ---------------------------------------------------------------------------


def encode_job(job: dict[str, Any]) -> str:
    raw = json.dumps(job, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return base64.b64encode(raw).decode("ascii")


def decode_job(value: str) -> dict[str, Any]:
    try:
        job = json.loads(base64.b64decode(value, validate=True))
    except ValueError as exc:
        raise ProtocolError("the job description is not readable") from exc
    if not isinstance(job, dict):
        raise ProtocolError("the job description is not an object")
    return job


# ---------------------------------------------------------------------------
# Frames
# ---------------------------------------------------------------------------


def frame(kind: bytes, payload: bytes = b"") -> bytes:
    if len(payload) > MAX_FRAME_BYTES:
        raise ProtocolError("frame too large")
    return _FRAME_HEAD.pack(kind, len(payload)) + payload


def json_frame(kind: bytes, value: Any) -> bytes:
    return frame(kind, json.dumps(value).encode("utf-8"))


def read_frame(read: Callable[[int], bytes]) -> tuple[bytes, bytes]:
    kind, length = _FRAME_HEAD.unpack(_exactly(read, _FRAME_HEAD.size))
    if length > MAX_FRAME_BYTES:
        raise ProtocolError("frame too large")
    return kind, _exactly(read, length)


def _exactly(read: Callable[[int], bytes], size: int) -> bytes:
    parts: list[bytes] = []
    while size:
        part = read(size)
        if not part:
            raise AnswerEnded("the answer ended early")
        parts.append(part)
        size -= len(part)
    return b"".join(parts)


def object_of(payload: bytes) -> dict[str, Any]:
    try:
        value = json.loads(payload)
    except (ValueError, RecursionError) as exc:
        raise ProtocolError("a frame is not readable") from exc
    if not isinstance(value, dict):
        raise ProtocolError("a frame is not an object")
    return value
