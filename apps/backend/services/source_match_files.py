# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The engine files a source match review starts from.

``<workspace>/match-reviews/<project>/<review>/`` holds the SBOM as the engine
wrote it, the match answer, the components recognised from it, the review queue
and the engine's result manifest, byte for byte and under the engine's own
names: the engine's review actions find a file by its name in the manifest and
check its SHA-256. ``portal-before.json`` beside them is Portal's own
(:mod:`tasks.source_match_before`).

``match-review.texts`` quotes the scanned source. It is not kept, and the review
actions do not read it.

The folder name is not a UUID, so ``tasks.workspace_cleaner`` leaves it alone.
:mod:`services.source_match_retention` removes what is here.
"""

from __future__ import annotations

import errno
import hashlib
import os
import shutil
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import structlog

from core.config import workspace_root
from core.pii_mask import git_url_without_userinfo
from integrations.bomlens.contract import (
    MANIFEST_NAME,
    MAX_MANIFEST_BYTES,
    MAX_OUTPUT_BYTES,
    ROLE_MATCH_REVIEW_QUEUE,
    ROLE_SBOM_CYCLONEDX,
    ROLE_VENDORED_CYCLONEDX,
    ROLE_VENDORED_RAW,
    EngineResult,
)
from models.source_match import REVIEW_TOO_LARGE, SourceMatchReview
from services.source_match_items import ReviewItems

log = structlog.get_logger("source_match.files")

FOLDER_NAME: Final = "match-reviews"
#: A copy in progress. A leftover once it is a day old.
TEMP_PREFIX: Final = ".tmp-"
#: The outputs a review needs. All of them, or none is kept.
REVIEW_INPUT_ROLES: Final = (
    ROLE_SBOM_CYCLONEDX,
    ROLE_VENDORED_RAW,
    # Has what the match recognised and the merged SBOM does not.
    ROLE_VENDORED_CYCLONEDX,
    ROLE_MATCH_REVIEW_QUEUE,
)
#: The manifest has no role of its own.
MANIFEST_ROLE: Final = "manifest"
PORTAL_BEFORE_NAME: Final = "portal-before.json"
PORTAL_BEFORE_ROLE: Final = "portal.before"

_CHUNK = 1024 * 1024


class ReviewInputRefused(Exception):
    """A file is not the one the manifest describes."""


@dataclass(frozen=True)
class PortalFile:
    """A file of Portal's own to keep with the engine's."""

    role: str
    name: str
    data: bytes


@dataclass(frozen=True)
class KeptReview:
    """A review's files, in place and not in the database yet."""

    review_id: uuid.UUID
    files: dict[str, dict[str, Any]]
    review: ReviewItems = ReviewItems()
    #: Of the scanned repository's address (:func:`repository_digest`).
    repository_sha256: str | None = None

    @property
    def total_bytes(self) -> int:
        return sum(int(entry["bytes"]) for entry in self.files.values())


def repository_digest(git_url: str | None) -> str:
    """Of a repository address without a login. Only compared."""
    return hashlib.sha256(git_url_without_userinfo(git_url or "").encode()).hexdigest()


def reviews_root() -> Path:
    return Path(workspace_root()) / FOLDER_NAME


def review_dir(project_id: uuid.UUID, review_id: uuid.UUID) -> Path:
    return reviews_root() / str(project_id) / str(review_id)


def _copy(source_dir: Path, name: str, target_dir: Path, *, limit: int) -> tuple[str, int]:
    """Copy one file in pieces, and return the SHA-256 and size of the copy.

    A link is refused, and so is a name that is taken: two roles naming one file
    are not the engine's.
    """
    if name in ("", ".", "..") or "/" in name or "\\" in name or "\x00" in name:
        raise ReviewInputRefused("the manifest names a file outside the output folder")
    try:
        source = os.open(source_dir / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ReviewInputRefused("a review input is a link") from exc
        raise
    digest = hashlib.sha256()
    size = 0
    with os.fdopen(source, "rb") as reader, open(target_dir / name, "xb") as writer:
        while chunk := reader.read(_CHUNK):
            size += len(chunk)
            if size > limit:
                raise ReviewInputRefused("a review input is too large")
            digest.update(chunk)
            writer.write(chunk)
        writer.flush()
        os.fsync(writer.fileno())
    return digest.hexdigest(), size


def _write(target_dir: Path, name: str, data: bytes) -> dict[str, Any]:
    with open(target_dir / name, "xb") as writer:
        writer.write(data)
        writer.flush()
        os.fsync(writer.fileno())
    return {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}


def _sync_folder(path: Path) -> None:
    """Make the names in a folder last through a crash, as the row that is
    committed after them does. A file system that has no such sync is left as it
    is: its folders cannot be made any safer, and the files are complete."""
    folder = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(folder)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.ENOTSUP):
            raise
    finally:
        os.close(folder)


def keep_review_inputs(
    *,
    project_id: uuid.UUID,
    output_dir: Path,
    result: EngineResult,
    review: ReviewItems | None = None,
    before: PortalFile | None = None,
    repository_sha256: str | None = None,
) -> KeptReview | None:
    """Copy the review inputs of an ended run, or ``None`` when there is no
    complete set of them.

    The copy is made beside its place and renamed once every checksum matches,
    so a folder with a review's name is always complete. The match itself does
    not depend on it: a copy that fails only means there is nothing to review.
    ``before`` is written beside the copies and ``review`` is passed on. Without
    ``before`` the review cannot be decided.

    Call it only after the engine containers have exited.
    """
    outputs = {role: result.output(role) for role in REVIEW_INPUT_ROLES}
    if any(output is None for output in outputs.values()):
        return None
    review_id = uuid.uuid4()
    place = review_dir(project_id, review_id)
    temporary = place.with_name(f"{TEMP_PREFIX}{review_id}")
    files: dict[str, dict[str, Any]] = {}
    try:
        temporary.mkdir(parents=True)
        for role, output in outputs.items():
            assert output is not None
            sha256, size = _copy(output_dir, output.path, temporary, limit=MAX_OUTPUT_BYTES)
            if sha256 != output.sha256 or size != output.bytes:
                raise ReviewInputRefused("a review input does not match the manifest")
            files[output.path] = {"role": role, "sha256": sha256, "bytes": size}
        sha256, size = _copy(output_dir, MANIFEST_NAME, temporary, limit=MAX_MANIFEST_BYTES)
        files[MANIFEST_NAME] = {"role": MANIFEST_ROLE, "sha256": sha256, "bytes": size}
        if before is not None:
            files[before.name] = {
                "role": before.role,
                **_write(temporary, before.name, before.data),
            }
        _sync_folder(temporary)
        os.rename(temporary, place)
        for folder in (place.parent, reviews_root(), reviews_root().parent):
            _sync_folder(folder)
    except (OSError, ReviewInputRefused) as exc:
        for folder in (temporary, place):
            shutil.rmtree(folder, ignore_errors=True)
        log.warning(
            "source_match_review_inputs_not_kept",
            project_id=str(project_id),
            error=str(exc)[:300] if isinstance(exc, ReviewInputRefused) else type(exc).__name__,
        )
        return None
    review = review or ReviewItems()
    if before is None:
        review = ReviewItems(problem=review.problem or REVIEW_TOO_LARGE)
    return KeptReview(
        review_id=review_id, files=files, review=review, repository_sha256=repository_sha256
    )


def read_kept(project_id: uuid.UUID, review: SourceMatchReview, role: str) -> bytes | None:
    """The bytes of a review's file, or ``None`` when it is not there or not the
    one the row describes: the digest of the row decides, not the manifest beside
    the file."""
    for name, entry in review.files.items():
        if entry.get("role") != role:
            continue
        try:
            path = review_dir(project_id, review.id) / name
            place = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(place, "rb") as reader:
                data = reader.read(int(entry["bytes"]) + 1)
        except OSError as exc:
            log.warning("source_match_review_file_unreadable", error=type(exc).__name__)
            return None
        return data if hashlib.sha256(data).hexdigest() == entry["sha256"] else None
    return None


def remove_folder(path: Path) -> bool:
    """Whether ``path`` is gone. A link is dropped, not followed."""
    try:
        if path.is_symlink():
            path.unlink(missing_ok=True)
        else:
            shutil.rmtree(path, ignore_errors=True)
        return not os.path.lexists(path)
    except OSError as exc:
        log.warning("source_match_folder_not_removed", error=type(exc).__name__)
        return False


__all__ = [
    "FOLDER_NAME",
    "MANIFEST_ROLE",
    "PORTAL_BEFORE_NAME",
    "PORTAL_BEFORE_ROLE",
    "REVIEW_INPUT_ROLES",
    "TEMP_PREFIX",
    "KeptReview",
    "PortalFile",
    "ReviewInputRefused",
    "keep_review_inputs",
    "read_kept",
    "remove_folder",
    "repository_digest",
    "review_dir",
    "reviews_root",
]
