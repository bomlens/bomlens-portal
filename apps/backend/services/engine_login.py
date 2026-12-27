# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Which source scans the engine's stage 1 gets the package registry login for.

Stage 1 runs the scanned project's build, which can read the login files
(:mod:`integrations.bomlens.registry_files`). So a scan gets them only when the
code it checked out is known to come from the registered repository:

* a branch or a tag of it, or its default branch;
* a pull or merge request that a webhook delivery said comes from the same
  repository.

It is a list of what is allowed. Whatever is not on it, or cannot be told, is
scanned without the login.

What decides is what the worker fetched, not what the caller wrote. ``git
fetch`` takes ``pull/7/merge`` for ``refs/pull/7/merge`` and a bare commit id
for any commit the host has, a fork's included, so the ref's spelling does not
say what it is. :data:`FETCHED_REF_KEY` holds the full name git reported, and
:data:`CHANGE_REQUEST_KEY` what the webhook receiver read from a signed
delivery. Both are the server's: ``trigger_scan`` drops them from a request,
and the second counts only on a scan the server itself started.

One checkout is not described by the ref: a merge request's merged result. It is
fetched by its commit id and is on no branch, while the ref beside it is the
request's source branch. The worker marks it (``models.scan.MERGED_RESULT_KEY``)
and it counts as a change request: nothing in that check says what the request
merges into, so its contents may be on no branch either.
"""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

from integrations.vcs import change_request_number, confirmed_change_request
from models.scan import MERGED_RESULT_KEY

if TYPE_CHECKING:
    from models import Scan

#: ``scan_metadata``: the full name of the ref the worker checked out (``HEAD``
#: for the default branch, a commit id for a commit asked for as a ref).
#: Written after each checkout, dropped when a scan is run again. Absent for an
#: upload and when the named ref was gone.
FETCHED_REF_KEY: Final = "fetched_ref"

#: ``scan_metadata``: ``{"provider", "number"}`` of a pull or merge request
#: whose source and target are the delivery's own repository. Absent for one
#: from a fork, and when the delivery does not say.
CHANGE_REQUEST_KEY: Final = "same_repository_change_request"

#: Keys a request must not set.
SERVER_KEYS: Final = (FETCHED_REF_KEY, CHANGE_REQUEST_KEY)

UPLOADED_SOURCE: Final = "uploaded_source"
CHANGE_REQUEST: Final = "change_request"
REF_NOT_FOUND: Final = "ref_not_found"
REF_UNKNOWN: Final = "ref_unknown"

#: Why a scan did not get the login. The screen has a sentence for each.
WITHHELD_REASONS: Final = (UPLOADED_SOURCE, CHANGE_REQUEST, REF_NOT_FOUND, REF_UNKNOWN)

#: Manifests of the two tools that read the login files.
_LOGIN_MANIFESTS: Final = frozenset(
    {
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "settings.gradle.kts",
        "gradle.lockfile",
    }
)

#: Folders without a build of the project's own, as the engine's search has it.
_SKIPPED_FOLDERS: Final = frozenset({".git", "node_modules"})

#: How long to look for a build file.
SEARCH_TIMEOUT_SECONDS: Final = 20.0


def change_request_record(provider: str, payload: dict[str, Any]) -> dict[str, Any]:
    """What a webhook delivery adds to the scan's metadata, maybe nothing."""
    number = confirmed_change_request(provider, payload)
    if number is None:
        return {}
    return {CHANGE_REQUEST_KEY: {"provider": provider, "number": number}}


def _is_confirmed(scan: Scan, metadata: dict[str, Any], fetched: str) -> bool:
    record = metadata.get(CHANGE_REQUEST_KEY)
    if not scan.started_by_system or not isinstance(record, dict):
        return False
    number = change_request_number(str(record.get("provider")), fetched)
    return number is not None and number == record.get("number")


def withheld_reason(scan: Scan) -> str | None:
    """Why this scan does not get the login, or ``None`` when it does."""
    metadata = scan.scan_metadata or {}
    if str(metadata.get("source_type", "git")).strip().lower() != "git":
        return UPLOADED_SOURCE
    if MERGED_RESULT_KEY in metadata:
        return CHANGE_REQUEST
    fetched = metadata.get(FETCHED_REF_KEY)
    if scan.sha_source == "ref_fallback":
        # The default branch was scanned under the name of a ref nobody could
        # look at any more.
        return REF_NOT_FOUND
    if not isinstance(fetched, str):
        return REF_UNKNOWN
    if fetched == "HEAD":
        # Also what a ref the worker refused ends in: that one was named.
        named = metadata.get("ref")
        unnamed = named is None or (isinstance(named, str) and named.strip() in ("", "HEAD"))
        return None if unnamed else REF_UNKNOWN
    if fetched.startswith(("refs/heads/", "refs/tags/")):
        return None
    if any(change_request_number(kind, fetched) is not None for kind in ("github", "gitlab")):
        return None if _is_confirmed(scan, metadata, fetched) else CHANGE_REQUEST
    return REF_UNKNOWN


def may_need_login(source: Path) -> bool:
    """Whether the source may have a Maven or Gradle build.

    A scan is called incomplete for the missing login only when it can matter.
    The manifest inventory (``services.scan_inputs``) cannot answer this: it
    leaves out folders such as ``build`` and ``vendor`` and deep ones, and the
    engine looks there. Links are not followed. A folder that cannot be read,
    or a search that takes too long, may have left a build file out: ``True``.
    """
    give_up_at = time.monotonic() + SEARCH_TIMEOUT_SECONDS
    folders = [str(source)]
    try:
        while folders:
            with os.scandir(folders.pop()) as entries:
                for entry in entries:
                    if entry.name in _LOGIN_MANIFESTS or time.monotonic() > give_up_at:
                        return True
                    if entry.name not in _SKIPPED_FOLDERS and entry.is_dir(follow_symlinks=False):
                        folders.append(entry.path)
    except OSError:
        return True
    return False


__all__ = [
    "CHANGE_REQUEST",
    "CHANGE_REQUEST_KEY",
    "FETCHED_REF_KEY",
    "REF_NOT_FOUND",
    "REF_UNKNOWN",
    "SERVER_KEYS",
    "UPLOADED_SOURCE",
    "WITHHELD_REASONS",
    "change_request_record",
    "may_need_login",
    "withheld_reason",
]
