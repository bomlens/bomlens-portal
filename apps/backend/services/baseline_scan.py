# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Which scans speak for a project's default branch (stage 2b, D2b-6).

A baseline scan is one whose findings may resolve and reopen the project's
findings on their own (unit 2b-09a), and the scans a cut-over and its first
calculation stand on (2b-10a, 2b-10c). Its content must be what the default
branch holds, not something the person starting the scan supplied:

* a source scan is fetched from git (``metadata.source_type`` is ``git``, the
  default). An uploaded archive only observes, whatever ref it names;
* an SBOM upload or a container scan has nothing fetched from git; the ref
  rules below decide alone;
* the scan requested no ref at all (``metadata.ref`` absent, the screen's
  "scan the default branch") and its fetch did not fall back
  (``metadata.ref_fallback`` absent), or
* it requested a branch on the main line: the raw ``metadata.ref`` is
  ``refs/heads/<main line>`` or the bare main line name, and the stored
  ``Scan.ref`` agrees. A tag (``refs/tags/main``), a pull or merge request
  ref, any other ``refs/`` path, or a ref the retention key cannot read
  (``Scan.ref`` NULL while ``metadata.ref`` is present, ``fix#1`` for one)
  is not baseline. The raw value is checked, before normalisation, because
  normalisation turns ``refs/tags/main`` into ``main``.

A bare name is taken as a branch: the CI templates pass the branch name
(``$CI_COMMIT_REF_NAME``), and a bare value that names a tag cannot be told
apart here.

The main line is ``projects.default_branch``, else ``main``, the rule
``services.scan_resolution._on_main_line`` applies in SQL. That resolver and
``latest_succeeded_scan_id`` still use the wider rule; moving them is a
decision of their own (2b-09a security review, M1).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

#: Scan kinds whose content the worker fetches from git.
_GIT_SOURCE_KINDS = frozenset({"source"})
_HEADS = "refs/heads/"
_REFS = "refs/"


def main_line_ref(default_branch: str | None) -> str:
    """The project's main line, as ``_project_main_line_ref`` computes it."""
    return (default_branch or "").strip() or "main"


def _requested_branch(raw: str) -> str | None:
    """The branch a raw requested ref names, or None when it names no branch."""
    value = raw.strip()
    if value.startswith(_HEADS):
        value = value[len(_HEADS) :]
    elif value.startswith(_REFS):
        return None
    return value.strip("/") or None


def is_baseline_scan(
    *,
    kind: str,
    metadata: Mapping[str, Any] | None,
    scan_ref: str | None,
    default_branch: str | None,
) -> bool:
    """Whether a scan is a baseline scan of its project (module docstring)."""
    meta = metadata or {}
    if kind in _GIT_SOURCE_KINDS:
        source_type = str(meta.get("source_type", "git")).strip().lower()
        if source_type != "git":
            return False
    if meta.get("ref_fallback") is not None:
        return False
    raw = meta.get("ref")
    if raw is None:
        return scan_ref is None
    if not isinstance(raw, str):
        return False
    branch = _requested_branch(raw)
    main = main_line_ref(default_branch)
    # ``scan_ref`` is the stored retention key of ``raw`` (normalize_ref).
    return branch is not None and branch == main and scan_ref == main


__all__ = ["is_baseline_scan", "main_line_ref"]
