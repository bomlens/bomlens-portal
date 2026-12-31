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
  normalisation turns ``refs/tags/main`` into ``main``;
* a scan pinned to a commit counts only when that commit was the tip of its
  ref (:func:`models.scan.current_result_candidate`, the rule for a ref's
  current result). An older commit of the default branch, as a re-run job
  scans it, says nothing about what the branch holds now.

A bare name is taken as a branch: the CI templates pass the branch name
(``$CI_COMMIT_REF_NAME``), and a bare value that names a tag cannot be told
apart here.

The main line is ``projects.default_branch``, else ``main``, the rule
``services.scan_resolution.on_main_line`` applies in SQL. That resolver and
``latest_succeeded_scan_id`` still use the wider rule; moving them is a
decision of their own (2b-09a security review, M1).

:func:`baseline_scan_condition` is the same rule in SQL (unit 2b-10a), for a
reader that asks it of many scans in one statement: the cutover, which needs
a pair's baseline scans, and the ``scan_pinned`` read of a person's ``fixed``
(:mod:`services.sca_verdict`). ``tests/integration/test_baseline_scan_sql.py``
holds the two equal over the cases above.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from sqlalchemy import String, and_, case, cast, false, func, literal, or_
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.sql.elements import ColumnElement

from models.scan import current_result_candidate

#: Scan kinds whose content the worker fetches from git.
_GIT_SOURCE_KINDS = frozenset({"source"})
_HEADS = "refs/heads/"
#: The whitespace both forms trim around a ref, a source type and a default
#: branch: ASCII only, as ``btrim`` with this set does in SQL. A no-break or
#: em space is part of the value in both (security review of 2b-10a, N3).
REF_WHITESPACE = " \t\n\r\x0b\x0c"
_REFS = "refs/"
TAGS = "refs/tags/"
#: Tags that ``normalize_ref`` calls as it calls a pull or merge request, or a ref
#: git keeps elsewhere.
_SHARED_TAG = re.compile(r"refs/tags/(?:(?:pr|mr)-\d+$|refs/)")


def is_shared_tag_name(name: str) -> bool:
    """Whether ``name`` is the full name of a tag whose normalized form
    (:func:`services.scan_service.normalize_ref`) is also that of another kind of
    ref: ``refs/tags/pr-12`` and ``refs/pull/12/merge``."""
    return _SHARED_TAG.match(name) is not None


def main_line_ref(default_branch: str | None) -> str:
    """The project's main line, as ``_project_main_line_ref`` computes it."""
    return (default_branch or "").strip(REF_WHITESPACE) or "main"


def _requested_branch(raw: str) -> str | None:
    """The branch a raw requested ref names, or None when it names no branch."""
    value = raw.strip(REF_WHITESPACE)
    if value.startswith(_HEADS):
        value = value[len(_HEADS) :]
    elif value.startswith(_REFS):
        return None
    return value.strip("/") or None


def is_uploaded_archive(*, kind: str, metadata: Mapping[str, Any] | None) -> bool:
    """:func:`uploaded_archive_condition` in Python."""
    source_type = str((metadata or {}).get("source_type", "git")).strip(REF_WHITESPACE).lower()
    return kind in _GIT_SOURCE_KINDS and source_type != "git"


def is_baseline_scan(
    *,
    kind: str,
    metadata: Mapping[str, Any] | None,
    scan_ref: str | None,
    default_branch: str | None,
    requested_sha: str | None,
    scanned_sha: str | None,
    ref_tip_sha: str | None,
) -> bool:
    """Whether a scan is a baseline scan of its project (module docstring)."""
    if requested_sha is not None and (scanned_sha is None or scanned_sha != ref_tip_sha):
        return False
    meta = metadata or {}
    if is_uploaded_archive(kind=kind, metadata=meta):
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


def _trim(value: Any, characters: str = REF_WHITESPACE) -> ColumnElement[Any]:
    return func.btrim(value, literal(characters, String))


def _metadata(metadata: Any) -> Any:
    return func.coalesce(cast(metadata, JSONB), cast(literal("{}"), JSONB))


def _source_type(meta: Any) -> ColumnElement[Any]:
    """``str(meta.get("source_type", "git"))`` trimmed and lowered: an absent
    key is git, a JSON null reads "none", anything else its text."""
    return case(
        (~meta.has_key("source_type"), literal("git")),
        (func.jsonb_typeof(meta["source_type"]) == "null", literal("none")),
        else_=func.lower(_trim(meta["source_type"].astext)),
    )


def uploaded_archive_condition(*, kind: Any, metadata: Any) -> ColumnElement[bool]:
    """A source scan of an uploaded archive (``metadata.source_type`` other
    than ``git``), the scans :func:`baseline_scan_condition` never counts
    whatever ref they name. Never NULL. A pair whose succeeded scans are all
    such scans can never get a baseline scan by setting the default branch
    (stage 2b-12b, ``upload_only``)."""
    kind_text = cast(kind, String)
    fetched = or_(*(kind_text == name for name in sorted(_GIT_SOURCE_KINDS)))
    return func.coalesce(and_(fetched, _source_type(_metadata(metadata)) != "git"), false())


def baseline_scan_condition(
    *,
    kind: Any,
    metadata: Any,
    scan_ref: Any,
    default_branch: Any,
    pins: Any,
) -> ColumnElement[bool]:
    """:func:`is_baseline_scan` in SQL, over a scan's ``kind``, ``metadata``
    (JSONB), ``ref`` and its project's ``default_branch``. Never NULL.
    ``pins`` is ``Scan`` or an alias of it, for the three commit columns.

    Usually ``baseline_scan_condition(kind=Scan.kind,
    metadata=Scan.scan_metadata, scan_ref=Scan.ref,
    default_branch=Project.default_branch, pins=Scan)`` with the project
    joined.
    """
    meta = _metadata(metadata)
    # One ``<>`` per kind rather than ``NOT IN``: a list parameter is
    # expanded at execution, which a caller that renders the SQL itself
    # (an ``EXPLAIN``) cannot do.
    kind_text = cast(kind, String)
    not_fetched = and_(*(kind_text != name for name in sorted(_GIT_SOURCE_KINDS)))
    from_git = or_(not_fetched, _source_type(meta) == "git")
    # ``meta.get(...) is None``: absent, or a JSON null.
    fell_back = and_(
        meta.has_key("ref_fallback"), func.jsonb_typeof(meta["ref_fallback"]) != "null"
    )
    ref_absent = or_(~meta.has_key("ref"), func.jsonb_typeof(meta["ref"]) == "null")
    raw = _trim(meta["ref"].astext)
    branch = case(
        (func.left(raw, len(_HEADS)) == _HEADS, func.btrim(func.substr(raw, len(_HEADS) + 1), "/")),
        (func.left(raw, len(_REFS)) == _REFS, cast(literal(None), String)),
        else_=func.btrim(raw, "/"),
    )
    main = func.coalesce(func.nullif(_trim(default_branch), ""), literal("main"))
    named_main = func.coalesce(
        and_(
            func.jsonb_typeof(meta["ref"]) == "string",
            branch != "",
            branch == main,
            scan_ref == main,
        ),
        false(),
    )
    by_ref = case((ref_absent, scan_ref.is_(None)), else_=named_main)
    return func.coalesce(
        and_(current_result_candidate(pins), from_git, ~fell_back, by_ref), false()
    )


__all__ = [
    "REF_WHITESPACE",
    "baseline_scan_condition",
    "is_baseline_scan",
    "main_line_ref",
    "uploaded_archive_condition",
]
