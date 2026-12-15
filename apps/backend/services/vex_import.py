# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
VEX (Vulnerability Exploitability eXchange) import / consume service — v2.1
Track A (A2).

Reads an uploaded VEX document (OpenVEX or CycloneDX VEX, format auto-detected)
and auto-transitions the project's matching findings to the status the document
asserts, suppressing triage noise. This is the inverse of A1's exporter
(``services/vex_export.py``): re-importing a document that was produced by the
exporter is a no-op at the status level (round-trip stability).

Why a dedicated import service
------------------------------
The exporter maps the internal 7-state status onto each VEX dialect's closed
vocabulary. A2 needs the *reverse* maps, plus three things the exporter never
had to do:

1. **Match** each statement back to concrete ``vulnerability_findings`` rows in
   the project's latest scan, keyed by ``(vulnerability external_id, purl)``.
2. **Transition legally** — the status state machine
   (``vulnerability_service.STATUS_TRANSITIONS``) forbids jumping straight from
   ``new`` to ``not_affected``; the legal path is ``new → analyzing →
   not_affected``. We compute a multi-step path and apply each hop so the audit
   trail records every legal step (and so a future matrix change can't be
   silently bypassed by the importer).
3. **Record provenance** — the transitioned row gets ``analysis_source =
   'vex_import'`` and ``vex_origin`` (the document @id/serialNumber, author,
   timestamp, and the VEX status the statement carried) so the audit trail and
   the UI can distinguish an imported status from a manual one.

Reverse status mapping (VEX → internal)
---------------------------------------
The exporter's mapping is *lossy* (several internal states collapse onto one
VEX status — ``not_affected``/``false_positive``/``suppressed`` all export to
OpenVEX ``not_affected``). The reverse map therefore picks a single canonical
internal target per VEX status. The canonical targets are chosen so the
round-trip is stable for the common cases:

OpenVEX (statement ``status``):

    OpenVEX status         internal target
    --------------------   ----------------
    not_affected           not_affected
    affected               exploitable
    fixed                  fixed
    under_investigation    analyzing

CycloneDX-VEX (``analysis.state``):

    CycloneDX state        internal target
    --------------------   ----------------
    not_affected           not_affected
    false_positive         false_positive
    exploitable            exploitable
    resolved               fixed
    in_triage              analyzing

``under_investigation`` / ``in_triage`` map to ``analyzing`` (not ``new``):
``new`` is the discovery inbox state and there is no legal transition *into*
``new``; a VEX document asserting "still investigating" is best represented as
``analyzing``.

Statement → finding matching
----------------------------
A statement carries a vulnerability id (CVE/GHSA/OSV name) and one or more
product/affects refs (purls). We resolve:

  - the ``Vulnerability`` row by ``external_id`` (exact, case-sensitive — VEX
    ids are canonical), and
  - the ``ComponentVersion`` rows by ``purl_with_version`` within the project's
    latest scan,

then intersect against ``vulnerability_findings`` for that scan. A statement
that resolves to zero findings (unknown vuln OR unknown purl in this scan) is
skipped with a structured reason; a statement whose vuln matches but whose purl
matches multiple component-versions is applied to each matching finding.

Transition legality + permissions
----------------------------------
Each hop is validated through the same matrix the manual PATCH path uses
(``_assert_can_transition``). Two outcomes are *expected, non-fatal* during a
bulk import and are recorded as skips rather than aborting the whole document:

  - **already_at_target** — the finding is already in the asserted status
    (idempotency / round-trip no-op).
  - **illegal_transition** — no legal path exists from the current status to the
    target (e.g. ``fixed → exploitable`` is not in the matrix). The finding is
    left untouched and reported.

A ``forbidden_transition`` (the actor lacks the role for a hop, e.g. a
non-team-admin trying to land in ``suppressed``) is likewise recorded per
statement; but note the endpoint is team-admin gated as a whole, so this is a
defense-in-depth path, not the common case.

Atomicity
---------
The whole import runs in one transaction: we apply every legal transition, then
commit once. A parse failure raises before any DB write. Every hop writes one
audit row per finding, so a multi-hop transition (new → analyzing →
not_affected) yields two audit rows, the legal step trail. Each row's diff
carries ``vex_origin``: the document's format, id, author and time, the VEX
status of the statement and when it was imported.

Where the verdict is written (stage 2b, unit 2b-08b)
----------------------------------------------------
The verdict of a package finding lives on the scan's snapshot rows until the
pair ``(project, gate)`` is cut over, and on the finding layer's identity row
after (:mod:`services.sca_verdict`). The import matches statements against the
latest scan's snapshot rows as before, then, when anything matched, takes the
pair's judgment lock (the API wait, 503 with ``Retry-After`` when it runs out
or on a deadlock), reads the cutover state and each matched row's verdict
through the accessor (``scan_pinned``: the value a write checks a move from),
plans every statement in document order, and writes each hop through
:func:`services.sca_verdict.write_verdicts`, which writes the layer the pair's
state names and one explicit audit row per changed row.

On a cut-over pair two snapshot rows with one identity row share one verdict:
the second statement on it sees the first one's result. An archived project
refuses there (409), as every stage 2a write does. On a pair not cut over the
snapshot rows take the verdict as they always have, and an archived project's
findings still import.

``vex_origin`` fits the identity row's 4096-byte limit: each provenance string
is cut to 256 UTF-8 bytes, and an ``http(s)`` document id loses any embedded
credential, on both layers, so a document imports to the same provenance
before and after the cutover.
"""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import structlog
from sqlalchemy import and_, func, select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from core.audit import bind_audit_team
from core.config import security_finding_api_lock_timeout_seconds
from core.pii_mask import mask_git_url
from core.security import CurrentUser
from models import (
    ComponentVersion,
    Project,
    Scan,
    SecurityCheckJudgmentState,
    Vulnerability,
    VulnerabilityFinding,
)
from models.security_check_vocab import CHECK_TYPE_BY_SCAN_KIND
from services.gate_policy_service import statuses_requiring_approval
from services.sca_verdict import (
    VerdictChange,
    VerdictUnlinked,
    VexProvenance,
    verdict_view,
    write_verdicts,
)
from services.security_check_ingest_service import acquire_judgment_lock_async
from services.security_check_project_errors import (
    FindingBusy,
    FindingsProjectArchived,
    ProjectNotVisible,
)
from services.vulnerability_service import (
    STATUS_TRANSITIONS,
    VulnerabilityForbidden,
    VulnerabilityInvalidTransition,
    _assert_can_transition,
)

log = structlog.get_logger("vex_import.service")

J = SecurityCheckJudgmentState


# ---------------------------------------------------------------------------
# Limits (read at call time — CLAUDE.md core rule #11, no module-level env)
# ---------------------------------------------------------------------------


def _max_document_bytes() -> int:
    """Hard cap on the decoded VEX document size.

    A VEX document is small (one statement per finding); 8 MiB is generous and
    keeps a hostile multi-GB upload from exhausting memory during JSON parsing.
    Read at call time so an operator can override via ``VEX_IMPORT_MAX_BYTES``.
    """
    import os

    return int(os.getenv("VEX_IMPORT_MAX_BYTES", str(8 * 1024 * 1024)))


def _max_statements() -> int:
    """Cap on the number of statements/vulnerabilities processed per document.

    Bounds work + the size of the ``errors`` array against a pathological
    document with millions of tiny statements. Read at call time.

    10000 by default (was 100000, unit 2b-08b security review): every matched
    statement is written under the pair's judgment lock, and a document that
    moves one finding back and forth costs one accessor write and one
    immutable audit row per statement. About 90000 such statements fit the
    byte cap and held the lock for minutes. :func:`lock_budget_seconds`
    bounds the time; this bounds the rows.
    """
    import os

    return int(os.getenv("VEX_IMPORT_MAX_STATEMENTS", "10000"))


def lock_budget_seconds() -> int:
    """Longest time an import may hold the pair's judgment lock.

    The lock also stops the scan saves of the pair, which wait two minutes
    before they retry. An import that has not finished writing by then rolls
    back and answers 503 with ``Retry-After``. Fixed rather than configurable,
    like :func:`core.config.security_finding_api_lock_timeout_seconds`.
    """
    return 30


#: Most ids one ``IN`` list carries (asyncpg allows 32767 bind parameters per
#: statement). Every read and write over matched rows goes in chunks of this.
_IN_CHUNK = 5000


def _chunks(ids: Sequence[uuid.UUID]) -> list[list[uuid.UUID]]:
    size = max(1, _IN_CHUNK)
    return [list(ids[i : i + size]) for i in range(0, len(ids), size)]


# Cap on justification length we will persist from the document, mirroring the
# manual PATCH schema's ``max_length=4000``. Over-long impact statements are
# truncated, not rejected, so one verbose statement can't block the import.
_MAX_JUSTIFICATION_CHARS = 4000


# ---------------------------------------------------------------------------
# Domain exceptions (whole-document failures → RFC 7807 in the router)
# ---------------------------------------------------------------------------


class VEXImportError(Exception):
    """Base — each subclass carries an HTTP status used by the router."""

    status_code: int = 400
    title: str = "VEX Import Error"


class VEXImportTooLarge(VEXImportError):
    status_code = 413
    title = "VEX Document Too Large"


class VEXImportMalformed(VEXImportError):
    """422 — body is not valid JSON, or not a recognised VEX shape."""

    status_code = 422
    title = "Malformed VEX Document"


class VEXImportUnsupportedFormat(VEXImportError):
    """422 — JSON parsed but is neither OpenVEX nor CycloneDX VEX."""

    status_code = 422
    title = "Unsupported VEX Format"


# ---------------------------------------------------------------------------
# Reverse status maps (VEX → internal). Single source of truth for code + docs.
# ---------------------------------------------------------------------------

# OpenVEX statement ``status`` → internal target.
_OPENVEX_REVERSE_MAP: dict[str, str] = {
    "not_affected": "not_affected",
    "affected": "exploitable",
    "fixed": "fixed",
    "under_investigation": "analyzing",
}

# CycloneDX ``analysis.state`` → internal target.
_CYCLONEDX_REVERSE_MAP: dict[str, str] = {
    "not_affected": "not_affected",
    "false_positive": "false_positive",
    "exploitable": "exploitable",
    "resolved": "fixed",
    "in_triage": "analyzing",
}


# ---------------------------------------------------------------------------
# Parsed-statement value object
# ---------------------------------------------------------------------------


class _Statement:
    """A format-agnostic view of one VEX statement.

    ``vuln`` is the vulnerability id (CVE/GHSA/OSV name). ``products`` is the
    list of purls the statement applies to. ``target`` is the reverse-mapped
    internal status (or None if the VEX status was unmapped). ``justification``
    is the document's free-text rationale (impact_statement / analysis.detail).
    """

    __slots__ = ("vuln", "products", "vex_status", "target", "justification")

    def __init__(
        self,
        *,
        vuln: str | None,
        products: list[str],
        vex_status: str | None,
        target: str | None,
        justification: str | None,
    ) -> None:
        self.vuln = vuln
        self.products = products
        self.vex_status = vex_status
        self.target = target
        self.justification = justification


# ---------------------------------------------------------------------------
# Parsing + format detection (adversarial-input safe)
# ---------------------------------------------------------------------------


def _decode_json(raw: bytes) -> Any:
    """Decode UTF-8 + parse JSON, mapping every failure to VEXImportMalformed.

    Adversarial inputs handled here: non-UTF-8 bytes (incl. embedded null
    bytes that break the decoder), truncated/broken JSON, and a body that
    decodes to a non-object top level (a bare string / number / list at the
    OpenVEX root is not a valid document).
    """
    if len(raw) > _max_document_bytes():
        raise VEXImportTooLarge(
            f"VEX document exceeds the {_max_document_bytes()}-byte limit",
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise VEXImportMalformed("VEX document is not valid UTF-8") from exc
    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        # RecursionError guards a pathologically deeply-nested document — the
        # stdlib decoder recurses per nesting level. We surface it as a clean
        # 422 instead of a 500.
        raise VEXImportMalformed("VEX document is not valid JSON") from exc
    return parsed


def _as_str(value: Any) -> str | None:
    """Return ``value`` iff it is a non-empty string after stripping, else None.

    Adversarial-input guard: every field we read from the untrusted document is
    funnelled through this so a number / list / dict / null / whitespace-only
    string where a string was expected becomes ``None`` (→ a structured skip),
    never a crash and never a non-string slipping into a DB string column.
    """
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    return stripped or None


def _clean_justification(value: Any) -> str | None:
    """Sanitize a document free-text rationale for persistence.

    Strips control characters (CR/LF/null/other C0 except tab) that could be
    used for log injection or to smuggle a record separator, then truncates to
    the same 4000-char ceiling the manual PATCH schema enforces. Returns None
    for a non-string / empty value.

    Note: we do NOT HTML-escape here — the column stores raw analyst prose and
    the frontend is responsible for output encoding (React escapes by default).
    Stripping control chars is the storage-layer defense; XSS payloads that are
    plain printable text (``<script>...``) are stored verbatim and rendered
    inert by the UI's escaping, exactly as a manually-typed justification is.
    """
    if not isinstance(value, str):
        return None
    # Drop C0 control chars except TAB (\x09); this removes CR/LF (log/record
    # injection), NUL (Postgres TEXT cannot store \x00), and other control
    # bytes. We keep printable Unicode (incl. non-ASCII) intact.
    cleaned = "".join(
        ch for ch in value if ch == "\t" or (ord(ch) >= 0x20 and ord(ch) != 0x7F)
    ).strip()
    if not cleaned:
        return None
    return cleaned[:_MAX_JUSTIFICATION_CHARS]


def _clean_provenance(value: Any) -> str | None:
    """Sanitize a document provenance field (@id / author / serialNumber /
    timestamp) for persistence in the ``vex_origin`` JSONB column.

    Mirrors :func:`_clean_justification`'s control-character / NUL stripping —
    the *only* difference is there is no length cap (provenance fields are short
    identifiers, not free prose). ``_as_str`` alone only ``strip()``s the ends,
    so an *embedded* NUL (``\\x00``) or C0 control byte survives and a JSONB
    commit then fails with a Postgres ``DataError`` — which would abort the
    whole import (a 500) and break the per-statement partial-failure contract.

    Drops C0 control chars except TAB (\\x09): removes CR/LF (log/record
    injection), NUL (Postgres TEXT/JSONB cannot store \\x00), and DEL (\\x7f);
    keeps printable Unicode (incl. non-ASCII) intact. Returns None for a
    non-string / empty value.
    """
    if not isinstance(value, str):
        return None
    cleaned = "".join(
        ch for ch in value if ch == "\t" or (ord(ch) >= 0x20 and ord(ch) != 0x7F)
    ).strip()
    return cleaned or None


def _document_id(value: str | None) -> str | None:
    """An ``http(s)`` document id without its userinfo, query and fragment:
    a signed or tokenized download link carries its secret there, and the id
    is kept in audit rows nobody can edit. Any other id is kept as written."""
    masked = mask_git_url(value)
    if not masked:
        return masked
    try:
        parts = urlsplit(masked)
    except ValueError:
        return masked
    if parts.scheme.lower() not in ("http", "https"):
        return masked
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def _origin(fmt: str, *, doc_id: Any, author: Any, timestamp: Any) -> dict[str, Any]:
    """The document-level provenance, each field cleaned and capped
    (:func:`_cap_provenance`). An ``http(s)`` document id loses any userinfo,
    query and fragment (:func:`_document_id`): it lands in ``vex_origin`` and
    in the audit rows, which cannot be edited."""
    # Masked before the cap: a cut inside the userinfo would leave half a
    # credential that no longer parses as one.
    return {
        "format": fmt,
        "id": _cap_provenance(_document_id(_clean_provenance(doc_id))),
        "author": _cap_provenance(_clean_provenance(author)),
        "timestamp": _cap_provenance(_clean_provenance(timestamp)),
    }


def _detect_and_parse(doc: Any) -> tuple[str, list[_Statement], dict[str, Any]]:
    """Detect the VEX dialect and parse it into ``(format, statements, origin)``.

    ``origin`` is the document-level provenance (@id/serialNumber, author,
    timestamp) recorded onto every transitioned finding's ``vex_origin``.

    Raises:
      VEXImportMalformed       — top level is not a JSON object.
      VEXImportUnsupportedFormat — object parses but matches no known dialect.
    """
    if not isinstance(doc, dict):
        raise VEXImportMalformed("VEX document root must be a JSON object")

    # CycloneDX VEX: ``bomFormat == 'CycloneDX'``.
    if doc.get("bomFormat") == "CycloneDX":
        statements, origin = _parse_cyclonedx(doc)
        return "cyclonedx", statements, origin

    # OpenVEX: ``@context`` references openvex.dev, OR a ``statements`` array is
    # present alongside an ``@id`` / ``author``. We accept either signal so a
    # document that omits @context (some producers do) still parses.
    ctx = _as_str(doc.get("@context")) or ""
    if "openvex" in ctx.lower() or isinstance(doc.get("statements"), list):
        statements, origin = _parse_openvex(doc)
        return "openvex", statements, origin

    raise VEXImportUnsupportedFormat(
        "document is neither OpenVEX (statements[]) nor CycloneDX VEX (bomFormat)",
    )


def _parse_openvex(doc: dict[str, Any]) -> tuple[list[_Statement], dict[str, Any]]:
    raw_statements = doc.get("statements")
    if not isinstance(raw_statements, list):
        raise VEXImportMalformed("OpenVEX 'statements' must be an array")
    if len(raw_statements) > _max_statements():
        raise VEXImportTooLarge(
            f"OpenVEX document has more than {_max_statements()} statements",
        )

    origin = _origin(
        "openvex",
        doc_id=doc.get("@id"),
        author=doc.get("author"),
        timestamp=doc.get("timestamp"),
    )

    statements: list[_Statement] = []
    for raw in raw_statements:
        if not isinstance(raw, dict):
            # Malformed individual statement → a skip row, not a hard failure.
            statements.append(
                _Statement(vuln=None, products=[], vex_status=None, target=None, justification=None)
            )
            continue
        vuln_obj = raw.get("vulnerability")
        vuln = None
        if isinstance(vuln_obj, dict):
            vuln = _as_str(vuln_obj.get("name")) or _as_str(vuln_obj.get("@id"))
        else:
            vuln = _as_str(vuln_obj)

        products: list[str] = []
        raw_products = raw.get("products")
        if isinstance(raw_products, list):
            for p in raw_products:
                if isinstance(p, dict):
                    pid = _as_str(p.get("@id")) or _as_str(p.get("identifiers"))
                else:
                    pid = _as_str(p)
                if pid is not None:
                    products.append(pid)

        vex_status = _as_str(raw.get("status"))
        target = _OPENVEX_REVERSE_MAP.get(vex_status) if vex_status else None
        justification = _clean_justification(raw.get("impact_statement"))

        statements.append(
            _Statement(
                vuln=vuln,
                products=products,
                vex_status=vex_status,
                target=target,
                justification=justification,
            )
        )
    return statements, origin


def _parse_cyclonedx(doc: dict[str, Any]) -> tuple[list[_Statement], dict[str, Any]]:
    raw_vulns = doc.get("vulnerabilities")
    if not isinstance(raw_vulns, list):
        raise VEXImportMalformed("CycloneDX 'vulnerabilities' must be an array")
    if len(raw_vulns) > _max_statements():
        raise VEXImportTooLarge(
            f"CycloneDX document has more than {_max_statements()} vulnerabilities",
        )

    metadata = doc.get("metadata")
    timestamp = None
    author = None
    if isinstance(metadata, dict):
        timestamp = metadata.get("timestamp")
        # CycloneDX has no single author; use the first tool name if present.
        # Up to spec 1.4 ``tools`` is a list of tools; from 1.5 it is an
        # object whose ``components`` lists them (what Trivy 0.76 writes).
        tools = metadata.get("tools")
        if isinstance(tools, dict):
            tools = tools.get("components")
        if isinstance(tools, list) and tools and isinstance(tools[0], dict):
            author = tools[0].get("name")

    origin = _origin(
        "cyclonedx",
        doc_id=doc.get("serialNumber"),
        author=author,
        timestamp=timestamp,
    )

    statements: list[_Statement] = []
    for raw in raw_vulns:
        if not isinstance(raw, dict):
            statements.append(
                _Statement(vuln=None, products=[], vex_status=None, target=None, justification=None)
            )
            continue
        vuln = _as_str(raw.get("id"))

        products = []
        affects = raw.get("affects")
        if isinstance(affects, list):
            for a in affects:
                if isinstance(a, dict):
                    ref = _as_str(a.get("ref"))
                else:
                    ref = _as_str(a)
                if ref is not None:
                    products.append(ref)

        analysis = raw.get("analysis")
        vex_status = None
        justification = None
        if isinstance(analysis, dict):
            vex_status = _as_str(analysis.get("state"))
            justification = _clean_justification(analysis.get("detail"))
        target = _CYCLONEDX_REVERSE_MAP.get(vex_status) if vex_status else None

        statements.append(
            _Statement(
                vuln=vuln,
                products=products,
                vex_status=vex_status,
                target=target,
                justification=justification,
            )
        )
    return statements, origin


# ---------------------------------------------------------------------------
# Matching helpers
# ---------------------------------------------------------------------------


async def _gate_of_scan(
    session: AsyncSession, *, project_id: uuid.UUID, scan_id: uuid.UUID
) -> str | None:
    """The package gate (``sca`` or ``container``) of the project's scan, or
    None when the scan is not the project's or its kind names no gate. The
    gate and the project make the pair whose verdicts the import writes."""
    kind = (
        await session.execute(
            select(Scan.kind).where(Scan.id == scan_id, Scan.project_id == project_id)
        )
    ).scalar_one_or_none()
    if kind is None:
        return None
    return CHECK_TYPE_BY_SCAN_KIND.get(str(kind))


async def _load_findings_index(
    session: AsyncSession, *, project_id: uuid.UUID, scan_id: uuid.UUID
) -> dict[tuple[str, str], list[uuid.UUID]]:
    """Build a ``(cve_external_id, purl) → [snapshot row ids]`` index for the scan.

    One query loads every finding id in the latest scan with its CVE id and
    purl so matching is O(1) per statement (no per-statement round-trip). The
    value is a *list* because the same (cve, purl) pair maps to one finding
    under the uq constraint, but we keep a list to surface an
    ``ambiguous_match`` if a data anomaly ever produces duplicates.

    Only ids: the verdict is read under the judgment lock, through the
    accessor (:func:`_current_verdicts`). The scan is the project's own twice
    over: the caller authorized the project and the query repeats the
    project condition, so a statement naming another project's component
    finds nothing here, whatever it names.
    """
    stmt = (
        select(
            VulnerabilityFinding.id,
            Vulnerability.external_id.label("cve_id"),
            ComponentVersion.purl_with_version.label("purl"),
        )
        .select_from(VulnerabilityFinding)
        .join(Scan, Scan.id == VulnerabilityFinding.scan_id)
        .join(Vulnerability, Vulnerability.id == VulnerabilityFinding.vulnerability_id)
        .join(
            ComponentVersion,
            ComponentVersion.id == VulnerabilityFinding.component_version_id,
        )
        .where(VulnerabilityFinding.scan_id == scan_id, Scan.project_id == project_id)
    )
    result = await session.execute(stmt)
    index: dict[tuple[str, str], list[uuid.UUID]] = {}
    for finding_id, cve_id, purl in result.all():
        if cve_id is None or purl is None:
            continue
        index.setdefault((cve_id, purl), []).append(finding_id)
    return index


async def _known_cve_ids(
    session: AsyncSession, *, project_id: uuid.UUID, scan_id: uuid.UUID
) -> set[str]:
    """All CVE ids that have at least one finding in the scan.

    Lets us distinguish ``unknown_vulnerability`` (CVE not in scan at all) from
    ``unknown_component`` (CVE present, but not on the statement's purl) for a
    precise skip reason.
    """
    stmt = (
        select(Vulnerability.external_id)
        .select_from(VulnerabilityFinding)
        .join(Scan, Scan.id == VulnerabilityFinding.scan_id)
        .join(Vulnerability, Vulnerability.id == VulnerabilityFinding.vulnerability_id)
        .where(VulnerabilityFinding.scan_id == scan_id, Scan.project_id == project_id)
        .distinct()
    )
    result = await session.execute(stmt)
    return {row[0] for row in result.all() if row[0] is not None}


@dataclass(frozen=True)
class _Verdict:
    """A matched snapshot row's verdict as the write will check it."""

    status: str
    #: The row the verdict lives on: the identity row on a cut-over pair, the
    #: snapshot row otherwise. Two snapshot rows with one identity row share
    #: one verdict, so a second statement on it sees the first one's result.
    subject: uuid.UUID


async def _current_verdicts(
    session: AsyncSession,
    snapshot_ids: Sequence[uuid.UUID],
    *,
    lock_snapshots: bool = False,
) -> dict[uuid.UUID, _Verdict]:
    """Each matched row's verdict, read through the accessor under the lock.

    ``scan_pinned`` is the value the accessor's write checks a move from: the
    snapshot row's ``status`` before the cutover, the identity row's
    ``coalesce(verdict_status, 'new')`` after it (never the lifecycle, so an
    automatically resolved finding still takes a person's verdict).

    ``lock_snapshots`` (a pair not cut over) first locks the snapshot rows
    ``FOR UPDATE`` in id order: until unit 2b-08a moves the SCA triage API
    onto the judgment lock, that API writes the same rows without it, and a
    change between this read and the write would refuse the import. The row
    lock wait is bounded by the ``lock_timeout`` the judgment lock set.
    """
    ordered = sorted(set(snapshot_ids))
    if lock_snapshots:
        for chunk in _chunks(ordered):
            await session.execute(
                select(VulnerabilityFinding.id)
                .where(VulnerabilityFinding.id.in_(chunk))
                .order_by(VulnerabilityFinding.id)
                .with_for_update()
            )
    view = verdict_view("scan_pinned", name="vex_import_verdict")
    rows: list[Any] = []
    for chunk in _chunks(ordered):
        rows.extend(
            (
                await session.execute(
                    select(
                        view.c.vulnerability_finding_id,
                        view.c.status,
                        view.c.cut_over,
                        view.c.security_finding_id,
                    ).where(view.c.vulnerability_finding_id.in_(chunk))
                )
            ).all()
        )
    verdicts: dict[uuid.UUID, _Verdict] = {}
    for row in rows:
        subject = row.vulnerability_finding_id
        if row.cut_over:
            if row.security_finding_id is None:
                # The cutover and the save link every row of a cut-over pair;
                # the accessor refuses to write an unlinked one.
                log.error("vex_import.unlinked_snapshot_row", snapshot_id=str(subject))
                raise VerdictUnlinked(f"scan finding {subject} has no finding of its pair")
            subject = row.security_finding_id
        verdicts[row.vulnerability_finding_id] = _Verdict(status=str(row.status), subject=subject)
    return verdicts


# ---------------------------------------------------------------------------
# Transition pathfinding
# ---------------------------------------------------------------------------


def _legal_path(current: str, target: str) -> list[str] | None:
    """Shortest legal transition path ``current → … → target`` (excl. current).

    BFS over ``STATUS_TRANSITIONS``. Returns the list of intermediate+final
    states to step through, ``[]`` if already at target (no-op), or ``None`` if
    no legal path exists.

    The matrix forbids direct ``new → not_affected``; BFS finds
    ``[analyzing, not_affected]`` so the importer applies the two legal hops and
    the audit trail records both. The path is bounded by the 7-state graph so
    BFS is trivial and always terminates.
    """
    if current == target:
        return []
    # BFS; predecessors map reconstructs the path.
    from collections import deque

    visited = {current}
    queue: deque[str] = deque([current])
    pred: dict[str, str] = {}
    while queue:
        node = queue.popleft()
        for nxt in STATUS_TRANSITIONS.get(node, frozenset()):
            if nxt in visited:
                continue
            visited.add(nxt)
            pred[nxt] = node
            if nxt == target:
                # Reconstruct path from target back to (but excluding) current.
                path = [target]
                cur = target
                while pred.get(cur) != current:
                    cur = pred[cur]
                    path.append(cur)
                path.reverse()
                return path
            queue.append(nxt)
    return None


# ---------------------------------------------------------------------------
# Result accumulator
# ---------------------------------------------------------------------------


class _Result:
    """Mutable summary accumulated while applying statements."""

    def __init__(self) -> None:
        self.matched = 0
        self.applied = 0
        self.skipped = 0
        self.errors: list[dict[str, Any]] = []

    def skip(
        self,
        *,
        vuln: str | None,
        product: str | None,
        reason: str,
        detail: str,
    ) -> None:
        self.skipped += 1
        self.errors.append(
            {"vulnerability": vuln, "product": product, "reason": reason, "detail": detail}
        )


# ---------------------------------------------------------------------------
# Plan one finding transition
# ---------------------------------------------------------------------------


def _plan_transition(
    current: str,
    *,
    statement: _Statement,
    actor: CurrentUser,
    team_id: uuid.UUID,
    result: _Result,
    approval_required: frozenset[str],
) -> list[str] | None:
    """The legal path from ``current`` to ``statement.target``, or None after
    recording why the finding is not moved.

    Increments ``result.matched`` (the finding resolved) and either
    ``result.applied`` (a path to walk) or records a skip. Nothing is
    written here: :func:`_apply_moves` writes the hops through the verdict
    accessor once every statement is planned.
    """
    result.matched += 1
    target = statement.target
    if target is None:
        # Fail-closed invariant guard. The caller already skips statements with
        # an unmapped status before reaching here, so this is unreachable in
        # normal flow — but an ``assert`` is stripped under ``python -O``, which
        # would let a ``None`` target slip into ``_legal_path`` and raise deeper.
        # Record a structured skip and return so the contract (one bad statement
        # never aborts the import) holds even in an optimized build.
        result.skip(
            vuln=statement.vuln,
            product=_first_product(statement),
            reason="unmapped_status",
            detail=f"VEX status {statement.vex_status!r} has no internal mapping",
        )
        return None

    path = _legal_path(current, target)

    if path == []:
        # Idempotent no-op — already at target. Round-trip stability.
        result.skip(
            vuln=statement.vuln,
            product=_first_product(statement),
            reason="already_at_target",
            detail=f"finding already in status {target!r}",
        )
        return None

    if path is None:
        result.skip(
            vuln=statement.vuln,
            product=_first_product(statement),
            reason="illegal_transition",
            detail=f"no legal path from {current!r} to {target!r}",
        )
        return None

    # A status the organization put behind a second person is not reachable by
    # importing a document either. Checked here rather than only on the two
    # transition endpoints because an unguarded importer would be the easiest
    # way around the control, and a bulk one: a single upload could close every
    # finding in a project.
    gated = sorted(set(path) & approval_required)
    if gated:
        result.skip(
            vuln=statement.vuln,
            product=_first_product(statement),
            reason="approval_required",
            detail=(
                f"{', '.join(gated)} needs a second person to agree; "
                f"open a request instead of importing it"
            ),
        )
        return None

    # Validate every hop's role policy before anything is written, so a
    # forbidden hop (e.g. landing in 'suppressed' without team_admin) leaves
    # the finding untouched rather than half-transitioned.
    step_from = current
    for step_to in path:
        try:
            _assert_can_transition(
                actor,
                current_status=step_from,
                target_status=step_to,
                team_id=team_id,
            )
        except VulnerabilityForbidden:
            result.skip(
                vuln=statement.vuln,
                product=_first_product(statement),
                reason="forbidden_transition",
                detail=f"actor lacks role to transition into {step_to!r}",
            )
            return None
        except VulnerabilityInvalidTransition:
            # _legal_path already guaranteed legality; this only fires if the
            # matrix and BFS disagree (programming error). Treat defensively.
            result.skip(
                vuln=statement.vuln,
                product=_first_product(statement),
                reason="illegal_transition",
                detail=f"matrix rejected {step_from!r} → {step_to!r}",
            )
            return None
        step_from = step_to

    result.applied += 1
    return path


def _first_product(statement: _Statement) -> str | None:
    return statement.products[0] if statement.products else None


# ---------------------------------------------------------------------------
# Write the planned moves through the verdict accessor
# ---------------------------------------------------------------------------

#: ``analysis_source`` of an imported verdict.
ANALYSIS_SOURCE = "vex_import"

#: Longest provenance string kept in ``vex_origin``, in UTF-8 bytes. The
#: identity row holds the object in at most 4096 bytes of JSON text
#: (migration 0110); four free-text fields at this size, each doubled by JSON
#: escaping at worst, stay well inside it with the fixed keys.
_MAX_PROVENANCE_BYTES = 256


def _cap_provenance(value: str | None) -> str | None:
    """Cut a provenance string to :data:`_MAX_PROVENANCE_BYTES` on a character
    boundary. A provenance field names a document, a person or a time; a
    longer one is not an identifier and would not fit the identity row."""
    if value is None:
        return None
    encoded = value.encode("utf-8")
    if len(encoded) <= _MAX_PROVENANCE_BYTES:
        return value
    return encoded[:_MAX_PROVENANCE_BYTES].decode("utf-8", errors="ignore")


def _vex_origin(origin: dict[str, Any], statement: _Statement, now: datetime) -> dict[str, Any]:
    """What ``vex_origin`` records for one statement: the document (format,
    id, author, time), the VEX status the statement carried and when it was
    imported. The audit row of every hop carries it, so the trail says whose
    document moved the finding."""
    return {
        **origin,
        # ``vex_status`` also lands in the JSONB column, so it gets the same
        # control-char / NUL stripping as the origin provenance fields — an
        # embedded NUL here would likewise fail the JSONB commit.
        "vex_status": _cap_provenance(_clean_provenance(statement.vex_status)),
        "imported_at": now.isoformat(),
    }


@dataclass(frozen=True)
class _Move:
    """One planned walk of one finding from ``current`` along ``path``."""

    snapshot_id: uuid.UUID
    subject: uuid.UUID
    current: str
    path: tuple[str, ...]
    statement: _Statement


async def _apply_moves(
    session: AsyncSession,
    moves: Sequence[_Move],
    *,
    project_id: uuid.UUID,
    check_type: str,
    actor: CurrentUser,
    origin: dict[str, Any],
    now: datetime,
    deadline: float,
) -> int:
    """Write every hop of every move through :func:`write_verdicts`, in the
    order the statements planned them, and return the number of hops written.

    Each hop is one legal transition and one audit row per finding, written
    by the accessor on the layer the pair's cutover state names. A finding
    two statements move is moved by the first, then by the second (rounds),
    as the statements were planned. Within a round, rows taking the same hop
    from the same status with the same provenance share one call, so the
    statement count follows the distinct statements, not the findings.
    ``expected`` is the status the plan started from: the judgment lock has
    been held since that read, so a mismatch is a broken plan and refuses the
    whole import rather than writing over it.

    Before each write the lock budget is checked (:func:`_within_budget`), and
    a single statement is bounded by the ``statement_timeout`` the lock set.
    """
    rounds: list[list[_Move]] = []
    seen: dict[uuid.UUID, int] = {}
    for move in moves:
        index = seen.get(move.subject, 0)
        seen[move.subject] = index + 1
        if index == len(rounds):
            rounds.append([])
        rounds[index].append(move)

    hops = 0
    for round_moves in rounds:
        longest = max(len(move.path) for move in round_moves)
        for step in range(longest):
            groups: dict[tuple[Any, ...], list[uuid.UUID]] = {}
            changes: dict[tuple[Any, ...], VerdictChange] = {}
            for move in round_moves:
                if step >= len(move.path):
                    continue
                source = move.current if step == 0 else move.path[step - 1]
                target = move.path[step]
                final = step == len(move.path) - 1
                justification = move.statement.justification if final else None
                vex_origin = _vex_origin(origin, move.statement, now)
                key = (
                    source,
                    target,
                    justification,
                    json.dumps(vex_origin, sort_keys=True),
                )
                if key not in changes:
                    changes[key] = VerdictChange(
                        target=target,
                        analyst_id=actor.id,
                        justification=justification,
                        vex=VexProvenance(analysis_source=ANALYSIS_SOURCE, vex_origin=vex_origin),
                        expected=source,
                    )
                groups.setdefault(key, []).append(move.snapshot_id)
            for key, snapshot_ids in groups.items():
                for chunk in _chunks(snapshot_ids):
                    await _within_budget(session, deadline)
                    written = await write_verdicts(
                        session,
                        project_id=project_id,
                        check_type=check_type,
                        snapshot_ids=chunk,
                        change=changes[key],
                        now=now,
                    )
                    hops += sum(1 for w in written if w.changed)
    return hops


#: The clock of the lock budget, replaceable in tests.
_clock = time.monotonic


async def _within_budget(session: AsyncSession, deadline: float) -> None:
    """Refuse to write on once the lock budget is spent: roll back what the
    import wrote so far (and the lock) and answer 503."""
    if _clock() > deadline:
        await session.rollback()
        log.warning("vex_import.lock_budget_spent", budget_seconds=lock_budget_seconds())
        raise FindingBusy()


async def _lock_pair(
    session: AsyncSession,
    *,
    project_id: uuid.UUID,
    team_id: uuid.UUID,
    check_type: str,
) -> bool:
    """Take the pair's judgment lock and answer whether the pair is cut over.

    The same lock the accessor's write, the scan save and the cutover take,
    so the cutover state read here holds until the import commits, and a
    verdict read here cannot change before it is written. The wait is the
    API's (:func:`core.config.security_finding_api_lock_timeout_seconds`);
    a wait that runs out or a deadlock rolls back and raises
    :class:`FindingBusy` (503 with ``Retry-After``).

    The project row is read ``FOR SHARE`` under the lock, so an archive or a
    move to another group waits for the import. A project that moved while
    the request waited answers as not visible (404): the caller was
    authorized against the old group. On a cut-over pair an archived project
    refuses (409), as every stage 2a write does; a pair not cut over keeps
    today's answer.
    """
    try:
        await acquire_judgment_lock_async(
            session,
            project_id,
            check_type,
            timeout_seconds=security_finding_api_lock_timeout_seconds(),
        )
        row = (
            await session.execute(
                select(Project.group_id, Project.archived_at, J.sca_verdict_cutover_at)
                .select_from(Project)
                .outerjoin(J, and_(J.project_id == Project.id, J.check_type == check_type))
                .where(Project.id == project_id)
                .with_for_update(read=True, of=Project)
            )
        ).one_or_none()
    except DBAPIError as exc:
        if _is_busy(exc):
            await session.rollback()
            raise FindingBusy() from exc
        raise
    if row is None or row.group_id != team_id:
        await session.rollback()
        raise ProjectNotVisible()
    cut_over = row.sca_verdict_cutover_at is not None
    if cut_over and row.archived_at is not None:
        await session.rollback()
        raise FindingsProjectArchived()
    return cut_over


async def _archived_and_cut_over(
    session: AsyncSession, *, project_id: uuid.UUID, check_type: str
) -> bool:
    """The refusal :func:`_lock_pair` gives, for an import that writes nothing
    and so takes no lock."""
    row = (
        await session.execute(
            select(Project.archived_at, J.sca_verdict_cutover_at)
            .select_from(Project)
            .outerjoin(J, and_(J.project_id == Project.id, J.check_type == check_type))
            .where(Project.id == project_id)
        )
    ).one_or_none()
    return (
        row is not None and row.archived_at is not None and row.sca_verdict_cutover_at is not None
    )


#: ``lock_not_available``, ``deadlock_detected`` and ``query_canceled`` (the
#: lock budget's ``statement_timeout``): all answer 503.
_BUSY_SQLSTATES = frozenset({"55P03", "40P01", "57014"})


def _is_busy(exc: DBAPIError) -> bool:
    return getattr(getattr(exc, "orig", None), "sqlstate", None) in _BUSY_SQLSTATES


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


async def import_vex(
    session: AsyncSession,
    *,
    project: Project,
    raw: bytes,
    actor: CurrentUser,
    now: datetime | None = None,
) -> dict[str, Any]:
    """
    Consume an uploaded VEX document, transitioning matching findings.

    ``project`` is the already-loaded, already-authorized project (the router
    runs IDOR + team-admin gating before calling us). ``raw`` is the raw
    uploaded bytes. Returns a summary dict shaped to
    :class:`schemas.vex_import.VEXImportSummary`.

    Raises (whole-document failures → RFC 7807 in the router):
      - VEXImportTooLarge          (413) — body / statement-count over the cap.
      - VEXImportMalformed         (422) — not UTF-8 / not JSON / wrong root.
      - VEXImportUnsupportedFormat (422) — JSON but no known VEX dialect.
      - ProjectNotVisible          (404): the project moved to another group
                                           while the import waited for the lock.
      - FindingsProjectArchived    (409): the pair is cut over and the project
                                           is archived.
      - FindingBusy                (503): the judgment lock was not free in
                                           time, or a deadlock.

    Per-statement problems (unknown vuln/purl, illegal transition, no-op) are
    NOT raised — they are recorded in the returned summary's ``errors`` list so
    one bad statement never aborts the whole import.
    """
    now = now or datetime.now(tz=UTC)

    # Capture the project's identifiers as plain locals up-front. After the
    # commit/rollback below the `project` ORM instance is expired (default
    # ``expire_on_commit``), so a later ``project.id`` access would trigger a
    # *synchronous* lazy reload — which blows up under asyncpg
    # (MissingGreenlet). Reading them now (the instance is live) avoids that.
    project_id = project.id
    team_id = project.team_id

    # Resolved once for the whole document rather than per statement: it is one
    # project, so the answer cannot differ between statements, and a policy
    # lookup per statement would put a query in the middle of a loop that
    # already runs the length of an uploaded file.
    approval_required = await statuses_requiring_approval(session, project_id)

    doc = _decode_json(raw)
    fmt, statements, origin = _detect_and_parse(doc)

    result = _Result()

    scan_id = project.latest_scan_id
    check_type = (
        await _gate_of_scan(session, project_id=project_id, scan_id=scan_id)
        if scan_id is not None
        else None
    )
    # Empty / no-scan project: nothing to match. Return a valid summary.
    if scan_id is None or check_type is None:
        # Every statement is unmatchable; record an explicit reason per row so
        # the analyst sees why nothing applied.
        for st in statements[: _max_statements()]:
            result.skip(
                vuln=st.vuln,
                product=_first_product(st),
                reason="unknown_vulnerability",
                detail="project has no completed scan to match against",
            )
        await session.rollback()
        return _summary(fmt, result)

    index = await _load_findings_index(session, project_id=project_id, scan_id=scan_id)
    known_cves = await _known_cve_ids(session, project_id=project_id, scan_id=scan_id)

    # Bind the project's team into the audit context: the accessor's audit
    # rows carry it. user_id / request_id are already bound by
    # get_current_user + the request-id middleware.
    bind_audit_team(team_id)

    # First pass, without the lock: resolve each statement to snapshot rows or
    # to a skip, in document order. Nothing here depends on a verdict.
    events: list[tuple[_Statement, uuid.UUID | None, dict[str, Any] | None]] = []

    def skip(st: _Statement, product: str | None, reason: str, detail: str) -> None:
        events.append(
            (
                st,
                None,
                {"vuln": st.vuln, "product": product, "reason": reason, "detail": detail},
            )
        )

    for st in statements:
        # Malformed individual statement (non-dict in the array).
        if st.vuln is None:
            skip(
                st,
                _first_product(st),
                "malformed_statement",
                "statement has no resolvable vulnerability id",
            )
            continue
        if st.vex_status is None:
            skip(
                st,
                _first_product(st),
                "malformed_statement",
                "statement has no status/analysis.state",
            )
            continue
        if st.target is None:
            skip(
                st,
                _first_product(st),
                "unmapped_status",
                f"VEX status {st.vex_status!r} has no internal mapping",
            )
            continue
        if not st.products:
            skip(st, None, "unknown_component", "statement carries no product/affects ref")
            continue

        cve_known = st.vuln in known_cves
        for purl in st.products:
            found = index.get((st.vuln, purl), [])
            if not found:
                # Distinguish "CVE not in scan" from "CVE present, wrong purl".
                if not cve_known:
                    skip(
                        st,
                        purl,
                        "unknown_vulnerability",
                        f"{st.vuln} has no finding in the latest scan",
                    )
                else:
                    skip(
                        st,
                        purl,
                        "unknown_component",
                        f"{st.vuln} has no finding on {purl} in the latest scan",
                    )
                continue
            if len(found) > 1:
                skip(
                    st,
                    purl,
                    "ambiguous_match",
                    f"{st.vuln} on {purl} matched {len(found)} findings",
                )
                continue
            events.append((st, found[0], None))

    matched_ids = sorted({sid for _, sid, _ in events if sid is not None})
    moves: list[_Move] = []
    hops = 0
    if matched_ids:
        # Second pass, under the pair's judgment lock: plan each matched row
        # from the verdict the accessor's write will check, in document order,
        # then write the moves through the accessor.
        cut_over = await _lock_pair(
            session, project_id=project_id, team_id=team_id, check_type=check_type
        )
        try:
            deadline = _clock() + lock_budget_seconds()
            await session.execute(
                select(
                    func.set_config("statement_timeout", f"{lock_budget_seconds() * 1000}ms", True)
                )
            )
            verdicts = await _current_verdicts(session, matched_ids, lock_snapshots=not cut_over)
            status_of = {v.subject: v.status for v in verdicts.values()}
            for st, snapshot_id, skipped in events:
                if snapshot_id is None:
                    assert skipped is not None
                    result.skip(**skipped)
                    continue
                verdict = verdicts[snapshot_id]
                current = status_of[verdict.subject]
                path = _plan_transition(
                    current,
                    statement=st,
                    actor=actor,
                    team_id=team_id,
                    result=result,
                    approval_required=approval_required,
                )
                if path:
                    moves.append(
                        _Move(
                            snapshot_id=snapshot_id,
                            subject=verdict.subject,
                            current=current,
                            path=tuple(path),
                            statement=st,
                        )
                    )
                    status_of[verdict.subject] = path[-1]
            if moves:
                hops = await _apply_moves(
                    session,
                    moves,
                    project_id=project_id,
                    check_type=check_type,
                    actor=actor,
                    origin=origin,
                    now=now,
                    deadline=deadline,
                )
        except DBAPIError as exc:
            # A row lock that was not free in time, a deadlock, or a statement
            # that ran past the lock budget: nothing is kept, answer 503.
            if _is_busy(exc):
                await session.rollback()
                raise FindingBusy() from exc
            raise
    else:
        # Nothing to write, so no lock to wait for; an archived project of a
        # cut-over pair still refuses, as it does when something matched.
        if await _archived_and_cut_over(session, project_id=project_id, check_type=check_type):
            await session.rollback()
            raise FindingsProjectArchived()
        for _, _, skipped in events:
            assert skipped is not None
            result.skip(**skipped)

    if moves:
        await session.commit()
    else:
        # No DB writes; nothing to commit. Roll back any read-only state (and
        # the judgment lock) so the session is clean for the next request.
        await session.rollback()

    log.info(
        "vex_imported",
        project_id=str(project_id),
        scan_id=str(scan_id),
        check_type=check_type,
        format=fmt,
        matched=result.matched,
        applied=result.applied,
        skipped=result.skipped,
        hops=hops,
        statements=len(statements),
        actor_id=str(actor.id),
        team_id=str(team_id),
    )

    return _summary(fmt, result)


def _summary(fmt: str, result: _Result) -> dict[str, Any]:
    return {
        "format": fmt,
        "matched": result.matched,
        "applied": result.applied,
        "skipped": result.skipped,
        "errors": result.errors,
    }


__all__ = [
    "ANALYSIS_SOURCE",
    "VEXImportError",
    "VEXImportMalformed",
    "VEXImportTooLarge",
    "VEXImportUnsupportedFormat",
    "import_vex",
]
