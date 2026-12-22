# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
CISA KEV catalog refresh — daily Celery beat.

Pulls the public CISA KEV (Known Exploited Vulnerabilities) JSON feed via
:func:`integrations.kev_feed.fetch_kev_catalog` and reconciles the catalog
``vulnerabilities`` table's KEV columns (migration 0034):

  * A row whose ``external_id`` appears in the feed gets ``kev=true`` plus
    ``kev_date_added`` / ``kev_due_date`` from the feed entry — UPDATE only
    when something actually changed, so an unchanged catalog is a pure read.
  * A row currently ``kev=true`` whose CVE has DROPPED out of the feed is
    delisted: ``kev=false``, both dates NULLed. CISA does occasionally remove
    entries (withdrawn CVEs, vendor disputes), so the flag must track the
    feed in both directions.

Why full-set comparison, no batching knob:
  The CISA catalog is ~1,600 CVEs and our ``kev=true`` population is bounded
  by it (partial index ``ix_vulnerabilities_kev`` makes the delist SELECT a
  tiny index scan). Two bounded queries + in-Python diff per tick is simpler
  and cheaper than a cursor loop; there is nothing to tune, so no batch-size
  env var exists (contrast with the 600k-row sweep in
  ``vulnerability_catalog_refresh``).

Idempotency:
  Re-running against the same feed is a no-op — every write is guarded by a
  changed-value check, so the second run reports ``listed=0, delisted=0``.
  There is no watermark state; each tick reconciles from scratch.

Failure isolation:
  A feed failure (network, HTTP error, oversized/garbage body — all surfaced
  as :class:`integrations.kev_feed.KevFeedUnavailable`) logs a WARNING and
  returns a skipped summary; existing KEV flags are left untouched (a
  transient CISA outage must not mass-delist the catalog). The task never
  raises into the beat.

Air-gapped deployments:
  ``KEV_REFRESH_ENABLED=false`` short-circuits before any network attempt.
  ``KEV_FEED_URL`` can alternatively point at an internal mirror (same
  pattern as ``TRIVY_DB_REPOSITORY``).

Full KEV list (stage 3, unit 3-03):
  After the catalogue pass commits, the same parsed feed is stored whole in
  ``kev_catalog_entries`` (migration 0120): every entry upserted, every entry
  the feed dropped deleted, in one transaction of its own. The catalogue
  pass above creates no ``vulnerabilities`` rows and this step does not
  either; the list is a separate table so that KEV reaches upload-only CVEs
  (D3-10) without a feed or an upload ever adding rows to the shared
  catalogue. The list step runs only past the same gates as the catalogue
  pass (enabled, feed parsed, sanity floor), so a bad feed leaves the old
  list in place. Feed ids that are not CVE ids are left out and counted.
  Below the relative floor (fewer valid ids than 90% of the stored list) the
  tick upserts but deletes nothing from the list and delists nothing in the
  catalogue. A store failure, or the relative floor, is reported in
  ``kev_list_result``, logged, and written to ``kev_sync_state`` as a skipped
  tick with that reason, so the panel does not show "synced"; neither undoes
  the committed catalogue listing. The tick then counts the
  unresolved findings whose ``vulnerability_ref`` is an alias (GHSA and
  other non-CVE ids, which the catalogue cannot map to a CVE) for the log
  summary; see ``services.vulnerability_ref_resolution``.

Status row (Phase C — admin KEV panel):
  Every tick ends by UPSERTing the single ``kev_sync_state`` row (migration
  0035) with its outcome — the admin/health KEV panel's only durable source
  (``services.kev_health_service`` reads it). Writer contract lives in
  ``models/kev_sync_state.py``: a skipped tick touches only ``last_result``
  / ``skipped_reason`` / ``updated_at``; ``last_synced_at`` and the counters
  keep their last-good values. The write is best-effort — it runs after the
  reconcile session committed and a failure degrades to a WARNING.

CLAUDE.md compliance:
  - Core rule #3: the feed download sits behind a Celery task; no request
    path ever fetches it synchronously.
  - Core rule #11: URL / toggle / timeout are read via ``core.config``
    accessors at call time, never cached at module level.
  - §5 logging: structlog JSON, one summary event per tick; per-row changes
    are counted, not individually logged.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime
from typing import Any, cast

import structlog
from sqlalchemy import String, Table, any_, bindparam, delete, func, select, text
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.dialects.postgresql import insert as pg_insert

from core.config import kev_refresh_enabled
from integrations.kev_feed import KevEntry, KevFeedUnavailable, fetch_kev_catalog
from models import KevCatalogEntry, KevSyncState, Vulnerability
from models.sync_state import (
    SYNC_SKIPPED_BELOW_RELATIVE_FLOOR,
    SYNC_SKIPPED_DISABLED,
    SYNC_SKIPPED_FEED_BELOW_SANITY_FLOOR,
    SYNC_SKIPPED_FEED_UNAVAILABLE,
    unexpected_reason,
)
from services.finding_priority_store import request_recompute
from services.priority_debt import vulnerabilities_changed
from services.vulnerability_ref_resolution import CVE_ID_PATTERN, resolve_vulnerability_ref
from tasks.celery_app import celery_app

log = structlog.get_logger("tasks.kev_catalog_refresh")

# Sanity floor on the parsed feed size before ANY write pass may run
# (security review MAJOR). A valid-JSON but gutted document —
# ``{"vulnerabilities": []}``, or one whose entries ALL failed the per-entry
# parse (``parsed == 0``) — sails through :func:`fetch_kev_catalog` as an
# empty/near-empty catalog, and the delist pass below would then read every
# ``kev=true`` row as "dropped from the feed" and mass-clear the whole flag
# population in one tick. The real CISA catalog has grown monotonically to
# ~1,600 entries since 2021 and CISA removes entries in ones and twos, never
# in bulk; 500 is far below any plausible legitimate catalog size yet far
# above what a truncated / corrupted document parses to. Below the floor the
# tick is treated exactly like a feed outage: WARNING + skip, flags left
# untouched, next daily tick retries.
_FEED_SANITY_FLOOR = 500

# Relative floor (stage 3-03 security review), the same guard as
# ``malicious_catalog_refresh._SANITY_FLOOR``: once a full list is stored, a
# feed with fewer valid ids than 90% of it is not trusted to say what was
# removed. The tick still lists and upserts, but deletes nothing from the
# stored list and delists nothing in the catalogue. CISA removes entries in
# ones and twos; a 10% drop is a broken publish or a broken mirror.
_RELATIVE_FLOOR = 0.9

#: ``kev_list_result`` when the full list was stored as the feed says.
KEV_LIST_STORED = "stored"


def _apply_listing(row: Vulnerability, entry: KevEntry) -> bool:
    """Set the KEV columns from a feed entry. Returns True when anything changed."""
    changed = False
    if row.kev is not True:
        row.kev = True
        changed = True
    if row.kev_date_added != entry.date_added:
        row.kev_date_added = entry.date_added
        changed = True
    if row.kev_due_date != entry.due_date:
        row.kev_due_date = entry.due_date
        changed = True
    return changed


def _apply_delisting(row: Vulnerability) -> bool:
    """Clear the KEV columns for a row no longer in the feed. Returns True when changed."""
    changed = False
    if row.kev is not False:
        row.kev = False
        changed = True
    if row.kev_date_added is not None:
        row.kev_date_added = None
        changed = True
    if row.kev_due_date is not None:
        row.kev_due_date = None
        changed = True
    return changed


def _kev_list_size() -> int:
    """Entries in the stored list before this tick."""
    from core.db import sync_session_scope

    with sync_session_scope() as session:
        return int(session.execute(select(func.count()).select_from(KevCatalogEntry)).scalar_one())


def _valid_entries(catalog: dict[str, KevEntry]) -> dict[str, KevEntry]:
    """The feed entries whose id is a CVE id (migration 0120's CHECK)."""
    return {
        cve_id: entry
        for cve_id, entry in catalog.items()
        if resolve_vulnerability_ref(cve_id).cve_id == cve_id
    }


def _store_kev_list(
    entries: dict[str, KevEntry], *, delete_missing: bool
) -> tuple[int, int, int]:
    """Bring ``kev_catalog_entries`` up to the feed, in one transaction.

    Returns ``(entries stored now, entries added, entries removed)``. Upserts
    every entry (``fetched_at`` moves to the database clock on each one).
    Deletes the entries the feed no longer carries only when
    ``delete_missing``; the caller passes ``False`` below the relative floor.
    ``entries`` holds valid CVE ids only (:func:`_valid_entries`).
    """
    from core.db import sync_session_scope

    table = cast(Table, KevCatalogEntry.__table__)
    with sync_session_scope() as session:
        existing = set(session.execute(select(KevCatalogEntry.cve_id)).scalars())
        if entries:
            stmt = pg_insert(table)
            stmt = stmt.on_conflict_do_update(
                index_elements=[table.c.cve_id],
                set_={
                    "date_added": stmt.excluded.date_added,
                    "due_date": stmt.excluded.due_date,
                    "known_ransomware_use": stmt.excluded.known_ransomware_use,
                    "fetched_at": func.now(),
                },
            )
            session.execute(
                stmt,
                [
                    {
                        "cve_id": cve_id,
                        "date_added": entry.date_added,
                        "due_date": entry.due_date,
                        "known_ransomware_use": entry.known_ransomware_use,
                    }
                    for cve_id, entry in sorted(entries.items())
                ],
            )
        removed = sorted(existing - entries.keys()) if delete_missing else []
        if removed:
            session.execute(
                delete(table).where(
                    table.c.cve_id
                    == any_(bindparam("removed", removed, type_=ARRAY(String())))
                )
            )
        vulnerabilities_changed(session, (entries.keys() - existing) | set(removed))
        session.commit()
    stored = len(existing | entries.keys()) - len(removed)
    return stored, len(entries.keys() - existing), len(removed)


def _unresolved_alias_counts() -> tuple[int, int]:
    """``(distinct alias refs, findings)`` over unresolved findings.

    Counted in SQL so only two integers leave the database. A ref is an alias
    when, trimmed and upper-cased as the resolver does, it is not blank and
    not a CVE id (``CVE_ID_PATTERN``, ASCII in both engines). Read only, under
    a statement timeout.
    """
    from core.db import sync_session_scope

    with sync_session_scope() as session:
        # Bounds the count, a scan of ``security_findings``.
        session.execute(text("SET LOCAL statement_timeout = '30s'"))
        refs, findings = session.execute(
            text(
                """
                SELECT count(DISTINCT vulnerability_ref), count(*)
                  FROM security_findings
                 WHERE resolved_at IS NULL
                   AND vulnerability_ref IS NOT NULL
                   AND btrim(vulnerability_ref) <> ''
                   AND upper(btrim(vulnerability_ref)) !~ :pattern
                """
            ),
            {"pattern": f"^{CVE_ID_PATTERN}$"},
        ).one()
        session.rollback()
    return int(refs), int(findings)


def _sync_state_values(summary: dict[str, Any], now: datetime) -> dict[str, Any]:
    """Map a tick summary onto the ``kev_sync_state`` UPSERT column set.

    Pure function (no DB) so the model's writer contract is directly
    unit-testable:

      * **synced** tick → full refresh: ``last_synced_at`` moves to ``now``,
        counters + ``duration_ms`` (float seconds → integer ms) are replaced,
        ``skipped_reason`` clears.
      * **skipped** tick → status-only touch: ``last_result`` /
        ``skipped_reason`` / ``updated_at``. ``last_synced_at`` and the
        counters are deliberately ABSENT from the mapping so the UPSERT's
        ``DO UPDATE SET`` never overwrites the last-good values (model
        docstring: the panel shows "last attempt" AND "last success").
    """
    list_result = summary.get("kev_list_result")
    if summary["skipped"] or list_result not in (None, KEV_LIST_STORED):
        # A tick whose list step did not store the feed as given (relative
        # floor, or a store failure) is shown as skipped with that reason, so
        # the panel never reads "synced" over a stale or partial list.
        return {
            "id": True,
            "last_result": "skipped",
            "skipped_reason": summary["skipped_reason"] if summary["skipped"] else list_result,
            "updated_at": now,
        }
    return {
        "id": True,
        "last_synced_at": now,
        "last_result": "synced",
        "skipped_reason": None,
        "feed_count": summary["feed_count"],
        "listed": summary["listed"],
        "delisted": summary["delisted"],
        "duration_ms": int(round(summary["duration_seconds"] * 1000)),
        "updated_at": now,
    }


def _persist_sync_state(summary: dict[str, Any]) -> None:
    """UPSERT the single ``kev_sync_state`` row from this tick's summary.

    Postgres ``INSERT .. ON CONFLICT (id) DO UPDATE`` (repo convention —
    same construct as ``services.obligation_service``) keeps the write one
    race-free round-trip against the BOOLEAN-PK singleton row; the first
    tick ever inserts, every later tick updates.

    Runs in its OWN session scope, AFTER the reconcile session has already
    committed — a failure here can therefore never roll back reconcile
    writes. Exceptions propagate to the caller, which treats them as
    best-effort (WARNING, never into the beat).
    """
    from core.db import sync_session_scope

    values = _sync_state_values(summary, datetime.now(tz=UTC))
    stmt = (
        pg_insert(KevSyncState)
        .values(values)
        .on_conflict_do_update(
            index_elements=[KevSyncState.id],
            set_={k: v for k, v in values.items() if k != "id"},
        )
    )
    with sync_session_scope() as session:
        session.execute(stmt)
        session.commit()


@celery_app.task(  # type: ignore[misc]
    name="trustedoss.kev_catalog_refresh",
    bind=True,
    # No autoretry: a transient feed failure is absorbed by the daily cadence
    # (the next tick reconciles from scratch); a persistent one should surface
    # as repeated WARNING logs, not a silent retry loop.
    max_retries=0,
)
def refresh_kev_catalog(self: Any) -> dict[str, Any]:
    """Reconcile ``vulnerabilities.kev*`` columns against the CISA KEV feed.

    Returns a summary dict::

        {
            "skipped": bool,           # True when disabled / feed unavailable
                                       # / feed below the sanity floor
            "skipped_reason": str|None,
            "feed_count": int,         # entries parsed from the feed
            "matched": int,            # catalog rows whose CVE is in the feed
            "listed": int,             # rows flagged / date-corrected this run
            "delisted": int,           # rows cleared (dropped out of the feed)
            "kev_list_result": str|None,  # "stored", "below_relative_floor",
                                          # "unexpected:<Exc>", or None when
                                          # the tick skipped
            "kev_list_count": int,     # entries in kev_catalog_entries now
            "kev_list_added": int,     # entries new to the list this run
            "kev_list_removed": int,   # entries dropped from the list
            "kev_list_previous": int|None,  # list size before this tick
            "kev_list_invalid_ids": int,    # feed ids that are not CVE ids,
                                            # left out of the list
            "delist_skipped": bool,    # True below the relative floor: no
                                       # delist and no list delete this tick
            "unresolved_alias_refs": int|None,      # distinct non-CVE refs on
            "unresolved_alias_findings": int|None,  # unresolved findings, and
                                                    # how many findings carry
                                                    # them; None if not counted
            "duration_seconds": float,
        }

    The function never raises — every failure mode degrades to a structured
    summary + WARNING so the beat tick stays clean (same contract as
    ``vulnerability_rematch``).
    """
    structlog.contextvars.bind_contextvars(
        task_name="kev_catalog_refresh",
        task_id=str(self.request.id) if self and self.request else None,
    )
    summary: dict[str, Any] = {
        "skipped": False,
        "skipped_reason": None,
        "feed_count": 0,
        "matched": 0,
        "listed": 0,
        "delisted": 0,
        "kev_list_result": None,
        "kev_list_count": 0,
        "kev_list_added": 0,
        "kev_list_removed": 0,
        "kev_list_previous": None,
        "kev_list_invalid_ids": 0,
        "delist_skipped": False,
        "unresolved_alias_refs": None,
        "unresolved_alias_findings": None,
        "duration_seconds": 0.0,
    }
    started = time.monotonic()
    try:
        if not kev_refresh_enabled():
            summary["skipped"] = True
            summary["skipped_reason"] = SYNC_SKIPPED_DISABLED
            log.info("kev_catalog_refresh_disabled")
            return summary

        try:
            catalog = fetch_kev_catalog()
        except KevFeedUnavailable as exc:
            # Leave existing flags untouched — a transient CISA outage must
            # not mass-delist the catalog. Next daily tick retries.
            summary["skipped"] = True
            summary["skipped_reason"] = SYNC_SKIPPED_FEED_UNAVAILABLE
            log.warning(
                "kev_catalog_refresh_feed_unavailable",
                error=str(exc)[:300],
            )
            return summary

        summary["feed_count"] = len(catalog)

        if len(catalog) < _FEED_SANITY_FLOOR:
            # security review MAJOR — an empty / gutted (but valid-JSON)
            # document must never reach the delist pass; see the constant's
            # rationale above. Same operator posture as a feed outage.
            summary["skipped"] = True
            summary["skipped_reason"] = SYNC_SKIPPED_FEED_BELOW_SANITY_FLOOR
            log.warning(
                "kev_catalog_refresh_feed_below_sanity_floor",
                feed_count=len(catalog),
                floor=_FEED_SANITY_FLOOR,
            )
            return summary

        valid = _valid_entries(catalog)
        summary["kev_list_invalid_ids"] = len(catalog) - len(valid)
        previous = _kev_list_size()
        summary["kev_list_previous"] = previous
        above_relative_floor = not previous or len(valid) >= previous * _RELATIVE_FLOOR
        if not above_relative_floor:
            summary["delist_skipped"] = True
            log.warning(
                "kev_catalog_refresh_below_relative_floor",
                previous=previous,
                fetched=len(valid),
                ratio=_RELATIVE_FLOOR,
            )

        from core.db import sync_session_scope

        with sync_session_scope() as session:
            # Listing pass — rows whose external_id appears in the feed.
            # ~1,600 keys in one IN clause is well under Postgres' comfort
            # zone; upper() on both sides makes the match case-insensitive
            # (our catalog stores canonical upper-case CVE ids, but a GHSA-era
            # import may have drifted).
            listed_rows = (
                session.execute(
                    select(Vulnerability).where(
                        func.upper(Vulnerability.external_id).in_(list(catalog.keys()))
                    )
                )
                .scalars()
                .all()
            )
            summary["matched"] = len(listed_rows)
            # Unit 4-23: the pairs naming a CVE whose flag moved owe a
            # priority computation from this commit on.
            moved: set[str] = set()
            for row in listed_rows:
                entry = catalog.get(row.external_id.upper())
                if entry is None:  # pragma: no cover — IN clause guarantees hit
                    continue
                if row.kev is not True:
                    moved.add(row.external_id)
                if _apply_listing(row, entry):
                    summary["listed"] += 1

            # Delist pass — rows still flagged kev=true whose CVE dropped out
            # of the feed. Rides the partial index ix_vulnerabilities_kev, so
            # this SELECT touches at most ~catalog-size rows.
            # Skipped below the relative floor: a shrunken feed must not
            # clear flags it simply failed to carry.
            flagged_rows = (
                session.execute(
                    select(Vulnerability).where(Vulnerability.kev.is_(True))
                )
                .scalars()
                .all()
                if above_relative_floor
                else []
            )
            for row in flagged_rows:
                if row.external_id.upper() in catalog:
                    continue
                moved.add(row.external_id)
                if _apply_delisting(row):
                    summary["delisted"] += 1

            session.flush()
            vulnerabilities_changed(session, moved)
            session.commit()

        # Full list (unit 3-03), in its own transaction after the catalogue
        # pass committed: a failure here leaves the catalogue result intact
        # and the old list in place.
        try:
            (
                summary["kev_list_count"],
                summary["kev_list_added"],
                summary["kev_list_removed"],
            ) = _store_kev_list(valid, delete_missing=above_relative_floor)
            summary["kev_list_result"] = (
                KEV_LIST_STORED if above_relative_floor else SYNC_SKIPPED_BELOW_RELATIVE_FLOOR
            )
        except Exception as exc:  # noqa: BLE001 (reported, never raised)
            summary["kev_list_result"] = unexpected_reason(exc)
            log.error(
                "kev_list_store_failed",
                error_type=type(exc).__name__,
                error=str(exc)[:300],
            )

        try:
            (
                summary["unresolved_alias_refs"],
                summary["unresolved_alias_findings"],
            ) = _unresolved_alias_counts()
        except Exception as exc:  # noqa: BLE001 (a count for the log only)
            log.warning("kev_unresolved_alias_count_failed", error=str(exc)[:300])

        # Stage 3-06: KEV membership is a priority input. Every pair naming a
        # vulnerability, when the catalogue flags or the full list moved
        # (no-op while PRIORITY_STORAGE_ENABLED is off; never raises).
        if (
            summary["listed"]
            or summary["delisted"]
            or summary.get("kev_list_added")
            or summary.get("kev_list_removed")
        ):
            request_recompute(naming_a_vulnerability=True, cause="kev_refresh")

        summary["duration_seconds"] = time.monotonic() - started
        log.info("kev_catalog_refresh_complete", **summary)
        return summary
    except Exception as exc:  # noqa: BLE001 — task must not raise into the beat
        summary["skipped"] = True
        summary["skipped_reason"] = unexpected_reason(exc)
        summary["duration_seconds"] = time.monotonic() - started
        log.warning(
            "kev_catalog_refresh_unexpected_error",
            error=str(exc)[:300],
        )
        return summary
    finally:
        # Status-row write covers EVERY exit path (synced, all skip flavours,
        # unexpected error) from one call site. Best-effort by contract: a
        # persist failure must neither undo the already-committed reconcile
        # (it runs in its own session) nor raise into the beat.
        try:
            _persist_sync_state(summary)
        except Exception as exc:  # noqa: BLE001 — best-effort status write
            log.warning(
                "kev_sync_state_persist_failed",
                error=str(exc)[:300],
            )
        structlog.contextvars.unbind_contextvars("task_name", "task_id")


__all__ = [
    "refresh_kev_catalog",
    # Exposed for unit tests.
    "_FEED_SANITY_FLOOR",
    "_apply_delisting",
    "_apply_listing",
    "_persist_sync_state",
    "_RELATIVE_FLOOR",
    "_store_kev_list",
    "_sync_state_values",
    "_unresolved_alias_counts",
]
