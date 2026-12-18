# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The full CISA KEV list (migration 0120).

One row per CVE the KEV feed carries, whether or not the global
``vulnerabilities`` catalogue has a row for it. The KEV refresh task
(``tasks.kev_catalog_refresh``) is the only writer: each successful tick
upserts the feed and deletes the entries the feed dropped, in one
transaction. A skipped tick (feed unavailable, below the sanity floor,
disabled) leaves the table as it was.

Readers go through ``services.vulnerability_ref_resolution``, which answers
"is this finding's CVE in KEV" for findings whose CVE the catalogue lacks
(upload-only results, D3-10).
"""

from __future__ import annotations

from datetime import date, datetime

from sqlalchemy import Boolean, CheckConstraint, Date, DateTime, String
from sqlalchemy.orm import Mapped, mapped_column

from . import Base
from .scan import NOW


class KevCatalogEntry(Base):
    """One KEV feed entry.

    Columns:
        cve_id: Upper-case CVE id, as the feed parser keys it.
        date_added: Feed ``dateAdded``.
        due_date: Feed ``dueDate``.
        known_ransomware_use: Feed ``knownRansomwareCampaignUse``. ``True``
            for "Known", ``False`` for "Unknown", ``None`` when the field is
            missing or carries another value.
        fetched_at: When a refresh last saw the entry in the feed.
    """

    __tablename__ = "kev_catalog_entries"

    cve_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    date_added: Mapped[date | None] = mapped_column(Date, nullable=True)
    due_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    known_ransomware_use: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=NOW
    )

    __table_args__ = (
        CheckConstraint("cve_id = upper(cve_id)", name="ck_kev_catalog_entries_cve_id_upper"),
        CheckConstraint("btrim(cve_id) <> ''", name="ck_kev_catalog_entries_cve_id_not_blank"),
    )


__all__ = ["KevCatalogEntry"]
