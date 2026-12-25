# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What a scan's ``delete`` audit row keeps about the scan.

The row is all that is left of a deleted scan, and the usage report
(``services.admin_usage_service``) counts from it: without the status and the
times, the months whose succeeded scans were reclaimed would read as mostly
failures.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from models import Scan

#: The columns :func:`deletion_record` reads, for a ``DELETE ... RETURNING``.
DELETION_RECORD_COLUMNS = (
    Scan.status,
    Scan.kind,
    Scan.created_at,
    Scan.started_at,
    Scan.completed_at,
)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def deletion_record(scan: Any) -> dict[str, str | None]:
    """The diff keys for *scan*, a ``Scan`` or a row with its columns."""
    return {
        "status": str(scan.status),
        "kind": str(scan.kind),
        "created_at": _iso(scan.created_at),
        "started_at": _iso(scan.started_at),
        "completed_at": _iso(scan.completed_at),
    }


__all__ = ["DELETION_RECORD_COLUMNS", "deletion_record"]
