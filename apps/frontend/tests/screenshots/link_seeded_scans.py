# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Link the given seeded scans, findings or none (documentation screenshots).

Run by ``global-setup-docs.ts`` with ``apps/backend`` on ``PYTHONPATH``.
"""

from __future__ import annotations

import sys
import uuid

from sqlalchemy.orm import Session

from core.db import build_sync_engine
from services.sca_verdict_seed import link_seeded_scan

engine = build_sync_engine()
with Session(engine) as session:
    for scan_id in sys.argv[1:]:
        link_seeded_scan(session, uuid.UUID(scan_id))
    session.commit()
engine.dispose()
