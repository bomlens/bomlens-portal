# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Move stored package fingerprints to package rule 2 and link unlinked scan
findings now (stage 2b, unit 2b-03).

The beat ``trustedoss.sca_identity_backfill`` does the same every fifteen
minutes; this runs it at once, with no time budget. Safe to run again.
``--check`` changes nothing: it prints the pairs still under rule 1 and the
scan findings still unlinked, and exits 1 while either is left.

    docker-compose exec backend python -m scripts.sca_identity_backfill
    docker-compose exec backend python -m scripts.sca_identity_backfill --check
"""

from __future__ import annotations

import argparse
import sys

from core.db import sync_session_scope
from services.sca_identity_backfill import remaining, run_backfill


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m scripts.sca_identity_backfill")
    parser.add_argument(
        "--check", action="store_true", help="report what is left and change nothing"
    )
    args = parser.parse_args(argv)
    if not args.check:
        summary = run_backfill()
        for name, value in summary.as_dict().items():
            print(f"{name}: {value}")
        if summary.failed:
            return 1
    with sync_session_scope() as session:
        left = remaining(session)
    for name, value in left.items():
        print(f"{name}: {value}")
    return 1 if any(left.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
