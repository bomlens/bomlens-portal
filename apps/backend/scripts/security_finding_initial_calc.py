# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Run the first state calculation of the finding layer now (stage 2a).

The beat ``trustedoss.security_finding_initial_calc`` does the same every
fifteen minutes; this runs it at once, for an operator who turned on
``SECURITY_FINDING_STATES_ENABLED`` and wants the result before the next
pass. Safe to run again: a finished pair is not touched. Exits 1 when a pair
failed (see the worker log for its error type).

    docker-compose exec backend python -m scripts.security_finding_initial_calc
"""

from __future__ import annotations

import math

from services.security_finding_initial_calc import run_initial_calc


def main() -> int:
    # No budget: the operator asked for every waiting pair now.
    summary = run_initial_calc(budget_seconds=math.inf)
    if not summary.enabled:
        print("SECURITY_FINDING_STATES_ENABLED is off: nothing to calculate")
        return 0
    for name, value in summary.as_dict().items():
        if name != "enabled":
            print(f"{name}: {value}")
    return 1 if summary.failed_checks else 0


if __name__ == "__main__":
    raise SystemExit(main())
