# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Print the diagnostics file.

The same file as **Download diagnostics** on the system health page, for when
that page cannot be reached. With PostgreSQL down it cannot: the API reads the
signed-in user from it first. Run it in the backend container::

    docker-compose exec -T backend python -m scripts.diagnostics > diagnostics.json

The file goes to standard output and everything else to standard error, so the
output is JSON or nothing. No audit row is written: whoever runs this is on the
server already.

Exits 0 when a file was printed, also one with parts that could not be read,
which standard error then names, and 1 when none was.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import sys

import structlog


def _log_to_stderr() -> None:
    structlog.configure(
        processors=[
            structlog.processors.add_log_level,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(logging.WARNING),
        logger_factory=structlog.PrintLoggerFactory(sys.stderr),
    )
    # The libraries' own messages quote addresses and what a server said.
    logging.disable(logging.CRITICAL)


def _make() -> tuple[bytes, list[str]]:
    # Late: importing the services builds the schedule, which a setting the
    # worker refuses can break.
    from services import diagnostics_service

    diagnostics = asyncio.run(diagnostics_service.collect())
    return diagnostics_service.serialize(diagnostics), diagnostics.incomplete_sections


def main() -> int:
    _log_to_stderr()
    output = sys.stdout.buffer
    try:
        # The Celery app sets logging up again, for standard output.
        with contextlib.redirect_stdout(sys.stderr):
            payload, incomplete = _make()
    except Exception as exc:  # noqa: BLE001 - a traceback quotes values
        print(f"No diagnostics file: {type(exc).__name__}", file=sys.stderr)
        return 1
    output.write(payload + b"\n")
    output.flush()
    if incomplete:
        print(f"Could not be read in full: {', '.join(incomplete)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
