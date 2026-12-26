# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Send one task to the broker within a fixed time.

An ordinary ``delay`` keeps trying for as long as the shared connection
settings allow. A caller that has to act on the outcome cannot wait that long,
so this one opens its own connection with short limits. The settings every
other task is sent and consumed with stay as they are.
"""

from __future__ import annotations

from typing import Any

#: Seconds to open the connection, and to wait for each answer on it.
_SOCKET_SECONDS = 2.0
#: Pause before the one extra attempt to connect.
_RETRY_AFTER_SECONDS = 0.5


def publish_within_limits(task: Any, *args: Any) -> None:
    """Queue ``task(*args)``, or raise within a few seconds.

    Only connecting is tried twice. Sending is not, because a send that timed
    out may have arrived and a second one would run the task again.

    A raise therefore means "not known to be queued". The caller has to be
    right in both cases.
    """
    limits = {"socket_connect_timeout": _SOCKET_SECONDS, "socket_timeout": _SOCKET_SECONDS}
    with task.app.connection_for_write(transport_options=limits) as connection:
        connection.ensure_connection(
            max_retries=1, interval_start=_RETRY_AFTER_SECONDS, interval_step=0
        )
        # The result is not read, and following it would use the shared
        # result connection, which has none of these limits: not when sending
        # (``ignore_result``), and not when the handle is collected
        # (``backend``).
        result = task.apply_async(
            args=args, connection=connection, retry=False, ignore_result=True
        )
        result.backend = None


__all__ = ["publish_within_limits"]
