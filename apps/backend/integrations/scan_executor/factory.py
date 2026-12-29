# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Select the :class:`ScanExecutor` for the current ``SCAN_EXECUTOR`` mode.

Resolved at call time (CLAUDE.md core rule #11). Build preparation and cdxgen
run in ``worker-build`` in every mode but ``local_docker``, which starts a
container per environment and hands everything else to ``worker-build`` too. An
unknown mode is logged and treated as the default. The mock backend starts no
tool, so it stays in this process.
"""

from __future__ import annotations

import structlog

from core.config import scan_backend_mode, scan_executor_mode
from integrations.scan_executor.base import ScanExecutor
from integrations.scan_executor.inprocess import InProcessExecutor
from integrations.scan_executor.local_docker import LocalDockerExecutor

log = structlog.get_logger("integrations.scan_executor.factory")


def get_executor(mode: str | None = None) -> ScanExecutor:
    """Return the executor for ``mode`` (defaults to ``scan_executor_mode()``)."""
    # Imported here: the client imports this package's base classes.
    from integrations.build_worker.client import BuildWorkerExecutor

    resolved = (mode or scan_executor_mode()).lower()

    if scan_backend_mode() == "mock":
        return InProcessExecutor()
    if resolved == "inprocess":
        return BuildWorkerExecutor()
    if resolved == "local_docker":
        return LocalDockerExecutor()

    # k8s_job is introduced in a later increment. Until then, any other value
    # means the default rather than an error.
    log.warning("scan_executor_unavailable_using_default", requested=resolved)
    return BuildWorkerExecutor()


__all__ = ["get_executor"]
