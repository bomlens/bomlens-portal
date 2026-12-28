# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Failure codes for an outbound webhook call."""

from __future__ import annotations

import httpx

from .outcome import is_tls_failure


def network_failure_code(exc: Exception) -> str:
    if isinstance(exc, httpx.TimeoutException):
        return "timeout"
    if is_tls_failure(exc):
        return "tls_failed"
    if isinstance(exc, httpx.ConnectError):
        return "connect_failed"
    return "connection_lost"


def rejection_code(status: int) -> str:
    if status == 429:
        return "rate_limited"
    return "auth_rejected" if status in (401, 403) else "http_4xx"


def odd_status(status: int) -> int | None:
    """``status`` if it is not a 2xx. The channels treat such an answer as sent;
    the history does not."""
    return None if 200 <= status < 300 else status


def unexpected_code(exc: BaseException) -> str:
    """For an error the channel does not handle and the task fails with."""
    if isinstance(exc, httpx.RemoteProtocolError | httpx.DecodingError):
        return "invalid_response"
    if isinstance(exc, httpx.InvalidURL | httpx.UnsupportedProtocol):
        return "invalid_config"
    return "unexpected"
