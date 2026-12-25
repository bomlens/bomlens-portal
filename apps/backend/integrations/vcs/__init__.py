# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Code host adapters (DevSecOps stage 4, unit 4-07).

:func:`adapter_for` picks the adapter for a credential's host kind. A
credential comes from a stored connection, an app installation, or the
deployment default (the ``GITHUB_TOKEN`` and ``GITLAB_TOKEN`` environment
variables), resolved in ``services.vcs_connection_service``.
"""

from __future__ import annotations

from typing import Any

import httpx

from integrations.vcs.base import (
    HTTP_TIMEOUT_SECONDS,
    CommitStatus,
    MergeSettings,
    NoteResult,
    PostedStatus,
    StatusAuthor,
    TokenUser,
    VcsAdapter,
    VcsBadGateway,
    VcsCredential,
    VcsError,
    VcsHostNotAllowed,
    VcsInputError,
    VcsNotFound,
    VcsRefused,
    VcsUnauthorized,
)
from integrations.vcs.github import GitHubAdapter
from integrations.vcs.gitlab import GitLabAdapter

_ADAPTERS: dict[str, type[VcsAdapter]] = {"github": GitHubAdapter, "gitlab": GitLabAdapter}


def adapter_for(
    credential: VcsCredential,
    *,
    http_client: httpx.AsyncClient | None = None,
    agent: str = "vcs-connection",
    timeout: float = HTTP_TIMEOUT_SECONDS,
) -> VcsAdapter:
    cls = _ADAPTERS.get(credential.host_kind)
    if cls is None:
        raise VcsInputError("no adapter for this host kind")
    return cls(credential, http_client=http_client, agent=agent, timeout=timeout)


def change_request_number(host_kind: str, ref: str) -> int | None:
    """The pull or merge request ``ref`` belongs to on that kind of host."""
    cls = _ADAPTERS.get(host_kind)
    return None if cls is None else cls.change_request_number(ref)


def confirmed_change_request(host_kind: str, payload: dict[str, Any]) -> int | None:
    """The pull or merge request of a delivery, if it is the repository's own."""
    cls = _ADAPTERS.get(host_kind)
    return None if cls is None else cls.confirmed_change_request(payload)


__all__ = [
    "CommitStatus",
    "GitHubAdapter",
    "GitLabAdapter",
    "MergeSettings",
    "NoteResult",
    "PostedStatus",
    "StatusAuthor",
    "TokenUser",
    "VcsAdapter",
    "VcsBadGateway",
    "VcsCredential",
    "VcsError",
    "VcsHostNotAllowed",
    "VcsInputError",
    "VcsNotFound",
    "VcsRefused",
    "VcsUnauthorized",
    "adapter_for",
    "change_request_number",
    "confirmed_change_request",
]
