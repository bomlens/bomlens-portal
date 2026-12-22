# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Links to this portal that are shown on a code host (stage 4, unit 4-19)."""

from __future__ import annotations

import os
import re
import uuid
from urllib.parse import urlsplit

#: GitLab limits a status ``target_url`` to 255 characters; a longer link is
#: left out rather than failing the whole post.
URL_MAX = 255

_AUTHORITY_RE = re.compile(r"\A[A-Za-z0-9.\-]+(:[0-9]{1,5})?\Z|\A\[[0-9A-Fa-f:]+\](:[0-9]{1,5})?\Z")
_PATH_RE = re.compile(r"\A[A-Za-z0-9._~/%\-]*\Z")


def _public_base() -> str | None:
    """``PORTAL_PUBLIC_URL``, read at call time, when it is an https address
    without user information, query or fragment; otherwise None."""
    base = (os.getenv("PORTAL_PUBLIC_URL") or "").strip()
    try:
        parts = urlsplit(base)
        _ = parts.port
    except ValueError:
        return None
    if parts.scheme != "https" or parts.query or parts.fragment:
        return None
    if not _AUTHORITY_RE.match(parts.netloc) or not _PATH_RE.match(parts.path):
        return None
    return f"https://{parts.netloc}{parts.path.rstrip('/')}"


def gate_verdict_url(project_id: uuid.UUID, verdict_id: uuid.UUID) -> str | None:
    """The verdict detail page (unit 4-17), or None without a usable
    ``PORTAL_PUBLIC_URL``."""
    base = _public_base()
    if base is None:
        return None
    url = f"{base}/projects/{project_id}/gate-verdicts/{verdict_id}"
    return url if len(url) <= URL_MAX else None


def gate_findings_url(
    project_id: uuid.UUID, check_type: str, severities: tuple[str, ...]
) -> str | None:
    """The findings of one gate, where an exception is requested today (there
    is no address that opens the request form itself)."""
    base = _public_base()
    if base is None:
        return None
    url = (
        f"{base}/projects/{project_id}?tab=devsecops&view=findings"
        f"&gate_check={check_type}&gate_severity={','.join(severities)}"
    )
    return url if len(url) <= URL_MAX else None


__all__ = ["URL_MAX", "gate_findings_url", "gate_verdict_url"]
