# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The identity of one package finding of the portal's own scans.

Nothing but the calculation, so the build gate can use it; the rules are in
:mod:`services.sca_identity_link`, which stores what this gives.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from integrations.sarif.fingerprint import (
    portal_package_fingerprint,
    portal_package_purl,
    portal_package_ref,
    portal_package_ref_fingerprint,
    portal_vulnerability_ref,
    purl_epoch,
)
from services.purl_build import purl_without_qualifiers


@dataclass(frozen=True)
class PortalIdentity:
    """The identity of one snapshot row, in the columns the row stores."""

    fingerprint: str
    package_purl: str | None
    package_ref: str | None
    vulnerability_ref: str


def reported_purl(analysis_response: Any) -> str | None:
    """``PkgIdentifier.PURL`` of a stored Trivy entry, as Trivy wrote it."""
    if not isinstance(analysis_response, dict):
        return None
    identifier = analysis_response.get("PkgIdentifier")
    if not isinstance(identifier, dict):
        return None
    value = identifier.get("PURL")
    return value if isinstance(value, str) else None


def identity_purl(stored: str, reported: str | None) -> str:
    """The stored purl with the epoch Trivy reported, when the stored one lost it.

    The container scan stores purls without qualifiers, which drops
    ``epoch=1``. The reported purl's epoch is taken only when, without
    qualifiers, it names exactly the stored package and version: an epoch is
    never moved from one package to another.
    """
    if purl_epoch(stored) is not None or not reported:
        return stored
    epoch = purl_epoch(reported)
    if epoch is None:
        return stored
    if purl_without_qualifiers(reported.strip()) != purl_without_qualifiers(stored):
        return stored
    head, hash_mark, subpath = stored.partition("#")
    separator = "&" if "?" in head else "?"
    return f"{head}{separator}epoch={epoch}{hash_mark}{subpath}"


def portal_identity(
    check_type: str,
    *,
    purl_with_version: str,
    reported: str | None,
    package_type: str,
    namespace: str | None,
    name: str,
    version: str,
    vulnerability_id: str,
) -> PortalIdentity:
    """The identity of one snapshot row (``sca_identity_link``, D2b-1)."""
    purl = identity_purl(purl_with_version, reported)
    fingerprint = portal_package_fingerprint(check_type, purl, vulnerability_id)
    vulnerability_ref = portal_vulnerability_ref(vulnerability_id)
    if fingerprint is not None:
        return PortalIdentity(fingerprint, portal_package_purl(purl), None, vulnerability_ref)
    ref = portal_package_ref(package_type, namespace, name, version)
    return PortalIdentity(
        portal_package_ref_fingerprint(check_type, ref, vulnerability_id),
        None,
        ref,
        vulnerability_ref,
    )


__all__ = ["PortalIdentity", "identity_purl", "portal_identity", "reported_purl"]
