# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The identity key of a portal scan finding (stage 2b-02, D2b-1).

Each "the same identity" assertion has an opposite "kept apart" one, so a rule
that merges too much cannot pass the first by accident. The epoch cases use
the purls of the recorded Trivy image reports (``tests/fixtures/trivy``).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from integrations.sarif import portal_package_fingerprint
from integrations.sarif.fingerprint import (
    normalize_purl,
    normalize_purl_v1,
    package_fingerprint,
    portal_package_purl,
    portal_package_ref,
    purl_epoch,
)
from services.purl_build import purl_without_qualifiers
from services.sca_identity_link import (
    PortalIdentity,
    identity_purl,
    portal_identity,
    reported_purl,
)

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "trivy"


def _epoch_entries(name: str) -> list[dict[str, object]]:
    report = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    return [
        v
        for r in report["Results"]
        for v in r.get("Vulnerabilities") or []
        if "epoch=" in str((v.get("PkgIdentifier") or {}).get("PURL", ""))
    ]


ROCKY = "rocky-9-image-report.json"
DEBIAN = "debian-python-image-report.json"


def test_the_recorded_reports_carry_an_epoch() -> None:
    assert _epoch_entries(ROCKY) and _epoch_entries(DEBIAN)


@pytest.mark.parametrize("name", [ROCKY, DEBIAN])
def test_the_epoch_trivy_reported_is_part_of_the_container_identity(name: str) -> None:
    """The container scan stores the purl without qualifiers; the identity
    puts back the epoch Trivy reported for the same package."""
    for entry in _epoch_entries(name):
        reported = reported_purl(entry)
        assert reported is not None
        stored = purl_without_qualifiers(reported)
        purl = identity_purl(stored, reported)
        package = portal_package_purl(purl)
        assert package is not None
        assert f"@{purl_epoch(reported)}:" in package
        with_epoch = portal_package_fingerprint("container", purl, str(entry["VulnerabilityID"]))
        without = portal_package_fingerprint("container", stored, str(entry["VulnerabilityID"]))
        assert with_epoch != without


def test_qualifiers_other_than_the_epoch_do_not_change_the_identity() -> None:
    base = "pkg:rpm/rocky/openssl@3.0.7-24.el9"
    variants = [
        base,
        f"{base}?arch=x86_64",
        f"{base}?arch=aarch64&distro=rocky-9.3",
        f"{base}?epoch=0&arch=x86_64",
        f"{base}?epoch=00",
    ]
    fingerprints = {portal_package_fingerprint("container", v, "CVE-2024-12797") for v in variants}
    assert len(fingerprints) == 1
    # Kept apart: a real epoch, and a different version.
    assert (
        portal_package_fingerprint("container", f"{base}?epoch=1", "CVE-2024-12797")
        not in fingerprints
    )
    assert (
        portal_package_fingerprint(
            "container", "pkg:rpm/rocky/openssl@3.0.7-25.el9", "CVE-2024-12797"
        )
        not in fingerprints
    )


def test_the_epoch_is_written_into_the_version_once() -> None:
    assert normalize_purl("pkg:rpm/rocky/openssl@3.0.7?epoch=1") == (
        "pkg:rpm/rocky/openssl@1:3.0.7",
        "rocky",
        "openssl",
        "1:3.0.7",
    )
    # A version that already carries it (grype writes deb versions so).
    assert normalize_purl("pkg:deb/debian/bsdutils@1:2.41-5?epoch=1") == (
        "pkg:deb/debian/bsdutils@1:2.41-5",
        "debian",
        "bsdutils",
        "1:2.41-5",
    )
    # Not a number: ignored, not guessed.
    assert purl_epoch("pkg:rpm/a/b@1?epoch=x") is None
    assert purl_epoch("pkg:rpm/a/b@1?EPOCH=2") == "2"


def test_the_upload_rule_keeps_the_epoch_and_rule_1_dropped_it() -> None:
    """Unit 2b-03 moved SARIF ingest to package rule 2 (D2b-1); rule 1 is
    kept only for the recompute to tell which stored value a row came from."""
    parsed = normalize_purl("pkg:rpm/rocky/openssl@3.0.7?epoch=1")
    assert parsed is not None and parsed[0] == "pkg:rpm/rocky/openssl@1:3.0.7"
    legacy = normalize_purl_v1("pkg:rpm/rocky/openssl@3.0.7?epoch=1")
    assert legacy is not None and legacy[0] == "pkg:rpm/rocky/openssl@3.0.7"


def test_an_epoch_is_never_moved_to_another_package() -> None:
    reported = "pkg:rpm/rocky/openssl@3.0.7-24.el9?arch=x86_64&epoch=1"
    assert identity_purl("pkg:rpm/rocky/openssl-libs@3.0.7-24.el9", reported) == (
        "pkg:rpm/rocky/openssl-libs@3.0.7-24.el9"
    )
    assert identity_purl("pkg:rpm/rocky/openssl@3.0.8-1.el9", reported) == (
        "pkg:rpm/rocky/openssl@3.0.8-1.el9"
    )
    # The stored purl's own epoch wins over a reported one.
    assert identity_purl("pkg:rpm/rocky/openssl@3.0.7-24.el9?epoch=2", reported) == (
        "pkg:rpm/rocky/openssl@3.0.7-24.el9?epoch=2"
    )
    # Qualifiers already there: appended, before a subpath.
    assert identity_purl("pkg:rpm/rocky/openssl@3.0.7-24.el9?arch=x86_64#sub", reported) == (
        "pkg:rpm/rocky/openssl@3.0.7-24.el9?arch=x86_64&epoch=1#sub"
    )


def _identity(purl: str, **over: str | None) -> PortalIdentity:
    values: dict[str, str | None] = {
        "package_type": "npm",
        "namespace": None,
        "name": "left-pad",
        "version": "1.0.0",
    }
    values.update(over)
    return portal_identity(
        "sca",
        purl_with_version=purl,
        reported=None,
        package_type=str(values["package_type"]),
        namespace=values["namespace"],
        name=str(values["name"]),
        version=str(values["version"]),
        vulnerability_id="cve-2026-1",
    )


def test_an_unreadable_purl_falls_back_to_the_package_ref() -> None:
    identity = _identity("not-a-purl")
    assert identity.package_purl is None
    assert identity.package_ref == "npm/left-pad@1.0.0"
    assert identity.vulnerability_ref == "CVE-2026-1"
    assert identity.fingerprint == package_fingerprint(
        "sca", "ref", "npm/left-pad@1.0.0", "CVE-2026-1"
    )


def test_the_fallback_keeps_the_ecosystem_and_the_namespace() -> None:
    plain = _identity("not-a-purl").fingerprint
    assert _identity("not-a-purl", package_type="pypi").fingerprint != plain
    scoped = _identity("not-a-purl", namespace="@acme").fingerprint
    assert scoped != plain
    assert portal_package_ref("Maven", "org.example", "core", "1") == "maven/org.example/core@1"


def test_a_readable_purl_is_recomputable_from_the_stored_columns() -> None:
    identity = _identity("pkg:npm/left-pad@1.0.0?type=tgz")
    assert identity.package_ref is None
    assert identity.package_purl == "pkg:npm/left-pad@1.0.0"
    assert identity.fingerprint == package_fingerprint(
        "sca",
        "purl",
        identity.package_purl,
        identity.vulnerability_ref,
    )
    # The gate is part of the identity.
    assert identity.fingerprint != portal_package_fingerprint(
        "container", "pkg:npm/left-pad@1.0.0", "CVE-2026-1"
    )


def test_reported_purl_reads_only_a_string() -> None:
    assert reported_purl({"PkgIdentifier": {"PURL": "pkg:npm/a@1"}}) == "pkg:npm/a@1"
    assert reported_purl({"PkgIdentifier": {"PURL": 1}}) is None
    assert reported_purl({"PkgIdentifier": "x"}) is None
    assert reported_purl(None) is None


@pytest.mark.parametrize(
    ("attribute", "code", "busy"),
    [
        ("pgcode", "55P03", True),  # lock_timeout, psycopg2
        ("pgcode", "40P01", True),  # deadlock, psycopg2
        ("sqlstate", "40P01", True),  # deadlock, asyncpg
        ("pgcode", "23505", False),
    ],
)
def test_a_lock_timeout_and_a_deadlock_both_retry(attribute: str, code: str, busy: bool) -> None:
    from types import SimpleNamespace

    from sqlalchemy.exc import DBAPIError

    from services.sca_identity_link import _is_busy

    error = DBAPIError("SELECT 1", {}, SimpleNamespace(**{attribute: code}))
    assert _is_busy(error) is busy


def test_the_fallback_ref_drops_a_credential_in_the_version() -> None:
    """The ref is stored and is the fingerprint input: neither keeps a token."""
    identity = _identity("not-a-purl", version="git+https://u:tok@h/r.git")
    # Removed before the part is encoded: an encoded URL is no longer seen.
    assert identity.package_ref == "npm/left-pad@git+https:%2F%2Fh%2Fr.git"
    assert "tok" not in identity.package_ref
    assert identity.fingerprint == package_fingerprint(
        "sca", "ref", "npm/left-pad@git+https:%2F%2Fh%2Fr.git", "CVE-2026-1"
    )
    leaked = package_fingerprint(
        "sca", "ref", "npm/left-pad@git+https://u:tok@h/r.git", "CVE-2026-1"
    )
    assert identity.fingerprint != leaked


def test_the_busy_error_survives_a_pickle_round_trip() -> None:
    """Celery may pickle the exception a retry carries; one-arg rebuild fails."""
    import pickle
    import uuid

    from services.sca_identity_link import ScanIdentityLinkBusy

    scan_id, project_id = uuid.uuid4(), uuid.uuid4()
    copy = pickle.loads(pickle.dumps(ScanIdentityLinkBusy(scan_id, project_id, "sca")))
    assert (copy.scan_id, copy.project_id, copy.check_type) == (scan_id, project_id, "sca")
