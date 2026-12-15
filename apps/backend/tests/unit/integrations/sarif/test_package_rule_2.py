# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Package rule 2 (stage 2b, unit 2b-03): one canonical form per package.

Rule 2 keeps the rpm epoch in the version and encodes the separators inside a
decoded part, so an upload and a portal scan of the same package share a
fingerprint and two packages never do. What this pins:

* the collisions of rule 1 (review note 3) are gone, in the purl and in the
  fallback ``ref``, and a brute force over the separator characters finds no
  two packages with one canonical form;
* every purl in the recorded fixtures keeps its rule 1 form but for the
  epoch, so the stored fingerprints that move are the rpm ones;
* a recorded grype upload of an rpm with ``epoch=1`` and the recorded Trivy
  report of the same image give the same fingerprint;
* the recompute reads back which stored value a row came from.
"""

from __future__ import annotations

import gzip
import itertools
import json
import re
from pathlib import Path
from urllib.parse import quote

import pytest

from integrations.sarif import portal_package_fingerprint
from integrations.sarif.fingerprint import (
    PACKAGE_FINGERPRINT_VERSION,
    normalize_purl,
    normalize_purl_v1,
    portal_package_ref,
    purl_epoch,
)
from services.sca_identity_backfill import recomputed_upload_purl
from tests.unit.integrations.sarif import _fixtures as fx

FIXTURES = Path(__file__).resolve().parents[3] / "fixtures"
_PURL = re.compile(r'"(pkg:[^"\s]{1,2000})"')


def _recorded_purls() -> set[str]:
    found: set[str] = set()
    for path in FIXTURES.rglob("*"):
        if path.suffix == ".gz":
            text = gzip.decompress(path.read_bytes()).decode("utf-8", errors="ignore")
        elif path.suffix in {".json", ".sarif"}:
            text = path.read_text(encoding="utf-8", errors="ignore")
        else:
            continue
        found.update(_PURL.findall(text))
    return found


# ---------------------------------------------------------------------------
# Collisions of rule 1
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("one", "other"),
    [
        # Review note 3: (namespace a, name b) and (name a/b).
        ("pkg:npm/a%2Fb@1", "pkg:npm/a/b@1"),
        # An "@" in the name and one in the version.
        ("pkg:npm/a%40b@1", "pkg:npm/a@b%401"),
        # A "/" in the version and a namespace segment.
        ("pkg:generic/x@1%2F2", "pkg:generic/x%401/2"),
        # A "/" in the type.
        ("pkg:a%2Fb/c@1", "pkg:a/b/c@1"),
        # Namespace segments that held an encoded "/".
        ("pkg:golang/a%2Fb/c@1", "pkg:golang/a/b/c@1"),
    ],
)
def test_two_packages_rule_1_merged_stay_apart(one: str, other: str) -> None:
    old_one, old_other = normalize_purl_v1(one), normalize_purl_v1(other)
    new_one, new_other = normalize_purl(one), normalize_purl(other)
    assert old_one is not None and old_other is not None
    assert new_one is not None and new_other is not None
    # The case is a real rule 1 collision, not one rule 2 merely reformats.
    assert old_one[0] == old_other[0]
    assert new_one[0] != new_other[0]
    assert portal_package_fingerprint("sca", one, "CVE-1") != portal_package_fingerprint(
        "sca", other, "CVE-1"
    )


def test_review_note_3_case_is_written_with_the_slash_encoded() -> None:
    assert normalize_purl("pkg:npm/a%2Fb@1") == ("pkg:npm/a%2Fb@1", "", "a/b", "1")
    assert normalize_purl("pkg:npm/a/b@1") == ("pkg:npm/a/b@1", "a", "b", "1")
    # "%" is encoded too, or a literal "%2F" would read as the encoded "/".
    assert normalize_purl("pkg:npm/a%252Fb@1") == ("pkg:npm/a%252Fb@1", "", "a%2Fb", "1")


@pytest.mark.parametrize(
    ("one", "other"),
    [
        (("npm", "a", "b", "1"), ("npm", None, "a/b", "1")),
        (("npm", None, "a@b", "1"), ("npm", None, "a", "b@1")),
        (("npm", "a/b", "c", "1"), ("npm", "a", "b/c", "1")),
        (("npm", None, "a%2Fb", "1"), ("npm", None, "a/b", "1")),
        (("go", "a", "b", "1/2"), ("go", "a", "b@1", "2")),
    ],
)
def test_two_fallback_refs_rule_1_merged_stay_apart(
    one: tuple[str, str | None, str, str], other: tuple[str, str | None, str, str]
) -> None:
    assert portal_package_ref(*one) != portal_package_ref(*other)


def test_the_fallback_ref_encodes_each_part() -> None:
    assert portal_package_ref("npm", "a", "b", "1") == "npm/a/b@1"
    assert portal_package_ref("npm", None, "a/b", "1") == "npm/a%2Fb@1"
    assert portal_package_ref("golang", "github.com/x", "y", "v1") == "golang/github.com%2Fx/y@v1"


_ALPHABET = ("a", "/", "@", "%", "%2F")


def _encoded(value: str) -> str:
    return quote(value, safe="")


def test_no_two_packages_share_a_canonical_form() -> None:
    """Every (namespace, name, version) over the separator characters, each
    written into a purl the way a spec-following producer encodes it."""
    values = ["".join(p) for n in (1, 2) for p in itertools.product(_ALPHABET, repeat=n)]
    seen: dict[str, tuple[str, str, str]] = {}
    for namespace, name, version in itertools.product(["", *values], values, ["", *values]):
        purl = "pkg:npm/" + (f"{_encoded(namespace)}/" if namespace else "")
        purl += _encoded(name) + (f"@{_encoded(version)}" if version else "")
        parsed = normalize_purl(purl)
        assert parsed is not None, purl
        key = (namespace, name, version)
        assert seen.setdefault(parsed[0], key) == key, (purl, seen[parsed[0]])
    assert len(seen) > 10_000


def test_the_fallback_ref_has_no_collisions_either() -> None:
    values = ["".join(p) for n in (1, 2) for p in itertools.product(_ALPHABET, repeat=n)]
    seen: dict[str, tuple[str | None, str, str]] = {}
    for namespace, name, version in itertools.product([None, *values], values, values):
        ref = portal_package_ref("npm", namespace, name, version)
        key = (namespace, name, version)
        assert seen.setdefault(ref, key) == key, (ref, seen[ref])


def test_a_credential_is_removed_before_the_part_is_encoded() -> None:
    purl = "pkg:generic/tool@" + _encoded("git+https://u:tok@h/r.git")
    parsed = normalize_purl(purl)
    assert parsed is not None
    assert "tok" not in parsed[0]
    assert parsed[0] == "pkg:generic/tool@git+https:%2F%2Fh%2Fr.git"


# ---------------------------------------------------------------------------
# What does not move
# ---------------------------------------------------------------------------


def test_recorded_purls_keep_their_rule_1_form_but_for_the_epoch() -> None:
    """No recorded purl has a separator inside a part, so only the epoch
    moves a fingerprint: the recompute changes the rpm rows and no others."""
    purls = _recorded_purls()
    assert len(purls) > 10_000
    assert {p for p in purls if normalize_purl(p) != _rule_1_with_epoch(p)} == set()
    epoch_moved = {p for p in purls if normalize_purl(p) != normalize_purl_v1(p)}
    # The recorded rpm images carry epochs: the rule is exercised, not idle.
    assert len(epoch_moved) >= 3
    assert all(purl_epoch(p) is not None for p in epoch_moved)


def _rule_1_with_epoch(purl: str) -> tuple[str, str, str, str] | None:
    """Rule 1 plus only the epoch: what rule 2 gives when nothing is encoded."""
    parsed = normalize_purl_v1(purl)
    epoch = purl_epoch(purl)
    if parsed is None or epoch is None or not parsed[3] or re.match(r"[0-9]+:", parsed[3]):
        return parsed
    canonical, namespace, name, version = parsed
    head = canonical[: canonical.rindex("@")]
    return f"{head}@{epoch}:{version}", namespace, name, f"{epoch}:{version}"


# ---------------------------------------------------------------------------
# An upload and a portal scan meet
# ---------------------------------------------------------------------------


def test_a_recorded_rpm_upload_meets_the_recorded_portal_identity() -> None:
    report = json.loads((FIXTURES / "trivy" / "rocky-9-image-report.json").read_text())
    portal = {
        portal_package_fingerprint("container", v["PkgIdentifier"]["PURL"], v["VulnerabilityID"])
        for r in report["Results"]
        for v in r.get("Vulnerabilities") or []
    }
    rows = fx.normalize(fx.GRYPE_EPOCH).results
    openssl = [row for row in rows if row.package_purl and "/openssl@" in row.package_purl]
    assert openssl
    for row in openssl:
        assert row.package_purl == "pkg:rpm/rocky/openssl@1:3.0.7-24.el9"
        assert row.fingerprint_version == PACKAGE_FINGERPRINT_VERSION
    shared = [row for row in openssl if row.vulnerability_ref == "CVE-2024-12797"]
    assert len(shared) == 1 and shared[0].fingerprint in portal


def test_only_package_findings_carry_the_package_rule_version() -> None:
    package = fx.normalize(fx.GRYPE_IMAGE).results
    assert {row.fingerprint_version for row in package} == {PACKAGE_FINGERPRINT_VERSION}
    other = fx.normalize(fx.SEMGREP).results
    assert {row.fingerprint_version for row in other} == {1}


# ---------------------------------------------------------------------------
# The recompute reads back the stored value
# ---------------------------------------------------------------------------

_OPENSSL = "pkg:rpm/rocky/openssl@3.0.7-24.el9?arch=x86_64&distro=rocky-9.3&epoch=1"


def test_one_raw_purl_gives_its_rule_2_form() -> None:
    stored = "pkg:rpm/rocky/openssl@3.0.7-24.el9"
    assert recomputed_upload_purl(stored, {"purl": _OPENSSL}) == (
        "pkg:rpm/rocky/openssl@1:3.0.7-24.el9"
    )


def test_the_raw_purl_the_upload_chose_from_a_list() -> None:
    other = "pkg:rpm/rocky/openssl@3.0.8-1.el9?epoch=1"
    stored = "pkg:rpm/rocky/openssl@3.0.8-1.el9"
    assert recomputed_upload_purl(stored, {"purl": [_OPENSSL, other]}) == (
        "pkg:rpm/rocky/openssl@1:3.0.8-1.el9"
    )


def test_a_list_the_upload_could_not_choose_from_stays_joined() -> None:
    other = "pkg:rpm/rocky/openssl@3.0.8-1.el9?epoch=1"
    stored = "pkg:rpm/rocky/openssl@3.0.7-24.el9,pkg:rpm/rocky/openssl@3.0.8-1.el9"
    assert recomputed_upload_purl(stored, {"purl": [_OPENSSL, other]}) == (
        "pkg:rpm/rocky/openssl@1:3.0.7-24.el9,pkg:rpm/rocky/openssl@1:3.0.8-1.el9"
    )


@pytest.mark.parametrize(
    "raw_inputs",
    [None, {}, {"purl": None}, {"purl": 3}, {"purl": "pkg:rpm/rocky/other@1"}, "pkg:x/y@1"],
)
def test_no_raw_purl_leading_back_gives_nothing(raw_inputs: object) -> None:
    assert recomputed_upload_purl("pkg:rpm/rocky/openssl@3.0.7-24.el9", raw_inputs) is None


def test_no_stored_value_gives_nothing() -> None:
    assert recomputed_upload_purl(None, {"purl": _OPENSSL}) is None
