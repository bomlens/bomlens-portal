"""Trivy's copy of an SPDX document (``services.trivy_spdx``).

Real Syft and Trivy output, see ``tests/fixtures/os_names_spdx/PROVENANCE.md``.
The operating system packages added here are what the fixtures lack: a
document that states one itself, under an id Trivy reads.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tasks._trivy_input import prepare_trivy_sbom

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "os_names_spdx"
OS_ID = "SPDXRef-OperatingSystem-stated"


def _prepare(tmp_path: Path, sbom: Path) -> tuple[Path, dict[str, int]]:
    left_out: list[dict[str, int]] = []
    copy = prepare_trivy_sbom(sbom, workspace=tmp_path / "w", on_left_out=left_out.append)
    assert len(left_out) == 1
    return copy, left_out[0]


def _write(tmp_path: Path, name: str, content: str) -> Path:
    path = tmp_path / name
    path.write_bytes(content.encode("utf-8", errors="surrogateescape"))
    return path


def _purls(doc: dict[str, Any]) -> list[str]:
    return [
        r["referenceLocator"]
        for p in doc["packages"]
        for r in p.get("externalRefs", [])
        if r["referenceType"] == "purl"
    ]


def _rpms(text: str) -> int:
    return text.count("pkg:rpm/")


def _stated_json(name: str, version: str, *, source: str = "ubi10") -> dict[str, Any]:
    doc: dict[str, Any] = json.loads((FIXTURES / f"{source}.syft.spdx.json").read_text())
    package: dict[str, Any] = {"SPDXID": OS_ID, "name": name}
    if version:
        package["versionInfo"] = version
    doc["packages"].append(package)
    rpm = next(p["SPDXID"] for p in doc["packages"] if "-rpm-" in p["SPDXID"])
    doc["relationships"].append(
        {"spdxElementId": OS_ID, "relationshipType": "CONTAINS", "relatedSpdxElement": rpm}
    )
    doc["documentDescribes"] = [OS_ID, rpm]
    return doc


def _stated_tv(name: str, version: str) -> str:
    version_line = f"PackageVersion: {version}\n" if version else ""
    package = f"PackageName: {name}\nSPDXID: {OS_ID}\n{version_line}\n"
    text = (FIXTURES / "ubi10.syft.spdx").read_text()
    return text.replace("PackageName: ", f"{package}PackageName: ", 1)


def _references(doc: dict[str, Any]) -> set[str]:
    ends = {
        e for r in doc["relationships"] for e in (r["spdxElementId"], r["relatedSpdxElement"])
    }
    return ends | set(doc.get("documentDescribes", []))


@pytest.mark.parametrize("version", ["2.2", "2.3"])
@pytest.mark.parametrize(
    ("system", "release", "namespace"),
    [("redhat", "10.0", "redhat"), ("centos", "10", "centos"), ("rhel", "10.0", "redhat")],
)
def test_json_stating_an_unsupported_release_is_scanned_without_its_rpms(
    tmp_path: Path, version: str, system: str, release: str, namespace: str
) -> None:
    doc = _stated_json(system, release)
    doc["spdxVersion"] = f"SPDX-{version}"
    text = json.dumps(doc).replace("pkg:rpm/redhat/", f"pkg:rpm/{namespace}/")
    sbom = _write(tmp_path, "upload.spdx.json", text)

    copy, left_out = _prepare(tmp_path, sbom)

    read = json.loads(copy.read_text())
    assert left_out == {"rpm": _rpms(text)}
    assert _rpms(copy.read_text()) == 0
    kept = {p["SPDXID"] for p in read["packages"]} | {"SPDXRef-DOCUMENT"}
    files = {f["SPDXID"] for f in read["files"]}
    assert OS_ID in kept
    assert _references(read) <= kept | files
    assert read["documentDescribes"] == [OS_ID]
    assert sbom.read_text() == text


@pytest.mark.parametrize(("system", "release"), [("redhat", "10.0"), ("rhel", "10.0")])
def test_tag_value_stating_an_unsupported_release_is_scanned_without_its_rpms(
    tmp_path: Path, system: str, release: str
) -> None:
    text = _stated_tv(system, release)
    sbom = _write(tmp_path, "upload.spdx", text)

    copy, left_out = _prepare(tmp_path, sbom)

    read = copy.read_text()
    assert left_out == {"rpm": 3}
    assert _rpms(read) == 0
    assert "PackageName: redhat\n" in read
    assert "SPDXRef-Package-rpm-" not in read
    assert "PackageName: registry.access.redhat.com/ubi10/ubi-minimal" in read
    assert "Relationship: SPDXRef-DOCUMENT DESCRIBES" in read
    assert sbom.read_text() == text


@pytest.mark.parametrize("serialisation", ["json", "tag-value"])
def test_amazon_with_no_version_is_taken_out(tmp_path: Path, serialisation: str) -> None:
    if serialisation == "json":
        text = json.dumps(_stated_json("amzn", "", source="amazonlinux"))
        sbom = _write(tmp_path, "upload.spdx.json", text)
    else:
        sbom = _write(tmp_path, "upload.spdx", _stated_tv("amazon", ""))

    copy, _ = _prepare(tmp_path, sbom)

    read = copy.read_text()
    assert OS_ID not in read
    if serialisation == "json":
        doc = json.loads(read)
        # Inferred again from the ``distro=`` of the packages.
        os_packages = [
            p for p in doc["packages"] if p["SPDXID"].startswith("SPDXRef-OperatingSystem")
        ]
        assert [(p["name"], p["versionInfo"]) for p in os_packages] == [("amazon", "2023")]
        assert all(p.startswith("pkg:rpm/amazon/") for p in _purls(doc) if ":rpm/" in p)


@pytest.mark.parametrize(
    ("image", "namespace"),
    [
        ("almalinux", "alma"),
        ("amazonlinux", "amazon"),
        ("oraclelinux", "oracle"),
        ("sles", "suse"),
        ("mariner", "cbl-mariner"),
        ("ubi", "redhat"),
    ],
)
def test_syft_names_are_renamed_to_the_ones_trivy_knows(
    tmp_path: Path, image: str, namespace: str
) -> None:
    sbom = FIXTURES / f"{image}.syft.spdx.json"

    copy, left_out = _prepare(tmp_path, sbom)

    rpms = [p for p in _purls(json.loads(copy.read_text())) if p.startswith("pkg:rpm/")]
    assert left_out == {}
    assert rpms and all(p.startswith(f"pkg:rpm/{namespace}/") for p in rpms)


def test_stated_operating_system_name_is_renamed_in_tag_value(tmp_path: Path) -> None:
    text = _stated_tv("almalinux", "9").replace("pkg:rpm/redhat/", "pkg:rpm/almalinux/")

    copy, left_out = _prepare(tmp_path, _write(tmp_path, "upload.spdx", text))

    read = copy.read_text()
    assert left_out == {}
    assert "PackageName: alma\n" in read
    assert read.count("purl pkg:rpm/alma/") == 3
    assert read == text.replace("PackageName: almalinux\n", "PackageName: alma\n").replace(
        "pkg:rpm/almalinux/", "pkg:rpm/alma/"
    )


@pytest.mark.parametrize("serialisation", ["json", "tag-value"])
def test_a_supported_release_is_read_as_written(tmp_path: Path, serialisation: str) -> None:
    if serialisation == "json":
        sbom = _write(tmp_path, "upload.spdx.json", json.dumps(_stated_json("redhat", "9.4")))
    else:
        sbom = _write(tmp_path, "upload.spdx", _stated_tv("redhat", "9.4"))

    assert _prepare(tmp_path, sbom) == (sbom, {})


@pytest.mark.parametrize("name", ["ubi10.trivy.spdx.json", "ubi10.trivy.spdx"])
def test_trivys_own_spdx_of_rhel_10_loses_its_rpms(tmp_path: Path, name: str) -> None:
    copy, left_out = _prepare(tmp_path, FIXTURES / name)

    assert left_out == {"rpm": 3}
    assert _rpms(copy.read_text()) == 0


@pytest.mark.parametrize(
    "comment",
    [
        "ContentSet: rhel-10-for-x86_64-baseos-rpms",
        "ContentSet: no-such-content-set",
        "NVR: ",
    ],
)
def test_build_info_does_not_keep_an_rpm(tmp_path: Path, comment: str) -> None:
    """The counts are the CycloneDX ones, and nothing is left to fail on."""
    doc = _stated_json("redhat", "10.0")
    for package in doc["packages"]:
        package["annotations"] = [{"comment": comment}]
        package["attributionTexts"] = [comment]
    cyclonedx = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {"type": "operating-system", "name": "redhat", "version": "10.0"},
            *(
                {
                    "type": "library",
                    "name": "p",
                    "purl": purl,
                    "properties": [{"name": "aquasecurity:trivy:ContentSet", "value": "x"}],
                }
                for purl in _purls(doc)
                if ":rpm/" in purl
            ),
        ],
    }

    spdx, spdx_left_out = _prepare(
        tmp_path, _write(tmp_path, "upload.spdx.json", json.dumps(doc))
    )
    _, cdx_left_out = _prepare(
        tmp_path, _write(tmp_path, "upload.cdx.json", json.dumps(cyclonedx))
    )

    assert spdx_left_out == cdx_left_out == {"rpm": 3}
    assert _rpms(spdx.read_text()) == 0


@pytest.mark.parametrize("category", ["PACKAGE-MANAGER", "PACKAGE_MANAGER"])
def test_only_a_package_manager_purl_is_read(tmp_path: Path, category: str) -> None:
    doc = _stated_json("redhat", "9.4")
    for package in doc["packages"]:
        for ref in package.get("externalRefs", []):
            ref["referenceCategory"] = category
        package.setdefault("externalRefs", []).insert(
            0,
            {
                "referenceCategory": "OTHER",
                "referenceType": "purl",
                "referenceLocator": "pkg:rpm/fedora/other@1",
            },
        )
    doc["packages"] = [p for p in doc["packages"] if p["SPDXID"] != OS_ID]
    doc["packages"].append({"SPDXID": OS_ID, "name": "redhat", "versionInfo": "9.4"})
    sbom = _write(tmp_path, "upload.spdx.json", json.dumps(doc))

    assert _prepare(tmp_path, sbom) == (sbom, {})

    doc["packages"][-1]["versionInfo"] = "10.0"
    copy, left_out = _prepare(tmp_path, _write(tmp_path, "ten.spdx.json", json.dumps(doc)))
    assert left_out == {"rpm": 3}
    assert "pkg:rpm/redhat/" not in copy.read_text()


@pytest.mark.parametrize("category", ["PACKAGE-MANAGER", "PACKAGE_MANAGER"])
def test_tag_value_reads_both_spellings_of_the_category(
    tmp_path: Path, category: str
) -> None:
    text = _stated_tv("redhat", "10.0").replace("PACKAGE-MANAGER purl", f"{category} purl")

    _, left_out = _prepare(tmp_path, _write(tmp_path, "upload.spdx", text))

    assert left_out == {"rpm": 3}


@pytest.mark.parametrize("serialisation", ["json", "tag-value"])
def test_an_operating_system_package_is_not_left_out_for_its_own_purl(
    tmp_path: Path, serialisation: str
) -> None:
    purl = "pkg:rpm/fedora/system@1"
    if serialisation == "json":
        doc = _stated_json("redhat", "10.0")
        doc["packages"][-1]["externalRefs"] = [
            {
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": purl,
            }
        ]
        sbom = _write(tmp_path, "upload.spdx.json", json.dumps(doc))
    else:
        text = _stated_tv("redhat", "10.0").replace(
            "PackageVersion: 10.0\n",
            f"PackageVersion: 10.0\nExternalRef: PACKAGE-MANAGER purl {purl}\n",
            1,
        )
        sbom = _write(tmp_path, "upload.spdx", text)

    copy, left_out = _prepare(tmp_path, sbom)

    assert left_out == {"rpm": 3}
    assert OS_ID in copy.read_text() and purl in copy.read_text()


def test_tag_value_keeps_a_file_section_that_follows_a_removed_package(
    tmp_path: Path,
) -> None:
    files = "FileName: ./kept\nSPDXID: SPDXRef-File-kept\n\n"
    text = _stated_tv("redhat", "10.0")
    last = text.rindex("ExternalRef: PACKAGE-MANAGER purl pkg:rpm/")
    end = text.index("\n", last) + 1
    text = text[:end] + "\n" + files + text[end:]

    copy, left_out = _prepare(tmp_path, _write(tmp_path, "upload.spdx", text))

    assert left_out == {"rpm": 3}
    assert files.strip() in copy.read_text()


@pytest.mark.parametrize(
    "comment",
    [
        "PackageComment: see <text>\nFileName: not a tag\n</text>",
        "PackageComment: see <text>one</text> then <text>\nPackageName: no\n</text>",
        "PackageComment: see <text>one line</text> here",
    ],
)
def test_tag_value_text_starting_inside_a_value_stays_whole(
    tmp_path: Path, comment: str
) -> None:
    text = _stated_tv("redhat", "10.0").replace(
        "ExternalRef: PACKAGE-MANAGER purl pkg:rpm/",
        f"{comment}\nExternalRef: PACKAGE-MANAGER purl pkg:rpm/",
    )

    copy, left_out = _prepare(tmp_path, _write(tmp_path, "upload.spdx", text))

    read = copy.read_text()
    assert left_out == {"rpm": 3}
    assert "<text>" not in read and "</text>" not in read
    assert "not a tag" not in read and "PackageName: no\n" not in read


def test_tag_value_text_blocks_comments_and_other_bytes_survive(tmp_path: Path) -> None:
    comment = (
        "DocumentComment: <text>\nPackageName: not a package\n"
        "Relationship: A CONTAINS B \udcff\n</text>\n"
    )
    text = _stated_tv("redhat", "10.0").replace("Creator: ", f"{comment}Creator: ", 1)
    rpm_id = next(
        line.split()[1] for line in text.splitlines() if line.startswith("SPDXID: SPDXRef-Package-")
    )
    text += (
        f"Relationship: {OS_ID} CONTAINS {rpm_id}\n"
        "RelationshipComment: <text>goes with it\nand so does this</text>\n"
        f"Relationship: SPDXRef-DOCUMENT DESCRIBES {OS_ID}\r\n"
        "RelationshipComment: <text>stays</text>\n"
    )

    copy, left_out = _prepare(tmp_path, _write(tmp_path, "upload.spdx", text))

    read = copy.read_bytes().decode("utf-8", errors="surrogateescape")
    assert left_out == {"rpm": 3}
    assert comment in read
    assert rpm_id not in read
    assert "goes with it" not in read and "and so does this" not in read
    assert f"DESCRIBES {OS_ID}\r\nRelationshipComment: <text>stays</text>" in read
