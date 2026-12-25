# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The component list of Trivy's copy, on real generator output."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from services.sbom_component_walk import MAX_NESTING_DEPTH, iter_components
from services.trivy_component_tree import flatten_components
from tasks._trivy_input import prepare_trivy_sbom

_FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "sbom_ingest"
_NPM = _FIXTURES / "nested-cyclonedx-npm.cdx.json"
_MERGED = _FIXTURES / "nested-hierarchical-merge.cdx.json"


def _copy(
    tmp_path: Path, document: dict[str, Any], left_out: list[dict[str, int]] | None = None
) -> dict[str, Any]:
    original = tmp_path / "upload.cdx.json"
    original.write_text(json.dumps(document), encoding="utf-8")
    before = original.read_bytes()
    prepared = prepare_trivy_sbom(
        original,
        workspace=tmp_path / "scan",
        on_left_out=None if left_out is None else left_out.append,
    )
    assert original.read_bytes() == before
    copy: dict[str, Any] = json.loads(prepared.read_text(encoding="utf-8"))
    return copy


def _load(path: Path) -> dict[str, Any]:
    document: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return document


def _systems(document: dict[str, Any]) -> list[tuple[str, str]]:
    return [
        (c["name"], c["version"])
        for c in iter_components(document["components"])
        if c["type"] == "operating-system"
    ]


def _purls(document: dict[str, Any]) -> list[str]:
    return [c["purl"] for c in document["components"] if "purl" in c]


def _lib(purl: str, ref: str | None = None) -> dict[str, Any]:
    return {"type": "library", "name": purl, "purl": purl, "bom-ref": ref or purl}


def test_nested_components_are_listed_at_the_top_level(tmp_path: Path) -> None:
    source = _load(_NPM)
    copy = _copy(tmp_path, source)

    assert _purls(copy) == [
        "pkg:npm/minimist@1.2.5",
        "pkg:npm/mkdirp@0.5.1",
        "pkg:npm/minimist@0.0.8",
    ]
    assert not any("components" in c for c in copy["components"])
    assert copy["dependencies"] == source["dependencies"]


def test_of_two_nested_systems_the_one_the_packages_name_stays(tmp_path: Path) -> None:
    source = _load(_MERGED)
    assert [name for name, _ in _systems(source)] == ["debian", "alpine"]

    copy = _copy(tmp_path, source)

    assert _systems(copy) == [("debian", "12.15")]
    # apk packages cannot be matched under Debian, and fail the run there.
    assert not any(p.startswith("pkg:apk/") for p in _purls(copy))
    assert any(p.startswith("pkg:deb/") for p in _purls(copy))
    assert "pkg:npm/minimist@0.0.8" in _purls(copy)


def test_a_top_level_system_wins_over_nested_ones(tmp_path: Path) -> None:
    source = _load(_MERGED)
    source["components"].append(
        {"type": "operating-system", "name": "alpine", "version": "3.22.8"}
    )

    copy = _copy(tmp_path, source)

    assert _systems(copy) == [("alpine", "3.22.8")]
    assert not any(p.startswith("pkg:deb/") for p in _purls(copy))


def test_a_nested_system_the_packages_contradict_gives_way(tmp_path: Path) -> None:
    """Top-level Debian packages, and only a nested Alpine entry."""
    deb = "pkg:deb/debian/zlib1g@1.2.13?distro=debian-12"
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            _lib(deb),
            {
                "type": "container",
                "name": "sidecar",
                "components": [
                    {"type": "operating-system", "name": "alpine", "version": "3.22"}
                ],
            },
        ],
    }

    assert _systems(_copy(tmp_path, document)) == [("debian", "12")]


def test_packages_of_two_kinds_with_no_system_are_left_out(tmp_path: Path) -> None:
    """Without a distro qualifier no system can be inferred."""
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            _lib("pkg:deb/debian/zlib1g@1.2.13"),
            _lib("pkg:apk/alpine/zlib@1.3"),
            _lib("pkg:npm/minimist@0.0.8"),
        ],
    }

    told: list[dict[str, int]] = []

    assert _purls(_copy(tmp_path, document, told)) == ["pkg:npm/minimist@0.0.8"]
    assert told == [{"deb": 1, "apk": 1}]


def test_a_shared_ref_is_made_unique_and_the_system_keeps_it(tmp_path: Path) -> None:
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"type": "application", "bom-ref": "app"}},
        "components": [
            _lib("pkg:npm/a@1", "x"),
            _lib("pkg:npm/b@1", "x"),
            _lib("pkg:npm/c@1", "x#2"),
            _lib("pkg:npm/d@1", "app"),
            {"type": "operating-system", "name": "debian", "version": "12", "bom-ref": "x"},
        ],
    }

    refs = [c["bom-ref"] for c in _copy(tmp_path, document)["components"]]

    assert refs == ["x#3", "x#4", "x#2", "app#2", "x"]


def test_nesting_past_the_persisted_depth_is_not_scanned(tmp_path: Path) -> None:
    component: dict[str, Any] = _lib("pkg:npm/p0@1")
    deepest = component
    for level in range(1, MAX_NESTING_DEPTH + 20):
        child = _lib(f"pkg:npm/p{level}@1")
        deepest["components"] = [child]
        deepest = child
    document = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [component]}

    copy = _copy(tmp_path, document)

    assert len(copy["components"]) == len(iter_components(document["components"]))
    assert not any("components" in c for c in copy["components"])


def _image(os_name: str, os_version: str, *purls: str) -> dict[str, Any]:
    system = {"type": "operating-system", "name": os_name, "version": os_version}
    return {
        "type": "container",
        "name": f"{os_name}-{os_version}",
        "components": [system, *(_lib(p) for p in purls)],
    }


def _document(*components: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": list(components), **extra}


@pytest.mark.parametrize(
    ("first", "second", "kind"),
    [
        (("rocky", "9.4", "pkg:rpm/rocky/bash@5.1", "pkg:rpm/rocky/zlib@1.2"),
         ("rocky", "8.10", "pkg:rpm/rocky/openssl@1.1"), "rpm"),
        (("debian", "12.5", "pkg:deb/debian/bash@5.2", "pkg:deb/debian/zlib1g@1.2"),
         ("ubuntu", "22.04", "pkg:deb/ubuntu/openssl@3.0"), "deb"),
    ],
    ids=["two_releases", "two_distributions"],
)
def test_packages_under_a_system_that_is_not_kept_are_left_out(
    tmp_path: Path, first: tuple[str, ...], second: tuple[str, ...], kind: str
) -> None:
    told: list[dict[str, int]] = []
    document = _document(_image(*second), _image(*first))

    copy = _copy(tmp_path, document, told)

    assert _systems(copy) == [(first[0], first[1])]
    assert [p for p in _purls(copy)] == list(first[2:])
    assert told == [{kind: 1}]


def test_two_images_of_one_distribution_keep_every_package(tmp_path: Path) -> None:
    told: list[dict[str, int]] = []
    document = _document(
        _image("debian", "12.5", "pkg:deb/debian/bash@5.2"),
        _image("debian", "12.7", "pkg:deb/debian/zlib1g@1.2"),
    )

    assert len(_purls(_copy(tmp_path, document, told))) == 2
    assert told == [{}]


def test_a_subject_that_is_an_operating_system_wins(tmp_path: Path) -> None:
    told: list[dict[str, int]] = []
    document = _document(
        _lib("pkg:deb/debian/bash@5.2"),
        _image("alpine", "3.22", "pkg:apk/alpine/zlib@1.3"),
        metadata={"component": {"type": "operating-system", "name": "debian", "version": "12"}},
    )

    copy = _copy(tmp_path, document, told)

    assert _systems(copy) == []
    assert _purls(copy) == ["pkg:deb/debian/bash@5.2"]
    assert told == [{"apk": 1}]


def test_a_subject_system_decides_which_kind_a_flat_document_keeps(
    tmp_path: Path,
) -> None:
    told: list[dict[str, int]] = []
    document = _document(
        _lib("pkg:deb/debian/bash@5.2"),
        _lib("pkg:apk/alpine/zlib@1.3"),
        metadata={"component": {"type": "operating-system", "name": "debian", "version": "12"}},
    )

    assert _purls(_copy(tmp_path, document, told)) == ["pkg:deb/debian/bash@5.2"]
    assert told == [{"apk": 1}]


@pytest.mark.parametrize(
    ("kept", "other", "purl"),
    [
        (("ubuntu", "22.04"), ("ubuntu", "22.10"), "pkg:deb/ubuntu/bash@5.1"),
        (("alpine", "3.18.4"), ("alpine", "3.19.1"), "pkg:apk/alpine/zlib@1.3"),
        (("sles", "15.5"), ("suse linux enterprise server", "15.6"), "pkg:rpm/suse/zlib@1.2"),
        (("opensuse-leap", "15.5"), ("opensuse.leap", "15.6"), "pkg:rpm/opensuse/zlib@1.2"),
    ],
    ids=["ubuntu", "alpine", "sles", "leap"],
)
def test_releases_that_differ_below_the_major_are_two_distributions(
    tmp_path: Path, kept: tuple[str, str], other: tuple[str, str], purl: str
) -> None:
    told: list[dict[str, int]] = []
    document = _document(_image(*kept, purl), _image(*other, purl + "-other"))

    assert _purls(_copy(tmp_path, document, told)) == [purl]
    assert sum(told[0].values()) == 1


def test_the_distribution_with_more_packages_beats_a_few_outside_any_image(
    tmp_path: Path,
) -> None:
    told: list[dict[str, int]] = []
    rpms = [f"pkg:rpm/rocky/p{n}@1" for n in range(3)]
    document = _document(
        _lib("pkg:deb/debian/bash@5.2?distro=debian-12"), _image("rocky", "9.4", *rpms)
    )

    copy = _copy(tmp_path, document, told)

    assert _systems(copy) == [("rocky", "9.4")]
    assert _purls(copy) == rpms
    assert told == [{"deb": 1}]


def test_on_a_tie_the_distribution_named_outside_the_images_wins(tmp_path: Path) -> None:
    deb = "pkg:deb/debian/bash@5.2?distro=debian-12"
    document = _document(_lib(deb), _image("rocky", "9.4", "pkg:rpm/rocky/bash@5.1"))

    copy = _copy(tmp_path, document)

    assert _systems(copy) == [("debian", "12")]
    assert _purls(copy) == [deb]


def test_no_system_is_added_over_a_subject_that_is_one(tmp_path: Path) -> None:
    document = _document(
        _lib("pkg:deb/debian/bash@5.2?distro=debian-12"),
        metadata={"component": {"type": "operating-system", "name": "debian", "version": "12"}},
    )
    original = tmp_path / "upload.cdx.json"
    original.write_text(json.dumps(document), encoding="utf-8")

    assert prepare_trivy_sbom(original, workspace=tmp_path / "scan") == original


@pytest.mark.parametrize(
    "components",
    [
        [_lib("pkg:deb/debian/bash@5.2")],
        [
            {"type": "operating-system", "name": "debian", "version": "12"},
            _lib("pkg:rpm/rocky/bash@5.1"),
        ],
    ],
    ids=["no_system", "another_kind"],
)
def test_one_kind_of_package_that_cannot_be_matched_is_counted(
    tmp_path: Path, components: list[dict[str, Any]]
) -> None:
    told: list[dict[str, int]] = []

    assert _purls(_copy(tmp_path, _document(*components), told)) == []
    assert sum(told[0].values()) == 1


def _os(name: str, version: str) -> dict[str, Any]:
    return {"type": "operating-system", "name": name, "version": version}


# Each of these was run through Trivy 0.72.0: it drops the package, so it has
# to be counted.
@pytest.mark.parametrize(
    ("system", "purl"),
    [
        (("debian", "12"), "pkg:deb/ubuntu/openssl@3.0.2"),
        (("rocky", "9.2"), "pkg:rpm/redhat/openssl@3.0.7"),
        (("Debian", "12"), "pkg:deb/debian/openssl@3.0.11"),
        (("Debian", "12"), "pkg:deb/openssl@3.0.11"),
        (("Debian GNU/Linux", "12"), "pkg:deb/debian/openssl@3.0.11"),
        # No detector for the family, so nothing under it is matched.
        (("some-appliance", "1"), "pkg:rpm/openssl@3.0.7"),
        (("fedora", "40"), "pkg:rpm/fedora/openssl@3.0.1"),
    ],
    ids=[
        "ubuntu_on_debian",
        "redhat_on_rocky",
        "capital_name",
        "capital_name_no_namespace",
        "capital_alias",
        "unknown_system",
        "fedora_system",
    ],
)
def test_a_package_trivy_would_drop_is_left_out_and_counted(
    tmp_path: Path, system: tuple[str, str] | None, purl: str
) -> None:
    told: list[dict[str, int]] = []
    components = [_os(*system)] if system else []

    copy = _copy(tmp_path, _document(*components, _lib(purl)), told)

    assert _purls(copy) == []
    assert sum(told[0].values()) == 1


@pytest.mark.parametrize(
    ("system", "purl"),
    [
        (("debian", "12"), "pkg:deb/openssl@3.0.11"),
        (("debian", "12"), "pkg:deb/Debian/openssl@3.0.11"),
        (("debian gnu/linux", "12"), "pkg:deb/debian/openssl@3.0.11"),
        (("sles", "15.5"), "pkg:rpm/suse/openssl@1.1.1l"),
        (("opensuse-leap", "15.5"), "pkg:rpm/opensuse/openssl@1.1.1l"),
        (("opensuse.tumbleweed", "20240101"), "pkg:rpm/opensuse/openssl@3.1.4"),
        (("alma", "9.2"), "pkg:rpm/alma/openssl@3.0.7"),
        (("bottlerocket", "1.20.0"), "pkg:rpm/openssl@3.0.7"),
        (("coreos", "4.16"), "pkg:rpm/openssl@3.0.7"),
    ],
    ids=[
        "no_namespace",
        "capital_purl",
        "alias",
        "sles",
        "leap",
        "tumbleweed",
        "alma",
        "bottlerocket",
        "coreos",
    ],
)
def test_a_package_trivy_would_take_stays(
    tmp_path: Path, system: tuple[str, str], purl: str
) -> None:
    told: list[dict[str, int]] = []

    copy = _copy(tmp_path, _document(_os(*system), _lib(purl)), told)

    assert _purls(copy) == [purl]
    assert told == [{}]


def test_an_image_without_its_own_system_is_counted_under_the_top_level_one(
    tmp_path: Path,
) -> None:
    told: list[dict[str, int]] = []
    image = {
        "type": "container",
        "name": "u",
        "components": [_lib(f"pkg:deb/ubuntu/p{n}@1") for n in range(3)],
    }
    deb = "pkg:deb/debian/bash@5.2"

    copy = _copy(tmp_path, _document(_os("debian", "12"), _lib(deb), image), told)

    assert _purls(copy) == [deb]
    assert told == [{"deb": 3}]


def test_systems_of_two_kinds_at_the_top_level_are_left_alone(tmp_path: Path) -> None:
    told: list[dict[str, int]] = []
    purls = ["pkg:deb/debian/bash@5.2", "pkg:apk/alpine/zlib@1.3"]
    document = _document(
        _os("debian", "12"), _os("alpine", "3.22"), *[_lib(p) for p in purls]
    )

    assert _purls(_copy(tmp_path, document, told)) == purls


def test_packages_under_a_top_level_system_are_not_dropped_by_flattening() -> None:
    top = _os("debian", "12")
    top["components"] = [_lib("pkg:deb/debian/bash@5.2")]
    document = _document(
        top,
        _image("rocky", "9.4", "pkg:rpm/rocky/bash@5.1"),
        metadata={"component": _os("ubuntu", "22.04")},
    )

    _, left_out = flatten_components(document)

    assert left_out == {"rpm": 1}


def test_a_document_too_large_for_inference_keeps_a_system_it_holds() -> None:
    debs = [_lib(f"pkg:deb/debian/p{n}@1?distro=debian-12") for n in range(3)]
    document = _document(*debs, _image("rocky", "9.4", "pkg:rpm/rocky/bash@5.1"))

    flatten_components(document, can_add_os=False)

    assert _systems(document) == [("rocky", "9.4")]


def test_two_names_of_one_distribution_are_one(tmp_path: Path) -> None:
    told: list[dict[str, int]] = []
    document = _document(
        _image("sles", "15.5", "pkg:rpm/suse/bash@5.1"),
        _image("suse linux enterprise server", "15.5", "pkg:rpm/suse/zlib@1.2"),
    )

    assert len(_purls(_copy(tmp_path, document, told))) == 2
    assert told == [{}]


def test_alpine_patch_releases_vote_as_one_release(tmp_path: Path) -> None:
    patches = [f"pkg:apk/alpine/p{n}@1?distro=alpine-3.18.{n}" for n in range(3)]
    other = [f"pkg:apk/alpine/q{n}@1?distro=alpine-3.19.0" for n in range(2)]

    copy = _copy(tmp_path, _document(*[_lib(p) for p in patches + other]))

    assert _systems(copy) == [("alpine", "3.18.0")]


@pytest.mark.parametrize("names", [("Debian", "debian"), ("debian", "Debian")])
def test_of_two_spellings_the_one_trivy_knows_is_kept(
    tmp_path: Path, names: tuple[str, str]
) -> None:
    told: list[dict[str, int]] = []
    purls = ["pkg:deb/debian/bash@5.2", "pkg:deb/debian/zlib1g@1.2"]
    document = _document(*[_image(name, "12", p) for name, p in zip(names, purls, strict=True)])

    copy = _copy(tmp_path, document, told)

    assert _systems(copy) == [("debian", "12")]
    assert _purls(copy) == purls
    assert told == [{}]


def test_two_names_of_alma_are_one_distribution(tmp_path: Path) -> None:
    told: list[dict[str, int]] = []
    document = _document(
        _image("almalinux", "9.4", "pkg:rpm/almalinux/bash@5.1"),
        _image("alma", "9.2", "pkg:rpm/alma/zlib@1.2"),
    )

    copy = _copy(tmp_path, document, told)

    assert [name for name, _ in _systems(copy)] == ["alma"]
    assert _purls(copy) == ["pkg:rpm/alma/bash@5.1", "pkg:rpm/alma/zlib@1.2"]
    assert told == [{}]


# Trivy 0.72.0 fails the whole run on each of these (run with one rpm and one
# npm package): it has no content sets for the release.
@pytest.mark.parametrize(
    ("system", "version"),
    [
        ("redhat", "10.0"),
        ("redhat", ""),
        ("redhat", " 9"),
        ("redhat", "09"),
        ("centos", "10"),
    ],
)
def test_rpm_packages_of_a_release_trivy_fails_on_are_left_out(
    tmp_path: Path, system: str, version: str
) -> None:
    told: list[dict[str, int]] = []
    document = _document(
        _os(system, version),
        _lib(f"pkg:rpm/{system}/bash@5.2"),
        _lib("pkg:npm/lodash@4.17.20"),
    )

    copy = _copy(tmp_path, document, told)

    assert _purls(copy) == ["pkg:npm/lodash@4.17.20"]
    assert told == [{"rpm": 1}]


@pytest.mark.parametrize(
    ("system", "version"),
    [("redhat", "6"), ("redhat", "7.9"), ("redhat", "9.4 (Plow)"), ("alma", "10")],
)
def test_releases_trivy_answers_for_keep_their_packages(
    tmp_path: Path, system: str, version: str
) -> None:
    purl = f"pkg:rpm/{system}/bash@5.2"

    copy = _copy(tmp_path, _document(_os(system, version), _lib(purl)))

    assert _purls(copy) == [purl]


@pytest.mark.parametrize("version", ["10", "10.0"])
def test_no_redhat_10_system_is_inferred(tmp_path: Path, version: str) -> None:
    told: list[dict[str, int]] = []
    purl = f"pkg:rpm/redhat/bash@5.2?distro=rhel-{version}"

    copy = _copy(tmp_path, _document(_lib(purl), _lib("pkg:npm/lodash@4.17.20")), told)

    assert _purls(copy) == ["pkg:npm/lodash@4.17.20"]
    assert [c for c in copy["components"] if c["type"] == "operating-system"] == []
    assert told == [{"rpm": 1}]


def test_no_redhat_10_package_is_added_to_an_spdx_document(tmp_path: Path) -> None:
    original = tmp_path / "upload.spdx.json"
    reference = {
        "referenceCategory": "PACKAGE-MANAGER",
        "referenceType": "purl",
        "referenceLocator": "pkg:rpm/redhat/bash@5.2.26-6.el10",
    }
    original.write_text(
        json.dumps(
            {
                "spdxVersion": "SPDX-2.3",
                "SPDXID": "SPDXRef-DOCUMENT",
                "packages": [{"SPDXID": "SPDXRef-a", "externalRefs": [reference]}],
            }
        )
    )

    copy = prepare_trivy_sbom(original, workspace=tmp_path / "scan")

    # The rpm is left out, as in CycloneDX, and no operating system is added.
    assert json.loads(copy.read_text())["packages"] == []


# Trivy 0.72.0 panics on Amazon Linux without a version, package or none.
@pytest.mark.parametrize("name", ["amazon", "amzn", "amazon linux"])
@pytest.mark.parametrize("version", ["", " "])
def test_amazon_linux_without_a_version_is_taken_out(
    tmp_path: Path, name: str, version: str
) -> None:
    told: list[dict[str, int]] = []
    document = _document(
        _os(name, version), _lib("pkg:rpm/amzn/bash@5.2"), _lib("pkg:npm/lodash@4.17.20")
    )

    copy = _copy(tmp_path, document, told)

    assert [c["purl"] for c in copy["components"]] == ["pkg:npm/lodash@4.17.20"]
    assert told == [{"rpm": 1}]


def test_the_packages_can_still_name_amazon_linux(tmp_path: Path) -> None:
    purl = "pkg:rpm/amzn/bash@5.2?distro=amzn-2023"

    copy = _copy(tmp_path, _document(_os("amzn", ""), _lib(purl)))

    assert _systems(copy) == [("amazon", "2023")]
    assert _purls(copy) == ["pkg:rpm/amazon/bash@5.2?distro=amzn-2023"]


def test_a_versionless_amazon_linux_subject_stops_being_a_system(tmp_path: Path) -> None:
    subject = {"type": "operating-system", "name": "amzn", "bom-ref": "root"}
    document = _document(_lib("pkg:npm/lodash@4.17.20"), metadata={"component": subject})

    copy = _copy(tmp_path, document)

    assert copy["metadata"]["component"]["type"] == "application"


def test_taking_amazon_linux_out_is_enough_to_write_a_copy(tmp_path: Path) -> None:
    """With nothing else to change, the original would be scanned and crash."""
    document = _document(_os("amazon", ""), _lib("pkg:npm/lodash@4.17.20"))

    copy = _copy(tmp_path, document)

    assert [c["type"] for c in copy["components"]] == ["library"]


def test_a_release_trivy_fails_on_counts_among_systems_of_two_kinds(tmp_path: Path) -> None:
    """Which system Trivy takes is not known, and one of them fails the scan."""
    told: list[dict[str, int]] = []
    document = _document(
        _os("rhel", "10.0"),
        _os("alpine", "3.19"),
        _lib("pkg:rpm/redhat/bash@5.2"),
        _lib("pkg:apk/alpine/musl@1.2.4"),
    )

    copy = _copy(tmp_path, document, told)

    assert _purls(copy) == ["pkg:apk/alpine/musl@1.2.4"]
    assert told == [{"rpm": 1}]
