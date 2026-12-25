# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""
Unit tests for :mod:`tasks._trivy_input`.

The seam has one job with two halves: hand Trivy a document that will match,
and leave the caller's own file alone while doing it. The second half is the
one worth pinning — the SBOM the ingest path passes in is the supplier's
upload, and it also backs the conformance verdict, the signature bundle and
the persisted artifact. A stage that edited it in place would corrupt all
three, quietly.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

import pytest

from services.trivy_component_types import (
    TRIVY_COMPONENT_TYPES,
    replace_unreadable_types,
)
from tasks import _trivy_input
from tasks._trivy_input import prepare_trivy_sbom

_RPM_SBOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "version": 1,
    "components": [
        {
            "type": "library",
            "name": "openssl",
            "version": "1.0.2k-19.el7",
            "purl": "pkg:rpm/centos/openssl@1.0.2k-19.el7?arch=x86_64",
        },
        {
            "type": "library",
            "name": "glibc",
            "version": "2.17-317.el7",
            "purl": "pkg:rpm/centos/glibc@2.17-317.el7?arch=x86_64",
        },
    ],
}

#: The 1.6 ``component.type`` enum.
_CDX_16_TYPES = (
    "application",
    "framework",
    "library",
    "container",
    "platform",
    "operating-system",
    "device",
    "device-driver",
    "firmware",
    "file",
    "machine-learning-model",
    "data",
    "cryptographic-asset",
)

#: Trimmed from the SBOM BomLens wrote for a Raspberry Pi OS image.
_FIRMWARE_FIXTURE = (
    Path(__file__).resolve().parents[2] / "fixtures/sbom/bomlens-firmware-root.cdx.json"
)

_AIBOM_FIXTURE = (
    Path(__file__).resolve().parents[2] / "fixtures/sbom_ingest/aibom-owasp-1_7.json"
)

_NPM_SBOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "version": 1,
    "components": [
        {
            "type": "library",
            "name": "lodash",
            "version": "4.17.21",
            "purl": "pkg:npm/lodash@4.17.21",
        }
    ],
}


def _write(directory: Path, name: str, doc: dict[str, Any]) -> Path:
    path = directory / name
    path.write_text(json.dumps(doc))
    return path


def test_returns_an_enriched_copy_and_leaves_the_original_alone(
    tmp_path: Path,
) -> None:
    upload_dir = tmp_path / "sbom-ingest"
    upload_dir.mkdir()
    workspace = tmp_path / "scan"
    workspace.mkdir()
    original = _write(upload_dir, "upload.cdx.json", _RPM_SBOM)
    before = original.read_bytes()

    prepared = prepare_trivy_sbom(original, workspace=workspace)

    assert prepared != original
    assert prepared == workspace / "os-context" / "upload.cdx.json"
    # The file name is preserved so Trivy's content sniffing sees what it
    # would have seen.
    assert prepared.name == original.name

    enriched = json.loads(prepared.read_text())
    assert [c for c in enriched["components"] if c["type"] == "operating-system"]
    # The upload is byte-identical to what the user sent.
    assert original.read_bytes() == before


def test_returns_the_original_when_there_is_nothing_to_add(tmp_path: Path) -> None:
    workspace = tmp_path / "scan"
    workspace.mkdir()
    original = _write(tmp_path, "upload.cdx.json", _NPM_SBOM)

    assert prepare_trivy_sbom(original, workspace=workspace) == original
    # No stray directory in the caller's workspace either.
    assert not (workspace / "os-context").exists()


def test_announces_what_it_added_on_the_scan_log(tmp_path: Path) -> None:
    workspace = tmp_path / "scan"
    workspace.mkdir()
    original = _write(tmp_path, "upload.cdx.json", _RPM_SBOM)
    lines: list[tuple[str, str]] = []

    prepare_trivy_sbom(
        original,
        workspace=workspace,
        scan_uuid=uuid.uuid4(),
        line_callback=lambda stream, line: lines.append((stream, line)),
    )

    assert len(lines) == 1
    stream, line = lines[0]
    assert stream == "stdout"
    assert "os-context" in line
    assert "centos 7" in line
    # The count says how much of the document voted, so a reader can judge it.
    assert "2/2" in line


def test_a_failing_log_callback_does_not_fail_the_scan(tmp_path: Path) -> None:
    workspace = tmp_path / "scan"
    workspace.mkdir()
    original = _write(tmp_path, "upload.cdx.json", _RPM_SBOM)

    def _boom(stream: str, line: str) -> None:
        raise RuntimeError("publisher is down")

    prepared = prepare_trivy_sbom(original, workspace=workspace, line_callback=_boom)

    assert prepared == workspace / "os-context" / "upload.cdx.json"


def test_an_unreadable_file_falls_back_to_the_original_path(tmp_path: Path) -> None:
    workspace = tmp_path / "scan"
    workspace.mkdir()
    missing = tmp_path / "gone.cdx.json"

    # run_trivy_sbom raises its own typed error for a missing file; this seam
    # must not pre-empt that with a different failure.
    assert prepare_trivy_sbom(missing, workspace=workspace) == missing


def test_a_failing_write_falls_back_to_the_original_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = tmp_path / "scan"
    workspace.mkdir()
    original = _write(tmp_path, "upload.cdx.json", _RPM_SBOM)

    def _no_write(*_args: Any, **_kwargs: Any) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(json, "dump", _no_write)

    assert prepare_trivy_sbom(original, workspace=workspace) == original


def test_a_document_too_large_for_inference_has_its_unmatched_packages_counted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = tmp_path / "scan"
    workspace.mkdir()
    original = _write(tmp_path, "upload.cdx.json", _RPM_SBOM)

    monkeypatch.setattr(_trivy_input, "_MAX_ENRICH_BYTES", 1)
    told: list[dict[str, int]] = []

    prepared = prepare_trivy_sbom(original, workspace=workspace, on_left_out=told.append)

    # No operating system is inferred, so Trivy would have matched none of
    # these: they leave the copy and are reported.
    assert json.loads(prepared.read_text())["components"] == []
    assert told == [{"rpm": 2}]


def test_rerunning_the_stage_overwrites_its_own_copy(tmp_path: Path) -> None:
    """``acks_late`` can re-enter on the same scan id and the same workspace."""
    workspace = tmp_path / "scan"
    workspace.mkdir()
    original = _write(tmp_path, "upload.cdx.json", _RPM_SBOM)

    first = prepare_trivy_sbom(original, workspace=workspace)
    second = prepare_trivy_sbom(original, workspace=workspace)

    assert first == second
    enriched = json.loads(second.read_text())
    assert (
        len([c for c in enriched["components"] if c["type"] == "operating-system"]) == 1
    )


def _firmware_sbom() -> dict[str, Any]:
    return dict(json.loads(_FIRMWARE_FIXTURE.read_text()))


def test_a_firmware_sbom_gets_readable_types_in_the_copy_only(
    tmp_path: Path,
) -> None:
    original = tmp_path / "upload.cdx.json"
    original.write_bytes(_FIRMWARE_FIXTURE.read_bytes())
    workspace = tmp_path / "scan"
    workspace.mkdir()
    lines: list[str] = []

    prepared = prepare_trivy_sbom(
        original,
        workspace=workspace,
        line_callback=lambda _stream, line: lines.append(line),
    )

    assert original.read_bytes() == _FIRMWARE_FIXTURE.read_bytes()
    copy = json.loads(prepared.read_text())
    assert copy["metadata"]["component"]["type"] == "application"
    types = {c["name"]: c["type"] for c in copy["components"]}
    assert set(types.values()) <= TRIVY_COMPONENT_TYPES
    # Nothing was dropped or added, and only types moved.
    source = _firmware_sbom()
    assert [c.get("purl") for c in copy["components"]] == [
        c.get("purl") for c in source["components"]
    ]
    assert any("renamed 1 component type" in line for line in lines)


@pytest.mark.parametrize("kind", [*_CDX_16_TYPES, "bogus", "", None])
def test_every_type_outside_the_measured_set_is_renamed(kind: str | None) -> None:
    root: dict[str, Any] = {"name": "r"}
    part: dict[str, Any] = {"name": "p", "purl": "pkg:npm/lodash@4.17.20"}
    if kind is not None:
        root["type"] = part["type"] = kind
    child = dict(part, name="child")
    doc: dict[str, Any] = {
        "metadata": {"component": root},
        "components": [dict(part, components=[child])],
    }

    replace_unreadable_types(doc)

    readable = kind in TRIVY_COMPONENT_TYPES
    assert root["type"] == (kind if readable else "application")
    outer = doc["components"][0]
    assert outer["type"] == (kind if readable else "library")
    assert outer["components"][0]["type"] == (kind if readable else "library")


def test_the_six_unreadable_types_of_cyclonedx_1_6() -> None:
    """Pins the set measured by running Trivy 0.72.0 over every 1.6 type."""
    assert set(_CDX_16_TYPES) - TRIVY_COMPONENT_TYPES == {
        "device",
        "device-driver",
        "firmware",
        "machine-learning-model",
        "data",
        "cryptographic-asset",
    }


def test_entries_without_a_purl_and_the_engine_scan_target_keep_their_type() -> None:
    target = {
        "type": "firmware",
        "name": "image",
        "purl": "pkg:generic/image@1",
        "properties": [{"name": "bomlens:scan-target", "value": "true"}],
    }
    bare = {"type": "device", "name": "board"}
    doc = {"components": [target, bare]}

    assert replace_unreadable_types(doc) == 0
    assert (target["type"], bare["type"]) == ("firmware", "device")


def test_a_scan_target_mark_elsewhere_is_an_ordinary_component() -> None:
    marked = {
        "type": "firmware",
        "bom-ref": "b",
        "name": "part",
        "purl": "pkg:generic/part@1",
        "properties": [{"name": "bomlens:scan-target", "value": "true"}],
    }
    first = {"type": "library", "bom-ref": "a", "name": "a"}
    doc = {"components": [first, marked]}

    assert replace_unreadable_types(doc) == 1
    assert marked["type"] == "library"


def test_an_ai_bom_generators_model_component_is_renamed() -> None:
    """Real generator output. This proves the renaming, not a match: Trivy
    0.72.0 does not support the ``pkg:huggingface`` purl type."""
    doc = json.loads(_AIBOM_FIXTURE.read_text())

    assert replace_unreadable_types(doc) >= 1
    assert {c["type"] for c in doc["components"]} <= TRIVY_COMPONENT_TYPES


def test_an_oversized_firmware_sbom_still_gets_readable_types(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = tmp_path / "scan"
    workspace.mkdir()
    doc = dict(_RPM_SBOM, metadata={"component": {"type": "firmware", "name": "x"}})
    original = _write(tmp_path, "upload.cdx.json", doc)
    monkeypatch.setattr(_trivy_input, "_MAX_ENRICH_BYTES", 1)

    copy = json.loads(prepare_trivy_sbom(original, workspace=workspace).read_text())

    assert copy["metadata"]["component"]["type"] == "application"
    # The OS component is still not inferred past the ceiling.
    assert "operating-system" not in [c["type"] for c in copy["components"]]
