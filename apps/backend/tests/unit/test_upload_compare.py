"""The upload path comparison of the golden run (``upload_compare.py``).

The SBOM is a reduction of the file the engine wrote in a real run
(``tests/fixtures/bomlens-upload-compare``, see its PROVENANCE.md). The stored
components of the two projects are built from it the way the two paths store
them.
"""

from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

GOLDEN = Path(__file__).resolve().parents[1] / "e2e" / "golden"
FIXTURE = (
    Path(__file__).resolve().parents[1]
    / "fixtures"
    / "bomlens-upload-compare"
    / "engine-original-bom.reduced.json"
)
sys.path.insert(0, str(GOLDEN))
import run_golden as rg  # noqa: E402
import upload_compare as uc  # noqa: E402

STDLIB = "pkg:golang/stdlib@1.23.2"
NEW_STDLIB = "pkg:github/golang/go@go1.23.2"
GO_MODULE = "pkg:golang/cloud.google.com/go/auth@v0.9.3"
APK = "pkg:apk/alpine/musl@1.2.5-r0"


@pytest.fixture()
def original() -> dict[str, Any]:
    document: dict[str, Any] = json.loads(FIXTURE.read_text())
    return document


def _is_package(c: dict[str, Any]) -> bool:
    return not (c["type"] in uc.NON_PACKAGE_TYPES and not c.get("purl"))


def _engine(original: dict[str, Any]) -> list[dict[str, Any]]:
    """What the engine path stores: no scan target, file or operating system; the
    standard library renamed; purls without qualifiers."""
    out = []
    for c in original["components"]:
        if not _is_package(c) or uc._is_target(c):
            continue
        purl = (c.get("purl") or "").split("?", 1)[0].replace(NEW_STDLIB, STDLIB) or None
        out.append({"name": c["name"], "version": c.get("version"), "purl": purl})
    return out


def _upload(original: dict[str, Any]) -> list[dict[str, Any]]:
    """What a correct upload stores: the same, with the qualifiers kept and the
    file and operating-system components the engine path leaves out."""
    out = []
    for c in original["components"]:
        if uc._is_target(c):
            continue
        if not _is_package(c):
            out.append({"name": c["name"], "version": c.get("version"), "purl": "0a1b2c3d4e5f6071"})
            continue
        purl = (c.get("purl") or "").replace(NEW_STDLIB, STDLIB) or None
        out.append({"name": c["name"], "version": c.get("version"), "purl": purl})
    return out


def test_the_fixture_has_what_the_comparison_looks_for(original: dict[str, Any]) -> None:
    purls = {c.get("purl") for c in uc._walk(original["components"])}
    assert NEW_STDLIB in purls and GO_MODULE in {p.split("?")[0] for p in purls if p}
    assert any(uc._is_target(c) for c in original["components"])
    assert uc.excluded_names(original) >= {"alpine", "/bin/busybox"}


def test_the_two_paths_match_after_the_shaping(original: dict[str, Any]) -> None:
    assert uc.compare(original, _engine(original), _upload(original)) == []


def test_the_upload_must_not_hold_the_new_standard_library_name(original: dict[str, Any]) -> None:
    up = _upload(original)
    for c in up:
        if c["purl"] == STDLIB:
            c["purl"] = NEW_STDLIB
    text = "\n".join(uc.compare(original, _engine(original), up))
    assert "upload: no pkg:golang/stdlib component stored" in text
    assert f"upload: stores the Go standard library as {NEW_STDLIB}" in text
    assert f"only in the engine scan: {STDLIB}" in text
    assert f"only in the upload: {NEW_STDLIB}" in text


def test_the_upload_must_not_hold_the_scan_target(original: dict[str, Any]) -> None:
    target = next(c for c in original["components"] if uc._is_target(c))
    up = _upload(original) + [{"name": target["name"], "purl": target["purl"]}]
    text = "\n".join(uc.compare(original, _engine(original), up))
    assert "upload: stores the scan target pkg:oci/traefik@" in text


def test_a_component_only_in_the_upload_fails(original: dict[str, Any]) -> None:
    up = _upload(original) + [{"name": "extra", "purl": "pkg:golang/example.com/extra@v1.0.0"}]
    assert uc.compare(original, _engine(original), up) == [
        "only in the upload: pkg:golang/example.com/extra@v1.0.0"
    ]


def test_a_component_only_in_the_engine_scan_fails(original: dict[str, Any]) -> None:
    up = [c for c in _upload(original) if c["purl"] != APK + "?arch=x86_64&distro=3.20.3"]
    assert uc.compare(original, _engine(original), up) == [f"only in the engine scan: {APK}"]


@pytest.mark.parametrize("purl", [GO_MODULE, APK])
def test_an_ordinary_purl_is_compared(original: dict[str, Any], purl: str) -> None:
    eng = [c for c in _engine(original) if c["purl"] != purl]
    assert uc.compare(original, eng, _upload(original)) == [
        f"only in the upload: {purl}" if purl == GO_MODULE else f"only in the upload: {APK}"
    ]


def test_a_component_without_a_purl_that_the_engine_path_stores_is_compared(
    original: dict[str, Any],
) -> None:
    up = _upload(original) + [{"name": "odd", "purl": None}]
    assert uc.compare(original, _engine(original), up) == ["only in the upload: name:odd"]


def test_only_a_file_or_operating_system_component_without_a_purl_is_left_out(
    original: dict[str, Any],
) -> None:
    # A library with no purl, and a file that has one, are packages the engine
    # path stores; neither may be treated as a component an upload alone keeps.
    original["components"] += [
        {"type": "library", "name": "no-purl-library", "version": "1"},
        {"type": "file", "name": "/opt/with-purl", "purl": "pkg:generic/with-purl@1"},
    ]
    names = uc.excluded_names(original)
    assert "no-purl-library" not in names and "/opt/with-purl" not in names
    assert {"alpine", "/bin/busybox"} <= names
    # The library is stored by both paths, so both lists have it and match.
    assert uc.compare(original, _engine(original), _upload(original)) == []
    # Dropped on one side, it is a difference: it is compared by its name.
    up = [c for c in _upload(original) if c["name"] != "no-purl-library"]
    assert uc.compare(original, _engine(original), up) == [
        "only in the engine scan: name:no-purl-library"
    ]


def test_a_comparison_with_nothing_to_compare_fails() -> None:
    problems = uc.compare({"components": []}, [], [])
    assert any(p.startswith("precondition: the engine's SBOM names no") for p in problems)
    assert any("no bomlens:scan-target" in p for p in problems)


# --- findings ---------------------------------------------------------------
def _row(cve: str, name: str, version: str) -> dict[str, str]:
    return {"cve_id": cve, "affected_component_name": name, "affected_component_version": version}


def test_the_standard_library_findings_must_match_and_not_be_empty() -> None:
    rows = [_row("CVE-1", "stdlib", "1.23.2"), _row("CVE-2", "stdlib", "1.23.2")]
    assert uc.compare_findings(rows, list(rows))[0] == []
    problems, _ = uc.compare_findings(rows, rows[:1])
    assert problems == ["standard library finding only in the engine scan: CVE-2|stdlib|1.23.2"]
    problems, _ = uc.compare_findings(rows[:1], rows)
    assert problems == ["standard library finding only in the upload: CVE-2|stdlib|1.23.2"]
    problems, _ = uc.compare_findings([], [])
    assert problems and problems[0].startswith("precondition: the engine scan has no finding")


def test_other_findings_are_counted_and_not_failed() -> None:
    std = [_row("CVE-1", "stdlib", "1.23.2")]
    engine = std + [_row("CVE-9", "musl", "1.2.5"), _row("CVE-8", "zlib", "1.3.1")]
    upload = std + [_row("CVE-9", "musl", "1.2.5"), _row("CVE-7", "busybox", "1.36")]
    problems, other = uc.compare_findings(engine, upload)
    assert problems == []
    assert other == {
        "engine_findings": 2,
        "upload_findings": 2,
        "only_in_engine_scan": 1,
        "only_in_upload": 1,
    }


# --- reading the pages ------------------------------------------------------
def test_every_page_of_the_component_list_is_read(monkeypatch: pytest.MonkeyPatch) -> None:
    everything = [{"purl": f"pkg:golang/example.com/m{i}@v1"} for i in range(5)]
    seen: list[str] = []

    def fake_req(method: str, url: str, **_: Any) -> tuple[int, bytes, dict[str, str]]:
        seen.append(url)
        offset = int(url.split("offset=")[1])
        body = {"items": everything[offset : offset + 2], "total": len(everything)}
        return 200, json.dumps(body).encode(), {}

    monkeypatch.setattr(rg, "_req", fake_req)
    assert uc._components("http://api", "t", "p") == everything
    assert len(seen) == 3 and "limit=500" in seen[0]


# --- the copy -----------------------------------------------------------------
def _fake_docker(monkeypatch: pytest.MonkeyPatch, data: bytes | None) -> None:
    monkeypatch.setattr(uc, "_container", lambda service: f"id-{service}")

    def run(cmd: list[str], **_: Any) -> SimpleNamespace:
        if data is None:
            return SimpleNamespace(returncode=1, stdout=b"", stderr=b"no such file")
        return SimpleNamespace(returncode=0, stdout=data, stderr=b"")

    monkeypatch.setattr(uc.subprocess, "run", run)


def test_the_copy_is_checked_against_the_artifact_sha256(monkeypatch: pytest.MonkeyPatch) -> None:
    data = b'{"bomFormat": "CycloneDX"}'
    _fake_docker(monkeypatch, data)
    digest = hashlib.sha256(data).hexdigest()
    assert uc.read_original("/tmp/trustedoss/s/bomlens-verified/x_bom.json", digest) == data
    with pytest.raises(uc.NoCopy, match="does not match sha256"):
        uc.read_original("/tmp/trustedoss/s/bomlens-verified/x_bom.json", "0" * 64)
    with pytest.raises(uc.NoCopy, match="no sha256"):
        uc.read_original("/tmp/trustedoss/s/bomlens-verified/x_bom.json", "")


def test_a_missing_copy_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_docker(monkeypatch, None)
    with pytest.raises(uc.NoCopy, match="no copy"):
        uc.read_original("/tmp/trustedoss/s/bomlens-verified/x_bom.json", "ab" * 32)


def test_the_copy_loop_copies_through_a_temporary_name_and_skips_what_it_has() -> None:
    assert ".$b.tmp" in uc._SNIFFER and "&& mv " in uc._SNIFFER
    assert "[ ! -e" in uc._SNIFFER


# --- the whole run ------------------------------------------------------------
class _World:
    """A stack with two projects: the engine scan and the upload."""

    def __init__(self, original: dict[str, Any], upload: list[dict[str, Any]]) -> None:
        self.original = original
        self.components: dict[str, list[dict[str, Any]]] = {
            "p1": _engine(original),
            "p2": upload,
        }
        std = [_row("CVE-1", "stdlib", "1.23.2")]
        self.rows = {"p1": std, "p2": list(std)}
        self.upload_scan: dict[str, Any] = {
            "status": "succeeded",
            "metadata": {"bomlens_format_compat": {"scan_targets_removed": 1, "stdlib_renamed": 1}},
        }
        self.projects = iter(["p1", "p2"])
        self.reads = 0

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        data = json.dumps(self.original).encode()
        monkeypatch.setattr(rg, "login", lambda api: "token")
        monkeypatch.setattr(rg, "_team", lambda api, token: "team")
        monkeypatch.setattr(rg, "_create_project", lambda *a: next(self.projects))
        monkeypatch.setattr(rg, "_run_scan", lambda *a: ("sid", "succeeded", {}, 0.0))
        monkeypatch.setattr(rg, "_vulnerability_rows", lambda api, token, pid: self.rows[pid])
        monkeypatch.setattr(uc, "start_sniffers", lambda: ["worker-engine"])
        monkeypatch.setattr(uc, "artifact_row", lambda sid: ("/x/y_bom.json", "digest"))
        monkeypatch.setattr(uc, "read_original", self._read(data))
        monkeypatch.setattr(uc, "_components", lambda api, token, pid: self.components[pid])
        monkeypatch.setattr(uc, "_ingest", lambda *a: "sid2")
        monkeypatch.setattr(uc, "_wait", lambda *a: self.upload_scan)

    def _read(self, data: bytes) -> Any:
        def read(path: str, digest: str) -> bytes:
            self.reads += 1
            return data

        return read


def _run(world: _World, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> int:
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    world.install(monkeypatch)
    code: int = uc.run("http://api", "image", tmp_path)
    return code


def test_a_matching_run_passes_and_writes_the_summary(
    original: dict[str, Any], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    world = _World(original, _upload(original))
    assert _run(world, monkeypatch, tmp_path) == 0
    summary = json.loads((tmp_path / "summary.json").read_text())
    assert summary["differences"] == []
    assert summary["engine_components"] == len(_engine(original))
    assert summary["upload_components"] == len(_upload(original))
    assert summary["not_compared"]["upload"] == 3
    assert (tmp_path / "engine-original-bom.json").read_bytes() == json.dumps(original).encode()


def test_a_difference_in_the_upload_fails_the_run(
    original: dict[str, Any], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    up = [c for c in _upload(original) if c["purl"] != GO_MODULE]
    world = _World(original, up)
    assert _run(world, monkeypatch, tmp_path) == 1
    assert json.loads((tmp_path / "summary.json").read_text())["differences"] == [
        f"only in the engine scan: {GO_MODULE}"
    ]


def test_the_engine_project_is_not_compared_with_itself(
    original: dict[str, Any], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # The upload project holds the unshaped names; the engine project is right.
    up = copy.deepcopy(_upload(original))
    for c in up:
        if c["purl"] == STDLIB:
            c["purl"] = NEW_STDLIB
    assert _run(_World(original, up), monkeypatch, tmp_path) == 1


def test_a_failed_upload_scan_fails_the_run(
    original: dict[str, Any], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    world = _World(original, _upload(original))
    world.upload_scan["status"] = "failed"
    assert _run(world, monkeypatch, tmp_path) == 1
    assert not (tmp_path / "summary.json").exists()


@pytest.mark.parametrize(
    "record",
    [None, {"scan_targets_removed": 0, "stdlib_renamed": 1}, {"scan_targets_removed": 1}],
)
def test_the_upload_scan_must_record_one_target_and_one_standard_library(
    original: dict[str, Any], monkeypatch: pytest.MonkeyPatch, tmp_path: Path, record: Any
) -> None:
    world = _World(original, _upload(original))
    world.upload_scan["metadata"] = {"bomlens_format_compat": record}
    assert _run(world, monkeypatch, tmp_path) == 1


def test_the_standard_library_findings_are_part_of_the_verdict(
    original: dict[str, Any], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    world = _World(original, _upload(original))
    world.rows["p2"] = []
    assert _run(world, monkeypatch, tmp_path) == 1


def test_a_missed_copy_costs_one_more_scan_and_then_fails(
    original: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[int] = []
    good = json.dumps(original).encode()

    def read(path: str, digest: str) -> bytes:
        calls.append(1)
        if len(calls) == 1:
            raise uc.NoCopy("not copied")
        return good

    monkeypatch.setattr(rg, "_create_project", lambda *a: f"p{len(calls) + 1}")
    monkeypatch.setattr(rg, "_run_scan", lambda *a: ("sid", "succeeded", {}, 0.0))
    monkeypatch.setattr(uc, "artifact_row", lambda sid: ("/x/y_bom.json", "d"))
    monkeypatch.setattr(uc, "read_original", read)
    pid, _, data = uc.scan_engine_project("http://api", "t", "team", "image")
    assert (pid, data, len(calls)) == ("p2", good, 2)

    calls.clear()

    def never(path: str, digest: str) -> bytes:
        calls.append(1)
        raise uc.NoCopy("not copied")

    monkeypatch.setattr(uc, "read_original", never)
    with pytest.raises(RuntimeError, match="missed the kept SBOM 2 times"):
        uc.scan_engine_project("http://api", "t", "team", "image")
    assert len(calls) == uc.ATTEMPTS


def test_a_failed_engine_scan_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rg, "_create_project", lambda *a: "p1")
    monkeypatch.setattr(rg, "_run_scan", lambda *a: ("sid", "failed", {"error_message": "x"}, 0.0))
    with pytest.raises(RuntimeError, match="engine scan failed"):
        uc.scan_engine_project("http://api", "t", "team", "image")


def test_the_containers_job_runs_the_comparison_outside_the_gate_names() -> None:
    import yaml

    workflow = yaml.safe_load(
        (GOLDEN.parents[4] / ".github/workflows/golden-nightly.yml").read_text()
    )
    steps = {s.get("name", ""): s for s in workflow["jobs"]["golden-containers"]["steps"]}
    step = steps["Upload path comparison (engine scan vs uploaded engine SBOM)"]
    assert "upload_compare.py" in step["run"]
    assert step["if"] == "env.UPDATE_BASELINES != 'true' && env.SHADOW != 'true'"
    assert "@sha256:" in step["env"]["GOLDEN_UPLOAD_COMPARE_IMAGE"]
    assert step["env"]["GOLDEN_UPLOAD_COMPARE_IMAGE"] not in {i["ref"] for i in rg.load_images()}
