# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""The libraries of a match with decisions that put one in or correct one, and what
Trivy is asked about them. The files are those of the published engine
(``fixtures/bomlens-match``)."""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from integrations.trivy import TrivyError, TrivyFailed, TrivyTimeout
from services.source_match_premises import Changes
from services.trivy_component_types import name_matched_libraries
from tasks import source_match_trivy
from tasks.source_match_before import Before
from tasks.source_match_compute import ComputeFailed
from tasks.source_match_rebuild import (
    MATCHED_PROPERTY,
    MatchFiles,
    chosen_sbom,
    entries_of,
    libraries_with,
    put_in,
    read_files,
)
from tests._source_match_trivy import Trivy

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "bomlens-match"
NOTHING = Changes()


def _files(case: str) -> MatchFiles:
    return read_files(FIXTURES / case, Before({}, (), (), (), ()))


def _entries(files: MatchFiles, changes: Changes) -> dict[str, dict[str, Any]]:
    before = libraries_with(files, NOTHING)
    found = entries_of(files, libraries_with(files, changes), (), changes, before)
    return {x["name"]: x for x in found}


# ---------------------------------------------------------------------------
# What the scan would have
# ---------------------------------------------------------------------------


def test_a_library_of_one_file_is_put_in() -> None:
    files = _files("matched")
    before = _entries(files, NOTHING)
    changes = Changes(accepted=frozenset({"single"}))
    after = _entries(files, changes)
    assert set(after) - set(before) == {"single"} == put_in(files, changes)
    library = after["single"]
    assert (library["version"], library["licenses"], library["absent"], library["reviewed"]) == (
        "3.0.0",
        ["GPL-3.0-only"],
        None,
        True,
    )
    assert library["purl"] == "pkg:github/example/single@3.0.0"
    assert {k: v for k, v in after.items() if k != "single"} == before


def test_the_chosen_library_of_a_file_is_put_in() -> None:
    files = _files("contest")
    changes = Changes(accepted=frozenset({"beta"}))
    after = _entries(files, changes)
    assert "beta" not in _entries(files, NOTHING) and put_in(files, changes) == {"beta"}
    assert (after["beta"]["licenses"], after["beta"]["purl"]) == (
        ["MIT"],
        "pkg:github/example/beta@1.0.0",
    )


@pytest.mark.parametrize("name", ["openssl", "lodash.js"])
def test_a_library_that_is_there_is_only_marked(name: str) -> None:
    files = _files("matched")
    changes = Changes(accepted=frozenset({name}))
    before, after = _entries(files, NOTHING), _entries(files, changes)
    assert put_in(files, changes) == frozenset()
    marked = [x for x in after.values() if x.pop("reviewed", False)]
    assert after == before and len(marked) == 1


def test_a_version_gives_another_address_and_says_which_it_was() -> None:
    files = _files("matched")
    before = _entries(files, NOTHING)["openssl"]
    after = _entries(files, Changes(versions={"openssl": "3.0.9"}))["openssl"]
    assert after["version"] == "3.0.9" != before["version"]
    assert after["purl"] == before["purl"].replace(before["version"], "3.0.9")
    assert (after["replaces"], after["reviewed"]) == ([before["purl"]], True)
    assert after["licenses"] == before["licenses"]
    # The version it has already is no other library.
    same = _entries(files, Changes(versions={"openssl": before["version"]}))["openssl"]
    assert same == {**before, "reviewed": True}


def test_a_version_of_the_one_that_only_the_list_of_the_match_has() -> None:
    """Two libraries of one package URL, of which the SBOM keeps one."""
    files = _files("same-purl")
    found = _entries(files, Changes(versions={"othername": "7.7"}))
    assert found["othername"]["version"] == "7.7"
    assert found["onename"]["purl"] != found["othername"]["purl"]
    assert "reviewed" not in found["onename"] and "replaces" not in found["onename"]
    names = [x["name"] for x in _chosen(files, Changes(versions={"othername": "7.7"}))]
    assert {"onename", "othername"} <= set(names)


def _chosen(files: MatchFiles, changes: Changes) -> list[dict[str, Any]]:
    """From the SBOM as the engine gives it back, with the versions that were given."""
    engine = [
        {**x, "version": changes.versions.get(x["name"], x.get("version"))}
        for x in files.sbom["components"]
    ]
    found: list[dict[str, Any]] = chosen_sbom(
        files, {**files.sbom, "components": engine}, changes
    )["components"]
    return found


def test_the_sbom_names_the_version_where_trivy_reads_it() -> None:
    files = _files("matched")
    plain = {x["name"]: x.get("purl") for x in files.sbom["components"] if x["name"] != "lodash"}
    found = {
        x["name"]: x.get("purl")
        for x in _chosen(files, Changes(accepted=frozenset({"openssl"}), versions={"named": "5"}))
        if x["name"] != "lodash"
    }
    assert (plain.pop("named"), found.pop("named")) == (
        "pkg:github/example/named",
        "pkg:github/example/named@5",
    )
    # Only said to be there: a scan without the decision has it as it is.
    assert found == plain
    assert chosen_sbom(files, files.sbom, NOTHING) is files.sbom


# ---------------------------------------------------------------------------
# What Trivy is asked
# ---------------------------------------------------------------------------


def _library(purl: str, **more: Any) -> dict[str, Any]:
    version = purl.rpartition("@")[2]
    return {
        "purl": purl,
        "name": "Some name",
        "version": version,
        "licenses": [],
        "also": [],
        "absent": None,
        "declared": False,
        "counts": True,
        "excluded_scope": False,
        **more,
    }


OLD, NEW, STAYS = "pkg:npm/%40s/a@1", "pkg:npm/%40s/a@2", "pkg:npm/c@1"


@pytest.fixture
def trivy(monkeypatch: pytest.MonkeyPatch) -> Trivy:
    fake = Trivy({OLD: [("CVE-2", "CRITICAL"), ("CVE-1", "HIGH")], NEW: [("CVE-1", "HIGH")]})
    monkeypatch.setattr(source_match_trivy, "run_trivy_sbom", fake)
    return fake


def test_all_lists_are_compared_in_one_run(tmp_path: Path, trivy: Trivy) -> None:
    before = [_library(OLD), _library(STAYS)]
    after = [_library(NEW), _library(STAYS)]
    answer = source_match_trivy.ask(tmp_path, before, [before, after])
    [components] = trivy.asked
    assert [(c["group"], c["name"], c["purl"]) for c in components] == [
        ("@s", "a", OLD),
        ("@s", "a", NEW),
    ]
    assert answer.noted(before)[0]["cves"] == [["CVE-1", "high"], ["CVE-2", "critical"]]
    assert answer.noted(after)[0]["cves"] == [["CVE-1", "high"]]
    # What is in every list is the same in each.
    assert answer.noted(after)[1] == after[1]
    [block] = answer.report_of([NEW])
    assert [
        (x["VulnerabilityID"], x["PkgIdentifier"]["PURL"]) for x in block["Vulnerabilities"]
    ] == [("CVE-1", NEW)]
    assert answer.report_of(["pkg:npm/none@1"]) == []


def test_a_real_answer_is_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The report is the one of ``trivy sbom`` on these libraries."""
    report = json.loads(
        (FIXTURES.parent / "trivy" / "matched-libraries-sbom-report.json").read_text()
    )
    monkeypatch.setattr(
        source_match_trivy, "run_trivy_sbom", lambda *_, **__: SimpleNamespace(report=report)
    )
    openssl, lodash = "pkg:github/openssl/openssl@", "pkg:npm/lodash@"
    angular = "pkg:npm/%40angular/core@10.0.0"
    before = [_library(openssl + "1.1.1w"), _library(lodash + "4.17.20")]
    after = [_library(openssl + "3.0.9"), _library(lodash + "4.17.21"), _library(angular)]
    answer = source_match_trivy.ask(tmp_path, before, [after])
    counts = {x["purl"]: len(x["cves"]) for x in (*answer.noted(before), *answer.noted(after))}
    assert counts == {
        openssl + "1.1.1w": 0,
        openssl + "3.0.9": 0,
        lodash + "4.17.20": 4,
        lodash + "4.17.21": 2,
        angular: 8,
    }
    # It lists no package of GitHub, which is not the same as one without CVEs.
    noted = [*answer.noted(before), *answer.noted(after)]
    assert {x["purl"] for x in noted if "unchecked" in x} == {
        openssl + "1.1.1w",
        openssl + "3.0.9",
    }
    [block] = answer.report_of([angular])
    # A scan stores an entry with these, under the address it has.
    for entry in block["Vulnerabilities"]:
        assert entry["PkgIdentifier"]["PURL"] == angular
        assert (entry["PkgName"], entry["InstalledVersion"]) == ("@angular/core", "10.0.0")


def test_a_library_without_a_cve_is_known_to_have_none(tmp_path: Path, trivy: Trivy) -> None:
    clean = _library("pkg:npm/clean@1")
    answer = source_match_trivy.ask(tmp_path, [], [[clean]])
    assert answer.noted([clean]) == [{**clean, "cves": []}]


@pytest.mark.parametrize(
    "after",
    [
        [],
        [_library(OLD)],
        # None of these is a component of the scan by the match.
        [_library(OLD), _library(NEW, declared=True)],
        [_library(OLD), _library(NEW, absent="name_declared")],
        [_library(OLD), {"purl": NEW, "name": "a", "carried": "name_declared"}],
    ],
)
def test_nothing_is_asked_without_a_new_address(
    tmp_path: Path, trivy: Trivy, after: list[dict[str, Any]]
) -> None:
    before = [_library(OLD)]
    answer = source_match_trivy.ask(tmp_path, before, [after])
    assert trivy.asked == [] and answer.noted(before) == before
    assert list(tmp_path.iterdir()) == []


def _no_ref(report: dict[str, Any]) -> None:
    report["Results"][0]["Vulnerabilities"][0]["PkgIdentifier"].pop("BOMRef")


def _block(**change: Any) -> Callable[[dict[str, Any]], None]:
    return lambda report: report["Results"][0].update(change)


@pytest.mark.parametrize(
    "change",
    [
        # A CVE of nobody knows which library.
        _no_ref,
        lambda report: report.update(Results=[None]),
        lambda report: report.update(Results={"a": 1}),
        _block(Vulnerabilities=["CVE-1"]),
        # It says that it did not finish, with an answer or without one.
        lambda report: report.update(ScanError="database"),
        lambda report: report.pop("Results"),
        lambda report: report.update(Results=None),
        lambda report: report.update(Results=""),
        lambda report: report.update(Results=[]),
        lambda report: report.update(Results=[{}]),
        lambda report: report.pop("SchemaVersion"),
        lambda report: report.update(ArtifactType="container_image"),
        # About one of the two libraries, or about none.
        lambda report: report["Results"][0]["Packages"].pop(),
        _block(Packages=None),
        # A vulnerability without a number.
        lambda report: report["Results"][0]["Vulnerabilities"][0].update(VulnerabilityID=None),
        lambda report: report["Results"][0]["Vulnerabilities"][0].pop("VulnerabilityID"),
        lambda report: report["Results"][0]["Vulnerabilities"][0].update(VulnerabilityID=""),
    ],
)
def test_an_answer_that_cannot_be_read_is_none(
    tmp_path: Path, trivy: Trivy, change: Callable[[dict[str, Any]], None]
) -> None:
    trivy.change = change
    with pytest.raises(ComputeFailed, match="vulnerabilities_failed"):
        source_match_trivy.ask(tmp_path, [_library(OLD)], [[_library(NEW)]])


def test_a_run_that_fails_is_no_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fails(*_: Any, **__: Any) -> None:
        raise TrivyFailed("no database")

    monkeypatch.setattr(source_match_trivy, "run_trivy_sbom", fails)
    assert issubclass(TrivyFailed, TrivyError)
    with pytest.raises(ComputeFailed, match="vulnerabilities_failed"):
        source_match_trivy.ask(tmp_path, [], [[_library(NEW)]])


GITHUB = "pkg:github/o/r@1"


def _noted(tmp_path: Path, *libraries: dict[str, Any]) -> dict[str, bool]:
    answer = source_match_trivy.ask(tmp_path, [], [libraries])
    return {x["purl"]: x.get("unchecked", False) for x in answer.noted(libraries)}


def test_a_library_trivy_cannot_look_up_is_said_to_be_one(
    tmp_path: Path, trivy: Trivy
) -> None:
    trivy.unread = {GITHUB}
    nameless = _library("pkg:npm/b", version=None)
    listed = ["pkg:conda/numpy@1", "pkg:julia/Example@1", "pkg:of-a-later-trivy/a@1"]
    others = [_library(purl) for purl in listed]
    assert _noted(tmp_path, _library(NEW), _library(GITHUB), nameless, *others) == {
        NEW: False,
        GITHUB: True,
        # There is no version to compare, and no advisory for the others.
        "pkg:npm/b": True,
        **dict.fromkeys(listed, True),
    }


@pytest.mark.parametrize("change", [lambda r: r.pop("Results"), lambda r: r.update(Results=[])])
def test_a_report_about_such_libraries_alone_lists_nothing(
    tmp_path: Path, trivy: Trivy, change: Callable[[dict[str, Any]], None]
) -> None:
    """``trivy sbom`` leaves ``Results`` out then."""
    trivy.change = change
    assert _noted(tmp_path, _library(GITHUB)) == {GITHUB: True}


@pytest.mark.parametrize(
    "change", [lambda r: r.update(Results=None), lambda r: r.update(ScanError="database")]
)
def test_also_about_those_a_run_has_to_finish(
    tmp_path: Path, trivy: Trivy, change: Callable[[dict[str, Any]], None]
) -> None:
    trivy.change = change
    with pytest.raises(ComputeFailed, match="vulnerabilities_failed"):
        _noted(tmp_path, _library(GITHUB))


def test_packages_of_a_system_are_not_asked_about(tmp_path: Path, trivy: Trivy) -> None:
    """Of two systems they fail a run, and with it the answer about all others."""
    system = ["pkg:deb/debian/openssl@1", "pkg:rpm/centos/openssl@1", "pkg:apk/alpine/o@1"]
    found = _noted(tmp_path, _library(NEW), *map(_library, system))
    assert found == {NEW: False, **dict.fromkeys(system, True)}
    assert [[c["purl"] for c in asked] for asked in trivy.asked] == [[NEW]]
    alone = tmp_path / "alone"
    alone.mkdir()
    assert _noted(alone, _library(system[0])) == {system[0]: True}
    assert len(trivy.asked) == 1


@pytest.mark.parametrize(("left", "given"), [(30.9, 30), (5000.0, 120)])
def test_it_gets_no_more_time_than_there_is(
    tmp_path: Path, trivy: Trivy, left: float, given: int
) -> None:
    source_match_trivy.ask(tmp_path, [], [[_library(NEW)]], seconds=left)
    assert trivy.given == {"timeout_seconds": given, "max_report_bytes": 32 * 1024 * 1024}


def test_without_time_it_is_not_asked(tmp_path: Path, trivy: Trivy) -> None:
    with pytest.raises(ComputeFailed, match="vulnerabilities_failed") as failed:
        source_match_trivy.ask(tmp_path, [], [[_library(NEW)]], seconds=0.5)
    assert failed.value.cause == "no_time"
    assert trivy.asked == []


@pytest.mark.parametrize(
    "written",
    [
        None,
        "{",
        "[]",
        '{"SchemaVersion": 2, "ArtifactType": "cyclonedx", "Results": null}',
        '{"SchemaVersion": 2, "ArtifactType": "cyclonedx", "Results": [null]}',
        "large",
    ],
)
def test_what_the_program_writes_can_be_no_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, written: str | None
) -> None:
    """Through the adapter itself, with a program that ends well."""
    report = tmp_path / "report"
    if written == "large":
        monkeypatch.setattr(source_match_trivy, "_MAX_REPORT_BYTES", 1000)
        good = {"SchemaVersion": 2, "ArtifactType": "cyclonedx", "Results": []}
        written = json.dumps(good) + " " * 1000
    program = tmp_path / "bin" / "trivy"
    program.parent.mkdir()
    lines = ["#!/bin/sh", 'while [ "$1" != "--output" ]; do shift; done']
    if written is not None:
        report.write_text(written)
        lines.append(f'cp "{report}" "$2"')
    program.write_text("\n".join(lines) + "\n")
    program.chmod(0o755)
    monkeypatch.setenv("PATH", f"{program.parent}:{os.environ['PATH']}")
    monkeypatch.setenv("TRUSTEDOSS_SCAN_BACKEND", "real")
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path))
    # Without the limit the large one would be an answer.
    library = _library(GITHUB if written and '"Results": []' in written else NEW)
    with pytest.raises(ComputeFailed, match="vulnerabilities_failed") as failed:
        source_match_trivy.ask(tmp_path, [], [[library]])
    large = report.exists() and report.stat().st_size > 1000
    assert failed.value.cause == ("report_too_large" if large else "unusable_report")


@pytest.mark.parametrize(
    ("error", "database", "cause"),
    [
        (TrivyTimeout("slow"), True, "no_time"),
        (TrivyTimeout("slow"), False, "no_time"),
        (TrivyFailed("x"), False, "no_database"),
        (TrivyFailed("x"), True, "trivy_failed"),
        (OSError("x"), False, "unusable_report"),
    ],
)
def test_the_log_gets_the_cause(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    error: Exception,
    database: bool,
    cause: str,
) -> None:
    def fails(*_args: Any, **_given: Any) -> Any:
        raise error

    monkeypatch.setattr(source_match_trivy, "run_trivy_sbom", fails)
    monkeypatch.setenv("TRIVY_CACHE_DIR", str(tmp_path / "cache"))
    if database:
        (tmp_path / "cache" / "db").mkdir(parents=True)
        (tmp_path / "cache" / "db" / "trivy.db").touch()
    with pytest.raises(ComputeFailed, match="vulnerabilities_failed") as failed:
        source_match_trivy.ask(tmp_path, [], [[_library(NEW)]])
    assert failed.value.cause == cause


@pytest.mark.parametrize(
    ("purl", "named"),
    [
        ("pkg:npm/lodash@4.17.20", (None, "lodash")),
        ("pkg:npm/%40babel/core@7.0.0", ("@babel", "core")),
        ("pkg:maven/org.x/lib@1?type=jar", ("org.x", "lib")),
        ("pkg:golang/github.com/a/b@v1#sub", ("github.com/a", "b")),
        # Without a version there is nothing to look up.
        ("pkg:npm/lodash", ("Was", "Some name")),
        ("pkg:npm/@babel/core", ("Was", "Some name")),
    ],
)
def test_a_library_is_looked_up_by_its_package_url(
    purl: str, named: tuple[str | None, str]
) -> None:
    library: dict[str, Any] = {"group": "Was", "name": "Some name", "purl": purl}
    other: dict[str, Any] = {**library, "properties": []}
    found: dict[str, Any] = {**library, "properties": [MATCHED_PROPERTY]}
    document: dict[str, Any] = {"components": [found, other]}
    assert name_matched_libraries(document) == (named[1] != "Some name")
    [matched, kept] = document["components"]
    assert (matched.get("group"), matched["name"]) == named
    # A generator names its own packages.
    assert kept == {**library, "properties": []}
