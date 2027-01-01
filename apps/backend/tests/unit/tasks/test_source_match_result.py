# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""What a source match says, read from real engine output
(``fixtures/bomlens-match``, see its PROVENANCE.md)."""

from __future__ import annotations

import hashlib
import json
import shutil
import uuid
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from integrations.bomlens.contract import BomLensContractError, load_manifest, read_output
from models.source_match import SourceMatchEvidence
from services.source_match import (
    AlsoDeclared,
    LeftOut,
    SameAddress,
    SourceMatchOutcome,
    _carried,
    licenses_cover,
)
from tasks.bomlens_result import _keep_verified, sbom_for_persistence
from tasks.scan_source import _classify_license_category
from tasks.source_match_result import (
    MatchedLibraries,
    MatchedLibrary,
    _lost,
    complete_libraries,
    declared_names,
    judge_source_match,
    read_matched,
    split_matched,
)

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
MATCH = FIXTURES / "bomlens-match"
Change = Callable[[Path, dict[str, Any]], None]
RAW = "demo_1.0.0_vendored_raw.json"
DOWN = "service_unavailable"


def judge(folder: Path) -> SourceMatchOutcome:
    result = load_manifest(folder)
    output = result.output("sbom.cyclonedx")
    assert output is not None
    document = read_output(folder, output).document
    rest, libraries = split_matched(document)
    matched = read_matched(result, folder, libraries, rest, declared_names(document))
    return judge_source_match(
        result, folder, matched, generation=3, host="match.example.com"
    )


def changed(tmp_path: Path, case: str | Path, change: Change) -> Path:
    folder = tmp_path / Path(case).name
    shutil.copytree(MATCH / case, folder)
    path = folder / "bomlens-result.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    change(folder, manifest)
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return folder


def without(role: str) -> Change:
    def change(_folder: Path, manifest: dict[str, Any]) -> None:
        manifest["outputs"] = [o for o in manifest["outputs"] if o["role"] != role]

    return change


def rewritten(role: str, edit: Callable[[dict[str, Any]], None]) -> Change:
    def change(folder: Path, manifest: dict[str, Any]) -> None:
        (output,) = (o for o in manifest["outputs"] if o["role"] == role)
        document = json.loads((folder / output["path"]).read_text(encoding="utf-8"))
        edit(document)
        data = json.dumps(document).encode()
        (folder / output["path"]).write_bytes(data)
        output.update(sha256=hashlib.sha256(data).hexdigest(), bytes=len(data))

    return change


def step_status(step_id: str, status: str) -> Change:
    def change(_folder: Path, manifest: dict[str, Any]) -> None:
        (step,) = (s for s in manifest["steps"] if s["id"] == step_id)
        step["status"] = status

    return change


def with_status(*values: Any) -> Change:
    properties = [{"name": "bomlens:scanoss:status", "value": value} for value in values]
    return rewritten(
        "vendored.cyclonedx", lambda d: d["metadata"].update(properties=properties)
    )


@pytest.mark.parametrize(
    ("case", "status", "reason", "components", "review_count"),
    [
        ("matched", "verified", None, 7, 6),
        ("no-match", "verified", None, 0, 1),
        ("same-purl", "verified", None, 1, 1),
        ("same-name", "verified", None, 0, 1),
        ("joined-name", "verified", None, 2, 2),
        ("contest", "verified", None, 3, 4),
        ("contest-copies", "verified", None, 2, 2),
        ("contest-uneven", "verified", None, 1, 2),
        ("large-file", "verified", None, 1, 1),
        ("unread-file", "verified", None, 1, 1),
        ("refused", "unverified", "service_unavailable", 0, None),
        ("gone", "unverified", "service_unavailable", 0, None),
        ("unreadable", "unverified", "service_unavailable", 0, None),
        ("not-json", "unverified", "service_unavailable", 0, None),
        ("error-object", "unverified", "service_unavailable", 0, None),
        ("status-object", "unverified", "service_unavailable", 0, None),
        ("error-list", "unverified", "service_unavailable", 0, None),
        ("empty-object", "unverified", "no_result", 0, None),
        ("null", "unverified", "no_result", 0, None),
        ("empty-list", "unverified", "no_result", 0, None),
        ("merge-failed", "unverified", "merge_failed", 0, None),
        ("no-source", "unverified", "no_result", 0, None),
    ],
)
def test_what_each_run_says(
    case: str, status: str, reason: str | None, components: int, review_count: int | None
) -> None:
    outcome = judge(MATCH / case)

    assert (outcome.status, outcome.reason) == (status, reason)
    assert (len(outcome.components), outcome.review_count) == (components, review_count)
    assert (outcome.generation, outcome.host) == (3, "match.example.com")


def test_every_capture_is_judged() -> None:
    cases = {p.name for p in MATCH.iterdir() if p.is_dir()} - {"capture"}
    (mark,) = (m for m in test_what_each_run_says.pytestmark if m.name == "parametrize")  # type: ignore[attr-defined]
    assert cases == {row[0] for row in mark.args[1]}


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (without("vendored.cyclonedx"), "no_result"),
        (with_status(), "no_result"),
        (with_status("partly"), "no_result"),
        (with_status("matched", "unavailable"), "no_result"),
        (with_status(["matched"]), "no_result"),
        (step_status("vendored", "degraded"), "no_result"),
        (lambda folder, _: (folder / "demo_1.0.0_vendored.cdx.json").unlink(), "no_result"),
        (
            lambda folder, _: (folder / "demo_1.0.0_vendored.cdx.json").write_text("{}"),
            "no_result",
        ),
        # The answers themselves: some were dropped, are missing, or are not lists.
        (lambda folder, _: (folder / "bad_json-1.txt").write_text("<html>"), DOWN),
        (without("vendored.raw"), DOWN),
        (lambda folder, _: (folder / RAW).unlink(), DOWN),
        (rewritten("vendored.raw", lambda d: d.update({"src/x.c": "busy"})), DOWN),
        (rewritten("vendored.raw", lambda d: d.update({"src/x.c": {"id": "none"}})), DOWN),
        # One request answered with an error, the others as they should be.
        (rewritten("vendored.raw", lambda d: d.update(errors=[{"code": 429}])), DOWN),
        (rewritten("vendored.raw", lambda d: d.update(errors=[{"id": "E429"}])), DOWN),
        (rewritten("vendored.raw", lambda d: d.update(errors=["busy"])), DOWN),
        (rewritten("vendored.raw", lambda d: d.update(errors=[])), DOWN),
        (rewritten("vendored.raw", lambda d: d["src/single/only.c"].append({"code": 1})), DOWN),
        (rewritten("vendored.raw", dict.clear), "no_result"),
        # The status of a match whose merge failed does not matter.
        (step_status("vendored", "failed"), "merge_failed"),
    ],
)
def test_a_result_that_does_not_say_is_not_confirmed(
    tmp_path: Path, change: Change, reason: str
) -> None:
    assert judge(MATCH / "matched").status == "verified"
    outcome = judge(changed(tmp_path, "matched", change))
    assert (outcome.status, outcome.reason) == ("unverified", reason)


def test_another_step_of_the_same_stage_does_not_decide(tmp_path: Path) -> None:
    def change(_folder: Path, manifest: dict[str, Any]) -> None:
        (step,) = (s for s in manifest["steps"] if s["id"] == "vendored")
        manifest["steps"].insert(0, {**step, "id": "vendored-subprojects", "status": "failed"})

    assert judge(changed(tmp_path, "matched", change)).status == "verified"


@pytest.mark.parametrize(
    "change",
    [
        without("match-review.queue"),
        lambda folder, _: (folder / "demo_1.0.0_vendored_review.json").write_text("{}"),
        rewritten("match-review.queue", lambda d: d.update(items=None)),
    ],
    ids=["no queue", "other bytes", "no list"],
)
def test_without_a_queue_the_match_counts_and_there_is_nothing_to_review(
    tmp_path: Path, change: Change
) -> None:
    outcome = judge(changed(tmp_path, "matched", change))
    assert (outcome.status, len(outcome.components), outcome.review_count) == ("verified", 7, None)


def test_the_components_a_match_added() -> None:
    components = {c.name: c for c in judge(MATCH / "matched").components}

    assert {name: (c.purl, c.version) for name, c in components.items()} == {
        "openssl": ("pkg:github/openssl/openssl@1.1.1w", "1.1.1w"),
        "onegpl": ("pkg:github/example/onegpl@1.0.0", "1.0.0"),
        "mitgpl": ("pkg:github/example/mitgpl@1.0.0", "1.0.0"),
        "twogpl": ("pkg:github/example/twogpl@1.0.0", "1.0.0"),
        "sixlic": ("pkg:github/example/sixlic@1.0.0", "1.0.0"),
        # No version is made up for it.
        "named": ("pkg:github/example/named", None),
        # The service named no package URL.
        "nopurl": ("pkg:generic/nopurl@2.0.0", "2.0.0"),
    }
    # "lodash.js" is the lodash of the lock file, so the match added nothing.
    assert components["mitgpl"].licenses == ("GPL-2.0-only", "MIT")
    assert components["named"].licenses == ("Apache-2.0", "Example Source Licence")
    assert len(components["sixlic"].licenses) == 6


def _sbom(*matched: dict[str, Any], declared: tuple[dict[str, Any], ...] = ()) -> dict[str, Any]:
    mark = [{"name": "bomlens:identifiedBy", "value": "scanoss"}]
    return {"components": [*declared, *({"properties": mark, **c} for c in matched)]}


def test_a_licence_too_long_for_the_catalog_keeps_a_name_no_policy_can_misread() -> None:
    long = "MIT OR " + " OR ".join(f"GPL-2.0-only WITH exception-{n}" for n in range(9))
    _, (library,) = split_matched(
        _sbom({"name": "a", "licenses": [{"license": {"name": long}}, {"expression": "ISC"}]})
    )
    first, second = library.licenses
    assert second == "ISC"
    assert first.startswith("LicenseRef-MIT-OR-GPL-2.0-only-") and len(first) <= 64
    assert " " not in first


FILLER = "BSD-3-Clause-No-Nuclear-License-2014"


@pytest.mark.parametrize(
    ("expression", "stored"),
    [
        # Licences that all apply, each on its own.
        (
            f"AGPL-3.0-only AND ({FILLER} AND (MIT OR Apache-2.0)) AND Zlib",
            ("AGPL-3.0-only", FILLER, "MIT OR Apache-2.0", "Zlib"),
        ),
        # What cannot be taken apart, but is forbidden whichever way it is read.
        (
            "GPL-2.0-only OR GPL-3.0-only OR (AGPL-3.0-only AND MIT AND Apache-2.0 AND Zlib)",
            ("GPL-2.0-only", "GPL-3.0-only", "AGPL-3.0-only"),
        ),
        # An operand that is itself too long.
        (
            "MIT AND (GPL-2.0-only OR GPL-3.0-only OR (AGPL-3.0-only AND ISC AND Zlib AND 0BSD))",
            ("MIT", "GPL-2.0-only", "GPL-3.0-only", "AGPL-3.0-only"),
        ),
        # Conditional as a whole: a choice that need not be the forbidden one.
        (
            "LGPL-2.1-only OR MPL-2.0 OR GPL-3.0-only OR (EPL-2.0 AND ISC AND Zlib AND 0BSD)",
            ("LGPL-2.1-only", "MPL-2.0", "EPL-2.0"),
        ),
    ],
)
@pytest.mark.parametrize("as_name", [False, True])
def test_a_long_expression_keeps_the_weight_it_has(
    expression: str, stored: tuple[str, ...], as_name: bool
) -> None:
    assert len(expression) > 64
    held: dict[str, Any] = {"expression": expression}
    if as_name:
        held = {"license": {"name": expression}}
    _, (library,) = split_matched(_sbom({"name": "a", "licenses": [held]}))
    assert library.licenses == stored


def test_a_choice_inside_a_long_part_keeps_its_brackets() -> None:
    """Without them "(A OR B) AND C" would read as "A OR (B AND C)", another licence."""
    short = "((MIT OR GPL-2.0-only) AND ISC) OR Zlib"
    _, (library,) = split_matched(
        _sbom({"name": "a", "licenses": [{"expression": f"{FILLER} AND ({short})"}]})
    )
    assert library.licenses == (FILLER, short)


def test_scoped_npm_packages_are_told_apart() -> None:
    """The service may write the scope with a bare "@", which marks a version."""
    declared = ({"name": "core", "version": "1.0.0", "purl": "pkg:npm/%40babel/core@1.0.0"},)
    _, libraries = split_matched(
        _sbom(
            {"name": "babel", "version": "v1.0.0", "purl": "pkg:npm/@babel/core"},
            {"name": "node", "version": "1.0.0", "purl": "pkg:npm/@types/node"},
            declared=declared,
        )
    )
    assert [(x.purl_with_version, x.declared_purl) for x in libraries] == [
        ("pkg:npm/%40babel/core@v1.0.0", "pkg:npm/%40babel/core@1.0.0"),
        ("pkg:npm/%40types/node@1.0.0", None),
    ]


def test_a_library_declared_in_another_version_is_a_second_component() -> None:
    declared = ({"name": "zlib", "version": "1.3", "purl": "pkg:github/madler/zlib@1.3"},)
    _, (library,) = split_matched(
        _sbom(
            {"name": "zlib", "version": "1.2.11", "purl": "pkg:github/madler/zlib"},
            declared=declared,
        )
    )
    assert library.declared_purl is None


def test_one_entry_per_package_url_with_the_licences_of_all() -> None:
    entry = {"version": "1", "purl": "pkg:github/a/b"}
    _, (library,) = split_matched(
        _sbom(
            {**entry, "name": "b", "licenses": [{"license": {"id": "MIT"}}]},
            {**entry, "name": "b2", "licenses": [{"license": {"name": "GPL-2.0-only"}}]},
        )
    )
    assert library.licenses == ("MIT",)
    assert library.also == (SameAddress("b2", "1", ("GPL-2.0-only",)),)
    assert library.all_licenses == ("MIT", "GPL-2.0-only")


def test_a_library_the_sbom_lost_to_another_of_its_package_url_keeps_its_licences() -> None:
    (component,) = judge(MATCH / "same-purl").components

    assert (component.name, component.version) == ("onename", "1.0.0")
    assert component.licenses == ("MIT", "GPL-3.0-only")
    (other,) = component.also
    assert other == SameAddress("othername", "1.0.0", ("GPL-3.0-only",), other.files_sha256)
    # Each has its own files, and so a digest of its own.
    assert None not in (component.files_sha256, other.files_sha256)
    assert component.files_sha256 != other.files_sha256


def test_another_version_the_sbom_lost_is_a_component_of_its_own(tmp_path: Path) -> None:
    def other(document: dict[str, Any]) -> None:
        document["components"][1]["version"] = "2.0.0"

    folder = changed(tmp_path, "same-purl", rewritten("vendored.cyclonedx", other))
    found = [(c.purl, c.name, c.licenses, c.also) for c in judge(folder).components]
    assert found == [
        ("pkg:github/example/onename@1.0.0", "onename", ("MIT",), ()),
        ("pkg:github/example/onename@2.0.0", "othername", ("GPL-3.0-only",), ()),
    ]


def test_one_without_a_version_is_noted_on_the_one_the_sbom_has(tmp_path: Path) -> None:
    def other(document: dict[str, Any]) -> None:
        document["components"][1].pop("version")

    (component,) = judge(
        changed(tmp_path, "same-purl", rewritten("vendored.cyclonedx", other))
    ).components
    assert [(o.name, o.version, o.licenses) for o in component.also] == [
        ("othername", None, ("GPL-3.0-only",))
    ]


def test_a_library_lost_with_its_package_url_leaves_the_match_unconfirmed(tmp_path: Path) -> None:
    def other(document: dict[str, Any]) -> None:
        document["components"][1]["purl"] = "pkg:github/example/elsewhere"

    outcome = judge(changed(tmp_path, "same-purl", rewritten("vendored.cyclonedx", other)))
    assert (outcome.status, outcome.reason) == ("unverified", "merge_failed")
    assert outcome.components == ()


def test_a_library_with_the_name_of_a_declared_package_is_named() -> None:
    outcome = judge(MATCH / "same-name")

    assert outcome.components == ()
    assert outcome.left_out == (LeftOut("Lodash", ("GPL-3.0-only",)),)


def test_a_name_that_lists_several_licences_counts_with_each() -> None:
    """The engine puts one of them into the SBOM; its list has the name."""
    found = {c.name: c.licenses for c in judge(MATCH / "joined-name").components}
    assert found == {
        "joined": ("Apache-2.0", "GPL-2.0-only"),
        "joinedtwo": ("Apache-2.0", "GPL-2.0-only"),
    }


@pytest.mark.parametrize("case", ["matched", "no-match", "same-purl", "joined-name"])
def test_nothing_else_reads_as_left_out(case: str) -> None:
    assert judge(MATCH / case).left_out == ()


def _file(licence: str = "MIT", **match: Any) -> dict[str, Any]:
    return {"id": "file", "purl": ["pkg:github/a/b"], "licenses": [{"name": licence}], **match}


@pytest.mark.parametrize(
    ("matches", "expected"),
    [
        # As the engine groups them: one name in any case, two files, all licences.
        (
            [_file(component="Zlib"), _file("ISC", component="zLIB")],
            (LeftOut("Zlib", ("MIT", "ISC")),),
        ),
        ([_file(component="zlib")], ()),
        ([_file(component="zlib"), _file(component="zlib", id="snippet")], ()),
        # Only ASCII letters lose their case.
        ([_file(component="\u00c4"), _file(component="\u00e4")], ()),
        # Without a name, that of the package URL.
        ([_file(), _file()], (LeftOut("a/b", ("MIT",)),)),
        ([_file(component=""), _file(component="")], ()),
        ([_file(purl=None), _file(purl=[])], ()),
        ([_file(component="z", licenses=None)] * 2, (LeftOut("z"),)),
        ([_file(component="KNOWN")] * 2, ()),
    ],
)
def test_the_answers_are_grouped_as_the_engine_does(
    matches: list[dict[str, Any]], expected: tuple[LeftOut, ...]
) -> None:
    answers = {f"f{n}.c": [match] for n, match in enumerate(matches)}
    names = [left.name for left in expected] + ["known"]
    libraries = complete_libraries((), [{"name": "known"}], answers, {}, names)
    assert tuple(LeftOut(library.name, library.licenses) for library in libraries) == expected
    assert {library.absent for library in libraries} <= {"name_declared"}


@pytest.mark.parametrize(
    ("versions", "purls", "expected"),
    [
        (["b-v1.0", "1.0", "2"], ["pkg:npm/b", "pkg:npm/b", "pkg:npm/c"], ("1.0", "pkg:npm/b")),
        (["b_1", "", "1"], [], ("1", "pkg:generic/b")),
        # A tie goes to the last in order, as in the engine.
        (["1", "2"], ["pkg:npm/b", "pkg:npm/c"], ("2", "pkg:npm/c")),
        (["", ""], ["pkg:npm/b"], (None, "pkg:npm/b")),
    ],
)
def test_the_version_and_package_url_most_answers_give(
    versions: list[str], purls: list[str], expected: tuple[str | None, str]
) -> None:
    answers = {
        str(n): [_file(component="b", version=version, purl=purls[n : n + 1])]
        for n, version in enumerate(versions)
    }
    (library,) = complete_libraries((), [], answers, {}, ["b"])
    assert (library.version, library.purl) == expected


@pytest.mark.parametrize("answers", [None, {}, {"a.c": None}, {"a.c": ["x", {"id": "file"}]}])
def test_answers_of_another_shape_name_nothing(answers: Any) -> None:
    assert complete_libraries((), [], answers, {}, []) == ()


def test_only_the_names_the_engine_compares_with_are_declared() -> None:
    nested = {"name": "outer", "components": [{"name": "inner"}]}
    assert declared_names(_sbom({"name": "matched"}, declared=(nested,))) == ["outer"]
    assert declared_names({"components": None}) == []


def _found(*libraries: MatchedLibrary) -> MatchedLibraries:
    return MatchedLibraries(libraries, answers={"a.c": [{"id": "none"}]})


def test_what_is_compared_with_the_declared_licences_is_all_of_the_match() -> None:
    library = MatchedLibrary(
        "pkg:npm/b",
        "b.js",
        "1",
        ("MIT",),
        declared_purl="pkg:npm/b@1",
        declared_licenses=("MIT",),
        also=(SameAddress("b2", "1", ("GPL-3.0-only",)),),
    )
    folder = MATCH / "no-match"
    outcome = judge_source_match(
        load_manifest(folder), folder, _found(library), generation=1, host="h.example"
    )
    assert outcome.components == ()
    assert outcome.also_declared == (
        AlsoDeclared("pkg:npm/b@1", "b.js", ("MIT", "GPL-3.0-only"), "pkg:npm/b@1"),
    )
    assert library.differs_from_declared


def _declared_b(licences: list[dict[str, Any]], version: str = "1") -> dict[str, Any]:
    purl = f"pkg:npm/b@{version}"
    return {"components": [{"name": "b", "version": version, "purl": purl, "licenses": licences}]}


@pytest.mark.parametrize(
    ("declared", "same"),
    [
        (_declared_b([]), True),
        (_declared_b([{"license": {"id": "MIT"}}]), True),
        (_declared_b([], "2"), False),
    ],
)
def test_a_library_left_out_for_its_own_declaration_is_that_component(
    declared: dict[str, Any], same: bool
) -> None:
    match = _file("GPL-3.0-only", component="B", version="1", purl=["pkg:npm/b"])
    answers = {"a.c": [match], "b.c": [match]}
    (library,) = complete_libraries((), [], answers, declared, ["b"])
    assert library.licenses == ("GPL-3.0-only",)
    assert library.absent == (None if same else "name_declared")
    assert library.declared_purl == ("pkg:npm/b@1" if same else None)

    # Beside another name for the same package it is one more of that.
    other = MatchedLibrary("pkg:npm/b", "b.js", "1", ("MIT",), declared_purl="pkg:npm/b@1")
    found = complete_libraries((other,), [{"name": "b.js"}], answers, declared, ["b"])
    assert len(found) == (1 if same else 2)
    assert found[0].also == ((SameAddress("B", "1", ("GPL-3.0-only",)),) if same else ())


def test_a_lost_library_of_another_version_is_compared_with_its_own_declaration() -> None:
    kept = MatchedLibrary("pkg:npm/b", "b.js", "1", ("MIT",))
    lost = {
        "name": "bee",
        "version": "2",
        "purl": "pkg:npm/b",
        "licenses": [{"license": {"id": "GPL-3.0-only"}}],
    }
    declared = _declared_b([{"license": {"id": "MIT"}}], "2")
    _, found = complete_libraries((kept,), [{"name": "b.js"}, lost], {}, declared, [])
    assert (found.name, found.declared_purl) == ("bee", "pkg:npm/b@2")
    assert found.differs_from_declared

    # The one kept has no version: they cannot be told apart.
    (one,) = complete_libraries(
        (replace(kept, version=None),), [{"name": "b.js"}, lost], {}, declared, []
    )
    assert one.also == (SameAddress("bee", "2", ("GPL-3.0-only",)),)


def test_a_package_declared_twice_has_the_licences_of_both() -> None:
    match = _file("GPL-3.0-only", component="b", version="1", purl=["pkg:npm/b"])
    twice = {
        "components": [
            *_declared_b([{"license": {"id": "GPL-3.0-only"}}])["components"],
            *_declared_b([{"license": {"id": "MIT"}}])["components"],
        ]
    }
    (library,) = complete_libraries((), [], {"a.c": [match], "b.c": [match]}, twice, ["b"])
    assert library.declared_licenses == ("GPL-3.0-only", "MIT")
    assert not library.differs_from_declared


@pytest.mark.parametrize(
    ("licences", "declared", "counts"),
    [(("MIT",), (), True), ((), (), False), (("MIT",), ("ISC",), False)],
)
def test_whether_the_licences_of_a_declared_library_count(
    licences: tuple[str, ...], declared: tuple[str, ...], counts: bool
) -> None:
    library = MatchedLibrary(
        "pkg:npm/b", "b", "1", licences, declared_purl="pkg:npm/b@1", declared_licenses=declared
    )
    folder = MATCH / "no-match"
    outcome = judge_source_match(
        load_manifest(folder), folder, _found(library), generation=1, host="h.example"
    )
    assert len(outcome.components) == counts
    assert outcome.also_declared == (
        AlsoDeclared("pkg:npm/b@1", "b", licences, "pkg:npm/b@1", counts=counts),
    )


@pytest.mark.parametrize(
    ("stored", "matched", "covered"),
    [
        (["MIT", "GPL-2.0-only"], ["MIT AND GPL-2.0-only"], True),
        (["MIT AND GPL-2.0-only"], ["GPL-2.0-only"], True),
        (["MIT AND GPL-2.0-only"], ["MIT"], True),
        (["mit"], ["MIT"], True),
        (["MIT"], ["MIT OR GPL-2.0-only"], True),
        (["MIT OR GPL-2.0-only"], ["MIT", "GPL-2.0-only"], False),
        (["MIT OR GPL-2.0-only"], ["GPL-2.0-only OR MIT"], True),
        (["GPL-2.0-only WITH Classpath-exception-2.0"], ["GPL-2.0-only"], False),
        (["GPL-2.0-only"], ["GPL-2.0-only WITH Classpath-exception-2.0"], False),
        (["GPL-2.0-only WITH X"], ["GPL-2.0-only WITH X"], True),
        ([], ["MIT"], False),
        ([], [], True),
        # Not an expression: compared as it is written.
        (["MIT"], ["Some licence (of ours"], False),
        (["Some licence (of ours"], ["some licence (of ours"], True),
    ],
)
def test_whether_stored_licences_cover_those_of_a_match(
    stored: list[str], matched: list[str], covered: bool
) -> None:
    assert licenses_cover(stored, matched) is covered


def test_a_library_that_also_counts_is_not_carried_on_twice() -> None:
    held = {
        "purl": "pkg:npm/b@1",
        "name": "b",
        "licenses": ["GPL-3.0-only"],
        "also": [{"name": "bee"}],
    }
    evidence = SourceMatchEvidence(
        components=[held], scan_id=uuid.uuid4(), scan_created_at=datetime.now(UTC)
    )
    hidden = [{"name": "bee", "licenses": ["GPL-3.0-only"]}]
    counted = {"purl": "pkg:npm/b@1", "name": "b", "licenses": ["GPL-3.0-only"]}
    assert _carried(evidence, [counted], hidden, []) == []
    # With fewer licences it does not say what blocked.
    (item,) = _carried(evidence, [{**counted, "licenses": ["MIT"]}], hidden, [])
    assert item["carried"]["why"] == "name_declared"


def test_a_library_of_a_decision_is_carried_on_while_it_can_be_there() -> None:
    def item(name: str, **more: Any) -> dict[str, Any]:
        return {"purl": f"pkg:npm/{name}@1", "name": name, "licenses": ["GPL-3.0-only"], **more}

    evidence = SourceMatchEvidence(
        components=[item("a", put_in=["a"]), item("b", put_in=["b"]), item("c")],
        excluded=[item("d", put_in=["d"], allowed=[])],
        scan_id=uuid.uuid4(),
        scan_created_at=datetime.now(UTC),
    )
    [carried] = _carried(evidence, [], [], [], lambda x: x["name"] == "a")
    assert (carried["name"], carried["put_in"]) == ("a", ["a"])
    assert carried["carried"]["why"] == "decision_not_applied"
    # The match itself has it now.
    assert _carried(evidence, [item("a"), item("b")], [], []) == []


def test_a_library_that_is_nowhere_for_no_known_reason_is_not_confirmed(
    tmp_path: Path,
) -> None:
    def gone(document: dict[str, Any]) -> None:
        document["components"] = [c for c in document["components"] if c["name"] != "openssl"]

    folder = changed(tmp_path, "matched", rewritten("vendored.cyclonedx", gone))
    folder = changed(tmp_path / "2", folder, rewritten("sbom.cyclonedx", gone))
    outcome = judge(folder)
    assert (outcome.status, outcome.reason) == ("unverified", "merge_failed")
    assert outcome.left_out == ()


@pytest.mark.parametrize(
    ("licences", "status"),
    [
        ([], "unverified"),
        ([{"license": {"id": "MIT"}}], "unverified"),
        # As many, one of them written in another way.
        (
            [{"license": {"id": "GPL-2.0-only"}}, {"license": {"name": "The MIT Licence"}}],
            "verified",
        ),
    ],
)
def test_a_licence_lost_on_the_way_to_the_sbom_is_not_confirmed(
    tmp_path: Path, licences: list[dict[str, Any]], status: str
) -> None:
    def edit(document: dict[str, Any]) -> None:
        for component in document["components"]:
            if component["name"] == "mitgpl":
                component["licenses"] = licences

    outcome = judge(changed(tmp_path, "matched", rewritten("sbom.cyclonedx", edit)))
    assert outcome.status == status


def test_the_licences_of_the_list_go_to_the_library_they_are_of() -> None:
    def item(name: str, licence: str, purl: str = "pkg:github/a/b") -> dict[str, Any]:
        licences = [{"license": {"name": licence}}]
        return {"name": name, "version": "1", "purl": purl, "licenses": licences}

    names = "GPL-2.0-only, Apache-2.0"
    listed = [
        item("b", "MIT"),
        item("B2", names),
        item("b3", "ISC"),
        item("c", names, "pkg:github/a/c"),
    ]
    _, libraries = split_matched(
        _sbom(
            item("b", "MIT"),
            item("b2", "Apache-2.0"),
            item("b3", "ISC"),
            item("c", "Apache-2.0", "pkg:github/a/c"),
        )
    )
    one, two = complete_libraries(libraries, listed, {}, {}, [])
    assert one.licenses == ("MIT",)
    assert one.also == (
        SameAddress("b2", "1", ("Apache-2.0", "GPL-2.0-only")),
        SameAddress("b3", "1", ("ISC",)),
    )
    assert two.licenses == ("Apache-2.0", "GPL-2.0-only")


LONG = "MIT AND Apache-2.0 AND BSD-3-Clause AND ISC AND Zlib AND Unlicense AND GPL-2.0-only"


@pytest.mark.parametrize(
    ("in_sbom", "in_list"),
    [
        (["MIT AND GPL-2.0-only"], ["MIT", "GPL-2.0-only"]),
        (["MIT", "GPL-2.0-only"], ["MIT AND GPL-2.0-only"]),
        ([LONG], ["MIT"]),
        (["MIT"], [LONG]),
    ],
)
def test_licences_written_another_way_in_the_list_keep_their_weight(
    in_sbom: list[str], in_list: list[str]
) -> None:
    def item(licences: list[str]) -> dict[str, Any]:
        entries = [{"expression": text} for text in licences]
        return {"name": "b", "version": "1", "purl": "pkg:github/a/b", "licenses": entries}

    _, libraries = split_matched(_sbom(item(in_sbom)))
    (library,) = complete_libraries(libraries, [item(in_list)], {}, {}, [])
    assert all(len(text) <= 64 for text in library.licenses)
    assert "forbidden" in {_classify_license_category(text) for text in library.licenses}
    assert licenses_cover(library.licenses, [*in_sbom, *in_list])


def test_a_licence_only_one_of_two_libraries_of_a_package_url_lost_is_missed() -> None:
    def item(name: str, *licences: str) -> dict[str, Any]:
        entries = [{"license": {"id": text}} for text in licences]
        return {"name": name, "version": "1", "purl": "pkg:github/a/b", "licenses": entries}

    listed = [item("b", "MIT"), item("b2", "ISC", "GPL-2.0-only")]

    def lost(*in_sbom: dict[str, Any]) -> bool:
        _, libraries = split_matched(_sbom(*in_sbom))
        return _lost(listed, complete_libraries(libraries, listed, {}, {}, []))

    assert not lost(*listed)
    assert lost(listed[0], item("b2", "ISC"))
    assert lost(item("b"), listed[1])
    # The SBOM has only one of them: the other comes from the list, whole.
    assert not lost(listed[0])


@pytest.mark.parametrize(
    ("name", "noted"),
    [
        ("Some licence of ours", True),
        ("MIT AND Custom", True),
        # A policy would read these, but the scan does not store them.
        ("GPL-3.0-only", False),
        ("Custom AND GPL-3.0-only", False),
        ("Custom AND MPL-2.0", False),
        ("gpl-3.0-only", False),
        ("custom and Gpl-3.0-Only", False),
    ],
)
def test_a_restricted_name_that_is_not_stored_does_not_count_as_declared(
    name: str, noted: bool
) -> None:
    def item(*names: str) -> dict[str, Any]:
        entries = [{"license": {"name": text}} for text in names]
        return {"name": "b", "version": "1", "purl": "pkg:npm/b", "licenses": entries}

    matched = {**item(name), "name": "bee"}
    _, (library,) = split_matched(_sbom(matched, declared=(item("MIT", name),)))
    assert library.declared_licenses == ("MIT",)
    assert library.declared_unread == ((name,) if noted else ())
    assert library.differs_from_declared is not noted


UNREAD = "Some licence of ours"


@pytest.mark.parametrize(
    ("declared", "matched", "differs"),
    [
        (f"GPL-2.0-only, {UNREAD}", f"GPL-2.0-only, {UNREAD}", False),
        (f"GPL-2.0-only, {UNREAD}", "GPL-2.0-only", False),
        ("GPL-2.0-only", f"GPL-2.0-only, {UNREAD}", True),
        (f"GPL-2.0-only, {UNREAD}", f"GPL-2.0-only, {UNREAD} too", True),
        (f"GPL-2.0-only, {UNREAD}", "GPL-3.0-only", True),
    ],
)
def test_a_name_nobody_could_read_is_compared_on_both_sides(
    declared: str, matched: str, differs: bool
) -> None:
    held = {"name": "b", "version": "1", "purl": "pkg:npm/b"}
    key = "name" if UNREAD in declared else "id"
    _, (library,) = split_matched(
        _sbom(
            {**held, "licenses": [{"license": {"name": matched}}]},
            declared=(
                {**held, "purl": "pkg:npm/b@1", "licenses": [{"license": {key: declared}}]},
            ),
        )
    )
    assert library.declared_licenses == ("GPL-2.0-only",)
    assert library.differs_from_declared is differs
    folder = MATCH / "no-match"
    (item,) = judge_source_match(
        load_manifest(folder), folder, _found(library), generation=1, host="h.example"
    ).also_declared
    assert item.declared_unread == library.declared_unread
    assert bool(item.declared_unread) is (UNREAD in declared)


MIT = [{"license": {"id": "MIT"}}]
GPL = [{"license": {"name": "GPL-3.0-only"}}]


@pytest.mark.parametrize(
    ("licences", "found_licences", "counted"),
    [([], GPL, True), (MIT, GPL, False), ([], [], False)],
)
def test_a_declared_licence_keeps_the_matchs_out(
    licences: list[dict[str, Any]], found_licences: list[dict[str, Any]], counted: bool
) -> None:
    # As the package manager writes it, which is how the component is stored.
    purl = "pkg:github/Owner/B@1"
    declared = {"name": "b", "version": "1", "purl": purl, "licenses": licences}
    matched = {
        "name": "b.js",
        "version": "1",
        "purl": "pkg:github/owner/b",
        "licenses": found_licences,
    }
    _, libraries = split_matched(_sbom(matched, declared=(declared,)))
    folder = MATCH / "no-match"
    found = judge_source_match(
        load_manifest(folder), folder, _found(*libraries), generation=1, host="h.example"
    ).components
    assert [(c.purl, c.licenses, c.declared) for c in found] == (
        [(purl, ("GPL-3.0-only",), True)] if counted else []
    )


def test_hostile_values_are_cleaned_and_cut() -> None:
    _, (library,) = split_matched(
        _sbom(
            {
                "name": "a\x00" * 600,
                "version": "1@2?#" + "9" * 300,
                "purl": "pkg:github/x/y\u200b\n",
                "licenses": ["MIT", {"license": "MIT"}, {"license": {"name": 5}}, {}],
            }
        )
    )
    assert len(library.name) <= 512 and "\x00" not in library.name
    assert library.version is not None and len(library.version) == 255
    assert library.purl == "pkg:github/x/y"
    assert library.purl_with_version.startswith("pkg:github/x/y@1%402%3F%23")
    assert library.licenses == ()


@pytest.mark.parametrize(
    "case", sorted(p.name for p in (FIXTURES / "bomlens").iterdir() if p.is_dir())
)
def test_a_result_without_a_match_is_passed_on_as_it_is(case: str) -> None:
    folder = FIXTURES / "bomlens" / case
    result = load_manifest(folder)
    output = result.output("sbom.cyclonedx")
    if output is None:
        pytest.skip("the run wrote no SBOM")
    persisted, _ = sbom_for_persistence(read_output(folder, output).document)
    rest, libraries = split_matched(persisted)
    assert rest is persisted and libraries == ()


def test_a_sensitive_output_never_becomes_an_artifact(tmp_path: Path) -> None:
    folder = MATCH / "matched"
    result = load_manifest(folder)
    assert {o.role for o in result.outputs if o.sensitive} == {
        "vendored.raw",
        "match-review.queue",
        "match-review.page",
        "match-review.texts",
    }
    queue = result.output("match-review.queue")
    assert queue is not None
    with pytest.raises(BomLensContractError, match="marked sensitive"):
        _keep_verified(tmp_path, read_output(folder, queue))
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    ("name", "stored"),
    [
        ("GPL-2.0-only, Apache-2.0", ("GPL-2.0-only", "Apache-2.0")),
        ("Apache License, Version 2.0", ("Apache-2.0",)),
        ("Apache-2.0, Acme EULA", ("Apache-2.0, Acme EULA",)),
        ("GPL-2.0-only, Acme EULA", ("GPL-2.0-only", "GPL-2.0-only, Acme EULA")),
    ],
)
def test_a_name_that_lists_licenses_gives_each(name: str, stored: tuple[str, ...]) -> None:
    held = {"name": "a", "licenses": [{"license": {"name": name}}]}
    _, (library,) = split_matched(_sbom(held))
    assert library.licenses == stored
    kept = [k for k in stored if k == name]
    assert [_classify_license_category(k) for k in kept] == ["unknown"] * len(kept)
