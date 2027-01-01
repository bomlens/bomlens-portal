# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""How the components a source match added are stored and judged, from the real
engine output in ``fixtures/bomlens-match``."""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import shutil
import uuid
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import replace
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any, TypeVar

import pytest
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import Session

from core.config import database_url
from core.db import sync_session_scope
from integrations.bomlens.contract import BomLensContractError
from models import (
    Component,
    ComponentApproval,
    ComponentVersion,
    License,
    LicenseFinding,
    LicensePolicy,
    Scan,
    ScanArtifact,
    ScanComponent,
    Vulnerability,
    VulnerabilityFinding,
)
from services import source_match, source_match_retention
from services.eol import eol_catalog
from services.malicious import malicious_catalog
from services.policy_gate import compute_component_policy_categories, evaluate_gate
from services.source_match import (
    MatchedComponent,
    SameAddress,
    SourceMatchOutcome,
    refresh_critical_cves,
)
from services.vulnerability_matching import _load_matched_component_index
from tasks._scan_pipeline import mark_succeeded
from tasks.bomlens_result import apply_bomlens_result
from tasks.scan_source import _auto_create_conditional_approvals
from tasks.source_match_result import (
    MatchedLibrary,
    forget_matched_components,
    judge_source_match,
    persist_matched_components,
    split_matched,
)
from tests._db_required import migrate_to_head
from tests._source_match_world import MatchWorld, purls, remove_worlds

pytestmark = pytest.mark.integration

MATCH = Path(__file__).resolve().parents[2] / "fixtures" / "bomlens-match"
MATCHED = MATCH / "matched"
OPENSSL = "pkg:github/openssl/openssl@1.1.1w"
LODASH = "pkg:npm/lodash@4.17.21"
JUDGE = partial(judge_source_match, generation=1, host="match.example.com")
T = TypeVar("T")


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
def world(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sync_session: Session
) -> Iterator[MatchWorld]:
    monkeypatch.setenv("LICENSE_FETCH_ENABLED", "false")
    monkeypatch.setenv("WORKSPACE_HOST_PATH", str(tmp_path / "workspace"))
    yield MatchWorld(sync_session, tmp_path)
    remove_worlds()


def _rewrite(folder: Path, role: str, edit: Callable[[dict[str, Any]], None]) -> None:
    path = folder / "bomlens-result.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    (output,) = (o for o in manifest["outputs"] if o["role"] == role)
    document = json.loads((folder / output["path"]).read_text(encoding="utf-8"))
    edit(document)
    data = json.dumps(document).encode()
    (folder / output["path"]).write_bytes(data)
    for entry in manifest["outputs"]:
        if entry["path"] == output["path"]:
            entry.update(sha256=hashlib.sha256(data).hexdigest(), bytes=len(data))
    path.write_text(json.dumps(manifest), encoding="utf-8")


def _mark_sensitive(folder: Path, role: str) -> None:
    path = folder / "bomlens-result.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    (output,) = (o for o in manifest["outputs"] if o["role"] == role)
    output["sensitive"] = True
    path.write_text(json.dumps(manifest), encoding="utf-8")


def _scan(
    world: MatchWorld,
    *,
    hour: int = 0,
    matching: bool = True,
    case: str = "matched",
    ref: str = "main",
    edits: dict[str, Callable[[dict[str, Any]], None]] | None = None,
) -> uuid.UUID:
    folder = world.folder / uuid.uuid4().hex
    shutil.copytree(MATCH / case, folder)
    for role, edit in (edits or {}).items():
        _rewrite(folder, role, edit)
    scan_id = world.start_scan(ref, hour=hour)
    apply_bomlens_result(
        scan_uuid=scan_id, output_dir=folder, judge_source_match=JUDGE if matching else None
    )
    mark_succeeded(scan_id)
    return scan_id


def _stored(scan_id: uuid.UUID) -> dict[str, tuple[str, dict[str, Any]]]:
    """Version and raw data by package URL."""
    with sync_session_scope() as session:
        rows = session.execute(
            select(ComponentVersion.purl_with_version, ComponentVersion.version, ScanComponent)
            .join(ScanComponent, ScanComponent.component_version_id == ComponentVersion.id)
            .where(ScanComponent.scan_id == scan_id)
        ).all()
        found = {purl: (version, dict(row.raw_data or {})) for purl, version, row in rows}
        assert len(found) == len(rows)
        return found


def _licenses(scan_id: uuid.UUID, purl: str) -> set[tuple[str | None, str, str | None]]:
    with sync_session_scope() as session:
        rows = session.execute(
            select(License.spdx_id, LicenseFinding.kind, LicenseFinding.raw_data["source"].astext)
            .join(LicenseFinding, LicenseFinding.license_id == License.id)
            .join(ComponentVersion, ComponentVersion.id == LicenseFinding.component_version_id)
            .where(LicenseFinding.scan_id == scan_id, ComponentVersion.purl_with_version == purl)
        ).all()
        found = {(spdx_id, str(kind), source) for spdx_id, kind, source in rows}
        assert len(found) == len(rows)
        return found


def _ask(question: Callable[[AsyncSession], Awaitable[T]]) -> T:
    async def run() -> T:
        engine = create_async_engine(database_url())
        try:
            async with AsyncSession(engine) as session:
                return await question(session)
        finally:
            await engine.dispose()

    return asyncio.run(run())


def _forbidden(scan_id: uuid.UUID, *exceptions: dict[str, Any]) -> set[str]:
    """The names of the scan's components a policy with ``exceptions`` forbids."""
    policy = LicensePolicy(
        enabled=True,
        license_exceptions=list(exceptions),
        category_overrides={},
        compound_operator_strategy={},
        unknown_license_category="conditional",
    )
    verdicts = _ask(lambda s: compute_component_policy_categories(s, scan_id, policy))
    with sync_session_scope() as session:
        purls = {
            row.id: row.purl_with_version
            for row in session.scalars(
                select(ComponentVersion).where(ComponentVersion.id.in_(list(verdicts)))
            )
        }
    return {
        purls[key].rpartition("/")[2].partition("@")[0]
        for key, verdict in verdicts.items()
        if verdict.category == "forbidden"
    }


def test_the_stored_components_are_the_ones_the_outcome_names(world: MatchWorld) -> None:
    scan_id = _scan(world)

    result = world.result(scan_id)
    assert result is not None
    assert (result.status, result.included_count, result.review_count) == ("verified", 7, 6)
    named = {item["purl"] for item in world.evidence()["main"].components}
    stored = _stored(scan_id)
    assert set(stored) == named | {LODASH}
    assert stored[OPENSSL] == ("1.1.1w", {"source": "scanoss", "matched_files": 2})
    assert stored["pkg:github/example/named"][0] == "unknown"


def test_a_declared_library_stays_one_component_with_the_match_noted(world: MatchWorld) -> None:
    scan_id = _scan(world)

    _, raw = _stored(scan_id)[LODASH]
    assert raw["bom-ref"] == LODASH
    assert raw["fingerprint_match"] == {
        "purl": "pkg:npm/lodash",
        "version": "4.17.21",
        "matched_files": 2,
        "licenses": ["MIT"],
        "differs_from_declared": False,
    }
    assert {kind for _, kind, _ in _licenses(scan_id, LODASH)} == {"declared"}


def test_every_licence_a_match_lists_is_stored_on_its_own(world: MatchWorld) -> None:
    scan_id = _scan(world)

    def expect(*names: str) -> set[tuple[str | None, str, str | None]]:
        return {(name, "detected", "scanoss") for name in names}

    base = "pkg:github/example"
    assert _licenses(scan_id, f"{base}/mitgpl@1.0.0") == expect("MIT", "GPL-2.0-only")
    assert _licenses(scan_id, f"{base}/twogpl@1.0.0") == expect("GPL-2.0-only", "GPL-3.0-only")
    assert _licenses(scan_id, f"{base}/sixlic@1.0.0") == expect(
        "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "GPL-2.0-only", "ISC", "LGPL-2.1-or-later"
    )
    assert _licenses(scan_id, f"{base}/named") == expect("Apache-2.0", "Example Source Licence")


def _lodash(**changes: Any) -> dict[str, Callable[[dict[str, Any]], None]]:
    """Edit the declared component; ``match`` is the licence the match gives it."""
    licence = changes.pop("match", None)

    def edit(document: dict[str, Any]) -> None:
        for component in document["components"]:
            if component.get("purl") == LODASH:
                component.update(changes)
            elif component.get("purl") == "pkg:npm/lodash" and licence:
                component["licenses"] = [{"license": {"name": licence}}]

    edits: dict[str, Callable[[dict[str, Any]], None]] = {"sbom.cyclonedx": edit}
    # The match's own list has no declared component.
    if licence:
        edits["vendored.cyclonedx"] = edit
    return edits


def test_a_declared_library_without_a_licence_gets_the_matchs(world: MatchWorld) -> None:
    scan_id = _scan(world, edits=_lodash(licenses=[], match="GPL-3.0-only"))

    assert _licenses(scan_id, LODASH) == {("GPL-3.0-only", "detected", "scanoss")}
    assert "lodash" in _forbidden(scan_id)
    assert _stored(scan_id)[LODASH][1]["fingerprint_match"]["differs_from_declared"] is False
    result, evidence = world.result(scan_id), world.evidence()["main"].components
    assert result is not None and result.included_count == 7
    (item,) = (c for c in evidence if c["purl"] == LODASH)
    assert (item["licenses"], item["declared"]) == (["GPL-3.0-only"], True)


def test_the_cves_of_a_declared_library_are_not_the_matchs(world: MatchWorld) -> None:
    folder = world.folder / uuid.uuid4().hex
    shutil.copytree(MATCHED, folder)
    _rewrite(folder, "sbom.cyclonedx", _lodash(licenses=[])["sbom.cyclonedx"])
    scan_id = world.start_scan()
    apply_bomlens_result(scan_uuid=scan_id, output_dir=folder, judge_source_match=JUDGE)
    of_match = world.critical_cve(scan_id, OPENSSL)
    world.critical_cve(scan_id, LODASH)
    mark_succeeded(scan_id)

    cves = {c["purl"]: c["critical_cves"] for c in world.evidence()["main"].components}
    assert of_match in cves[OPENSSL]
    assert cves[LODASH] == []


def test_a_licence_both_libraries_have_is_stored_once(world: MatchWorld) -> None:
    def same(document: dict[str, Any]) -> None:
        for component in document["components"]:
            component["licenses"] = [{"license": {"name": "MIT"}}]

    scan_id = _scan(world, case="same-purl", edits={"vendored.cyclonedx": same})
    # ``_licenses`` also refuses two rows that say the same.
    assert _licenses(scan_id, "pkg:github/example/onename@1.0.0") == {
        ("MIT", "detected", "scanoss")
    }


def test_a_licence_that_differs_from_the_declared_one_is_only_noted(world: MatchWorld) -> None:
    scan_id = _scan(world, edits=_lodash(match="GPL-3.0-only"))

    assert {(name, kind) for name, kind, _ in _licenses(scan_id, LODASH)} == {("MIT", "declared")}
    assert "lodash" not in _forbidden(scan_id)
    noted = _stored(scan_id)[LODASH][1]["fingerprint_match"]
    assert (noted["licenses"], noted["differs_from_declared"]) == (["GPL-3.0-only"], True)
    assert LODASH not in purls(world.evidence()["main"])


@pytest.mark.parametrize("matching", [True, False])
def test_a_matched_library_is_not_excluded(world: MatchWorld, matching: bool) -> None:
    edits = _lodash(scope="excluded")
    if not matching:
        edits["sbom.cyclonedx"] = _without_matches(edits["sbom.cyclonedx"])
    scan_id = _scan(world, edits=edits)
    with sync_session_scope() as session:
        scope = session.scalars(
            select(ScanComponent.dependency_scope)
            .join(ComponentVersion, ComponentVersion.id == ScanComponent.component_version_id)
            .where(ScanComponent.scan_id == scan_id, ComponentVersion.purl_with_version == LODASH)
        ).one()
    assert scope == (None if matching else "excluded")


def test_forgetting_the_matched_libraries_leaves_the_scan_as_it_was(world: MatchWorld) -> None:
    """For a scan that is stored again without some of them."""
    edits = _lodash(licenses=[], scope="excluded", match="GPL-3.0-only")
    libraries: list[MatchedLibrary] = []

    def declared_only(document: dict[str, Any]) -> None:
        edits["sbom.cyclonedx"](document)
        rest, matched = split_matched(document)
        libraries.extend(matched)
        document["components"] = rest["components"]

    scan_id = _scan(world, matching=False, edits={"sbom.cyclonedx": declared_only})

    def rows() -> tuple[Any, ...]:
        with sync_session_scope() as session:
            scopes = session.execute(
                select(ScanComponent.id, ScanComponent.dependency_scope)
                .where(ScanComponent.scan_id == scan_id)
                .order_by(ScanComponent.id)
            ).all()
        return _stored(scan_id), scopes, _licenses(scan_id, LODASH), _forbidden(scan_id)

    before = rows()
    with sync_session_scope() as session:
        noted = persist_matched_components(session, scan_uuid=scan_id, libraries=libraries)
        session.commit()
    assert list(noted.values()) == ["excluded"]
    assert "lodash" in _forbidden(scan_id) and OPENSSL in _stored(scan_id)
    with sync_session_scope() as session:
        forget_matched_components(session, scan_uuid=scan_id, noted=noted)
        session.commit()
    assert rows() == before


def test_a_library_a_person_has_said_is_there_is_marked(world: MatchWorld) -> None:
    """On the match's own component, and on the declared one that it noted."""
    libraries: list[MatchedLibrary] = []

    def declared_only(document: dict[str, Any]) -> None:
        rest, matched = split_matched(document)
        libraries.extend(matched)
        document["components"] = rest["components"]

    scan_id = _scan(world, matching=False, edits={"sbom.cyclonedx": declared_only})
    with sync_session_scope() as session:
        persist_matched_components(
            session, scan_uuid=scan_id, libraries=libraries, reviewed={"lodash.js", "openssl"}
        )
        session.commit()
    found = {
        purl: (raw.get("reviewed"), raw.get("fingerprint_match", {}).get("reviewed"))
        for purl, (_, raw) in _stored(scan_id).items()
    }
    assert {purl: marks for purl, marks in found.items() if any(marks)} == {
        OPENSSL: (True, None),
        LODASH: (None, True),
    }


def _without_matches(
    edit: Callable[[dict[str, Any]], None],
) -> Callable[[dict[str, Any]], None]:
    def both(document: dict[str, Any]) -> None:
        edit(document)
        document["components"] = [
            c for c in document["components"] if c.get("purl") != "pkg:npm/lodash"
        ]

    return both


def test_each_licence_of_a_name_that_lists_several_blocks_and_is_evidence(
    world: MatchWorld,
) -> None:
    scan_id = _scan(world, case="joined-name")

    for name in ("joined", "joinedtwo"):
        assert _licenses(scan_id, f"pkg:github/example/{name}@1.0.0") == {
            ("Apache-2.0", "detected", "scanoss"),
            ("GPL-2.0-only", "detected", "scanoss"),
        }
    assert _forbidden(scan_id) == {"joined", "joinedtwo"}
    result = world.result(scan_id)
    assert result is not None and (result.status, result.reason) == ("verified", None)
    for item in world.evidence()["main"].components:
        assert set(item["licenses"]) == {"Apache-2.0", "GPL-2.0-only"}


@pytest.mark.parametrize("same", [True, False])
def test_a_name_nobody_could_read_differs_only_from_another(world: MatchWorld, same: bool) -> None:
    name = "GPL-2.0-only, Some licence of ours"
    declared = [{"license": {"name": name} if same else {"id": "GPL-2.0-only"}}]
    scan_id = _scan(world, edits=_lodash(licenses=declared, match=name))

    assert {spdx_id for spdx_id, _, _ in _licenses(scan_id, LODASH)} == {"GPL-2.0-only"}
    result = world.result(scan_id)
    assert result is not None
    # Nothing is noted when they are the same.
    differs = (result.evidence or {}).get("differs", [])
    assert [item["purl"] for item in differs] == ([] if same else [LODASH])


def test_a_library_lost_to_its_package_url_blocks_and_is_evidence(world: MatchWorld) -> None:
    scan_id = _scan(world, case="same-purl")

    purl = "pkg:github/example/onename@1.0.0"
    assert _licenses(scan_id, purl) == {
        ("MIT", "detected", "scanoss"),
        ("GPL-3.0-only", "detected", "scanoss"),
    }
    assert _forbidden(scan_id) == {"onename"}
    with sync_session_scope() as session:
        sources = {
            spdx_id: raw
            for spdx_id, raw in session.execute(
                select(License.spdx_id, LicenseFinding.raw_data)
                .join(LicenseFinding, LicenseFinding.license_id == License.id)
                .where(LicenseFinding.scan_id == scan_id, LicenseFinding.kind == "detected")
            )
        }
    assert sources == {
        "MIT": {"source": "scanoss"},
        "GPL-3.0-only": {"source": "scanoss", "name": "othername", "version": "1.0.0"},
    }
    # What is stored and what a later scan is judged on are the same licences.
    (item,) = world.evidence()["main"].components
    assert set(item["licenses"]) == set(sources)
    (other,) = item["also"]
    digests = {item["files_sha256"], other.pop("files_sha256")}
    assert len(digests) == 2
    assert other == {"name": "othername", "version": "1.0.0", "licenses": ["GPL-3.0-only"]}


FORK = "pkg:github/example/lodash@4.0.0"


def _origin(world: MatchWorld, ref: str = "main") -> dict[str, str]:
    row = world.evidence()[ref]
    return {
        "scan_id": str(row.scan_id),
        "scan_created_at": row.scan_created_at.isoformat(),
    }


def _carried(world: MatchWorld, scan_id: uuid.UUID) -> list[tuple[str, str]]:
    result = world.result(scan_id)
    assert result is not None and result.status == "verified"
    items = (result.evidence or {}).get("carried", [])
    return [(item["purl"], item["carried"]["why"]) for item in items]


def _matched_before(name: str, licence: str = "GPL-3.0-only") -> SourceMatchOutcome:
    return SourceMatchOutcome(
        status="verified",
        generation=1,
        host="match.example.com",
        components=(
            MatchedComponent(f"pkg:github/example/{name}@4.0.0", name, "4.0.0", (licence,)),
        ),
    )


@pytest.mark.parametrize("ref", ["main", "feature/x"])
def test_declaring_a_package_of_its_name_does_not_clear_a_library(
    world: MatchWorld, ref: str
) -> None:
    """Whichever evidence the scan is judged on: a feature branch's first scan
    has only that of the default branch."""
    world.scan(_matched_before("lodash"), hour=0)
    origin = _origin(world)
    scan_id = _scan(world, hour=1, case="same-name", ref=ref)

    result = world.result(scan_id)
    assert result is not None and (result.status, result.included_count) == ("verified", 0)
    assert result.evidence is not None and result.evidence["left_out"] == [
        {"name": "Lodash", "licenses": ["GPL-3.0-only"]}
    ]
    (carried,) = result.evidence["carried"]
    assert (carried["purl"], carried["licenses"]) == (FORK, ["GPL-3.0-only"])
    assert carried["carried"] == {**origin, "why": "name_declared"}
    assert world.evidence()[ref].components == [carried]


def _declare_onegpl(name: str, licence: str) -> Callable[[dict[str, Any]], None]:
    """The package of ``onegpl``, declared under ``name``."""

    def edit(document: dict[str, Any]) -> None:
        document["components"].append(
            {
                "type": "library",
                "name": name,
                "version": "1.0.0",
                "purl": "pkg:github/example/onegpl@1.0.0",
                "licenses": [{"license": {"id": licence}}],
            }
        )

    return edit


ONEGPL = "pkg:github/example/onegpl@1.0.0"


@pytest.mark.parametrize("ref", ["main", "feature/x"])
def test_declaring_a_library_under_another_name_does_not_clear_it(
    world: MatchWorld, ref: str
) -> None:
    first = _scan(world, hour=0)
    assert "onegpl" in _forbidden(first)
    scan_id = _scan(
        world, hour=1, ref=ref, edits={"sbom.cyclonedx": _declare_onegpl("one-gpl", "MIT")}
    )
    assert _carried(world, scan_id) == [(ONEGPL, "declared_otherwise")]
    result = world.result(scan_id)
    assert result is not None and result.evidence is not None
    assert result.evidence["differs"] == [
        {
            "purl": ONEGPL,
            "declared_purl": ONEGPL,
            "name": "onegpl",
            "licenses": ["GPL-2.0-only"],
        }
    ]
    assert purls(world.evidence()[ref]).count(ONEGPL) == 1
    assert ONEGPL in purls(world.evidence()["main"])


def test_a_library_declared_from_the_start_is_judged_as_declared(world: MatchWorld) -> None:
    edits = {"sbom.cyclonedx": _declare_onegpl("one-gpl", "MIT")}
    for hour in (0, 1):
        scan_id = _scan(world, hour=hour, edits=edits)
        result = world.result(scan_id)
        assert result is not None and result.status == "verified"
        assert result.evidence is not None and [d["name"] for d in result.evidence["differs"]] == [
            "onegpl"
        ]
        assert "onegpl" not in _forbidden(scan_id)
        assert ONEGPL not in purls(world.evidence()["main"])


@pytest.mark.parametrize(
    ("name", "purl"),
    [
        # Another version of the package, or the same name at another address.
        ("anything", "pkg:github/Example/onegpl@0.9"),
        ("OneGPL", "pkg:github/elsewhere/fork@1"),
    ],
)
def test_the_same_library_in_the_evidence_is_known_by_package_url_or_name(
    world: MatchWorld, name: str, purl: str
) -> None:
    outcome = _matched_before(name, "GPL-2.0-only")
    before = replace(outcome.components[0], purl=purl)
    world.scan(replace(outcome, components=(before,)), hour=0)
    edits = {"sbom.cyclonedx": _declare_onegpl("one-gpl", "MIT")}
    assert _carried(world, _scan(world, hour=1, edits=edits)) == [(purl, "declared_otherwise")]


def test_a_declared_package_of_the_same_name_gets_the_licence_it_lacks(
    world: MatchWorld,
) -> None:
    """The engine drops the match for its name, before the SBOM and its own list."""

    def answer(document: dict[str, Any]) -> None:
        for (match,) in document.values():
            match.update(component="lodash", version="4.17.21", purl=["pkg:npm/lodash"])

    scan_id = _scan(
        world, case="same-name", edits={**_lodash(licenses=[]), "vendored.raw": answer}
    )
    assert _licenses(scan_id, LODASH) == {("GPL-3.0-only", "detected", "scanoss")}
    assert _forbidden(scan_id) == {"lodash"}
    result = world.result(scan_id)
    assert result is not None and (result.status, result.evidence) == ("verified", None)
    (item,) = world.evidence()["main"].components
    assert (item["purl"], item["licenses"]) == (LODASH, ["GPL-3.0-only"])


def _licensed(purl: str, *licences: str) -> Callable[[dict[str, Any]], None]:
    def edit(document: dict[str, Any]) -> None:
        for component in document["components"]:
            if component.get("purl") == purl:
                component["licenses"] = [{"license": {"id": name}} for name in licences]

    return edit


@pytest.mark.parametrize("stored", ["MIT OR GPL-2.0-only", "MIT"])
def test_a_choice_between_the_matchs_licences_is_not_all_of_them(
    world: MatchWorld, stored: str
) -> None:
    """The match says both apply; the declaration, that one is enough."""
    mitgpl = "pkg:github/example/mitgpl@1.0.0"
    assert "mitgpl" in _forbidden(_scan(world, hour=0))

    def declare(document: dict[str, Any]) -> None:
        document["components"].append(
            {
                "type": "library",
                "name": "mit-gpl",
                "version": "1.0.0",
                "purl": mitgpl,
                "licenses": [{"expression": stored}],
            }
        )

    scan_id = _scan(world, hour=1, edits={"sbom.cyclonedx": declare})
    assert _carried(world, scan_id) == [(mitgpl, "declared_otherwise")]
    assert _stored(scan_id)[mitgpl][1]["fingerprint_match"]["differs_from_declared"] is True


def test_a_list_of_declared_licences_is_judged_as_it_is_stored(world: MatchWorld) -> None:
    """The same names on both sides. Whatever a list stands for, the library
    blocks or stays evidence."""
    mitgpl = "pkg:github/example/mitgpl@1.0.0"
    _scan(world, hour=0)

    def declare(document: dict[str, Any]) -> None:
        document["components"].append(
            {
                "type": "library",
                "name": "mit-gpl",
                "version": "1.0.0",
                "purl": mitgpl,
                "licenses": [{"license": {"id": n}} for n in ("MIT", "GPL-2.0-only")],
            }
        )

    scan_id = _scan(world, hour=1, edits={"sbom.cyclonedx": declare})
    carried = _carried(world, scan_id) == [(mitgpl, "declared_otherwise")]
    assert carried != ("mitgpl" in _forbidden(scan_id))


@pytest.mark.parametrize(
    ("name", "differs"),
    [
        ("GPL-2.0-only", True),
        ("Custom AND GPL-2.0-only", True),
        ("gpl-2.0-only", True),
        # An organization's policy can forbid these: the second as a license of
        # its own, the third as an unknown one.
        ("Elastic-2.0", False),
        ("Some licence of ours", False),
    ],
)
def test_a_licence_declared_by_a_name_that_is_not_stored_keeps_the_evidence(
    world: MatchWorld, name: str, differs: bool
) -> None:
    """The scan stores the MIT license and not the name, so nothing else blocks."""
    mitgpl = "pkg:github/example/mitgpl@1.0.0"
    licences = [{"license": {"id": "MIT"}}, {"license": {"name": name}}]

    def match(document: dict[str, Any]) -> None:
        for component in document["components"]:
            if component["name"] == "mitgpl":
                component["licenses"] = licences

    def declare(document: dict[str, Any]) -> None:
        match(document)
        document["components"].append(
            {
                "type": "library",
                "name": "mit-gpl",
                "version": "1.0.0",
                "purl": mitgpl,
                "licenses": licences,
            }
        )

    _scan(world, hour=0, edits={"sbom.cyclonedx": match, "vendored.cyclonedx": match})
    scan_id = _scan(
        world, hour=1, edits={"sbom.cyclonedx": declare, "vendored.cyclonedx": match}
    )
    assert {spdx_id for spdx_id, _, _ in _licenses(scan_id, mitgpl)} == {"MIT"}
    assert _carried(world, scan_id) == [(mitgpl, "declared_otherwise")]
    result = world.result(scan_id)
    assert result is not None and result.evidence is not None
    noted = [item["purl"] for item in result.evidence.get("differs", [])]
    assert (mitgpl in noted) is differs


def test_the_declared_licence_is_read_as_the_scan_ends(world: MatchWorld) -> None:
    """A registry can have answered with another one since the SBOM was read."""
    _scan(world, hour=0)
    folder = world.folder / uuid.uuid4().hex
    shutil.copytree(MATCHED, folder)
    _rewrite(folder, "sbom.cyclonedx", _declare_onegpl("one-gpl", "GPL-2.0-only"))
    scan_id = world.start_scan(hour=1)
    apply_bomlens_result(scan_uuid=scan_id, output_dir=folder, judge_source_match=JUDGE)
    with sync_session_scope() as session:
        mit = session.scalars(select(License).where(License.spdx_id == "MIT")).one()
        finding = session.scalars(
            select(LicenseFinding)
            .join(ComponentVersion, ComponentVersion.id == LicenseFinding.component_version_id)
            .where(
                LicenseFinding.scan_id == scan_id, ComponentVersion.purl_with_version == ONEGPL
            )
        ).one()
        finding.license_id = mit.id
        session.commit()
    mark_succeeded(scan_id)
    assert _carried(world, scan_id) == [(ONEGPL, "declared_otherwise")]


def _named_lodash(licence: str, version: str = "4.17.21") -> Callable[[dict[str, Any]], None]:
    def answer(document: dict[str, Any]) -> None:
        for (match,) in document.values():
            match.update(component="lodash", version=version, purl=["pkg:npm/lodash"])
            match["licenses"] = [{"name": licence}]

    return answer


def test_a_licence_looked_up_later_does_not_keep_the_evidence_for_good(
    world: MatchWorld,
) -> None:
    """Without one the match's counted. Then the package has the same one itself."""
    answers = {"vendored.raw": _named_lodash("GPL-3.0-only")}
    first = _scan(
        world, hour=0, case="same-name", edits={**_lodash(licenses=[]), **answers}
    )
    assert _forbidden(first) == {"lodash"}
    assert purls(world.evidence()["main"]) == [LODASH]
    edits = {"sbom.cyclonedx": _licensed(LODASH, "GPL-3.0-only"), **answers}
    scan_id = _scan(world, hour=1, case="same-name", edits=edits)
    assert _carried(world, scan_id) == []
    assert purls(world.evidence()["main"]) == []
    assert _forbidden(scan_id) == {"lodash"}

    # With another licence it is what it was.
    _scan(world, hour=2, case="same-name", edits={**_lodash(licenses=[]), **answers})
    scan_id = _scan(world, hour=3, case="same-name", edits=answers)
    assert _carried(world, scan_id) == [(LODASH, "declared_otherwise")]


def test_a_package_left_out_for_its_own_name_is_not_excluded(world: MatchWorld) -> None:
    edits = {**_lodash(scope="excluded"), "vendored.raw": _named_lodash("MIT")}
    scan_id = _scan(world, case="same-name", edits=edits)
    with sync_session_scope() as session:
        rows = session.scalars(
            select(ScanComponent.dependency_scope).where(ScanComponent.scan_id == scan_id)
        ).all()
    assert rows == [None]
    assert _stored(scan_id)[LODASH][1]["fingerprint_match"]["differs_from_declared"] is False


def test_a_match_without_a_licence_differs_from_nothing(world: MatchWorld) -> None:
    def bare(document: dict[str, Any]) -> None:
        for (match,) in document.values():
            match.update(component="lodash", version="4.17.21", purl=["pkg:npm/lodash"])
            match["licenses"] = []

    scan_id = _scan(world, case="same-name", edits={"vendored.raw": bare})
    result = world.result(scan_id)
    assert result is not None and (result.status, result.evidence) == ("verified", None)
    assert _stored(scan_id)[LODASH][1]["fingerprint_match"]["differs_from_declared"] is False


def test_what_is_found_beside_a_hidden_library_becomes_evidence(world: MatchWorld) -> None:
    """Only the hidden one stays from before: a new one must count when the service
    is away, and one that is gone must not."""
    outcome = _matched_before("lodash")
    gone = _matched_before("gplthing").components
    world.scan(replace(outcome, components=(*outcome.components, *gone)), hour=0)
    origin = _origin(world)

    # "matched" finds openssl and others. Lodash is declared there.
    def fork(document: dict[str, Any]) -> None:
        for name in ("a", "b"):
            document[f"src/fork/{name}.c"] = [
                {"id": "file", "component": "lodash", "purl": ["pkg:github/x/lodash"]}
            ]

    scan_id = _scan(world, hour=1, edits={"vendored.raw": fork})
    assert _carried(world, scan_id) == [(FORK, "name_declared")]
    found = set(purls(world.evidence()["main"]))
    assert {FORK, OPENSSL, ONEGPL} <= found and "gplthing" not in str(found)

    # Away: judged on both. Then hidden again: it keeps where it came from.
    away = world.scan(
        SourceMatchOutcome(
            status="unverified",
            reason="service_unavailable",
            generation=1,
            host="match.example.com",
        ),
        hour=2,
    )
    assert set(world.judged_on(away) or []) == found
    _scan(world, hour=3, edits={"vendored.raw": fork})
    (item,) = (c for c in world.evidence()["main"].components if c["purl"] == FORK)
    assert item["carried"] == {**origin, "why": "name_declared"}

    # The copy is gone: so is the item, and nothing else.
    _scan(world, hour=4)
    assert set(purls(world.evidence()["main"])) == found - {FORK}


@pytest.mark.parametrize("licences", [[], ["MIT"]])
@pytest.mark.parametrize("declared", [["MIT"], []])
def test_an_answer_with_fewer_licences_does_not_end_what_is_carried_on(
    world: MatchWorld, licences: list[str], declared: list[str]
) -> None:
    """Carried on, then an answer without the licence that blocks, also while the
    declared one is not known, and then the whole answer again."""

    def answer(*names: str) -> Callable[[dict[str, Any]], None]:
        def edit(document: dict[str, Any]) -> None:
            for (match,) in document.values():
                match.update(component="lodash", version="4.17.21", purl=["pkg:npm/lodash"])
                match["licenses"] = [{"name": name} for name in names]

        return edit

    def scan(hour: int, stored: list[str], *names: str) -> uuid.UUID:
        edits = {"sbom.cyclonedx": _licensed(LODASH, *stored), "vendored.raw": answer(*names)}
        return _scan(world, hour=hour, case="same-name", edits=edits)

    first = scan(0, [], "MIT", "GPL-3.0-only")
    assert _forbidden(first) == {"lodash"}
    kept = [(LODASH, "declared_otherwise")]
    assert _carried(world, scan(1, ["MIT"], "MIT", "GPL-3.0-only")) == kept
    assert _carried(world, scan(2, declared, *licences)) == kept
    assert _carried(world, scan(3, ["MIT"], "MIT", "GPL-3.0-only")) == kept
    (item,) = (
        c for c in world.evidence()["main"].components if "GPL-3.0-only" in c["licenses"]
    )
    assert item["carried"]["scan_id"] == str(first)
    # Declared with all of them, it blocks by itself.
    both = _lodash(licenses=[{"expression": "MIT AND GPL-3.0-only"}])
    last = _scan(world, hour=4, case="same-name", edits={**both, "vendored.raw": answer(*licences)})
    assert _carried(world, last) == []


def test_licences_that_count_replace_the_evidence(world: MatchWorld) -> None:
    """Nothing was carried on: the service's newest answer is what counts."""
    for hour, licence in enumerate(("GPL-3.0-only", "MIT")):
        edits = {**_lodash(licenses=[]), "vendored.raw": _named_lodash(licence)}
        scan_id = _scan(world, hour=hour, case="same-name", edits=edits)
    assert _carried(world, scan_id) == []
    (item,) = world.evidence()["main"].components
    assert item["licenses"] == ["MIT"]


def test_a_carried_item_that_is_declared_gets_no_cves_of_the_package(world: MatchWorld) -> None:
    edits = {**_lodash(licenses=[]), "vendored.raw": _named_lodash("GPL-3.0-only")}
    _scan(world, hour=0, case="same-name", edits=edits)
    edits = {"vendored.raw": _named_lodash("GPL-3.0-only")}
    scan_id = _scan(world, hour=1, case="same-name", edits=edits)
    assert _carried(world, scan_id) == [(LODASH, "declared_otherwise")]
    world.critical_cve(scan_id, LODASH)
    with sync_session_scope() as session:
        refresh_critical_cves(session, scan_id)
        session.commit()
    (item,) = world.evidence()["main"].components
    assert (item["declared"], item["critical_cves"]) == (True, [])


def test_a_carried_item_keeps_its_cves_and_gets_those_found_later(world: MatchWorld) -> None:
    first = world.start_scan(hour=0)
    world.save(first, _matched_before("lodash"))
    with sync_session_scope() as session:
        component = session.scalars(
            select(ComponentVersion).where(ComponentVersion.purl_with_version == FORK)
        ).one_or_none()
        if component is None:
            parent = Component(purl="pkg:github/example/lodash", name="lodash")
            parent.package_type = "github"
            session.add(parent)
            session.flush()
            session.add(
                ComponentVersion(component_id=parent.id, version="4.0.0", purl_with_version=FORK)
            )
        session.commit()
    before = world.critical_cve(first, FORK)
    mark_succeeded(first)
    scan_id = _scan(world, hour=1, case="same-name")
    (item,) = world.evidence()["main"].components
    assert item["critical_cves"] == [before]

    later = world.critical_cve(scan_id, FORK)
    with sync_session_scope() as session:
        refresh_critical_cves(session, scan_id)
        session.commit()
    (item,) = world.evidence()["main"].components
    assert item["critical_cves"] == sorted([before, later])


def test_carried_items_count_towards_the_limits(
    world: MatchWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    world.scan(_matched_before("lodash"), hour=0)

    def fork(document: dict[str, Any]) -> None:
        for name in ("a", "b"):
            document[f"src/fork/{name}.c"] = [{"id": "file", "component": "lodash"}]

    # The scan's own seven fit, and the one from before does not.
    monkeypatch.setattr(source_match, "MAX_EVIDENCE_COMPONENTS", 7)
    scan_id = _scan(world, hour=1, edits={"vendored.raw": fork})
    result = world.result(scan_id)
    assert result is not None
    assert (result.status, result.reason) == ("unverified", "evidence_too_large")
    assert world.judged_on(scan_id) == purls(world.evidence()["main"]) == [FORK]


def test_a_carried_item_outlives_the_scan_it_came_from(world: MatchWorld) -> None:
    first = world.scan(_matched_before("lodash"), "feature", hour=0)
    second = _scan(world, ref="feature", hour=1, case="same-name")

    def sweep_without(scan_id: uuid.UUID) -> None:
        with sync_session_scope() as session:
            session.execute(delete(Scan).where(Scan.id == scan_id))
            session.commit()
        source_match_retention.sweep(datetime.now(UTC))

    sweep_without(first)
    (item,) = world.evidence()["feature"].components
    assert (item["purl"], item["carried"]["scan_id"]) == (FORK, str(first))
    sweep_without(second)
    assert "feature" not in world.evidence()


def test_both_rows_of_a_scan_without_a_ref_get_the_carried_item(world: MatchWorld) -> None:
    world.scan(_matched_before("lodash"), None, hour=0)
    folder = world.folder / uuid.uuid4().hex
    shutil.copytree(MATCH / "same-name", folder)
    scan_id = world.start_scan(None, hour=1)
    with sync_session_scope() as session:
        session.get_one(Scan, scan_id).fetched_branch = "main"
        session.commit()
    apply_bomlens_result(scan_uuid=scan_id, output_dir=folder, judge_source_match=JUDGE)
    mark_succeeded(scan_id)
    assert {key: purls(row) for key, row in world.evidence().items()} == {
        "main": [FORK],
        None: [FORK],
    }


def test_a_library_taken_out_for_no_known_reason_keeps_the_evidence(world: MatchWorld) -> None:
    def gone(document: dict[str, Any]) -> None:
        document["components"] = [c for c in document["components"] if c["name"] != "openssl"]

    edits = {"sbom.cyclonedx": gone, "vendored.cyclonedx": gone}
    first = _scan(world, hour=0, edits=edits)
    result = world.result(first)
    # Nothing declared has its name, so it is not said to be left out for that.
    assert result is not None and (result.status, result.evidence) == ("unverified", None)
    _scan(world, hour=1)
    scan_id = _scan(world, hour=2, edits=edits)
    assert OPENSSL in (world.judged_on(scan_id) or [])


def test_a_library_that_shared_its_package_url_is_not_cleared_either(world: MatchWorld) -> None:
    outcome = _matched_before("other")
    also = (SameAddress("LODASH", None, ("GPL-3.0-only",)),)
    component = replace(outcome.components[0], also=also)
    world.scan(replace(outcome, components=(component,)), hour=0)
    scan_id = _scan(world, hour=1, case="same-name")
    assert _carried(world, scan_id) == [(component.purl, "name_declared")]


def _no_copy(document: dict[str, Any]) -> None:
    document.clear()
    document["src/a.c"] = [{"id": "none"}]


def test_removing_the_copy_clears_the_evidence(world: MatchWorld) -> None:
    world.scan(_matched_before("lodash"), hour=0)
    # No answer names it any more: the files are gone, the declared package stays.
    scan_id = _scan(
        world,
        hour=1,
        case="same-name",
        edits={"vendored.raw": _no_copy},
    )
    result = world.result(scan_id)
    assert result is not None and (result.status, result.evidence) == ("verified", None)
    assert purls(world.evidence()["main"]) == []


def test_a_left_out_library_that_was_no_evidence_is_only_named(world: MatchWorld) -> None:
    world.scan(_matched_before("unrelated"), hour=0)
    scan_id = _scan(world, hour=1, case="same-name")

    result = world.result(scan_id)
    assert result is not None and (result.status, result.included_count) == ("verified", 0)
    assert result.evidence == {"left_out": [{"name": "Lodash", "licenses": ["GPL-3.0-only"]}]}
    assert set(_stored(scan_id)) == {LODASH}
    assert purls(world.evidence()["main"]) == []


def test_the_answers_are_not_kept(world: MatchWorld) -> None:
    scan_id = _scan(world, case="same-name")
    with sync_session_scope() as session:
        paths = session.scalars(
            select(ScanArtifact.storage_path).where(ScanArtifact.scan_id == scan_id)
        ).all()
    assert paths and not [p for p in paths if "raw" in Path(p).name]


def test_a_changed_licence_of_a_match_is_asked_about_again(world: MatchWorld) -> None:
    """In the order of the pipeline: the components first, then the approvals."""

    def scan(hour: int, licence: str) -> list[tuple[str, list[str] | None]]:
        def edit(document: dict[str, Any]) -> None:
            for component in document["components"]:
                if component["name"] == "openssl":
                    component["licenses"] = [{"license": {"id": licence}}]

        edits = {"sbom.cyclonedx": edit, "vendored.cyclonedx": edit}
        scan_id = _scan(world, hour=hour, edits=edits)
        _auto_create_conditional_approvals(scan_uuid=scan_id, project_id=world.project_id)
        mine = ComponentApproval.project_id == world.project_id
        with sync_session_scope() as session:
            rows = session.scalars(
                select(ComponentApproval)
                .join(Component, Component.id == ComponentApproval.component_id)
                .where(mine, Component.name == "openssl")
                .order_by(ComponentApproval.created_at)
            )
            found = [(str(row.status), row.decided_license_ids) for row in rows]
            session.execute(
                update(ComponentApproval)
                .where(mine, ComponentApproval.status == "pending")
                .values(
                    status="approved", decided_license_ids=[licence], decided_at=datetime.now(UTC)
                )
            )
            session.commit()
        return found

    assert scan(0, "MPL-2.0") == [("pending", None)]
    assert scan(1, "MPL-2.0") == [("approved", ["MPL-2.0"])]
    assert scan(2, "EPL-2.0") == [("approved", ["MPL-2.0"]), ("pending", None)]


def test_the_gate_blocks_on_any_licence_of_a_match(world: MatchWorld) -> None:
    scan_id = _scan(world)

    gate = _ask(lambda s: evaluate_gate(s, world.project_id, scan_id=scan_id))
    assert (gate.gate, gate.forbidden_license_count) == ("fail", 4)
    assert _forbidden(scan_id) == {"onegpl", "mitgpl", "twogpl", "sixlic"}


def test_an_exception_for_one_licence_covers_that_licence_only(world: MatchWorld) -> None:
    scan_id = _scan(world)

    def waive(name: str, licence: str = "GPL-2.0-only") -> dict[str, Any]:
        return {
            "spdx_id": licence,
            "component_purl": f"pkg:github/example/{name}@1.0.0",
        }

    assert _forbidden(scan_id, {"spdx_id": "GPL-2.0-only"}) == {"twogpl"}
    assert _forbidden(scan_id, waive("mitgpl")) == {"onegpl", "twogpl", "sixlic"}
    assert _forbidden(scan_id, waive("twogpl"), waive("sixlic")) == {"onegpl", "mitgpl", "twogpl"}
    assert _forbidden(scan_id, waive("twogpl"), waive("twogpl", "GPL-3.0-only")) == {
        "onegpl",
        "mitgpl",
        "sixlic",
    }


def test_a_matched_component_gets_the_catalog_verdicts(
    world: MatchWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    index = malicious_catalog.load_index()
    assert index is not None
    listed = replace(index, packages={**index.packages, "pkg:github/example/named": "MAL-1"})
    monkeypatch.setattr(malicious_catalog, "load_index", lambda: listed)
    _scan(world)

    with sync_session_scope() as session:
        states = dict(
            session.execute(
                select(ComponentVersion.purl_with_version, ComponentVersion.malicious_state).where(
                    ComponentVersion.purl_with_version.in_([OPENSSL, "pkg:github/example/named"])
                )
            )
            .tuples()
            .all()
        )
    assert states == {OPENSSL: "clear", "pkg:github/example/named": "flagged"}


@pytest.mark.parametrize("broken_one", [eol_catalog, malicious_catalog])
def test_a_catalog_that_cannot_answer_does_not_fail_the_scan_or_stop_the_other(
    world: MatchWorld, monkeypatch: pytest.MonkeyPatch, broken_one: Any
) -> None:
    def broken(*_: Any) -> None:
        raise RuntimeError("no catalog")

    asked: list[str] = []
    for catalog in (eol_catalog, malicious_catalog):
        monkeypatch.setattr(
            catalog,
            "stamp_component_version",
            broken
            if catalog is broken_one
            else lambda row, *_: asked.append(row.purl_with_version),
        )
    assert OPENSSL in _stored(_scan(world))
    assert OPENSSL in asked


@pytest.mark.parametrize("catalog", [eol_catalog, malicious_catalog])
def test_the_time_limit_of_the_task_is_not_taken_for_a_catalog_that_cannot_answer(
    world: MatchWorld, monkeypatch: pytest.MonkeyPatch, catalog: Any
) -> None:
    def out_of_time(*_: Any) -> None:
        raise SoftTimeLimitExceeded

    monkeypatch.setattr(catalog, "stamp_component_version", out_of_time)
    with pytest.raises(SoftTimeLimitExceeded):
        _scan(world)


@pytest.mark.parametrize("role", ["sbom.cyclonedx", "vulnerabilities.trivy"])
def test_a_scan_whose_sbom_or_report_is_marked_sensitive_fails(
    world: MatchWorld, role: str
) -> None:
    folder = world.folder / uuid.uuid4().hex
    shutil.copytree(MATCHED, folder)
    _mark_sensitive(folder, role)
    with pytest.raises(BomLensContractError, match="marked sensitive"):
        apply_bomlens_result(scan_uuid=world.start_scan(hour=0), output_dir=folder)


def test_a_licence_report_marked_sensitive_is_left_out_and_the_scan_goes_on(
    world: MatchWorld,
) -> None:
    folder = world.folder / uuid.uuid4().hex
    shutil.copytree(MATCHED.parents[1] / "bomlens" / "source-deep-license", folder)
    _mark_sensitive(folder, "license-scan.scancode")
    scan_id = world.start_scan(hour=0)
    applied = apply_bomlens_result(scan_uuid=scan_id, output_dir=folder)

    with sync_session_scope() as session:
        kinds = set(
            session.scalars(select(ScanArtifact.kind).where(ScanArtifact.scan_id == scan_id))
        )
    assert kinds == {"sbom_cyclonedx", "trivy_sbom_report"}
    assert applied.detections_persisted > 0


def test_the_evidence_is_what_is_stored(world: MatchWorld) -> None:
    """Both from the one reading of the SBOM, whatever is in the file by then."""
    seen: list[Any] = []

    def look(result: Any, folder: Path, libraries: Any) -> Any:
        (folder / "demo_1.0.0_bom.json").write_text("{}")
        seen.append(JUDGE(result, folder, libraries))
        return seen[0]

    folder = world.folder / uuid.uuid4().hex
    shutil.copytree(MATCHED, folder)
    scan_id = world.start_scan(hour=0)
    apply_bomlens_result(scan_uuid=scan_id, output_dir=folder, judge_source_match=look)
    assert {c.purl for c in seen[0].components} == set(_stored(scan_id)) - {LODASH}


def test_two_versions_of_a_library_are_two_rows(world: MatchWorld) -> None:
    def newer(sbom: dict[str, Any]) -> None:
        (component,) = (c for c in sbom["components"] if c["name"] == "openssl")
        component["version"] = "3.0.0"

    first = _scan(world)
    second = _scan(world, hour=1, edits={"sbom.cyclonedx": newer})

    assert OPENSSL in _stored(first)
    after = _stored(second)
    assert after["pkg:github/openssl/openssl@3.0.0"][0] == "3.0.0"
    assert OPENSSL not in after


def test_a_scan_finds_only_its_own_matched_components(world: MatchWorld) -> None:
    def gone(sbom: dict[str, Any]) -> None:
        sbom["components"] = [c for c in sbom["components"] if c["name"] != "openssl"]

    first, second = _scan(world), _scan(world, hour=1, edits={"sbom.cyclonedx": gone})
    with sync_session_scope() as session:
        found = [_load_matched_component_index(session, scan_uuid=s) for s in (first, second)]
    assert "pkg:github/openssl/openssl" in found[0]
    assert set(found[0]) - set(found[1]) == {"pkg:github/openssl/openssl"}


def test_cves_reported_without_the_version_reach_the_component_and_the_evidence(
    world: MatchWorld,
) -> None:
    """Trivy names a component as the SBOM does, and a match has no version there.

    Trivy itself reports nothing for these package URLs today, so the entries
    are the capture's own lodash ones under openssl's name.
    """
    cves = [f"CVE-2099-{uuid.uuid4().int % 10**9}" for _ in range(2)]

    def report(document: dict[str, Any]) -> None:
        (block,) = document["Results"]
        entry = block["Vulnerabilities"][0]
        extra = []
        for cve in cves:
            found = copy.deepcopy(entry)
            found.update(
                VulnerabilityID=cve,
                PkgName="openssl",
                InstalledVersion="",
                PkgIdentifier={"PURL": "pkg:github/openssl/openssl"},
                Severity="CRITICAL",
                VendorIDs=[],
            )
            extra.append(found)
        document["Results"].append(
            {"Target": "x", "Class": "lang-pkgs", "Type": "github", "Vulnerabilities": extra}
        )

    scan_id = _scan(world, edits={"vulnerabilities.trivy": report})

    with sync_session_scope() as session:
        found = session.execute(
            select(Vulnerability.external_id, ComponentVersion.purl_with_version)
            .join(VulnerabilityFinding, VulnerabilityFinding.vulnerability_id == Vulnerability.id)
            .join(
                ComponentVersion, ComponentVersion.id == VulnerabilityFinding.component_version_id
            )
            .where(VulnerabilityFinding.scan_id == scan_id)
        ).all()
    assert sorted(cve for cve, purl in found if purl == OPENSSL) == sorted(cves)
    # The declared component keeps its own.
    assert len([cve for cve, purl in found if purl == LODASH]) == 2
    critical = {c["purl"]: c["critical_cves"] for c in world.evidence()["main"].components}
    assert critical[OPENSSL] == sorted(cves)


def test_no_artifact_quotes_the_scanned_sources(world: MatchWorld) -> None:
    scan_id = _scan(world)

    with sync_session_scope() as session:
        kinds = {
            str(row.kind)
            for row in session.scalars(select(ScanArtifact).where(ScanArtifact.scan_id == scan_id))
        }
    assert kinds == {"sbom_cyclonedx", "trivy_sbom_report"}


def test_a_scan_nobody_asked_to_match_records_no_result(world: MatchWorld) -> None:
    scan_id = _scan(world, matching=False)
    assert world.result(scan_id) is None
    assert OPENSSL in _stored(scan_id)
