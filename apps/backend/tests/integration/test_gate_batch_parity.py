# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""``evaluate_gates`` judges a portfolio as ``evaluate_gate`` judged each
project before the two shared their code.

``fixtures/gate/verdicts_by_setting.json`` holds what that earlier code
answered, and how many statements it took, for every kind of scan below under
every kind of policy and setting. The one-project call and the many-project
call have to give every field of it. Everything is written in one transaction
that is rolled back.

A change of the gate's rules changes the record on purpose: run this file
with ``REGEN_GATE_VERDICTS=1`` and review the difference.
"""

from __future__ import annotations

import dataclasses
import itertools
import json
import os
import random
import uuid
from collections.abc import AsyncIterator, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncSession, create_async_engine

from core.config import database_url
from models import (
    ComponentDependencyEdge,
    ComponentVersion,
    GatePolicy,
    KevSyncState,
    License,
    LicenseFinding,
    LicensePolicy,
    Project,
    Scan,
    ScanComponent,
    Team,
    Vulnerability,
    VulnerabilityFinding,
)
from services import scan_outcome
from services.dependency_scope import EXEMPT_PURL_PREFIX, SCOPE_RULE_KEY, scope_mark
from services.policy_gate import GateResult, evaluate_gate, evaluate_gates
from services.sca_verdict_seed import link_seeded_scan, set_seeded_verdict
from tests._db_required import migrate_to_head
from tests._helpers import (
    make_organization,
    make_project,
    make_scan,
    make_team,
    unique_suffix,
)
from tests.integration._sca_verdict_world import StatementCounter

pytestmark = pytest.mark.integration

GOLDEN = Path(__file__).resolve().parents[1] / "fixtures" / "gate" / "verdicts_by_setting.json"
REGEN = os.environ.get("REGEN_GATE_VERDICTS") == "1"

#: Fields that say which project and scan, not what the verdict is.
IDENTITY = ("project_id", "scan_id", "evaluated_at")

#: Every setting the gate reads, with the values that change what it does.
SETTINGS: dict[str, tuple[str, ...]] = {
    "GATE_EPSS_THRESHOLD": ("0.5", "0.123464"),
    "GATE_EPSS_ON_MISSING_DATA": ("block",),
    "GATE_REACHABLE_CRITICAL_ONLY": ("true",),
    "GATE_MALICIOUS_ENABLED": ("false",),
    "GATE_KEV_ENABLED": ("true",),
    "GATE_KEV_ON_MISSING_DATA": ("block",),
    "GATE_EOL_ENABLED": ("true",),
    "GATE_EOL_ON_MISSING_DATA": ("block",),
    "GATE_INCOMPLETE_SCAN_ENABLED": ("true",),
    "GATE_INCOMPLETE_SCAN_ON_UNKNOWN": ("block",),
    "DEPENDENCY_SCOPE_EXCLUDED_ENABLED": ("true",),
}


def _environments() -> dict[str, dict[str, str]]:
    """None set, each value alone, all of them, and a fixed random sample of
    the combinations between."""
    chosen: dict[str, dict[str, str]] = {"defaults": {}}
    for name, values in SETTINGS.items():
        for value in values:
            chosen[f"{name}={value}"] = {name: value}
    chosen["all"] = {name: values[0] for name, values in SETTINGS.items()}
    draw = random.Random(20261228)  # noqa: S311 - picks test cases
    for n in range(6):
        chosen[f"sample-{n}"] = {
            name: draw.choice(values) for name, values in SETTINGS.items() if draw.random() < 0.6
        }
    return chosen


ENVIRONMENTS = _environments()


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LICENSE_FETCH_ENABLED", "false")
    for name in SETTINGS:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    """A session whose commits are savepoints of a transaction undone at the
    end, so the KEV sync row of the database is not touched either."""
    engine = create_async_engine(database_url(), future=True)
    async with engine.connect() as connection:
        outer = await connection.begin()
        async with AsyncSession(
            bind=connection, expire_on_commit=False, join_transaction_mode="create_savepoint"
        ) as s:
            yield s
        await outer.rollback()
    await engine.dispose()


@dataclasses.dataclass
class Catalog:
    """The rows the scans share, so that one scan's components, findings and
    licenses are another's too."""

    versions: dict[str, ComponentVersion]
    vulnerabilities: dict[str, Vulnerability]
    licenses: dict[str, License]
    flagged_base: str


async def _catalog(s: AsyncSession) -> Catalog:
    from models import Component

    tag = unique_suffix()
    now = datetime.now(tz=UTC)
    names: dict[str, dict[str, Any]] = {
        "plain": {},
        "flagged": {"malicious_state": "flagged", "malicious_source": "test"},
        "flagged-two": {"malicious_state": "flagged", "malicious_source": "test"},
        "clear": {"malicious_state": "clear"},
        "eol": {"eol_state": "eol", "eol_evaluated_at": now},
        "supported": {"eol_state": "supported", "eol_evaluated_at": now},
        "no-entry": {"eol_state": "unknown", "eol_evaluated_at": now},
        "go": {},
        "go-two": {},
    }
    versions: dict[str, ComponentVersion] = {}
    for name, values in names.items():
        prefix = EXEMPT_PURL_PREFIX if name.startswith("go") else "pkg:npm/"
        purl = f"{prefix}{name}-{tag}"
        component = Component(purl=purl, package_type="npm", name=f"{name}-{tag}")
        s.add(component)
        await s.flush()
        versions[name] = ComponentVersion(
            component_id=component.id, version="1.0.0", purl_with_version=f"{purl}@1.0.0", **values
        )
    vulnerabilities = {
        name: Vulnerability(external_id=f"CVE-{name}-{tag}", source="NVD", summary="x", **values)
        for name, values in {
            "critical": {"severity": "critical", "epss_score": 0.9},
            "critical-two": {"severity": "critical", "epss_score": None},
            "critical-three": {"severity": "critical", "epss_score": 0.5, "kev": True},
            "high": {"severity": "high", "epss_score": 0.7},
            # 0.123464 in the five places a score is stored with. The gate rounds
            # its threshold the same way, so this one counts; against the
            # threshold as written it would not.
            "edge": {"severity": "medium", "epss_score": 0.12346},
            "low": {"severity": "low", "epss_score": 0.01},
            "kev": {"severity": "medium", "epss_score": None, "kev": True},
            "unscored": {"severity": "high", "epss_score": None},
        }.items()
    }
    licenses = {
        name: License(spdx_id=f"{name}-{tag}", name=name, category=category)
        for name, category in (
            ("forbidden", "forbidden"),
            ("forbidden-two", "forbidden"),
            ("allowed", "allowed"),
            ("custom", "unknown"),
        )
    }
    s.add_all([*versions.values(), *vulnerabilities.values(), *licenses.values()])
    await s.commit()
    return Catalog(versions, vulnerabilities, licenses, f"pkg:npm/flagged-{tag}")


FINISHED: dict[str, Any] = {scan_outcome.STAGE_TIMINGS_KEY: {}}

#: Scan name -> (kind, metadata, components, findings as (vulnerability,
#: component, reachable, status), licenses as (license, component), edges).
SCANS: dict[str, dict[str, Any]] = {
    "empty": {},
    "criticals": {
        "metadata": FINISHED,
        "components": ("plain", "clear"),
        "findings": (
            ("critical", "plain", True, None),
            ("critical-two", "plain", False, None),
            ("critical-three", "plain", None, None),
            ("high", "clear", None, None),
            ("edge", "clear", None, None),
            ("low", "clear", True, None),
        ),
        "edges": True,
    },
    "unanalysed": {
        "metadata": FINISHED,
        "components": ("plain",),
        "findings": (
            ("critical-two", "plain", None, None),
            ("unscored", "plain", None, None),
        ),
    },
    "unreachable": {
        "components": ("plain",),
        "findings": (("critical", "plain", False, None),),
    },
    "triaged": {
        "components": ("plain",),
        "findings": (
            ("critical", "plain", None, "not_affected"),
            ("critical-two", "plain", None, "suppressed"),
            ("kev", "plain", None, "false_positive"),
        ),
    },
    "kev": {
        "metadata": FINISHED,
        "components": ("plain", "eol"),
        "findings": (("kev", "plain", None, None),),
    },
    "licenses": {
        "metadata": {**FINISHED, scan_outcome.METADATA_KEY: scan_outcome.COMPONENTS_FOUND},
        "components": ("plain", "clear"),
        "licenses": (
            ("forbidden", "plain"),
            ("forbidden-two", "plain"),
            ("allowed", "clear"),
            ("custom", "clear"),
        ),
    },
    "malicious": {
        "components": ("flagged", "flagged-two", "clear"),
        "metadata": {
            **FINISHED,
            scan_outcome.STAGE_OUTCOMES_KEY: {"prep": {"reason": "failed"}},
        },
    },
    "assessed": {"kind": "sbom", "components": ("clear",)},
    "lifecycle": {"components": ("eol", "supported", "no-entry"), "edges": True},
    "left-out": {
        "metadata": FINISHED,
        "mark": True,
        "components": ("go!", "go-two!", "plain"),
        "findings": (
            ("critical", "go", False, None),
            ("high", "go-two", None, None),
            ("kev", "go-two", None, None),
            ("critical-three", "plain", True, None),
        ),
        "licenses": (("forbidden", "go"), ("allowed", "go-two")),
    },
    # The same modules, required here: nothing may be left out of this one.
    "required": {
        "mark": True,
        "components": ("go", "go-two!", "clear"),
        "findings": (("critical", "go", None, None),),
        "licenses": (("forbidden", "go"), ("allowed", "go-two")),
    },
}


async def _scan(s: AsyncSession, project: Project, shape: Mapping[str, Any], c: Catalog) -> Scan:
    scan = await make_scan(
        s,
        project=project,
        status="succeeded",
        kind=shape.get("kind", "source"),
        scan_metadata=dict(shape.get("metadata", {})),
    )
    if shape.get("mark"):
        scan.scan_metadata = {**scan.scan_metadata, SCOPE_RULE_KEY: scope_mark(scan.id)}
    members = shape.get("components", ())
    for name in members:
        s.add(
            ScanComponent(
                scan_id=scan.id,
                component_version_id=c.versions[name.rstrip("!")].id,
                direct=True,
                raw_data={},
                dependency_scope="excluded" if name.endswith("!") else None,
            )
        )
    if shape.get("edges"):
        s.add(
            ComponentDependencyEdge(
                scan_id=scan.id,
                parent_component_version_id=c.versions[members[0]].id,
                child_component_version_id=c.versions[members[1]].id,
            )
        )
    findings: list[tuple[VulnerabilityFinding, str | None]] = []
    for vulnerability, component, reachable, status in shape.get("findings", ()):
        finding = VulnerabilityFinding(
            scan_id=scan.id,
            component_version_id=c.versions[component].id,
            vulnerability_id=c.vulnerabilities[vulnerability].id,
            reachable=reachable,
        )
        s.add(finding)
        findings.append((finding, status))
    for name, component in shape.get("licenses", ()):
        s.add(
            LicenseFinding(
                scan_id=scan.id,
                component_version_id=c.versions[component].id,
                license_id=c.licenses[name].id,
                kind="concluded",
                source_path=f"{name}.txt",
            )
        )
    await s.commit()
    triaged = [(finding.id, status) for finding, status in findings if status]
    if triaged:

        def judge(sync: Any) -> None:
            link_seeded_scan(sync, scan.id)
            for finding_id, status in triaged:
                set_seeded_verdict(sync, finding_id, status=status)

        await s.run_sync(judge)
        await s.commit()
    return scan


async def _teams(s: AsyncSession, c: Catalog) -> dict[str, Team]:
    """Two organizations: one with nothing set but what a team sets for
    itself, one with defaults a team inherits, overrides or nests under."""
    bare = await make_organization(s)
    ruled = await make_organization(s)
    teams = {
        "none": await make_team(s, organization=bare),
        "epss": await make_team(s, organization=bare),
        "disabled": await make_team(s, organization=bare),
        "org": await make_team(s, organization=ruled),
        "own": await make_team(s, organization=ruled),
    }
    teams["nested"] = await make_team(s, organization=ruled, parent=teams["own"])
    later = (datetime.now(tz=UTC) + timedelta(days=5)).isoformat()
    past = (datetime.now(tz=UTC) - timedelta(days=5)).isoformat()

    def licenses(team: Team | None, organization_id: uuid.UUID, **values: Any) -> LicensePolicy:
        return LicensePolicy(
            organization_id=organization_id,
            team_id=team.id if team else None,
            name=f"policy {unique_suffix()}",
            **values,
        )

    s.add_all(
        [
            GatePolicy(organization_id=bare.id, group_id=teams["epss"].id, epss_threshold=0.95),
            GatePolicy(
                organization_id=ruled.id,
                group_id=None,
                epss_threshold=0.6,
                reachable_critical_only=True,
            ),
            GatePolicy(
                organization_id=ruled.id,
                group_id=teams["own"].id,
                epss_threshold=0.01,
                malicious_blocks=False,
            ),
            GatePolicy(
                organization_id=ruled.id, group_id=teams["nested"].id, malicious_blocks=True
            ),
            licenses(
                teams["epss"],
                bare.id,
                enabled=True,
                category_overrides={
                    c.licenses["allowed"].spdx_id: "forbidden",
                    c.licenses["forbidden"].spdx_id: "allowed",
                },
                malicious_exceptions=[
                    {"component_purl": c.flagged_base, "reason": "x", "expires_at": later}
                ],
            ),
            licenses(
                teams["disabled"],
                bare.id,
                enabled=False,
                category_overrides={c.licenses["allowed"].spdx_id: "forbidden"},
            ),
            licenses(
                None,
                ruled.id,
                enabled=True,
                unknown_license_category="forbidden",
                malicious_exceptions=[
                    {"component_purl": c.flagged_base, "reason": "x", "expires_at": past}
                ],
            ),
        ]
    )
    await s.commit()
    return teams


@dataclasses.dataclass
class Portfolio:
    #: (team, scan shape) -> project; ``no-scan`` has none.
    projects: dict[tuple[str, str], uuid.UUID]
    scans: dict[uuid.UUID, uuid.UUID | None]

    def name(self, project_id: uuid.UUID) -> str:
        return next("/".join(key) for key, pid in self.projects.items() if pid == project_id)


@pytest.fixture
async def portfolio(session: AsyncSession) -> Portfolio:
    catalog = await _catalog(session)
    built = Portfolio({}, {})
    for team_name, team in (await _teams(session, catalog)).items():
        for shape in ("no-scan", *SCANS):
            project = await make_project(session, team=team)
            scan = (
                None
                if shape == "no-scan"
                else await _scan(session, project, SCANS[shape], catalog)
            )
            built.projects[team_name, shape] = project.id
            built.scans[project.id] = scan.id if scan else None
    return built


def _verdict(result: GateResult) -> dict[str, Any]:
    """The result without what differs between two runs of this file, and
    without the source match, which no scan here has
    (``test_source_match_gate_api`` holds it)."""
    assert (result.source_match, result.matched_eol_count) == (None, 0)
    left_out = {*IDENTITY, "source_match", "matched_eol_count"}
    return {k: v for k, v in dataclasses.asdict(result).items() if k not in left_out}


def _recorded() -> dict[str, Any]:
    return dict(json.loads(GOLDEN.read_text(encoding="utf-8")))


def _record(part: str, value: Any) -> None:
    recorded = _recorded() if GOLDEN.exists() else {}
    recorded[part] = value
    # One verdict, or one setting, per line: a change shows as those lines.
    parts = []
    for name, held in sorted(recorded.items()):
        rows = (
            [json.dumps(row, sort_keys=True) for row in held]
            if isinstance(held, list)
            else [f"{json.dumps(k)}: {json.dumps(v)}" for k, v in sorted(held.items())]
        )
        start, end = ("[", "]") if isinstance(held, list) else ("{", "}")
        parts.append(f"{json.dumps(name)}: {start}\n" + ",\n".join(rows) + f"\n{end}")
    GOLDEN.write_text("{\n" + ",\n".join(parts) + "\n}\n", encoding="utf-8")


def _differences(p: Portfolio, got: Any, want: Any) -> list[str]:
    return [
        f"{p.name(pid)}: {field}: {got[pid].get(field)!r}, was {want[pid].get(field)!r}"
        for pid in want
        for field in want[pid].keys() | got[pid].keys()
        if got[pid].get(field) != want[pid].get(field)
    ]


async def test_every_field_is_the_recorded_one(
    session: AsyncSession, portfolio: Portfolio, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Each distinct verdict once, as its values in the order of "fields", and
    # which one each project has per setting.
    verdicts: list[dict[str, Any]] = []
    if not REGEN:
        fields = _recorded()["fields"]
        verdicts = [dict(zip(fields, v, strict=True)) for v in _recorded()["verdicts"]]
    cases: dict[str, list[int]] = {} if REGEN else _recorded()["cases"]
    met: set[str] = set()
    names = [portfolio.name(pid) for pid in portfolio.scans]
    if REGEN:
        _record("projects", names)
    assert _recorded()["projects"] == names
    for synced, (name, environment) in itertools.product((False, True), ENVIRONMENTS.items()):
        if synced and name not in ("GATE_KEV_ENABLED=true", "all"):
            continue
        case = f"{name}, KEV catalog read" if synced else name
        met.add(case)
        await session.execute(sa.delete(KevSyncState))
        if synced:
            session.add(KevSyncState(last_synced_at=datetime.now(tz=UTC) + timedelta(hours=1)))
        await session.commit()
        with monkeypatch.context() as patch:
            for key, value in environment.items():
                patch.setenv(key, value)
            alone = {pid: _verdict(await evaluate_gate(session, pid)) for pid in portfolio.scans}
            results = await evaluate_gates(session, portfolio.scans)
        together = {pid: _verdict(result) for pid, result in results.items()}
        for pid, result in results.items():
            assert (result.project_id, result.scan_id) == (pid, portfolio.scans[pid])
        if REGEN:
            verdicts += [v for v in alone.values() if v not in verdicts]
            verdicts = [v for n, v in enumerate(verdicts) if v not in verdicts[:n]]
            cases[case] = [verdicts.index(verdict) for verdict in alone.values()]
        was = {
            pid: verdicts[n] for pid, n in zip(portfolio.scans, cases[case], strict=True)
        }
        assert _differences(portfolio, alone, was) == [], f"{case}, one at a time"
        assert _differences(portfolio, together, was) == [], f"{case}, all at once"
        assert together.keys() == portfolio.scans.keys()
    if REGEN:
        _record("fields", list(verdicts[0]))
        _record("verdicts", [list(v.values()) for v in verdicts])
        _record("cases", cases)
    assert met == cases.keys()
    # The record reaches every field: one that never changes compares nothing.
    seen: dict[str, set[Any]] = {}
    for verdict in verdicts:
        for field, value in verdict.items():
            seen.setdefault(field, set()).add(value)
    assert [f for f, values in seen.items() if len(values) < 2] == []
    for axis in ("epss_outcome", "kev_outcome", "eol_outcome"):
        assert len(seen[axis]) >= 3, (axis, seen[axis])
    assert seen["incomplete_scan_outcome"] >= {"complete", "incomplete", "unknown"}


async def test_a_verdict_does_not_depend_on_the_other_projects(
    session: AsyncSession, portfolio: Portfolio, monkeypatch: pytest.MonkeyPatch
) -> None:
    for key, values in SETTINGS.items():
        monkeypatch.setenv(key, values[0])
    whole = await evaluate_gates(session, portfolio.scans)
    draw = random.Random(7)  # noqa: S311 - picks test cases
    ids = list(portfolio.scans)
    for size in (2, 2, 2, 3, 5, 9, 17, 33, len(ids)):
        chosen = draw.sample(ids, size)
        part = await evaluate_gates(session, {pid: portfolio.scans[pid] for pid in chosen})
        assert list(part) and part.keys() == set(chosen)
        want = {pid: _verdict(whole[pid]) for pid in chosen}
        got = {pid: _verdict(result) for pid, result in part.items()}
        assert _differences(portfolio, got, want) == [], size


def engine_of(session: AsyncSession) -> Any:
    bind = session.bind
    assert isinstance(bind, AsyncConnection)
    return bind.sync_engine


async def test_the_number_of_statements_does_not_grow_with_the_projects(
    session: AsyncSession, portfolio: Portfolio, monkeypatch: pytest.MonkeyPatch
) -> None:
    for key, values in SETTINGS.items():
        monkeypatch.setenv(key, values[0])
    # The few have what the rest has, so nothing is asked only for the rest.
    few = [
        portfolio.projects[team, shape]
        for team in ("none", "org")
        for shape in ("left-out", "malicious", "licenses")
    ]
    counts = []
    for ids in (few, list(portfolio.scans)):
        with StatementCounter().watching(engine_of(session)) as counter:
            await evaluate_gates(session, {pid: portfolio.scans[pid] for pid in ids})
        counts.append(counter.count)
    assert counts[0] == counts[1] > 0, counts


@pytest.mark.parametrize("environment", ["defaults", "all"])
async def test_one_verdict_costs_no_more_statements_than_recorded(
    session: AsyncSession,
    portfolio: Portfolio,
    monkeypatch: pytest.MonkeyPatch,
    environment: str,
) -> None:
    for key, value in ENVIRONMENTS[environment].items():
        monkeypatch.setenv(key, value)
    spent: dict[str, int] = {}
    for pid in portfolio.scans:
        with StatementCounter().watching(engine_of(session)) as counter:
            await evaluate_gate(session, pid)
        spent[portfolio.name(pid)] = counter.count
    if REGEN:
        _record(f"statements, {environment}", spent)
    recorded = _recorded()[f"statements, {environment}"]
    assert recorded.keys() == spent.keys()
    more = {name: (n, recorded[name]) for name, n in spent.items() if n > recorded[name]}
    assert more == {}


async def test_no_project_no_statement(session: AsyncSession) -> None:
    with StatementCounter().watching(engine_of(session)) as counter:
        assert await evaluate_gates(session, {}) == {}
    assert counter.count == 0
