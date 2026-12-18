"""The full KEV list (stage 3, unit 3-03) against real Postgres.

The KEV refresh task stores the whole feed in ``kev_catalog_entries`` and the
resolver reads it. Driven with the recorded CISA excerpt
(``tests/fixtures/kev/cisa-kev-excerpt.json``, hardening rule 3) through the
real task body, and read back from fresh sessions, so a missing commit fails
(hardening rule 6).
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
import sqlalchemy as sa
import structlog
import structlog.testing
from sqlalchemy.orm import Session

from integrations.kev_feed import KevEntry, KevFeedUnavailable, fetch_kev_catalog, parse_kev_catalog
from models import KevCatalogEntry, KevSyncState, SecurityFinding, Vulnerability
from tasks.kev_catalog_refresh import _FEED_SANITY_FLOOR as REAL_FLOOR
from tests._db_required import migrate_to_head

BACKEND_ROOT = Path(__file__).resolve().parent.parent.parent
FIXTURE_PATH = BACKEND_ROOT / "tests" / "fixtures" / "kev" / "cisa-kev-excerpt.json"
LOG4SHELL = "CVE-2021-44228"

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module", autouse=True)
def _migrate_once() -> None:
    migrate_to_head()


@pytest.fixture
def session() -> Iterator[Session]:
    from core.db import sync_session_scope

    with sync_session_scope() as s:
        yield s


@pytest.fixture(autouse=True)
def _empty_list(monkeypatch: pytest.MonkeyPatch) -> None:
    """Each test starts from an empty list with the refresh enabled."""
    from core.db import sync_session_scope

    monkeypatch.setenv("KEV_REFRESH_ENABLED", "true")
    with sync_session_scope() as s:
        s.execute(sa.delete(KevCatalogEntry))
        s.commit()


def _feed() -> dict[str, KevEntry]:
    return parse_kev_catalog(json.loads(FIXTURE_PATH.read_text()))


def _run(
    monkeypatch: pytest.MonkeyPatch, fetch: Any, *, lower_floor: bool = True
) -> dict[str, Any]:
    from tasks import kev_catalog_refresh as task_module

    # The floor is sized for the ~1,600-entry real feed; the excerpt has 12.
    # Set both ways: an earlier call in the same test may have lowered it.
    monkeypatch.setattr(task_module, "_FEED_SANITY_FLOOR", 1 if lower_floor else REAL_FLOOR)
    monkeypatch.setattr(task_module, "fetch_kev_catalog", fetch)
    result: dict[str, Any] = task_module.refresh_kev_catalog.run()
    return result


def _list_rows() -> dict[str, KevCatalogEntry]:
    """Read the list in a new session: only committed rows are visible."""
    from core.db import sync_session_scope

    with sync_session_scope() as s:
        rows = s.execute(sa.select(KevCatalogEntry)).scalars().all()
        for row in rows:
            s.expunge(row)
        return {row.cve_id: row for row in rows}


def _sync_state() -> KevSyncState:
    from core.db import sync_session_scope

    with sync_session_scope() as s:
        row = s.get(KevSyncState, True)
        assert row is not None
        s.expunge(row)
        return row


def _catalogue_ids() -> set[str]:
    from core.db import sync_session_scope

    with sync_session_scope() as s:
        return set(s.execute(sa.select(Vulnerability.external_id)).scalars())


def _absent_from_catalogue(feed: dict[str, KevEntry]) -> str:
    """Add to ``feed`` a CVE that no catalogue row has, and return its id.

    A fresh id rather than one of the excerpt's: a shared test database can
    hold catalogue rows for every excerpt CVE.
    """
    cve_id = f"CVE-2098-{uuid.uuid4().int % 10**8:08d}"
    assert cve_id not in _catalogue_ids()
    feed[cve_id] = KevEntry(date_added=date(2026, 12, 1), due_date=date(2026, 12, 22))
    return cve_id


def _http_fetch(body: bytes) -> Any:
    """The real fetch and parse, over a transport that returns ``body``."""

    def fetch() -> dict[str, KevEntry]:
        transport = httpx.MockTransport(lambda request: httpx.Response(200, content=body))
        with httpx.Client(transport=transport) as client:
            return fetch_kev_catalog(http=client)

    return fetch


def test_the_task_stores_the_whole_feed_and_commits(monkeypatch: pytest.MonkeyPatch) -> None:
    feed = _feed()
    summary = _run(monkeypatch, _http_fetch(FIXTURE_PATH.read_bytes()))

    assert summary["skipped"] is False, summary
    assert summary["kev_list_result"] == "stored"
    assert (summary["kev_list_count"], summary["kev_list_added"]) == (12, 12)
    assert summary["kev_list_removed"] == 0
    rows = _list_rows()
    assert set(rows) == set(feed)
    log4shell = rows[LOG4SHELL]
    assert (log4shell.date_added, log4shell.due_date) == (date(2021, 12, 10), date(2021, 12, 24))
    assert log4shell.known_ransomware_use is True
    # The excerpt carries both words; "Unknown" is stored as False, not NULL.
    raw = json.loads(FIXTURE_PATH.read_text())["vulnerabilities"]
    unknown = [e["cveID"] for e in raw if e.get("knownRansomwareCampaignUse") == "Unknown"]
    assert unknown, "the excerpt should carry an Unknown entry"
    assert all(rows[c].known_ransomware_use is False for c in unknown)


def test_list_lifecycle_drops_and_restores_entries(monkeypatch: pytest.MonkeyPatch) -> None:
    feed = _feed()
    from core.db import sync_session_scope

    # A stale entry that no feed carries is removed by the first refresh.
    with sync_session_scope() as s:
        s.add(KevCatalogEntry(cve_id="CVE-1999-0001"))
        s.commit()

    summary = _run(monkeypatch, lambda: feed)
    assert (summary["kev_list_added"], summary["kev_list_removed"]) == (12, 1), summary
    assert set(_list_rows()) == set(feed)
    kept = next(k for k in sorted(feed) if k != LOG4SHELL)
    first_fetch = _list_rows()[kept].fetched_at

    without = {k: v for k, v in feed.items() if k != LOG4SHELL}
    summary = _run(monkeypatch, lambda: without)
    assert (summary["kev_list_added"], summary["kev_list_removed"]) == (0, 1), summary
    assert set(_list_rows()) == set(without)
    # An entry the feed still carries is confirmed: its fetched_at moves.
    assert _list_rows()[kept].fetched_at > first_fetch

    summary = _run(monkeypatch, lambda: feed)
    assert (summary["kev_list_added"], summary["kev_list_removed"]) == (1, 0), summary
    rows = _list_rows()
    assert set(rows) == set(feed)


def test_changed_entry_fields_are_updated(monkeypatch: pytest.MonkeyPatch) -> None:
    feed = _feed()
    _run(monkeypatch, lambda: feed)
    changed = dict(feed)
    changed[LOG4SHELL] = KevEntry(
        date_added=date(2021, 12, 11), due_date=None, known_ransomware_use=None
    )
    _run(monkeypatch, lambda: changed)
    row = _list_rows()[LOG4SHELL]
    assert (row.date_added, row.due_date, row.known_ransomware_use) == (
        date(2021, 12, 11),
        None,
        None,
    )


@pytest.mark.parametrize(
    ("body", "lower_floor"),
    [
        (b"{not json", True),
        (b'{"vulnerabilities": "not a list"}', True),
        (b'{"vulnerabilities": []}', False),
    ],
    ids=["not-json", "wrong-shape", "empty-below-floor"],
)
def test_a_bad_feed_keeps_the_old_list(
    monkeypatch: pytest.MonkeyPatch, body: bytes, lower_floor: bool
) -> None:
    feed = _feed()
    _run(monkeypatch, lambda: feed)
    before = {k: (v.date_added, v.due_date, v.fetched_at) for k, v in _list_rows().items()}

    summary = _run(monkeypatch, _http_fetch(body), lower_floor=lower_floor)

    assert summary["skipped"] is True, summary
    assert summary["kev_list_result"] is None
    after = {k: (v.date_added, v.due_date, v.fetched_at) for k, v in _list_rows().items()}
    assert after == before


def test_a_truncated_feed_under_the_real_floor_keeps_the_old_list(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    feed = _feed()
    _run(monkeypatch, lambda: feed)
    truncated = dict(list(feed.items())[:3])
    summary = _run(monkeypatch, lambda: truncated, lower_floor=False)
    assert summary["skipped_reason"] == "feed_below_sanity_floor"
    assert set(_list_rows()) == set(feed)


def test_an_unavailable_feed_keeps_the_old_list(monkeypatch: pytest.MonkeyPatch) -> None:
    feed = _feed()
    _run(monkeypatch, lambda: feed)

    def down() -> dict[str, KevEntry]:
        raise KevFeedUnavailable("simulated outage")

    summary = _run(monkeypatch, down)
    assert summary["skipped_reason"] == "feed_unavailable"
    assert set(_list_rows()) == set(feed)


def test_a_list_failure_keeps_the_catalogue_result(monkeypatch: pytest.MonkeyPatch) -> None:
    """The catalogue pass commits first; the list step failing is reported only."""
    from core.db import sync_session_scope
    from tasks import kev_catalog_refresh as task_module

    with sync_session_scope() as s:
        row = s.execute(
            sa.select(Vulnerability).where(Vulnerability.external_id == LOG4SHELL)
        ).scalar_one_or_none()
        if row is None:
            row = Vulnerability(external_id=LOG4SHELL, source="NVD", severity="critical")
            s.add(row)
        row.kev, row.kev_date_added, row.kev_due_date = False, None, None
        s.commit()

    def boom(entries: dict[str, KevEntry], *, delete_missing: bool) -> tuple[int, int, int]:
        raise RuntimeError("list table unavailable")

    monkeypatch.setattr(task_module, "_store_kev_list", boom)
    with structlog.testing.capture_logs() as logs:
        summary = _run(monkeypatch, _feed)

    failures = [e for e in logs if e["event"] == "kev_list_store_failed"]
    assert [e["log_level"] for e in failures] == ["error"]

    assert summary["skipped"] is False, summary
    assert summary["kev_list_result"] == "unexpected:RuntimeError"
    # The panel does not read "synced" over a list that was not stored.
    state = _sync_state()
    assert (state.last_result, state.skipped_reason) == ("skipped", "unexpected:RuntimeError")
    with sync_session_scope() as s:
        assert (
            s.execute(
                sa.select(Vulnerability.kev).where(Vulnerability.external_id == LOG4SHELL)
            ).scalar_one()
            is True
        )


def test_the_refresh_adds_no_catalogue_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    feed = _feed()
    upload_only = _absent_from_catalogue(feed)
    before = _catalogue_ids()

    _run(monkeypatch, lambda: feed)

    assert _catalogue_ids() == before
    assert upload_only in _list_rows()


def test_an_upload_only_cve_resolves_as_kev(
    monkeypatch: pytest.MonkeyPatch, session: Session
) -> None:
    from services.vulnerability_ref_resolution import load_vulnerability_inputs

    feed = _feed()
    upload_only = _absent_from_catalogue(feed)
    catalogue_cve = f"CVE-2099-{uuid.uuid4().int % 10**8:08d}"
    session.add(
        Vulnerability(
            external_id=catalogue_cve,
            source="NVD",
            severity="high",
            epss_score=0.5,
            epss_percentile=0.9,
        )
    )
    session.commit()
    _run(monkeypatch, lambda: feed)

    refs = [f" {upload_only.lower()} ", catalogue_cve, "GHSA-JFH8-C2JP-5V3Q", None]
    inputs = load_vulnerability_inputs(session, refs)

    kev_only = inputs[refs[0]]
    assert (kev_only.kind, kev_only.cve_id, kev_only.kev) == ("cve", upload_only, True)
    assert kev_only.in_catalogue is False
    assert (kev_only.epss_score, kev_only.epss_percentile) == (None, None)

    in_catalogue = inputs[catalogue_cve]
    assert in_catalogue.kev is False
    assert in_catalogue.in_catalogue is True
    assert (float(in_catalogue.epss_score or 0), float(in_catalogue.epss_percentile or 0)) == (
        0.5,
        0.9,
    )

    alias = inputs[refs[2]]
    assert (alias.kind, alias.kev, alias.cve_id) == ("alias", None, None)
    assert (inputs[None].kind, inputs[None].kev) == ("missing", None)


async def _project_id() -> uuid.UUID:
    from core.db import _ensure_state
    from main import app
    from tests._helpers import make_organization, make_project, make_team

    async with _ensure_state(app)() as s:
        org = await make_organization(s)
        team = await make_team(s, organization=org)
        project = await make_project(s, team=team)
        await s.commit()
        return project.id


def _finding(project_id: uuid.UUID, ref: str, *, resolved: bool = False) -> SecurityFinding:
    now = datetime.now(tz=UTC)
    return SecurityFinding(
        project_id=project_id,
        check_type="sca",
        fingerprint=uuid.uuid4().hex * 2,
        fingerprint_version=1,
        rule_id=ref,
        fingerprint_basis="package",
        package_purl=f"pkg:npm/p-{uuid.uuid4().hex[:8]}@1.0.0",
        vulnerability_ref=ref,
        severity="high",
        first_seen_at=now,
        last_seen_at=now,
        resolved_at=now if resolved else None,
    )


async def test_the_summary_counts_unresolved_alias_refs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from core.db import sync_session_scope
    from tasks.kev_catalog_refresh import _unresolved_alias_counts

    project_id = await _project_id()
    base_refs, base_findings = _unresolved_alias_counts()
    alias = f"GHSA-{uuid.uuid4().hex[:4]}-TEST-ONLY".upper()
    with sync_session_scope() as s:
        s.add_all(
            [
                _finding(project_id, alias),
                _finding(project_id, alias),
                _finding(project_id, "CVE-2021-44228"),
                _finding(project_id, f"DSA-{uuid.uuid4().hex[:6]}", resolved=True),
            ]
        )
        s.commit()

    summary = _run(monkeypatch, _feed)

    assert summary["unresolved_alias_refs"] == base_refs + 1
    assert summary["unresolved_alias_findings"] == base_findings + 2


def _synthetic(prefix: str, count: int) -> dict[str, KevEntry]:
    run = uuid.uuid4().int % 10**4
    return {
        f"CVE-{prefix}-{run:04d}{i:05d}": KevEntry(date_added=date(2026, 1, 1), due_date=None)
        for i in range(count)
    }


def test_a_feed_below_the_relative_floor_deletes_and_delists_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Stored list of 1,600, feed of 600: above the absolute floor, far below 90%."""
    from core.db import sync_session_scope

    stored = _synthetic("2097", 1600)
    flagged = sorted(stored)[0]
    with sync_session_scope() as s:
        s.add_all(KevCatalogEntry(cve_id=cve_id) for cve_id in stored)
        s.add(Vulnerability(external_id=flagged, source="NVD", severity="high", kev=True))
        s.commit()
    feed = _feed()
    feed.update(_synthetic("2096", 600 - len(feed)))
    assert len(feed) == 600 >= REAL_FLOOR

    summary = _run(monkeypatch, lambda: feed, lower_floor=False)

    assert summary["kev_list_result"] == "below_relative_floor", summary
    assert (summary["kev_list_previous"], summary["delist_skipped"]) == (1600, True)
    assert (summary["kev_list_removed"], summary["delisted"]) == (0, 0)
    rows = _list_rows()
    assert set(stored) <= set(rows)  # nothing deleted
    assert set(feed) <= set(rows)  # the feed was still upserted
    assert summary["kev_list_count"] == len(rows) == 2200
    with sync_session_scope() as s:
        kev = s.execute(
            sa.select(Vulnerability.kev).where(Vulnerability.external_id == flagged)
        ).scalar_one()
        assert kev is True  # not delisted
    state = _sync_state()
    assert (state.last_result, state.skipped_reason) == ("skipped", "below_relative_floor")


def test_a_feed_at_the_relative_floor_still_deletes(monkeypatch: pytest.MonkeyPatch) -> None:
    """The boundary: exactly 90% of the stored list is trusted."""
    from core.db import sync_session_scope

    stored = _synthetic("2097", 1000)
    with sync_session_scope() as s:
        s.add_all(KevCatalogEntry(cve_id=cve_id) for cve_id in stored)
        s.commit()
    feed = dict(sorted(stored.items())[:900])

    summary = _run(monkeypatch, lambda: feed, lower_floor=False)

    assert summary["kev_list_result"] == "stored", summary
    assert summary["kev_list_removed"] == 100
    assert set(_list_rows()) == set(feed)
    assert _sync_state().last_result == "synced"


def test_ids_that_are_not_cve_ids_are_left_out(monkeypatch: pytest.MonkeyPatch) -> None:
    feed = _feed()
    feed["GHSA-JFH8-C2JP-5V3Q"] = KevEntry(date_added=None, due_date=None)
    feed["CVE-\uff12\uff10\uff12\uff11-44228"] = KevEntry(date_added=None, due_date=None)

    summary = _run(monkeypatch, lambda: feed)

    assert summary["kev_list_result"] == "stored", summary
    assert summary["kev_list_invalid_ids"] == 2
    assert set(_list_rows()) == set(_feed())


def test_the_table_refuses_an_id_that_is_not_a_cve_id(session: Session) -> None:
    from sqlalchemy.exc import IntegrityError

    for bad in ("GHSA-JFH8-C2JP-5V3Q", "cve-2021-44228", "CVE-\uff12\uff10\uff12\uff11-44228"):
        session.add(KevCatalogEntry(cve_id=bad))
        with pytest.raises(IntegrityError, match="ck_kev_catalog_entries_cve_id_format"):
            session.flush()
        session.rollback()


async def test_the_sql_alias_count_classifies_as_the_resolver_does() -> None:
    """The SQL count and the Python resolver agree on every edge case."""
    from core.db import sync_session_scope
    from services.vulnerability_ref_resolution import resolve_vulnerability_ref
    from tasks.kev_catalog_refresh import _unresolved_alias_counts

    project_id = await _project_id()
    tag = uuid.uuid4().hex[:6].upper()
    refs = [
        f"GHSA-{tag}-AAAA",
        f" cve-2021-{tag[:4].translate(str.maketrans('ABCDEF', '123456'))}1 ",
        f"CVE-\uff12\uff10\uff12\uff11-{tag}",
        f"CVE-2021-44228-{tag}",
        f"CVE-2021-1234567{tag[:0]}",
        "   ",
    ]
    expected_refs = {r for r in refs if resolve_vulnerability_ref(r).kind == "alias"}
    assert len(expected_refs) == 3  # GHSA, full-width, suffixed
    before = _unresolved_alias_counts()
    with sync_session_scope() as s:
        s.add_all(_finding(project_id, r) for r in refs)
        s.commit()
    after = _unresolved_alias_counts()
    assert (after[0] - before[0], after[1] - before[1]) == (3, 3)
