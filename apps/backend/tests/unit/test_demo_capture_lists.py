# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Full lists and list samples for the static demo's browser list engine.

The static app filters, sorts and pages lists itself from one stored full
list per list (apps/frontend/src/lib/demoStatic/lists/). The capture fetches
those full lists page by page and asks the server the plan's sample queries,
whose answers the frontend's verify step compares the browser's with. These
tests drive that code against a fake server, and hold ``lists.json`` (shared
with the frontend) against the plan and the API.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import httpx
import pytest

from scripts.demo_capture import lists as lists_module
from scripts.demo_capture.capture import RoleCapture, RoleSession, write_bundle
from scripts.demo_capture.key import canonical_request_key, request_key_hash
from scripts.demo_capture.lists import (
    ListEntry,
    capture_lists,
    check_sample_counts,
    fetch_full_list,
    full_list_request,
    items_of,
    load_registry,
    write_samples,
)
from scripts.demo_capture.plan import (
    ADMIN,
    CAPTURES,
    SAMPLES,
    SOURCES,
    Capture,
    Sample,
    Source,
    both,
)

ROWS = [{"id": f"r{i}", "name": f"row {i}"} for i in range(7)]


class Pager:
    """A list endpoint with offset and page paging over ``ROWS``."""

    def __init__(self, rows: list[dict[str, Any]] | None = None, total: int | None = None):
        self.rows = ROWS if rows is None else rows
        self.total = len(self.rows) if total is None else total
        self.requested: list[str] = []
        self.status = 200
        self.fail_from_page: int | None = None

    def __call__(self, request: httpx.Request) -> httpx.Response:
        params = request.url.params
        self.requested.append(str(request.url).split("testserver", 1)[1])
        if request.url.path == "/auth/me":
            return httpx.Response(200, json={"id": "u1"})
        if request.url.path == "/v1/projects":
            return httpx.Response(200, json={"items": [{"id": "p1", "slug": "web"}]})
        if self.status != 200:
            return httpx.Response(self.status, json={"title": "Not Found"})
        if "offset" in params:
            start, size = int(params["offset"]), int(params["limit"])
        elif "page" in params:
            size = int(params.get("size", params.get("page_size", "50")))
            start = (int(params["page"]) - 1) * size
            if self.fail_from_page and int(params["page"]) >= self.fail_from_page:
                return httpx.Response(500, json={"title": "boom"})
        else:
            start, size = 0, len(self.rows)
        page = self.rows[start : start + size]
        total = self.total
        if params.get("filter") == "odd":
            odd = [r for r in self.rows if int(r["id"][1:]) % 2]
            page, total = odd[start : start + size], len(odd)
        if "filter" in params and params["filter"] not in ("odd",):
            return httpx.Response(422, json={"title": "bad filter"})
        return httpx.Response(
            200, json={"items": page, "total": total, "summary": {"n": len(self.rows)}}
        )


def session_for(server: Pager, role: str = "explore") -> RoleSession:
    client = httpx.Client(base_url="http://testserver", transport=httpx.MockTransport(server))
    return RoleSession(client, role, "tok")


OFFSET = ListEntry(
    name="things",
    path="/v1/things",
    source=None,
    paging={"style": "offset", "size": "limit", "offset": "offset", "max": 3},
    fixed="sort=name",
)
PAGED = ListEntry(
    name="things",
    path="/v1/things",
    source=None,
    paging={"style": "page", "page": "page", "size": "page_size", "max": 3},
)


@pytest.mark.parametrize("entry", [OFFSET, PAGED])
def test_full_list_pages_through_every_row(entry: ListEntry) -> None:
    server = Pager()
    problems: list[str] = []
    response, full = fetch_full_list(session_for(server).get, entry, "/v1/things", problems, "x")
    assert problems == []
    assert response.status_code == 200
    assert full is not None
    assert [r["id"] for r in full["items"]] == [r["id"] for r in ROWS]
    # The first page's envelope is kept.
    assert full["summary"] == {"n": 7}
    assert len(server.requested) == 3


def test_full_list_keeps_the_fixed_query() -> None:
    server = Pager()
    fetch_full_list(session_for(server).get, OFFSET, "/v1/things", [], "x")
    assert all("sort=name" in r for r in server.requested)


def test_full_list_without_paging_is_one_request() -> None:
    server = Pager()
    entry = ListEntry("things", "/v1/things", None, {"style": "none", "max": 0})
    _, full = fetch_full_list(session_for(server).get, entry, "/v1/things", [], "x")
    assert full is not None and len(full["items"]) == 7
    assert len(server.requested) == 1


def test_full_list_without_a_total_stops_on_a_short_page() -> None:
    server = Pager()

    def no_total(request: httpx.Request) -> httpx.Response:
        body = json.loads(server(request).content)
        body.pop("total")
        return httpx.Response(200, json=body)

    client = httpx.Client(base_url="http://testserver", transport=httpx.MockTransport(no_total))
    _, full = fetch_full_list(RoleSession(client, "x", "t").get, PAGED, "/v1/things", [], "x")
    assert full is not None and len(full["items"]) == 7


def test_full_list_reports_a_total_it_does_not_reach() -> None:
    problems: list[str] = []
    server = Pager(total=9)
    fetch_full_list(session_for(server).get, PAGED, "/v1/things", problems, "x")
    assert problems == ["x: /v1/things lists 7 rows, its total says 9"]


def test_full_list_reports_repeated_rows() -> None:
    problems: list[str] = []
    rows = [{"id": "a"}, {"id": "a"}]
    fetch_full_list(session_for(Pager(rows)).get, PAGED, "/v1/things", problems, "x")
    assert problems == ["x: /v1/things repeats rows across pages"]


def test_full_list_returns_a_refusal_as_answered() -> None:
    server = Pager()
    server.status = 404
    response, full = fetch_full_list(session_for(server).get, PAGED, "/v1/things", [], "x")
    assert response.status_code == 404 and full is None


def test_full_list_reports_a_later_page_failing() -> None:
    server = Pager()
    server.fail_from_page = 2
    problems: list[str] = []
    response, full = fetch_full_list(session_for(server).get, PAGED, "/v1/things", problems, "x")
    assert full is None
    assert response.status_code == 200
    assert problems == ["x: /v1/things page 2 answered 500"]


def test_full_list_reports_a_body_with_no_list() -> None:
    problems: list[str] = []
    entry = ListEntry("things", "/v1/things", None, {**PAGED.paging, "items": "rows"})
    _, full = fetch_full_list(session_for(Pager()).get, entry, "/v1/things", problems, "x")
    assert full is None and problems == ["x: /v1/things has no list at rows"]


def test_unknown_paging_style_is_refused() -> None:
    entry = ListEntry("things", "/v1/things", None, {"style": "cursor", "max": 1})
    with pytest.raises(ValueError, match="cursor"):
        fetch_full_list(session_for(Pager()).get, entry, "/v1/things", [], "x")


def test_items_of() -> None:
    assert items_of({"items": [1]}, {}) == [1]
    assert items_of({"items": 1}, {}) is None
    assert items_of([1], {}) is None


PLAN = (
    Capture("/v1/things", both()),
    Capture("/v1/admin/things", ADMIN),
    Capture("/v1/projects/{project_id}/things", both(), source="project", blank=("name",)),
)
SAMPLE_PLAN: Mapping[str, tuple[Sample, ...]] = {
    "things": (Sample("filter=odd&page=1&page_size=2"), Sample("page=9&page_size=2", 0)),
}


def test_capture_lists_stores_full_lists_and_server_answers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "scripts.demo_capture.capture.SOURCES",
        {"project": Source(request="/v1/projects", items="items", fields={"project_id": "id"})},
    )
    server = Pager()
    session = session_for(server)
    problems: list[str] = []
    entries = [
        PAGED,
        ListEntry("projected", "/v1/projects/{project_id}/things", "project", PAGED.paging),
    ]
    records = capture_lists(session, entries, "static_demo_list", SAMPLE_PLAN, PLAN, problems)
    assert problems == []

    key = canonical_request_key("GET", full_list_request("/v1/things", "static_demo_list"))
    stored = session.result.files[request_key_hash(key)]
    assert session.result.keys[request_key_hash(key)] == key
    assert stored["status"] == 200
    assert len(stored["body"]["items"]) == 7
    # The capture entry's blanked keys are blanked in the full list too.
    projected = canonical_request_key(
        "GET", full_list_request("/v1/projects/p1/things", "static_demo_list")
    )
    assert {
        r["name"] for r in session.result.files[request_key_hash(projected)]["body"]["items"]
    } == {""}

    assert [(r["list"], r["template_query"], r["role"]) for r in records] == [
        ("things", "filter=odd&page=1&page_size=2", "explore"),
        ("things", "page=9&page_size=2", "explore"),
    ]
    assert [r["id"] for r in records[0]["body"]["items"]] == ["r1", "r3"]
    assert records[1]["body"]["items"] == []
    assert check_sample_counts(SAMPLE_PLAN, records, entries) == []


def test_capture_lists_stores_each_derived_filters_ids_with_the_full_list() -> None:
    """A filter no row field decides travels as the server's own id list."""
    server = Pager()
    session = session_for(server)
    entry = ListEntry("things", "/v1/things", None, PAGED.paging, derived=("filter=odd",))
    problems: list[str] = []
    capture_lists(session, [entry], "p", {}, PLAN, problems)
    assert problems == []

    key = canonical_request_key("GET", full_list_request("/v1/things", "p"))
    body = session.result.files[request_key_hash(key)]["body"]
    assert len(body["items"]) == 7
    assert body[lists_module.DERIVED_KEY] == {"filter=odd": ["r1", "r3", "r5"]}
    # Paged at the list's maximum like the full list, stopping at the total.
    assert [r for r in server.requested if "filter=odd" in r] == [
        "/v1/things?page=1&page_size=3&filter=odd",
    ]


def test_capture_lists_stores_no_full_list_when_a_derived_filter_fails() -> None:
    """A partial id list would be served as complete, so nothing is stored."""
    session = session_for(Pager())
    entry = ListEntry("things", "/v1/things", None, PAGED.paging, derived=("filter=bogus",))
    problems: list[str] = []
    capture_lists(session, [entry], "p", {"things": (Sample("page=1"),)}, PLAN, problems)
    assert problems == ["explore: /v1/things?filter=bogus answered 422"]
    assert session.result.files == {}


def test_capture_lists_stores_a_refused_list_and_asks_no_samples() -> None:
    server = Pager()
    server.status = 404
    session = session_for(server, "dev")
    entry = ListEntry("admin", "/v1/admin/things", None, PAGED.paging)
    problems: list[str] = []
    records = capture_lists(session, [entry], "p", {"admin": (Sample("page=2"),)}, PLAN, problems)
    assert problems == [] and records == []
    key = canonical_request_key("GET", full_list_request("/v1/admin/things", "p"))
    assert session.result.files[request_key_hash(key)]["status"] == 404


def test_capture_lists_skips_a_role_the_plan_does_not_request() -> None:
    plan = (Capture("/v1/things", {"explore": 200}),)
    session = session_for(Pager(), "dev")
    assert capture_lists(session, [PAGED], "p", SAMPLE_PLAN, plan, []) == []
    assert session.result.files == {}


def test_capture_lists_reports_an_unexpected_status() -> None:
    server = Pager()
    server.status = 404
    problems: list[str] = []
    capture_lists(session_for(server), [PAGED], "p", {}, PLAN, problems)
    assert problems == ["explore: full list /v1/things answered 404, the plan expects [200]"]


def test_capture_lists_reports_a_list_the_plan_does_not_capture() -> None:
    problems: list[str] = []
    entry = ListEntry("nowhere", "/v1/nowhere", None, PAGED.paging)
    capture_lists(session_for(Pager()), [entry], "p", {}, PLAN, problems)
    assert problems == ["list nowhere: no capture entry for /v1/nowhere"]


@pytest.mark.parametrize("rows", [ROWS, []], ids=["bound", "nothing_to_bind"])
def test_capture_lists_fills_a_sample_from_its_own_source(
    monkeypatch: pytest.MonkeyPatch, rows: list[dict[str, Any]]
) -> None:
    monkeypatch.setattr(
        "scripts.demo_capture.capture.SOURCES",
        {"first": Source(request="/v1/things", items="items", fields={"thing_id": "id"})},
    )
    server = Pager(rows)
    problems: list[str] = []
    plan = {"things": (Sample("name={thing_id}&page=1", source="first"),)}

    records = capture_lists(session_for(server), [PAGED], "p", plan, PLAN, problems)

    if rows:
        assert problems == []
        assert [r["query"] for r in records] == ["name=r0&page=1"]
        # Counted under the template, whatever the value was.
        assert [r["template_query"] for r in records] == ["name={thing_id}&page=1"]
    else:
        # No value: the sample is not asked, and the source says why.
        assert records == []
        assert problems == ["explore: id source first returned nothing"]


def test_capture_lists_reports_a_sample_the_server_refuses() -> None:
    server = Pager()
    server.fail_from_page = 5
    problems: list[str] = []
    capture_lists(
        session_for(server), [PAGED], "p", {"things": (Sample("page=5"),)}, PLAN, problems
    )
    assert problems == ["explore: sample GET /v1/things?page=5 answered 500"]


def test_sample_counts_report_a_sample_with_too_few_rows() -> None:
    records = [
        {"list": "things", "template_query": "a", "body": {"items": [1]}},
        {"list": "things", "template_query": "a", "body": {"items": [2]}},
    ]
    plan = {"things": (Sample("a", 2), Sample("b", 1), Sample("c", 0))}
    assert check_sample_counts(plan, records, [PAGED]) == [
        "sample things ?b returned 0 rows, the plan expects at least 1"
    ]


def test_write_samples_and_manifest(tmp_path: Path) -> None:
    count = write_samples(tmp_path / "s", {"explore": [{"a": 1}], "dev": []})
    assert count == 1
    assert json.loads((tmp_path / "s" / "explore.json").read_text()) == [{"a": 1}]
    written = write_bundle(
        tmp_path / "b", {"explore": RoleCapture("explore", "t")}, "2026-12-10T00:00:00Z"
    )
    assert written == 1
    assert json.loads((tmp_path / "b" / "manifest.json").read_text()) == {
        "format": 1,
        "captured_at": "2026-12-10T00:00:00Z",
    }


# ---------------------------------------------------------------------------
# lists.json against the plan, the samples and the API.
# ---------------------------------------------------------------------------

PARAMETER, ENTRIES = load_registry()


def test_the_registry_is_the_frontends_file() -> None:
    assert lists_module.REGISTRY_PATH.name == "lists.json"
    assert lists_module.REGISTRY_PATH.parent.name == "demoStatic"
    assert PARAMETER == "static_demo_list"
    assert len(ENTRIES) == len({e.name for e in ENTRIES})


def test_every_list_is_captured_and_sourced() -> None:
    captured = {c.path for c in CAPTURES}
    assert [e.path for e in ENTRIES if e.path not in captured] == []
    assert [e.source for e in ENTRIES if e.source is not None and e.source not in SOURCES] == []


def test_every_list_has_samples_and_every_sample_a_list() -> None:
    names = {e.name for e in ENTRIES}
    assert set(SAMPLES) == names
    # Twenty or more where the screen offers that many combinations.
    assert {n: len(s) for n, s in SAMPLES.items() if len(s) < 4} == {}
    for name, samples in SAMPLES.items():
        queries = [s.query for s in samples]
        assert len(queries) == len(set(queries)), name
        # The full-list parameter is the capture's own; no sample may use it.
        assert not any(PARAMETER in q for q in queries), name


@pytest.fixture(scope="module")
def openapi() -> dict[str, Any]:
    from main import app

    return app.openapi()


def test_every_list_pages_at_the_apis_own_maximum(openapi: dict[str, Any]) -> None:
    """The capture asks for the largest page the API allows; a smaller cap is a 422."""
    wrong: list[str] = []
    for entry in ENTRIES:
        params = {p["name"]: p for p in openapi["paths"][entry.path]["get"]["parameters"]}
        size = params[entry.paging["size"]]["schema"]
        if size.get("maximum") != entry.paging["max"]:
            wrong.append(f"{entry.name}: {size.get('maximum')} != {entry.paging['max']}")
        for name in [entry.paging.get("page"), entry.paging.get("offset")]:
            if name is not None and name not in params:
                wrong.append(f"{entry.name}: no parameter {name}")
        for pair in filter(None, entry.fixed.split("&")):
            if pair.split("=", 1)[0] not in params:
                wrong.append(f"{entry.name}: fixed {pair} is not a parameter")
        for pair in entry.derived:
            if pair.split("=", 1)[0] not in params:
                wrong.append(f"{entry.name}: derived {pair} is not a parameter")
    assert wrong == []


def test_the_lists_derive_the_action_queue_filters() -> None:
    """The buckets the dashboard and the Overview tab link to, and only those.

    The project list holds the three dashboard buckets; a project's findings
    list holds the KEV deadline set its Overview count opens. Both depend on
    the clock, which no row carries.
    """
    derived = {e.name: e.derived for e in ENTRIES if e.derived}
    assert derived == {
        "projects": ("gate=blocked", "kev_due=1", "stale=1"),
        "project-vulnerabilities": ("kev_due=1",),
    }


# ---------------------------------------------------------------------------
# Keyset lists (unit 2a-14c): the findings workflow pages by cursor.
# ---------------------------------------------------------------------------

KEYSET = ListEntry(
    name="findings",
    path="/v1/findings",
    source=None,
    paging={
        "style": "keyset",
        "size": "limit",
        "cursor": "cursor",
        "next": "next_cursor",
        "max": 3,
    },
    fixed="sort=severity",
)


class KeysetPager:
    """A list endpoint that pages ``ROWS`` by an opaque cursor, with no total."""

    def __init__(self, repeat_cursor: bool = False) -> None:
        self.requested: list[str] = []
        self.repeat_cursor = repeat_cursor

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requested.append(str(request.url).split("testserver", 1)[1])
        params = request.url.params
        size = int(params["limit"])
        start = int(params["cursor"].removeprefix("at/")) if "cursor" in params else 0
        page = ROWS[start : start + size]
        end = start + len(page)
        following = None if end >= len(ROWS) else f"at/{end}"
        if self.repeat_cursor and start > 0:
            following = params["cursor"]
        return httpx.Response(
            200, json={"items": page, "next_cursor": following, "banner": ["iac"]}
        )


def test_a_keyset_list_follows_the_cursor_to_the_end() -> None:
    server = KeysetPager()
    problems: list[str] = []
    response, full = fetch_full_list(session_for(server).get, KEYSET, "/v1/findings", problems, "x")
    assert problems == []
    assert response.status_code == 200
    assert full is not None
    assert [r["id"] for r in full["items"]] == [r["id"] for r in ROWS]
    assert full["banner"] == ["iac"]
    # No total: the null cursor ends it. The cursor goes back escaped.
    assert server.requested == [
        "/v1/findings?limit=3&sort=severity",
        "/v1/findings?limit=3&cursor=at%2F3&sort=severity",
        "/v1/findings?limit=3&cursor=at%2F6&sort=severity",
    ]


def test_a_keyset_list_that_repeats_its_cursor_is_a_problem() -> None:
    problems: list[str] = []
    _, full = fetch_full_list(
        session_for(KeysetPager(repeat_cursor=True)).get, KEYSET, "/v1/findings", problems, "x"
    )
    assert full is None
    assert problems == ["x: /v1/findings page 2 has no usable next cursor"]


def test_every_keyset_list_names_the_apis_cursor_parameter(openapi: dict[str, Any]) -> None:
    keyset = [e for e in ENTRIES if e.paging["style"] == "keyset"]
    assert {e.name for e in keyset} == {
        "project-findings",
        "project-holds",
        "project-exceptions",
        "group-exceptions",
        "admin-task-runs",
    }
    for entry in keyset:
        params = {p["name"] for p in openapi["paths"][entry.path]["get"]["parameters"]}
        assert entry.paging["cursor"] in params, entry.name
        response = openapi["paths"][entry.path]["get"]["responses"]["200"]["content"]
        ref = response["application/json"]["schema"]["$ref"].rsplit("/", 1)[-1]
        assert entry.paging["next"] in openapi["components"]["schemas"][ref]["properties"]
