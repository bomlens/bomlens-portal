/**
 * The static demo's list engine (lib/demoStatic/lists).
 *
 * The main check runs the engine over list answers captured from a live
 * read-only demo backend (fixtures/list-samples.json, written from a run of
 * apps/backend/scripts/demo_capture against a database with the `C`
 * collation): every sample body must come out identical to the server's.
 * CI repeats this on a fresh capture with every sample
 * (tests/static-demo-verify). The rest pins the rules the samples in the
 * demo seed cannot reach, such as sub-millisecond ties and NULL placement.
 */
import { describe, expect, it } from "vitest";

import registry from "@/lib/demoStatic/lists.json";
import {
  Query,
  Refused,
  Unsupported,
  boolParam,
  byInstant,
  byNumber,
  byText,
  compareText,
  ilikeContains,
  instant,
  intParam,
  sortRows,
  type Row,
} from "@/lib/demoStatic/lists/core";
import {
  FULL_LIST_PARAMETER,
  LIST_ENTRIES,
  LIST_HANDLERS,
  answerList,
  fullListRequest,
  listFor,
} from "@/lib/demoStatic/lists/index";
import { unversionedPurl } from "@/lib/demoStatic/lists/components";
import { PROJECT_QUEUE_FILTERS } from "@/lib/demoStatic/lists/workspace";
import {
  firstDifference,
  verifySamples,
  type SampleRecord,
} from "@/lib/demoStatic/lists/verify";

import captured from "./fixtures/list-samples.json";

interface Fixture {
  captured_at: string;
  users: Record<string, string>;
  fulls: Record<string, Row>;
  records: SampleRecord[];
}

const FIXTURE = captured as unknown as Fixture;

function fixtureInput(records: SampleRecord[] = FIXTURE.records) {
  return {
    records,
    full: (role: string, path: string) =>
      FIXTURE.fulls[`${role} ${path}`] ?? null,
    userId: (role: string) => FIXTURE.users[role] ?? null,
    capturedAt: FIXTURE.captured_at,
  };
}

function entry(name: string) {
  const found = LIST_ENTRIES.find((e) => e.name === name);
  if (!found) throw new Error(name);
  return found;
}

function fullOf(list: string, role = "explore"): { path: string; full: Row } {
  const record = FIXTURE.records.find(
    (r) => r.list === list && r.role === role,
  );
  if (!record) throw new Error(`no ${list} record for ${role}`);
  return { path: record.path, full: FIXTURE.fulls[`${role} ${record.path}`] };
}

function answer(
  list: string,
  query: string,
  userId: string | null = null,
): Row {
  return answerList(entry(list), fullOf(list).full, query, { userId }) as Row;
}

describe("list engine against captured server answers", () => {
  it("reproduces every captured sample body exactly", () => {
    const result = verifySamples(fixtureInput());
    expect(result.failures).toEqual([]);
    expect(result.compared).toBe(FIXTURE.records.length);
  });

  it("covers every list with samples that return rows", () => {
    const withRows = new Set(
      FIXTURE.records
        .filter((r) => ((r.body as Row).items as unknown[]).length > 0)
        .map((r) => r.list),
    );
    expect([...withRows].sort()).toEqual(
      LIST_ENTRIES.map((e) => e.name).sort(),
    );
  });

  it("reports a reordered server answer", () => {
    const record = FIXTURE.records.find(
      (r) =>
        r.list === "project-components" &&
        ((r.body as Row).items as unknown[]).length > 2,
    )!;
    const items = [...((record.body as Row).items as Row[])];
    [items[0], items[1]] = [items[1], items[0]];
    const tampered = { ...record, body: { ...(record.body as Row), items } };
    const result = verifySamples(fixtureInput([tampered]));
    expect(result.failures.some((f) => f.includes("$.items[0]"))).toBe(true);
  });

  it("reports a summary field that differs", () => {
    const record = FIXTURE.records.find((r) => r.list === "notifications")!;
    const unread = (record.body as Row).unread_count;
    const tampered = {
      ...record,
      body: { ...(record.body as Row), unread_count: 99 },
    };
    const result = verifySamples(fixtureInput([tampered]));
    expect(result.failures.join("\n")).toContain(
      `$.unread_count: ${unread}, expected 99`,
    );
  });

  it("reports lists with no full list, unknown lists, unanswerable queries and uncompared lists", () => {
    const base = FIXTURE.records.find((r) => r.list === "scans")!;
    const result = verifySamples({
      ...fixtureInput([
        { ...base, path: "/v1/nowhere" },
        { ...base, list: "no-such-list" },
        { ...base, query: "page=0" },
      ]),
      full: (role, path) =>
        path === "/v1/nowhere" ? null : FIXTURE.fulls[`${role} ${path}`],
    });
    expect(result.failures).toEqual(
      expect.arrayContaining([
        expect.stringContaining("the bundle has no full list for /v1/nowhere"),
        expect.stringContaining("no list named no-such-list"),
        expect.stringContaining("unsupported (page=0)"),
        "admin-users: no sample was compared",
      ]),
    );
    expect(result.compared).toBe(0);
  });

  it("leaves the compliance clock field out of the comparison", () => {
    const record = FIXTURE.records.find(
      (r) => r.list === "project-compliance",
    )!;
    const tampered = {
      ...record,
      body: { ...(record.body as Row), generated_at: "2000-01-01T00:00:00Z" },
    };
    expect(verifySamples(fixtureInput([tampered])).failures).not.toEqual(
      expect.arrayContaining([expect.stringContaining("generated_at")]),
    );
  });
});

describe("list registry", () => {
  it("has a handler for every list and a list for every handler", () => {
    expect(LIST_HANDLERS.map((h) => h.name).sort()).toEqual(
      registry.lists.map((l) => l.name).sort(),
    );
  });

  it("matches list paths by template only", () => {
    expect(listFor("/v1/projects")?.name).toBe("projects");
    expect(listFor("/v1/projects/p1/vulnerabilities")?.name).toBe(
      "project-vulnerabilities",
    );
    expect(listFor("/v1/projects/p1")).toBeNull();
    expect(listFor("/v1/projects/p1/vulnerabilities/x")).toBeNull();
    expect(fullListRequest("/v1/scans")).toBe(
      `/v1/scans?${FULL_LIST_PARAMETER}=full`,
    );
  });

  it("refuses a list with no handler", () => {
    expect(() =>
      answerList({ ...entry("scans"), name: "nothing" }, {}, "", {
        userId: null,
      }),
    ).toThrow(Unsupported);
  });
});

describe("queries the engine refuses rather than answer wrongly", () => {
  it.each([
    ["project-vulnerabilities", "assignee=me", "assignee=me without a user"],
    ["project-vulnerabilities", "limit=501", "limit=501"],
    ["project-vulnerabilities", "min_epss=2", "min_epss"],
    ["project-vulnerabilities", "scan_id=x", "unsupported parameter scan_id"],
    ["project-vulnerabilities", "sort=nope", "sort=nope"],
    ["inventory-components", "eol=false", "eol/outdated=false"],
    ["inventory-components", "outdated=false", "eol/outdated=false"],
    ["admin-users", "role=developer", "role=developer"],
    [
      "projects",
      "team_id=00000000-0000-0000-0000-000000000000",
      "team_id with no projects",
    ],
    ["projects", "team_id=nope", "team_id"],
    // A bundle captured before the id lists existed cannot answer these.
    ["projects", "gate=blocked", "gate=blocked"],
    ["projects", "stale=1", "stale=1"],
    ["projects", "gate=passed", "gate=passed"],
    ["projects", "kev_due=maybe", "kev_due=maybe"],
    ["approvals", "from_dt=2026-01-01T10:00", "from_dt"],
    ["approvals", "status=open", "status"],
    ["admin-audit", "action=a%25b", "action"],
    ["admin-audit", "q=x", "unsupported parameter q"],
    ["admin-audit", "from=yesterday", "from"],
    ["project-components", "direct=maybe", "direct=maybe"],
  ])("%s ?%s", (list, query, reason) => {
    expect(() => answer(list, query)).toThrow(new Unsupported(reason));
  });
});

describe("list answers beyond the seed's samples", () => {
  it("narrows vulnerabilities to the caller's own with assignee=me", () => {
    const body = answer("project-vulnerabilities", "assignee=me", "nobody");
    expect(body.total).toBe(0);
  });

  it("answers a severity filter with only unknown values as the server's early return", () => {
    const body = answer("project-compliance", "category=nope");
    expect(body).toMatchObject({ items: [], total: 0, conflict_summary: null });
    expect(answer("project-compliance", "kind=%20")).toMatchObject({
      total: 0,
    });
  });

  it("filters compliance by obligation kind and conflict verdict", () => {
    const { full } = fullOf("project-compliance");
    const items = full.items as Row[];
    const kind = (
      items.find((r) => (r.obligations as Row[]).length > 0)!
        .obligations as Row[]
    )[0].kind as string;
    const body = answer("project-compliance", `kind=${kind}`);
    expect(body.total).toBeGreaterThan(0);
    const withVerdict = {
      ...full,
      items: items.map((r, i) => ({
        ...r,
        conflict: i === 0 ? { verdict: "incompatible" } : null,
      })),
    };
    const one = answerList(
      entry("project-compliance"),
      withVerdict,
      "conflict=incompatible",
      {
        userId: null,
      },
    ) as Row;
    expect(one.total).toBe(1);
  });

  it("answers the audit filters on rows the seed does not write", () => {
    const rows: Row[] = [
      {
        id: "a1",
        action: "Project.Create",
        target_table: "projects",
        actor_user_id: "u1",
        created_at: "2026-01-01T10:00:00Z",
      },
      {
        id: "a2",
        action: "scan.start",
        target_table: "scans",
        actor_user_id: "u2",
        created_at: "2026-01-01T10:30:00.5Z",
      },
      {
        id: "a3",
        action: "project.update",
        target_table: "projects",
        actor_user_id: "u1",
        created_at: "2026-01-02T00:00:00Z",
      },
    ];
    const run = (q: string) =>
      answerList(entry("admin-audit"), { items: rows }, q, {
        userId: null,
      }) as Row;
    const ids = (q: string) => (run(q).items as Row[]).map((r) => r.id);
    expect(ids("")).toEqual(["a3", "a2", "a1"]);
    expect(ids("action=project.create&action_match=exact")).toEqual(["a1"]);
    expect(ids("action=PROJECT")).toEqual(["a3", "a1"]);
    expect(ids("target_table=scans")).toEqual(["a2"]);
    expect(ids("actor_user_id=U1")).toEqual(["a3", "a1"]);
    // `to` is inclusive and minute-precise: 10:30:00.5 is after 10:30.
    expect(ids("from=2026-01-01T10:00&to=2026-01-01T10:30")).toEqual(["a1"]);
    expect(run("page=1&page_size=2")).toMatchObject({
      total: 3,
      has_more: true,
    });
  });

  it("filters audit rows by request and target id, reading both group names", () => {
    const row = (id: string, table: string, target: string, req: string) => ({
      id,
      action: "update",
      target_table: table,
      target_id: target,
      request_id: req,
      created_at: `2026-01-01T10:00:0${id.slice(1)}Z`,
    });
    const rows: Row[] = [
      row("a1", "groups", "g1", "r1"),
      row("a2", "teams", "g1", "r2"),
      row("a3", "projects", "g1", "r1"),
      row("a4", "groups", "g10", "r10"),
    ];
    const ids = (q: string) =>
      (
        (
          answerList(entry("admin-audit"), { items: rows }, q, {
            userId: null,
          }) as Row
        ).items as Row[]
      ).map((r) => r.id);
    expect(ids("target_table=teams")).toEqual(["a4", "a2", "a1"]);
    expect(ids("target_table=groups&target_id=g1")).toEqual(["a2", "a1"]);
    expect(ids("request_id=r1")).toEqual(["a3", "a1"]);
    expect(ids("request_id=%20r1%20")).toEqual(["a3", "a1"]);
    expect(ids("request_id=&target_id=")).toEqual(["a4", "a3", "a2", "a1"]);
  });

  it.each([
    ["target_id=g1", "target_id"],
    [`request_id=${"r".repeat(65)}`, "request_id"],
    ["request_id=%20", "request_id"],
    ["target_table=groups&target_id=a%0Ab", "target_id"],
  ])("refuses the audit query ?%s as the server does", (q, field) => {
    expect(() => answer("admin-audit", q)).toThrow(new Refused(field));
  });

  it("orders approvals by request time and bounds them by bare dates", () => {
    const rows: Row[] = [
      {
        id: "b",
        status: "pending",
        requested_at: "2026-03-02T00:00:00Z",
        team_id: "t",
        project_id: "p",
        requested_by_user_id: "u",
      },
      {
        id: "a",
        status: "approved",
        requested_at: "2026-03-01T12:00:00Z",
        team_id: "t",
        project_id: "q",
        requested_by_user_id: null,
      },
    ];
    const ids = (q: string) =>
      (
        (
          answerList(entry("approvals"), { items: rows }, q, {
            userId: null,
          }) as Row
        ).items as Row[]
      ).map((r) => r.id);
    expect(ids("to_dt=2026-03-02")).toEqual(["b", "a"]);
    expect(ids("from_dt=2026-03-01T12:00:00Z&to_dt=2026-03-01")).toEqual([]);
    expect(ids("status=approved,rejected")).toEqual(["a"]);
    expect(
      ids("requested_by_user_id=00000000-0000-0000-0000-000000000000"),
    ).toEqual([]);
    expect(ids("project_id=00000000-0000-0000-0000-000000000000")).toEqual([]);
    expect(ids("team_id=00000000-0000-0000-0000-000000000000")).toEqual([]);
  });

  it("keeps archived projects out unless asked and filters by distribution model", () => {
    const rows: Row[] = [
      {
        id: "1",
        name: "a",
        slug: "a",
        archived_at: null,
        distribution_model: null,
        business_unit: "x",
        team_id: "t",
        updated_at: "2026-01-01T00:00:00Z",
      },
      {
        id: "2",
        name: "b",
        slug: "b",
        archived_at: "2026-01-02T00:00:00Z",
        distribution_model: "saas",
        business_unit: null,
        team_id: "t",
        updated_at: "2026-01-02T00:00:00Z",
      },
    ];
    const ids = (q: string) =>
      (
        (
          answerList(entry("projects"), { items: rows }, q, {
            userId: null,
          }) as Row
        ).items as Row[]
      ).map((r) => r.id);
    expect(ids("")).toEqual(["1"]);
    expect(ids("include_archived=true")).toEqual(["2", "1"]);
    expect(ids("include_archived=true&distribution_model=saas")).toEqual(["2"]);
    expect(ids("distribution_model=unset")).toEqual(["1"]);
    expect(ids("business_unit=%20x%20")).toEqual(["1"]);
  });

  it("answers the action-queue filters from the capture's id lists", () => {
    const row = (id: string, archived: boolean, updated: string): Row => ({
      id,
      name: `p${id}`,
      slug: `p${id}`,
      archived_at: archived ? "2026-01-05T00:00:00Z" : null,
      distribution_model: null,
      business_unit: null,
      team_id: "t",
      updated_at: updated,
    });
    const full: Row = {
      items: [
        row("1", false, "2026-01-01T00:00:00Z"),
        row("2", false, "2026-01-02T00:00:00Z"),
        row("3", true, "2026-01-03T00:00:00Z"),
        row("4", false, "2026-01-04T00:00:00Z"),
      ],
      static_demo_derived: {
        "gate=blocked": ["2", "3", "4"],
        "kev_due=1": ["1", "2"],
        "stale=1": [],
      },
    };
    const page = (q: string) =>
      answerList(entry("projects"), full, q, { userId: null }) as Row;
    const ids = (q: string) => (page(q).items as Row[]).map((r) => r.id);
    expect(ids("gate=blocked")).toEqual(["4", "2"]);
    expect(page("gate=blocked").total).toBe(2);
    expect(ids("gate=blocked&include_archived=true")).toEqual(["4", "3", "2"]);
    expect(ids("gate=blocked&kev_due=true")).toEqual(["2"]);
    expect(ids("kev_due=1&q=p1")).toEqual(["1"]);
    expect(page("stale=1")).toEqual({ items: [], total: 0, page: 1, size: 20 });
    // False is no filter, the same as leaving the parameter out.
    expect(ids("stale=false&kev_due=0")).toEqual(ids(""));
    // Paging runs after the filter.
    expect(ids("gate=blocked&include_archived=true&size=1&page=2")).toEqual([
      "3",
    ]);
  });

  it("names the same action-queue filters as the capture registry", () => {
    expect([...Object.values(PROJECT_QUEUE_FILTERS)].sort()).toEqual(
      [...(entry("projects").derived ?? [])].sort(),
    );
  });

  it("filters admin scans by kind and orders by start, falling back to creation", () => {
    const rows: Row[] = [
      {
        id: "1",
        kind: "sbom",
        status: "queued",
        project_name: "x",
        started_at: null,
        created_at: "2026-01-03T00:00:00Z",
      },
      {
        id: "2",
        kind: "source",
        status: "running",
        project_name: "y",
        started_at: "2026-01-02T00:00:00Z",
        created_at: "2026-01-01T00:00:00Z",
      },
    ];
    const ids = (q: string) =>
      (
        (
          answerList(entry("admin-scans"), { items: rows }, q, {
            userId: null,
          }) as Row
        ).items as Row[]
      ).map((r) => r.id);
    expect(ids("")).toEqual(["1", "2"]);
    expect(ids("kind=source")).toEqual(["2"]);
    expect(ids("status=queued&project=X")).toEqual(["1"]);
  });

  it("sorts vulnerabilities with the server's NULL placement per key", () => {
    const rows: Row[] = [
      {
        id: "1",
        cve_id: "C-1",
        severity: "high",
        cvss_score: null,
        epss_score: null,
        sla_due_date: null,
        kev: false,
        reachable: false,
      },
      {
        id: "2",
        cve_id: "C-2",
        severity: "low",
        cvss_score: 5,
        epss_score: 0.2,
        sla_due_date: "2026-01-01T00:00:00Z",
        kev: true,
        reachable: null,
      },
      {
        id: "3",
        cve_id: "C-3",
        severity: "critical",
        cvss_score: 9,
        epss_score: 0.1,
        sla_due_date: "2026-02-01T00:00:00Z",
        kev: false,
        reachable: true,
      },
    ];
    const ids = (q: string) =>
      (
        (
          answerList(
            entry("project-vulnerabilities"),
            { items: rows, severity_distribution: {} },
            q,
            {
              userId: null,
            },
          ) as Row
        ).items as Row[]
      ).map((r) => r.id);
    expect(ids("sort=cvss&order=desc")).toEqual(["3", "2", "1"]);
    expect(ids("sort=cvss&order=asc")).toEqual(["1", "2", "3"]);
    expect(ids("sort=epss&order=asc")).toEqual(["3", "2", "1"]);
    expect(ids("sort=sla_due&order=desc")).toEqual(["3", "2", "1"]);
    expect(ids("sort=priority&order=desc")).toEqual(["2", "3", "1"]);
    expect(ids("sort=reachable&order=desc")).toEqual(["3", "2", "1"]);
    expect(ids("reachable=false")).toEqual(["1"]);
    expect(ids("reachable=true")).toEqual(["3"]);
    expect(ids("min_epss=0.15")).toEqual(["2"]);
    expect(ids("assignee=inactive")).toEqual([]);
  });

  it("counts and keeps the findings segments the way the service does", () => {
    const rows: Row[] = [
      { id: "1", cve_id: "C-1", severity: "critical", kev: true, fixed_version: "2.0" },
      { id: "2", cve_id: "C-2", severity: "high", kev: false, fixed_version: null },
      { id: "3", cve_id: "C-3", severity: "low", kev: true, fixed_version: null },
    ];
    const full = {
      items: rows,
      severity_distribution: {},
      segment_counts: { all: 3 },
      static_demo_derived: { "kev_due=1": ["3"] },
    };
    const body = (q: string) =>
      answerList(entry("project-vulnerabilities"), full, q, {
        userId: null,
      }) as Row;
    const ids = (q: string) => (body(q).items as Row[]).map((r) => r.id);

    expect(body("").segment_counts).toEqual({
      all: 3,
      fix_available: 1,
      no_fix: 2,
      kev: 2,
      critical_high: 2,
    });
    expect(ids("segment=fix_available")).toEqual(["1"]);
    expect(ids("segment=no_fix&sort=cvss")).toEqual(["2", "3"]);
    expect(ids("segment=kev&sort=cvss")).toEqual(["1", "3"]);
    expect(ids("segment=critical_high&sort=cvss")).toEqual(["1", "2"]);
    // The chosen segment is the total, and the counts stay put.
    expect(body("segment=kev").total).toBe(2);
    expect((body("segment=kev").segment_counts as Row).all).toBe(3);
    // Counts follow the other filters, the segment itself excepted.
    expect(body("severity=low").segment_counts).toEqual({
      all: 1,
      fix_available: 0,
      no_fix: 1,
      kev: 1,
      critical_high: 0,
    });
    // KEV deadlines come from the server's stored ids.
    expect(ids("kev_due=1")).toEqual(["3"]);
    // A bundle from before the counts existed answers without them.
    const legacy = answerList(
      entry("project-vulnerabilities"),
      { items: rows, severity_distribution: {} },
      "",
      { userId: null },
    ) as Row;
    expect(legacy).not.toHaveProperty("segment_counts");
    expect(() =>
      answerList(
        entry("project-vulnerabilities"),
        { items: rows, severity_distribution: {} },
        "kev_due=1",
        { userId: null },
      ),
    ).toThrow();
  });

  it("matches the unversioned purl in a component search", () => {
    expect(unversionedPurl("pkg:npm/%40scope/name@1.2.3?arch=x")).toBe(
      "pkg:npm/%40scope/name",
    );
    expect(unversionedPurl("pkg:golang/github.com/gin-gonic/gin@v1.9.0")).toBe(
      "pkg:golang/github.com/gin-gonic/gin",
    );
    expect(unversionedPurl("pkg:npm/x")).toBe("pkg:npm/x");
    expect(unversionedPurl(null)).toBeNull();
  });
});

describe("list engine building blocks", () => {
  it("orders text by code point, as the C collation does", () => {
    const words = [
      "axios",
      "Jinja2",
      "_z",
      "-y",
      "PyYAML",
      "1",
      "é",
      "\u{1F600}",
      "�",
    ];
    expect([...words].sort(compareText)).toEqual([
      "-y",
      "1",
      "Jinja2",
      "PyYAML",
      "_z",
      "axios",
      "é",
      "�",
      "\u{1F600}",
    ]);
    expect(compareText("ab", "a")).toBe(1);
    expect(compareText("a", "ab")).toBe(-1);
  });

  it("reads timestamps to the microsecond and in any offset", () => {
    expect(
      instant("2026-01-01T00:00:00.000002Z")! -
        instant("2026-01-01T00:00:00.000001Z")!,
    ).toBe(1);
    expect(instant("2026-01-01T09:00:00+09:00")).toBe(
      instant("2026-01-01T00:00:00Z"),
    );
    expect(instant("2026-01-01T00:00:00-0130")).toBe(
      instant("2026-01-01T01:30:00Z"),
    );
    expect(instant("2026-01-01")).toBe(instant("2026-01-01T00:00:00Z"));
    expect(instant("not a date")).toBeNull();
    expect(instant(3)).toBeNull();
  });

  it("breaks a tie below the millisecond on the time, not the id", () => {
    const rows = [
      { id: "b", t: "2026-01-01T00:00:00.000100Z" },
      { id: "a", t: "2026-01-01T00:00:00.000200Z" },
      { id: "c", t: "2026-01-01T00:00:00Z" },
    ];
    const sorted = sortRows(rows, [
      { value: (r) => r.t, compare: byInstant, desc: true },
      { value: (r) => r.id, compare: byText, desc: true },
    ]);
    expect(sorted.map((r) => r.id)).toEqual(["a", "b", "c"]);
  });

  it("puts NULL last ascending and first descending unless told otherwise", () => {
    const rows = [{ v: 2 }, { v: null }, { v: 1 }];
    const key = (desc: boolean, nulls?: "first" | "last") =>
      sortRows(rows, [
        { value: (r) => r.v, compare: byNumber, desc, nulls },
      ]).map((r) => r.v);
    expect(key(false)).toEqual([1, 2, null]);
    expect(key(true)).toEqual([null, 2, 1]);
    expect(key(true, "last")).toEqual([2, 1, null]);
    expect(key(false, "first")).toEqual([null, 1, 2]);
    expect(
      sortRows(
        [{ v: null }, { v: undefined }],
        [{ value: (r) => r.v, compare: byNumber }],
      ),
    ).toHaveLength(2);
  });

  it("reads query values the way FastAPI does", () => {
    const q = new Query("?a=1&a=2&b=x+y&c&d=%E2%9C%93&bad=%zz");
    expect(q.get("a")).toBe("2");
    expect(q.all("a")).toEqual(["1", "2"]);
    expect(q.get("b")).toBe("x y");
    expect(q.get("c")).toBe("");
    expect(q.get("d")).toBe("✓");
    expect(q.get("bad")).toBe("%zz");
    expect(boolParam(new Query("x=YES"), "x")).toBe(true);
    expect(boolParam(new Query("x=off"), "x")).toBe(false);
    expect(() => intParam(new Query("n=1.5"), "n", 0)).toThrow(Unsupported);
    expect(() => intParam(new Query("n=0"), "n", 1, { min: 1 })).toThrow(
      Unsupported,
    );
    expect(ilikeContains(null, "a")).toBe(false);
  });

  it("names the first difference between two bodies", () => {
    expect(firstDifference({ a: [1, 2] }, { a: [1, 2] })).toBeNull();
    expect(firstDifference({ a: [1] }, { a: [1, 2] })).toBe(
      "$.a: 1 entries, expected 2",
    );
    expect(firstDifference({ a: 1 }, { b: 1 })).toBe("$: keys a, expected b");
    expect(firstDifference({ a: { b: 1 } }, { a: { b: 2 } })).toBe(
      "$.a.b: 1, expected 2",
    );
  });
});

describe("keyset lists of the findings workflow (unit 2a-14c)", () => {
  it("pages by its own cursor to the end, with no row twice", () => {
    const seen: string[] = [];
    let cursor: string | null = null;
    let pages = 0;
    do {
      const body = answer(
        "project-findings",
        `limit=4&sort=severity${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`,
      );
      seen.push(...(body.items as Row[]).map((r) => String(r.id)));
      cursor = body.next_cursor as string | null;
      pages += 1;
    } while (cursor !== null && pages < 50);
    const all = answer("project-findings", "limit=100&sort=severity");
    expect(seen).toEqual((all.items as Row[]).map((r) => String(r.id)));
    expect(new Set(seen).size).toBe(seen.length);
    expect(pages).toBe(Math.ceil(seen.length / 4));
  });

  it("refuses a cursor it did not make, and filters the screens never send", () => {
    for (const query of [
      "limit=50&cursor=WyJzZXZlcml0eSJd",
      "limit=50&cursor=static:x",
      "limit=101",
      "limit=50&assignee=0b8e7a52-1c55-4c8f-9a43-5f0e1d2c3b4a",
      "limit=50&held=true",
      "limit=50&severity=bogus",
      "limit=50&sort=name",
    ]) {
      expect(() => answer("project-findings", query), query).toThrow(Unsupported);
    }
    expect(() => answer("project-holds", "limit=50&status=bogus")).toThrow(Unsupported);
    expect(() => answer("project-exceptions", "limit=50&cursor=abc")).toThrow(Unsupported);
  });

  it("narrows the project's exceptions to one finding, as the server does", () => {
    const A = "8792011e-df4a-4f66-b87e-6a7ae49f44d6";
    const B = "13ad1a4c-96ce-4087-8d36-517efa60765d";
    const row = (id: string, finding: string | null, status: string, scope: string): Row => ({
      id,
      scope_kind: scope,
      security_finding_id: finding,
      status,
      requested_at: "2026-12-01T00:00:00Z",
    });
    const full: Row = {
      items: [
        row("e1", A, "requested", "finding"),
        row("e2", A, "approved", "finding"),
        row("e3", B, "requested", "finding"),
        row("e4", null, "requested", "group_rule"),
      ],
      next_cursor: null,
    };
    const ask = (list: string, query: string) =>
      (answerList(entry(list), full, query, { userId: null }) as Row).items as Row[];
    const ids = (rows: Row[]) => rows.map((r) => r.id);
    expect(ids(ask("project-exceptions", `limit=50&security_finding_id=${A}&status=requested`))).toEqual(["e1"]);
    expect(ids(ask("project-exceptions", `limit=50&security_finding_id=${A.toUpperCase()}`)).sort()).toEqual(["e1", "e2"]);
    expect(ids(ask("project-exceptions", `limit=50&security_finding_id=${B}&status=approved`))).toEqual([]);
    expect(ids(ask("project-exceptions", `limit=50&security_finding_id=${A}`))).not.toContain("e4");
    expect(ids(ask("project-exceptions", "limit=50&status=requested")).sort()).toEqual(["e1", "e3", "e4"]);
    // A value that is no id is refused, as the server answers 422; a group
    // list has no such filter.
    expect(() => ask("project-exceptions", "limit=50&security_finding_id=nope")).toThrow(Unsupported);
    expect(() => ask("group-exceptions", `limit=50&security_finding_id=${A}`)).toThrow(Unsupported);
  });

  it("compares only whether a keyset list has a next page", () => {
    const record = FIXTURE.records.find(
      (r) => r.list === "project-findings" && r.query === "limit=3&sort=severity",
    )!;
    expect((record.body as Row).next_cursor).toEqual(expect.any(String));
    const entries = [entry("project-findings")];
    const ok = verifySamples({ ...fixtureInput([record]), entries });
    expect(ok.failures).toEqual([]);
    const other = { ...record, body: { ...(record.body as Row), next_cursor: "another-encoding" } };
    expect(verifySamples({ ...fixtureInput([other]), entries }).failures).toEqual([]);
    const ended = { ...record, body: { ...(record.body as Row), next_cursor: null } };
    expect(verifySamples({ ...fixtureInput([ended]), entries }).failures[0]).toContain(
      "next_cursor",
    );
  });

  function withRows(list: string, edit: (rows: Row[]) => Row[]): Row {
    const { full } = fullOf(list);
    return { ...full, items: edit(structuredClone(full.items as Row[])) };
  }
  const ids = (body: unknown) => ((body as Row).items as Row[]).map((r) => r.id);

  it("folds the secondary source away unless asked, and reads no status as none", () => {
    const full = withRows("project-findings", (rows) => {
      rows[0].secondary_source = true;
      rows[1].status = null;
      return rows;
    });
    const first = (full.items as Row[])[0].id;
    const second = (full.items as Row[])[1].id;
    const ask = (query: string) =>
      answerList(entry("project-findings"), full, query, { userId: null });
    expect(ids(ask("limit=100&sort=severity"))).not.toContain(first);
    expect(ids(ask("include_secondary=true&limit=100&sort=severity"))).toContain(first);
    expect(ids(ask("limit=100&sort=severity&status=none"))).toEqual([second]);
    expect(ids(ask("limit=100&sort=severity&status=new"))).not.toContain(second);
  });

  it("orders holds and exceptions newest first whatever order the rows came in", () => {
    for (const [list, time] of [
      ["project-holds", "created_at"],
      ["project-exceptions", "requested_at"],
      ["group-exceptions", "requested_at"],
    ] as const) {
      const full = withRows(list, (rows) => {
        const extra: Row = { ...rows[0], id: "00000000-0000-4000-8000-000000000000" };
        extra[time] = "2030-01-01T00:00:00Z";
        return [...rows, extra];
      });
      const body = answerList(entry(list), full, "limit=50", { userId: null }) as Row;
      const times = ((body.items as Row[]).map((r) => String(r[time])));
      expect(times[0], list).toBe("2030-01-01T00:00:00Z");
      expect([...times].sort().reverse(), list).toEqual(times);
    }
  });
});


describe("unused filters count from the capture, not from today", () => {
  const capturedAt = "2026-12-10T00:00:00Z";
  const user = (id: string, last: string | null) => ({
    id,
    created_at: "2026-01-01T00:00:00Z",
    last_activity_at: last,
  });
  const users = {
    items: [
      // Exactly 90 days before the capture: not older than the limit.
      user("at-limit", "2026-09-11T00:00:00Z"),
      user("older", "2026-09-10T23:59:59.999999Z"),
      user("oldest", "2026-01-02T00:00:00Z"),
      user("recent", "2026-12-09T00:00:00Z"),
      user("never", null),
    ],
  };
  const ids = (body: unknown) =>
    ((body as Row).items as Row[]).map((r) => r.id);
  const ask = (list: string, full: Row, query: string) =>
    answerList(entry(list), full, query, { userId: null, capturedAt });

  it("lists accounts unused longer than the limit, oldest first", () => {
    expect(ids(ask("admin-users", users, "activity=unused"))).toEqual([
      "oldest",
      "older",
    ]);
    expect(ids(ask("admin-users", users, "activity=never"))).toEqual([
      "never",
    ]);
  });

  it("breaks a tie on the activity time by id", () => {
    const tied = {
      items: ["c", "a", "b"].map((id) => user(id, "2026-01-02T00:00:00Z")),
    };
    expect(ids(ask("admin-users", tied, "activity=unused"))).toEqual([
      "a",
      "b",
      "c",
    ]);
  });

  it("refuses what the server answers 422, and bundles without the field", () => {
    expect(() => ask("admin-users", users, "unused_days=30")).toThrow(
      Unsupported,
    );
    expect(() =>
      ask("admin-users", { items: [{ id: "x" }] }, "activity=never"),
    ).toThrow(Unsupported);
    expect(() =>
      answerList(entry("admin-users"), users, "activity=unused", {
        userId: null,
      }),
    ).toThrow(Unsupported);
  });

  it("lists working keys that were not used, leaving revoked and expired out", () => {
    const key = (id: string, over: Partial<Row>) => ({
      id,
      created_at: "2026-01-01T00:00:00Z",
      last_used_at: null,
      expires_at: null,
      revoked_at: null,
      ...over,
    });
    const keys = {
      items: [
        key("never-used-old", {}),
        key("never-used-new", { created_at: "2026-12-01T00:00:00Z" }),
        key("used-recently", { last_used_at: "2026-12-09T00:00:00Z" }),
        key("used-long-ago", { last_used_at: "2026-02-01T00:00:00Z" }),
        key("expired", { expires_at: "2026-12-09T00:00:00Z" }),
        key("revoked", { revoked_at: "2026-12-09T00:00:00Z" }),
        key("expires-later", { expires_at: "2027-12-09T00:00:00Z" }),
        // Exactly 90 days before the capture: not older than the limit.
        key("at-limit", { last_used_at: "2026-09-11T00:00:00Z" }),
        key("never-used-at-limit", { created_at: "2026-09-11T00:00:00Z" }),
      ],
    };
    expect(ids(ask("api-keys", keys, "unused_days=90"))).toEqual([
      "never-used-old",
      "used-long-ago",
      "expires-later",
    ]);
  });
});
