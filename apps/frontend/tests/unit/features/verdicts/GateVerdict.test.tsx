// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The verdict page and history (unit 4-17): the four states, the generic
 * not-found page for a hidden or missing verdict, the excepted mark and the
 * links to what a failing gate counted.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { filtersFromAddress } from "@/features/projects/devsecops/gateFilter";
import { DEFAULT_FILTERS } from "@/features/projects/devsecops/findingsApi";
import { findingLinks, severitiesAtOrAbove } from "@/features/verdicts/findingLinks";
import { GateVerdictPage } from "@/features/verdicts/GateVerdictPage";
import type { VerdictCheck, VerdictDetail } from "@/features/verdicts/verdictsApi";
import { VerdictsView } from "@/features/verdicts/VerdictsView";
import { api } from "@/lib/api";
import { ProblemError } from "@/lib/problem";
import { useAuthStore } from "@/stores/authStore";

const zero = { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 };

function check(patch: Partial<VerdictCheck> = {}): VerdictCheck {
  return {
    check_type: "sast",
    state: "violation",
    verdict: "fail",
    decides_overall: true,
    counts: { ...zero, high: 2 },
    excepted_counts: { ...zero, critical: 1 },
    excepted_count: 1,
    blocking_count: 2,
    policy: {
      block_severity: "high",
      enforcement_mode: "block",
      missing_run_mode: "failed",
      commit_status_enforcement_mode: "block",
      commit_status_observe_reason: null,
    },
    scan_id: null,
    run_ids: [],
    reason_codes: [],
    ...patch,
  };
}

const verdict: VerdictDetail = {
  id: "v2",
  project_id: "p1",
  commit_sha: "a".repeat(40),
  status_name: "bomlens-portal/demo",
  is_head: false,
  overall: "fail",
  target_state: "failure",
  posted: false,
  delivery_state: "failed",
  reason: "host_refused",
  failed_checks: ["sast"],
  excepted_count: 1,
  created_at: "2026-12-20T00:00:00Z",
  description: "Blocked: sast 2 findings",
  sha_source: "caller",
  evidence_scan_id: "s1",
  evidence_run_ids: [],
  checks: [check()],
};

let features: Record<string, boolean>;
let detail: () => unknown;
let list: () => unknown;

function problem(status: number) {
  return new ProblemError("x", { status, title: "x", detail: "x", problem: null });
}

beforeEach(() => {
  features = { gate_verdicts: true, security_finding_states: true };
  detail = () => ({ data: verdict });
  list = () => ({ data: { items: [verdict], total: 1, page: 1, page_size: 25 } });
  vi.restoreAllMocks();
  vi.spyOn(api, "get").mockImplementation((async (url: string) => {
    if (url === "/v1/about") return { data: { features, documents: [] } };
    if (url === "/v1/projects/p1/gate-verdicts") return list();
    if (url === "/v1/projects/p1/gate-verdicts/v2") return detail();
    throw problem(404);
  }) as typeof api.get);
});
afterEach(cleanup);

function mount(
  node: React.ReactNode,
  path = "/projects/p1/gate-verdicts/v2",
  retrying = false,
) {
  // `retrying` leaves the client retrying at once, to see what is asked again.
  const client = new QueryClient({
    defaultOptions: { queries: retrying ? { retryDelay: 0 } : { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path="/projects/:id/gate-verdicts/:verdictId" element={node} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("GateVerdictPage", () => {
  it("lists every ref the commit was asked for", async () => {
    detail = () => ({
      data: {
        ...verdict,
        ref: "refs/heads/main",
        asked_refs: ["refs/heads/feature", null, "refs/heads/main"],
      },
    });
    mount(<GateVerdictPage />);
    const page = await screen.findByTestId("verdict-page");
    expect(within(page).getByTestId("verdict-ref").textContent).toBe("refs/heads/main");
    const asked = within(page).getByTestId("verdict-asked-refs");
    expect(within(asked).getAllByRole("listitem").map((item) => item.textContent)).toEqual([
      "refs/heads/feature",
      "A request without a full branch or tag name (ref)",
      "refs/heads/main",
    ]);
    expect(asked.textContent).toContain("worst result");
  });

  describe("with the result of each ref", () => {
    const refs = {
      ...verdict,
      is_head: true,
      asked_refs: ["refs/heads/feature", "refs/heads/main"],
      ref_results: [
        { ref: "refs/heads/feature", state: "failure" as const, scan_id: null, kept: false },
        { ref: "refs/heads/main", state: "success" as const, scan_id: "s1", kept: true },
      ],
    };

    it("names them, and the ref the next verdict leaves out", async () => {
      detail = () => ({ data: refs });
      mount(<GateVerdictPage />);
      const [feature, main] = within(await screen.findByTestId("verdict-asked-refs")).getAllByRole(
        "listitem",
      );
      expect(within(feature).getByTestId("verdict-ref-state")).toHaveTextContent("Failed");
      expect(within(feature).getByTestId("verdict-ref-dropped")).toBeTruthy();
      expect(within(main).getByTestId("verdict-ref-state")).toHaveTextContent("Passed");
      expect(within(main).queryByTestId("verdict-ref-dropped")).toBeNull();
    });

    it.each([
      [false, true, false],
      [true, false, false],
      [true, true, true],
    ])("lets a super admin (%s) start the list of the one in force (%s) anew", async (admin, head, offered) => {
      useAuthStore.getState().setUser({ id: "u1", isSuperuser: admin, teams: [] } as never);
      detail = () => ({ data: { ...refs, is_head: head } });
      mount(<GateVerdictPage />);
      await screen.findByTestId("verdict-asked-refs");
      expect(screen.queryByTestId("verdict-clear-refs") !== null).toBe(offered);
    });

    it("opens the new verdict, or stays with the reason", async () => {
      useAuthStore.getState().setUser({ id: "u1", isSuperuser: true, teams: [] } as never);
      detail = () => ({ data: refs });
      const post = vi.spyOn(api, "post").mockRejectedValueOnce(problem(409));
      mount(<GateVerdictPage />);
      await userEvent.click(await screen.findByTestId("verdict-clear-refs"));
      await userEvent.click(screen.getByTestId("verdict-clear-confirm"));
      expect(await screen.findByTestId("verdict-clear-error")).toBeTruthy();
      post.mockResolvedValueOnce({ data: { id: "v3" } });
      await userEvent.click(screen.getByTestId("verdict-clear-confirm"));
      await waitFor(() =>
        expect(vi.mocked(api.get).mock.calls.map(([url]) => url)).toContain(
          "/v1/projects/p1/gate-verdicts/v3",
        ),
      );
      expect(post.mock.calls.map(([url]) => url)).toEqual([
        "/v1/projects/p1/gate-verdicts/v2/clear-refs",
        "/v1/projects/p1/gate-verdicts/v2/clear-refs",
      ]);
    });
  });

  it("does not list a single ref twice", async () => {
    detail = () => ({
      data: { ...verdict, ref: "refs/heads/main", asked_refs: ["refs/heads/main"] },
    });
    mount(<GateVerdictPage />);
    const page = await screen.findByTestId("verdict-page");
    expect(within(page).queryByTestId("verdict-asked-refs")).toBeNull();
  });

  it("draws the gates, the excepted mark, the delivery and the history", async () => {
    mount(<GateVerdictPage />);
    const page = await screen.findByTestId("verdict-page");
    expect(within(page).getByTestId("verdict-superseded")).toBeTruthy();
    expect(within(page).getByTestId("verdict-delivery").textContent).toContain(
      "the host refused the status",
    );
    expect(within(page).getByTestId("verdict-ref").textContent).toContain(
      "No full branch or tag name (ref) was given",
    );
    expect(within(page).queryByTestId("verdict-asked-refs")).toBeNull();
    const row = within(page).getByTestId("verdict-gate");
    expect(row.getAttribute("data-failed")).toBe("true");
    expect(within(row).getByTestId("verdict-excepted").getAttribute("data-count")).toBe("1");
    expect(within(row).getByTestId("verdict-link-findings").getAttribute("href")).toBe(
      "/projects/p1?tab=devsecops&view=findings&gate_check=sast&gate_severity=critical,high",
    );
    const history = await within(page).findByTestId("verdict-history");
    expect(within(history).getByTestId("verdict-row").getAttribute("aria-current")).toBe("true");
  });

  it("says in one line why it blocks, above the status text", async () => {
    mount(<GateVerdictPage />);
    const reason = await screen.findByTestId("verdict-reason");
    expect(reason.textContent).toBe(
      "Blocked by SAST (2 finding(s) at or above High, 1 released by exception).",
    );
    expect(screen.queryByTestId("verdict-reevaluation-note")).toBeNull();
  });

  it("names the reason left when an exception released every finding", async () => {
    // The flow check: two criticals released, a forbidden license left.
    detail = () => ({
      data: {
        ...verdict,
        excepted_count: 2,
        checks: [
          check({
            check_type: "sca",
            counts: zero,
            excepted_count: 2,
            blocking_count: 0,
            reason_codes: ["forbidden_license"],
          }),
        ],
      },
    });
    mount(<GateVerdictPage />);
    const row = await screen.findByTestId("verdict-gate");
    expect(row.textContent).not.toContain("Findings at the blocking level");
    expect(row.textContent).toContain("another reason blocks");
    expect(screen.getByTestId("verdict-reason").textContent).toBe(
      "Blocked by SCA (Forbidden license, 2 released by exception).",
    );
  });

  it("names the findings that count by their priority", async () => {
    const base = check();
    const gate = check({
      excepted_count: 0,
      blocking_count: 3,
      priority_blocking_count: 1,
      policy: { ...base.policy, block_priority: "urgent" },
    });
    detail = () => ({ data: { ...verdict, checks: [gate] } });
    mount(<GateVerdictPage />);
    expect((await screen.findByTestId("verdict-reason")).textContent).toBe(
      "Blocked by SAST (2 finding(s) at or above High, 1 finding(s) at priority Urgent or above).",
    );
    expect(screen.getByTestId("verdict-gate").textContent).toContain("from priority Urgent");
    // Such a finding can have any severity, so the link leaves none out.
    expect(findingLinks("p1", gate, true)[0].to).toContain(
      "gate_severity=critical,high,medium,unknown,low,info",
    );
  });

  it("leaves the severity out of the reason when only the priority blocks", async () => {
    const base = check();
    detail = () => ({
      data: {
        ...verdict,
        checks: [
          check({
            excepted_count: 0,
            blocking_count: 1,
            priority_blocking_count: 1,
            policy: { ...base.policy, block_priority: "high" },
          }),
        ],
      },
    });
    mount(<GateVerdictPage />);
    expect((await screen.findByTestId("verdict-reason")).textContent).toBe(
      "Blocked by SAST (1 finding(s) at priority High or above).",
    );
  });

  it.each([
    [
      "processing",
      "pending",
      "priority_pending",
      "Waiting for SAST (2 finding(s) have no priority yet; it is being computed).",
    ],
    [
      "no_run",
      "fail",
      "priority_unavailable",
      "Blocked by SAST (2 finding(s) have no priority to judge; stored priorities are turned off).",
    ],
  ] as const)("says a priority is missing (%s)", async (state, result, code, text) => {
    const base = check();
    detail = () => ({
      data: {
        ...verdict,
        overall: result,
        checks: [
          check({
            state,
            verdict: result,
            excepted_count: 0,
            blocking_count: 0,
            priority_unjudged_count: 2,
            reason_codes: [code],
            policy: { ...base.policy, block_priority: "urgent" },
          }),
        ],
      },
    });
    mount(<GateVerdictPage />);
    expect((await screen.findByTestId("verdict-reason")).textContent).toBe(text);
  });

  it("does not name the scope exclusion as a reason to block", async () => {
    detail = () => ({
      data: {
        ...verdict,
        checks: [
          check({
            check_type: "sca",
            excepted_count: 0,
            blocking_count: 0,
            reason_codes: ["forbidden_license", "scope_excluded"],
            excluded_component_count: 2,
          }),
        ],
      },
    });
    mount(<GateVerdictPage />);
    expect((await screen.findByTestId("verdict-reason")).textContent).toBe(
      "Blocked by SCA (Forbidden license).",
    );
  });

  it.each([
    ["passed", { state: "pass", verdict: "pass" }],
    ["were still waiting", { state: "processing", verdict: "pending" }],
  ] as const)(
    "says the evidence was removed when the verdict fails but its gates %s",
    async (_, result) => {
      detail = () => ({
        data: {
          ...verdict,
          overall: "fail",
          target_state: "failure",
          excepted_count: 0,
          checks: [check({ ...result, blocking_count: 0, excepted_count: 0 })],
        },
      });
      mount(<GateVerdictPage />);
      const reason = (await screen.findByTestId("verdict-reason")).textContent;
      expect(reason).toContain("the scan or runs this verdict was judged on were removed");
      expect(reason).not.toContain("passed");
      expect(reason).not.toContain("Waiting");
    },
  );

  it("says a commit without a scan or an upload waits for one", async () => {
    detail = () => ({
      data: {
        ...verdict,
        overall: "pending",
        target_state: "pending",
        excepted_count: 0,
        checks: [
          check({
            state: "no_run",
            verdict: "fail",
            blocking_count: 0,
            excepted_count: 0,
            policy: { ...check({}).policy, commit_status_enforcement_mode: "observe" },
          }),
        ],
      },
    });
    mount(<GateVerdictPage />);
    const reason = (await screen.findByTestId("verdict-reason")).textContent;
    expect(reason).toContain("no finished scan or upload");
    expect(reason).not.toContain("passed");
  });

  it("says why the last re-evaluation left the verdict", async () => {
    detail = () => ({ data: { ...verdict, reevaluation_note: "scan_commit_changed" } });
    mount(<GateVerdictPage />);
    const note = await screen.findByTestId("verdict-reevaluation-note");
    expect(note.textContent).toContain("no longer records this commit");
  });

  it("says a verdict passed and what was released", async () => {
    detail = () => ({
      data: {
        ...verdict,
        overall: "pass",
        checks: [check({ state: "pass", verdict: "pass", blocking_count: 0 })],
      },
    });
    mount(<GateVerdictPage />);
    expect((await screen.findByTestId("verdict-reason")).textContent).toBe(
      "Every deciding gate passed; 1 result(s) released by exception.",
    );
  });

  it("says how many scope-excluded components were left out", async () => {
    detail = () => ({
      data: {
        ...verdict,
        checks: [
          check({
            check_type: "sca",
            reason_codes: ["scope_excluded"],
            excluded_component_count: 2,
          }),
        ],
      },
    });
    mount(<GateVerdictPage />);
    const row = await screen.findByTestId("verdict-gate");
    expect(row.textContent).toContain("Scope-excluded components left out: 2");
  });

  it("shows the loading state while the verdict is on its way", async () => {
    detail = () => new Promise(() => {});
    mount(<GateVerdictPage />);
    expect(await screen.findByTestId("verdict-loading")).toBeTruthy();
    expect(screen.queryByTestId("verdict-page")).toBeNull();
  });

  it.each([404, 422])("draws the generic not-found page for %i", async (status) => {
    detail = () => {
      throw problem(status);
    };
    mount(<GateVerdictPage />);
    expect(await screen.findByTestId("not-found-page")).toBeTruthy();
    expect(screen.queryByTestId("verdict-error")).toBeNull();
  });

  it("draws the not-found page while verdicts are off, without asking", async () => {
    features = { gate_verdicts: false };
    mount(<GateVerdictPage />);
    expect(await screen.findByTestId("not-found-page")).toBeTruthy();
    expect(vi.mocked(api.get)).not.toHaveBeenCalledWith(
      "/v1/projects/p1/gate-verdicts/v2",
    );
  });

  it("says a failed read is a failure, not an absent verdict", async () => {
    detail = () => {
      throw problem(500);
    };
    mount(<GateVerdictPage />);
    expect(await screen.findByTestId("verdict-error")).toBeTruthy();
    expect(screen.queryByTestId("not-found-page")).toBeNull();
  });

  it("marks nothing where no exception released a finding", async () => {
    detail = () => ({
      data: { ...verdict, excepted_count: 0, checks: [check({ excepted_count: 0 })] },
    });
    list = () => ({
      data: { items: [{ ...verdict, excepted_count: 0 }], total: 1, page: 1, page_size: 50 },
    });
    mount(<GateVerdictPage />);
    await screen.findByTestId("verdict-history");
    expect(screen.queryByTestId("verdict-excepted")).toBeNull();
  });

  it.each(["warn", "observe"] as const)(
    "shows a failing %s gate as not deciding, without the red label",
    async (mode) => {
      const base = check();
      detail = () => ({
        data: {
          ...verdict,
          checks: [
            check({
              policy: {
                ...base.policy,
                enforcement_mode: mode,
                commit_status_enforcement_mode: mode,
              },
            }),
          ],
        },
      });
      mount(<GateVerdictPage />);
      const row = await screen.findByTestId("verdict-gate");
      expect(row.getAttribute("data-failed")).toBe("false");
      expect(within(row).getByTestId("verdict-not-deciding").getAttribute("data-tone")).toBe(
        "neutral",
      );
    },
  );

  it("shows an upload gate capped for the commit status as not deciding", async () => {
    const base = check();
    detail = () => ({
      data: {
        ...verdict,
        checks: [check({ policy: { ...base.policy, commit_status_enforcement_mode: "observe" } })],
      },
    });
    mount(<GateVerdictPage />);
    const row = await screen.findByTestId("verdict-gate");
    expect(within(row).getByTestId("verdict-not-deciding")).toBeTruthy();
  });

  it("says under each link what it leaves out", async () => {
    mount(<GateVerdictPage />);
    const row = await screen.findByTestId("verdict-gate");
    expect(within(row).getByTestId("verdict-note-findings").textContent).toContain("exception");
  });

  it.each([404, 422])("asks once for a verdict that answers %i", async (status) => {
    detail = () => {
      throw problem(status);
    };
    mount(<GateVerdictPage />, undefined, true);
    expect(await screen.findByTestId("not-found-page")).toBeTruthy();
    const calls = vi.mocked(api.get).mock.calls.filter(([url]) => url.endsWith("/v2"));
    expect(calls).toHaveLength(1);
  });

  it("draws the empty state of a verdict with no gates", async () => {
    detail = () => ({ data: { ...verdict, checks: [] } });
    mount(<GateVerdictPage />);
    expect(await screen.findByTestId("verdict-no-gates")).toBeTruthy();
  });
});

describe("VerdictsView", () => {
  it("lists the verdict in force per commit", async () => {
    mount(<VerdictsView projectId="p1" available />);
    expect(await screen.findByTestId("verdicts-table")).toBeTruthy();
    expect(vi.mocked(api.get)).toHaveBeenCalledWith("/v1/projects/p1/gate-verdicts", {
      params: { page: 1, page_size: 25, heads_only: true },
    });
  });

  it("has an empty, an error and a loading state", async () => {
    list = () => ({ data: { items: [], total: 0, page: 1, page_size: 25 } });
    mount(<VerdictsView projectId="p1" available />);
    expect(await screen.findByTestId("verdicts-empty")).toBeTruthy();
    cleanup();
    list = () => {
      throw problem(500);
    };
    mount(<VerdictsView projectId="p1" available />);
    expect(await screen.findByTestId("verdicts-error")).toBeTruthy();
    cleanup();
    list = () => new Promise(() => {});
    mount(<VerdictsView projectId="p1" available />);
    expect(await screen.findByTestId("verdicts-loading")).toBeTruthy();
  });

  it("says so and asks nothing while verdicts are off", async () => {
    mount(<VerdictsView projectId="p1" available={false} />);
    expect(await screen.findByTestId("verdicts-unavailable")).toBeTruthy();
    expect(vi.mocked(api.get)).not.toHaveBeenCalled();
  });

  it("pages", async () => {
    list = () => ({ data: { items: [verdict], total: 30, page: 1, page_size: 25 } });
    mount(<VerdictsView projectId="p1" available />);
    await userEvent.click(await screen.findByTestId("verdicts-next"));
    expect(vi.mocked(api.get)).toHaveBeenCalledWith("/v1/projects/p1/gate-verdicts", {
      params: { page: 2, page_size: 25, heads_only: true },
    });
  });
});

describe("the links of a gate", () => {
  it("orders severities as the gate does, unknown as medium", () => {
    expect(severitiesAtOrAbove("critical")).toEqual(["critical"]);
    expect(severitiesAtOrAbove("medium")).toEqual(["critical", "high", "medium", "unknown"]);
  });

  it("sends SCA to the vulnerabilities and licences, uploads to the findings", () => {
    const sca = findingLinks(
      "p1",
      check({ check_type: "sca", reason_codes: ["forbidden_license"], excepted_count: 0 }),
      false,
    );
    expect(sca.map((l) => l.kind)).toEqual(["vulnerabilities", "licenses"]);
    expect(findingLinks("p1", check(), false)).toEqual([]);
  });

  it("offers no findings link for a gate that does not block anything", () => {
    const links = findingLinks(
      "p1",
      check({ state: "pass", blocking_count: 0, excepted_count: 0 }),
      true,
    );
    expect(links).toEqual([]);
  });

  it("offers no findings link for a violation that counts no blocking finding", () => {
    // SCA can be a violation for its licences alone.
    const links = findingLinks(
      "p1",
      check({ check_type: "sca", blocking_count: 0, excepted_count: 0 }),
      true,
    );
    expect(links).toEqual([]);
  });

  it("reads the address into the findings filter, ignoring unknown values", () => {
    const filters = filtersFromAddress(
      new URLSearchParams("gate_check=sast&gate_severity=critical,bogus"),
    );
    expect(filters.check_type).toEqual(["sast"]);
    expect(filters.severity).toEqual(["critical"]);
    expect(filters.excepted).toBe(false);
    expect(filtersFromAddress(new URLSearchParams("gate_check=bogus"))).toEqual(
      DEFAULT_FILTERS,
    );
  });
});
