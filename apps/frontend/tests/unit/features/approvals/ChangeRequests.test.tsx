// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The change requests tab: what each kind would change, who may act, and the
 * server's reason on screen when a decision is refused.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, useLocation } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ToastProvider } from "@/components/primer/toast";
import { ApprovalsPage } from "@/features/approvals/ApprovalsPage";
import { changeRows } from "@/features/approvals/changeRequests/changeRows";
import { api } from "@/lib/api";
import type { ChangeRequest, ChangeRequestKind } from "@/lib/changeRequestsApi";
import i18n from "@/lib/i18n";
import { ProblemError } from "@/lib/problem";
import { useAuthStore, type AuthUser } from "@/stores/authStore";

const t = i18n.getFixedT("en", "approvals");

function request(
  kind: ChangeRequestKind,
  payload: Record<string, unknown>,
  extra: Partial<ChangeRequest> = {},
): ChangeRequest {
  return {
    id: "cr1",
    organization_id: "o1",
    group_id: "g1",
    target_kind: kind,
    target_id: "g1",
    target_key: "sast",
    payload,
    base_revision: 3,
    classification: "loosening",
    state: "pending",
    justification: "because",
    requested_by_user_id: "u1",
    decided_by_user_id: null,
    decision_note: null,
    closed_at: null,
    expires_at: "2027-01-01T00:00:00Z",
    created_at: "2026-12-19T00:00:00Z",
    target_name: "Platform",
    target_project_name: null,
    requested_by_name: "Kim Admin",
    ...extra,
  };
}

const pairs = (row: ChangeRequest) =>
  changeRows(row, t).map((r) => [r.field, r.before, r.after]);

describe("changeRows", () => {
  it("reads a check policy, with inherit where a side says nothing", () => {
    const row = request("check_policy", {
      previous: { enforcement_mode: "warn", block_severity: null, missing_run_mode: null },
      values: { enforcement_mode: "observe", block_severity: null, missing_run_mode: null },
    });
    expect(pairs(row)).toEqual([["enforcement_mode", "Warn", "Observe"]]);
  });

  it("reads a removed row as inherited", () => {
    const row = request("check_policy", {
      previous: { block_severity: "high" },
      values: null,
    });
    expect(pairs(row)).toEqual([["block_severity", "High", "Inherited"]]);
  });

  it("reads the gate thresholds", () => {
    const row = request("gate_policy", {
      previous: { malicious_blocks: true, approval_required_statuses: ["suppressed"] },
      values: { malicious_blocks: false, approval_required_statuses: [] },
    });
    expect(pairs(row).map((p) => p[0])).toEqual([
      "malicious_blocks",
      "approval_required_statuses",
    ]);
    expect(pairs(row)[0]).toEqual(["malicious_blocks", "Yes", "No"]);
    expect(pairs(row)[1][2]).toBe("None");
  });

  it("reads a setting, a declaration and a baseline key", () => {
    expect(
      pairs(
        request("org_setting", {
          changes: { policy_change_approval: "off" },
          previous: { policy_change_approval: "all" },
        }),
      ),
    ).toEqual([["policy_change_approval", "All changes", "Off"]]);
    expect(
      pairs(
        request("not_applicable", {
          not_applicable: true,
          reason: "no api",
          previous: { not_applicable: false, reason: null },
        }),
      )[0],
    ).toEqual(["not_applicable", "No", "Yes"]);
    expect(
      pairs(request("baseline_key", { operation: "revoke", previous_api_key_id: "k1" })),
    ).toEqual([["api_key_id", "k1", "None"]]);
  });

  const marked = (row: ChangeRequest) =>
    changeRows(row, t).filter((r) => r.loosened).map((r) => r.field);

  it("reads a priority threshold in the words of the tiers", () => {
    const cleared = request("check_policy", {
      previous: { block_priority: "high" },
      values: { block_severity: null },
      loosened: [{ group_id: "g1", field: "block_priority", before: "high", after: null }],
    });
    expect(pairs(cleared)).toEqual([["block_priority", "High", "Inherited"]]);
    expect(changeRows(cleared, t)[0].label).toBe("Blocking priority");
    expect(changeRows(cleared, i18n.getFixedT("ko", "approvals"))[0].label).toBe(
      "차단 우선순위",
    );
  });

  it("marks the loosened field of a request that also tightens another", () => {
    const row = request("check_policy", {
      previous: { enforcement_mode: "warn", block_priority: "high" },
      values: { enforcement_mode: "block" },
      loosened: [{ group_id: "g1", field: "block_priority", before: "high", after: null }],
    });
    expect(pairs(row)).toEqual([
      ["enforcement_mode", "Warn", "Block"],
      ["block_priority", "High", "Inherited"],
    ]);
    expect(marked(row)).toEqual(["block_priority"]);
  });

  it("shows a loosened field this build does not know, for any kind", () => {
    const loosened = [
      { group_id: "g1", field: "future_field", before: "strict", after: "loose" },
      { group_id: "g2", field: "future_field", before: "strict", after: "loose" },
      { group_id: null, before: "nameless" },
    ];
    for (const kind of [
      "check_policy",
      "gate_policy",
      "org_setting",
      "service_attribute",
      "new_kind" as ChangeRequestKind,
    ] as const) {
      const row = request(kind, { previous: {}, values: {}, changes: {}, loosened });
      expect(pairs(row)).toEqual([["future_field", "strict", "loose"]]);
      expect(changeRows(row, t)[0].label).toBe("future_field");
      expect(marked(row)).toEqual(["future_field"]);
    }
    // Without the list too: the values themselves name it.
    const values = request("check_policy", {
      previous: { future_field: "strict" },
      values: {},
    });
    expect(pairs(values)).toEqual([["future_field", "strict", "Inherited"]]);
  });

  it("does not repeat a field the server names differently", () => {
    const key = request("baseline_key", {
      operation: "revoke",
      previous_api_key_id: "k1",
      loosened: [{ group_id: "g1", field: "baseline_key", before: "k1", after: null }],
    });
    expect(pairs(key)).toEqual([["api_key_id", "k1", "None"]]);
    expect(marked(key)).toEqual(["api_key_id"]);
    const link = request("service_link", {
      previous: ["internet/production"],
      next: [],
      loosened: [{ group_id: "g1", field: "service_contexts", before: "a", after: "b" }],
    });
    expect(marked(link)).toEqual(["service_context"]);
    expect(pairs(link)).toHaveLength(1);
  });

  it("names the components whose source match evidence would go", () => {
    const row = request("source_match", {
      component_count: 4,
      components: [
        { purl: "pkg:github/x/zlib@1", name: "zlib", version: "1", licenses: ["Zlib", "MIT"] },
        { purl: "pkg:github/x/bare", name: "bare", version: "", licenses: [] },
      ],
    });
    expect(pairs(row)).toEqual([
      ["source_match_blocking", "Nothing", "Nothing"],
      ["source_match_components", "zlib 1 (Zlib, MIT); bare; and 2 more", "None"],
    ]);
    expect(changeRows(row, t)[1].label).toBe(
      "Components still judged from an earlier source match",
    );
    const all = request("source_match", { components: [{ name: "zlib", version: "1" }] });
    expect(pairs(all)[1]).toEqual(["source_match_components", "zlib 1", "None"]);
  });

  it("says first how many components of a source match block and why", () => {
    const row = request("source_match", {
      component_count: 9,
      blocking_count: 4,
      components: [
        { name: "evil", version: "1", licenses: ["MIT"], malicious: true },
        {
          name: "copyleft",
          version: "2",
          licenses: ["AGPL-3.0-only", "MIT"],
          forbidden_licenses: ["AGPL-3.0-only"],
          critical_cves: ["CVE-2026-1"],
          critical_cve_count: 3,
        },
        { name: "fine", version: "3", licenses: ["MIT"], forbidden_licenses: [] },
      ],
    });
    expect(pairs(row)[0]).toEqual([
      "source_match_blocking",
      "4 in all: evil 1 (known-malicious package); " +
        "copyleft 2 (forbidden license AGPL-3.0-only, critical CVE-2026-1, and 2 more); and 2 more",
      "Nothing",
    ]);
    expect(pairs(row)[1][1]).toBe(
      "evil 1 (MIT); copyleft 2 (AGPL-3.0-only, MIT); fine 3 (MIT); and 6 more",
    );
  });

  it("reads a service change and a project link", () => {
    expect(
      pairs(
        request("service_attribute", {
          changes: { exposure: "internal" },
          previous: { exposure: "internet" },
        }),
      ),
    ).toEqual([["exposure", "Internet", "Internal"]]);
    expect(
      pairs(
        request("service_link", {
          previous: ["internet/production"],
          next: [],
        }),
      ),
    ).toEqual([["service_context", "Internet / Production", "None"]]);
  });
});

let features: Record<string, boolean>;
let pending: ChangeRequest[];
let revision: number;
/** The group's members as the server lists them: direct and by cascade. */
let members: { direct: unknown[]; inherited: unknown[] };

const member = (id: string, role: string, name = id) => ({
  user_id: id,
  full_name: name,
  email: `${id}@example.com`,
  role,
});

beforeEach(() => {
  features = { change_requests: true, check_policies: true };
  pending = [
    request("check_policy", {
      check_type: "sast",
      previous: { enforcement_mode: "warn" },
      values: { enforcement_mode: "observe" },
    }),
  ];
  revision = 3;
  members = {
    direct: [member("u1", "group_admin", "Kim Admin"), member("u2", "group_admin")],
    inherited: [],
  };
  vi.restoreAllMocks();
  vi.spyOn(api, "get").mockImplementation((async (url: string) => {
    if (url === "/v1/about") return { data: { features, documents: [] } };
    if (url === "/v1/change-requests") {
      return { data: { items: pending, total: pending.length } };
    }
    if (url === "/v1/change-requests/cr1") return { data: pending[0] };
    if (url === "/v1/check-policies/organizations/o1") {
      return { data: { policy_revision: revision, settings: {}, rows: [], floors: [] } };
    }
    if (url === "/v1/groups/g1/members") return { data: members };
    if (url === "/v1/transition-approvals") return { data: { items: [], total: 0 } };
    return { data: { items: [], total: 0 } };
  }) as never);
});

function signIn(id: string, role = "group_admin") {
  useAuthStore.getState().setUser({
    id,
    isSuperuser: false,
    role,
    teams: [{ id: "g1", name: "Platform", role }],
  } as unknown as AuthUser);
}

function Location() {
  return <span data-testid="location">{useLocation().search}</span>;
}

function renderAt(path: string) {
  render(
    <QueryClientProvider
      client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}
    >
      <ToastProvider>
        <MemoryRouter initialEntries={[path]}>
          <ApprovalsPage />
          <Location />
        </MemoryRouter>
      </ToastProvider>
    </QueryClientProvider>,
  );
}

describe("changeRows of a kind this build does not know", () => {
  it("has no rows", () => {
    expect(changeRows(request("new_kind" as ChangeRequestKind, { values: {} }), t)).toEqual([]);
  });
});

describe("Change requests on /approvals", () => {
  it("is not there while CHANGE_REQUESTS_ENABLED is off", async () => {
    features = {};
    signIn("u2");
    renderAt("/approvals?tab=changes");
    expect(await screen.findByTestId("approvals-filter-bar")).toBeInTheDocument();
    expect(screen.queryByTestId("approvals-tab-changes")).not.toBeInTheDocument();
    expect(api.get).not.toHaveBeenCalledWith("/v1/change-requests", expect.anything());
  });

  it("lists a request with its count, target, requester and policy state", async () => {
    signIn("u2");
    renderAt("/approvals?tab=changes");
    const row = await screen.findByTestId("change-request-row");
    await waitFor(() => expect(row).toHaveTextContent("Platform · SAST"));
    await waitFor(() => expect(row).toHaveTextContent("Kim Admin"));
    await waitFor(() => expect(row).toHaveTextContent("Unchanged"));
    expect(screen.getByTestId("change-requests-count")).toHaveTextContent("1");
  });

  describe("with decisions about a source match", () => {
    const bundle = {
      id: "b1",
      ref: "main",
      origin: "branch",
      state: "pending_approval",
      failure_reason: null,
      scan_id: "s1",
      newer_scan: true,
      newer_decisions: true,
      same_commit_refs: ["release"],
      needs_approval: true,
      change_request_id: "cr1",
      approved: false,
      requested_at: "2026-12-19T00:00:00Z",
      confirmed_at: null,
      expires_at: null,
      details_deleted: false,
      decisions_count: 1,
      decisions: [
        {
          sequence: 1,
          item_number: "n",
          kind: "group",
          name: "alpha",
          decision: "ours",
          reason: '=HYPERLINK("x") <b>bold</b>',
          declared_as: null,
          version: null,
          choice: null,
          unlisted_version: false,
          weaker_choice: true,
          unranked_choice: false,
          already_declared: false,
          recheck_reason: null,
        },
      ],
      added_count: 0,
      added: [],
      changed_count: 0,
      changed: [],
      removed_count: 1,
      removed: [{ purl: "pkg:github/a/alpha@1", name: "alpha", version: "1", licenses: [] }],
      allowed_count: 1,
      allowed: [{ rule: "malicious", purl: "pkg:github/a/alpha@1", value: null }],
      unchecked_count: 0,
      unchecked: [],
      newly_blocking_count: 0,
      newly_blocking: [],
    };
    const payload = {
      action: "apply_bundle",
      bundle_id: "b1",
      ref: "main",
      decision_count: 3,
      recheck_count: 1,
      allowed_count: 7,
      allowed: [{ rule: "critical_cve", purl: "pkg:github/a/alpha@1", value: "CVE-2026-1" }],
      newly_blocking_count: 1,
      newly_blocking: [{ rule: "malicious", purl: "pkg:github/a/beta@1", value: null }],
      unchecked_count: 1,
      unchecked: [{ rule: "unchecked", purl: "pkg:github/a/gamma@1", value: null }],
    };

    function serve(answer: () => unknown, extra: Partial<ChangeRequest> = {}) {
      pending = [request("source_match", payload, { target_id: "p1", target_key: "bundle:x", ...extra })];
      const rest = vi.mocked(api.get).getMockImplementation() as (url: string) => unknown;
      vi.mocked(api.get).mockImplementation((async (url: string) =>
        url === "/v1/projects/p1/source-match/bundles/b1" ? answer() : rest(url)) as never);
      signIn("u2");
      renderAt("/approvals?tab=changes&change=cr1");
    }

    it("says what goes, what happened since and what may still drop out", async () => {
      serve(() => ({ data: bundle }));
      expect(await screen.findByTestId("source-match-newer-decisions")).toBeVisible();
      expect(screen.getByTestId("source-match-newer-scan")).toBeVisible();
      expect(screen.getByTestId("source-match-same-commit")).toHaveTextContent("release");
      expect(screen.getByTestId("source-match-removed")).toHaveTextContent("alpha 1");
      expect(screen.getByTestId("source-match-decision-mark")).toHaveTextContent(
        "stricter license terms",
      );
      expect(screen.getByTestId("source-match-allowed")).toHaveTextContent("known-malicious");
      expect(screen.getByTestId("change-request-source-match-after")).toHaveTextContent("drops out");
      const decision = screen.getByTestId("source-match-decision");
      expect(decision).toHaveTextContent('=HYPERLINK("x") <b>bold</b>');
      expect(decision.querySelector("b")).toBeNull();
      expect(screen.queryByTestId("change-request-diff")).toBeNull();
      expect(screen.getByTestId("change-request-row")).toHaveTextContent(
        "Decisions about a source match",
      );
      expect(screen.getByTestId("change-request-approve")).toBeEnabled();
    });

    it("shows what the request names to who may not read the preview", async () => {
      serve(() => {
        throw new ProblemError("x", { status: 403, title: "x", detail: "x", problem: null });
      });
      expect(await screen.findByTestId("change-request-source-match-unread")).toBeVisible();
      const about = screen.getByTestId("change-request-source-match-branch");
      expect(about).toHaveTextContent("Branch main: 3 decisions about its source match.");
      expect(about).toHaveTextContent("1 of them is not used.");
      expect(screen.getByTestId("source-match-allowed")).toHaveAttribute("data-total", "7");
      expect(screen.getByTestId("source-match-allowed-cut")).toHaveTextContent("first 1 of 7");
      expect(screen.getByTestId("source-match-newly-blocking")).toHaveTextContent("beta");
      expect(screen.getByTestId("source-match-unchecked")).toHaveTextContent("gamma");
    });

    it("says that matching is off, and shows what the request names", async () => {
      serve(() => {
        const body = { type: "about:blank", title: "x", status: 409, reason: "matching_off" };
        throw new ProblemError("x", {
          status: 409,
          title: "x",
          detail: "x",
          problem: body as never,
        });
      });
      expect(await screen.findByTestId("change-request-source-match-unread")).toHaveTextContent(
        "Source matching is off for this project",
      );
      expect(screen.getByTestId("source-match-allowed")).toHaveAttribute("data-total", "7");
    });

    it("says nothing of what came after a request that has ended", async () => {
      serve(() => ({ data: { ...bundle, state: "effective" } }), { state: "applied" });
      expect(await screen.findByTestId("source-match-removed")).toBeVisible();
      expect(screen.queryByTestId("source-match-newer-decisions")).toBeNull();
      expect(screen.queryByTestId("change-request-source-match-after")).toBeNull();
    });
  });

  it("reads no name of its own for a row", async () => {
    signIn("u2");
    renderAt("/approvals?tab=changes");
    const row = await screen.findByTestId("change-request-row");
    await waitFor(() => expect(row).toHaveTextContent("Unchanged"));
    const asked = vi.mocked(api.get).mock.calls.map(([url]) => url);
    expect(asked.filter((url) => /\/v1\/(groups|projects|services)\//.test(url))).toEqual([]);
  });

  it("falls back to a short id for a name the reader may not see", async () => {
    pending = [
      request(
        "service_link",
        { project_id: "bbbbbbbb-2222", previous: [], next: [] },
        {
          target_id: "aaaaaaaa-1111",
          target_name: "Checkout",
          target_project_name: null,
          requested_by_name: null,
          requested_by_user_id: "cccccccc-3333",
        },
      ),
    ];
    signIn("u2");
    renderAt("/approvals?tab=changes");
    const row = await screen.findByTestId("change-request-row");
    expect(row).toHaveTextContent("Checkout / bbbbbbbb");
    expect(row).toHaveTextContent("cccccccc");
  });

  it("says on the page which field loosens", async () => {
    pending = [
      request("check_policy", {
        check_type: "sast",
        previous: { enforcement_mode: "warn", block_priority: "high" },
        values: { enforcement_mode: "block" },
        loosened: [{ group_id: "g1", field: "block_priority", before: "high", after: null }],
      }),
    ];
    signIn("u2");
    renderAt("/approvals?tab=changes&change=cr1");
    const table = await screen.findByTestId("change-request-diff");
    const said = (field: string) =>
      table.querySelector(`[data-field="${field}"]`)?.textContent ?? "";
    expect(said("block_priority")).toContain("Loosens the policy");
    expect(said("enforcement_mode")).not.toContain("Loosens the policy");
  });

  it.each([
    [3, "3 projects would have changed from blocked to pass"],
    [0, "0 projects would have changed from blocked to pass"],
    [null, "was not calculated"],
    [undefined, null],
  ])("says how many projects would pass once exceptions are read (%s)", async (count, text) => {
    pending = [
      request("org_setting", {
        previous: { gate_reflects_exceptions: false },
        changes: { gate_reflects_exceptions: true },
        loosened: [],
        loosened_project_count: 7,
        ...(count === undefined ? {} : { gate_passing_project_count: count }),
      }),
    ];
    signIn("u2");
    renderAt("/approvals?tab=changes&change=cr1");
    expect(await screen.findByTestId("change-request-reach")).toHaveTextContent("7 projects");
    const line = screen.queryByTestId("change-request-passing");
    if (text === null) expect(line).toBeNull();
    else expect(line).toHaveTextContent(text);
  });

  it("names the exempt projects a new block would not reach, and the archived ones", async () => {
    const entry = { group_id: "g1", field: "enforcement_mode", before: "warn", after: "block" };
    pending = [
      request("check_policy", {
        check_type: "sast",
        previous: { enforcement_mode: "warn" },
        values: { enforcement_mode: "block" },
        loosened: [
          { ...entry, project_id: "aaaaaaaa-1111" },
          { ...entry, project_id: "bbbbbbbb-2222", project_archived: true },
        ],
        loosened_project_count: 2,
      }),
    ];
    const get = vi.mocked(api.get).getMockImplementation()!;
    vi.mocked(api.get).mockImplementation((async (url: string) => {
      if (url === "/v1/projects/aaaaaaaa-1111") return { data: { name: "Billing" } };
      if (url === "/v1/projects/bbbbbbbb-2222") return { data: { name: "Legacy" } };
      return get(url);
    }) as never);
    signIn("u2");
    renderAt("/approvals?tab=changes&change=cr1");
    const list = await screen.findByTestId("change-request-exempt");
    await waitFor(() => expect(list).toHaveTextContent("Legacy"));
    expect([...list.querySelectorAll("li")].map((item) => item.textContent)).toEqual([
      "Billing",
      "Legacy (archived; applies when it is restored)",
    ]);
  });

  it("lists no exempt projects when the request names none", async () => {
    signIn("u2");
    renderAt("/approvals?tab=changes&change=cr1");
    expect(await screen.findByTestId("change-request-diff")).toBeInTheDocument();
    expect(screen.queryByTestId("change-request-exempt")).not.toBeInTheDocument();
  });

  it("warns when the policy moved after the request", async () => {
    revision = 4;
    signIn("u2");
    renderAt("/approvals?tab=changes&change=cr1");
    expect(await screen.findByTestId("change-request-outdated")).toBeInTheDocument();
  });

  it("offers the requester the withdrawal only", async () => {
    signIn("u1");
    renderAt("/approvals?tab=changes&change=cr1");
    expect(await screen.findByTestId("change-request-cancel")).toBeInTheDocument();
    expect(screen.queryByTestId("change-request-approve")).not.toBeInTheDocument();
    expect(screen.queryByTestId("change-request-reject")).not.toBeInTheDocument();
  });

  it("offers the decision to an administrator by cascade from an ancestor", async () => {
    members = { direct: [], inherited: [member("u3", "group_admin")] };
    signIn("u3", "developer");
    renderAt("/approvals?tab=changes&change=cr1");
    expect(await screen.findByTestId("change-request-approve")).toBeInTheDocument();
  });

  it("offers none where a direct role overrides the ancestor's", async () => {
    members = {
      direct: [member("u3", "developer")],
      inherited: [member("u3", "group_admin")],
    };
    signIn("u3", "group_admin");
    renderAt("/approvals?tab=changes&change=cr1");
    await screen.findByTestId("change-request-detail");
    await waitFor(() => expect(api.get).toHaveBeenCalledWith("/v1/groups/g1/members"));
    expect(screen.queryByTestId("change-request-approve")).not.toBeInTheDocument();
  });

  it("shows the server's reason when a decision is refused", async () => {
    vi.spyOn(api, "post").mockRejectedValue(
      new ProblemError("no", {
        status: 409,
        title: "no",
        detail: "no",
        problem: { type: "about:blank", title: "no", status: 409, detail: "no", reason: "revision_conflict" },
      }),
    );
    signIn("u2");
    renderAt("/approvals?tab=changes&change=cr1");
    await userEvent.click(await screen.findByTestId("change-request-approve"));
    const refusal = await screen.findByTestId("change-request-refusal");
    expect(refusal).toHaveAttribute("data-error", "revision_conflict");
    expect(refusal).toHaveTextContent("The policy changed after this was asked");
  });

  it("keeps the queue's parameters when the tab changes", async () => {
    signIn("u2");
    renderAt("/approvals?status=approved&tab=changes");
    await userEvent.click(await screen.findByTestId("approvals-tab-queue"));
    await waitFor(() =>
      expect(screen.getByTestId("location")).toHaveTextContent("?status=approved"),
    );
    await userEvent.click(screen.getByTestId("approvals-tab-changes"));
    expect(screen.getByTestId("location")).toHaveTextContent(
      "?status=approved&tab=changes",
    );
  });

  it("sends the decision with its note", async () => {
    const post = vi
      .spyOn(api, "post")
      .mockResolvedValue({ data: { ...pending[0], state: "applied" } } as never);
    signIn("u2");
    renderAt("/approvals?tab=changes&change=cr1");
    await userEvent.type(await screen.findByTestId("change-request-note"), "ok");
    await userEvent.click(screen.getByTestId("change-request-approve"));
    await waitFor(() =>
      expect(post).toHaveBeenCalledWith("/v1/change-requests/cr1/decision", {
        approve: true,
        note: "ok",
      }),
    );
  });

  it("offers no decision to a developer", async () => {
    members = { direct: [member("u2", "developer")], inherited: [] };
    signIn("u2", "developer");
    renderAt("/approvals?tab=changes&change=cr1");
    await screen.findByTestId("change-request-detail");
    expect(screen.queryByTestId("change-request-approve")).not.toBeInTheDocument();
  });

  it("offers no decision on an organization-wide request to a group admin", async () => {
    pending = [request("org_setting", { changes: {}, previous: {} }, { group_id: null })];
    signIn("u2");
    renderAt("/approvals?tab=changes&change=cr1");
    await screen.findByTestId("change-request-detail");
    expect(screen.queryByTestId("change-request-approve")).not.toBeInTheDocument();
  });
});
