// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The change requests tab: what each kind would change, who may act, and the
 * server's reason on screen when a decision is refused.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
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
    if (url === "/v1/groups/g1") return { data: { name: "Platform" } };
    if (url === "/v1/groups/g1/members") {
      return {
        data: {
          direct: [{ user_id: "u1", full_name: "Kim Admin", email: "k@example.com" }],
          inherited: [],
        },
      };
    }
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

function renderAt(path: string) {
  render(
    <QueryClientProvider
      client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}
    >
      <ToastProvider>
        <MemoryRouter initialEntries={[path]}>
          <ApprovalsPage />
        </MemoryRouter>
      </ToastProvider>
    </QueryClientProvider>,
  );
}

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

  it("warns when the policy moved after the request", async () => {
    revision = 4;
    signIn("u2");
    renderAt("/approvals?tab=changes&change=cr1");
    expect(await screen.findByTestId("change-request-outdated")).toBeInTheDocument();
  });

  it("shows the server's reason when the requester approves their own request", async () => {
    vi.spyOn(api, "post").mockRejectedValue(
      new ProblemError("no", {
        status: 403,
        title: "no",
        detail: "no",
        problem: { type: "about:blank", title: "no", status: 403, detail: "no", reason: "self_decision" },
      }),
    );
    signIn("u1");
    renderAt("/approvals?tab=changes&change=cr1");
    const detail = await screen.findByTestId("change-request-detail");
    expect(within(detail).getByTestId("change-request-cancel")).toBeInTheDocument();
    await userEvent.click(within(detail).getByTestId("change-request-approve"));
    const refusal = await screen.findByTestId("change-request-refusal");
    expect(refusal).toHaveAttribute("data-error", "self_decision");
    expect(refusal).toHaveTextContent("Another administrator has to decide it");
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

  it("offers no decision to a developer, nor on an organization-wide request to a group admin", async () => {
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
