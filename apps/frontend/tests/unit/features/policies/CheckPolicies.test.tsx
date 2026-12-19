// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The per-gate policy table and its editor, and the 202 of the build gate
 * thresholds: a request is never shown as a saved value.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ToastProvider } from "@/components/primer/toast";
import { CheckPolicySection } from "@/features/policies/CheckPolicySection";
import { isLooser, loosenedFields } from "@/features/policies/checkPolicyModel";
import { GatePolicyPanel } from "@/features/policies/GatePolicyPanel";
import { api } from "@/lib/api";
import type { EffectiveCheckPolicy } from "@/lib/checkPoliciesApi";
import { useAuthStore, type AuthUser } from "@/stores/authStore";

function effective(
  check: string,
  mode: string,
  source: "group" | "organization" | "default" = "default",
): EffectiveCheckPolicy {
  return {
    check_type: check,
    enforcement_mode: mode,
    block_severity: "critical",
    missing_run_mode: "failed",
    commit_status_enforcement_mode: mode,
    commit_status_observe_reason: null,
    sources: {
      enforcement_mode: {
        origin: source,
        group_id: source === "group" ? "g1" : null,
        floored_group_id: null,
      },
    },
  };
}

let features: Record<string, boolean>;
let approval: string;

beforeEach(() => {
  features = { check_policies: true };
  approval = "loosening_only";
  vi.restoreAllMocks();
  vi.spyOn(api, "get").mockImplementation((async (url: string) => {
    if (url === "/v1/about") return { data: { features, documents: [] } };
    if (url === "/v1/check-policies/groups/g1") {
      return {
        data: {
          group_id: "g1",
          organization_id: "o1",
          chain: ["g1"],
          rows: [
            {
              id: "r1",
              organization_id: "o1",
              group_id: "g1",
              check_type: "sast",
              enforcement_mode: "warn",
              block_severity: null,
              missing_run_mode: null,
            },
          ],
          effective: [effective("sast", "warn", "group")],
        },
      };
    }
    if (url === "/v1/check-policies/organizations/o1") {
      return {
        data: {
          organization_id: "o1",
          rows: [],
          floors: [effective("sast", "observe")],
          settings: { policy_change_approval: approval, gate_policy_floor: false },
          policy_revision: 1,
        },
      };
    }
    if (url === "/v1/gate-policies/teams/g1") {
      return {
        data: {
          id: "gp1",
          organization_id: "o1",
          team_id: "g1",
          name: null,
          epss_threshold: null,
          reachable_critical_only: null,
          malicious_blocks: true,
          approval_required_statuses: null,
        },
        headers: { etag: '"a"' },
      };
    }
    return { data: {} };
  }) as never);
});

function signIn(role: string) {
  useAuthStore.getState().setUser({
    id: "u1",
    isSuperuser: false,
    role,
    teams: [{ id: "g1", name: "Platform", role }],
  } as unknown as AuthUser);
}

function renderNode(node: React.ReactNode) {
  render(
    <QueryClientProvider
      client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}
    >
      <ToastProvider>
        <MemoryRouter>{node}</MemoryRouter>
      </ToastProvider>
    </QueryClientProvider>,
  );
}

const groups = [{ id: "g1", label: "Platform" }];

describe("strictness order", () => {
  it("reads the loosest value first", () => {
    expect(isLooser("enforcement_mode", "observe", "block")).toBe(true);
    expect(isLooser("block_severity", "critical", "high")).toBe(true);
    expect(isLooser("missing_run_mode", "pending", "failed")).toBe(true);
    expect(isLooser("enforcement_mode", "block", "observe")).toBe(false);
  });

  it("marks only the fields an edit loosens", () => {
    const base = {
      own: { enforcement_mode: "warn", block_severity: null, missing_run_mode: null },
      effective: effective("sast", "warn"),
      floor: effective("sast", "observe"),
    };
    const next = { enforcement_mode: null, block_severity: "info", missing_run_mode: null };
    expect(loosenedFields({ ...base, next })).toEqual(["enforcement_mode"]);
    expect(loosenedFields({ ...base, next: base.own })).toEqual([]);
  });
});

describe("CheckPolicySection", () => {
  it("is absent while the per-gate policy API is off", async () => {
    features = {};
    signIn("group_admin");
    renderNode(<CheckPolicySection groups={groups} />);
    await waitFor(() => expect(api.get).toHaveBeenCalledWith("/v1/about"));
    expect(screen.queryByTestId("check-policy-section")).not.toBeInTheDocument();
  });

  it("shows each value with its source and offers no edit to a developer", async () => {
    signIn("developer");
    renderNode(<CheckPolicySection groups={groups} />);
    const row = await screen.findByTestId("check-policy-row");
    expect(row).toHaveTextContent("Warn");
    expect(row).toHaveTextContent("This group");
    expect(screen.queryByTestId("check-policy-edit")).not.toBeInTheDocument();
  });

  it("marks a loosening edit and keeps a request from reading as saved", async () => {
    const put = vi.spyOn(api, "put").mockResolvedValue({
      status: 202,
      data: { outcome: "requested", change_request_id: "cr1" },
    } as never);
    signIn("group_admin");
    renderNode(<CheckPolicySection groups={groups} />);
    await userEvent.click(await screen.findByTestId("check-policy-edit"));
    const dialog = await screen.findByTestId("check-policy-dialog");
    await userEvent.selectOptions(
      within(dialog).getByTestId("check-policy-enforcement_mode"),
      "observe",
    );
    expect(within(dialog).getByTestId("check-policy-loosening")).toHaveTextContent(
      "A second person has to approve",
    );
    await userEvent.type(within(dialog).getByTestId("check-policy-justification"), "noisy");
    await userEvent.click(screen.getByTestId("check-policy-save"));
    expect(await screen.findByTestId("check-policy-requested")).toBeInTheDocument();
    expect(screen.getByTestId("check-policy-save")).toBeDisabled();
    expect(put).toHaveBeenCalledWith("/v1/check-policies/groups/g1/gates/sast", {
      enforcement_mode: "observe",
      block_severity: null,
      missing_run_mode: null,
      justification: "noisy",
    });
  });

  it("removes the row when everything inherits", async () => {
    approval = "off";
    const del = vi
      .spyOn(api, "delete")
      .mockResolvedValue({ status: 200, data: { outcome: "applied" } } as never);
    signIn("group_admin");
    renderNode(<CheckPolicySection groups={groups} />);
    await userEvent.click(await screen.findByTestId("check-policy-edit"));
    await userEvent.selectOptions(screen.getByTestId("check-policy-enforcement_mode"), "");
    await userEvent.click(screen.getByTestId("check-policy-save"));
    await waitFor(() =>
      expect(del).toHaveBeenCalledWith("/v1/check-policies/groups/g1/gates/sast", {
        data: {},
      }),
    );
  });
});

describe("GatePolicyPanel under approval", () => {
  it("says a change request was opened instead of saving", async () => {
    vi.spyOn(api, "put").mockResolvedValue({
      status: 202,
      data: { outcome: "requested", change_request_id: "cr1" },
      headers: {},
    } as never);
    signIn("group_admin");
    renderNode(<GatePolicyPanel teamId="g1" canEdit />);
    await userEvent.click(await screen.findByTestId("gate-policy-save"));
    expect(await screen.findByTestId("gate-policy-requested")).toBeInTheDocument();
  });

  it("says why the server refused to open another one", async () => {
    const { ProblemError } = await import("@/lib/problem");
    vi.spyOn(api, "delete").mockRejectedValue(
      new ProblemError("no", {
        status: 409,
        title: "no",
        detail: "no",
        problem: { type: "about:blank", title: "no", status: 409, detail: "no", reason: "already_open" },
      }),
    );
    signIn("group_admin");
    renderNode(<GatePolicyPanel teamId="g1" canEdit />);
    await userEvent.click(await screen.findByTestId("gate-policy-reset"));
    expect(await screen.findByTestId("gate-policy-refused")).toHaveAttribute(
      "data-error",
      "already_open",
    );
  });
});
