// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The per-gate policy table and its editor, and the 202 of the build gate
 * thresholds: a request is never shown as a saved value.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ToastProvider } from "@/components/primer/toast";
import { CheckPolicySection } from "@/features/policies/CheckPolicySection";
import {
  inheritedFrom,
  inheritedValue,
  isLooser,
  loosenedFields,
} from "@/features/policies/checkPolicyModel";
import { GatePolicyPanel } from "@/features/policies/GatePolicyPanel";
import { api } from "@/lib/api";
import { ProblemError } from "@/lib/problem";
import { CHECK_POLICY_FIELDS, type EffectiveCheckPolicy } from "@/lib/checkPoliciesApi";
import { useAuthStore, type AuthUser } from "@/stores/authStore";

import cases from "../../../../../backend/tests/fixtures/check_policy_loosening_cases.json";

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
let observations: () => unknown;
let approval: string;
let memberRole: string;
let storedPriority: { block_priority?: string };

beforeEach(() => {
  features = { check_policies: true };
  approval = "loosening_only";
  memberRole = "group_admin";
  storedPriority = {};
  observations = () => ({
    data: {
      window_days: 30,
      since: "2026-11-20T00:00:00Z",
      totals: [
        {
          check_type: "sast",
          observed_commits: 5,
          would_block_commits: 2,
          observed_projects: 2,
          would_block_projects: 1,
        },
      ],
    },
  });
  vi.restoreAllMocks();
  vi.spyOn(api, "get").mockImplementation((async (url: string) => {
    if (url === "/v1/about") return { data: { features, documents: [] } };
    if (url === "/v1/gate-verdicts/observation-counts") return observations();
    if (url === "/v1/groups/g1/members") {
      return { data: { direct: [], inherited: [{ user_id: "u1", role: memberRole }] } };
    }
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
              ...storedPriority,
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
          settings: { policy_change_approval: approval, gate_policy_floor: false, gate_reflects_exceptions: true, gate_reflects_exceptions_in_force: true, gate_reflects_exceptions_decided_by: "organization" },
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

function builtIn(check: string) {
  return {
    enforcement_mode: check === "sca" ? "block" : "observe",
    block_severity: "critical",
    missing_run_mode: "failed",
  };
}

describe("strictness order", () => {
  it("reads the loosest value first", () => {
    expect(isLooser("enforcement_mode", "observe", "block")).toBe(true);
    expect(isLooser("block_severity", "critical", "high")).toBe(true);
    expect(isLooser("missing_run_mode", "pending", "failed")).toBe(true);
    expect(isLooser("enforcement_mode", "block", "observe")).toBe(false);
  });
});

const NONE = { enforcement_mode: null, block_severity: null, missing_run_mode: null };

// The cases `tests/unit/test_check_policy_judge.py` runs against the server's
// judgement, so the marker and the "inherit" label cannot drift from it.
describe("the marker agrees with the server", () => {
  it.each(cases)("$name", (item) => {
    const scope = item.scope === "organization" ? "organizations" : "groups";
    const org = item.organization ?? NONE;
    // What the organization view calls the floor: its row, else the default.
    const defaults = builtIn(item.check_type);
    const floor = {
      ...effective(item.check_type, "observe"),
      enforcement_mode: org.enforcement_mode ?? defaults.enforcement_mode,
      block_severity: org.block_severity ?? defaults.block_severity,
      missing_run_mode: org.missing_run_mode ?? defaults.missing_run_mode,
    };
    const inherited = inheritedFrom({
      ancestors: item.ancestors.map((row, i) => ({ groupId: `a${i}`, row })),
      effective: floor,
    });
    const input = {
      scope: scope as "groups" | "organizations",
      checkType: item.check_type,
      own: item.own,
      inherited,
      floor,
    };
    expect(loosenedFields({ ...input, next: item.next ?? NONE })).toEqual(item.loosened);
    for (const field of CHECK_POLICY_FIELDS) {
      expect(inheritedValue(input, field)).toBe(item.inherit[field]);
    }
  });

  it("takes an unreadable ancestor from what applies here", () => {
    const applies = effective("sast", "block", "group");
    applies.sources.enforcement_mode = { origin: "group", group_id: "p", floored_group_id: null };
    expect(
      inheritedFrom({ ancestors: [{ groupId: "p", row: undefined }], effective: applies }),
    ).toEqual({ ...NONE, enforcement_mode: "block" });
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

  it("says what an observing gate would have blocked, for the scope shown", async () => {
    features = { check_policies: true, gate_checks: true };
    signIn("group_admin");
    renderNode(<CheckPolicySection groups={groups} />);
    expect(await screen.findByTestId("check-policy-observation")).toHaveTextContent(
      "Would have blocked 2 of 5 commits (30 days)",
    );
    expect(api.get).toHaveBeenCalledWith("/v1/gate-verdicts/observation-counts", {
      params: { group_id: "g1" },
    });
    await userEvent.click(screen.getByTestId("check-policy-scope-organization"));
    await waitFor(() =>
      expect(api.get).toHaveBeenCalledWith("/v1/gate-verdicts/observation-counts", {
        params: { organization_id: "o1" },
      }),
    );
  });

  it("says so when nothing was observed, and when the counts cannot be read", async () => {
    features = { check_policies: true, gate_checks: true };
    signIn("group_admin");
    observations = () => ({ data: { window_days: 30, since: "", totals: [
      { check_type: "sast", observed_commits: 0, would_block_commits: 0, observed_projects: 0, would_block_projects: 0 },
    ] } });
    renderNode(<CheckPolicySection groups={groups} />);
    expect(await screen.findByTestId("check-policy-observation")).toHaveTextContent(
      "No commits observed in 30 days",
    );
    cleanup();
    observations = () => {
      throw new Error("boom");
    };
    renderNode(<CheckPolicySection groups={groups} />);
    expect(await screen.findByTestId("check-policy-observation")).toHaveTextContent(
      "Observation counts unavailable",
    );
  });

  it("shows a placeholder while the counts load", async () => {
    features = { check_policies: true, gate_checks: true };
    signIn("group_admin");
    observations = () => new Promise(() => {});
    renderNode(<CheckPolicySection groups={groups} />);
    expect(await screen.findByTestId("check-policy-observation-loading")).toBeInTheDocument();
    expect(screen.queryByTestId("check-policy-observation")).not.toBeInTheDocument();
  });

  it("asks for no counts while the switch is off", async () => {
    signIn("group_admin");
    renderNode(<CheckPolicySection groups={groups} />);
    await screen.findByTestId("check-policy-row");
    expect(screen.queryByTestId("check-policy-observation")).not.toBeInTheDocument();
    expect(api.get).not.toHaveBeenCalledWith(
      "/v1/gate-verdicts/observation-counts",
      expect.anything(),
    );
  });

  it("shows each value with its source and offers no edit to a developer", async () => {
    memberRole = "developer";
    signIn("developer");
    renderNode(<CheckPolicySection groups={groups} />);
    const row = await screen.findByTestId("check-policy-row");
    expect(row).toHaveTextContent("Warn");
    expect(row).toHaveTextContent("This group");
    expect(screen.queryByTestId("check-policy-edit")).not.toBeInTheDocument();
  });

  it("offers the edit to an administrator by cascade from an ancestor", async () => {
    // u1 has no direct membership here: the role comes from the member list.
    useAuthStore.getState().setUser({ id: "u1", isSuperuser: false, teams: [] } as unknown as AuthUser);
    renderNode(<CheckPolicySection groups={groups} />);
    expect(await screen.findByTestId("check-policy-edit")).toBeInTheDocument();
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

  it.each([
    ["another field is changed", "block", "block"],
    ["every other field inherits", "", null],
  ])("sends the stored priority threshold back when %s", async (_name, picked, sent) => {
    // The dialog has no control for it, and a write that omits it clears it.
    approval = "off";
    storedPriority = { block_priority: "high" };
    const put = vi
      .spyOn(api, "put")
      .mockResolvedValue({ status: 200, data: { outcome: "applied" } } as never);
    const del = vi.spyOn(api, "delete");
    signIn("group_admin");
    renderNode(<CheckPolicySection groups={groups} />);
    await userEvent.click(await screen.findByTestId("check-policy-edit"));
    await userEvent.selectOptions(
      screen.getByTestId("check-policy-enforcement_mode"),
      picked,
    );
    await userEvent.click(screen.getByTestId("check-policy-save"));
    await waitFor(() =>
      expect(put).toHaveBeenCalledWith("/v1/check-policies/groups/g1/gates/sast", {
        enforcement_mode: sent,
        block_severity: null,
        missing_run_mode: null,
        block_priority: "high",
      }),
    );
    expect(del).not.toHaveBeenCalled();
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

  const refusal = (status: number, reason: string) =>
    new ProblemError("no", {
      status,
      title: "no",
      detail: "no",
      problem: { type: "about:blank", title: "no", status, detail: "no", reason },
    });
  const requestedAnswer = { status: 202, data: { outcome: "requested" }, headers: {} };

  it("puts the stored row back after a save became a request", async () => {
    vi.spyOn(api, "put").mockResolvedValue(requestedAnswer as never);
    signIn("group_admin");
    renderNode(<GatePolicyPanel teamId="g1" canEdit />);
    const malicious = await screen.findByTestId("gate-malicious");
    await userEvent.click(malicious);
    expect(malicious).toHaveAttribute("aria-checked", "false");
    await userEvent.click(screen.getByTestId("gate-policy-save"));
    await screen.findByTestId("gate-policy-requested");
    expect(screen.getByTestId("gate-malicious")).toHaveAttribute("aria-checked", "true");
  });

  it("says a reset became a request", async () => {
    vi.spyOn(api, "delete").mockResolvedValue(requestedAnswer as never);
    signIn("group_admin");
    renderNode(<GatePolicyPanel teamId="g1" canEdit />);
    await userEvent.click(await screen.findByTestId("gate-policy-reset"));
    expect(await screen.findByTestId("gate-policy-requested")).toBeInTheDocument();
  });

  it("drops the other write's message when a new one starts", async () => {
    vi.spyOn(api, "put").mockRejectedValue(refusal(409, "already_open"));
    vi.spyOn(api, "delete").mockResolvedValue(requestedAnswer as never);
    signIn("group_admin");
    renderNode(<GatePolicyPanel teamId="g1" canEdit />);
    await userEvent.click(await screen.findByTestId("gate-policy-save"));
    expect(await screen.findByTestId("gate-policy-refused")).toBeInTheDocument();
    await userEvent.click(screen.getByTestId("gate-policy-reset"));
    expect(await screen.findByTestId("gate-policy-requested")).toBeInTheDocument();
    expect(screen.queryByTestId("gate-policy-refused")).not.toBeInTheDocument();
    await userEvent.click(screen.getByTestId("gate-policy-save"));
    expect(await screen.findByTestId("gate-policy-refused")).toBeInTheDocument();
    expect(screen.queryByTestId("gate-policy-requested")).not.toBeInTheDocument();
  });
});
