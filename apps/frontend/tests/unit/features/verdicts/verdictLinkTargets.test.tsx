// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Every link of the verdict page, opened on the real tab it points to: the
 * filter has to arrive in that tab's request, so a parameter the tab does not
 * read fails here.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { ToastProvider } from "@/components/primer/toast";
import { ComplianceTab } from "@/features/projects/components/ComplianceTab";
import { VulnerabilitiesTab } from "@/features/projects/components/VulnerabilitiesTab";
import { DevSecOpsTab } from "@/features/projects/devsecops/DevSecOpsTab";
import { findingLinks, type FindingLink } from "@/features/verdicts/findingLinks";
import type { VerdictCheck } from "@/features/verdicts/verdictsApi";
import { api } from "@/lib/api";

const zero = { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 };

function check(patch: Partial<VerdictCheck>): VerdictCheck {
  return {
    check_type: "sast",
    state: "violation",
    verdict: "fail",
    decides_overall: true,
    counts: { ...zero, high: 1 },
    excepted_counts: zero,
    excepted_count: 1,
    blocking_count: 1,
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

const sca = check({ check_type: "sca", reason_codes: ["forbidden_license"] });
const links = [...findingLinks("p1", sca, true), ...findingLinks("p1", check({}), true)];

function linkOf(kind: FindingLink["kind"]): string {
  const found = links.find((link) => link.kind === kind);
  if (!found) throw new Error(`no ${kind} link`);
  return found.to;
}

beforeEach(() => {
  vi.restoreAllMocks();
  vi.spyOn(api, "get").mockImplementation((async (url: string) => {
    if (url === "/v1/about") {
      return { data: { features: { security_finding_states: true }, documents: [] } };
    }
    return {
      data: {
        items: [],
        gates: [],
        total: 0,
        limit: 100,
        offset: 0,
        next_cursor: null,
        baseline_key_missing_check_types: [],
        baseline_sources: [],
      },
    };
  }) as typeof api.get);
});
afterEach(cleanup);

function open(to: string) {
  const tab = new URLSearchParams(to.split("?")[1]).get("tab");
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <ToastProvider>
        <MemoryRouter initialEntries={[to]}>
          {tab === "compliance" ? (
            <ComplianceTab projectId="p1" />
          ) : tab === "vulnerabilities" ? (
            <VulnerabilitiesTab projectId="p1" />
          ) : tab === "devsecops" ? (
            <DevSecOpsTab projectId="p1" role="developer" defaultBranch="main" />
          ) : null}
        </MemoryRouter>
      </ToastProvider>
    </QueryClientProvider>,
  );
}

/** The query params of the first GET of a URL ending in `suffix`. */
async function paramsOf(suffix: string): Promise<Record<string, unknown>> {
  return waitFor(() => {
    const call = vi.mocked(api.get).mock.calls.find(([url]) => url.endsWith(suffix));
    expect(call).toBeDefined();
    return (call![1]?.params ?? {}) as Record<string, unknown>;
  });
}

describe("the links of the verdict page arrive at their tab", () => {
  it("covers every kind of link", () => {
    expect([...new Set(links.map((link) => link.kind))].sort()).toEqual([
      "exceptions",
      "findings",
      "licenses",
      "vulnerabilities",
    ]);
  });

  it("vulnerabilities: severity and status", async () => {
    open(linkOf("vulnerabilities"));
    const params = await paramsOf("/vulnerabilities");
    expect(params.severity).toEqual(["critical", "high"]);
    expect(params.status).toEqual(["new", "analyzing", "exploitable"]);
  });

  it("licenses: the forbidden category", async () => {
    open(linkOf("licenses"));
    const params = await paramsOf("/compliance");
    expect(params.category).toEqual(["forbidden"]);
  });

  it("findings: check, severity and the excepted ones left out", async () => {
    open(linkOf("findings"));
    const params = await paramsOf("/findings");
    expect(params.check_type).toEqual(["sast"]);
    expect(params.severity).toEqual(["critical", "high"]);
    expect(params.excepted).toBe("false");
  });

  it("exceptions: the panel is open", async () => {
    open(linkOf("exceptions"));
    const toggle = await screen.findByTestId("findings-exceptions-toggle");
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
  });
});
