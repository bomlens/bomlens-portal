/**
 * Deciding a request refreshes the vulnerability it moved. A request on a
 * vulnerability names the identity row, with `finding_id` null (always, since
 * 0.31.0), so the refresh cannot be keyed by it: every vulnerability drawer is
 * refreshed instead (one identity row stands behind a snapshot row on every
 * scan that saw the package), and so are the findings view and the groups.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, renderHook, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { useDecideTransition } from "@/features/approvals/useTransitionApprovals";
import type { TransitionApprovalOut } from "@/lib/transitionApprovalsApi";

const decideTransition = vi.fn();

vi.mock("@/lib/transitionApprovalsApi", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/transitionApprovalsApi")>();
  return { ...actual, decideTransition: (...args: unknown[]) => decideTransition(...args) };
});

function decided(overrides: Partial<TransitionApprovalOut>): TransitionApprovalOut {
  return {
    id: "a1",
    subject_kind: "security_finding",
    finding_id: null,
    security_finding_id: null,
    hold_id: null,
    exception_id: null,
    project_id: "p1",
    team_id: "t1",
    target_status: "not_affected",
    justification: "reason given here",
    requested_by_user_id: null,
    state: "approved",
    decided_by_user_id: null,
    decision_note: null,
    decided_at: null,
    created_at: "2026-12-17T00:00:00Z",
    ...overrides,
  };
}

let client: QueryClient;

function wrapper({ children }: { children: ReactNode }) {
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>;
}

async function decide(result: TransitionApprovalOut): Promise<unknown[][]> {
  decideTransition.mockResolvedValue(result);
  const spy = vi.spyOn(client, "invalidateQueries");
  const { result: hook } = renderHook(() => useDecideTransition(), { wrapper });
  await act(async () => {
    await hook.current.mutateAsync({ approvalId: "a1", approve: true });
  });
  await waitFor(() => expect(spy).toHaveBeenCalled());
  return spy.mock.calls.map((call) => [...((call[0] as { queryKey: unknown[] }).queryKey ?? [])]);
}

describe("useDecideTransition", () => {
  beforeEach(() => {
    client = new QueryClient();
    decideTransition.mockReset();
  });

  it("refreshes every vulnerability drawer for a request on an identity row", async () => {
    const keys = await decide(
      decided({ subject_kind: "security_finding", finding_id: null, security_finding_id: "sf-1" }),
    );
    expect(keys).toContainEqual(["vulnerability_findings"]);
    expect(keys).not.toContainEqual(["vulnerability_findings", null]);
    expect(keys).toContainEqual(["security-checks"]);
    expect(keys).toContainEqual(["groups"]);
  });

  it("refreshes the findings view and the groups for a hold or an exception", async () => {
    for (const kind of ["hold", "exception"] as const) {
      client = new QueryClient();
      const keys = await decide(decided({ subject_kind: kind }));
      expect(keys).toContainEqual(["security-checks"]);
      expect(keys).toContainEqual(["groups"]);
    }
  });
});
