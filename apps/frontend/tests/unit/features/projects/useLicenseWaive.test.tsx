/**
 * useLicenseWaive: the lookup of a component's exception and the read of the
 * exceptions on a team.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderHook, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { AppliedLicenseExceptions } from "@/lib/licensePoliciesApi";
import { ProblemError } from "@/lib/problem";

vi.mock("@/lib/licensePoliciesApi", async () => {
  return {
    addTeamLicenseException: vi.fn(),
    deleteTeamLicenseException: vi.fn(),
    getTeamLicenseExceptions: vi.fn(),
  };
});

import { getTeamLicenseExceptions } from "@/lib/licensePoliciesApi";
import {
  findComponentException,
  lapsedExceptionReason,
  useTeamLicenseExceptions,
} from "@/features/projects/api/useLicenseWaive";

const mockedGet = vi.mocked(getTeamLicenseExceptions);

function listed(): AppliedLicenseExceptions {
  const item = {
    spdx_id: "GPL-2.0-only",
    component_purl: "pkg:pypi/pyphen@0.14.0",
    expires_at: null,
    group_id: "t",
    source: "group" as const,
    in_force: true,
    not_in_force_reason: null,
  };
  return {
    team_id: "t",
    license_exceptions: [
      { ...item, reason: "ended", in_force: false, not_in_force_reason: "expired" as const },
      { ...item, reason: "scoped" },
      { ...item, reason: "from above", group_id: null, source: "policy" },
      // It covers every component: not one of this component alone.
      {
        ...item,
        spdx_id: "LGPL-3.0-only",
        reason: "broad",
        component_purl: null,
      },
    ],
  };
}

afterEach(() => vi.clearAllMocks());

describe("findComponentException", () => {
  it("matches exactly on spdx_id + component_purl", () => {
    const ex = findComponentException(
      listed(),
      "GPL-2.0-only",
      "pkg:pypi/pyphen@0.14.0",
    );
    expect(ex?.reason).toBe("scoped");
  });

  it("does not match a broad (purl: null) waiver as per-component", () => {
    const ex = findComponentException(listed(), "LGPL-3.0-only", "pkg:any@1");
    expect(ex).toBeNull();
  });

  it("returns null for missing inputs", () => {
    expect(findComponentException(null, "MIT", "pkg:a@1")).toBeNull();
    expect(findComponentException(listed(), null, "pkg:a@1")).toBeNull();
    expect(findComponentException(listed(), "MIT", null)).toBeNull();
  });
});

function wrapper({ children }: { children: ReactNode }) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return (
    <QueryClientProvider client={client}>{children}</QueryClientProvider>
  );
}

describe("lapsedExceptionReason", () => {
  it("gives the reason only when no other exception applies", () => {
    const purl = "pkg:pypi/pyphen@0.14.0";
    const all = listed();
    expect(lapsedExceptionReason(all, "GPL-2.0-only", purl)).toBeNull();
    const ended = {
      ...all,
      license_exceptions: all.license_exceptions.slice(0, 1),
    };
    expect(lapsedExceptionReason(ended, "GPL-2.0-only", purl)).toBe("expired");
    expect(lapsedExceptionReason(ended, "MIT", purl)).toBeNull();
    expect(lapsedExceptionReason(null, "MIT", purl)).toBeNull();
  });
});

describe("useTeamLicenseExceptions", () => {
  it("returns the exceptions on the team", async () => {
    mockedGet.mockResolvedValue(listed());
    const { result } = renderHook(() => useTeamLicenseExceptions("t"), {
      wrapper,
    });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    expect(mockedGet).toHaveBeenCalledWith("t");
    expect(result.current.data?.license_exceptions).toHaveLength(4);
  });

  it("does not repeat a request the server refused", async () => {
    mockedGet.mockRejectedValue(
      new ProblemError("no", {
        status: 403,
        title: "Forbidden",
        detail: "no",
        problem: null,
      }),
    );
    const { result } = renderHook(() => useTeamLicenseExceptions("t"), {
      wrapper,
    });
    await waitFor(() => expect(result.current.isError).toBe(true));
    expect(mockedGet).toHaveBeenCalledTimes(1);
  });

  it("stays disabled (no fetch) without a team id", () => {
    renderHook(() => useTeamLicenseExceptions(null), { wrapper });
    expect(mockedGet).not.toHaveBeenCalled();
  });
});
