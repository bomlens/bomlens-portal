// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { GroupExceptions } from "@/features/policies/GroupExceptions";
import {
  getTeamLicenseExceptions,
  type AppliedLicenseException,
} from "@/lib/licensePoliciesApi";

vi.mock("@/lib/licensePoliciesApi", async (original) => ({
  ...(await original<object>()),
  getTeamLicenseExceptions: vi.fn(),
}));

const mockedGet = vi.mocked(getTeamLicenseExceptions);

const ABOVE: AppliedLicenseException = {
  spdx_id: "GPL-3.0-only",
  reason: "above",
  expires_at: "2027-01-31T12:00:00Z",
  component_purl: null,
  group_id: "parent",
  source: "group",
  in_force: true,
  not_in_force_reason: null,
};

function show(items: AppliedLicenseException[]) {
  mockedGet.mockResolvedValue({ team_id: "t", license_exceptions: items });
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>
      <GroupExceptions teamId="t" />
    </QueryClientProvider>,
  );
}

afterEach(() => vi.resetAllMocks());

describe("GroupExceptions", () => {
  it("lists what comes from the groups above, to read only", async () => {
    show([
      ABOVE,
      {
        ...ABOVE,
        component_purl: "pkg:npm/a@1",
        expires_at: null,
        in_force: false,
        not_in_force_reason: "no_expiry",
      },
      { ...ABOVE, group_id: "t" },
      { ...ABOVE, group_id: null, source: "policy" },
    ]);
    const rows = await screen.findAllByTestId("group-exception-row");
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveTextContent("Every component");
    expect(rows[0]).toHaveTextContent("Expires");
    expect(rows[0]).not.toHaveTextContent("Not in effect");
    expect(rows[1]).toHaveTextContent("pkg:npm/a@1");
    expect(rows[1]).toHaveTextContent("has no expiry date");
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("shows nothing when none comes from above", async () => {
    const { container } = show([{ ...ABOVE, group_id: "t" }]);
    await waitFor(() => expect(mockedGet).toHaveBeenCalled());
    await waitFor(() => expect(container).toBeEmptyDOMElement());
  });

  it("says when the list could not be read", async () => {
    const client = new QueryClient();
    mockedGet.mockRejectedValue(new Error("no"));
    render(
      <QueryClientProvider client={client}>
        <GroupExceptions teamId="t" />
      </QueryClientProvider>,
    );
    // One repeat after a transport failure.
    expect(
      await screen.findByTestId("group-exceptions-error", {}, { timeout: 5000 }),
    ).toBeInTheDocument();
  });
});
