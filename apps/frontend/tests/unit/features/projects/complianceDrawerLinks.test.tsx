// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The affected-component links of the license and obligation drawers, opened
 * from the real Compliance tab. The tab owns the URL that opens and closes a
 * drawer, so the test reads where the URL ends up, not whether a callback ran.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type React from "react";
import { MemoryRouter, useNavigate, useSearchParams } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";

import { ComplianceTab } from "@/features/projects/components/ComplianceTab";

const affected = {
  affected_components: [
    {
      component_version_id: "cv-1",
      component_name: "alpha",
      version: "1.0.0",
      kind: "concluded",
      source_path: null,
    },
  ],
  affected_components_truncated: false,
  affected_components_total: 1,
  created_at: "2026-05-01T00:00:00Z",
  updated_at: "2026-05-01T00:00:00Z",
};

vi.mock("@/features/projects/api/complianceApi", async (original) => ({
  ...(await original<object>()),
  listProjectCompliance: vi.fn(async () => ({
    items: [
      {
        license_finding_id: "find-1",
        license_id: "lic-1",
        spdx_id: "MIT",
        license_name: "MIT License",
        category: "allowed",
        category_source: "static",
        kind: "concluded",
        affected_component_count: 1,
        affected_components: [],
        obligations: [
          { obligation_id: "obg-1", kind: "attribution", summary: null, summary_ko: null },
        ],
        notice_required: true,
        category_override_source: null,
        conflict: null,
      },
    ],
    distribution: { forbidden: 0, conditional: 0, allowed: 1, unknown: 0 },
    total: 1,
    limit: 100,
    offset: 0,
    generated_at: "2026-05-27T00:00:00Z",
    declared_license: null,
    conflict_summary: null,
  })),
}));

vi.mock("@/features/projects/api/licensesApi", async (original) => ({
  ...(await original<object>()),
  getLicenseFinding: vi.fn(async () => ({
    id: "find-1",
    license_id: "lic-1",
    spdx_id: "MIT",
    name: "MIT License",
    osori: null,
    summary: null,
    summary_ko: null,
    category: "allowed",
    is_osi_approved: true,
    is_fsf_libre: true,
    is_deprecated_license_id: false,
    reference_url: null,
    finding_kind: "concluded",
    ort_match: null,
    ...affected,
  })),
}));

vi.mock("@/features/projects/api/obligationsApi", async (original) => ({
  ...(await original<object>()),
  getObligation: vi.fn(async () => ({
    id: "obg-1",
    license_id: "lic-1",
    license_spdx_id: "MIT",
    license_name: "MIT License",
    license_category: "allowed",
    license_reference_url: null,
    kind: "attribution",
    text: "Include the original copyright notice.",
    text_ko: null,
    text_truncated: false,
    link: null,
    fulfilment: null,
    ...affected,
  })),
}));

vi.mock("@/lib/licensePoliciesApi", async (original) => ({
  ...(await original<object>()),
  getTeamLicenseExceptions: vi.fn(async () => {
    throw new Error("no exceptions");
  }),
}));

vi.mock("react-virtuoso", async (original) => ({
  ...(await original<object>()),
  Virtuoso: ({
    data,
    itemContent,
  }: {
    data: unknown[];
    itemContent: (index: number, item: unknown) => React.ReactNode;
  }) => (
    <div>
      {data.map((item, index) => (
        <div key={index}>{itemContent(index, item)}</div>
      ))}
    </div>
  ),
}));

/** Shows the tab only while the URL asks for it, as the project page does. */
function ProjectPage() {
  const [params] = useSearchParams();
  const navigate = useNavigate();
  return (
    <>
      <span data-testid="url">{params.toString()}</span>
      <button type="button" onClick={() => navigate(-1)}>
        back
      </button>
      {params.get("tab") === "compliance" ? (
        <ComplianceTab projectId="p1" />
      ) : null}
    </>
  );
}

const cases = [
  {
    drawer: "license",
    param: "license=find-1",
    open: "compliance-row-open",
    link: "license-drawer-affected-link",
  },
  {
    drawer: "obligation",
    param: "obligation=obg-1",
    open: "compliance-obligation-chip-open",
    link: "obligation-drawer-affected-link",
  },
];

describe("affected-component links on the Compliance tab", () => {
  it.each(cases)(
    "the $drawer drawer's link opens the component, and Back returns to the drawer",
    async ({ param, open, link }) => {
      render(
        <QueryClientProvider
          client={
            new QueryClient({ defaultOptions: { queries: { retry: false } } })
          }
        >
          <MemoryRouter initialEntries={["/projects/p1?tab=compliance"]}>
            <ProjectPage />
          </MemoryRouter>
        </QueryClientProvider>,
      );
      await userEvent.click(await screen.findByTestId(open));
      await waitFor(() =>
        expect(screen.getByTestId("url")).toHaveTextContent(param),
      );

      await userEvent.click(await screen.findByTestId(link));
      await waitFor(() =>
        expect(screen.getByTestId("url")).toHaveTextContent(
          /^tab=components&drawer=cv-1$/,
        ),
      );

      await userEvent.click(screen.getByText("back"));
      await waitFor(() =>
        expect(screen.getByTestId("url")).toHaveTextContent(
          `tab=compliance&${param}`,
        ),
      );
      expect(await screen.findByTestId(link)).toBeInTheDocument();
    },
  );
});
