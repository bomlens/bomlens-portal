/** IdentificationTab: what a source match said about a scan, in both languages' keys. */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi, type MockInstance } from "vitest";

import type {
  ProjectSourceMatch,
  SourceMatchScanResult,
} from "@/features/projects/api/useSourceMatch";
import { IdentificationTab } from "@/features/projects/components/IdentificationTab";
import { api } from "@/lib/api";
import { ProblemError } from "@/lib/problem";
import en from "@/locales/en/source_match.json";
import ko from "@/locales/ko/source_match.json";

const PROJECT = "11111111-1111-1111-1111-111111111111";
const SCAN = "22222222-2222-2222-2222-222222222222";
const EARLIER = "33333333-3333-3333-3333-333333333333";
const AT = "2026-12-01T00:00:00Z";

let get: MockInstance;

function result(values: Partial<SourceMatchScanResult> = {}): SourceMatchScanResult {
  return {
    status: "verified",
    reason: null,
    included_count: 3,
    review_count: 1,
    evidence_state: null,
    evidence_ref: null,
    evidence_scan_id: null,
    evidence_scan_created_at: null,
    library_count: 0,
    libraries: [],
    left_out_count: 0,
    left_out: [],
    differs_count: 0,
    differs: [],
    ...values,
  };
}

const library = {
  purl: "pkg:github/acme/lib@1.0",
  name: "lib",
  version: "1.0",
  licenses: ["GPL-3.0-only", "MIT"],
  hidden_by: null,
  scan_id: EARLIER,
  scan_created_at: AT,
};

function show(values: Partial<ProjectSourceMatch>, scanId?: string) {
  get.mockResolvedValueOnce({
    data: {
      scan_id: SCAN,
      result: null,
      release_pending: false,
      evidence_count: 0,
      evidence: [],
      ...values,
    },
  });
  return render(
    <QueryClientProvider
      client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}
    >
      <MemoryRouter>
        <IdentificationTab projectId={PROJECT} scanId={scanId} />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("IdentificationTab", () => {
  beforeEach(() => {
    // What a test does not answer is the review, of which there is none.
    get = vi
      .spyOn(api, "get")
      .mockRejectedValue(
        new ProblemError("x", { status: 404, title: "x", detail: "x", problem: null }),
      );
  });

  it("says what a verified match added and what waits for a review", async () => {
    show({ result: result() });
    expect(await screen.findByTestId("identification-status")).toHaveTextContent("Verified");
    expect(screen.getByTestId("identification-facts")).toHaveTextContent(
      "3 libraries added to the SBOM, 1 match to decide about",
    );
    expect(screen.queryByTestId("identification-judged-on")).toBeNull();
    expect(screen.queryByTestId("identification-libraries")).toBeNull();
    expect(get).toHaveBeenCalledWith(`/v1/projects/${PROJECT}/source-match`, { params: {} });
  });

  it("asks for the pinned scan as an older snapshot", async () => {
    show({ result: result() }, SCAN);
    await screen.findByTestId("identification-status");
    expect(get).toHaveBeenCalledWith(expect.any(String), {
      params: { scan_id: SCAN, view: "snapshot" },
    });
  });

  it("says why a match is not verified and what the gate judges instead", async () => {
    show({
      result: result({
        status: "unverified",
        reason: "service_unavailable",
        included_count: null,
        review_count: null,
        evidence_state: "active",
        library_count: 250,
        libraries: [library],
      }),
    });
    expect(await screen.findByTestId("identification-reason")).toHaveTextContent(
      "did not answer",
    );
    expect(screen.getByTestId("identification-judged-on")).toHaveTextContent(
      "the last verified match found on default branch",
    );
    expect(screen.queryByTestId("identification-facts")).toBeNull();
    const table = screen.getByTestId("identification-libraries");
    expect(table).toHaveAttribute("data-total", "250");
    expect(within(table).getByTestId("identification-libraries-cut")).toHaveTextContent(
      "The first 1 of 250",
    );
    const row = within(table).getByTestId("identification-row");
    expect(row).toHaveTextContent("lib 1.0");
    expect(row).toHaveTextContent("GPL-3.0-only, MIT");
    expect(row).toHaveTextContent("not verified");
    expect(within(row).getByRole("link")).toHaveAttribute("href", `/scans/${EARLIER}`);
  });

  it.each([
    ["release_pending" as const, 1, "judges the libraries"],
    ["released" as const, 1, "were released"],
    [null, 0, "no library of an earlier match"],
  ])("says what counts while matching is off (%s)", async (state, count, said) => {
    show({
      release_pending: state === "release_pending",
      result: result({
        status: "withdrawn",
        reason: "project_disabled",
        evidence_state: state,
        library_count: count,
        libraries: count ? [library] : [],
      }),
    });
    expect(await screen.findByTestId("identification-judged-on")).toHaveTextContent(said);
    expect(screen.queryAllByTestId("identification-release-pending")).toHaveLength(
      state === "release_pending" ? 1 : 0,
    );
  });

  it("lists what a confirmed match recognized and did not count", async () => {
    show({
      result: result({
        library_count: 1,
        libraries: [{ ...library, hidden_by: "name_declared" }],
        left_out_count: 1,
        left_out: [{ name: "lib", licenses: ["GPL-3.0-only"] }],
        differs_count: 1,
        differs: [
          {
            purl: "pkg:github/lodash/lodash@4",
            declared_purl: "pkg:npm/lodash@4",
            name: "lodash",
            licenses: ["GPL-2.0-only"],
          },
        ],
      }),
    });
    expect(await screen.findByTestId("identification-libraries")).toHaveTextContent(
      "A package of the same name is declared",
    );
    expect(screen.getByTestId("identification-libraries")).toHaveTextContent(
      "only the licenses and vulnerabilities that the decision did not take out",
    );
    expect(screen.getByTestId("identification-left-out")).toHaveTextContent("GPL-3.0-only");
    const differs = screen.getByTestId("identification-differs");
    expect(differs).toHaveTextContent("pkg:npm/lodash@4");
    expect(differs).toHaveTextContent("GPL-2.0-only");
    expect(screen.queryByTestId("identification-differs-cut")).toBeNull();
  });

  it("lists the evidence of a project whose scan was not matched", async () => {
    show({
      evidence_count: 1,
      evidence: [
        {
          ref: null,
          origin: "unreadable",
          state: "active",
          scan_id: EARLIER,
          scan_created_at: AT,
          library_count: 7,
        },
      ],
    });
    expect(await screen.findByTestId("identification-no-result")).toBeInTheDocument();
    const row = within(screen.getByTestId("identification-evidence")).getByTestId(
      "identification-row",
    );
    expect(row).toHaveTextContent("default branch");
    expect(row).toHaveTextContent("Unknown branch");
    expect(row).toHaveTextContent("7");
  });

  it("names the service only when the portal does", async () => {
    show({ result: result({ host: "match.example.com" }) });
    expect(await screen.findByTestId("identification-facts")).toHaveTextContent(
      "match service match.example.com",
    );
  });

  it("says that it could not be loaded", async () => {
    get.mockRejectedValueOnce(new Error("boom"));
    render(
      <QueryClientProvider
        client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}
      >
        <MemoryRouter>
          <IdentificationTab projectId={PROJECT} />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(await screen.findByTestId("identification-error")).toBeInTheDocument();
  });

  it("has a sentence for every value the portal can answer", () => {
    const { schemas } = JSON.parse(
      readFileSync(resolve(__dirname, "../../../../../../docs-site/static/openapi.json"), "utf8"),
    ).components;
    const values = (schema: string, field: string): string[] => {
      const property = schemas[schema].properties[field];
      const found = (property.anyOf ?? [property]).flatMap(
        (option: { enum?: string[] }) => option.enum ?? [],
      );
      expect(found.length).toBeGreaterThan(1);
      return found.sort();
    };
    for (const { identification: said } of [en, ko]) {
      expect(Object.keys(said.reason).sort()).toEqual(values("SourceMatchScanResult", "reason"));
      expect(Object.keys(said.status).sort()).toEqual(values("SourceMatchScanResult", "status"));
      expect(Object.keys(said.origin).sort()).toEqual(
        values("SourceMatchBranchEvidence", "origin"),
      );
      expect(Object.keys(said.why).sort()).toEqual(
        [...values("SourceMatchLibrary", "hidden_by"), "not_confirmed"].sort(),
      );
    }
  });
});
