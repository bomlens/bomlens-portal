/**
 * The admin panel of the SCA verdict cutover (stage 2b): pair states as
 * count rows, the projects that need a default branch (each opening its
 * Settings), and the daily consistency check's last result. Since 0.31.0
 * (stage 2b-17) nothing in it speaks of arming the removed cutover beat.
 */
import { render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";

import type { ScaVerdictCutoverStatus } from "@/features/admin/health/api/adminScaVerdictCutoverApi";
import { useScaVerdictCutover } from "@/features/admin/health/api/useScaVerdictCutover";
import { ScaVerdictCutoverPanel } from "@/features/admin/health/ScaVerdictCutoverPanel";

vi.mock("@/features/admin/health/api/useScaVerdictCutover", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/features/admin/health/api/useScaVerdictCutover")>()),
  useScaVerdictCutover: vi.fn(),
}));

const mocked = vi.mocked(useScaVerdictCutover);

const PROJECT = "11111111-1111-1111-1111-111111111111";
const OTHER = "22222222-2222-2222-2222-222222222222";

function status(overrides: Partial<ScaVerdictCutoverStatus> = {}): ScaVerdictCutoverStatus {
  return {
    states_enabled: true,
    pairs: {
      cut_over: 7,
      pending: 2,
      unlinked_rows: 0,
      no_baseline_scan: 1,
      stale_baseline_scan: 1,
      upload_only: 2,
      no_unit_target: 0,
      units_held: 1,
      states_disabled: 0,
      unit_already_judged: 0,
    },
    finalized: {
      upload_only: 2,
      no_baseline_scan: 0,
      stale_baseline_scan: 1,
      no_unit_target: 0,
      units_held: 0,
      states_disabled: 0,
      unit_already_judged: 0,
      new_pair: 1,
    },
    default_branch_needed: [
      {
        project_id: PROJECT,
        project_name: "Payments",
        team_id: "t",
        check_type: "sca",
        default_branch: null,
        state: "no_baseline_scan",
      },
      {
        project_id: OTHER,
        project_name: "Ledger",
        team_id: "t",
        check_type: "container",
        default_branch: "trunk",
        state: "stale_baseline_scan",
      },
    ],
    default_branch_needed_total: 2,
    consistency: {
      checked_at: "2026-12-17T03:25:00Z",
      defects: {
        unlinked_rows: 3,
        identity_verdict_not_cut_over: 0,
        open_conflicts: 0,
        old_kind_pending_approvals: 0,
        unjudged_scans: 0,
        untargeted_rows: 0,
      },
      pairs: [{ project_id: OTHER, check_type: "container", counts: { unlinked_rows: 3 } }],
      pairs_total: 1,
    },
    ...overrides,
  };
}

function renderWith(data: ScaVerdictCutoverStatus | undefined, extra: object = {}) {
  mocked.mockReturnValue({
    data,
    isLoading: false,
    isError: false,
    error: null,
    ...extra,
  } as unknown as ReturnType<typeof useScaVerdictCutover>);
  return render(
    <MemoryRouter>
      <ScaVerdictCutoverPanel />
    </MemoryRouter>,
  );
}

describe("ScaVerdictCutoverPanel", () => {
  it("counts the pairs by state, with the rest left in the subtitle", () => {
    renderWith(status());
    const panel = screen.getByTestId("sca-verdict-cutover-panel");
    expect(panel).toHaveAttribute("data-states-enabled", "true");
    expect(screen.getByTestId("sca-verdict-pair-cut_over")).toHaveAttribute("data-count", "7");
    expect(screen.getByTestId("sca-verdict-pair-pending")).toHaveAttribute("data-count", "2");
    expect(screen.getByTestId("sca-verdict-pair-no_baseline_scan")).toHaveAttribute(
      "data-count",
      "1",
    );
    for (const [state, count] of [
      ["stale_baseline_scan", "1"],
      ["upload_only", "2"],
      ["no_unit_target", "0"],
      ["units_held", "1"],
    ]) {
      const row = screen.getByTestId(`sca-verdict-pair-${state}`);
      expect(row).toHaveAttribute("data-count", count);
      // A label of its own, not the key.
      expect(row.textContent).not.toContain(state);
    }
    expect(screen.getByTestId("sca-verdict-pairs-subtitle").textContent).toBe(
      "7 project gates left",
    );
    expect(screen.queryByTestId("sca-verdict-states-disabled")).toBeNull();
  });

  it("counts the finalized pairs", () => {
    renderWith(status());
    const row = screen.getByTestId("sca-verdict-finalized");
    expect(row).toHaveAttribute("data-count", "4");
    expect(row.textContent).not.toContain("finalized.label");
  });

  it("asks nobody to arm or wait for the removed cutover beat", () => {
    renderWith(status());
    const text = screen.getByTestId("sca-verdict-cutover-panel").textContent ?? "";
    expect(text).not.toMatch(/--arm|\barmed\b|\bbeat\b|--pair-seconds/i);
    // The rows the text check reads are there: a hidden panel would pass it.
    expect(text).toContain("Not moved");
    expect(text).toContain("Daily consistency check");
  });

  it("opens each project that needs a default branch at its Settings", () => {
    renderWith(status());
    const [row, stale] = screen.getAllByTestId("sca-verdict-default-branch-row");
    expect(stale.textContent).toContain("Ledger");
    expect(stale.textContent).toContain("scans of trunk are out of date");
    expect(row.textContent).toContain("Payments");
    expect(row.textContent).toContain("no scan of main");
    expect(within(row).getByRole("link")).toHaveAttribute(
      "href",
      `/projects/${PROJECT}?tab=settings`,
    );
  });

  it("shows each consistency kind and the pairs with defects", () => {
    renderWith(status());
    expect(screen.getByTestId("sca-verdict-consistency-unlinked_rows")).toHaveAttribute(
      "data-count",
      "3",
    );
    expect(screen.getByTestId("sca-verdict-consistency-open_conflicts")).toHaveAttribute(
      "data-count",
      "0",
    );
    expect(screen.getByTestId("sca-verdict-consistency-pair")).toHaveAttribute("data-count", "3");
  });

  it("says when the check has not run, and when the workflow is off", () => {
    renderWith(
      status({
        states_enabled: false,
        consistency: null,
        default_branch_needed: [],
        default_branch_needed_total: 0,
      }),
    );
    expect(screen.getByTestId("sca-verdict-states-disabled")).toBeInTheDocument();
    expect(screen.getByTestId("sca-verdict-consistency-none")).toBeInTheDocument();
    expect(screen.queryByTestId("sca-verdict-default-branch")).toBeNull();
  });

  it("shows the error state", () => {
    renderWith(undefined, { isError: true, error: new Error("boom") });
    expect(screen.getByTestId("sca-verdict-cutover-panel")).toHaveAttribute(
      "data-status",
      "error",
    );
  });
});
