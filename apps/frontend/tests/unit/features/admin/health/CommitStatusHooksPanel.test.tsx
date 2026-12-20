// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The admin panel of the pending webhooks (unit 4-14): nothing while
 * pending statuses are off and nothing is refused; otherwise a count row
 * for projects whose deliveries stopped and one for check runs the host
 * refused, each project opening its Settings.
 */
import { render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";

import {
  type CommitStatusHooks,
  useCommitStatusHooks,
} from "@/features/admin/health/api/adminCommitStatusHooksApi";
import { CommitStatusHooksPanel } from "@/features/admin/health/CommitStatusHooksPanel";

vi.mock("@/features/admin/health/api/adminCommitStatusHooksApi", async (importOriginal) => ({
  ...(await importOriginal<
    typeof import("@/features/admin/health/api/adminCommitStatusHooksApi")
  >()),
  useCommitStatusHooks: vi.fn(),
}));

const mocked = vi.mocked(useCommitStatusHooks);
const PROJECT = "11111111-1111-1111-1111-111111111111";
const OTHER = "22222222-2222-2222-2222-222222222222";

function given(data: CommitStatusHooks | undefined, isError = false) {
  mocked.mockReturnValue({ data, isError, error: null } as unknown as ReturnType<
    typeof useCommitStatusHooks
  >);
  return render(
    <MemoryRouter>
      <CommitStatusHooksPanel />
    </MemoryRouter>,
  );
}

const off: CommitStatusHooks = {
  enabled: false,
  stale_total: 0,
  stale: [],
  truncated: false,
  check_runs_refused_total: 0,
  check_runs_refused: [],
};

describe("CommitStatusHooksPanel", () => {
  it("draws nothing while pending statuses are off or loading", () => {
    const { container } = given(off);
    expect(container).toBeEmptyDOMElement();
    given(undefined);
    expect(screen.queryByTestId("commit-status-hooks-panel")).toBeNull();
  });

  it("counts the stale projects and links each to its settings", () => {
    given({
      ...off,
      enabled: true,
      stale_total: 2,
      stale: [
        { project_id: PROJECT, project_name: "Payments", team_id: "t", last_received_at: null },
        {
          project_id: OTHER,
          project_name: "Ledger",
          team_id: "t",
          last_received_at: "2026-12-19T08:00:00Z",
        },
      ],
    });
    const stale = screen.getByTestId("commit-status-hooks-stale");
    expect(stale).toHaveTextContent("2");
    const rows = screen.getAllByTestId("commit-status-hooks-stale-row");
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveTextContent("No delivery has arrived yet");
    expect(within(rows[0]).getByRole("link")).toHaveAttribute(
      "href",
      `/projects/${PROJECT}?tab=settings`,
    );
    expect(rows[1]).toHaveTextContent("2026");
    expect(screen.getByTestId("commit-status-hooks-check-runs")).toHaveTextContent("0");
  });

  it("shows refused check runs even while pending statuses are off", () => {
    given({
      ...off,
      check_runs_refused_total: 1,
      check_runs_refused: [
        { project_id: PROJECT, project_name: "Payments", seen_at: "2026-12-20T10:00:00Z" },
      ],
    });
    expect(screen.queryByTestId("commit-status-hooks-stale")).toBeNull();
    expect(screen.getByTestId("commit-status-hooks-check-runs")).toHaveTextContent("1");
    expect(screen.getAllByTestId("commit-status-hooks-refused-row")).toHaveLength(1);
  });

  it("says that more projects exist than are listed", () => {
    given({ ...off, enabled: true, stale_total: 30, stale: [], truncated: false });
    expect(screen.getByTestId("commit-status-hooks-panel")).toHaveTextContent("Showing 0");
  });
});
