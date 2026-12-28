/**
 * The transition-approval panel hides itself when the queue is empty, which
 * is right: most deployments never turn the feature on. It used to hide
 * itself on a failed load too, telling an approver nothing was waiting when
 * the list had simply never arrived.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { TransitionApprovalsPanel } from "@/features/approvals/TransitionApprovalsPanel";
import { ProblemError } from "@/lib/problem";
import * as transitionApprovalsApi from "@/lib/transitionApprovalsApi";

vi.mock("@/lib/transitionApprovalsApi", async (importOriginal) => {
  const actual = await importOriginal<typeof transitionApprovalsApi>();
  return { ...actual, listPendingTransitions: vi.fn() };
});

const listPending = vi.mocked(transitionApprovalsApi.listPendingTransitions);

function renderPanel() {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <TransitionApprovalsPanel currentUserId="me" />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("TransitionApprovalsPanel", () => {
  beforeEach(() => {
    listPending.mockReset();
  });

  it("renders nothing when the queue is empty", async () => {
    listPending.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 25 });

    const { container } = renderPanel();

    await waitFor(() => expect(listPending).toHaveBeenCalled());
    await waitFor(() =>
      expect(
        screen.queryByTestId("transition-approvals-loading"),
      ).not.toBeInTheDocument(),
    );
    expect(container).toBeEmptyDOMElement();
  });

  it("shows a translated error when the queue fails to load", async () => {
    listPending.mockRejectedValue(
      new ProblemError("database unavailable", {
        status: 500,
        title: "Internal Server Error",
        detail: "database unavailable",
        problem: null,
      }),
    );

    renderPanel();

    const alert = await screen.findByTestId("transition-approvals-error");
    expect(alert).toHaveTextContent(
      "The status changes waiting on you could not be loaded.",
    );
    expect(alert).not.toHaveTextContent("database unavailable");
  });

  function pendingItem(
    id: string,
    targetStatus: string,
    kind: transitionApprovalsApi.ApprovalSubjectKind = "security_finding",
  ): transitionApprovalsApi.TransitionApprovalOut {
    return {
      id,
      subject_kind: kind,
      finding_id: null,
      security_finding_id: kind === "security_finding" ? `sf-${id}` : null,
      hold_id: kind === "hold" ? `hold-${id}` : null,
      exception_id: kind === "exception" ? `exc-${id}` : null,
      project_id: "project-1",
      team_id: "team-1",
      target_status: targetStatus,
      justification: "Unreachable code path in our build.",
      requested_by_user_id: "someone-else",
      state: "pending",
      decided_by_user_id: null,
      decision_note: null,
      decided_at: null,
      created_at: "2026-12-01T00:00:00Z",
    };
  }

  it("labels the requested status with the translated status name", async () => {
    listPending.mockResolvedValue({
      items: [pendingItem("a", "not_affected"), pendingItem("b", "suppressed")],
      total: 2,
      page: 1,
      page_size: 25,
    });

    renderPanel();

    expect(
      await screen.findByTestId("transition-approval-status-a"),
    ).toHaveTextContent(/^Not affected$/);
    expect(screen.getByTestId("transition-approval-status-b")).toHaveTextContent(
      /^Suppressed$/,
    );
  });

  it("shows a status this build does not know as stored, not as a raw key", async () => {
    listPending.mockResolvedValue({
      items: [pendingItem("c", "accepted_risk")],
      total: 1,
      page: 1,
      page_size: 25,
    });

    renderPanel();

    const badge = await screen.findByTestId("transition-approval-status-c");
    expect(badge).toHaveTextContent(/^accepted_risk$/);
    expect(badge).not.toHaveTextContent("transitions.status");
  });

  it("lists the requests of the findings workflow, each with its kind", async () => {
    listPending.mockResolvedValue({
      items: [
        pendingItem("h", "fixed", "hold"),
        pendingItem("s", "false_positive", "security_finding"),
      ],
      total: 2,
      page: 1,
      page_size: 25,
    });

    renderPanel();

    expect(await screen.findByTestId("transition-approval-h")).toHaveAttribute("data-kind", "hold");
    expect(screen.getByTestId("transition-approval-kind-h")).toHaveTextContent("Held resolutions");
    expect(screen.getByTestId("transition-approval-status-h")).toHaveTextContent("Release the hold");
    expect(screen.getByTestId("transition-approval-s")).toHaveAttribute("data-kind", "finding");
    expect(screen.getByTestId("transition-approval-status-s")).toHaveTextContent(/^False positive$/);
  });

  it("still lists the package finding requests beside them", async () => {
    listPending.mockResolvedValue({
      items: [pendingItem("h", "fixed", "hold"), pendingItem("a", "suppressed")],
      total: 2,
      page: 1,
      page_size: 25,
    });

    renderPanel();

    expect(await screen.findByTestId("transition-approval-a")).toBeInTheDocument();
    expect(screen.getByTestId("transition-approval-h")).toBeInTheDocument();
  });
});
