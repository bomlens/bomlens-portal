/**
 * SCA findings and other security findings as one kind of request in
 * /approvals (unit 2b-15). After the SCA verdict cutover a request on a
 * package finding names the identity row (`security_finding`, `finding_id`
 * null); one asked before it names the scan row (`sca_finding`). Both read
 * as a finding with its check, and both open the project's Vulnerabilities
 * tab on the scan row; other findings open the findings view.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { ToastProvider } from "@/components/primer/toast";
import { approvalCheckType, queueKind, subjectLink } from "@/features/approvals/approvalSubject";
import { TransitionApprovalsPanel } from "@/features/approvals/TransitionApprovalsPanel";
import { api } from "@/lib/api";
import i18n from "@/lib/i18n";
import type { ApprovalSubjectKind, TransitionApprovalOut } from "@/lib/transitionApprovalsApi";

function row(
  id: string,
  kind: ApprovalSubjectKind,
  patch: Partial<TransitionApprovalOut> = {},
): TransitionApprovalOut {
  return {
    id,
    subject_kind: kind,
    finding_id: kind === "sca_finding" ? `vf-${id}` : null,
    security_finding_id: kind === "security_finding" ? `sf-${id}` : null,
    hold_id: kind === "hold" ? `h-${id}` : null,
    exception_id: kind === "exception" ? `x-${id}` : null,
    project_id: "p1",
    team_id: "g1",
    target_status: kind === "hold" ? "fixed" : "not_affected",
    justification: "The vulnerable path is never reached here.",
    requested_by_user_id: "someone",
    state: "pending",
    decided_by_user_id: null,
    decision_note: null,
    decided_at: null,
    created_at: "2026-12-14T09:00:00Z",
    ...patch,
  };
}

/** Before the cutover: the scan row, as the queue answers it. */
const BEFORE = row("before", "sca_finding", {
  check_type: "sca",
  vulnerability_finding_id: "vf-before",
  subject_ref: "CVE-2021-3749",
  subject_package_purl: "pkg:npm/axios@0.21.0",
  severity: "high",
});
/** After it: the identity row, its scan row on the latest scan. */
const AFTER = row("after", "security_finding", {
  check_type: "sca",
  vulnerability_finding_id: "vf-latest",
  subject_ref: "CVE-2021-44906",
  subject_package_purl: "pkg:npm/minimist@1.2.0",
  severity: "critical",
});
const CODE = row("code", "security_finding", {
  check_type: "sast",
  subject_ref: "py/sql-injection",
  subject_location: "app/db.py",
  severity: "medium",
});

let items: TransitionApprovalOut[];

beforeEach(async () => {
  await i18n.changeLanguage("en");
  items = [BEFORE, AFTER, CODE, row("h", "hold", { check_type: "sast" })];
  vi.spyOn(api, "get").mockImplementation(async (url: string) => {
    if (url === "/v1/transition-approvals") return { data: { items, total: items.length } };
    throw new Error(`unexpected GET ${url}`);
  });
  vi.spyOn(api, "post").mockImplementation(async (url: string, body?: unknown) => {
    const id = url.split("/").at(-2) ?? "";
    const found = items.find((item) => item.id === id)!;
    const approve = (body as { approve: boolean }).approve;
    // The decision response carries none of the queue's subject fields.
    return {
      data: {
        ...found,
        check_type: null,
        vulnerability_finding_id: null,
        state: approve ? "approved" : "rejected",
      },
    };
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

function renderPanel() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <ToastProvider>
        <MemoryRouter>
          <TransitionApprovalsPanel currentUserId="me" />
        </MemoryRouter>
      </ToastProvider>
    </QueryClientProvider>,
  );
}

describe("one kind for SCA and other findings", () => {
  it("names an SCA request the same before and after the cutover", async () => {
    renderPanel();
    for (const id of ["before", "after"]) {
      const item = await screen.findByTestId(`transition-approval-${id}`);
      expect(item).toHaveAttribute("data-kind", "finding");
      expect(item).toHaveAttribute("data-check", "sca");
      expect(screen.getByTestId(`transition-approval-kind-${id}`)).toHaveTextContent(/^Finding$/);
      expect(screen.getByTestId(`transition-approval-check-${id}`)).toHaveTextContent(
        /^Check: SCA$/,
      );
    }
    // The raw kind stays readable for whoever debugs the row.
    expect(screen.getByTestId("transition-approval-before")).toHaveAttribute(
      "data-subject-kind",
      "sca_finding",
    );
    expect(screen.getByTestId("transition-approval-after")).toHaveAttribute(
      "data-subject-kind",
      "security_finding",
    );
  });

  it("gives a code finding the same kind and its own check", async () => {
    renderPanel();
    expect(await screen.findByTestId("transition-approval-code")).toHaveAttribute(
      "data-kind",
      "finding",
    );
    expect(screen.getByTestId("transition-approval-kind-code")).toHaveTextContent(/^Finding$/);
    expect(screen.getByTestId("transition-approval-check-code")).toHaveTextContent(
      /^Check: SAST$/,
    );
    // A hold keeps its own kind.
    expect(screen.getByTestId("transition-approval-kind-h")).toHaveTextContent(
      "Held resolutions",
    );
  });

  it("opens the Vulnerabilities tab on the scan row for SCA, the findings view otherwise", async () => {
    renderPanel();
    expect(await screen.findByTestId("transition-approval-link-before")).toHaveAttribute(
      "href",
      "/projects/p1?tab=vulnerabilities&vuln=vf-before",
    );
    expect(screen.getByTestId("transition-approval-link-before")).toHaveTextContent(
      "Open the vulnerability",
    );
    // The identity row opens its scan row on the latest scan, not itself.
    expect(screen.getByTestId("transition-approval-link-after")).toHaveAttribute(
      "href",
      "/projects/p1?tab=vulnerabilities&vuln=vf-latest",
    );
    expect(screen.getByTestId("transition-approval-link-code")).toHaveAttribute(
      "href",
      "/projects/p1?tab=devsecops&view=findings&finding=sf-code",
    );
    expect(screen.getByTestId("transition-approval-link-code")).toHaveTextContent(
      "Open the finding",
    );
  });

  it("says what the finding is: severity by shape and word, the advisory, the package or place", async () => {
    renderPanel();
    const after = await screen.findByTestId("transition-approval-finding-after");
    expect(within(after).getByText("CVE-2021-44906")).toBeInTheDocument();
    expect(within(after).getByText("pkg:npm/minimist@1.2.0")).toBeInTheDocument();
    const severity = after.querySelector("[data-severity]");
    expect(severity).toHaveAttribute("data-severity", "critical");
    expect(severity).toHaveTextContent("Critical");
    // The shape goes with the word: colour is not the only signal.
    expect(severity?.querySelector("svg, [data-shape]")).not.toBeNull();

    const code = screen.getByTestId("transition-approval-finding-code");
    expect(code).toHaveTextContent("py/sql-injection");
    expect(code).toHaveTextContent("app/db.py");
    expect(screen.queryByTestId("transition-approval-finding-h")).not.toBeInTheDocument();
  });

  it("counts every kind in one list", async () => {
    renderPanel();
    const panel = await screen.findByTestId("transition-approvals-panel");
    expect(panel).toHaveTextContent("4 waiting");
    expect(within(panel).getAllByRole("listitem")).toHaveLength(4);
  });

  it("thanks the approver of a cut-over SCA request for moving a finding", async () => {
    const user = userEvent.setup();
    renderPanel();
    await user.click(await screen.findByTestId("transition-approve-after"));
    expect(await screen.findByText("Approved. The finding has moved.")).toBeInTheDocument();
  });

  it("names the check in Korean", async () => {
    await i18n.changeLanguage("ko");
    items = [row("c", "security_finding", { check_type: "container" })];
    renderPanel();
    expect(await screen.findByTestId("transition-approval-check-c")).toHaveTextContent(
      /^검사: 컨테이너$/,
    );
    expect(screen.getByTestId("transition-approval-kind-c")).toHaveTextContent(/^결과$/);
  });

  it("shows a check this build does not know as stored", async () => {
    items = [row("n", "security_finding", { check_type: "fuzzing" })];
    renderPanel();
    expect(await screen.findByTestId("transition-approval-check-n")).toHaveTextContent(
      /^Check: fuzzing$/,
    );
  });
});

describe("approvalSubject", () => {
  it("reads the old SCA kind's check and scan row without the queue's fields", () => {
    const bare = row("x", "sca_finding");
    expect(queueKind(bare)).toBe("finding");
    expect(approvalCheckType(bare)).toBe("sca");
    expect(subjectLink(bare)?.to).toBe("/projects/p1?tab=vulnerabilities&vuln=vf-x");
  });

  it("names no check for a security finding the response says nothing about", () => {
    expect(approvalCheckType(row("y", "security_finding"))).toBeNull();
  });

  it("links nothing where there is no project", () => {
    expect(subjectLink(row("a", "security_finding", { project_id: null }))).toBeNull();
    expect(subjectLink(row("b", "hold", { project_id: null }))).toBeNull();
    expect(subjectLink(row("c", "sca_finding", { project_id: null }))).toBeNull();
  });

  it("opens an exception on its project, or its group for a group rule", () => {
    expect(subjectLink(row("e", "exception"))?.to).toBe(
      "/projects/p1?tab=devsecops&view=findings&exception=x-e",
    );
    expect(subjectLink(row("g", "exception", { project_id: null }))?.to).toBe(
      "/groups/g1?dtab=exceptions&exception=x-g",
    );
    expect(subjectLink(row("z", "exception", { exception_id: null }))).toBeNull();
  });

  it("opens the findings view for a hold", () => {
    expect(subjectLink(row("h", "hold"))).toEqual({
      to: "/projects/p1?tab=devsecops&view=findings",
      labelKey: "open_findings",
    });
  });
});
