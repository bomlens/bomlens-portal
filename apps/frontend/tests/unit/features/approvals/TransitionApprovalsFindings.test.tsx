/**
 * Deciding the requests of the findings workflow in /approvals (unit
 * 2a-14c): a security finding's status, a hold's release and a finding
 * exception. Every refusal the decision endpoint names reads in the row in
 * the reader's language.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { AxiosRequestConfig } from "axios";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { refusalMessage } from "@/features/approvals/approvalRefusalMessage";
import { TransitionApprovalsPanel } from "@/features/approvals/TransitionApprovalsPanel";
import { api } from "@/lib/api";
import i18n from "@/lib/i18n";
import { ProblemError } from "@/lib/problem";
import {
  APPROVAL_FAILURE_REASONS,
  APPROVAL_PROBLEM_VARIANTS,
  approvalRefusal,
  type ApprovalSubjectKind,
  type TransitionApprovalOut,
} from "@/lib/transitionApprovalsApi";
import en from "@/locales/en/approvals.json";
import ko from "@/locales/ko/approvals.json";

const BASE = "https://trustedoss.dev/problems/";

function row(id: string, kind: ApprovalSubjectKind, patch: Partial<TransitionApprovalOut> = {}): TransitionApprovalOut {
  return {
    id,
    subject_kind: kind,
    finding_id: null,
    security_finding_id: kind === "security_finding" ? `sf-${id}` : null,
    hold_id: kind === "hold" ? `h-${id}` : null,
    exception_id: kind === "exception" ? `x-${id}` : null,
    project_id: "p1",
    team_id: "g1",
    target_status: kind === "hold" ? "fixed" : kind === "exception" ? "approved" : "not_affected",
    justification: "Behind the admin console and SSO.",
    requested_by_user_id: "someone",
    state: "pending",
    decided_by_user_id: null,
    decision_note: null,
    decided_at: null,
    created_at: "2026-12-14T09:00:00Z",
    ...patch,
  };
}

function problem(status: number, slug: string | null, reason?: string, retryAfterSeconds: number | null = null) {
  return new ProblemError("refused", {
    status,
    title: "Refused",
    detail: "refused in English",
    problem: {
      type: slug ? `${BASE}${slug}` : "about:blank",
      title: "Refused",
      status,
      detail: "refused in English",
      ...(reason ? { reason } : {}),
    },
    retryAfterSeconds,
  });
}

let items: TransitionApprovalOut[];
let gets: string[];
let decisions: Array<{ url: string; body: unknown }>;
let answer: (id: string, body: { approve: boolean; note: string | null }) => Promise<unknown>;

beforeEach(async () => {
  await i18n.changeLanguage("en");
  gets = [];
  decisions = [];
  items = [
    row("e", "exception"),
    row("g", "exception", { project_id: null }),
    row("s", "security_finding"),
    row("h", "hold"),
  ];
  vi.spyOn(api, "get").mockImplementation(async (url: string) => {
    gets.push(url);
    if (url === "/v1/transition-approvals") return { data: { items, total: items.length } };
    if (url === "/v1/projects/p1/finding-exceptions/x-e") {
      return {
        data: {
          id: "x-e",
          scope_kind: "path_pattern",
          path_pattern: "tests/**",
          rule_id: null,
          security_finding_id: null,
          expires_on: "2027-03-31",
          approval_target_user_id: "me",
          pauses_sla: true,
        },
      };
    }
    if (url === "/v1/groups/g1/finding-exceptions/x-g") {
      return {
        data: {
          id: "x-g",
          scope_kind: "group_rule",
          path_pattern: null,
          rule_id: "CKV_AWS_18",
          security_finding_id: null,
          expires_on: "2027-01-31",
          approval_target_user_id: "other",
          pauses_sla: false,
        },
      };
    }
    throw new Error(`unexpected GET ${url}`);
  });
  answer = async (id, body) => ({ ...items.find((item) => item.id === id), state: body.approve ? "approved" : "rejected" });
  vi.spyOn(api, "post").mockImplementation(async (url: string, body?: unknown) => {
    decisions.push({ url, body });
    const id = url.split("/").at(-2) ?? "";
    return { data: await answer(id, body as { approve: boolean; note: string | null }) };
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

function renderPanel() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <TransitionApprovalsPanel currentUserId="me" />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("findings requests in the approval queue", () => {
  it("says how many wait, inline with the title", async () => {
    renderPanel();
    const panel = await screen.findByTestId("transition-approvals-panel");
    expect(panel).toHaveTextContent("4 waiting");
  });

  it("reads an exception's scope on its project, or its group for a group rule", async () => {
    renderPanel();
    expect(await screen.findByTestId("transition-approval-subject-e")).toHaveTextContent(
      "A path pattern: tests/**, last day 2027-03-31 (UTC)",
    );
    expect(await screen.findByTestId("transition-approval-subject-g")).toHaveTextContent(
      "A rule in a group: CKV_AWS_18",
    );
    expect(gets).toContain("/v1/groups/g1/finding-exceptions/x-g");
    expect(screen.getByTestId("transition-approval-link-g")).toHaveAttribute(
      "href",
      "/groups/g1?dtab=exceptions&exception=x-g",
    );
    expect(screen.getByTestId("transition-approval-link-e")).toHaveAttribute(
      "href",
      "/projects/p1?tab=devsecops&view=findings&exception=x-e",
    );
    expect(screen.getByTestId("transition-approval-link-s")).toHaveAttribute(
      "href",
      "/projects/p1?tab=devsecops&view=findings&finding=sf-s",
    );
  });

  it("names the check, the advisory and the package of a finding exception, not an id prefix", async () => {
    items = [row("f", "exception", { check_type: "sca" })];
    const get = vi.mocked(api.get).getMockImplementation()!;
    vi.mocked(api.get).mockImplementation(async (url: string, config?: AxiosRequestConfig) => {
      if (url === "/v1/projects/p1/finding-exceptions/x-f") {
        return {
          data: {
            id: "x-f",
            scope_kind: "finding",
            path_pattern: null,
            rule_id: null,
            security_finding_id: "e24709b7-0000",
            check_type: "sca",
            subject_ref: "CVE-2024-99001",
            subject_package_purl: "pkg:npm/lodash@4.17.20",
            expires_on: "2027-03-31",
            approval_target_user_id: null,
            pauses_sla: false,
          },
        };
      }
      return get(url, config);
    });
    renderPanel();
    const subject = await screen.findByTestId("transition-approval-subject-f");
    expect(subject).toHaveTextContent("SCA · CVE-2024-99001 · lodash@4.17.20");
    expect(subject).not.toHaveTextContent("e24709b7");
  });

  it("shows the approver whether the exception pauses the SLA", async () => {
    renderPanel();
    expect(await screen.findByTestId("transition-approval-sla-e")).toHaveTextContent(
      "Pauses the SLA while it applies.",
    );
    expect(await screen.findByTestId("transition-approval-sla-g")).toHaveTextContent(
      "The SLA keeps running.",
    );
  });

  it("says when the requester named the reader to decide", async () => {
    renderPanel();
    expect(await screen.findByTestId("transition-approval-named-e")).toHaveTextContent(
      "You were asked to decide",
    );
    await screen.findByTestId("transition-approval-subject-g");
    expect(screen.queryByTestId("transition-approval-named-g")).toBeNull();
  });

  it("needs a reason to refuse an exception, and sends it as the note", async () => {
    renderPanel();
    const reject = await screen.findByTestId("transition-reject-e");
    expect(reject).toBeDisabled();
    await userEvent.type(screen.getByTestId("transition-note-e"), "   ");
    expect(reject).toBeDisabled();
    await userEvent.type(screen.getByTestId("transition-note-e"), "Fix the fixtures.");
    await userEvent.click(reject);
    await waitFor(() => expect(decisions).toHaveLength(1));
    expect(decisions[0]).toEqual({
      url: "/v1/transition-approvals/e/decision",
      body: { approve: false, note: "Fix the fixtures." },
    });
  });

  it("refuses other kinds without a note, and approves without one", async () => {
    renderPanel();
    const reject = await screen.findByTestId("transition-reject-h");
    expect(reject).toBeEnabled();
    await userEvent.click(screen.getByTestId("transition-approve-s"));
    await waitFor(() => expect(decisions).toHaveLength(1));
    expect(decisions[0].body).toEqual({ approve: true, note: null });
  });

  it.each([
    [problem(403, "security-finding-hold-target-retirer", "self_decision"), "target_retirer", "You retired the scan target"],
    [problem(409, "finding-exception-secondary-source", "subject_state"), "exception_secondary_source", "takes no exception now"],
    [problem(409, "security-finding-secondary-source", "subject_state"), "secondary_source", "baseline from the portal's own scan"],
    [problem(403, null, "self_decision"), "self_decision", "You asked for this change"],
    [problem(403, null, "baseline_key_holder"), "baseline_key_holder", "baseline key behind this hold"],
    [problem(403, null, "not_team_admin"), "not_team_admin", "needs a team admin"],
    [problem(409, null, "subject_state"), "subject_state", "has changed"],
    [problem(409, null, "already_decided"), "already_decided", "already decided"],
    [problem(422, null, "note_required"), "note_required", "needs a reason"],
    [problem(503, "security-finding-busy", "subject_busy", 5), "subject_busy", "Try again in 5 seconds"],
    [problem(503, null, undefined, null), "subject_busy", "Try again in a moment"],
    [problem(429, null, undefined, 30), "rate_limited", "Try again in 30 seconds"],
    [problem(422, null), "transition_refused", "no longer allowed"],
  ])("names a refused decision on its row (%#)", async (error, token, text) => {
    answer = async () => {
      throw error;
    };
    renderPanel();
    await userEvent.click(await screen.findByTestId("transition-approve-h"));
    const notice = await screen.findByTestId("transition-error-h");
    expect(notice).toHaveAttribute("data-error", token);
    expect(notice).toHaveTextContent(text);
    expect(notice).not.toHaveTextContent("refused in English");
    expect(screen.queryByTestId("transition-error-s")).toBeNull();
  });

  it.each([
    [en, "Ask for the exception on a lower group", "Try again in 5 seconds"],
    [ko, "더 낮은 그룹에 예외를 요청하거나", "5초 뒤에"],
  ])("advises a lower group only when the refusal names no wait", (bundle, advice, wait) => {
    const t = i18n.getFixedT(bundle === en ? "en" : "ko", "approvals");
    const text = (seconds: number | null, approvesGroupRule: boolean) =>
      refusalMessage(problem(503, null, "subject_busy", seconds), t, { approvesGroupRule }).text;
    expect(text(null, true)).toContain(advice);
    expect(text(5, true)).toContain(wait);
    expect(text(5, true)).not.toContain(advice);
    expect(text(null, false)).not.toContain(advice);
  });

  it.each([
    ["g", "approve", true],
    ["g", "reject", false],
    ["e", "approve", false],
  ])("gives that advice on the approval of a group rule only (%s, %s)", async (id, decision, advised) => {
    answer = async () => {
      throw problem(503, null, "subject_busy");
    };
    renderPanel();
    const row = within(await screen.findByTestId(`transition-approval-${id}`));
    if (decision === "reject") await userEvent.type(row.getByRole("textbox"), "Too wide");
    await userEvent.click(row.getByTestId(`transition-${decision}-${id}`));
    const notice = await screen.findByTestId(`transition-error-${id}`);
    expect(notice).toHaveAttribute("data-error", "subject_busy");
    expect(/lower group/.test(notice.textContent ?? "")).toBe(advised);
  });

  it("falls back to the generic sentence for a refusal it cannot name", async () => {
    answer = async () => {
      throw new Error("network down");
    };
    renderPanel();
    await userEvent.click(await screen.findByTestId("transition-approve-h"));
    expect(await screen.findByTestId("transition-error-h")).toHaveAttribute("data-error", "failed");
  });
});

describe("the refusal vocabulary", () => {
  it("reads the problem type before the shared token", () => {
    expect(approvalRefusal(problem(409, "finding-exception-secondary-source", "subject_state"))).toBe(
      "exception_secondary_source",
    );
    expect(approvalRefusal(problem(409, null, "subject_state"))).toBe("subject_state");
    expect(approvalRefusal(null)).toBeNull();
  });

  it("mirrors the backend's problem type variants", async () => {
    const { readFileSync } = await import("node:fs");
    const { resolve } = await import("node:path");
    const source = readFileSync(
      resolve(__dirname, "../../../../../backend/api/v1/transition_approvals.py"),
      "utf-8",
    );
    const block = /_VARIANTS[^=]*=\s*\{([\s\S]*?)\n\}/.exec(source);
    expect(block).not.toBeNull();
    const slugs = [...block![1].matchAll(/\("([a-z-]+)", "[a-z_]+"\)/g)].map((m) => m[1]);
    expect(slugs.length).toBeGreaterThanOrEqual(3);
    expect([...slugs].sort()).toEqual(Object.keys(APPROVAL_PROBLEM_VARIANTS).sort());
  });

  it.each([
    ["en", en],
    ["ko", ko],
  ])("%s has a sentence for every refusal and every kind", (_locale, bundle) => {
    const toast = bundle.transitions.toast as Record<string, string>;
    const tokens = [
      ...APPROVAL_FAILURE_REASONS,
      ...Object.values(APPROVAL_PROBLEM_VARIANTS),
      "rate_limited",
      "transition_refused",
    ];
    for (const token of tokens) expect(toast[`failed_${token}`], token).toBeTruthy();
    for (const token of ["subject_busy", "rate_limited"]) {
      expect(toast[`failed_${token}_after`], token).toContain("{{count}}");
    }
    for (const kind of ["finding", "hold", "exception"]) {
      expect(toast[`approved_${kind}`]).toBeTruthy();
      expect(toast[`rejected_${kind}`]).toBeTruthy();
      expect((bundle.transitions.kind as Record<string, string>)[kind]).toBeTruthy();
    }
  });

  it("names the wait in Korean too", async () => {
    await i18n.changeLanguage("ko");
    const { text } = refusalMessage(problem(503, null, "subject_busy", 9), i18n.getFixedT("ko", "approvals"));
    expect(text).toContain("9초");
  });
});
