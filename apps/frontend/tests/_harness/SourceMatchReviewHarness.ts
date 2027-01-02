// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * SourceMatchReviewHarness: domain verbs for deciding about a source match, on
 * the Identification tab and in the approval of it.
 *
 * `stubReview` answers the review routes and the one change request in the
 * page, as `SourceMatchHarness` does for the settings and for the same reason:
 * a match needs the BomLens engine and a service to ask. The stub is shaped
 * like `api/v1/source_match_review.py`, whose own behaviour is asserted by
 * `tests/integration/test_source_match_review_api.py`.
 */
import { expect, type Route } from "@playwright/test";

import type {
  Bundle,
  BundleState,
  Decision,
  ItemState,
  ReviewItem,
  ReviewPage,
} from "../../src/features/source-match/review/api";
import type { ChangeRequest } from "../../src/lib/changeRequestsApi";
import { SourceMatchHarness } from "./SourceMatchHarness";

const AT = "2026-12-20T00:00:00Z";
const SCAN = "33333333-3333-4333-8333-333333333333";
const REQUEST = "55555555-5555-4555-8555-555555555555";
const SOMEBODY = "66666666-6666-4666-8666-666666666666";

function found(values: Partial<ReviewItem> & Pick<ReviewItem, "id" | "name">): ReviewItem {
  return {
    item_number: `group:${values.name}`,
    kind: "group",
    tier: "decide",
    state: "decide",
    reasons: ["copyleft"],
    licenses: ["GPL-3.0-only"],
    versions: { "1.2": 2 },
    candidates: [],
    file_count: 2,
    blocked: null,
    recheck_reason: null,
    proposed: false,
    proposal: null,
    confirmed: null,
    decision: null,
    ...values,
  };
}

interface Saved {
  review_id: string;
  decisions: {
    item_number: string;
    decision: Decision;
    reason?: string;
    declared_as?: string;
    version?: string;
    choice?: string;
  }[];
}

export class SourceMatchReviewHarness extends SourceMatchHarness {
  private version = 1;
  private items: ReviewItem[] = [
    found({ id: "i-copied", name: "copied" }),
    found({
      id: "i-changed",
      name: "changed",
      state: "recheck",
      recheck_reason: "files",
      decision: {
        sequence: 1,
        decision: "coincidence",
        reason: "generated from a template",
        declared_as: null,
        version: null,
        choice: null,
        decided_at: AT,
        on_this_scan: false,
      },
      // Confirmed on the branch, and this scan could not use it.
      confirmed: {
        sequence: 1,
        decision: "coincidence",
        reason: "generated from a template",
        declared_as: null,
        version: null,
        choice: null,
        branch: "main",
        from_default_branch: false,
        used: false,
        unused_because: "held",
        confirmed_at: "2027-01-01T00:00:00Z",
      },
    }),
    found({
      id: "i-suggested",
      name: "suggested",
      proposed: true,
      proposal: { decision: "ours", reason: "written here", declared_as: null, version: null, choice: null },
    }),
  ];
  private bundle: Bundle | null = null;
  private request: ChangeRequest | null = null;
  private project = "";
  /** The organization asks for a second person. */
  needsApproval = false;

  async stubReview(project: string): Promise<void> {
    this.project = project;
    await this.page.route(
      (url) =>
        /\/source-match\/(items|items\/[^/]+\/files|decisions|preview|bundles\/.+)$/.test(
          url.pathname,
        ),
      (route) => this.answerReview(route),
    );
    await this.page.route(
      (url) => /\/v1\/change-requests(\/[^/]+(\/decision)?)?$/.test(url.pathname),
      (route) => this.answerReview(route),
    );
    await this.page.route(
      (url) => /\/v1\/about$/.test(url.pathname),
      async (route) => {
        const response = await route.fetch();
        const body = (await response.json()) as { features: object };
        await route.fulfill({
          response,
          json: {
            ...body,
            features: { ...body.features, source_match: true, change_requests: true },
          },
        });
      },
    );
  }

  private reviewPage(state: string | null, only: string | null = null): ReviewPage {
    const counts: Partial<Record<ItemState, number>> = {};
    for (const item of this.items) counts[item.state] = (counts[item.state] ?? 0) + 1;
    return {
      review_id: "44444444-4444-4444-8444-444444444444",
      scan_id: SCAN,
      ref: "main",
      origin: "branch",
      is_latest: true,
      problem: null,
      etag: `1.${this.version}`,
      outcome: null,
      outcome_reason: null,
      bundles: this.bundle
        ? [{ id: this.bundle.id, state: this.bundle.state, requested_at: AT }]
        : [],
      counts,
      items: this.items.filter(
        (item) =>
          (state === null || item.state === state) && (only === null || item.id === only),
      ),
      next_cursor: null,
    };
  }

  private keep(saved: Saved): void {
    this.version += 1;
    for (const one of saved.decisions) {
      const item = this.items.find((x) => x.item_number === one.item_number);
      if (!item) continue;
      item.state = one.decision === "later" ? "decide" : "decided";
      item.recheck_reason = null;
      item.decision = {
        sequence: this.version,
        decision: one.decision,
        reason: one.reason ?? null,
        declared_as: one.declared_as ?? null,
        version: one.version ?? null,
        choice: one.choice ?? null,
        decided_at: AT,
        on_this_scan: true,
      };
    }
  }

  private preview(): Bundle {
    const decided = this.items.filter((item) => item.state === "decided");
    const corrected = decided.filter((item) => item.decision?.version);
    const gone = decided.filter((item) =>
      ["ours", "coincidence", "declared"].includes(item.decision?.decision ?? ""),
    );
    const purl = (item: ReviewItem, version: string | null = "1.2") =>
      `pkg:github/acme/${item.name}@${version}`;
    return {
      id: "77777777-7777-4777-8777-777777777777",
      ref: "main",
      origin: "branch",
      state: "queued",
      failure_reason: null,
      scan_id: SCAN,
      newer_scan: false,
      newer_decisions: false,
      same_commit_refs: ["release"],
      needs_approval: this.needsApproval,
      change_request_id: null,
      approved: false,
      requested_at: AT,
      confirmed_at: null,
      expires_at: null,
      details_deleted: false,
      decisions_count: decided.length,
      decisions: decided.map((item) => ({
        sequence: item.decision?.sequence ?? 0,
        item_number: item.item_number,
        kind: item.kind,
        name: item.name,
        decision: item.decision?.decision ?? "",
        reason: item.decision?.reason ?? null,
        declared_as: null,
        version: item.decision?.version ?? null,
        choice: item.decision?.choice ?? null,
        unlisted_version: item.decision?.decision === "version",
        weaker_choice: item.candidates.some(
          ({ library, weaker }) => weaker && library === item.decision?.choice,
        ),
        unranked_choice: false,
        already_declared: false,
        recheck_reason: null,
      })),
      added_count: 0,
      added: [],
      changed_count: corrected.length,
      changed: corrected.map((item) => ({
        purl: purl(item, item.decision?.version),
        name: item.name,
        version: item.decision?.version ?? null,
        previous_version: "1.2",
        licenses: item.licenses,
      })),
      removed_count: gone.length,
      removed: gone.map((item) => ({
        purl: purl(item),
        name: item.name,
        version: "1.2",
        licenses: item.licenses,
      })),
      allowed_count: gone.length,
      allowed: gone.map((item) => ({
        rule: "forbidden_license",
        purl: purl(item),
        value: "GPL-3.0-only",
      })),
      unchecked_count: 0,
      unchecked: [],
      newly_blocking_count: 0,
      newly_blocking: [],
    };
  }

  private ask(bundle: Bundle, justification: string | null): ChangeRequest {
    return {
      id: REQUEST,
      organization_id: SOMEBODY,
      group_id: null,
      target_kind: "source_match",
      target_id: this.project,
      target_key: "bundle:x",
      payload: {
        action: "apply_bundle",
        bundle_id: bundle.id,
        ref: "main",
        decision_count: bundle.decisions_count,
        recheck_count: 0,
        allowed_count: bundle.allowed_count,
        allowed: bundle.allowed,
        newly_blocking_count: 0,
        newly_blocking: [],
      },
      base_revision: 0,
      classification: "loosening",
      state: "pending",
      justification,
      requested_by_user_id: SOMEBODY,
      decided_by_user_id: null,
      decision_note: null,
      closed_at: null,
      expires_at: "2099-01-01T00:00:00Z",
      created_at: AT,
      target_name: "source-match",
      target_project_name: null,
      requested_by_name: "Somebody else",
    };
  }

  private async answerReview(route: Route): Promise<void> {
    const request = route.request();
    const headers = {
      "access-control-allow-origin": (await request.headerValue("origin")) ?? "*",
      "access-control-allow-credentials": "true",
      "access-control-allow-headers": "authorization,content-type,if-match",
      "access-control-allow-methods": "GET,POST",
    };
    const method = request.method();
    if (method === "OPTIONS") return route.fulfill({ status: 204, headers });
    const reply = (status: number, body: unknown) =>
      route.fulfill({
        status,
        headers,
        contentType: status < 400 ? "application/json" : "application/problem+json",
        body: JSON.stringify(body),
      });
    const url = new URL(request.url());
    const path = url.pathname;
    const ifMatch = await request.headerValue("if-match");
    const body: unknown = request.postData() ? request.postDataJSON() : null;
    if (method !== "GET") this.writes.push({ method, path, body, ifMatch });

    if (path.endsWith("/decisions") || path.endsWith("/preview")) {
      if (ifMatch !== `"1.${this.version}"`) {
        return reply(412, { title: "Precondition Failed", status: 412 });
      }
      if (path.endsWith("/decisions")) {
        this.keep(body as Saved);
        return reply(201, { saved: 1, etag: `1.${this.version}` });
      }
      this.bundle = this.preview();
      return reply(202, { id: this.bundle.id, state: "queued" });
    }
    if (path.endsWith("/items")) {
      const { searchParams: asked } = url;
      return reply(200, this.reviewPage(asked.get("state"), asked.get("item")));
    }
    if (path.endsWith("/files")) {
      return reply(200, {
        total: 2,
        files: ["src/copied/a.c", "src/copied/b.c"].map((name) => ({
          path: name,
          lines: "all",
          url: null,
          library: "copied",
        })),
      });
    }
    if (path.includes("/source-match/bundles/")) {
      const bundle = this.bundle;
      if (!bundle) return reply(404, { title: "Not Found", status: 404 });
      if (method === "POST") {
        const { justification } = body as { justification?: string };
        bundle.state = this.needsApproval ? "pending_approval" : "effective";
        if (this.needsApproval) {
          this.request = this.ask(bundle, justification ?? null);
          bundle.change_request_id = REQUEST;
        }
        return reply(this.needsApproval ? 202 : 200, {
          state: bundle.state,
          change_request_id: bundle.change_request_id,
        });
      }
      const now = { ...bundle };
      // The engine is done by the next look.
      if (bundle.state === "queued") bundle.state = "ready";
      return reply(200, now);
    }

    // The change request.
    if (path.endsWith("/change-requests")) {
      const items = this.request?.state === "pending" ? [this.request] : [];
      return reply(200, { items, total: items.length, page: 1, page_size: 25 });
    }
    if (!this.request || !this.bundle) return reply(404, { title: "Not Found", status: 404 });
    if (method === "POST") {
      const { approve } = body as { approve: boolean };
      this.request.state = approve ? "applied" : "rejected";
      this.bundle.state = approve ? "effective" : "rejected";
    }
    return reply(200, this.request);
  }

  /** Somebody else decides while the page is open, about the match of that name. */
  somebodyDecides(name?: string): void {
    if (name) {
      this.keep({
        review_id: "",
        decisions: [
          {
            item_number: `group:${name}`,
            decision: "coincidence",
            reason: "it is a template",
          },
        ],
      });
    } else this.version += 1;
    if (this.bundle) this.bundle.newer_decisions = true;
  }

  // ───── verbs ───────────────────────────────────────────────────────────

  private item(name: string) {
    // By its own name: a contested file also lists the names of its candidates.
    return this.page.getByTestId("source-match-row").filter({
      has: this.page.getByTestId("source-match-open-item").getByText(name, { exact: true }),
    });
  }

  async openReview(): Promise<void> {
    await this.openProjectTab("identification");
    await expect(this.page.getByTestId("source-match-review")).toBeVisible();
  }

  async expectStates(states: Partial<Record<ItemState | "all", number>>): Promise<void> {
    for (const [state, count] of Object.entries(states)) {
      await expect(this.page.getByTestId(`source-match-filter-${state}`)).toHaveAttribute(
        "data-count",
        String(count),
      );
    }
  }

  /** A confirmed decision is shown with where it is from, and that this scan lacks it. */
  async expectConfirmedAndUnused(name: string): Promise<void> {
    await expect(this.item(name).getByTestId("source-match-decision-from")).toHaveCount(2);
  }

  async openItem(name: string): Promise<void> {
    await this.item(name).getByTestId("source-match-open-item").click();
    await expect(this.page.getByTestId("source-match-decision-form")).toBeVisible();
    await expect(this.page.getByTestId("source-match-file").first()).toBeVisible();
  }

  /** A file that two libraries claim, `light` with the lighter license. */
  addContest(name: string): void {
    const claim = (library: string, license: string) => ({
      library,
      name: library,
      purls: [`pkg:github/acme/${library}`],
      versions: ["1.2"],
      licenses: [license],
      weaker: library === "light",
      unranked: false,
    });
    this.items.push(
      found({
        id: "i-contest",
        name,
        item_number: `contest:${name}`,
        kind: "contest",
        reasons: ["contest"],
        candidates: [claim("strict", "GPL-3.0-only"), claim("light", "MIT")],
      }),
    );
  }

  async decideOrigin(purl: string, reason: string): Promise<void> {
    await this.page.getByTestId("source-match-decide-origin").check();
    await this.page.getByTestId("source-match-decide-reason").fill(reason);
    await expect(this.page.getByTestId("source-match-decide-save")).toBeDisabled();
    await this.page
      .getByTestId("source-match-decide-libraries")
      .getByRole("radio", { name: purl })
      .check();
  }

  async decideVersion(version: string): Promise<void> {
    await this.page.getByTestId("source-match-decide-version").check();
    await this.page.getByTestId("source-match-decide-version-value").fill(version);
    await this.saveDecision();
  }

  async expectMarks(marks: string[]): Promise<void> {
    const shown = this.page.getByTestId("source-match-decision-mark");
    await expect(shown).toHaveCount(marks.length);
    for (const mark of marks) {
      await expect(shown.and(this.page.locator(`[data-mark="${mark}"]`))).toBeVisible();
    }
  }

  async decide(decision: "ours" | "coincidence", reason: string): Promise<void> {
    await expect(this.page.getByTestId("source-match-decide-save")).toBeDisabled();
    await this.page.getByTestId(`source-match-decide-${decision}`).check();
    await this.page.getByTestId("source-match-decide-reason").fill(reason);
    await this.saveDecision();
  }

  async saveDecision(): Promise<void> {
    await this.page.getByTestId("source-match-decide-save").click();
    await expect(this.page.getByTestId("source-match-item")).toHaveCount(0);
  }

  /** Saving is refused, and the match is shown as it is now. Nothing was replaced. */
  async expectSomebodyWasFaster(reason: string): Promise<void> {
    await this.page.getByTestId("source-match-decide-save").click();
    const said = this.page.getByTestId("source-match-conflict");
    await expect(said).toHaveAttribute("data-conflict", "changed");
    await expect(said).toContainText(reason);
  }

  async filterBy(state: ItemState): Promise<void> {
    await this.page.getByTestId(`source-match-filter-${state}`).click();
  }

  /** What the default branch decided only fills in the form here. */
  async useSuggestion(): Promise<void> {
    await expect(this.page.getByTestId("source-match-item-decision")).toHaveCount(0);
    await this.page.getByTestId("source-match-proposal-use").click();
  }

  async openPreview(): Promise<void> {
    await this.page.getByTestId("source-match-preview").click();
    await expect(this.page.getByTestId("source-match-confirm-form")).toBeVisible();
  }

  async expectChanged(text: string): Promise<void> {
    await expect(this.page.getByTestId("source-match-changed")).toContainText(text);
  }

  async expectRemoved(names: string[]): Promise<void> {
    const removed = this.page.getByTestId("source-match-removed");
    await expect(removed).toHaveAttribute("data-total", String(names.length));
    for (const name of names) await expect(removed).toContainText(name);
  }

  async confirm(reason: string): Promise<void> {
    await this.page.getByTestId("source-match-confirm-reason").fill(reason);
    await this.page.getByTestId("source-match-confirm").click();
    await expect(this.page.getByTestId("source-match-confirm-form")).toHaveCount(0);
  }

  async expectBundle(state: BundleState): Promise<void> {
    await expect(this.page.getByTestId("source-match-bundle-state")).toHaveAttribute(
      "data-state",
      state,
    );
  }

  async openRequest(): Promise<void> {
    await this.page.goto("/approvals?tab=changes");
    await this.page.getByTestId("change-request-open").click();
    await expect(this.page.getByTestId("change-request-source-match")).toBeVisible();
  }

  async expectSinceThePreview(): Promise<void> {
    await expect(this.page.getByTestId("source-match-newer-decisions")).toBeVisible();
    await expect(this.page.getByTestId("source-match-same-commit")).toContainText("release");
  }

  async approve(): Promise<void> {
    await this.page.getByTestId("change-request-approve").click();
    await expect(this.page.getByTestId("change-request-row")).toHaveCount(0);
  }
}
