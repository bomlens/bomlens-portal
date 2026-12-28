// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Domain verbs of the policy screens: the per-gate policy table on
 * `/policies` and the change requests tab of `/approvals`. No mocking: the
 * API verbs drive the running backend, which needs
 * `CHECK_POLICIES_WRITE_ENABLED` and `CHANGE_REQUESTS_ENABLED`.
 */
import { expect, type Page } from "@playwright/test";

import { ApprovalsHarness } from "./ApprovalsHarness";
import { DEFAULT_BASE_URL } from "./urls";

const DEFAULT_TIMEOUT_MS = 10_000;

export class PolicyChangesHarness {
  private readonly api: ApprovalsHarness;

  constructor(
    readonly page: Page,
    private readonly apiBase = process.env.BACKEND_BASE_URL ??
      process.env.VITE_API_BASE_URL ??
      DEFAULT_BASE_URL,
  ) {
    this.api = new ApprovalsHarness(page);
  }

  apiLogin(email: string, password: string): Promise<string> {
    return this.api.apiLogin(email, password);
  }

  private async call(token: string, method: "get" | "put", path: string, data?: unknown) {
    const res = await this.page.request[method](`${this.apiBase}${path}`, {
      headers: { Authorization: `Bearer ${token}` },
      data,
    });
    if (!res.ok()) throw new Error(`${method} ${path}: ${res.status()} ${await res.text()}`);
    return res.json();
  }

  /** Whether this backend serves both APIs; the scenario skips where it does not. */
  /** Whether this backend serves the observation counts. */
  async apiObservationCountsServed(token: string): Promise<boolean> {
    const about = (await this.call(token, "get", "/v1/about")) as {
      features?: Record<string, boolean>;
    };
    return Boolean(about.features?.check_policies && about.features?.gate_checks);
  }

  /** The observation line of one gate, for the selected group. */
  async expectObservation(groupId: string, check: string, text: string): Promise<void> {
    await this.page.getByTestId("check-policy-group").selectOption(groupId);
    await expect(
      this.page
        .locator(`[data-testid="check-policy-row"][data-check="${check}"]`)
        .getByTestId("check-policy-observation"),
    ).toHaveText(text);
  }

  async apiPolicyChangesServed(token: string): Promise<boolean> {
    const about = (await this.call(token, "get", "/v1/about")) as {
      features?: Record<string, boolean>;
    };
    return Boolean(about.features?.check_policies && about.features?.change_requests);
  }

  /** Ask for a second person on loosening writes in the group's organization. */
  async apiRequireApproval(token: string, groupId: string): Promise<void> {
    const group = (await this.call(token, "get", `/v1/check-policies/groups/${groupId}`)) as {
      organization_id: string;
    };
    await this.call(
      token,
      "put",
      `/v1/check-policies/organizations/${group.organization_id}/settings`,
      { policy_change_approval: "loosening_only" },
    );
  }

  async apiSetGroupEnforcement(
    token: string,
    groupId: string,
    check: string,
    mode: string,
  ): Promise<void> {
    await this.call(token, "put", `/v1/check-policies/groups/${groupId}/gates/${check}`, {
      enforcement_mode: mode,
    });
  }

  async apiEnforcement(token: string, groupId: string, check: string): Promise<string> {
    const group = (await this.call(token, "get", `/v1/check-policies/groups/${groupId}`)) as {
      effective: Array<{ check_type: string; enforcement_mode: string }>;
    };
    return group.effective.find((p) => p.check_type === check)!.enforcement_mode;
  }

  async apiPendingRequestId(token: string, groupId: string): Promise<string> {
    const list = (await this.call(token, "get", "/v1/change-requests?state=pending&page_size=200")) as {
      items: Array<{ id: string; group_id: string | null }>;
    };
    const found = list.items.find((item) => item.group_id === groupId);
    if (!found) throw new Error("no pending change request for the group");
    return found.id;
  }

  async gotoPolicies(): Promise<void> {
    await this.page.goto("/policies");
    await expect(this.page.getByTestId("check-policy-table")).toBeVisible({
      timeout: DEFAULT_TIMEOUT_MS,
    });
  }

  /** Loosen one gate's enforcement for a group, expecting a request, not a save. */
  async loosenEnforcement(groupId: string, check: string, mode: string): Promise<void> {
    await this.page.getByTestId("check-policy-group").selectOption(groupId);
    const row = this.page.locator(`[data-testid="check-policy-row"][data-check="${check}"]`);
    await row.getByTestId("check-policy-edit").click();
    await this.page.getByTestId("check-policy-enforcement_mode").selectOption(mode);
    await expect(this.page.getByTestId("check-policy-loosening")).toBeVisible();
    await this.page.getByTestId("check-policy-save").click();
    await expect(this.page.getByTestId("check-policy-requested")).toBeVisible();
  }

  async openChangeRequest(id: string): Promise<void> {
    await this.page.goto("/approvals?tab=changes");
    await this.page
      .locator(`[data-testid="change-request-row"][data-change-id="${id}"]`)
      .getByTestId("change-request-open")
      .click();
    await expect(this.page.getByTestId("change-request-detail")).toBeVisible();
  }

  async expectDiff(field: string, before: string, after: string): Promise<void> {
    const row = this.page.locator(
      `[data-testid="change-request-diff"] tr[data-field="${field}"]`,
    );
    await expect(row.getByTestId("diff-before")).toHaveText(before);
    await expect(row.getByTestId("diff-after")).toHaveText(after);
  }

  async approve(): Promise<void> {
    await this.page.getByTestId("change-request-approve").click();
  }

  async expectNoDecision(): Promise<void> {
    await expect(this.page.getByTestId("change-request-cancel")).toBeVisible();
    await expect(this.page.getByTestId("change-request-approve")).toHaveCount(0);
    await expect(this.page.getByTestId("change-request-reject")).toHaveCount(0);
  }

  /** Approve through the API, expecting a refusal; its `reason`. */
  async apiApproveRefusal(token: string, id: string): Promise<string> {
    const res = await this.page.request.post(
      `${this.apiBase}/v1/change-requests/${id}/decision`,
      { headers: { Authorization: `Bearer ${token}` }, data: { approve: true } },
    );
    if (res.ok()) throw new Error("the requester approved their own request");
    return String(((await res.json()) as { reason?: string }).reason);
  }

  async expectState(state: string): Promise<void> {
    await expect(this.page.getByTestId("change-request-detail")).toHaveAttribute(
      "data-state",
      state,
    );
  }
}
