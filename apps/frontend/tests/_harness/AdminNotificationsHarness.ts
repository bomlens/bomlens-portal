/**
 * AdminNotificationsHarness: the delivery history at `/admin/notifications`.
 */
import { expect, type Page } from "@playwright/test";

import { DEFAULT_BASE_URL } from "./urls";

const DEFAULT_TIMEOUT_MS = 10_000;

export class AdminNotificationsHarness {
  readonly page: Page;
  readonly baseUrl: string;

  constructor(page: Page, baseUrl: string = DEFAULT_BASE_URL) {
    this.page = page;
    this.baseUrl = baseUrl;
  }

  async goto(): Promise<void> {
    await this.page.goto(`${this.baseUrl}/admin/notifications`);
    await this.expectSettled();
  }

  async expectSettled(): Promise<void> {
    await expect(this.page.getByTestId("admin-notifications-page")).toBeVisible({
      timeout: DEFAULT_TIMEOUT_MS,
    });
    await expect(this.page.getByTestId("admin-notifications-table")).toHaveAttribute(
      "aria-busy",
      "false",
      { timeout: DEFAULT_TIMEOUT_MS },
    );
  }

  async listStatuses(): Promise<string[]> {
    return this.page
      .getByTestId("admin-notifications-row")
      .evaluateAll((rows) => rows.map((row) => row.getAttribute("data-status") ?? ""));
  }

  async showResult(value: string): Promise<void> {
    await this.page.getByTestId(`admin-notifications-status-${value}`).click();
    await expect(this.page.getByTestId(`admin-notifications-status-${value}`)).toHaveAttribute(
      "data-active",
      "true",
    );
    await this.expectSettled();
  }

  async channelText(channel: string): Promise<string> {
    return this.page.getByTestId(`admin-notifications-channel-${channel}`).first().innerText();
  }
}
