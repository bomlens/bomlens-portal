/**
 * AdminUsageHarness: `/admin/usage`.
 */
import { expect, type Page } from "@playwright/test";

const DEFAULT_BASE_URL = "http://localhost:5173";
const DEFAULT_TIMEOUT_MS = 10_000;

export class AdminUsageHarness {
  readonly page: Page;
  readonly baseUrl: string;

  constructor(page: Page, baseUrl: string = DEFAULT_BASE_URL) {
    this.page = page;
    this.baseUrl = baseUrl;
  }

  async goto(): Promise<void> {
    await this.page.goto(`${this.baseUrl}/admin/usage`);
    await this.expectMounted();
  }

  async expectMounted(): Promise<void> {
    await expect(this.page.getByTestId("admin-usage-page")).toBeVisible({
      timeout: DEFAULT_TIMEOUT_MS,
    });
    // The tables, not the skeleton.
    await expect(this.page.getByTestId("admin-usage-months-table")).toBeVisible({
      timeout: DEFAULT_TIMEOUT_MS,
    });
  }

  async expectAccessDenied(): Promise<void> {
    await expect(this.page.getByTestId("admin-not-found")).toBeVisible({
      timeout: DEFAULT_TIMEOUT_MS,
    });
  }

  async selectPeriod(months: "3" | "6" | "12"): Promise<void> {
    await this.page.getByTestId("admin-usage-period").selectOption(months);
    await expect(this.monthRows()).toHaveCount(Number(months), {
      timeout: DEFAULT_TIMEOUT_MS,
    });
  }

  monthRows() {
    return this.page.locator('[data-testid^="admin-usage-month-"]:is(tr)');
  }
}
