/**
 * AdminDatabaseHarness: `/admin/health/database`.
 */
import { expect, type Page } from "@playwright/test";

const DEFAULT_BASE_URL = "http://localhost:5173";
const DEFAULT_TIMEOUT_MS = 10_000;

export type DatabaseSection = "connections" | "long" | "waits" | "tables";

export class AdminDatabaseHarness {
  readonly page: Page;
  readonly baseUrl: string;

  constructor(page: Page, baseUrl: string = DEFAULT_BASE_URL) {
    this.page = page;
    this.baseUrl = baseUrl;
  }

  /** Follow the link on the PostgreSQL card of `/admin/health`. */
  async openFromHealth(): Promise<void> {
    await this.page.getByTestId("admin-health-database-link").click();
    await this.expectMounted();
  }

  async expectMounted(): Promise<void> {
    await expect(this.page.getByTestId("admin-database-page")).toBeVisible({
      timeout: DEFAULT_TIMEOUT_MS,
    });
    await expect(this.page.getByTestId("admin-database-read-at")).toBeVisible({
      timeout: DEFAULT_TIMEOUT_MS,
    });
  }

  async expectSectionRead(section: DatabaseSection): Promise<void> {
    await expect(this.page.getByTestId(`admin-database-${section}`)).toHaveAttribute(
      "data-state",
      "read",
    );
  }

  async expectTableRows(): Promise<void> {
    await expect(this.page.getByTestId("admin-database-table-row").first()).toBeVisible();
  }

  async refresh(): Promise<void> {
    const response = this.page.waitForResponse(
      (r) => r.url().endsWith("/v1/admin/database") && r.ok(),
    );
    await this.page.getByTestId("admin-database-refresh").click();
    await response;
  }

  async expectAccessDenied(): Promise<void> {
    await this.page.goto(`${this.baseUrl}/admin/health/database`);
    await expect(this.page.getByTestId("admin-not-found")).toBeVisible({
      timeout: DEFAULT_TIMEOUT_MS,
    });
    await expect(this.page.getByTestId("admin-database-page")).toHaveCount(0);
  }
}
