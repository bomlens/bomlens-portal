/**
 * AdminTasksHarness: the scheduled-task history at `/admin/tasks`.
 */
import { expect, type Page } from "@playwright/test";

const DEFAULT_BASE_URL = "http://localhost:5173";
const DEFAULT_TIMEOUT_MS = 10_000;

export class AdminTasksHarness {
  readonly page: Page;
  readonly baseUrl: string;

  constructor(page: Page, baseUrl: string = DEFAULT_BASE_URL) {
    this.page = page;
    this.baseUrl = baseUrl;
  }

  async goto(): Promise<void> {
    await this.page.goto(`${this.baseUrl}/admin/tasks`);
    await this.expectMounted();
  }

  async expectMounted(): Promise<void> {
    await expect(this.page.getByTestId("admin-tasks-page")).toBeVisible({
      timeout: DEFAULT_TIMEOUT_MS,
    });
    await expect
      .poll(
        async () => this.page.getByTestId("admin-tasks-table").getAttribute("aria-busy"),
        { timeout: DEFAULT_TIMEOUT_MS },
      )
      .toBe("false");
  }

  async listNames(): Promise<string[]> {
    return this.page
      .getByTestId("admin-tasks-row")
      .evaluateAll((rows) => rows.map((row) => row.getAttribute("data-name") ?? ""));
  }

  async listStates(): Promise<string[]> {
    return this.page
      .getByTestId("admin-tasks-row")
      .evaluateAll((rows) => rows.map((row) => row.getAttribute("data-state") ?? ""));
  }

  async beatState(): Promise<string | null> {
    return this.page.getByTestId("admin-tasks-beat").getAttribute("data-state");
  }

  async filterBy(value: string): Promise<void> {
    await this.page.getByTestId(`admin-tasks-filter-${value}`).click();
    await expect(this.page.getByTestId(`admin-tasks-filter-${value}`)).toHaveAttribute(
      "data-active",
      "true",
    );
  }

  async openTask(name: string): Promise<void> {
    await this.page.locator(`[data-testid="admin-tasks-row"][data-name="${name}"]`).click();
    await expect(this.page.getByTestId("admin-task-drawer")).toBeVisible({
      timeout: DEFAULT_TIMEOUT_MS,
    });
    await expect(this.page.getByTestId("admin-task-runs")).toHaveAttribute("aria-busy", "false", {
      timeout: DEFAULT_TIMEOUT_MS,
    });
  }

  /** What the open drawer says to do. */
  async actionText(): Promise<string> {
    return this.page.getByTestId("admin-task-action").innerText();
  }
}
