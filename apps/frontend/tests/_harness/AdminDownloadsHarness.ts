/**
 * AdminDownloadsHarness: the download history at `/admin/downloads`.
 */
import { expect, type Page } from "@playwright/test";

import { DEFAULT_BASE_URL } from "./urls";

const DEFAULT_TIMEOUT_MS = 10_000;

export class AdminDownloadsHarness {
  readonly page: Page;
  readonly baseUrl: string;

  constructor(page: Page, baseUrl: string = DEFAULT_BASE_URL) {
    this.page = page;
    this.baseUrl = baseUrl;
  }

  async goto(query = ""): Promise<void> {
    await this.page.goto(`${this.baseUrl}/admin/downloads${query}`);
    await this.expectSettled();
  }

  async expectSettled(): Promise<void> {
    await expect(this.page.getByTestId("admin-downloads-page")).toBeVisible({
      timeout: DEFAULT_TIMEOUT_MS,
    });
    await expect(this.page.getByTestId("admin-downloads-table")).toHaveAttribute(
      "aria-busy",
      "false",
      { timeout: DEFAULT_TIMEOUT_MS },
    );
  }

  async rowTexts(): Promise<string[]> {
    return this.page.getByTestId("admin-downloads-row").allInnerTexts();
  }

  async chooseType(value: string): Promise<void> {
    await this.page.getByTestId("admin-downloads-type").selectOption(value);
    await this.expectSettled();
  }

  async chooseProject(name: string): Promise<void> {
    await this.page.getByTestId("admin-downloads-project").click();
    await this.page.getByTestId("admin-downloads-project-search").fill(name);
    await this.page
      .getByTestId("admin-downloads-project-option")
      .filter({ hasText: name })
      .first()
      .click();
    await this.expectSettled();
  }
}
