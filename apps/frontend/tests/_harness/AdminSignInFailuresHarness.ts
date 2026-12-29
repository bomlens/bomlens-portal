/**
 * AdminSignInFailuresHarness: the failed sign-in counts at
 * `/admin/sign-in-failures`.
 */
import { expect, type Page } from "@playwright/test";

import { DEFAULT_BASE_URL } from "./urls";

const DEFAULT_TIMEOUT_MS = 10_000;

export class AdminSignInFailuresHarness {
  readonly page: Page;
  readonly baseUrl: string;

  constructor(page: Page, baseUrl: string = DEFAULT_BASE_URL) {
    this.page = page;
    this.baseUrl = baseUrl;
  }

  async goto(): Promise<void> {
    await this.page.goto(`${this.baseUrl}/admin/sign-in-failures`);
    await this.expectSettled();
  }

  async expectSettled(): Promise<void> {
    await expect(this.page.getByTestId("admin-sign-in-failures-body")).toHaveAttribute(
      "aria-busy",
      "false",
      { timeout: DEFAULT_TIMEOUT_MS },
    );
  }

  async choosePeriod(days: number): Promise<void> {
    const chip = this.page.getByTestId(`admin-sign-in-failures-days-${days}`);
    await chip.click();
    await expect(chip).toHaveAttribute("data-active", "true");
    await this.expectSettled();
  }

  async periodCount(): Promise<number> {
    return this.page.getByTestId("sign-in-failure-periods").getByRole("row").count();
  }

  async addresses(): Promise<string[]> {
    return this.page
      .getByTestId("sign-in-failure-address")
      .evaluateAll((rows) => rows.map((row) => row.querySelector("td")?.textContent ?? ""));
  }

  async accountsWithFailures(): Promise<string[]> {
    return this.page.getByTestId("sign-in-failure-account").getByRole("link").allInnerTexts();
  }

  async openAccount(email: string): Promise<void> {
    await this.page.getByTestId("sign-in-failure-account").getByRole("link", { name: email }).click();
    await expect(this.page).toHaveURL(/\/admin\/users\?user=/);
  }
}
