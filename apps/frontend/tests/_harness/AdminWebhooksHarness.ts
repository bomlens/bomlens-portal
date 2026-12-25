/**
 * AdminWebhooksHarness: `/admin/webhooks`, the inbound webhook history.
 */
import { expect, type Locator, type Page } from "@playwright/test";

const DEFAULT_BASE_URL = "http://localhost:5173";
const DEFAULT_TIMEOUT_MS = 10_000;

export class AdminWebhooksHarness {
  readonly page: Page;
  readonly baseUrl: string;

  constructor(page: Page, baseUrl: string = DEFAULT_BASE_URL) {
    this.page = page;
    this.baseUrl = baseUrl;
  }

  async goto(): Promise<void> {
    await this.page.goto(`${this.baseUrl}/admin/webhooks`);
    await this.expectMounted();
  }

  async expectMounted(): Promise<void> {
    await expect(this.page.getByTestId("admin-webhooks-page")).toBeVisible({
      timeout: DEFAULT_TIMEOUT_MS,
    });
    await expect
      .poll(
        async () =>
          this.page
            .getByTestId("admin-webhooks-table")
            .getAttribute("aria-busy"),
        { timeout: DEFAULT_TIMEOUT_MS },
      )
      .toBe("false");
  }

  /** The row of one delivery. */
  row(deliveryId: string): Locator {
    return this.page.locator(
      `[data-testid="admin-webhooks-row"][data-delivery-id="${deliveryId}"]`,
    );
  }

  async expectRow(deliveryId: string): Promise<void> {
    await expect(this.row(deliveryId)).toBeVisible({
      timeout: DEFAULT_TIMEOUT_MS,
    });
  }

  async expectNoRow(deliveryId: string): Promise<void> {
    await expect(this.row(deliveryId)).toHaveCount(0, {
      timeout: DEFAULT_TIMEOUT_MS,
    });
  }

  async filterByOutcome(outcome: string): Promise<void> {
    await this.page.getByTestId("admin-webhooks-outcome").selectOption(outcome);
    await expect(this.page).toHaveURL(new RegExp(`outcome=${outcome}`));
    await this.expectMounted();
  }

  async openRow(deliveryId: string): Promise<void> {
    // The first cell: a click on a link cell would navigate instead.
    await this.row(deliveryId).locator("td").first().click();
    await expect(this.page.getByTestId("admin-webhooks-drawer")).toBeVisible({
      timeout: DEFAULT_TIMEOUT_MS,
    });
  }

  /** The drawer's delivery id, whether a redelivery runs again, and the advice. */
  async expectAdvice(deliveryId: string, reprocesses: boolean): Promise<void> {
    await expect(
      this.page.getByTestId("admin-webhooks-drawer-delivery-id"),
    ).toHaveText(deliveryId);
    await expect(
      this.page.getByTestId("admin-webhooks-drawer-redelivery"),
    ).toHaveAttribute("data-reprocesses", String(reprocesses));
    await expect(
      this.page.getByTestId("admin-webhooks-drawer-action"),
    ).not.toBeEmpty();
  }
}
