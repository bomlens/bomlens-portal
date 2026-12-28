// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Waits for a screen to reach the state an accessibility scan is meant to
 * measure. axe reads the colors of the current frame, so a scan taken during a
 * fade or a color transition reports contrast that no settled screen has.
 */
import type { Page } from "@playwright/test";

export async function waitForSettledScreen(page: Page): Promise<void> {
  // The project header draws its Scan button disabled until the project has
  // loaded, which can be after the tab below it has its rows. Enabling it
  // starts a short color transition, so wait for that change first. A button
  // blocked by a running scan stays disabled and counts as settled.
  await page.waitForFunction(() => {
    const scan = document.querySelector<HTMLButtonElement>(
      '[data-testid="project-detail-scan"]',
    );
    return !scan || !scan.disabled || scan.dataset.scanBlocked === "active";
  });
  // Then every animation and transition that ends. Spinners and skeleton
  // pulses never do, and their frame is the steady state.
  await page.waitForFunction(() =>
    document
      .getAnimations()
      .filter((a) => a.effect?.getComputedTiming().iterations !== Infinity)
      .every((a) => a.playState === "finished" || a.playState === "idle"),
  );
}
