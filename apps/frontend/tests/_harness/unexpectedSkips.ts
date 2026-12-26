// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Playwright reporter that fails a run when a test was skipped and is not on
 * the list below. A skipped test looks like a passing one in the summary, so
 * a missing precondition would otherwise leave a feature untested unnoticed.
 *
 * playwright.config.ts adds it on CI, where the stack has every feature the
 * specs need. A local run without one of them may still skip.
 */
import type {
  FullResult,
  Reporter,
  TestCase,
  TestResult,
} from "@playwright/test/reporter";

/**
 * Skips that are accepted on CI: the test's title path from the file name on,
 * joined with " > ", and why it cannot run there. An entry that no longer
 * skips stays harmless; remove it when the test runs again.
 */
export const ALLOWED_SKIPS: Readonly<Record<string, string>> = {};

export default class UnexpectedSkips implements Reporter {
  private readonly allowed: Readonly<Record<string, string>>;
  private readonly unexpected = new Map<string, string>();

  constructor(options: { allowed?: Readonly<Record<string, string>> } = {}) {
    this.allowed = options.allowed ?? ALLOWED_SKIPS;
  }

  onTestEnd(test: TestCase, result: TestResult): void {
    // A test that did not run because an earlier one failed also ends as
    // skipped, but was expected to pass. That run has failed already.
    if (result.status !== "skipped" || test.expectedStatus !== "skipped") {
      return;
    }
    // titlePath() starts with the root and the project name.
    const title = test.titlePath().slice(2).join(" > ");
    if (title in this.allowed) return;
    const reason = test.annotations
      .filter((a) => a.type === "skip" || a.type === "fixme")
      .map((a) => a.description ?? a.type)
      .join("; ");
    this.unexpected.set(title, reason);
  }

  async onEnd(
    result: FullResult,
  ): Promise<{ status: FullResult["status"] } | undefined> {
    if (this.unexpected.size === 0) return undefined;
    console.error(
      `\n${this.unexpected.size} test(s) were skipped and are not in ` +
        "ALLOWED_SKIPS (tests/_harness/unexpectedSkips.ts):",
    );
    for (const [title, reason] of this.unexpected) {
      console.error(`  - ${title}${reason ? `: ${reason}` : ""}`);
    }
    return { status: result.status === "passed" ? "failed" : result.status };
  }
}
