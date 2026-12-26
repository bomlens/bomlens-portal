// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/** The reporter that fails a CI run when a test was skipped. */
import type {
  FullResult,
  TestCase,
  TestResult,
} from "@playwright/test/reporter";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import UnexpectedSkips from "../../_harness/unexpectedSkips";

const passed = { status: "passed" } as FullResult;

function report(
  reporter: UnexpectedSkips,
  title: string,
  status: TestResult["status"],
  expectedStatus: TestCase["expectedStatus"] = status,
): void {
  reporter.onTestEnd(
    {
      titlePath: () => ["", "chromium", "a.spec.ts", "group", title],
      expectedStatus,
      annotations: [{ type: "skip", description: "no seed" }],
    } as unknown as TestCase,
    { status } as TestResult,
  );
}

describe("UnexpectedSkips", () => {
  let printed: ReturnType<typeof vi.spyOn>;
  beforeEach(() => {
    printed = vi.spyOn(console, "error").mockImplementation(() => {});
  });
  afterEach(() => {
    printed.mockRestore();
  });

  it("fails the run on a skipped test and names it with its reason", async () => {
    const reporter = new UnexpectedSkips();
    report(reporter, "ran", "passed");
    report(reporter, "left out", "skipped");
    expect(await reporter.onEnd(passed)).toEqual({ status: "failed" });
    expect(printed.mock.calls.flat().join("\n")).toContain(
      "a.spec.ts > group > left out: no seed",
    );
  });

  it("leaves a run without skips alone", async () => {
    const reporter = new UnexpectedSkips();
    report(reporter, "ran", "passed");
    expect(await reporter.onEnd(passed)).toBeUndefined();
  });

  it("accepts a listed skip, and only that one", async () => {
    const allowed = { "a.spec.ts > group > known": "needs a real provider" };
    const reporter = new UnexpectedSkips({ allowed });
    report(reporter, "known", "skipped");
    expect(await reporter.onEnd(passed)).toBeUndefined();
    report(reporter, "other", "skipped");
    expect(await reporter.onEnd(passed)).toEqual({ status: "failed" });
  });

  it("does not count a test that never ran because an earlier one failed", async () => {
    const reporter = new UnexpectedSkips();
    report(reporter, "behind a failure", "skipped", "passed");
    expect(await reporter.onEnd({ status: "failed" } as FullResult)).toBeUndefined();
  });

  it("keeps an interrupted run interrupted", async () => {
    const reporter = new UnexpectedSkips();
    report(reporter, "left out", "skipped");
    const result = { status: "interrupted" } as FullResult;
    expect(await reporter.onEnd(result)).toEqual({ status: "interrupted" });
  });
});
