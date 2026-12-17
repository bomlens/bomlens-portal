/** The two states of a vulnerability on the Vulnerabilities tab (stage 2b). */
import { describe, expect, it } from "vitest";

import { differingVerdict, shownStatus } from "@/features/projects/lib/verdictView";

describe("differingVerdict", () => {
  it("returns the person's verdict when it differs on a cut-over gate", () => {
    expect(
      differingVerdict({ status: "fixed", verdict_status: "exploitable", verdict_cut_over: true }),
    ).toBe("exploitable");
  });

  it("returns null when the two agree, the gate is not cut over, or the field is absent", () => {
    expect(
      differingVerdict({ status: "fixed", verdict_status: "fixed", verdict_cut_over: true }),
    ).toBeNull();
    expect(
      differingVerdict({ status: "fixed", verdict_status: "exploitable", verdict_cut_over: false }),
    ).toBeNull();
    expect(differingVerdict({ status: "fixed", verdict_cut_over: true })).toBeNull();
  });
});

describe("shownStatus", () => {
  it("shows a past scan the pinned status and the current view the lifecycle", () => {
    const finding = { status: "fixed" as const, pinned_status: "new" as const };
    expect(shownStatus(finding, true)).toBe("new");
    expect(shownStatus(finding, false)).toBe("fixed");
  });

  it("falls back to the status when the backend sent no pinned status", () => {
    expect(shownStatus({ status: "analyzing" }, true)).toBe("analyzing");
  });
});
