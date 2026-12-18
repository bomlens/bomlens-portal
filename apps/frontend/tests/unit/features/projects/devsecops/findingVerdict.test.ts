// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { describe, expect, it } from "vitest";

import {
  changeStartsFrom,
  isPackageFinding,
  verdictBesideStatus,
  vulnerabilityDrawerPath,
} from "@/features/projects/devsecops/findingVerdict";

const base = {
  check_type: "sca" as const,
  status: "fixed" as const,
  verdict_cut_over: true,
  verdict_status: "exploitable" as const,
  secondary_source: false,
  package_purl: "pkg:npm/axios",
  vulnerability_ref: "CVE-2026-1001",
};

describe("findingVerdict (unit 2b-16)", () => {
  it("expands package findings of the SCA and container checks only", () => {
    expect(isPackageFinding(base)).toBe(true);
    expect(isPackageFinding({ ...base, check_type: "container" })).toBe(true);
    expect(isPackageFinding({ ...base, package_purl: null })).toBe(true);
    // A SAST rule that names a CVE is still not a package finding.
    expect(isPackageFinding({ ...base, check_type: "sast" })).toBe(false);
    expect(
      isPackageFinding({ ...base, package_purl: null, vulnerability_ref: null }),
    ).toBe(false);
  });

  it("starts a change from the person's verdict once the check is cut over", () => {
    expect(changeStartsFrom(base)).toBe("exploitable");
    expect(changeStartsFrom({ ...base, verdict_status: null })).toBe("new");
    expect(changeStartsFrom({ ...base, verdict_cut_over: false })).toBe("fixed");
    // The server takes a verdict on a cut-over row without a lifecycle status.
    expect(changeStartsFrom({ ...base, status: null })).toBe("exploitable");
    expect(changeStartsFrom({ ...base, status: null, verdict_status: null })).toBe("new");
    expect(changeStartsFrom({ ...base, status: null, verdict_cut_over: false })).toBeNull();
    expect(changeStartsFrom({ ...base, secondary_source: true })).toBeNull();
  });

  it("shows the verdict beside the status only when it says something else", () => {
    expect(verdictBesideStatus(base)).toBe("exploitable");
    expect(verdictBesideStatus({ ...base, verdict_status: "fixed" })).toBeNull();
    expect(verdictBesideStatus({ ...base, verdict_cut_over: false })).toBeNull();
    expect(verdictBesideStatus({ ...base, secondary_source: true })).toBeNull();
  });

  it("opens one scan's row in the Vulnerabilities tab drawer", () => {
    expect(vulnerabilityDrawerPath("p/1", "vf/9")).toBe(
      "/projects/p%2F1?tab=vulnerabilities&vuln=vf%2F9",
    );
  });
});
