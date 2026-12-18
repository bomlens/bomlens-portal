import { describe, expect, it } from "vitest";

import {
  decorateWithPriority,
  demoPriority,
  priorityKeys,
  withPriority,
} from "@/lib/demoStatic/lists/priority";
import { sortRows, type Row } from "@/lib/demoStatic/lists/core";

describe("static demo priority", () => {
  it("follows model p1 for a row with no service", () => {
    // Expected tiers are read off the backend's rules: base by severity, one
    // step up for the unknown context, floors for KEV and secrets.
    expect(demoPriority({ severity: "critical", kev: false }).tier).toBe("urgent");
    expect(demoPriority({ severity: "high", kev: false }).tier).toBe("high");
    expect(demoPriority({ severity: "low", kev: false }).tier).toBe("medium");
    expect(demoPriority({ severity: "low", kev: true }).tier).toBe("urgent");
    expect(demoPriority({ severity: "high", kev: false, reachable: false }).tier).toBe("medium");
    expect(demoPriority({ severity: "low", check_type: "secret_detection", secret: true }).tier).toBe("high");
    expect(
      demoPriority({ severity: "medium", check_type: "sca", epss_percentile: 0.95 }).tier,
    ).toBe("high");
  });

  it("names unknowns only on checks that name a vulnerability", () => {
    expect(demoPriority({ severity: "high", check_type: "sast" }).reasons).toEqual([
      "exposure_unknown",
      "environment_unknown",
    ]);
    expect(demoPriority({ severity: "high", check_type: "sca" }).reasons).toEqual([
      "exposure_unknown",
      "environment_unknown",
      "kev_unknown",
      "epss_unknown",
      "reachability_unknown",
      "fix_unknown",
    ]);
  });

  it("keeps the values a capture already has", () => {
    const stored: Row = { severity: "low", priority_tier: "urgent", priority_reasons: ["kev"] };
    expect(withPriority(stored)).toBe(stored);
  });

  it("orders by tier, then severity, then oldest", () => {
    const rows: Row[] = [
      { id: "c", severity: "low", first_seen_at: "2026-12-01T00:00:00Z" },
      { id: "b", severity: "high", first_seen_at: "2026-12-02T00:00:00Z" },
      { id: "a", severity: "critical", first_seen_at: "2026-12-03T00:00:00Z" },
      { id: "d", severity: "high", first_seen_at: "2026-12-01T00:00:00Z" },
    ].map(withPriority);
    expect(sortRows(rows, priorityKeys()).map((r) => r.id)).toEqual(["a", "d", "b", "c"]);
  });

  it("turns the switch on in /v1/about and fills list and detail rows", () => {
    const about = decorateWithPriority("/v1/about", { features: { intake_requests: true } });
    expect(about).toEqual({ features: { intake_requests: true, finding_priority: true } });
    const list = decorateWithPriority("/v1/projects/p/findings", {
      items: [{ severity: "high" }],
    }) as { items: Row[] };
    expect(list.items[0].priority_tier).toBe("high");
    const detail = decorateWithPriority("/v1/projects/p/findings/f", { severity: "high" }) as Row;
    expect(detail.priority_tier).toBe("high");
    const other = { items: [{ severity: "high" }] };
    expect(decorateWithPriority("/v1/projects/p/components", other)).toBe(other);
  });
});
