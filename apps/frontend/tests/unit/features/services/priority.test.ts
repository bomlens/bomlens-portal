import { describe, expect, it, vi } from "vitest";

import {
  collectServiceFindings,
  topFindings,
  type PrioritizedItem,
} from "@/features/services/priority";
import type { PriorityTier } from "@/features/services/vocabulary";

const SERVICE = "svc";
const PROJECT = { id: "p1", name: "Payments" };

function item(
  id: string,
  stored: PriorityTier | null,
  forService: PriorityTier | null,
  extra: Partial<PrioritizedItem> = {},
  reasons: string[] = [],
): PrioritizedItem {
  return {
    id,
    severity: "high",
    priority_tier: stored,
    service_priorities: forService
      ? [{ service_id: SERVICE, priority_tier: forService, priority_reasons: reasons }]
      : [],
    ...extra,
  } as PrioritizedItem;
}

const pages = (...list: PrioritizedItem[][]) =>
  vi.fn(async (cursor: string | null) => {
    const index = cursor === null ? 0 : Number(cursor);
    return {
      items: list[index],
      next_cursor: index + 1 < list.length ? String(index + 1) : null,
    };
  });

describe("collectServiceFindings", () => {
  it("reads on while a later page can still enter the service's top", async () => {
    // Stored urgent, but low for this service: the next page's high wins.
    const fetch = pages(
      [item("a", "urgent", "low"), item("b", "urgent", "low")],
      [item("c", "high", "high")],
      [item("d", "medium", "medium")],
    );
    const result = await collectServiceFindings(PROJECT, SERVICE, fetch, {
      limit: 1,
      maxPages: 5,
    });
    expect(fetch).toHaveBeenCalledTimes(2);
    expect(result.partial).toBe(false);
    expect(topFindings([result], 1).map((f) => f.item.id)).toEqual(["c"]);
  });

  it("does not count an item lowered to the bound as settled", async () => {
    // "a" was stored urgent and is high here: an unread stored-high item can
    // still be more severe than it within the high tier.
    const fetch = pages(
      [item("a", "urgent", "high", { severity: "low" }), item("b", "high", "low")],
      [item("c", "high", "high", { severity: "critical" })],
    );
    const result = await collectServiceFindings(PROJECT, SERVICE, fetch, {
      limit: 1,
      maxPages: 5,
    });
    expect(fetch).toHaveBeenCalledTimes(2);
    expect(topFindings([result], 1).map((f) => f.item.id)).toEqual(["c"]);
  });

  it("stops once nothing further down can be more urgent", async () => {
    const fetch = pages([item("a", "urgent", "urgent")], [item("b", "low", "low")]);
    await collectServiceFindings(PROJECT, SERVICE, fetch, { limit: 1, maxPages: 5 });
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("says when the page cap left the top unsettled", async () => {
    const fetch = pages([item("a", "urgent", "low")], [item("b", "urgent", "low")]);
    const result = await collectServiceFindings(PROJECT, SERVICE, fetch, {
      limit: 1,
      maxPages: 1,
    });
    expect(result.partial).toBe(true);
  });

  it("stops at rows with no stored priority and leaves them out", async () => {
    const fetch = pages([item("a", null, null)], [item("b", "urgent", "urgent")]);
    const result = await collectServiceFindings(PROJECT, SERVICE, fetch, {
      limit: 1,
      maxPages: 5,
    });
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(result).toEqual({ findings: [], partial: false });
  });
});

describe("topFindings", () => {
  it("ranks an unknown severity below high and above medium", async () => {
    const result = await collectServiceFindings(
      PROJECT,
      SERVICE,
      pages([
        item("medium", "high", "high", { severity: "medium" }),
        item("unknown", "high", "high", { severity: "unknown" }),
        item("high", "high", "high"),
      ]),
      { limit: 10, maxPages: 1 },
    );
    expect(topFindings([result], 10).map((f) => f.item.id)).toEqual([
      "high",
      "unknown",
      "medium",
    ]);
  });

  it("orders by the service tier, then known exploitation, then severity", async () => {
    const result = await collectServiceFindings(
      PROJECT,
      SERVICE,
      pages([
        item("low-tier", "urgent", "low"),
        item("medium-sev", "high", "high", { severity: "medium" }),
        item("high-sev", "high", "high"),
        item("kev", "high", "high", { severity: "low" }, ["kev"]),
        item("urgent", "urgent", "urgent"),
      ]),
      { limit: 10, maxPages: 1 },
    );
    expect(topFindings([result], 10).map((f) => f.item.id)).toEqual([
      "urgent",
      "kev",
      "high-sev",
      "medium-sev",
      "low-tier",
    ]);
  });
});
