/**
 * The static demo's filters against the cases the server is tested with.
 */
import { describe, expect, it } from "vitest";

import { answerList, listFor, Unsupported } from "@/lib/demoStatic/lists/index";

import contract from "../../../../../../../tests/contracts/webhook-filter-cases.json";

const PATH = "/v1/admin/webhook-deliveries";

const FULL = {
  items: contract.rows.map((row, day) => ({
    ...row,
    id: `id-${day}`,
    delivery_id: `seed-${day}`,
    project_id: "p1",
    received_at: `2026-01-0${day + 1}T00:00:00Z`,
  })),
};

function ask(query: Record<string, string>) {
  const entry = listFor(PATH);
  if (!entry) throw new Error("no list entry");
  return answerList(entry, FULL, new URLSearchParams(query).toString(), {
    userId: null,
  }) as { items: { delivery_id: string }[]; total: number; has_more: boolean };
}

const days = (answer: ReturnType<typeof ask>) =>
  answer.items.map((i) => Number(i.delivery_id.split("-")[1]));

describe("static demo webhook deliveries", () => {
  it.each(contract.cases)("answers $query like the server", (c) => {
    const answer = ask({ ...(c.query as Record<string, string>), page: "1" });
    expect(days(answer)).toEqual(c.days);
    expect(answer.total).toBe(c.days.length);
  });

  it("filters by delivery id and project exactly", () => {
    expect(days(ask({ delivery_id: "seed-2" }))).toEqual([2]);
    expect(days(ask({ delivery_id: "seed" }))).toEqual([]);
    expect(ask({ project_id: "p1" }).total).toBe(4);
    expect(ask({ project_id: "p2" }).total).toBe(0);
  });

  it("pages and says whether more follow", () => {
    const first = ask({ page_size: "3" });
    expect([days(first), first.has_more]).toEqual([[3, 2, 1], true]);
    const second = ask({ page_size: "3", page: "2" });
    expect([days(second), second.has_more]).toEqual([[0], false]);
  });

  it("reads a bound with an offset as that instant", () => {
    // 09:00 in Seoul on the 2nd is the row received at 00:00 UTC.
    expect(days(ask({ from: "2026-01-02T09:00:00+09:00" }))).toEqual([3, 2, 1]);
    expect(days(ask({ to: "2026-01-02T08:59:00+09:00" }))).toEqual([0]);
  });

  const refused: Record<string, string>[] = [
    { provider: "bitbucket" },
    { outcome: "duplicate" },
    { delivery_id: "x".repeat(129) },
    { event_type: "" },
    { nope: "1" },
  ];
  it.each(refused)("does not answer %o, which the server refuses", (query) => {
    expect(() => ask(query)).toThrow(Unsupported);
  });
});
