/**
 * SlaBadge — unit tests (X1 SLA/aging).
 *
 * Validates the render contract:
 *   - status=null/undefined → nothing (no SLA for this severity).
 *   - each of the three server states → icon + literal state label (color is
 *     never the only signal) + `data-sla-status` anchor.
 *   - no fill and no outline in any state; colour on the icon only.
 *     overdue → danger alert icon and body-text word; imminent → warning
 *     clock icon and muted word; ok → muted check icon and word.
 *   - dueDate → tooltip always; inline only when `showDueDate` (drawer).
 *   - the state is the SERVER value verbatim — no client recomputation, so a
 *     stale-looking date never flips the badge away from what the server's
 *     `?sla=` filter matched.
 */
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { PersonDueDate, SlaBadge } from "@/features/projects/components/SlaBadge";

describe("SlaBadge", () => {
  it("renders nothing when status is null (no SLA for this severity)", () => {
    const { container } = render(
      <SlaBadge status={null} dueDate="2026-07-01T00:00:00Z" />,
    );
    expect(screen.queryByTestId("sla-badge")).not.toBeInTheDocument();
    expect(container).toBeEmptyDOMElement();
  });

  it("renders nothing when status is undefined (schema lag)", () => {
    const { container } = render(<SlaBadge status={undefined} />);
    expect(screen.queryByTestId("sla-badge")).not.toBeInTheDocument();
    expect(container).toBeEmptyDOMElement();
  });

  it("renders the overdue state: danger alert icon + literal label in body text", () => {
    render(<SlaBadge status="overdue" dueDate="2026-06-30T00:00:00Z" />);
    const badge = screen.getByTestId("sla-badge");
    expect(badge).toHaveAttribute("data-sla-status", "overdue");
    // Colour + text pairing, never color-only.
    expect(badge.textContent).toContain("Overdue");
    const icon = badge.querySelector("svg");
    expect(icon).toHaveAttribute("aria-hidden", "true");
    expect(icon?.getAttribute("class")).toContain("text-status-danger-foreground");
    expect(screen.getByText("Overdue").className).toContain("text-foreground");
    expect(screen.getByText("Overdue").className).toContain("font-semibold");
  });

  it("renders the imminent state with a warning icon and a muted word", () => {
    render(<SlaBadge status="imminent" dueDate="2026-07-05T00:00:00Z" />);
    const badge = screen.getByTestId("sla-badge");
    expect(badge).toHaveAttribute("data-sla-status", "imminent");
    expect(badge.querySelector("svg")?.getAttribute("class")).toContain(
      "text-status-warning-foreground",
    );
    expect(screen.getByText("Due soon").className).toContain("text-muted-foreground");
  });

  it("renders the ok state muted, icon and word alike", () => {
    render(<SlaBadge status="ok" dueDate="2026-12-01T00:00:00Z" />);
    const badge = screen.getByTestId("sla-badge");
    expect(badge).toHaveAttribute("data-sla-status", "ok");
    expect(badge.querySelector("svg")?.getAttribute("class")).toContain("text-muted-foreground");
    expect(screen.getByText("On track").className).toContain("text-muted-foreground");
  });

  it.each(["overdue", "imminent", "ok"] as const)(
    "paints no surface for %s: no fill, no outline",
    (status) => {
      render(<SlaBadge status={status} dueDate="2026-07-05T00:00:00Z" showDueDate />);
      const badge = screen.getByTestId("sla-badge");
      const painted = [badge, ...Array.from(badge.querySelectorAll("*"))]
        .map((el) => el.getAttribute("class") ?? "")
        .filter((c) => /(?:^|\s)(?:bg-|border(?:\s|-))/.test(c));
      expect(painted).toEqual([]);
    },
  );

  it("folds the due DATE into the tooltip without rendering it inline", () => {
    render(<SlaBadge status="ok" dueDate="2026-12-01T00:00:00Z" />);
    const badge = screen.getByTestId("sla-badge");
    // Date-granularity display: the time part of the ISO instant is dropped.
    expect(badge.getAttribute("title")).toContain("2026-12-01");
    expect(badge).toHaveAttribute("data-sla-due-date", "2026-12-01");
    expect(screen.queryByTestId("sla-badge-due-date")).not.toBeInTheDocument();
  });

  it("renders the due date inline when showDueDate is set (drawer surface)", () => {
    render(
      <SlaBadge status="imminent" dueDate="2026-07-05T12:34:56Z" showDueDate />,
    );
    const due = screen.getByTestId("sla-badge-due-date");
    // A <time>, so the visual gate masks the date, which moves every day.
    expect(due.tagName).toBe("TIME");
    expect(due.getAttribute("datetime")).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    expect(due.textContent).toContain("2026-07-05");
    // Never the raw time — deadlines are communicated at date granularity.
    expect(due.textContent).not.toContain("12:34");
  });

  it("omits the inline due date when the server sent none", () => {
    render(<SlaBadge status="ok" dueDate={null} showDueDate />);
    expect(screen.getByTestId("sla-badge")).toBeInTheDocument();
    expect(screen.queryByTestId("sla-badge-due-date")).not.toBeInTheDocument();
  });

  it("renders the server state verbatim — no client-side recomputation", () => {
    // A due date far in the FUTURE paired with server-status "overdue": the
    // badge must trust the server (operator-tuned windows / DB clock), so it
    // stays "overdue" instead of locally reclassifying to "ok".
    render(<SlaBadge status="overdue" dueDate="2099-01-01T00:00:00Z" />);
    const badge = screen.getByTestId("sla-badge");
    expect(badge).toHaveAttribute("data-sla-status", "overdue");
    expect(badge.textContent).toContain("Overdue");
  });

  it("bareDueDate shows the date without the Deadline prefix, tooltip keeps it", () => {
    render(
      <SlaBadge
        status="imminent"
        dueDate="2026-12-05T00:00:00Z"
        showDueDate
        bareDueDate
      />,
    );
    const due = screen.getByTestId("sla-badge-due-date");
    expect(due.textContent).toBe("2026-12-05");
    expect(screen.getByTestId("sla-badge")).toHaveAttribute(
      "title",
      expect.stringContaining("2026-12-05"),
    );
  });
});

describe("PersonDueDate (unit 3-01)", () => {
  it("renders nothing without a date", () => {
    const { container } = render(<PersonDueDate date={null} />);
    expect(container).toBeEmptyDOMElement();
  });

  it("writes the label out, with no SLA state word", () => {
    render(<PersonDueDate date="2026-12-01" />);
    const chip = screen.getByTestId("person-due-date");
    expect(chip).toHaveAttribute("data-person-due-on", "2026-12-01");
    expect(chip).toHaveTextContent("Set by a person, not an SLA 2026-12-01");
    expect(chip.textContent).not.toMatch(/Overdue|Due soon|On track/);
    expect(chip.getAttribute("title")).toContain("never turns overdue");
  });

  it("keeps the label for screen readers in the compact cell", () => {
    render(<PersonDueDate date="2026-12-01" compact />);
    const chip = screen.getByTestId("person-due-date");
    expect(chip).toHaveTextContent("2026-12-01");
    expect(screen.getByText("Set by a person, not an SLA").className).toContain("sr-only");
  });
});
