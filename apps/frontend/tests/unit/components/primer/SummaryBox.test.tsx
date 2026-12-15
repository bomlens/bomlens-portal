// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * SummaryBox with its count and metric rows (design-system principles 2, 3
 * and 5): a count opens its rows and a zero opens nothing; a metric row
 * names its source and window and has no frame of its own.
 */
import { FlameIcon } from "@primer/octicons-react";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";

import { SummaryBox } from "@/components/primer/SummaryBox";
import { SummaryCountRow } from "@/components/primer/SummaryCountRow";
import { SummaryMetricRow } from "@/components/primer/SummaryMetricRow";
import { sparklinePoints } from "@/lib/sparkline";

function Where() {
  const location = useLocation();
  return <p data-testid="where">{location.pathname + location.search}</p>;
}

function renderInRouter(ui: React.ReactNode) {
  return render(
    <MemoryRouter initialEntries={["/"]}>
      <Routes>
        <Route path="*" element={<>{ui}<Where /></>} />
      </Routes>
    </MemoryRouter>,
  );
}

describe("SummaryBox", () => {
  it("is a labelled section with a muted head and a list of rows", () => {
    renderInRouter(
      <SummaryBox
        title="Items to check first"
        subtitle="A reference order, not a verdict."
        end={<a href="/all">All components</a>}
        data-testid="box"
      >
        <SummaryCountRow label="Known exploited" count={1} to="/x" data-testid="row" />
      </SummaryBox>,
    );
    const box = screen.getByRole("region", { name: "Items to check first" });
    expect(box).toHaveAttribute("data-testid", "box");
    // 1 px border, 6 px radius, no shadow.
    expect(box.className).toContain("rounded-md");
    expect(box.className).toMatch(/(^|\s)border(\s|$)/);
    expect(box.className).not.toMatch(/shadow/);
    expect(screen.getByTestId("box-head").className).toContain("bg-muted");
    expect(screen.getByRole("heading", { level: 2 }).className).toContain("text-sm");
    expect(screen.getByTestId("box-subtitle")).toHaveTextContent("A reference order");
    expect(within(screen.getByTestId("box-end")).getByRole("link")).toHaveAttribute("href", "/all");
    expect(screen.getByTestId("box-rows").tagName).toBe("UL");
  });

  it("pads free content in the body layout and can take an h3", () => {
    renderInRouter(
      <SummaryBox title="Severity distribution" layout="body" headingLevel={3} data-testid="dist">
        <p>bar</p>
      </SummaryBox>,
    );
    expect(screen.getByRole("heading", { level: 3 })).toHaveTextContent("Severity distribution");
    expect(screen.getByTestId("dist-body")).toHaveTextContent("bar");
    expect(screen.getByTestId("dist-body").className).toContain("p-4");
    expect(screen.queryByTestId("dist-rows")).toBeNull();
  });

  it("puts the source and the limit in a footnote below the body", () => {
    renderInRouter(
      <SummaryBox
        title="Open critical"
        source="Source: the latest successful scan."
        limit="Archived projects are left out."
        data-testid="box"
      >
        <SummaryCountRow label="Known exploited" count={1} to="/x" data-testid="row" />
      </SummaryBox>,
    );
    const footnote = screen.getByTestId("box-footnote");
    expect(screen.getByTestId("box-source")).toHaveTextContent("Source: the latest successful scan.");
    expect(screen.getByTestId("box-limit")).toHaveTextContent("Archived projects are left out.");
    // Below the rows, not in the head.
    expect(within(screen.getByTestId("box-head")).queryByText(/Source:/)).toBeNull();
    expect(
      screen.getByTestId("box-rows").compareDocumentPosition(footnote) &
        Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
  });

  it("shows the source alone, and no footnote when there is neither", () => {
    const { unmount } = renderInRouter(
      <SummaryBox title="Feeds" source="Source: each feed." data-testid="feeds" />,
    );
    expect(screen.getByTestId("feeds-source")).toHaveTextContent("Source: each feed.");
    expect(screen.queryByTestId("feeds-limit")).toBeNull();
    unmount();
    renderInRouter(<SummaryBox title="Plain" data-testid="plain" />);
    expect(screen.queryByTestId("plain-footnote")).toBeNull();
  });

  it("leaves flush content unpadded, for a table that runs to the border", () => {
    renderInRouter(
      <SummaryBox title="Recent scans" layout="flush" data-testid="scans">
        <table />
      </SummaryBox>,
    );
    expect(screen.getByTestId("scans-body").className).not.toContain("p-4");
    expect(screen.queryByTestId("scans-rows")).toBeNull();
  });
});

describe("SummaryCountRow", () => {
  it("makes the whole row a link to the counted rows", () => {
    renderInRouter(
      <SummaryBox title="Check first">
        <SummaryCountRow
          icon={FlameIcon}
          label="Known exploited vulnerabilities"
          description="Source: this scan's vulnerability results"
          count={1234}
          to="/projects?kev_due=1"
          data-testid="kev"
        />
      </SummaryBox>,
    );
    const link = screen.getByRole("link", { name: /Known exploited vulnerabilities/ });
    expect(link).toHaveAttribute("data-testid", "kev-link");
    expect(link).toHaveTextContent("Source: this scan's vulnerability results");
    const count = screen.getByTestId("kev-count");
    expect(count.className).toContain("tabular-nums");
    expect(count.childNodes).toHaveLength(1);
    expect(count.textContent).toBe("1,234");
    fireEvent.click(link);
    expect(screen.getByTestId("where")).toHaveTextContent("/projects?kev_due=1");
  });

  it("dims a zero and opens nothing", () => {
    renderInRouter(
      <SummaryBox title="Check first">
        <SummaryCountRow label="Fixable criticals" count={0} to="/vulns" data-testid="zero" />
      </SummaryBox>,
    );
    expect(screen.queryByRole("link")).toBeNull();
    const row = screen.getByTestId("zero-link");
    expect(row).toHaveAttribute("aria-disabled", "true");
    expect(row.className).toContain("text-muted-foreground");
    expect(screen.getByTestId("zero-count")).toHaveTextContent("0");
  });

  it("calls onSelect for a row that filters the screen it is on", () => {
    const onSelect = vi.fn();
    renderInRouter(
      <SummaryBox title="Check first">
        <SummaryCountRow label="Critical" count={2} onSelect={onSelect} data-testid="crit" />
      </SummaryBox>,
    );
    fireEvent.click(screen.getByRole("button", { name: /Critical/ }));
    expect(onSelect).toHaveBeenCalledTimes(1);
  });

  it("uses an outside address as a plain anchor", () => {
    renderInRouter(
      <SummaryBox title="Check first">
        <SummaryCountRow label="Docs" count={3} href="https://example.test/x" data-testid="ext" />
      </SummaryBox>,
    );
    expect(screen.getByRole("link", { name: /Docs/ })).toHaveAttribute("href", "https://example.test/x");
  });
});

describe("SummaryMetricRow", () => {
  it("shows label, value, change, sparkline and the source and window line", () => {
    renderInRouter(
      <SummaryBox title="Trends">
        <SummaryMetricRow
          label="Risk score"
          value="72"
          delta={{ text: "+4", direction: "up", tone: "bad" }}
          sparkline={[60, 64, 70, 72]}
          source="Latest scan per project"
          timeWindow="Last 30 days"
          to="/projects/p1?tab=overview"
          data-testid="risk"
        />
      </SummaryBox>,
    );
    const link = screen.getByRole("link", { name: /Risk score/ });
    expect(link).toHaveAttribute("href", "/projects/p1?tab=overview");
    const value = screen.getByTestId("risk-value");
    expect(value.className).toContain("tabular-nums");
    expect(value.textContent).toBe("72");
    const delta = screen.getByTestId("risk-delta");
    expect(delta).toHaveAttribute("data-direction", "up");
    expect(delta.className).toContain("text-status-warning-foreground");
    expect(delta.querySelector("svg")).not.toBeNull();
    expect(delta.querySelector(".tabular-nums")?.textContent).toBe("+4");
    expect(screen.getByTestId("risk-sparkline")).toHaveAttribute("aria-hidden", "true");
    expect(screen.getByTestId("risk-source")).toHaveTextContent("Latest scan per project·Last 30 days");
  });

  it("has no frame of its own, so the figure is not a card", () => {
    renderInRouter(
      <SummaryBox title="Trends">
        <SummaryMetricRow label="SLA attainment" value="94%" data-testid="sla" />
      </SummaryBox>,
    );
    const row = screen.getByTestId("sla-link");
    expect(row.className).not.toMatch(/(^|\s)(border|rounded[\w-]*|shadow[\w-]*)(\s|$)/);
    // No target: plain text, no chevron, no change, no sparkline.
    expect(screen.queryByRole("link")).toBeNull();
    expect(screen.queryByTestId("sla-delta")).toBeNull();
    expect(screen.queryByTestId("sla-sparkline")).toBeNull();
    expect(row.querySelector("svg")).toBeNull();
  });

  it("colours a welcome change as good and a flat one as neutral without an arrow", () => {
    renderInRouter(
      <SummaryBox title="Trends">
        <SummaryMetricRow label="A" value="1" delta={{ text: "−2", direction: "down", tone: "good" }} data-testid="a" />
        <SummaryMetricRow label="B" value="1" delta={{ text: "0", direction: "flat" }} data-testid="b" />
      </SummaryBox>,
    );
    expect(screen.getByTestId("a-delta").className).toContain("text-status-success-foreground");
    expect(screen.getByTestId("b-delta").className).toContain("text-muted-foreground");
    expect(screen.getByTestId("b-delta").querySelector("svg")).toBeNull();
  });
});

describe("sparklinePoints", () => {
  it("scales the highest point to the top and the lowest to the bottom", () => {
    const pts = sparklinePoints([0, 10]).split(" ");
    expect(pts).toEqual(["0.0,15.0", "64.0,1.0"]);
  });

  it("draws a flat series across the middle and nothing for one point", () => {
    expect(sparklinePoints([5, 5, 5])).toBe("0.0,8.0 32.0,8.0 64.0,8.0");
    expect(sparklinePoints([5])).toBe("");
  });
});
