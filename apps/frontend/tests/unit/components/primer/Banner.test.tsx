// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Banner (design-system principle 7): a title line, a short description,
 * the long text folded behind Details, several notices of one kind merged
 * into one banner, and a critical banner that keeps the page's surface with
 * red on its icon only.
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";

import { Alert, AlertDescription, AlertTitle } from "@/components/primer/alert";
import { Banner, BannerItem, BannerItems } from "@/components/primer/Banner";
import { Notice } from "@/components/primer/Notice";

import { parseDeclarations, parseRules } from "../../design/helpers/cssRules";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FRONTEND_ROOT = path.join(__dirname, "..", "..", "..", "..");
const primerCss = fs.readFileSync(path.join(FRONTEND_ROOT, "src", "primer.css"), "utf8");
const bannerDir = path.join(FRONTEND_ROOT, "node_modules", "@primer", "react", "dist", "Banner");
const bannerCss = fs
  .readdirSync(bannerDir)
  .filter((f) => f.endsWith(".css"))
  .map((f) => fs.readFileSync(path.join(bannerDir, f), "utf8"))
  .join("\n");

function declarationsFor(selector: string): Map<string, string> {
  const rule = parseRules(primerCss).find((r) => r.selector.trim() === selector);
  expect(rule, `primer.css has no rule for ${selector}`).toBeDefined();
  return new Map(parseDeclarations(rule!.body));
}

describe("Banner", () => {
  it("names itself by its title and shows the description", () => {
    render(
      <Banner tone="warning" title="Licence lookups were skipped" data-testid="b">
        Seven components were not looked up.
      </Banner>,
    );
    const banner = screen.getByTestId("b");
    expect(banner).toHaveAttribute("data-variant", "warning");
    expect(banner).toHaveAccessibleName("Licence lookups were skipped");
    expect(banner).toHaveTextContent("Seven components were not looked up.");
    // The title is a paragraph, so a banner adds no heading to the outline.
    expect(within(banner).queryByRole("heading")).toBeNull();
  });

  it("announces a critical banner at once and the rest politely", () => {
    const { unmount } = render(<Banner tone="critical" title="Malicious" data-testid="b" />);
    expect(screen.getByTestId("b")).toHaveAttribute("role", "alert");
    unmount();
    render(<Banner tone="info" title="Note" data-testid="b" />);
    expect(screen.getByTestId("b")).toHaveAttribute("role", "status");
  });

  it("folds the details until the reader opens them", async () => {
    render(
      <Banner tone="warning" title="Scan gaps" details={<p>The long text.</p>}>
        <BannerItems>
          <BannerItem label="Licence lookups were skipped" />
          <BannerItem label="Scancode did not run" />
        </BannerItems>
      </Banner>,
    );
    const details = screen.getByTestId("banner-details");
    expect(details).not.toHaveAttribute("open");
    expect(screen.getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      "Licence lookups were skipped",
      "Scancode did not run",
    ]);
    await userEvent.click(within(details).getByText("Details"));
    expect(details).toHaveAttribute("open");
    expect(screen.getByText("The long text.")).toBeVisible();
  });

  it("puts actions on their own row", () => {
    render(
      <Banner tone="critical" title="2 known-malicious packages" actions={<button type="button">View them</button>} />,
    );
    expect(screen.getByRole("button", { name: "View them" })).toBeInTheDocument();
  });
});

describe("banner colours in primer.css", () => {
  it("draws a critical banner on the card surface and border, red only on the icon", () => {
    const critical = declarationsFor('.app-banner[data-variant="critical"]');
    expect(critical.get("--bgColor-danger-muted")).toBe("hsl(var(--card))");
    expect(critical.get("--borderColor-danger-muted")).toBe("hsl(var(--border))");
    expect(critical.get("--fgColor-danger")).toBe("var(--status-danger-foreground)");
  });

  it("points at the variables Primer's critical banner really reads", () => {
    // If Primer renamed them, the rule above would set variables nothing
    // reads and the red fill would come back without a failing test.
    const variant = bannerCss.match(/\[data-variant=critical\]\{([^}]*)\}/);
    expect(variant).not.toBeNull();
    for (const name of ["--bgColor-danger-muted", "--borderColor-danger-muted", "--fgColor-danger"]) {
      expect(variant![1]).toContain(`var(${name}`);
    }
  });

  it.each([
    ["warning", "attention"],
    ["info", "accent"],
    ["success", "success"],
  ])("tints a %s banner with its status token and drops the tint in dark", (tone, primer) => {
    const status = tone === "info" ? "info" : tone;
    const light = declarationsFor(`.app-banner[data-variant="${tone}"]`);
    expect(light.get(`--bgColor-${primer}-muted`)).toBe(`var(--status-${status}-subtle)`);
    const dark = declarationsFor(`.dark .app-banner[data-variant="${tone}"]`);
    expect(dark.get(`--bgColor-${primer}-muted`)).toBe("hsl(var(--card))");
  });
});

describe("Alert and Notice follow the banner surface", () => {
  it("gives an error alert the card surface and a red icon it did not bring", () => {
    const { container } = render(
      <Alert variant="destructive" data-testid="a">
        <AlertTitle>Could not load</AlertTitle>
        <AlertDescription>Try again.</AlertDescription>
      </Alert>,
    );
    const alert = screen.getByTestId("a");
    expect(alert.className).toContain("bg-card");
    expect(alert.className).not.toContain("bg-status-danger-subtle");
    expect(alert.className).toContain("[&>svg]:text-status-danger-foreground");
    // Colour is never the only signal: an icon is drawn even though the
    // caller passed none.
    expect(container.querySelectorAll("svg")).toHaveLength(1);
  });

  it("does not add a second icon when the caller passed one", () => {
    const { container: withOcticon } = render(
      <Alert variant="destructive">
        <OwnIcon />
        <AlertDescription>Failed.</AlertDescription>
      </Alert>,
    );
    expect(withOcticon.querySelectorAll("svg")).toHaveLength(1);
  });

  it("gives an error notice the card surface with a red icon", () => {
    render(<Notice tone="error">Bad password</Notice>);
    const notice = screen.getByRole("alert");
    expect(notice.className).toContain("bg-card");
    expect(notice.className).not.toContain("bg-status-danger-subtle");
    expect(notice.querySelector("svg")?.getAttribute("class")).toContain(
      "text-status-danger-foreground",
    );
  });
});

function OwnIcon() {
  return <svg data-testid="own-icon" />;
}
