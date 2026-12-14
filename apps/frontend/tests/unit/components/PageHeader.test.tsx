/**
 * PageHeader — unit tests for W12-A.
 *
 * Coverage:
 *   - renders an H1 title + muted subtitle, `py-4` chrome.
 *   - omits the subtitle when no `description` is supplied.
 *   - one pattern (DA-1): meta line joined with middle dots, actions on the right.
 *   - The `actions` slot renders arbitrary nodes (buttons or meta), preserving
 *     caller-owned `data-testid`s so existing harness selectors survive.
 *   - `data-testid` is forwarded to the <header> root, and `titleProps` to the H1.
 *   - Chrome is `bg-background` + `border-b`.
 */
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { PageHeader } from "@/components/PageHeader";

describe("PageHeader", () => {
  it("renders an H1 title and muted subtitle", () => {
    render(
      <PageHeader
        title="Scans"
        description="Global scan queue"
        data-testid="hdr"
      />,
    );
    const root = screen.getByTestId("hdr");
    expect(root.tagName).toBe("HEADER");
    expect(root.className).toContain("bg-background");
    expect(root.className).toContain("border-b");
    expect(root.className).toContain("py-4");

    const title = screen.getByRole("heading", { level: 1 });
    expect(title).toHaveTextContent("Scans");
    expect(screen.getByText("Global scan queue").className).toContain(
      "text-muted-foreground",
    );
  });

  it("omits the subtitle when no description is supplied", () => {
    render(<PageHeader title="Users" data-testid="hdr2" />);
    expect(screen.getByTestId("hdr2").querySelector("p")).toBeNull();
  });

  it("renders one pattern: title, meta line and a right-side actions slot", () => {
    render(
      <PageHeader
        title="Projects"
        data-testid="hdr3"
        meta={[
          <span key="count">
            Projects <span className="tabular-nums">42</span>
          </span>,
          <span key="updated">Updated 2 min ago</span>,
        ]}
        actions={<button data-testid="register">Register</button>}
      />,
    );
    const root = screen.getByTestId("hdr3");
    // No slim bar any more: no fixed header height.
    expect(root.getAttribute("style")).toBeNull();
    expect(root.className).toContain("py-4");
    const meta = screen.getByTestId("hdr3-meta");
    expect(meta.className).toContain("text-muted-foreground");
    expect(meta.className).toContain("tabular-nums");
    // Items separated by one decorative middle dot.
    const dots = meta.querySelectorAll('[aria-hidden="true"]');
    expect(dots).toHaveLength(1);
    expect(dots[0].textContent).toBe("·");
    expect(meta.textContent).toBe("Projects 42·Updated 2 min ago");
    expect(screen.getByTestId("register")).toBeInTheDocument();
  });

  it("drops empty meta items together with their dot", () => {
    render(
      <PageHeader
        title="Scans"
        data-testid="hdr4"
        meta={[null, <span key="a">A</span>, false, "", <span key="b">B</span>]}
      />,
    );
    const meta = screen.getByTestId("hdr4-meta");
    expect(meta.querySelectorAll('[aria-hidden="true"]')).toHaveLength(1);
    expect(meta.textContent).toBe("A·B");
  });

  it("renders no meta line when there is nothing to say", () => {
    render(<PageHeader title="Scans" data-testid="hdr5" meta={[null, false]} />);
    expect(screen.queryByTestId("hdr5-meta")).toBeNull();
  });

  it("renders a single meta node under the description", () => {
    render(
      <PageHeader
        title="Health"
        description="System status"
        meta={<span data-testid="updated-at">updated 2m ago</span>}
        data-testid="hdr-meta"
      />,
    );
    expect(screen.getByTestId("updated-at")).toHaveTextContent("updated 2m ago");
  });

  it("forwards titleProps onto the H1 (e.g. a harness test id)", () => {
    render(
      <PageHeader
        title="Health"
        titleProps={{ "data-testid": "page-title" }}
      />,
    );
    const title = screen.getByTestId("page-title");
    expect(title.tagName).toBe("H1");
    expect(title).toHaveTextContent("Health");
  });
});
