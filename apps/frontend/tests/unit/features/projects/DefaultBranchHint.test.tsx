/**
 * The "set the default branch" hint (stage 2b, D2b-6): shown for the package
 * gates whose verdicts cannot move to the finding layer because no scan of
 * the default branch exists, and for those only.
 */
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { DefaultBranchHint } from "@/features/projects/components/DefaultBranchHint";
import { gatesNeedingDefaultBranch } from "@/features/projects/lib/verdictView";
import type { ProjectVerdictCutover } from "@/lib/projectsApi";

const needs = (check_type: "sca" | "container"): ProjectVerdictCutover => ({
  check_type,
  state: "no_baseline_scan",
  needs_default_branch: true,
});
const moved = (check_type: "sca" | "container"): ProjectVerdictCutover => ({
  check_type,
  state: "cut_over",
  needs_default_branch: false,
});

describe("gatesNeedingDefaultBranch", () => {
  it("lists the gates that need it, sca first", () => {
    expect(
      gatesNeedingDefaultBranch({ verdict_cutover: [needs("container"), needs("sca")] }),
    ).toEqual(["sca", "container"]);
    expect(gatesNeedingDefaultBranch({ verdict_cutover: [moved("sca"), needs("container")] })).toEqual([
      "container",
    ]);
  });

  it("is empty for a project the API said nothing about", () => {
    expect(gatesNeedingDefaultBranch({ verdict_cutover: null })).toEqual([]);
    expect(gatesNeedingDefaultBranch(undefined)).toEqual([]);
    expect(gatesNeedingDefaultBranch({ verdict_cutover: [moved("sca")] })).toEqual([]);
  });
});

describe("DefaultBranchHint", () => {
  it("names the branch and the gate, and offers the action", () => {
    render(
      <DefaultBranchHint
        project={{ verdict_cutover: [needs("sca"), moved("container")], default_branch: "develop" }}
        variant="banner"
        action={<button type="button">go</button>}
      />,
    );
    const hint = screen.getByTestId("default-branch-hint");
    expect(hint).toHaveAttribute("data-gates", "sca");
    expect(hint.textContent).toContain("Set the default branch");
    expect(hint.textContent).toContain("(develop)");
    expect(hint.textContent).toContain("source and SBOM scans");
    expect(hint.textContent).not.toContain("container scans");
    expect(screen.getByRole("button", { name: "go" })).toBeInTheDocument();
  });

  it("reads an unset default branch as main", () => {
    render(
      <DefaultBranchHint
        project={{ verdict_cutover: [needs("container")], default_branch: null }}
        variant="inline"
      />,
    );
    expect(screen.getByTestId("default-branch-hint").textContent).toContain("(main)");
  });

  it("renders nothing when no gate needs it", () => {
    const { container } = render(
      <DefaultBranchHint
        project={{ verdict_cutover: [moved("sca")], default_branch: "main" }}
        variant="banner"
      />,
    );
    expect(container).toBeEmptyDOMElement();
  });
});
