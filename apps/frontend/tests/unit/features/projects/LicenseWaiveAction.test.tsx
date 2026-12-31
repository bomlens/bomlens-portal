/**
 * LicenseWaiveAction: unit tests.
 *
 * The one waive control a forbidden Compliance row carries. Covers:
 *   1. group_admin sees an enabled "Waive..." trigger; opening it shows the
 *      dialog with the target list, reason (required) and expiry.
 *   2. Submit is blocked until a target and a non-empty reason (plus an
 *      expiry for a forbidden waiver) are set, then POSTs the exception
 *      scoped to the chosen component's purl with an ISO-widened expiry.
 *   3. With several targets the POST carries the one the user picked, not
 *      the first.
 *   4. An already-waived target shows the "Waived" badge (text label, not
 *      colour alone) with its reason, an "Un-waive" action that DELETEs the
 *      exception, and the row shows a "{n} waived" count.
 *   5. The trigger is disabled (role-gated, not hidden) for a developer, a
 *      viewer, a read-only snapshot and an unresolved team.
 *
 * The real `useLicenseWaive` hooks run against a mocked `licensePoliciesApi`
 * so the mutation wiring (invalidation, cache seeding) is exercised end to end.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  LicenseWaiveAction,
  type LicenseWaiveTarget,
} from "@/features/projects/components/LicenseWaiveAction";
import type {
  AppliedLicenseException,
  TeamLicensePolicyOut,
} from "@/lib/licensePoliciesApi";
import { ProblemError } from "@/lib/problem";

vi.mock("@/lib/licensePoliciesApi", async () => {
  return {
    addTeamLicenseException: vi.fn(),
    deleteTeamLicenseException: vi.fn(),
    getTeamLicenseExceptions: vi.fn(),
  };
});

import {
  addTeamLicenseException,
  deleteTeamLicenseException,
} from "@/lib/licensePoliciesApi";

const mockedAdd = vi.mocked(addTeamLicenseException);
const mockedDelete = vi.mocked(deleteTeamLicenseException);

const TEAM_ID = "00000000-0000-0000-0000-team00000001";
const PURL = "pkg:pypi/pyphen@0.14.0";
const PURL_B = "pkg:pypi/chardet@5.2.0";

function target(
  purl: string,
  label: string,
  existing: AppliedLicenseException | null = null,
): LicenseWaiveTarget {
  return { key: `cv-${label}`, label, purl, existing };
}

const ONE_TARGET = [target(PURL, "pyphen@0.14.0")];

const NONE: TeamLicensePolicyOut = {
  id: "p",
  organization_id: "o",
  team_id: null,
  name: null,
  category_overrides: {},
  license_exceptions: [],
  malicious_exceptions: [],
  unknown_license_category: "conditional",
  compound_operator_strategy: {
    AND: "most_restrictive",
    OR: "least_restrictive",
    WITH: "most_restrictive",
  },
  enabled: true,
  created_by_user_id: null,
  created_at: "2026-05-01T00:00:00Z",
  updated_at: "2026-05-01T00:00:00Z",
  applied_exceptions: [],
  own_malicious_exceptions: [],
  policy_in_effect: true,
};

function renderAction(
  props: Partial<React.ComponentProps<typeof LicenseWaiveAction>> = {},
) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>
      <LicenseWaiveAction
        projectId="p1"
        teamId={TEAM_ID}
        projectRole="group_admin"
        spdxId="GPL-2.0-only"
        targets={ONE_TARGET}
        {...props}
      />
    </QueryClientProvider>,
  );
}

function stateFor(purl: string): HTMLElement {
  const el = screen
    .getAllByTestId("license-waive-state")
    .find((s) => s.getAttribute("data-component-purl") === purl);
  if (!el) throw new Error(`no waive state for ${purl}`);
  return el;
}

afterEach(() => {
  vi.clearAllMocks();
});

describe("LicenseWaiveAction", () => {
  it("opens the dialog and requires a reason before submitting", async () => {
    const user = userEvent.setup();
    mockedAdd.mockResolvedValue(NONE);
    renderAction();

    const trigger = screen.getByTestId("license-waive-open");
    expect(trigger).toBeEnabled();
    expect(trigger).toHaveTextContent("Add exception…");
    // The accessible name carries the license, since the row has one button
    // and a screen reader in table mode hears it out of the row's context.
    expect(trigger).toHaveAccessibleName(/GPL-2\.0-only/);
    await user.click(trigger);

    expect(screen.getByTestId("license-waive-dialog")).toBeInTheDocument();
    // The only open target is preselected: there is nothing to choose.
    expect(screen.getByTestId("license-waive-target")).toBeChecked();
    expect(screen.getByTestId("license-waive-submit")).toBeDisabled();

    await user.type(
      screen.getByTestId("license-waive-reason"),
      "Disjunctive license, MPL chosen",
    );
    expect(screen.getByTestId("license-waive-submit")).toBeEnabled();
  });

  it("offers each license of an expression, and adds the exception for the chosen one", async () => {
    const user = userEvent.setup();
    mockedAdd.mockResolvedValue(NONE);
    const excepted = target(PURL, "pyphen@0.14.0", {
      spdx_id: "GPL-2.0-only",
      reason: "cleared",
      expires_at: null,
      component_purl: PURL,
      group_id: TEAM_ID,
      source: "group",
      in_force: true,
      not_in_force_reason: null,
    });
    renderAction({
      spdxId: "GPL-2.0-only AND AGPL-3.0-only",
      targets: undefined,
      licenses: [
        { spdxId: "GPL-2.0-only", targets: [excepted], isEnough: false },
        { spdxId: "AGPL-3.0-only", targets: ONE_TARGET, isEnough: false },
      ],
    });
    expect(screen.getAllByTestId("license-waive-open")).toHaveLength(1);
    expect(screen.getByTestId("license-waived-count")).toHaveTextContent("1");
    await user.click(screen.getByTestId("license-waive-open"));

    const licenses = screen.getByTestId("license-waive-licenses");
    expect(licenses).toHaveTextContent("GPL-2.0-only AND AGPL-3.0-only");
    // Read out with the group, by its name.
    expect(screen.getByRole("group", { name: "License" })).toBe(licenses);
    expect(licenses).toHaveAccessibleDescription(/needs exceptions for two or more/);
    // The first one has its exception, so there is nothing to add for it.
    expect(stateFor(PURL)).toHaveAttribute("data-waived", "true");
    await user.click(screen.getByRole("radio", { name: "AGPL-3.0-only" }));
    expect(stateFor(PURL)).toHaveAttribute("data-waived", "false");
    expect(screen.getByTestId("license-waive-target")).toBeChecked();

    await user.type(screen.getByTestId("license-waive-reason"), "cleared too");
    await user.click(screen.getByTestId("license-waive-submit"));
    await waitFor(() => expect(mockedAdd).toHaveBeenCalledTimes(1));
    expect(mockedAdd.mock.calls[0][1]).toMatchObject({
      spdx_id: "AGPL-3.0-only",
      component_purl: PURL,
    });
  });

  it("marks each license whose exception is enough on its own", async () => {
    const user = userEvent.setup();
    renderAction({
      spdxId: "(GPL-2.0-only AND AGPL-3.0-only) OR GPL-3.0-only",
      licenses: [
        { spdxId: "GPL-2.0-only", targets: ONE_TARGET, isEnough: false },
        { spdxId: "AGPL-3.0-only", targets: ONE_TARGET, isEnough: false },
        { spdxId: "GPL-3.0-only", targets: ONE_TARGET, isEnough: true },
      ],
    });
    await user.click(screen.getByTestId("license-waive-open"));
    // The mark is part of the name a screen reader says.
    expect(
      screen.getAllByTestId("license-waive-license").map((el) => {
        const label = el.closest("label");
        return label?.textContent?.includes("enough on its own");
      }),
    ).toEqual([false, false, true]);
    expect(
      screen.getByRole("radio", { name: /GPL-3\.0-only\s*enough on its own/ }),
    ).not.toBeChecked();
    expect(
      screen.getByTestId("license-waive-licenses"),
    ).toHaveAccessibleDescription(/marked as enough on its own/);
  });

  it("does not ask which license where there is one", async () => {
    const user = userEvent.setup();
    renderAction();
    await user.click(screen.getByTestId("license-waive-open"));
    expect(screen.queryByTestId("license-waive-licenses")).toBeNull();
  });

  it("blocks submit until an expiry is set when requireExpiry (forbidden waiver)", async () => {
    const user = userEvent.setup();
    mockedAdd.mockResolvedValue(NONE);
    renderAction({ requireExpiry: true });

    await user.click(screen.getByTestId("license-waive-open"));
    // A reason alone is not enough: the expiry is mandatory for a forbidden
    // waiver (mirrors the server's LICENSE_WAIVE_MAX_DAYS rule).
    await user.type(
      screen.getByTestId("license-waive-reason"),
      "Disjunctive license, MPL chosen",
    );
    expect(screen.getByTestId("license-waive-submit")).toBeDisabled();

    await user.type(screen.getByTestId("license-waive-expires"), "2026-12-31");
    expect(screen.getByTestId("license-waive-submit")).toBeEnabled();
  });

  it("POSTs the exception scoped to the component purl with widened expiry", async () => {
    const user = userEvent.setup();
    mockedAdd.mockResolvedValue(NONE);
    renderAction();

    await user.click(screen.getByTestId("license-waive-open"));
    await user.type(
      screen.getByTestId("license-waive-reason"),
      "  legal cleared  ",
    );
    await user.type(screen.getByTestId("license-waive-expires"), "2026-12-31");
    await user.click(screen.getByTestId("license-waive-submit"));

    await waitFor(() => expect(mockedAdd).toHaveBeenCalledTimes(1));
    expect(mockedAdd).toHaveBeenCalledWith(TEAM_ID, {
      spdx_id: "GPL-2.0-only",
      reason: "legal cleared",
      component_purl: PURL,
      expires_at: "2026-12-31T00:00:00Z",
    });
  });

  it("waives the component the user picked, not the first one", async () => {
    const user = userEvent.setup();
    mockedAdd.mockResolvedValue(NONE);
    renderAction({
      targets: [target(PURL, "pyphen@0.14.0"), target(PURL_B, "chardet@5.2.0")],
    });

    // One trigger for the row, however many components it lists.
    expect(screen.getAllByTestId("license-waive-open")).toHaveLength(1);
    await user.click(screen.getByTestId("license-waive-open"));

    await user.click(
      within(stateFor(PURL_B)).getByTestId("license-waive-target"),
    );
    expect(
      within(stateFor(PURL)).getByTestId("license-waive-target"),
    ).not.toBeChecked();
    await user.type(screen.getByTestId("license-waive-reason"), "reviewed");
    await user.click(screen.getByTestId("license-waive-submit"));

    await waitFor(() => expect(mockedAdd).toHaveBeenCalledTimes(1));
    expect(mockedAdd.mock.calls[0][1].component_purl).toBe(PURL_B);
  });

  it("says why an exception a component has is not in effect", async () => {
    const user = userEvent.setup();
    renderAction({
      targets: [
        { ...target(PURL, "pyphen@0.14.0"), lapsed: "expiry_too_far" },
        target(PURL_B, "chardet@5.2.0"),
      ],
    });
    await user.click(screen.getByTestId("license-waive-open"));
    expect(stateFor(PURL)).toHaveTextContent("expiry too far ahead");
    expect(
      within(stateFor(PURL)).getByTestId("license-waive-target"),
    ).toBeInTheDocument();
    expect(
      within(stateFor(PURL_B)).queryByTestId("license-waive-lapsed"),
    ).toBeNull();
  });

  it("offers no removal of an exception that comes from above the team", async () => {
    const user = userEvent.setup();
    renderAction({
      targets: [
        target(PURL, "pyphen@0.14.0", {
          spdx_id: "GPL-2.0-only",
          reason: "cleared for the division",
          component_purl: PURL,
          expires_at: null,
          group_id: "00000000-0000-0000-0000-parent000001",
          source: "group",
          in_force: true,
      not_in_force_reason: null,
        }),
      ],
    });
    await user.click(screen.getByTestId("license-waive-open"));
    const row = stateFor(PURL);
    expect(within(row).getByTestId("license-waived-badge")).toBeInTheDocument();
    expect(
      within(row).getByTestId("license-waive-inherited"),
    ).toHaveTextContent("Set above this team");
    expect(within(row).queryByTestId("license-unwaive")).toBeNull();
  });

  it("shows a target with an exception: its badge, reason and Remove exception", async () => {
    const user = userEvent.setup();
    mockedDelete.mockResolvedValue(NONE);
    const existing: AppliedLicenseException = {
      group_id: TEAM_ID,
      source: "group",
      in_force: true,
      not_in_force_reason: null,
      spdx_id: "GPL-2.0-only",
      reason: "Dual-licensed, MPL applies",
      component_purl: PURL,
      expires_at: null,
    };
    renderAction({
      targets: [
        target(PURL, "pyphen@0.14.0", existing),
        target(PURL_B, "chardet@5.2.0"),
      ],
    });

    // The row tells the reader something is already overridden, with the
    // reason on hover, before the dialog is opened.
    const count = screen.getByTestId("license-waived-count");
    expect(count).toHaveTextContent("Exceptions: 1");
    expect(count).toHaveAttribute(
      "title",
      "pyphen@0.14.0: Dual-licensed, MPL applies",
    );

    await user.click(screen.getByTestId("license-waive-open"));
    const waived = stateFor(PURL);
    expect(waived).toHaveAttribute("data-waived", "true");
    const badge = within(waived).getByTestId("license-waived-badge");
    expect(badge).toHaveTextContent("Exception");
    expect(badge).toHaveAttribute(
      "title",
      expect.stringContaining("Dual-licensed, MPL applies"),
    );
    // A waived component is not a choice; the open one is, and is preselected.
    expect(
      within(waived).queryByTestId("license-waive-target"),
    ).not.toBeInTheDocument();
    expect(
      within(stateFor(PURL_B)).getByTestId("license-waive-target"),
    ).toBeChecked();

    await user.click(within(waived).getByTestId("license-unwaive"));
    await waitFor(() => expect(mockedDelete).toHaveBeenCalledTimes(1));
    expect(mockedDelete).toHaveBeenCalledWith(TEAM_ID, {
      spdx_id: "GPL-2.0-only",
      component_purl: PURL,
    });
  });

  it("keeps submit disabled when every target is already waived", async () => {
    const user = userEvent.setup();
    renderAction({
      targets: [
        target(PURL, "pyphen@0.14.0", {
          group_id: TEAM_ID,
          source: "policy",
          in_force: true,
      not_in_force_reason: null,
          spdx_id: "GPL-2.0-only",
          reason: "r",
          component_purl: PURL,
          expires_at: null,
        }),
      ],
    });

    // Still openable: un-waiving happens in the dialog.
    await user.click(screen.getByTestId("license-waive-open"));
    expect(screen.getByTestId("license-waive-all-waived")).toBeInTheDocument();
    expect(screen.getByTestId("license-waive-reason")).toBeDisabled();
    expect(screen.getByTestId("license-waive-submit")).toBeDisabled();
  });

  it("disables the trigger for a developer (role-gated, not hidden)", () => {
    renderAction({ projectRole: "developer" });
    const trigger = screen.getByTestId("license-waive-open");
    expect(trigger).toBeDisabled();
    expect(trigger).toHaveAttribute("data-role-gated", "true");
    expect(trigger).toHaveAttribute(
      "title",
      "Only team admins can add a license exception.",
    );
  });

  it("disables the trigger for a viewer, the grade below developer", () => {
    // The check reads "is this grade group_admin or above", so a grade added
    // below developer is refused without touching it. Pinned because the
    // opposite phrasing ("is this developer") is what broke elsewhere: it
    // treats every other grade as more privileged.
    renderAction({ projectRole: "viewer" });
    const trigger = screen.getByTestId("license-waive-open");
    expect(trigger).toBeDisabled();
    expect(trigger).toHaveAttribute("data-role-gated", "true");
  });

  it("disables the trigger on a read-only historical snapshot", () => {
    renderAction({ readOnly: true });
    const trigger = screen.getByTestId("license-waive-open");
    expect(trigger).toBeDisabled();
    expect(trigger).toHaveAttribute("data-readonly-gated", "true");
  });

  it("disables the trigger when the team is not yet resolved", () => {
    renderAction({ teamId: null });
    const trigger = screen.getByTestId("license-waive-open");
    expect(trigger).toBeDisabled();
    expect(trigger).toHaveAttribute("title", "Project team is still loading.");
  });

  it("surfaces an un-waive error inline", async () => {
    const user = userEvent.setup();
    mockedDelete.mockRejectedValue(
      new ProblemError("boom", {
        status: 500,
        title: "Server Error",
        detail: "kaboom",
        problem: null,
      }),
    );
    renderAction({
      targets: [
        target(PURL, "pyphen@0.14.0", {
          group_id: TEAM_ID,
          source: "policy",
          in_force: true,
      not_in_force_reason: null,
          spdx_id: "GPL-2.0-only",
          reason: "r",
          component_purl: PURL,
          expires_at: null,
        }),
      ],
    });
    await user.click(screen.getByTestId("license-waive-open"));
    await user.click(screen.getByTestId("license-unwaive"));
    await waitFor(() =>
      expect(screen.getByTestId("license-unwaive-error")).toBeInTheDocument(),
    );
  });

  it("maps a 422 to the malformed-waiver message", async () => {
    const user = userEvent.setup();
    mockedAdd.mockRejectedValue(
      new ProblemError("bad", {
        status: 422,
        title: "Unprocessable",
        detail: "bad reason",
        problem: null,
      }),
    );
    renderAction();
    await user.click(screen.getByTestId("license-waive-open"));
    await user.type(screen.getByTestId("license-waive-reason"), "x");
    await user.click(screen.getByTestId("license-waive-submit"));
    await waitFor(() =>
      expect(screen.getByTestId("license-waive-error")).toHaveTextContent(
        /reason|not saved|저장하지|사유/,
      ),
    );
  });

  it("surfaces a 403 as a permission error in the dialog", async () => {
    const user = userEvent.setup();
    mockedAdd.mockRejectedValue(
      new ProblemError("forbidden", {
        status: 403,
        title: "Forbidden",
        detail: "nope",
        problem: null,
      }),
    );
    renderAction();

    await user.click(screen.getByTestId("license-waive-open"));
    await user.type(screen.getByTestId("license-waive-reason"), "reason");
    await user.click(screen.getByTestId("license-waive-submit"));

    await waitFor(() =>
      expect(screen.getByTestId("license-waive-error")).toHaveTextContent(
        "You do not have permission to add license exceptions for this team.",
      ),
    );
  });
});
