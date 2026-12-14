/**
 * Rule exceptions on the group page (unit 2a-14c): who may ask for one,
 * which scope, which route.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { GroupDetail } from "@/features/groups/api/groupsApi";
import { GroupExceptionsPanel } from "@/features/groups/components/GroupExceptionsPanel";
import { api } from "@/lib/api";
import i18n from "@/lib/i18n";
import { useAuthStore } from "@/stores/authStore";

const ROOT = "/v1/groups/g2/finding-exceptions";
let posts: Array<{ url: string; body: unknown }>;
let gets: string[];

const group: GroupDetail = {
  id: "g2",
  name: "Child",
  slug: "child",
  description: null,
  parent_group_id: "g1",
  ancestors: [{ id: "g1", name: "Root", slug: "root" }],
  child_group_count: 0,
  project_count: 1,
  member_count: 1,
  stats: { window_days: 30, subtree_scan_count: 0, subtree_approvals_processed_count: 0, subtree_new_member_count: 0 },
  created_at: "2026-12-01T00:00:00Z",
  updated_at: "2026-12-01T00:00:00Z",
};

function signIn(teams: Array<{ id: string; role: string }>) {
  useAuthStore.setState({
    user: {
      id: "me",
      email: "me@example.com",
      displayName: "Me",
      role: "developer",
      isActive: true,
      isSuperuser: false,
      teamId: teams[0]?.id ?? null,
      teams: teams.map((team) => ({ ...team, name: team.id })),
    },
  });
}

beforeEach(async () => {
  await i18n.changeLanguage("en");
  posts = [];
  gets = [];
  vi.spyOn(api, "get").mockImplementation(async (url: string) => {
    gets.push(url);
    if (url === ROOT) return { data: { items: [], next_cursor: null } };
    if (url === "/v1/groups/g2/members") return { data: { direct: [], inherited: [] } };
    throw new Error(`unexpected GET ${url}`);
  });
  vi.spyOn(api, "post").mockImplementation(async (url: string, body?: unknown) => {
    posts.push({ url, body });
    return { data: { id: "new", status: "requested" } };
  });
});

afterEach(() => {
  vi.restoreAllMocks();
  useAuthStore.getState().reset();
});

function renderPanel() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={["/groups/g2?dtab=exceptions"]}>
        <GroupExceptionsPanel group={group} />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("GroupExceptionsPanel", () => {
  it("lists the group's rules on the group route", async () => {
    signIn([{ id: "g2", role: "developer" }]);
    renderPanel();
    expect(await screen.findByTestId("exceptions-empty")).toBeInTheDocument();
    expect(gets).toContain(ROOT);
  });

  it("offers a developer no request", async () => {
    signIn([{ id: "g2", role: "developer" }]);
    renderPanel();
    await screen.findByTestId("exceptions-empty");
    expect(screen.queryByTestId("exceptions-new")).toBeNull();
  });

  it("lets a Group Admin of an ancestor ask for a group rule", async () => {
    signIn([{ id: "g1", role: "group_admin" }]);
    renderPanel();
    await userEvent.click(await screen.findByTestId("exceptions-new"));
    const scope = screen.getByTestId("exception-scope") as HTMLSelectElement;
    expect([...scope.options].map((o) => o.value)).toEqual(["group_rule"]);
    await userEvent.selectOptions(screen.getByTestId("exception-check"), "iac");
    await userEvent.type(screen.getByTestId("exception-rule"), "CKV_AWS_18");
    await userEvent.type(screen.getByTestId("exception-justification"), "Logged to the central account.");
    await userEvent.click(screen.getByTestId("exception-submit"));
    await screen.findByTestId("exception-requested");
    expect(posts).toHaveLength(1);
    expect(posts[0].url).toBe(ROOT);
    expect(posts[0].body).toMatchObject({ check_type: "iac", rule_id: "CKV_AWS_18", pauses_sla: false });
    expect(posts[0].body).not.toHaveProperty("scope_kind");
    await waitFor(() => expect(gets.filter((url) => url === ROOT).length).toBeGreaterThan(1));
  });
});
