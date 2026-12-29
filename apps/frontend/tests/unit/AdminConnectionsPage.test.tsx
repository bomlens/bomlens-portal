import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { AppProviders } from "@/components/AppProviders";
import { AdminConnectionsPage } from "@/features/admin/connections/AdminConnectionsPage";
import * as connectionsApi from "@/features/admin/connections/api";
import { StatusPublisherNotice } from "@/features/projects/components/StatusPublisherNotice";
import { ProblemError } from "@/lib/problem";
import { MemoryRouter } from "react-router-dom";

vi.mock("@/features/about/api/aboutApi", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/features/about/api/aboutApi")>()),
  getAbout: vi.fn(),
}));
vi.mock("@/features/admin/connections/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/features/admin/connections/api")>()),
  listConnections: vi.fn(),
  createConnection: vi.fn(),
  updateConnection: vi.fn(),
  rotateToken: vi.fn(),
  deleteConnection: vi.fn(),
  listAppCommitStatuses: vi.fn(),
  setAppCommitStatuses: vi.fn(),
  getStatusPublisher: vi.fn(),
}));
vi.mock("@/features/groups/api/groupsApi", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/features/groups/api/groupsApi")>()),
  getGroup: vi.fn().mockResolvedValue({ id: "g-1", name: "Platform" }),
}));

import { getAbout } from "@/features/about/api/aboutApi";

const TOKEN = "unit-placeholder-token";

const connection: connectionsApi.VcsConnection = {
  id: "c-1",
  host_kind: "gitlab",
  name: "Company GitLab",
  base_url: "https://gitlab.example.test",
  api_base_url: "https://gitlab.example.test/api/v4",
  token_user_id: "4021",
  token_username: "portal-bot",
  token_rotated_at: "2026-12-20T00:00:00Z",
  group_ids: ["g-1"],
  bindings: [{ group_id: "g-1", allowed_namespaces: ["platform"] }],
  created_at: "2026-12-20T00:00:00Z",
  updated_at: "2026-12-20T00:00:00Z",
};

function flag(on: boolean, verdicts = true) {
  vi.mocked(getAbout).mockResolvedValue({
    features: { vcs_connections: on, gate_verdicts: verdicts },
  } as never);
}

let client: QueryClient;
function wrap(node: React.ReactNode) {
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <AppProviders router="none">
      <QueryClientProvider client={client}>
        <MemoryRouter>{node}</MemoryRouter>
      </QueryClientProvider>
    </AppProviders>,
  );
}

/** What React Query holds, mutations included. */
function held(): string {
  return JSON.stringify([
    client.getQueryCache().getAll().map((q) => q.state.data ?? null),
    client.getMutationCache().getAll().map((m) => m.state.variables ?? null),
  ]);
}

beforeEach(() => {
  vi.clearAllMocks();
  flag(true);
  vi.mocked(connectionsApi.listConnections).mockResolvedValue([connection]);
  vi.mocked(connectionsApi.listAppCommitStatuses).mockResolvedValue([]);
});

describe("AdminConnectionsPage", () => {
  it("is the admin 404 while the server reports the switch off", async () => {
    flag(false);
    wrap(<AdminConnectionsPage />);
    expect(await screen.findByTestId("admin-not-found")).toBeInTheDocument();
    expect(connectionsApi.listConnections).not.toHaveBeenCalled();
  });

  it("lists a connection with its account, groups and no token field", async () => {
    wrap(<AdminConnectionsPage />);
    const row = await screen.findByTestId("connection-row");
    expect(within(row).getByTestId("connection-account")).toHaveTextContent("portal-bot");
    await waitFor(() =>
      expect(within(row).getByTestId("connection-group")).toHaveTextContent("Platform"),
    );
    expect(row).toHaveTextContent("platform");
  });

  it("sends the token once and forgets it, even when the host refuses it", async () => {
    vi.mocked(connectionsApi.createConnection).mockRejectedValue(
      new ProblemError("refused", {
        status: 422,
        title: "Invalid",
        detail: "the host refused the token",
        problem: null,
      }),
    );
    const user = userEvent.setup();
    wrap(<AdminConnectionsPage />);
    await user.click(await screen.findByTestId("connections-new"));
    await user.type(screen.getByTestId("connection-name"), "n");
    await user.type(screen.getByTestId("connection-base-url"), "https://h.test");
    await user.type(screen.getByTestId("connection-token"), TOKEN);
    await user.click(screen.getByTestId("connection-submit"));

    expect(await screen.findByTestId("connection-form-error")).toHaveTextContent(
      "the host refused the token",
    );
    expect(connectionsApi.createConnection).toHaveBeenCalledWith(
      expect.objectContaining({ token: TOKEN, bindings: [] }),
    );
    expect(screen.getByTestId("connection-token")).toHaveValue("");
    expect(held()).not.toContain(TOKEN);
    expect(document.body.innerHTML).not.toContain(TOKEN);
  });

  it("rotates, edits and deletes through their dialogs", async () => {
    vi.mocked(connectionsApi.rotateToken).mockResolvedValue();
    vi.mocked(connectionsApi.updateConnection).mockResolvedValue();
    vi.mocked(connectionsApi.deleteConnection).mockResolvedValue();
    const user = userEvent.setup();
    wrap(<AdminConnectionsPage />);

    await user.click(await screen.findByTestId("connection-rotate"));
    await user.type(screen.getByTestId("connection-token"), TOKEN);
    await user.click(screen.getByTestId("connection-submit"));
    await waitFor(() =>
      expect(connectionsApi.rotateToken).toHaveBeenCalledWith("c-1", TOKEN),
    );
    await waitFor(() =>
      expect(screen.queryByTestId("connection-rotate-dialog")).not.toBeInTheDocument(),
    );
    expect(held()).not.toContain(TOKEN);

    await user.click(screen.getByTestId("connection-edit"));
    const namespaces = screen.getByTestId("connection-binding-namespaces");
    await user.clear(namespaces);
    await user.type(namespaces, "a/b, c");
    await user.click(screen.getByTestId("connection-submit"));
    await waitFor(() =>
      expect(connectionsApi.updateConnection).toHaveBeenCalledWith("c-1", {
        name: "Company GitLab",
        bindings: [{ group_id: "g-1", allowed_namespaces: ["a/b", "c"] }],
      }),
    );

    await user.click(screen.getByTestId("connection-edit"));
    await user.click(screen.getByTestId("connection-binding-remove"));
    await user.click(screen.getByTestId("connection-submit"));
    await waitFor(() =>
      expect(connectionsApi.updateConnection).toHaveBeenLastCalledWith("c-1", {
        name: "Company GitLab",
        bindings: [],
      }),
    );

    await user.click(screen.getByTestId("connection-delete"));
    await user.click(screen.getByTestId("connection-submit"));
    await waitFor(() =>
      expect(connectionsApi.deleteConnection).toHaveBeenCalledWith("c-1"),
    );
  });

  it("writes an app credential switch only on save", async () => {
    vi.mocked(connectionsApi.listAppCommitStatuses).mockResolvedValue([
      {
        credential_id: "a-1",
        app_id: "42",
        app_slug: "portal-app",
        group_id: "g-1",
        group_name: "Platform",
        post_commit_statuses: false,
        commit_status_namespaces: [],
      },
    ]);
    vi.mocked(connectionsApi.setAppCommitStatuses).mockResolvedValue();
    const user = userEvent.setup();
    wrap(<AdminConnectionsPage />);
    await user.click(await screen.findByTestId("app-credential-switch"));
    expect(connectionsApi.setAppCommitStatuses).not.toHaveBeenCalled();
    await user.type(screen.getByTestId("app-credential-namespaces"), "acme");
    await user.click(screen.getByTestId("app-credential-save"));
    await waitFor(() =>
      expect(connectionsApi.setAppCommitStatuses).toHaveBeenCalledWith("a-1", {
        enabled: true,
        namespaces: ["acme"],
      }),
    );
  });
});

describe("StatusPublisherNotice", () => {
  const none: connectionsApi.StatusPublisher = {
    would_post: false,
    source: null,
    reason: "no_binding",
    repo_full_name: null,
    host_kind: null,
    base_url: null,
    name: null,
    posting_account: null,
  };

  it.each([
    ["connections", false, true],
    ["verdicts", true, false],
  ])("draws nothing and asks nothing while %s are off", async (_, connections, verdicts) => {
    flag(connections, verdicts);
    const { container } = wrap(<StatusPublisherNotice projectId="p-1" />);
    await waitFor(() => expect(getAbout).toHaveBeenCalled());
    expect(container.querySelector("[data-testid^=status-publisher]")).toBeNull();
    expect(connectionsApi.getStatusPublisher).not.toHaveBeenCalled();
  });

  it("says why nothing would post", async () => {
    vi.mocked(connectionsApi.getStatusPublisher).mockResolvedValue(none);
    wrap(<StatusPublisherNotice projectId="p-1" />);
    const notice = await screen.findByTestId("status-publisher");
    expect(notice).toHaveAttribute("data-reason", "no_binding");
    expect(notice).toHaveAttribute("data-would-post", "false");
  });

  it.each([
    ["no_binding", "info"],
    ["no_git_url", "info"],
    ["host_mismatch", "warning"],
    ["namespace_not_allowed", "warning"],
    ["git_url_unsupported", "warning"],
  ] as const)("shows the reason %s as %s", async (reason, tone) => {
    vi.mocked(connectionsApi.getStatusPublisher).mockResolvedValue({ ...none, reason });
    wrap(<StatusPublisherNotice projectId="p-1" />);
    expect(await screen.findByTestId("status-publisher")).toHaveClass(
      `border-status-${tone}-border`,
    );
  });

  it("names the connection and its posting account", async () => {
    vi.mocked(connectionsApi.getStatusPublisher).mockResolvedValue({
      ...none,
      would_post: true,
      source: "connection",
      reason: null,
      name: "Company GitLab",
      repo_full_name: "platform/api",
      base_url: "https://gitlab.example.test",
      posting_account: "portal-bot",
    });
    wrap(<StatusPublisherNotice projectId="p-1" />);
    const notice = await screen.findByTestId("status-publisher");
    expect(notice).toHaveAttribute("data-source", "connection");
    expect(notice).toHaveTextContent("platform/api");
    expect(notice).toHaveTextContent("portal-bot");
  });

  it("shows the last pipeline webhook delivery to a developer", async () => {
    vi.mocked(connectionsApi.getStatusPublisher).mockResolvedValue({
      ...none,
      would_post: true,
      source: "connection",
      reason: null,
      name: "Company GitLab",
      repo_full_name: "platform/api",
      base_url: "https://gitlab.example.test",
      hook_deliveries: "recent",
      last_hook_delivery_at: "2026-12-20T09:30:00Z",
    });
    wrap(<StatusPublisherNotice projectId="p-1" />);
    const notice = await screen.findByTestId("status-publisher");
    expect(notice).toHaveAttribute("data-hook-deliveries", "recent");
    expect(screen.getByTestId("status-publisher-hooks")).toHaveTextContent("2026");
  });

  it("warns when deliveries stopped, and tells a viewer no time", async () => {
    vi.mocked(connectionsApi.getStatusPublisher).mockResolvedValue({
      would_post: true,
      reason: null,
      hook_deliveries: "stale",
    });
    wrap(<StatusPublisherNotice projectId="p-1" />);
    const notice = await screen.findByTestId("status-publisher");
    expect(notice).toHaveAttribute("data-hook-deliveries", "stale");
    const line = screen.getByTestId("status-publisher-hooks");
    expect(line).toHaveTextContent("24 hours");
    expect(line).not.toHaveTextContent("undefined");
  });

  it("says when no delivery has arrived, and draws no line without the field", async () => {
    vi.mocked(connectionsApi.getStatusPublisher).mockResolvedValueOnce({
      would_post: true,
      reason: null,
      hook_deliveries: "none",
    });
    const first = wrap(<StatusPublisherNotice projectId="p-1" />);
    expect(await screen.findByTestId("status-publisher-hooks")).toHaveTextContent(
      "No pipeline webhook delivery has arrived yet",
    );
    first.unmount();
    vi.mocked(connectionsApi.getStatusPublisher).mockResolvedValueOnce({
      would_post: true,
      reason: null,
    });
    wrap(<StatusPublisherNotice projectId="p-2" />);
    const notice = await screen.findByTestId("status-publisher");
    expect(notice).toHaveAttribute("data-hook-deliveries", "");
    expect(screen.queryByTestId("status-publisher-hooks")).toBeNull();
  });

  it("tells a viewer only that statuses post", async () => {
    vi.mocked(connectionsApi.getStatusPublisher).mockResolvedValue({
      would_post: true,
      reason: null,
    });
    wrap(<StatusPublisherNotice projectId="p-1" />);
    const notice = await screen.findByTestId("status-publisher");
    expect(notice).toHaveAttribute("data-would-post", "true");
    expect(notice).toHaveAttribute("data-source", "");
    expect(notice).not.toHaveTextContent("undefined");
    expect(notice).not.toHaveTextContent("GitLab");
  });
});
