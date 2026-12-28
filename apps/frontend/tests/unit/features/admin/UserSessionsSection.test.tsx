/**
 * UserSessionsSection: what the list says in each state, and what signing
 * somebody out, or oneself, does afterwards.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { UserSessionsSection } from "@/features/admin/users/UserSessionsSection";
import { api } from "@/lib/api";
import { useAuthStore } from "@/stores/authStore";

const USER = "u1";
const LIST = `/v1/admin/users/${USER}/sessions`;
const NOW = "2026-05-01T00:00:00Z";

const get = vi.spyOn(api, "get");
const post = vi.spyOn(api, "post");

function session(started_at: string | null = NOW) {
  return {
    started_at,
    last_renewed_at: "2026-05-02T00:00:00Z",
    expires_at: "2026-05-09T00:00:00Z",
  };
}

function answer(items = [session()], more: Record<string, unknown> = {}) {
  return {
    data: {
      items,
      total: items.length,
      truncated: false,
      sessions_revoked_at: null,
      ends_within_seconds: 30,
      ...more,
    },
  };
}

function signedInAs(id: string) {
  useAuthStore.setState({
    user: {
      id,
      email: "admin@example.com",
      displayName: "Admin",
      role: "super_admin",
      isActive: true,
      isSuperuser: true,
      teamId: null,
    },
    accessToken: "example-access-token",
    status: "authenticated",
    isAuthenticated: true,
  });
}

function renderSection() {
  const notify = vi.fn();
  const onResetPassword = vi.fn();
  render(
    <QueryClientProvider
      client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}
    >
      <MemoryRouter initialEntries={["/admin/users"]}>
        <Routes>
          <Route
            path="/admin/users"
            element={
              <UserSessionsSection
                userId={USER}
                notify={notify}
                onResetPassword={onResetPassword}
              />
            }
          />
          <Route path="/login" element={<div data-testid="login-stub" />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return { notify, onResetPassword };
}

async function confirmSignOut() {
  await userEvent.click(screen.getByTestId("admin-user-sessions-revoke"));
  await userEvent.click(screen.getByTestId("admin-user-sessions-confirm-ok"));
}

describe("UserSessionsSection", () => {
  beforeEach(() => {
    get.mockReset();
    post.mockReset();
    signedInAs("another-admin");
  });
  afterEach(() => {
    useAuthStore.getState().reset();
  });

  it("lists start, renewal and expiry, and says when a start is not known", async () => {
    get.mockResolvedValue(answer([session(), session(null)]));
    renderSection();

    const rows = await screen.findAllByTestId("admin-user-session-row");
    expect(get).toHaveBeenCalledWith(LIST);
    const times = (row: HTMLElement) =>
      [...row.querySelectorAll("time")].map((el) => el.getAttribute("datetime"));
    expect(times(rows[0])).toEqual([NOW, session().last_renewed_at, session().expires_at]);
    expect(times(rows[1])).toEqual([session().last_renewed_at, session().expires_at]);
    expect(rows[1]).toHaveTextContent("Not recorded");
    expect(screen.queryByTestId("admin-user-sessions-truncated")).not.toBeInTheDocument();
    expect(screen.queryByTestId("admin-user-sessions-last-ended")).not.toBeInTheDocument();
  });

  it("says when the list is cut short and when sessions were last ended", async () => {
    get.mockResolvedValue(
      answer([session()], { total: 240, truncated: true, sessions_revoked_at: NOW }),
    );
    renderSection();

    expect(await screen.findByTestId("admin-user-sessions-truncated")).toHaveTextContent(
      "Showing the 1 most recently renewed of 240.",
    );
    expect(
      screen.getByTestId("admin-user-sessions-last-ended").querySelector("time"),
    ).toHaveAttribute("datetime", NOW);
  });

  it("tells an empty list from one that could not be read, and signs out from both", async () => {
    get.mockRejectedValueOnce(new Error("boom"));
    get.mockResolvedValue(answer([]));
    renderSection();

    expect(await screen.findByTestId("admin-user-sessions-error")).toBeInTheDocument();
    expect(screen.queryByTestId("admin-user-sessions-empty")).not.toBeInTheDocument();
    expect(screen.getByTestId("admin-user-sessions-revoke")).toBeEnabled();

    await userEvent.click(screen.getByTestId("admin-user-sessions-retry"));
    expect(await screen.findByTestId("admin-user-sessions-empty")).toBeInTheDocument();
    expect(screen.queryByTestId("admin-user-sessions-error")).not.toBeInTheDocument();
    expect(screen.getByTestId("admin-user-sessions-revoke")).toBeEnabled();
  });

  it("asks first, then signs out, says how long it can take and reads the list again", async () => {
    get.mockResolvedValueOnce(answer());
    get.mockResolvedValue(answer([], { sessions_revoked_at: NOW }));
    post.mockResolvedValue({
      data: { revoked: 3, sessions_revoked_at: NOW, ends_within_seconds: 300 },
    });
    const { notify } = renderSection();
    await screen.findByTestId("admin-user-session-row");

    await userEvent.click(screen.getByTestId("admin-user-sessions-revoke"));
    expect(post).not.toHaveBeenCalled();
    const confirm = screen.getByTestId("admin-user-sessions-confirm");
    expect(confirm).toHaveTextContent("API keys keep working");
    expect(confirm).toHaveTextContent("Anybody who knows the password can sign in again.");
    expect(screen.queryByTestId("admin-user-sessions-confirm-self")).not.toBeInTheDocument();

    await userEvent.click(screen.getByTestId("admin-user-sessions-confirm-ok"));
    expect(await screen.findByTestId("admin-user-sessions-empty")).toBeInTheDocument();
    expect(post.mock.calls).toEqual([[`${LIST}/revoke`]]);
    expect(notify.mock.calls).toEqual([
      [
        "All sessions ended (3). An open screen can keep working for up to 300 seconds.",
        "success",
        "sessions_revoked",
      ],
    ]);
    expect(screen.queryByTestId("admin-user-sessions-confirm")).not.toBeInTheDocument();
    expect(useAuthStore.getState().isAuthenticated).toBe(true);
  });

  it("hands over to the drawer's password reset", async () => {
    get.mockResolvedValue(answer());
    const { onResetPassword } = renderSection();
    await userEvent.click(screen.getByTestId("admin-user-sessions-revoke"));
    await userEvent.click(screen.getByTestId("admin-user-sessions-reset-password"));

    expect(onResetPassword).toHaveBeenCalledTimes(1);
    expect(screen.queryByTestId("admin-user-sessions-confirm")).not.toBeInTheDocument();
    expect(post).not.toHaveBeenCalled();
  });

  it("reports a failure and keeps the question open", async () => {
    get.mockResolvedValue(answer());
    post.mockRejectedValue(new Error("boom"));
    const { notify } = renderSection();
    await confirmSignOut();

    await waitFor(() => expect(notify).toHaveBeenCalledTimes(1));
    expect(notify.mock.calls[0][1]).toBe("error");
    expect(screen.getByTestId("admin-user-sessions-confirm-ok")).toBeEnabled();
  });

  it("goes to the sign-in page after signing oneself out, without asking again", async () => {
    signedInAs(USER);
    get.mockResolvedValue(answer());
    post.mockResolvedValue({
      data: { revoked: 1, sessions_revoked_at: NOW, ends_within_seconds: 30 },
    });
    const { notify } = renderSection();
    await screen.findByTestId("admin-user-session-row");
    await userEvent.click(screen.getByTestId("admin-user-sessions-revoke"));
    expect(screen.getByTestId("admin-user-sessions-confirm-self")).toBeInTheDocument();

    await userEvent.click(screen.getByTestId("admin-user-sessions-confirm-ok"));

    expect(await screen.findByTestId("login-stub")).toBeInTheDocument();
    expect(useAuthStore.getState()).toMatchObject({ user: null, accessToken: null });
    // The cookie is cleared, and nothing is read with the ended token.
    expect(post.mock.calls.map(([url]) => url)).toEqual([`${LIST}/revoke`, "/auth/logout"]);
    expect(get).toHaveBeenCalledTimes(1);
    expect(notify).not.toHaveBeenCalled();
  });
});
