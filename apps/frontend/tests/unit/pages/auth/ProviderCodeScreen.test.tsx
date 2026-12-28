/**
 * After a provider sign-in, an account with two-factor sign-in is asked for
 * its code and then opens the page it was going to.
 *
 * Starts from the address the callback sends (the backend holds the same
 * fixture against its real `Location`) and mounts the whole app, with only
 * the HTTP adapter replaced, so the router, `RequireAuth`, the sign-in page
 * and the client's own 401 handling all take part.
 */
import { AxiosError, type InternalAxiosRequestConfig } from "axios";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { StrictMode } from "react";
import { useLocation } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { App } from "@/App";
import { AppProviders } from "@/components/AppProviders";
import { api } from "@/lib/api";
import { useAuthStore } from "@/stores/authStore";

import contract from "../../../../../backend/tests/fixtures/auth/provider_code_screen.json";

const TOKEN = "example-pending";
const RIGHT_CODE = "123456";
const originalAdapter = api.defaults.adapter;

/** Every state the router held. */
let routerStates: string[];
let requests: { url: string; body: unknown }[];
let signedIn: boolean;

function RouterProbe() {
  const location = useLocation();
  routerStates.push(JSON.stringify(location));
  return null;
}

function answer(config: InternalAxiosRequestConfig): [number, unknown] {
  const url = config.url ?? "";
  const body = typeof config.data === "string" ? JSON.parse(config.data) : null;
  requests.push({ url, body });
  if (url === "/auth/login") {
    return body.password === "correct-horse-1"
      ? [202, { mfa_required: true, mfa_token: TOKEN, expires_in: 300 }]
      : [401, { title: "Invalid credentials" }];
  }
  if (url === "/auth/mfa/verify") {
    if (body.mfa_token !== TOKEN || body.code !== RIGHT_CODE) {
      return [401, { title: "Invalid credentials" }];
    }
    signedIn = true;
    return [200, { access_token: "a", token_type: "bearer", expires_in: 1800 }];
  }
  if (url === "/auth/me" && signedIn) {
    return [
      200,
      {
        id: "u-1",
        email: "alice@example.com",
        full_name: "Alice",
        is_active: true,
        is_superuser: false,
        created_at: "2026-01-01T00:00:00Z",
        memberships: [],
      },
    ];
  }
  if (url === "/auth/oauth/providers") return [200, { providers: [] }];
  if (url === "/health") return [200, { status: "ok" }];
  // No session to renew, and the pages behind the sign-in have no data.
  return url.startsWith("/auth/") ? [401, {}] : [404, {}];
}

function open(address: string, state: unknown = null) {
  window.history.replaceState(state, "", address);
  return render(
    <StrictMode>
      <AppProviders>
        <RouterProbe />
        <App />
      </AppProviders>
    </StrictMode>,
  );
}

function openFromCallback(state?: unknown) {
  const sent = new URL(contract.location.replace("{token}", TOKEN));
  return open(sent.pathname + sent.search + sent.hash, state);
}

function address() {
  return window.location.pathname + window.location.search + window.location.hash;
}

function expectTokenNowhere() {
  expect(address()).not.toContain(TOKEN);
  expect(JSON.stringify(window.history.state)).not.toContain(TOKEN);
  expect(routerStates.at(-1)).not.toContain(TOKEN);
  expect(JSON.stringify({ ...window.sessionStorage })).not.toContain(TOKEN);
  expect(JSON.stringify({ ...window.localStorage })).not.toContain(TOKEN);
}

async function submitCode(code: string) {
  const user = userEvent.setup();
  await user.type(await screen.findByTestId("login-mfa-code"), code);
  await user.click(screen.getByTestId("login-mfa-submit"));
}

beforeEach(() => {
  routerStates = [];
  requests = [];
  signedIn = false;
  useAuthStore.setState({
    user: null,
    accessToken: null,
    status: "idle",
    isAuthenticated: false,
  });
  api.defaults.adapter = async (config) => {
    const [status, data] = answer(config);
    const response = { data, status, statusText: "", headers: {}, config };
    if (status < 400) return response;
    throw new AxiosError("refused", undefined, config, null, response);
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = originalAdapter;
  window.sessionStorage.clear();
  window.localStorage.clear();
  window.history.replaceState(null, "", "/");
});

describe("the code screen after a provider sign-in", () => {
  it("asks for the code, then opens the page the person was going to", async () => {
    const entries = window.history.length;
    openFromCallback();

    expect(await screen.findByTestId("login-mfa-form")).toBeInTheDocument();
    expect(screen.queryByTestId("login-form")).not.toBeInTheDocument();
    // Where the person was going stays in the address.
    expect(new URLSearchParams(window.location.search).get("redirect_after")).toBe(
      contract.redirect_after,
    );
    expectTokenNowhere();

    await submitCode(RIGHT_CODE);

    await waitFor(() => expect(address()).toBe(contract.redirect_after));
    expect(screen.queryByTestId("login-page")).not.toBeInTheDocument();
    expect(requests).toContainEqual({
      url: "/auth/mfa/verify",
      body: { mfa_token: TOKEN, code: RIGHT_CODE },
    });
    expectTokenNowhere();
    expect(window.history.length).toBe(entries);
  });

  it("keeps the code screen and the page after a wrong code", async () => {
    openFromCallback();
    await submitCode("000000");
    expect(await screen.findByTestId("login-error")).toBeInTheDocument();
    expectTokenNowhere();

    await submitCode(RIGHT_CODE);
    await waitFor(() => expect(address()).toBe(contract.redirect_after));
  });

  it("starts the sign-in again after a reload, for the same page", async () => {
    openFromCallback();
    await screen.findByTestId("login-mfa-form");
    const reloaded = address();
    cleanup();
    open(reloaded, window.history.state);

    expect(await screen.findByTestId("login-form")).toBeInTheDocument();
    expect(screen.queryByTestId("login-mfa-form")).not.toBeInTheDocument();

    const user = userEvent.setup();
    await user.type(screen.getByTestId("login-email"), "alice@example.com");
    await user.type(screen.getByTestId("login-password"), "correct-horse-1");
    await user.click(screen.getByTestId("login-submit"));
    await submitCode(RIGHT_CODE);
    await waitFor(() => expect(address()).toBe(contract.redirect_after));
  });

  it("goes back to the first step on request, for the same page", async () => {
    openFromCallback();
    const user = userEvent.setup();
    await user.type(await screen.findByTestId("login-mfa-code"), "12");
    await user.click(screen.getByTestId("login-mfa-start-over"));

    expect(screen.queryByTestId("login-mfa-form")).not.toBeInTheDocument();
    expectTokenNowhere();
    await user.type(screen.getByTestId("login-email"), "alice@example.com");
    await user.type(screen.getByTestId("login-password"), "correct-horse-1");
    await user.click(screen.getByTestId("login-submit"));
    expect(await screen.findByTestId("login-mfa-code")).toHaveValue("");
    await submitCode(RIGHT_CODE);
    await waitFor(() => expect(address()).toBe(contract.redirect_after));
  });

  it("prefers the page the app itself recorded over the one in the address", async () => {
    openFromCallback({ usr: { from: "/profile?view=recorded" }, key: "example" });
    await submitCode(RIGHT_CODE);
    await waitFor(() => expect(address()).toBe("/profile?view=recorded"));
  });

  it.each(["https://evil.example/x", "//evil.example/x", "/\\evil.example/x"])(
    "opens the dashboard when the address names %s",
    async (page) => {
      open(`/login?redirect_after=${encodeURIComponent(page)}#mfa_token=${TOKEN}`);
      await submitCode(RIGHT_CODE);
      await waitFor(() => expect(address()).toBe("/"));
    },
  );
});

describe("signing in with a password", () => {
  async function submitPassword(password: string) {
    const user = userEvent.setup();
    await user.clear(await screen.findByTestId("login-email"));
    await user.type(screen.getByTestId("login-email"), "alice@example.com");
    await user.clear(screen.getByTestId("login-password"));
    await user.type(screen.getByTestId("login-password"), password);
    await user.click(screen.getByTestId("login-submit"));
  }

  it("returns to the guarded page after a wrong password and the code", async () => {
    open("/profile?view=all#accounts");
    await submitPassword("wrong-horse-1");
    expect(await screen.findByTestId("login-error")).toBeInTheDocument();
    await submitPassword("correct-horse-1");
    await submitCode(RIGHT_CODE);

    await waitFor(() => expect(address()).toBe("/profile?view=all#accounts"));
    expectTokenNowhere();
  });

  it("opens the page in the address for somebody already signed in", async () => {
    open("/login?redirect_after=/profile%3Fview%3Dall");
    await screen.findByTestId("login-form");
    signedIn = true;
    act(() => useAuthStore.getState().setStatus("authenticated"));
    await waitFor(() => expect(address()).toBe("/profile?view=all"));
  });
});

describe("a page that sends somebody to sign in", () => {
  it("records its address without what the sign-in itself uses", async () => {
    // Known to be signed out, so the guard redirects without asking the API.
    useAuthStore.setState({ status: "anonymous" });
    open(`/profile?view=all#accounts&mfa_token=${TOKEN}`);
    await screen.findByTestId("login-form");
    expect(window.history.state.usr).toEqual({ from: "/profile?view=all#accounts" });
    expectTokenNowhere();
  });

  it("records the same when the session ends there", async () => {
    signedIn = true;
    open(`/profile?view=all#mfa_token=${TOKEN}`);
    await waitFor(() =>
      expect(useAuthStore.getState().status).toBe("authenticated"),
    );
    act(() => {
      window.dispatchEvent(new CustomEvent("auth:expired"));
    });
    await screen.findByTestId("login-form");
    await waitFor(() =>
      expect(window.history.state.usr).toEqual({ from: "/profile?view=all" }),
    );
    expectTokenNowhere();
  });
});
