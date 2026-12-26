import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import {
  BrowserRouter,
  MemoryRouter,
  Route,
  Routes,
  useLocation,
} from "react-router-dom";
import { act } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { AppProviders } from "@/components/AppProviders";
import { ResetPasswordPage } from "@/pages/auth/ResetPasswordPage";
import { ProblemError } from "@/lib/problem";

vi.mock("@/lib/api", () => ({
  postResetPassword: vi.fn(),
  postForgotPassword: vi.fn(),
  postLogin: vi.fn(),
  fetchMe: vi.fn(),
  postLogout: vi.fn(),
  postRegister: vi.fn(),
}));

import { postResetPassword } from "@/lib/api";
const mockedPostReset = vi.mocked(postResetPassword);

function renderReset(initialPath: string) {
  return render(
    <AppProviders router="none">
      <MemoryRouter initialEntries={[initialPath]}>
        <Routes>
          <Route path="/reset-password" element={<ResetPasswordPage />} />
          <Route path="/login" element={<div data-testid="login-stub" />} />
          <Route
            path="/forgot-password"
            element={<div data-testid="forgot-stub" />}
          />
        </Routes>
      </MemoryRouter>
    </AppProviders>,
  );
}

describe("ResetPasswordPage", () => {
  beforeEach(() => {
    mockedPostReset.mockReset();
  });

  it("says what to do when the page is opened without a token", () => {
    renderReset("/reset-password");
    expect(screen.getByTestId("reset-invalid-link")).toBeInTheDocument();
    expect(screen.getByTestId("reset-invalid-link")).toHaveTextContent(
      /copy the whole address from the email/i,
    );
    // Form must not appear without a token.
    expect(screen.queryByTestId("reset-form")).not.toBeInTheDocument();
    // Link to /forgot-password is offered as the recovery path.
    expect(screen.getByTestId("reset-forgot-link")).toHaveAttribute(
      "href",
      "/forgot-password",
    );
  });

  it("blocks submit when password is shorter than 8 chars", async () => {
    const user = userEvent.setup();
    renderReset("/reset-password#token=abcd1234");

    await user.type(screen.getByTestId("reset-password"), "short");
    await user.type(screen.getByTestId("reset-confirm"), "short");
    await user.click(screen.getByTestId("reset-submit"));

    // The form-level error message is rendered inside the FormMessage <p>
    // tag with a destructive-text class. We look for that exact copy.
    expect(
      await screen.findByText("Password must be at least 8 characters."),
    ).toBeInTheDocument();
    expect(mockedPostReset).not.toHaveBeenCalled();
  });

  it("flags mismatched passwords inline (no network)", async () => {
    const user = userEvent.setup();
    renderReset("/reset-password#token=abcd1234");

    await user.type(
      screen.getByTestId("reset-password"),
      "longenoughpassword12",
    );
    await user.type(
      screen.getByTestId("reset-confirm"),
      "differentpassword12345",
    );
    await user.click(screen.getByTestId("reset-submit"));

    expect(await screen.findByText(/do not match/i)).toBeInTheDocument();
    expect(mockedPostReset).not.toHaveBeenCalled();
  });

  it("on 204 navigates to /login?registered=1", async () => {
    mockedPostReset.mockResolvedValueOnce(undefined);
    const user = userEvent.setup();
    renderReset("/reset-password#token=valid-token-1234");

    const pwd = "correct-horse-battery";
    await user.type(screen.getByTestId("reset-password"), pwd);
    await user.type(screen.getByTestId("reset-confirm"), pwd);
    await user.click(screen.getByTestId("reset-submit"));

    await waitFor(() => {
      expect(screen.getByTestId("login-stub")).toBeInTheDocument();
    });
    expect(mockedPostReset).toHaveBeenCalledWith("valid-token-1234", pwd);
  });

  it("on 422 (expired) shows the expired error key", async () => {
    mockedPostReset.mockRejectedValueOnce(
      new ProblemError("expired_reset_token", {
        status: 422,
        title: "expired_reset_token",
        detail: "expired_reset_token",
        problem: {
          type: "about:blank",
          title: "expired_reset_token",
          status: 422,
          detail: "expired_reset_token",
        },
      }),
    );

    const user = userEvent.setup();
    renderReset("/reset-password#token=expired-token-99");

    const pwd = "correct-horse-battery";
    await user.type(screen.getByTestId("reset-password"), pwd);
    await user.type(screen.getByTestId("reset-confirm"), pwd);
    await user.click(screen.getByTestId("reset-submit"));

    const alert = await screen.findByTestId("reset-error");
    expect(alert).toHaveTextContent(/expired/i);
    // M-14: a dead token gets the inline escape hatch to /forgot-password.
    expect(screen.getByTestId("reset-forgot-link")).toHaveAttribute(
      "href",
      "/forgot-password",
    );
  });

  it("on 422 (invalid) shows the invalid error key", async () => {
    mockedPostReset.mockRejectedValueOnce(
      new ProblemError("invalid_reset_token", {
        status: 422,
        title: "invalid_reset_token",
        detail: "invalid_reset_token",
        problem: {
          type: "about:blank",
          title: "invalid_reset_token",
          status: 422,
          detail: "invalid_reset_token",
        },
      }),
    );

    const user = userEvent.setup();
    renderReset("/reset-password#token=stale");

    const pwd = "correct-horse-battery";
    await user.type(screen.getByTestId("reset-password"), pwd);
    await user.type(screen.getByTestId("reset-confirm"), pwd);
    await user.click(screen.getByTestId("reset-submit"));

    const alert = await screen.findByTestId("reset-error");
    expect(alert).toHaveTextContent(/invalid|already been used/i);
    // M-14: used/invalid token also offers the request-a-new-link path.
    expect(screen.getByTestId("reset-forgot-link")).toHaveAttribute(
      "href",
      "/forgot-password",
    );
  });

  it("on transport failure surfaces a network error", async () => {
    mockedPostReset.mockRejectedValueOnce(
      new ProblemError("network", {
        status: 0,
        title: "network",
        detail: "network",
        problem: null,
      }),
    );

    const user = userEvent.setup();
    renderReset("/reset-password#token=t");

    const pwd = "correct-horse-battery";
    await user.type(screen.getByTestId("reset-password"), pwd);
    await user.type(screen.getByTestId("reset-confirm"), pwd);
    await user.click(screen.getByTestId("reset-submit"));

    const alert = await screen.findByTestId("reset-error");
    expect(alert).toHaveTextContent(/network/i);
    // M-14: transient failures do NOT show the forgot link — the same token
    // may still work on retry, so the form stays the primary affordance.
    expect(screen.queryByTestId("reset-forgot-link")).not.toBeInTheDocument();
  });

  it("M-14: generic server error (500) does not show the forgot link", async () => {
    mockedPostReset.mockRejectedValueOnce(
      new ProblemError("internal error", {
        status: 500,
        title: "internal_error",
        detail: "internal error",
        problem: {
          type: "about:blank",
          title: "internal_error",
          status: 500,
          detail: "internal error",
        },
      }),
    );

    const user = userEvent.setup();
    renderReset("/reset-password#token=t");

    const pwd = "correct-horse-battery";
    await user.type(screen.getByTestId("reset-password"), pwd);
    await user.type(screen.getByTestId("reset-confirm"), pwd);
    await user.click(screen.getByTestId("reset-submit"));

    await screen.findByTestId("reset-error");
    expect(screen.queryByTestId("reset-forgot-link")).not.toBeInTheDocument();
  });
});

/** What the router holds, which other components copy the address from. */
function RouterAddress() {
  const { pathname, search, hash } = useLocation();
  return <output data-testid="router-address">{pathname + search + hash}</output>;
}

describe("ResetPasswordPage address", () => {
  const PASSWORD = "correct-horse-battery";
  const FIRST = `${"0a".repeat(16)}.${"A".repeat(43)}`;
  const SECOND = `${"1b".repeat(16)}.${"B".repeat(43)}`;

  beforeEach(() => {
    mockedPostReset.mockReset();
  });

  function open(address: string) {
    window.history.replaceState(null, "", address);
    return render(
      <AppProviders router="none">
        <BrowserRouter>
          <RouterAddress />
          <Routes>
            <Route path="/reset-password" element={<ResetPasswordPage />} />
            <Route path="/login" element={<div data-testid="login-stub" />} />
          </Routes>
        </BrowserRouter>
      </AppProviders>,
    );
  }

  async function submit() {
    const user = userEvent.setup();
    await user.type(screen.getByTestId("reset-password"), PASSWORD);
    await user.type(screen.getByTestId("reset-confirm"), PASSWORD);
    await user.click(screen.getByTestId("reset-submit"));
  }

  it("resets with the emailed link and takes the token out of the address", async () => {
    mockedPostReset.mockResolvedValueOnce(undefined);
    const entries = window.history.length;
    open(`/reset-password#token=${FIRST}`);

    expect(window.location.href).toMatch(/\/reset-password$/);
    expect(window.history.length).toBe(entries);
    expect(JSON.stringify(window.history.state)).not.toContain(FIRST);
    expect(screen.getByTestId("router-address")).toHaveTextContent(
      /^\/reset-password$/,
    );

    await submit();
    await screen.findByTestId("login-stub");
    expect(mockedPostReset.mock.calls).toEqual([[FIRST, PASSWORD]]);
  });

  it("takes another link opened in the same tab, with an empty form", async () => {
    mockedPostReset.mockRejectedValueOnce(
      new ProblemError("x", {
        status: 422,
        title: "Invalid or Expired Token",
        detail: "x",
        problem: null,
      }),
    );
    open(`/reset-password#token=${FIRST}`);
    await submit();
    await screen.findByTestId("reset-error");

    // What a browser does when only the fragment changes.
    act(() => {
      window.history.pushState(null, "", `/reset-password#token=${SECOND}`);
      window.dispatchEvent(new PopStateEvent("popstate", { state: null }));
    });
    expect(screen.queryByTestId("reset-error")).not.toBeInTheDocument();
    expect(screen.getByTestId("reset-password")).toHaveValue("");
    expect(window.location.href).toMatch(/\/reset-password$/);

    mockedPostReset.mockResolvedValueOnce(undefined);
    await submit();
    await screen.findByTestId("login-stub");
    expect(mockedPostReset.mock.calls[1]).toEqual([SECOND, PASSWORD]);
  });

  it("has no token after a reload", () => {
    open(`/reset-password#token=${FIRST}`).unmount();
    open(window.location.pathname + window.location.search + window.location.hash);
    expect(screen.getByTestId("reset-invalid-link")).toBeInTheDocument();
    expect(screen.queryByTestId("reset-form")).not.toBeInTheDocument();
  });

  it.each(["#token=", "#", "#other=1"])("treats %s as no token", (fragment) => {
    open(`/reset-password${fragment}`);
    expect(screen.getByTestId("reset-invalid-link")).toHaveTextContent(
      /without the token/i,
    );
  });

  it("answers an older ?token= link as expired without a request", () => {
    open(`/reset-password?token=${FIRST}`);
    expect(screen.getByTestId("reset-invalid-link")).toHaveTextContent(
      /has expired/i,
    );
    expect(screen.queryByTestId("reset-form")).not.toBeInTheDocument();
    expect(screen.getByTestId("reset-forgot-link")).toHaveAttribute(
      "href",
      "/forgot-password",
    );
    expect(mockedPostReset).not.toHaveBeenCalled();
  });
});
