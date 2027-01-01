/** The match service page: what it sends for each choice, and what it keeps of the key. */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi, type MockInstance } from "vitest";

import { AppProviders } from "@/components/AppProviders";
import { AdminSourceMatchPage } from "@/features/admin/source-match/AdminSourceMatchPage";
import {
  PROBE_OUTCOMES,
  type SourceMatchAdmin,
  type SourceMatchRegistration,
} from "@/features/admin/source-match/api";
import { api } from "@/lib/api";
import { ProblemError } from "@/lib/problem";
import en from "@/locales/en/admin.json";
import ko from "@/locales/ko/admin.json";

const PATH = "/v1/admin/source-match";
const KEY = "unit-placeholder-key";
const AT = "2026-12-01T00:00:00Z";

const registration: SourceMatchRegistration = {
  generation: 2,
  url: "https://match.example.test",
  host: "match.example.test",
  has_api_key: true,
  secret_name: null,
  secret_has_key: false,
  enabled: true,
  apply_to: "selected",
  agreed_by_user_id: null,
  agreed_at: AT,
  updated_at: AT,
};

function admin(values: Partial<SourceMatchAdmin> = {}): SourceMatchAdmin {
  return {
    etag: "2.5",
    registration,
    engine_supported: true,
    uses_kubernetes_secret: false,
    paused: false,
    projects_without_branch: { count: 0, projects: [] },
    projects_matched_without_branch: { count: 0, projects: [] },
    last_match: null,
    ...values,
  };
}

let get: MockInstance;
let put: MockInstance;
let post: MockInstance;
let remove: MockInstance;
let client: QueryClient;

function show(values?: Partial<SourceMatchAdmin>) {
  get.mockResolvedValue({ data: admin(values) });
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <AppProviders router="none">
      <QueryClientProvider client={client}>
        <MemoryRouter>
          <AdminSourceMatchPage />
        </MemoryRouter>
      </QueryClientProvider>
    </AppProviders>,
  );
  return userEvent.setup();
}

const refused = (status: number, extra: Record<string, unknown>) =>
  new ProblemError("no", {
    status,
    title: "No",
    detail: "the server's words",
    problem: { type: "about:blank", title: "No", status, ...extra } as never,
  });

/** What React Query holds, mutations included. */
const held = () =>
  JSON.stringify([
    client.getQueryCache().getAll().map((q) => q.state.data ?? null),
    client.getMutationCache().getAll().map((m) => m.state.variables ?? null),
  ]);

const sent = () => put.mock.calls[0][1] as Record<string, unknown>;

beforeEach(() => {
  vi.restoreAllMocks();
  get = vi.spyOn(api, "get");
  put = vi.spyOn(api, "put").mockResolvedValue({ data: {} });
  post = vi.spyOn(api, "post");
  remove = vi.spyOn(api, "delete");
});

describe("AdminSourceMatchPage", () => {
  it("registers a service only once the person agreed, and forgets the key", async () => {
    put.mockRejectedValueOnce(refused(422, { field: "api_key" }));
    const user = show({ etag: "none", registration: null });
    await user.click(await screen.findByTestId("source-match-register"));
    await user.type(screen.getByTestId("source-match-url"), "https://new.example.test:8443");
    await user.type(screen.getByTestId("source-match-key"), KEY);
    expect(screen.getByTestId("source-match-sent")).toHaveTextContent("new.example.test:8443");
    expect(screen.getByTestId("source-match-submit")).toBeDisabled();

    await user.click(screen.getByTestId("source-match-agree"));
    await user.click(screen.getByTestId("source-match-submit"));
    expect(await screen.findByTestId("source-match-form-error")).toHaveTextContent(
      "The key could not be saved.",
    );
    expect(put).toHaveBeenCalledWith(
      PATH,
      {
        url: "https://new.example.test:8443",
        enabled: true,
        apply_to: "selected",
        agreed: true,
        api_key: KEY,
      },
      { headers: { "If-Match": '"none"' } },
    );
    expect(screen.getByTestId("source-match-key")).toHaveValue("");
    expect(held()).not.toContain(KEY);
    expect(document.body.innerHTML).not.toContain(KEY);
  });

  it("keeps the stored key unless another is entered or it is removed", async () => {
    const user = show();
    await user.click(await screen.findByTestId("source-match-edit"));
    // Nothing new is sent, so there is nothing to agree to again.
    expect(screen.queryByTestId("source-match-consent")).toBeNull();
    await user.click(screen.getByTestId("source-match-enabled"));
    await user.click(screen.getByTestId("source-match-submit"));
    await waitFor(() => expect(put).toHaveBeenCalled());
    expect(sent()).toEqual({
      url: registration.url,
      enabled: false,
      apply_to: "selected",
      agreed: false,
    });
    expect(put.mock.calls[0][2]).toEqual({ headers: { "If-Match": '"2.5"' } });

    put.mockClear();
    await user.click(await screen.findByTestId("source-match-edit"));
    await user.click(screen.getByTestId("source-match-without-key"));
    await user.click(screen.getByTestId("source-match-submit"));
    await waitFor(() => expect(put).toHaveBeenCalled());
    expect(sent().api_key).toBeNull();
  });

  it("asks for the key and the agreement again when the address changes", async () => {
    const user = show();
    await user.click(await screen.findByTestId("source-match-edit"));
    const url = screen.getByTestId("source-match-url");
    await user.clear(url);
    await user.type(url, "https://other.example.test");
    await user.click(screen.getByTestId("source-match-apply-selected"));
    await user.click(screen.getByTestId("source-match-agree"));
    expect(screen.getByTestId("source-match-key-help")).toHaveTextContent(
      "the key has to be entered again",
    );
    expect(screen.getByTestId("source-match-submit")).toBeDisabled();
    await user.type(screen.getByTestId("source-match-key"), KEY);
    expect(screen.getByTestId("source-match-submit")).toBeEnabled();
  });

  it("asks which projects again when the address changes", async () => {
    const user = show({ registration: { ...registration, has_api_key: false, apply_to: "all" } });
    await user.click(await screen.findByTestId("source-match-edit"));
    const url = screen.getByTestId("source-match-url");
    await user.type(url, ":8443");
    for (const choice of ["selected", "all"]) {
      expect(screen.getByTestId(`source-match-apply-${choice}`)).not.toBeChecked();
    }
    await user.click(screen.getByTestId("source-match-agree"));
    expect(screen.getByTestId("source-match-submit")).toBeDisabled();
    expect(screen.queryByTestId("source-match-consent-projects")).toBeNull();

    await user.click(screen.getByTestId("source-match-apply-selected"));
    expect(screen.getByTestId("source-match-consent-projects")).toHaveTextContent(
      "Every project starts turned off.",
    );
    await user.click(screen.getByTestId("source-match-apply-all"));
    const said = screen.getByTestId("source-match-consent-projects");
    expect(said).toHaveTextContent("Every project with a default branch sends this");
    expect(said).toHaveTextContent("turned off are left out");
    await user.click(screen.getByTestId("source-match-agree"));
    expect(screen.getByTestId("source-match-submit")).toBeEnabled();

    // The address it is registered with, in another spelling: as it was.
    await user.clear(url);
    await user.type(url, "https://MATCH.example.test:443/");
    expect(screen.getByTestId("source-match-apply-all")).toBeChecked();
    expect(screen.queryByTestId("source-match-consent")).toBeNull();
  });

  it("takes the agreement back when the address or the projects change", async () => {
    const user = show({ etag: "none", registration: null });
    await user.click(await screen.findByTestId("source-match-register"));
    const url = screen.getByTestId("source-match-url");
    await user.type(url, "https://new.example.test");
    const agree = () => screen.getByTestId("source-match-agree");
    await user.click(agree());
    await user.type(url, ".evil");
    expect(agree()).not.toBeChecked();
    await user.click(agree());
    await user.click(screen.getByTestId("source-match-apply-all"));
    expect(agree()).not.toBeChecked();
    expect(screen.getByTestId("source-match-submit")).toBeDisabled();
  });

  it("saves against what the window was opened on, whatever was read since", async () => {
    const user = show();
    await user.click(await screen.findByTestId("source-match-edit"));
    await user.click(screen.getByTestId("source-match-apply-all"));
    await user.click(screen.getByTestId("source-match-agree"));
    client.setQueryData(
      ["admin", "source-match"],
      admin({
        etag: "3.1",
        registration: { ...registration, url: "https://other.example.test", host: "other" },
      }),
    );
    expect(await screen.findByText("https://other.example.test")).toBeInTheDocument();
    expect(screen.getByTestId("source-match-sent")).toHaveTextContent("match.example.test");
    await user.click(screen.getByTestId("source-match-submit"));
    await waitFor(() => expect(put).toHaveBeenCalled());
    expect(sent()).toMatchObject({ url: registration.url, agreed: true });
    expect(put.mock.calls[0][2]).toEqual({ headers: { "If-Match": '"2.5"' } });
  });

  it.each([
    ["for a first registration", null, "Save without a key"],
    ["over a stored key", registration, "Remove the stored key"],
  ])("does not save again without the refused key, %s", async (_, stored, without) => {
    put.mockRejectedValueOnce(refused(503, {}));
    const user = show({ registration: stored });
    await user.click(
      await screen.findByTestId(stored ? "source-match-edit" : "source-match-register"),
    );
    if (!stored) {
      await user.type(screen.getByTestId("source-match-url"), "https://new.example.test");
      await user.click(screen.getByTestId("source-match-agree"));
      expect(screen.queryByTestId("source-match-without-key")).toBeNull();
    }
    await user.type(screen.getByTestId("source-match-key"), KEY);
    await user.click(screen.getByTestId("source-match-submit"));
    await screen.findByTestId("source-match-form-error");
    expect(screen.getByTestId("source-match-submit")).toBeDisabled();
    expect(screen.getByTestId("source-match-key-help")).toHaveTextContent("Enter it again");
    await user.type(screen.getByTestId("source-match-key"), "x");
    expect(screen.getByTestId("source-match-submit")).toBeEnabled();
    await user.click(screen.getByLabelText(without));
    put.mockClear();
    await user.click(screen.getByTestId("source-match-submit"));
    await waitFor(() => expect(put).toHaveBeenCalled());
    expect(sent().api_key).toBeNull();
  });

  it("asks for the agreement when more projects are to be matched", async () => {
    const user = show();
    await user.click(await screen.findByTestId("source-match-edit"));
    await user.click(screen.getByTestId("source-match-apply-all"));
    expect(screen.getByTestId("source-match-submit")).toBeDisabled();
    await user.click(screen.getByTestId("source-match-agree"));
    await user.click(screen.getByTestId("source-match-submit"));
    await waitFor(() => expect(put).toHaveBeenCalled());
    expect(sent()).toMatchObject({ apply_to: "all", agreed: true });
  });

  it("names a Secret on Kubernetes, with neither a key nor a test", async () => {
    const user = show({
      uses_kubernetes_secret: true,
      registration: { ...registration, has_api_key: false, secret_name: "match-1" },
    });
    expect(await screen.findByText("match-1")).toBeInTheDocument();
    expect(screen.queryByTestId("source-match-test")).toBeNull();
    await user.click(screen.getByTestId("source-match-edit"));
    expect(screen.queryByTestId("source-match-key")).toBeNull();
    await user.clear(screen.getByTestId("source-match-secret"));
    expect(screen.getByTestId("source-match-submit")).toBeDisabled();
    await user.type(screen.getByTestId("source-match-secret"), "match-2");
    await user.click(screen.getByTestId("source-match-secret-key"));
    await user.click(screen.getByTestId("source-match-submit"));
    await waitFor(() => expect(put).toHaveBeenCalled());
    expect(sent()).toMatchObject({ secret_name: "match-2", secret_has_key: true });
    expect(sent()).not.toHaveProperty("api_key");
  });

  it("says that somebody else saved first, and reads the settings again", async () => {
    put.mockRejectedValue(refused(412, { current: "2.6" }));
    const user = show();
    await user.click(await screen.findByTestId("source-match-edit"));
    await user.click(screen.getByTestId("source-match-submit"));
    expect(await screen.findByTestId("source-match-form-error")).toHaveTextContent(
      "Somebody changed these settings",
    );
    get.mockClear();
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(get).toHaveBeenCalledWith(PATH));
  });

  it("tests the connection and says what came of it", async () => {
    post.mockResolvedValue({ data: { outcome: "key_refused", http_status: 401 } });
    const user = show();
    await user.click(await screen.findByTestId("source-match-test"));
    const result = await screen.findByTestId("source-match-test-result");
    expect(post).toHaveBeenCalledWith(`${PATH}/test`);
    expect(result).toHaveTextContent("The service refused the key (HTTP 401).");
    expect(result).toHaveTextContent("The test is sent from the BomLens Portal server.");
    post.mockRejectedValue(refused(409, { reason: "key_unreadable" }));
    await user.click(screen.getByTestId("source-match-test"));
    expect(await screen.findByTestId("source-match-test-error")).toHaveTextContent(
      "The stored key cannot be read any more.",
    );
    expect(screen.queryByTestId("source-match-test-result")).toBeNull();
  });

  it("deletes the registration and says how many projects are still judged on it", async () => {
    remove.mockResolvedValue({ data: { projects_with_evidence: 3 } });
    const user = show();
    await user.click(await screen.findByTestId("source-match-delete"));
    expect(remove).not.toHaveBeenCalled();
    client.setQueryData(["admin", "source-match"], admin({ etag: "9.9", paused: true }));
    await screen.findByTestId("source-match-paused");
    await user.click(screen.getByTestId("source-match-delete-confirm"));
    await waitFor(() =>
      expect(remove).toHaveBeenCalledWith(PATH, { headers: { "If-Match": '"2.5"' } }),
    );
    expect(await screen.findByTestId("admin-toast")).toHaveTextContent("earlier match: 3.");
  });

  it("shows the last match, a pause and the projects left out", async () => {
    show({
      paused: true,
      last_match: {
        project_id: "p-1",
        project_name: "Alpha",
        scan_id: "s-1",
        at: AT,
        status: "unverified",
        reason: "service_unavailable",
      },
      projects_without_branch: { count: 5, projects: [{ id: "p-2", name: "Beta" }] },
    });
    expect(await screen.findByTestId("source-match-last")).toHaveTextContent(
      /Alpha.*Not verified\. The match service did not answer\./,
    );
    expect(screen.getByTestId("source-match-paused")).toHaveTextContent("Matching is paused");
    const leftOut = within(screen.getByTestId("source-match-left-out"));
    expect(leftOut.getByRole("link", { name: "Beta" })).toHaveAttribute(
      "href",
      "/projects/p-2?tab=settings",
    );
    expect(leftOut.getByText("4 more")).toBeInTheDocument();
    expect(screen.queryByTestId("source-match-unnamed")).toBeNull();
  });

  it("names the projects that are matched without a default branch", async () => {
    show({
      projects_matched_without_branch: { count: 1, projects: [{ id: "p-3", name: "Gamma" }] },
    });
    const unnamed = within(await screen.findByTestId("source-match-unnamed"));
    expect(unnamed.getByText(/still matched/)).toBeInTheDocument();
    expect(unnamed.getByRole("link", { name: "Gamma" })).toHaveAttribute(
      "href",
      "/projects/p-3?tab=settings",
    );
    expect(screen.queryByTestId("source-match-left-out")).toBeNull();
  });

  it("does not take an unread pause for none", async () => {
    show({ paused: null });
    expect(await screen.findByTestId("source-match-paused")).toHaveTextContent(
      "could not be read",
    );
  });

  it("lets a registration be deleted, not changed, on another engine", async () => {
    show({ engine_supported: false });
    expect(await screen.findByTestId("source-match-unsupported")).toBeInTheDocument();
    expect(screen.getByTestId("source-match-delete")).toBeInTheDocument();
    expect(screen.queryByTestId("source-match-edit")).toBeNull();
  });

  it("has words for every outcome of the test in both languages", () => {
    for (const words of [en, ko]) {
      expect(Object.keys(words.admin.source_match.test.outcome).sort()).toEqual(
        [...PROBE_OUTCOMES].sort(),
      );
    }
  });
});
