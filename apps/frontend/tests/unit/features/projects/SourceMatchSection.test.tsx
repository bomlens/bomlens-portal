/** Source matching in a project's settings: who sees what, and what each button sends. */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi, type MockInstance } from "vitest";

import { AppProviders } from "@/components/AppProviders";
import {
  sourceMatchSettingsKey,
  type ProjectSourceMatchSettings,
} from "@/features/projects/api/sourceMatchSettings";
import { SourceMatchSection } from "@/features/projects/components/SourceMatchSection";
import { SourceMatchVulnerabilityNote } from "@/features/projects/components/SourceMatchVulnerabilityNote";
import { api } from "@/lib/api";
import { ProblemError } from "@/lib/problem";

const PATH = "/v1/projects/p-1/source-match/settings";

const base: ProjectSourceMatchSettings = {
  etag: "4",
  choice: null,
  active: false,
  engine_supported: true,
  may_change: true,
  registration_enabled: true,
  host: "match.example.test",
  default_branch: "main",
  fetched_branch: "main",
  confirmed_branch: null,
  default_branch_changed: false,
  default_branch_differs_from_host: false,
  evidence: [],
  scans_with_a_copy: 0,
  release_request_id: null,
};
const evidence: ProjectSourceMatchSettings["evidence"] = [
  {
    ref: null,
    origin: "branch",
    state: "release_pending",
    scan_id: "s-1",
    scan_created_at: "2026-12-01T00:00:00Z",
    component_count: 3,
  },
];

let get: MockInstance;
let put: MockInstance;
let post: MockInstance;

const refused = (status: number, reason?: string) =>
  new ProblemError("no", {
    status,
    title: "No",
    detail: "the server's words",
    problem: { type: "about:blank", title: "No", status, reason } as never,
  });

function wrap(node: React.ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <AppProviders router="none">
      <QueryClientProvider client={client}>
        <MemoryRouter>{node}</MemoryRouter>
      </QueryClientProvider>
    </AppProviders>,
  );
  return { user: userEvent.setup(), client };
}

function show(
  settings: Partial<ProjectSourceMatchSettings> | Error,
  { feature = true, had = false } = {},
) {
  get.mockImplementation((url: string) =>
    url === PATH
      ? settings instanceof Error
        ? Promise.reject(settings)
        : Promise.resolve({ data: { ...base, ...settings } })
      : Promise.resolve({ data: { features: feature ? { source_match: true } : {} } }),
  );
  return wrap(<SourceMatchSection projectId="p-1" hasSourceMatch={had} />);
}

const asked = () => get.mock.calls.filter(([url]) => url === PATH).length;

/** Drawn nothing, once everything it asks for has answered. */
async function expectNothing(client: QueryClient) {
  await waitFor(() => {
    expect(get).toHaveBeenCalled();
    expect(client.isFetching()).toBe(0);
  });
  expect(screen.queryByTestId("settings-source-match-section")).toBeNull();
  expect(screen.queryByTestId("source-match-settings-error")).toBeNull();
}

beforeEach(() => {
  vi.restoreAllMocks();
  get = vi.spyOn(api, "get");
  put = vi.spyOn(api, "put").mockResolvedValue({ data: base });
  post = vi.spyOn(api, "post");
});

describe("SourceMatchSection", () => {
  it("asks for nothing where scans cannot be matched and never were", async () => {
    const { client } = show({}, { feature: false });
    await expectNothing(client);
    expect(asked()).toBe(0);
  });

  it("offers no way to turn it on where the engine cannot match", async () => {
    show({ engine_supported: false });
    expect(await screen.findByTestId("source-match-state")).toHaveTextContent(/cannot be matched/);
    expect(screen.queryByTestId("source-match-turn-on")).toBeNull();
  });

  it("draws nothing without a service in use and nothing left", async () => {
    const { client } = show({ registration_enabled: false });
    await expectNothing(client);
    expect(asked()).toBe(1);
  });

  it("draws nothing for a role that may not read it, and an error otherwise", async () => {
    const { client } = show(refused(403));
    await expectNothing(client);
    show(refused(500));
    expect(await screen.findByTestId("source-match-settings-error")).toBeInTheDocument();
  });

  it("turns it on with the branch, once what is sent was agreed to", async () => {
    const { user } = show({ default_branch: null, fetched_branch: "trunk" });
    await user.click(await screen.findByTestId("source-match-turn-on"));
    expect(screen.getByTestId("source-match-sent")).toHaveTextContent("match.example.test");
    expect(screen.getByTestId("source-match-branch")).toHaveValue("trunk");
    const submit = screen.getByTestId("source-match-project-submit");
    expect(submit).toBeDisabled();
    await user.click(screen.getByTestId("source-match-agree"));
    await user.clear(screen.getByTestId("source-match-branch"));
    expect(submit).toBeDisabled();
    await user.type(screen.getByTestId("source-match-branch"), "main");
    await user.click(submit);
    expect(put).toHaveBeenCalledWith(
      PATH,
      { enabled: true, default_branch: "main", agreed: true },
      { headers: { "If-Match": '"4"' } },
    );
    expect(await screen.findByTestId("admin-toast")).toHaveTextContent("Source matching is on.");
  });

  it("turns it off, saying that the evidence stays", async () => {
    const { user } = show({ active: true, choice: "enabled", evidence });
    expect(await screen.findByTestId("source-match-state")).toHaveTextContent(/^On:/);
    // Only a match that is off can be released.
    expect(screen.queryByTestId("source-match-release")).toBeNull();
    await user.click(screen.getByTestId("source-match-turn-off"));
    expect(screen.getByTestId("source-match-project-dialog")).toHaveTextContent(
      "keep blocking it until the evidence is released",
    );
    await user.click(screen.getByTestId("source-match-project-submit"));
    expect(put).toHaveBeenCalledWith(
      PATH,
      { enabled: false },
      { headers: { "If-Match": '"4"' } },
    );
  });

  it.each([
    [null, "The evidence was released."],
    ["r-1", "A second person has to agree."],
  ])("releases the evidence with a reason (request %s)", async (id, said) => {
    post.mockResolvedValue({ data: { released: id ? 0 : 1, change_request_id: id } });
    const { user } = show({ choice: "excluded", evidence, scans_with_a_copy: 2 });
    await user.click(await screen.findByTestId("source-match-release"));
    expect(screen.getByTestId("source-match-release-reach")).toHaveTextContent(
      "Branches with evidence: 1, with 3 libraries. Finished scans judged on a copy: 2.",
    );
    expect(screen.getByTestId("source-match-project-submit")).toBeDisabled();
    await user.type(screen.getByTestId("source-match-release-reason"), " copy removed ");
    await user.click(screen.getByTestId("source-match-project-submit"));
    expect(post).toHaveBeenCalledWith("/v1/projects/p-1/source-match/release", {
      justification: "copy removed",
    });
    expect(await screen.findByTestId("admin-toast")).toHaveTextContent(said);
  });

  it.each(["on", "off"])("sends the tag of the settings the window showed (%s)", async (what) => {
    const { user, client } = show({ active: what === "off" });
    await user.click(await screen.findByTestId(`source-match-turn-${what}`));
    if (what === "on") await user.click(screen.getByTestId("source-match-agree"));
    client.setQueryData(sourceMatchSettingsKey("p-1"), {
      ...base,
      etag: "9",
      active: what === "off",
      host: "other.example.test",
      release_request_id: "r-1",
    });
    await screen.findByTestId("source-match-release-open");
    if (what === "on") {
      expect(screen.getByTestId("source-match-sent")).toHaveTextContent("match.example.test");
    }
    await user.click(screen.getByTestId("source-match-project-submit"));
    expect(put.mock.calls[0][2]).toEqual({ headers: { "If-Match": '"4"' } });
  });

  it("offers the release for scans judged on a copy alone", async () => {
    show({ choice: "excluded", scans_with_a_copy: 1 }, { feature: false, had: true });
    expect(await screen.findByTestId("source-match-release")).toBeInTheDocument();
  });

  it("points to an open request instead of asking twice", async () => {
    show({ choice: "excluded", evidence, release_request_id: "r-1" });
    expect(await screen.findByTestId("source-match-release-open")).toBeInTheDocument();
    expect(screen.queryByTestId("source-match-release")).toBeNull();
  });

  it("says why the release was refused and stays open", async () => {
    post.mockRejectedValue(refused(409, "matching_on"));
    const { user } = show({ choice: "excluded", evidence });
    await user.click(await screen.findByTestId("source-match-release"));
    await user.type(screen.getByTestId("source-match-release-reason"), "x");
    await user.click(screen.getByTestId("source-match-project-submit"));
    expect(await screen.findByTestId("source-match-project-error")).toHaveTextContent(
      "Turn source matching off for the project first.",
    );
  });

  it("shows a developer the state without buttons", async () => {
    show({ may_change: false, active: true, host: null });
    expect(await screen.findByTestId("source-match-state")).toHaveTextContent(/^On:/);
    expect(screen.queryByRole("button")).toBeNull();
    expect(screen.getByText("A group administrator can change this.")).toBeInTheDocument();
  });

  it.each([
    [{}, "nobody has turned it on"],
    [{ default_branch: null }, "has no default branch"],
    [{ choice: "excluded" as const }, "nothing about this project is sent"],
    [{ choice: "enabled" as const, registration_enabled: false }, "no match service is in use"],
    [{ choice: "enabled" as const, engine_supported: false }, "cannot be matched"],
  ])("says why it is off (%o)", async (values, said) => {
    show(values);
    expect(await screen.findByTestId("source-match-state")).toHaveTextContent(said);
  });

  it("warns about a default branch that moved or differs from the code host", async () => {
    show({
      active: true,
      confirmed_branch: "old",
      fetched_branch: "trunk",
      default_branch_changed: true,
      default_branch_differs_from_host: true,
    });
    expect(await screen.findByTestId("source-match-branch-changed")).toHaveTextContent(
      "now main and was old",
    );
    expect(screen.getByTestId("source-match-branch-differs")).toHaveTextContent("gave trunk");
    expect(screen.queryByTestId("source-match-branch-missing")).toBeNull();
  });

  it.each([
    ["main", false],
    ["trunk", true],
  ])("warns when the default branch is gone (it was %s)", async (confirmed, changed) => {
    show({
      active: true,
      default_branch: null,
      confirmed_branch: confirmed,
      default_branch_changed: changed,
    });
    expect(await screen.findByTestId("source-match-branch-missing")).toHaveTextContent(
      "still matched",
    );
    expect(screen.queryByTestId("source-match-branch-changed")).toBeNull();
  });
});

describe("SourceMatchVulnerabilityNote", () => {
  it.each([
    [2, true],
    [0, false],
    [null, false],
  ])("is there when the scan holds matched libraries (%s)", async (count, there) => {
    get.mockResolvedValue({
      data: { scan_id: "s", result: { included_count: count }, evidence: [] },
    });
    const { client } = wrap(<SourceMatchVulnerabilityNote projectId="p-1" scanId="s-9" />);
    await waitFor(() => {
      expect(get).toHaveBeenCalledWith("/v1/projects/p-1/source-match", {
        params: { scan_id: "s-9", view: "snapshot" },
      });
      expect(client.isFetching()).toBe(0);
    });
    const note = screen.queryByTestId("vulnerabilities-source-match");
    expect(note !== null).toBe(there);
    if (note) expect(note).toHaveTextContent("Such libraries in this scan: 2.");
  });
});
