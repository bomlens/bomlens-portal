/** Deciding about a source match: the list, the decision, the preview and its confirmation. */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, renderHook, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ToastProvider } from "@/components/primer/toast";
import {
  useKeepEtag,
  type Bundle,
  type EffectEntry,
  type ReviewItem,
  type ReviewPage,
} from "@/features/source-match/review/api";
import { EffectLists } from "@/features/source-match/review/BundleFindings";
import { ReviewSection } from "@/features/source-match/review/ReviewSection";
import { api } from "@/lib/api";
import { ProblemError } from "@/lib/problem";

const PROJECT = "11111111-1111-1111-1111-111111111111";
const SCAN = "22222222-2222-2222-2222-222222222222";
const OTHER_SCAN = "33333333-3333-3333-3333-333333333333";
const AT = "2026-12-20T00:00:00Z";
const BASE = `/v1/projects/${PROJECT}/source-match`;

function item(values: Partial<ReviewItem> = {}): ReviewItem {
  return {
    id: "i1",
    item_number: "group:alpha",
    kind: "group",
    name: "alpha",
    tier: "decide",
    state: "decide",
    reasons: ["copyleft"],
    licenses: ["GPL-3.0-only"],
    versions: { "1.0": 2 },
    candidates: [],
    file_count: 2,
    blocked: null,
    recheck_reason: null,
    proposed: false,
    proposal: null,
    confirmed: null,
    decision: null,
    ...values,
  };
}

function page(values: Partial<ReviewPage> = {}): ReviewPage {
  return {
    review_id: "r1",
    scan_id: SCAN,
    ref: "main",
    origin: "branch",
    is_latest: true,
    problem: null,
    etag: "1.4",
    outcome: null,
    outcome_reason: null,
    bundles: [],
    counts: { decide: 1 },
    items: [item()],
    next_cursor: null,
    ...values,
  };
}

function bundle(values: Partial<Bundle> = {}): Bundle {
  return {
    id: "b1",
    ref: "main",
    origin: "branch",
    state: "ready",
    failure_reason: null,
    scan_id: SCAN,
    newer_scan: false,
    newer_decisions: false,
    same_commit_refs: [],
    needs_approval: false,
    change_request_id: null,
    approved: false,
    requested_at: AT,
    confirmed_at: null,
    expires_at: AT,
    details_deleted: false,
    decisions_count: 1,
    decisions: [
      {
        sequence: 1,
        item_number: "group:alpha",
        kind: "group",
        name: "alpha",
        decision: "ours",
        reason: "we wrote it",
        declared_as: null,
        version: null,
        choice: null,
        unlisted_version: false,
        weaker_choice: false,
        unranked_choice: false,
        already_declared: false,
        recheck_reason: null,
      },
    ],
    added_count: 0,
    added: [],
    changed_count: 0,
    changed: [],
    removed_count: 1,
    removed: [
      { purl: "pkg:github/acme/alpha@1.0", name: "alpha", version: "1.0", licenses: ["GPL-3.0-only"] },
    ],
    allowed_count: 1,
    allowed: [
      { rule: "forbidden_license", purl: "pkg:github/acme/alpha@1.0", value: "GPL-3.0-only" },
    ],
    unchecked_count: 0,
    unchecked: [],
    newly_blocking_count: 0,
    newly_blocking: [],
    ...values,
  };
}

function problem(status: number, extra: Record<string, unknown> = {}) {
  return new ProblemError("x", {
    status,
    title: "x",
    detail: "the server's own words",
    problem: { type: "about:blank", title: "x", status, detail: "x", ...extra } as never,
  });
}

let review: (params: Record<string, unknown>) => ReviewPage;
let found: () => Bundle;
let posts: { url: string; body: unknown; headers: unknown }[];
let answer: (url: string) => unknown;
let reads: string[];

beforeEach(() => {
  vi.restoreAllMocks();
  review = () => page();
  found = () => bundle();
  posts = [];
  reads = [];
  answer = (url) =>
    url.endsWith("/decisions")
      ? { saved: 1, etag: "1.5" }
      : url.endsWith("/preview")
        ? { id: "b1", state: "queued" }
        : { state: "effective", change_request_id: null };
  vi.spyOn(api, "get").mockImplementation((async (
    url: string,
    config?: { params?: Record<string, unknown> },
  ) => {
    reads.push(url);
    if (url === `${BASE}/items`) return { data: review(config?.params ?? {}) };
    if (url.endsWith("/files")) {
      return {
        data: { total: 1, files: [{ path: "src/<b>a</b>.c", lines: "all", url: null, library: "x" }] },
      };
    }
    if (url === `${BASE}/bundles/b1`) return { data: found() };
    throw problem(404);
  }) as typeof api.get);
  vi.spyOn(api, "post").mockImplementation((async (
    url: string,
    body: unknown,
    config?: { headers?: unknown },
  ) => {
    posts.push({ url, body, headers: config?.headers });
    const data = answer(url);
    if (data instanceof Error) throw data;
    return { data };
  }) as typeof api.post);
});

function show(pinned = false) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false, retryDelay: 1 } },
  });
  const shown = render(
    <QueryClientProvider client={client}>
      <ToastProvider>
        <MemoryRouter>
          <ReviewSection projectId={PROJECT} scanId={SCAN} pinned={pinned} />
        </MemoryRouter>
      </ToastProvider>
    </QueryClientProvider>,
  );
  return { ...shown, client };
}

async function openItem() {
  await userEvent.click(await screen.findByTestId("source-match-open-item"));
  return screen.findByTestId("source-match-item");
}

describe("the matches of a scan", () => {
  it("lists them with the number of each state", async () => {
    review = () => page({ counts: { decide: 1, decided: 3 } });
    show();
    const row = await screen.findByTestId("source-match-row");
    expect(row).toHaveTextContent("alpha");
    expect(row).toHaveTextContent("GPL-3.0-only");
    expect(screen.getByTestId("source-match-filter-all")).toHaveAttribute("data-count", "4");
    expect(screen.getByTestId("source-match-filter-recheck")).toBeDisabled();
    expect(screen.getByTestId("source-match-bar")).toHaveTextContent("3 decisions on this scan");
    expect(screen.getByTestId("source-match-review-of")).toHaveTextContent("Branch main");
  });

  it("asks for one state and keeps the chips", async () => {
    const asked: unknown[] = [];
    review = (params) => {
      asked.push(params.state);
      return page({ counts: { decide: 1, decided: 1 }, items: params.state ? [] : [item()] });
    };
    show();
    await userEvent.click(await screen.findByTestId("source-match-filter-decided"));
    expect(await screen.findByTestId("source-match-review-empty")).toBeVisible();
    expect(asked).toEqual([undefined, "decided"]);
  });

  it("shows the default branch for a scan without a review", async () => {
    review = (params) => {
      if (params.scan === SCAN) throw problem(404);
      return page({ scan_id: OTHER_SCAN });
    };
    show();
    expect(await screen.findByTestId("source-match-review")).toHaveAttribute(
      "data-scan",
      OTHER_SCAN,
    );
  });

  it("does not put another scan in the place of one the reader chose", async () => {
    review = () => {
      throw problem(404);
    };
    const { container } = show(true);
    await waitFor(() =>
      expect(screen.queryByTestId("source-match-review-loading")).toBeNull(),
    );
    expect(container.textContent).toBe("");
    expect(reads).toEqual([`${BASE}/items`]);
  });

  it("is not there for a role that may not decide", async () => {
    review = () => {
      throw problem(403);
    };
    const { container } = show();
    await waitFor(() =>
      expect(screen.queryByTestId("source-match-review-loading")).toBeNull(),
    );
    expect(container.textContent).toBe("");
  });

  it("says that matching is off, and not that the matches were deleted", async () => {
    review = () => {
      throw problem(409, { reason: "matching_off" });
    };
    show();
    expect(await screen.findByTestId("source-match-review-off")).toHaveTextContent(
      "Source matching is off for this project",
    );
    expect(screen.queryByTestId("source-match-review-gone")).toBeNull();
  });

  it("says that the matches were deleted", async () => {
    review = () => {
      throw problem(409);
    };
    show();
    expect(await screen.findByTestId("source-match-review-gone")).toBeVisible();
  });

  it("reads the next page of the review the first one was of", async () => {
    const asked: unknown[] = [];
    review = (params) => {
      if (params.scan === SCAN) throw problem(404);
      asked.push([params.scan, params.cursor]);
      return params.cursor
        ? page({ scan_id: OTHER_SCAN, items: [item({ id: "i2", name: "beta" })] })
        : page({ scan_id: OTHER_SCAN, next_cursor: "next" });
    };
    show();
    await userEvent.click(await screen.findByTestId("source-match-more"));
    await waitFor(() => expect(screen.getAllByTestId("source-match-row")).toHaveLength(2));
    expect(asked).toEqual([
      [undefined, undefined],
      [OTHER_SCAN, "next"],
    ]);
  });

  it.each([
    ["too_large", "too large to be listed"],
    ["unreadable", "could not be read"],
    ["ambiguous", "cannot be told apart"],
  ] as const)("says why there is nothing to decide: %s", async (reason, said) => {
    review = () => page({ problem: reason, items: [], counts: {} });
    show();
    expect(await screen.findByTestId("source-match-problem")).toHaveTextContent(said);
    expect(screen.queryByTestId("source-match-bar")).toBeNull();
  });

  it("offers nothing to do on an older scan", async () => {
    review = () => page({ is_latest: false });
    show();
    expect(await screen.findByTestId("source-match-not-latest")).toBeVisible();
    expect(screen.queryByTestId("source-match-bar")).toBeNull();
    await openItem();
    expect(screen.getByTestId("source-match-item-old")).toBeVisible();
    expect(screen.queryByTestId("source-match-decision-form")).toBeNull();
  });

  it("says what an upload needs, and what became of the decisions", async () => {
    review = () => page({ origin: "upload", outcome: "held", outcome_reason: "not_allowed" });
    show();
    expect(await screen.findByTestId("source-match-upload")).toHaveTextContent("upload the same");
    const outcome = screen.getByTestId("source-match-outcome");
    expect(outcome).toHaveTextContent("were not used in this scan");
    expect(outcome).toHaveTextContent("More would go away than was confirmed");
  });
});

describe("a decision", () => {
  it.each([
    ["vulnerabilities_failed", "could not be looked up. Scan again"],
    ["new_address", "was not in the preview"],
    ["rescan_needed", "Scan again"],
    ["a reason of a later release", "Something failed"],
  ])("says what to do about a scan without the decisions: %s", async (reason, text) => {
    review = () => page({ outcome: "failed", outcome_reason: reason });
    show();
    const outcome = await screen.findByTestId("source-match-outcome");
    expect(outcome).toHaveTextContent(text);
    expect(outcome).not.toHaveTextContent("Ask for it again");
  });

  it("needs a reason, and is sent for the version the reader saw", async () => {
    show();
    await openItem();
    expect(screen.getByTestId("source-match-decide-save")).toBeDisabled();
    expect(screen.queryByTestId("source-match-decide-later")).toBeNull();
    await userEvent.click(screen.getByTestId("source-match-decide-ours"));
    expect(screen.getByTestId("source-match-decide-save")).toBeDisabled();
    expect(screen.getByText(/the signature bundle contains/)).toBeVisible();
    await userEvent.type(screen.getByTestId("source-match-decide-reason"), " we wrote it ");
    await userEvent.click(screen.getByTestId("source-match-decide-save"));
    await waitFor(() => expect(screen.queryByTestId("source-match-item")).toBeNull());
    expect(posts).toEqual([
      {
        url: `${BASE}/decisions`,
        body: {
          review_id: "r1",
          decisions: [{ item_number: "group:alpha", decision: "ours", reason: "we wrote it" }],
        },
        headers: { "If-Match": '"1.4"' },
      },
    ]);
  });

  it("names the declared package", async () => {
    show();
    await openItem();
    await userEvent.click(screen.getByTestId("source-match-decide-declared"));
    expect(screen.getByTestId("source-match-decide-save")).toBeDisabled();
    await userEvent.type(screen.getByTestId("source-match-decide-name"), "zlib");
    await userEvent.click(screen.getByTestId("source-match-decide-save"));
    await waitFor(() => expect(posts).toHaveLength(1));
    expect(posts[0].body).toMatchObject({
      decisions: [{ item_number: "group:alpha", decision: "declared", declared_as: "zlib" }],
    });
  });

  it("is no declared package for a file that several libraries claim", async () => {
    review = () => page({ items: [item({ kind: "contest" })] });
    show();
    await openItem();
    expect(screen.getByTestId("source-match-decide-ours")).toBeVisible();
    expect(screen.queryByTestId("source-match-decide-declared")).toBeNull();
  });

  const CLAIMS = [
    {
      library: "strict",
      name: "strict",
      purls: ["pkg:github/acme/strict"],
      versions: ["1.0"],
      licenses: ["GPL-3.0-only"],
      weaker: false,
      unranked: false,
    },
    {
      library: "light",
      name: "light",
      purls: ["pkg:github/acme/light"],
      versions: ["2.0"],
      licenses: ["MIT"],
      weaker: true,
      unranked: false,
    },
  ];

  it.each([
    ["add", "need_reason", "source-match-decide-reason", "checked", { reason: "checked" }],
    ["version", "need_version", "source-match-decide-version-value", "3.0.9", { version: "3.0.9" }],
  ] as const)("says that it is the library: %s", async (decision, _, field, text, sent) => {
    show();
    await openItem();
    expect(screen.queryByTestId("source-match-decide-origin")).toBeNull();
    await userEvent.click(screen.getByTestId(`source-match-decide-${decision}`));
    expect(screen.getByTestId("source-match-decide-save")).toBeDisabled();
    await userEvent.type(screen.getByTestId(field), text);
    await userEvent.click(screen.getByTestId("source-match-decide-save"));
    await waitFor(() => expect(posts).toHaveLength(1));
    expect(posts[0].body).toEqual({
      review_id: "r1",
      decisions: [{ item_number: "group:alpha", decision, ...sent }],
    });
  });

  it("names the library a file came from, and says where another is stricter", async () => {
    review = () => page({ items: [item({ kind: "contest", candidates: CLAIMS })] });
    show();
    await openItem();
    for (const other of ["add", "version", "declared"]) {
      expect(screen.queryByTestId(`source-match-decide-${other}`)).toBeNull();
    }
    expect(screen.getAllByTestId("source-match-weaker")).toHaveLength(1);
    await userEvent.click(screen.getByTestId("source-match-decide-origin"));
    await userEvent.type(screen.getByTestId("source-match-decide-reason"), "from its site");
    expect(screen.getByTestId("source-match-decide-missing")).toHaveTextContent(
      "Choose the library",
    );
    await userEvent.click(screen.getByRole("radio", { name: "pkg:github/acme/light (MIT)" }));
    await userEvent.click(screen.getByTestId("source-match-decide-save"));
    await waitFor(() => expect(posts).toHaveLength(1));
    expect(posts[0].body).toMatchObject({
      decisions: [{ decision: "origin", choice: "light", reason: "from its site" }],
    });
  });

  it("says whose license terms are not known", async () => {
    const candidates = [CLAIMS[0], { ...CLAIMS[1], weaker: false, unranked: true }];
    review = () => page({ items: [item({ kind: "contest", candidates })] });
    show();
    await openItem();
    expect(screen.queryByTestId("source-match-weaker")).toBeNull();
    expect(screen.getAllByTestId("source-match-unranked")).toHaveLength(1);
    await userEvent.click(screen.getByTestId("source-match-decide-origin"));
    const group = screen.getByRole("radiogroup", { name: "Which library did the file come from?" });
    expect(group).toBeRequired();
    const [first, second] = within(group).getAllByRole("radio");
    expect(first).toBeRequired();
    expect(first).not.toHaveAccessibleDescription();
    expect(second).toHaveAccessibleDescription(/not known here/);
  });

  it("marks the field the server refused until it is changed", async () => {
    answer = () => problem(422, { field: "version" });
    show();
    await openItem();
    await userEvent.click(screen.getByTestId("source-match-decide-version"));
    const field = screen.getByTestId("source-match-decide-version-value");
    await userEvent.type(field, "1.0");
    expect(field).toBeValid();
    await userEvent.click(screen.getByTestId("source-match-decide-save"));
    expect(await screen.findByRole("alert")).toHaveTextContent("Enter a version without spaces");
    expect(field).toBeInvalid();
    expect(field).toHaveAccessibleDescription(/Enter a version without spaces.*As the library/);
    expect(screen.getByLabelText("Version")).toBe(field);
    expect(screen.getByTestId("source-match-decide-reason")).toBeValid();
    await userEvent.type(field, "1");
    expect(field).toBeValid();
    expect(screen.queryByTestId("source-match-decide-error")).toBeNull();
  });

  it("marks the libraries where the chosen one is refused", async () => {
    answer = () => problem(422, { field: "choice" });
    review = () => page({ items: [item({ kind: "contest", candidates: CLAIMS })] });
    show();
    await openItem();
    await userEvent.click(screen.getByTestId("source-match-decide-origin"));
    await userEvent.type(screen.getByTestId("source-match-decide-reason"), "x");
    await userEvent.click(screen.getByRole("radio", { name: "pkg:github/acme/light (MIT)" }));
    await userEvent.click(screen.getByTestId("source-match-decide-save"));
    await screen.findByTestId("source-match-decide-error");
    const group = screen.getByTestId("source-match-decide-libraries");
    expect(group).toBeInvalid();
    expect(group).toHaveAccessibleDescription(/cannot be chosen/);
  });

  it.each(["1. 0", "Unknown"])("does not send what is no version: %s", async (version) => {
    show();
    await openItem();
    await userEvent.click(screen.getByTestId("source-match-decide-version"));
    const field = screen.getByTestId("source-match-decide-version-value");
    await userEvent.type(field, version);
    expect(field).toBeInvalid();
    expect(field).toHaveAccessibleDescription(/is not a version/);
    expect(screen.getByTestId("source-match-decide-save")).toBeDisabled();
    await userEvent.type(field, "{Enter}");
    expect(posts).toEqual([]);
  });

  it.each([
    ["pkg:github/acme/light", true],
    ["pkg:github/acme/gone", false],
  ])("fills in the library of a suggestion while it is a candidate: %s", async (choice, known) => {
    review = () =>
      page({
        items: [
          item({
            kind: "contest",
            candidates: CLAIMS,
            proposed: true,
            proposal: {
              decision: "origin",
              reason: "from its site",
              declared_as: null,
              version: null,
              choice,
            },
          }),
        ],
      });
    show();
    await openItem();
    expect(screen.getByTestId("source-match-proposal")).toHaveTextContent(choice);
    await userEvent.click(screen.getByTestId("source-match-proposal-use"));
    const chosen = screen.getByRole("radio", { name: "pkg:github/acme/light (MIT)" });
    if (known) expect(chosen).toBeChecked();
    else expect(chosen).not.toBeChecked();
    expect(screen.getByTestId("source-match-decide-save")).toHaveProperty("disabled", !known);
  });

  const theirs = {
    sequence: 9,
    decision: "coincidence",
    reason: "a <b>template</b>",
    declared_as: null,
    version: null,
    choice: null,
    decided_at: AT,
    on_this_scan: true,
  };

  /** Somebody else decides while the match is open, and it leaves the list shown. */
  async function saveAfter(now: () => ReviewItem[]) {
    const single: unknown[] = [];
    answer = () => problem(412);
    show();
    await openItem();
    review = (params) => {
      if (params.item) single.push(params);
      return page({ etag: "1.9", items: params.item ? now() : [] });
    };
    await userEvent.click(screen.getByTestId("source-match-decide-ours"));
    await userEvent.type(screen.getByTestId("source-match-decide-reason"), "ours");
    await userEvent.click(screen.getByTestId("source-match-decide-save"));
    return single;
  }

  it("shows what somebody else decided before it can replace that", async () => {
    const single = await saveAfter(() => [item({ state: "decided", decision: theirs })]);
    const said = await screen.findByTestId("source-match-conflict");
    expect(said).toHaveAttribute("data-conflict", "changed");
    expect(said).toHaveTextContent("The decision now: Coincidental match");
    expect(said).toHaveTextContent("a <b>template</b>");
    expect(screen.getByTestId("source-match-item-decision")).toHaveTextContent(
      "Coincidental match",
    );
    expect(single).toEqual([{ item: "i1" }]);
    await screen.findByTestId("source-match-review-empty");
    // What was typed stays, and nothing more was sent by itself.
    expect(screen.getByTestId("source-match-decide-reason")).toHaveValue("ours");
    expect(posts).toHaveLength(1);
    answer = () => ({ saved: 1, etag: "1.10" });
    const save = screen.getByTestId("source-match-decide-save");
    expect(save).toHaveTextContent("Replace the decision");
    await userEvent.click(save);
    await waitFor(() => expect(posts).toHaveLength(2));
    expect(posts.map((post) => post.headers)).toEqual([
      { "If-Match": '"1.4"' },
      { "If-Match": '"1.9"' },
    ]);
  });

  it("says when somebody decided about another match only", async () => {
    await saveAfter(() => [item()]);
    const said = await screen.findByTestId("source-match-conflict");
    expect(said).toHaveAttribute("data-conflict", "same");
    expect(said).toHaveTextContent("This one has not changed");
    expect(screen.getByTestId("source-match-decide-save")).toHaveTextContent("Save the decision");
  });

  it("cannot take back what somebody else took back", async () => {
    review = () => page({ items: [item({ state: "decided", decision: theirs })] });
    answer = () => problem(412);
    show();
    await openItem();
    review = () => page({ etag: "1.9" });
    await userEvent.click(screen.getByTestId("source-match-decide-later"));
    await userEvent.click(screen.getByTestId("source-match-decide-save"));
    expect(await screen.findByTestId("source-match-conflict")).toHaveTextContent(
      "There is no decision about it on this scan now.",
    );
    expect(screen.getByTestId("source-match-decide-save")).toBeDisabled();
  });

  it.each(["an error", "nothing"])("is not saved until the match was read: %s", async (got) => {
    let broken = true;
    await saveAfter(() => {
      if (!broken) return [item({ state: "decided", decision: theirs })];
      if (got === "nothing") return [];
      throw problem(500);
    });
    expect(await screen.findByTestId("source-match-decide-error")).toHaveTextContent(
      "Nothing was saved",
    );
    expect(screen.getByTestId("source-match-decide-save")).toBeDisabled();
    expect(screen.queryByTestId("source-match-conflict")).toBeNull();
    broken = false;
    await userEvent.click(screen.getByTestId("source-match-read-again"));
    expect(await screen.findByTestId("source-match-conflict")).toBeVisible();
    expect(screen.queryByTestId("source-match-decide-error")).toBeNull();
    expect(screen.getByTestId("source-match-decide-save")).toBeEnabled();
    expect(posts).toHaveLength(1);
  });

  it("is about the match as it was opened, whatever the list reads later", async () => {
    const { client } = show();
    await openItem();
    review = () =>
      page({ etag: "1.9", items: [item({ state: "decided", decision: theirs })] });
    await client.invalidateQueries();
    expect(await screen.findByTestId("source-match-row-decision")).toHaveTextContent(
      "Coincidental",
    );
    expect(screen.queryByTestId("source-match-item-decision")).toBeNull();
    await userEvent.click(screen.getByTestId("source-match-decide-ours"));
    await userEvent.type(screen.getByTestId("source-match-decide-reason"), "ours");
    await userEvent.click(screen.getByTestId("source-match-decide-save"));
    await waitFor(() => expect(posts).toHaveLength(1));
    expect(posts[0].headers).toEqual({ "If-Match": '"1.4"' });
  });

  it("moves the version only of the lists it was made on", async () => {
    const client = new QueryClient();
    const key = (name: string) => ["projects", PROJECT, "source-match-review", name];
    const pages = (etag: string, review_id = "r1") => ({
      pages: [page({ etag, review_id })],
      pageParams: [null],
    });
    client.setQueryData(key("same"), pages("1.4"));
    client.setQueryData(key("older"), pages("1.3"));
    // Two branches count apart and can be at the same version.
    client.setQueryData(key("other"), pages("1.4", "r2"));
    client.setQueryData(key("files"), { pages: [{ total: 0, files: [] }], pageParams: [0] });
    const { result } = renderHook(() => useKeepEtag(PROJECT), {
      wrapper: ({ children }) => (
        <QueryClientProvider client={client}>{children}</QueryClientProvider>
      ),
    });
    result.current("r1", "1.4", "1.5");
    expect(client.getQueryData(key("same"))).toEqual(pages("1.5"));
    expect(client.getQueryData(key("older"))).toEqual(pages("1.3"));
    expect(client.getQueryData(key("other"))).toEqual(pages("1.4", "r2"));
    expect(client.getQueryData(key("files"))).toEqual({
      pages: [{ total: 0, files: [] }],
      pageParams: [0],
    });
  });

  it("cannot be made about a match that cannot be identified", async () => {
    review = () => page({ items: [item({ blocked: "no_key" })] });
    show();
    await openItem();
    expect(screen.getByTestId("source-match-item-blocked")).toHaveTextContent("cannot be identified");
    expect(screen.queryByTestId("source-match-decision-form")).toBeNull();
  });

  it("keeps a suggestion apart from a decision", async () => {
    review = () =>
      page({
        items: [
          item({
            proposed: true,
            proposal: { decision: "ours", reason: "<img src=x>", declared_as: null, version: null, choice: null },
          }),
        ],
      });
    show();
    const row = await screen.findByTestId("source-match-row");
    expect(within(row).getByTestId("source-match-row-proposed")).toHaveTextContent("Suggested");
    expect(within(row).getByTestId("source-match-row-decision")).toHaveTextContent("No decision");
    expect(row.textContent).not.toMatch(/approved|confirmed/i);
    await openItem();
    const said = screen.getByTestId("source-match-proposal");
    expect(said).toHaveTextContent("It counts for this branch only after you save and confirm it here.");
    // A reason is text, whatever it holds.
    expect(said).toHaveTextContent("<img src=x>");
    expect(said.querySelector("img")).toBeNull();
    expect(screen.queryByTestId("source-match-item-decision")).toBeNull();
    await userEvent.click(screen.getByTestId("source-match-proposal-use"));
    expect(posts).toEqual([]);
    expect(screen.getByTestId("source-match-decide-ours")).toBeChecked();
    expect(screen.getByTestId("source-match-decide-reason")).toHaveValue("<img src=x>");
  });

  it("is no suggestion once it was made here", async () => {
    review = () =>
      page({
        items: [
          item({
            state: "decided",
            proposed: true,
            proposal: { decision: "ours", reason: "r", declared_as: null, version: null, choice: null },
            decision: {
              sequence: 2,
              decision: "ours",
              reason: "r",
              declared_as: null,
              version: null,
              choice: null,
              decided_at: AT,
              on_this_scan: true,
            },
          }),
        ],
      });
    show();
    expect(await screen.findByTestId("source-match-row-decision")).toHaveTextContent("Our own code");
    expect(screen.queryByTestId("source-match-row-proposed")).toBeNull();
    await openItem();
    expect(screen.getByTestId("source-match-item-decision")).toBeVisible();
    expect(screen.queryByTestId("source-match-proposal")).toBeNull();
  });

  it("fills in the earlier one and says what changed", async () => {
    review = () =>
      page({
        items: [
          item({
            state: "recheck",
            recheck_reason: "files",
            decision: {
              sequence: 1,
              decision: "coincidence",
              reason: "a template",
              declared_as: null,
              version: null,
              choice: null,
              decided_at: AT,
              on_this_scan: false,
            },
          }),
        ],
      });
    show();
    expect(await screen.findByTestId("source-match-row-decision")).toHaveTextContent("No decision");
    await openItem();
    expect(screen.getByTestId("source-match-earlier")).toHaveTextContent("Its files changed.");
    await userEvent.click(screen.getByTestId("source-match-earlier-use"));
    expect(screen.getByTestId("source-match-decide-coincidence")).toBeChecked();
    expect(screen.getByTestId("source-match-decide-later")).toBeVisible();
  });

  it.each([
    ["branch", { used: true }, ["Confirmed on this branch"]],
    ["other_ref", { used: true }, ["Confirmed on this ref"]],
    ["fallback", { used: true }, ["Confirmed on this ref"]],
    ["upload", { used: true }, ["Confirmed for uploaded source"]],
    [
      "branch",
      { used: false },
      ["Confirmed on this branch", "Not used in this scan."],
    ],
    [
      "branch",
      { used: false, unused_because: "recheck" },
      ["Confirmed on this branch", "Not used in this scan: the evidence changed. Decide again."],
    ],
    [
      "branch",
      { used: false, unused_because: "failed" },
      [
        "Confirmed on this branch",
        "Not used in this scan: the decisions could not be worked out. Scan again.",
      ],
    ],
    [
      "branch",
      { used: false, unused_because: "confirmed_after", from_default_branch: true, branch: "main" },
      [
        "Confirmed on the default branch main",
        "Not used in this scan: it was confirmed after the scan. Scan again.",
      ],
    ],
  ] as const)("shows the confirmed decision of an earlier scan: %s %o", async (origin, where, said) => {
    const decided = {
      sequence: 1,
      decision: "coincidence" as const,
      reason: "a template",
      declared_as: null,
      version: null,
      choice: null,
    };
    review = () =>
      page({
        origin,
        items: [
          item({
            state: "decided",
            decision: { ...decided, decided_at: AT, on_this_scan: false },
            confirmed: {
              ...decided,
              branch: "feature",
              from_default_branch: false,
              unused_because: null,
              confirmed_at: AT,
              ...where,
            },
          }),
        ],
      });
    show();
    const cell = await screen.findByTestId("source-match-row-decision");
    expect(cell).toHaveTextContent("Coincidental match");
    expect(
      within(cell)
        .getAllByTestId("source-match-decision-from")
        .map((line) => line.textContent),
    ).toEqual(said);
    await openItem();
    expect(screen.getByTestId("source-match-item-decision")).toHaveTextContent(
      "Coincidental match",
    );
    expect(screen.getByTestId("source-match-item-reason")).toHaveTextContent("a template");
    const from = screen.getByTestId("source-match-item-from");
    for (const line of said) expect(from).toHaveTextContent(line);
    const drawer = screen.getByTestId("source-match-item");
    expect(drawer.querySelector(`time[datetime="${AT}"]`)).not.toBeNull();
  });

  it.each([
    ["pkg:github/example/alpha", "Copied from one library: pkg:github/example/alpha"],
    ["alpha-key", "Copied from one library: Alpha"],
    ["gone-key", "Copied from one library"],
  ])("names the chosen library and never a key: %s", async (choice, said) => {
    review = () =>
      page({
        items: [
          item({
            state: "decided",
            candidates: [{ ...item().candidates[0], library: "alpha-key", name: "Alpha" }],
            decision: {
              sequence: 1,
              decision: "origin",
              reason: null,
              declared_as: null,
              version: null,
              choice,
              decided_at: AT,
              on_this_scan: true,
            },
          }),
        ],
      });
    show();
    const cell = await screen.findByTestId("source-match-row-decision");
    expect(cell.textContent).toBe(said);
  });

  it("says no code it has no words for", async () => {
    review = () =>
      page({
        items: [
          item({
            reasons: ["some_new_code"],
            decision: {
              sequence: 1,
              decision: "some_new_decision" as never,
              reason: null,
              declared_as: null,
              version: null,
              choice: null,
              decided_at: AT,
              on_this_scan: true,
            },
          }),
        ],
      });
    show();
    const cell = await screen.findByTestId("source-match-row-decision");
    expect(cell.textContent).toBe("Another decision");
    const drawer = await openItem();
    expect(drawer).toHaveTextContent("Another reason");
    expect(drawer.textContent).not.toContain("some_new");
  });

  it("shows the names of the files only", async () => {
    show();
    const drawer = await openItem();
    expect(await within(drawer).findByTestId("source-match-file")).toHaveTextContent(
      "src/<b>a</b>.c",
    );
  });
});

describe("what to do next", () => {
  it("is said for a list without a match, by why it is empty", async () => {
    review = () => page({ items: [], counts: { decided: 1 } });
    show();
    expect(await screen.findByTestId("source-match-review-empty")).toHaveTextContent(
      "This scan has no match to decide about.",
    );
    await userEvent.click(screen.getByTestId("source-match-filter-decided"));
    await waitFor(() =>
      expect(screen.getByTestId("source-match-review-empty")).toHaveTextContent("Choose All"),
    );
  });

  it("is said where the preview is off", async () => {
    show();
    const button = await screen.findByTestId("source-match-preview");
    expect(button).toBeDisabled();
    expect(button).toHaveAccessibleDescription(/Save a decision about a match first/);
  });

  it("is said where the preview is on", async () => {
    review = () => page({ counts: { decided: 1 } });
    show();
    const button = await screen.findByTestId("source-match-preview");
    expect(button).toBeEnabled();
    expect(button).toHaveAccessibleDescription("A preview changes nothing.");
  });

  it("is said for what keeps a decision from being saved", async () => {
    show();
    await openItem();
    const save = screen.getByTestId("source-match-decide-save");
    expect(save).toHaveAccessibleDescription("Choose what it is before you save.");
    await userEvent.click(screen.getByTestId("source-match-decide-ours"));
    expect(save).toHaveAccessibleDescription("Enter a reason before you save.");
    await userEvent.type(screen.getByTestId("source-match-decide-reason"), "ours");
    expect(save).toBeEnabled();
    expect(screen.queryByTestId("source-match-decide-missing")).toBeNull();
    await userEvent.click(screen.getByTestId("source-match-decide-declared"));
    expect(save).toBeDisabled();
    expect(save).toHaveAccessibleDescription(
      "Enter the name of the declared package before you save.",
    );
  });

  it("is said for a match nobody can decide about", async () => {
    review = () => page({ items: [item({ blocked: "partial" })] });
    show();
    await openItem();
    const said = screen.getByTestId("source-match-item-blocked");
    expect(said).toHaveTextContent("Only part of a file matches");
    expect(said).toHaveTextContent("license exception on the Compliance tab");
  });

  it("is said for an older scan", async () => {
    review = () => page({ is_latest: false });
    show();
    expect(await screen.findByTestId("source-match-not-latest")).toHaveTextContent("Releases tab");
  });
});

describe("a preview", () => {
  it.each([
    ["superseded", "a newer preview or confirmation took its place"],
    ["rejected", "The second person rejected the request"],
    ["cancelled", "The request was withdrawn"],
    ["expired", "The time to confirm or approve this ran out"],
  ] as const)("says what %s means", async (state, said) => {
    review = () => page({ counts: { decided: 1 }, bundles: [bundle({ state })] });
    found = () => bundle({ state, expires_at: null });
    show();
    await userEvent.click(await screen.findByTestId("source-match-open-bundle"));
    expect(await screen.findByTestId("source-match-bundle-ended")).toHaveTextContent(said);
    expect(screen.queryByTestId("source-match-confirm-form")).toBeNull();
  });

  it("says until when it can be confirmed, and what a problem is", async () => {
    await open();
    expect(screen.queryByTestId("source-match-bundle-ended")).toBeNull();
    expect(screen.getByTestId("source-match-confirm-deadline")).toHaveTextContent(
      /Confirm it by 12\/20\/2026/,
    );
    expect(screen.getByTestId("source-match-effect-help")).toHaveTextContent("build gate");
  });

  async function open() {
    review = () => page({ counts: { decided: 1 } });
    show();
    await userEvent.click(await screen.findByTestId("source-match-preview"));
    return screen.findByTestId("source-match-bundle");
  }

  it("says what changes and is confirmed", async () => {
    const drawer = await open();
    expect(posts[0]).toMatchObject({ url: `${BASE}/preview`, headers: { "If-Match": '"1.4"' } });
    expect(await within(drawer).findByTestId("source-match-removed")).toHaveTextContent("alpha 1.0");
    expect(within(drawer).getByTestId("source-match-allowed")).toHaveTextContent(
      "forbidden license GPL-3.0-only",
    );
    expect(within(drawer).queryByTestId("source-match-newer-decisions")).toBeNull();
    found = () => bundle({ state: "effective" });
    await userEvent.click(within(drawer).getByTestId("source-match-confirm"));
    await waitFor(() =>
      expect(screen.getByTestId("source-match-bundle-state")).toHaveAttribute(
        "data-state",
        "effective",
      ),
    );
    expect(posts[1]).toMatchObject({
      url: `${BASE}/bundles/b1/confirm`,
      body: { replace: false },
    });
    expect(screen.queryByTestId("source-match-confirm-form")).toBeNull();
  });

  it("says what joins, what gets another version and what to look at", async () => {
    const library = { purl: "pkg:github/acme/beta@2.0", name: "beta", licenses: ["MIT"] };
    const decided = bundle().decisions[0];
    found = () =>
      bundle({
        added_count: 1,
        added: [{ ...library, version: "2.0" }],
        changed_count: 2,
        changed: [
          { ...library, name: "one", version: "3.0", previous_version: "1.0" },
          { ...library, name: "two", version: "3.0", previous_version: null },
        ],
        decisions_count: 2,
        decisions: [
          { ...decided, decision: "version", version: "3.0", unlisted_version: true },
          {
            ...decided,
            sequence: 2,
            decision: "origin",
            choice: "pkg:github/acme/beta",
            weaker_choice: true,
            unranked_choice: true,
            already_declared: true,
          },
        ],
        unchecked_count: 2,
        unchecked: [{ rule: "unchecked", purl: "pkg:github/acme/beta@2.0", value: null }],
      });
    const drawer = await open();
    expect(await within(drawer).findByTestId("source-match-added")).toHaveTextContent(
      "beta 2.0 (MIT)",
    );
    const changed = within(drawer).getByTestId("source-match-changed");
    expect(changed).toHaveTextContent("one 3.0 (MIT)Before: 1.0");
    expect(changed).toHaveTextContent("two 3.0 (MIT)Before: no version");
    const decisions = within(drawer).getAllByTestId("source-match-decision");
    const marks = decisions.map((row) =>
      within(row)
        .getAllByTestId("source-match-decision-mark")
        .map((mark) => mark.dataset.mark),
    );
    expect(marks).toEqual([
      ["unlisted_version"],
      ["already_declared", "weaker_choice", "unranked_choice"],
    ]);
    const unchecked = within(drawer).getByTestId("source-match-unchecked");
    expect(unchecked).toHaveTextContent("cannot be looked up (2)");
    expect(unchecked).toHaveTextContent(
      "pkg:github/acme/beta@2.0: its vulnerabilities cannot be looked up",
    );
    expect(unchecked).toHaveTextContent("first 1 of 2");
    expect(within(drawer).getByTestId("source-match-unchecked-help")).toBeVisible();
    expect(decisions[0]).toHaveTextContent("another version: 3.0");
    expect(decisions[1]).toHaveTextContent("Copied from one library: pkg:github/acme/beta");
  });

  it("is shown as it is now once it turns out closed", async () => {
    const drawer = await open();
    await within(drawer).findByTestId("source-match-confirm-form");
    answer = () => problem(409, { reason: "preview_closed" });
    found = () => bundle({ state: "pending_approval", change_request_id: "c1" });
    await userEvent.click(within(drawer).getByTestId("source-match-confirm"));
    expect(await screen.findByTestId("source-match-bundle-pending")).toBeVisible();
    expect(screen.getByTestId("source-match-confirm-error")).toHaveTextContent(
      "Somebody confirmed this preview before",
    );
    expect(screen.queryByTestId("source-match-confirm-form")).toBeNull();
  });

  it.each([
    ["refused", () => problem(409, { reason: "preview_changed" })],
    ["broken off", () => problem(500)],
    ["done", () => ({ state: "effective", change_request_id: null })],
  ] as const)("cannot be confirmed again until it was read: %s", async (_, said) => {
    const drawer = await open();
    await within(drawer).findByTestId("source-match-confirm-form");
    answer = said;
    found = () => {
      throw problem(500);
    };
    await userEvent.click(screen.getByTestId("source-match-confirm"));
    expect(screen.getByTestId("source-match-confirm")).toBeDisabled();
    expect(await screen.findByTestId("source-match-confirm-unread")).toBeVisible();
    expect(screen.getByTestId("source-match-confirm")).toBeDisabled();
    // Still not read.
    await userEvent.click(screen.getByTestId("source-match-confirm-read-again"));
    await waitFor(() =>
      expect(screen.getByTestId("source-match-confirm-read-again")).toBeEnabled(),
    );
    expect(screen.getByTestId("source-match-confirm")).toBeDisabled();
    expect(posts).toHaveLength(2);
    found = () => bundle();
    await userEvent.click(screen.getByTestId("source-match-confirm-read-again"));
    await waitFor(() => expect(screen.getByTestId("source-match-confirm")).toBeEnabled());
    expect(screen.queryByTestId("source-match-confirm-unread")).toBeNull();
  });

  it("is over once its time is", async () => {
    found = () => bundle({ state: "expired" });
    const drawer = await open();
    expect(await within(drawer).findByTestId("source-match-removed")).toBeVisible();
    expect(screen.queryByTestId("source-match-confirm-form")).toBeNull();
  });

  it("offers to replace an open request only after the server named it", async () => {
    found = () => bundle({ needs_approval: true });
    const drawer = await open();
    await within(drawer).findByTestId("source-match-confirm-form");
    expect(screen.queryByTestId("source-match-replace")).toBeNull();
    answer = () => problem(409, { reason: "request_open" });
    await userEvent.type(screen.getByTestId("source-match-confirm-reason"), "vendored");
    await userEvent.click(screen.getByTestId("source-match-confirm"));
    await userEvent.click(await screen.findByTestId("source-match-replace"));
    await userEvent.click(screen.getByTestId("source-match-confirm"));
    await waitFor(() => expect(posts).toHaveLength(3));
    expect(posts[2].body).toEqual({ replace: true, justification: "vendored" });
  });

  it("says what happened since", async () => {
    found = () =>
      bundle({
        newer_scan: true,
        newer_decisions: true,
        same_commit_refs: ["refs/tags/v1", "release"],
        decisions: [{ ...bundle().decisions[0], recheck_reason: "engine_odd" }],
      });
    const drawer = await open();
    expect(await within(drawer).findByTestId("source-match-newer-scan")).toBeVisible();
    expect(within(drawer).getByTestId("source-match-newer-decisions")).toBeVisible();
    expect(within(drawer).getByTestId("source-match-same-commit")).toHaveTextContent(
      "refs/tags/v1, release",
    );
    expect(within(drawer).getByTestId("source-match-decision-unused")).toHaveTextContent(
      "The engine did not accept it.",
    );
  });

  it("says that it is too large, before and after it was asked for", async () => {
    review = () => page({ counts: { decided: 1 } });
    answer = () => problem(409, { reason: "input_too_large" });
    show();
    await userEvent.click(await screen.findByTestId("source-match-preview"));
    expect(await screen.findByTestId("source-match-preview-error")).toHaveTextContent("20 MiB");
    answer = () => ({ id: "b1", state: "queued" });
    found = () => bundle({ state: "failed", failure_reason: "input_too_large" });
    await userEvent.click(screen.getByTestId("source-match-preview"));
    expect(await screen.findByTestId("source-match-bundle-failed")).toHaveTextContent("20 MiB");
  });

  it("can be asked for to take back what was confirmed", async () => {
    review = () => page({ bundles: [{ id: "b1", state: "effective", requested_at: AT }] });
    show();
    expect(await screen.findByTestId("source-match-preview")).toBeEnabled();
    expect(screen.getByTestId("source-match-bundle-row")).toHaveTextContent("Confirmed");
  });

  it("needs a decision", async () => {
    show();
    expect(await screen.findByTestId("source-match-preview")).toBeDisabled();
  });
});

describe("what is held against the project", () => {
  it("is cut with a word about the rest", () => {
    const entries: EffectEntry[] = [
      { rule: "component_approval", purl: "pkg:npm/a", value: ["MPL-2.0", "EPL-2.0"], decided: true },
      { rule: "epss_no_data", purl: null, value: null },
    ];
    render(
      <EffectLists
        allowed={entries}
        allowedCount={5}
        unchecked={[]}
        uncheckedCount={0}
        blocking={[]}
        blockingCount={0}
      />,
    );
    const lines = screen.getAllByRole("listitem").map((line) => line.textContent);
    expect(lines).toEqual([
      "pkg:npm/a: approval for MPL-2.0, EPL-2.0, decided before",
      "Whole scan: EPSS data (the predicted chance of exploitation) is missing",
    ]);
    expect(screen.getByTestId("source-match-allowed-cut")).toHaveTextContent("first 2 of 5");
    expect(screen.queryByTestId("source-match-unchecked")).toBeNull();
  });
});
