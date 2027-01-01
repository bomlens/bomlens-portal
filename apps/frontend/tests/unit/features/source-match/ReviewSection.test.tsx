/** Deciding about a source match: the list, the decision, the preview and its confirmation. */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ToastProvider } from "@/components/primer/toast";
import type {
  Bundle,
  EffectEntry,
  ReviewItem,
  ReviewPage,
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
        recheck_reason: null,
      },
    ],
    removed_count: 1,
    removed: [
      { purl: "pkg:github/acme/alpha@1.0", name: "alpha", version: "1.0", licenses: ["GPL-3.0-only"] },
    ],
    allowed_count: 1,
    allowed: [
      { rule: "forbidden_license", purl: "pkg:github/acme/alpha@1.0", value: "GPL-3.0-only" },
    ],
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
  return render(
    <QueryClientProvider
      client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}
    >
      <ToastProvider>
        <MemoryRouter>
          <ReviewSection projectId={PROJECT} scanId={SCAN} pinned={pinned} />
        </MemoryRouter>
      </ToastProvider>
    </QueryClientProvider>,
  );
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
  it("needs a reason, and is sent for the version the reader saw", async () => {
    show();
    await openItem();
    expect(screen.getByTestId("source-match-decide-save")).toBeDisabled();
    expect(screen.queryByTestId("source-match-decide-later")).toBeNull();
    await userEvent.click(screen.getByTestId("source-match-decide-ours"));
    expect(screen.getByTestId("source-match-decide-save")).toBeDisabled();
    expect(screen.getByText("It is part of the SBOMs you export.")).toBeVisible();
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

  it("says that somebody was faster, and keeps what was typed", async () => {
    answer = () => problem(412);
    show();
    await openItem();
    // The list read again has the match in another state.
    review = () => page({ etag: "1.9", items: [] });
    await userEvent.click(screen.getByTestId("source-match-decide-ours"));
    await userEvent.type(screen.getByTestId("source-match-decide-reason"), "ours");
    await userEvent.click(screen.getByTestId("source-match-decide-save"));
    expect(await screen.findByTestId("source-match-decide-error")).toHaveTextContent(
      "Somebody decided about this scan",
    );
    await screen.findByTestId("source-match-review-empty");
    expect(screen.getByTestId("source-match-decide-reason")).toHaveValue("ours");
    await userEvent.click(screen.getByTestId("source-match-decide-save"));
    await waitFor(() => expect(posts).toHaveLength(2));
    expect(posts[1].headers).toEqual({ "If-Match": '"1.9"' });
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
            proposal: { decision: "ours", reason: "<img src=x>", declared_as: null },
          }),
        ],
      });
    show();
    const row = await screen.findByTestId("source-match-row");
    expect(within(row).getByTestId("source-match-row-proposed")).toHaveTextContent("Suggested");
    expect(within(row).getByTestId("source-match-row-decision")).toBeEmptyDOMElement();
    expect(row.textContent).not.toMatch(/approved|confirmed/i);
    await openItem();
    const said = screen.getByTestId("source-match-proposal");
    expect(said).toHaveTextContent("This branch needs its own approval.");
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
            proposal: { decision: "ours", reason: "r", declared_as: null },
            decision: {
              sequence: 2,
              decision: "ours",
              reason: "r",
              declared_as: null,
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
              decided_at: AT,
              on_this_scan: false,
            },
          }),
        ],
      });
    show();
    expect(await screen.findByTestId("source-match-row-decision")).toBeEmptyDOMElement();
    await openItem();
    expect(screen.getByTestId("source-match-earlier")).toHaveTextContent("Its files changed.");
    await userEvent.click(screen.getByTestId("source-match-earlier-use"));
    expect(screen.getByTestId("source-match-decide-coincidence")).toBeChecked();
    expect(screen.getByTestId("source-match-decide-later")).toBeVisible();
  });

  it("shows the names of the files only", async () => {
    show();
    const drawer = await openItem();
    expect(await within(drawer).findByTestId("source-match-file")).toHaveTextContent(
      "src/<b>a</b>.c",
    );
  });
});

describe("a preview", () => {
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
    render(<EffectLists allowed={entries} allowedCount={5} blocking={[]} blockingCount={0} />);
    const lines = screen.getAllByRole("listitem").map((line) => line.textContent);
    expect(lines).toEqual([
      "pkg:npm/a: approval for MPL-2.0, EPL-2.0, decided before",
      "Whole scan: EPSS data is missing",
    ]);
    expect(screen.getByTestId("source-match-allowed-cut")).toHaveTextContent("first 2 of 5");
  });
});
