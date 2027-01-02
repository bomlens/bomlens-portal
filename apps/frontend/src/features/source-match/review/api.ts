// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Deciding about a source match (`/v1/projects/{id}/source-match/items`,
 * `/decisions`, `/preview` and `/bundles`, `api/v1/source_match_review.py`).
 * For a developer of the project's group and above.
 */
import {
  keepPreviousData,
  useInfiniteQuery,
  useQuery,
  useQueryClient,
  type InfiniteData,
} from "@tanstack/react-query";

import { api } from "@/lib/api";
import { ProblemError } from "@/lib/problem";

export const ITEM_STATES = ["decide", "recheck", "decided", "auto", "reference"] as const;
export type ItemState = (typeof ITEM_STATES)[number];
/** `later` takes the decision before it back. */
export const DECISIONS = [
  "add",
  "version",
  "origin",
  "ours",
  "coincidence",
  "declared",
  "later",
] as const;
export type Decision = (typeof DECISIONS)[number];

export type BundleState =
  | "queued"
  | "computing"
  | "ready"
  | "pending_approval"
  | "effective"
  | "superseded"
  | "rejected"
  | "cancelled"
  | "expired"
  | "failed";

export interface Decided {
  decision: string;
  reason: string | null;
  declared_as: string | null;
  version: string | null;
  /** The library a file came from: a package URL of it, or its `library`. */
  choice: string | null;
}

export interface Candidate {
  /** Names it in the `choice` of a decision. */
  library: string;
  name: string;
  purls: string[];
  versions: string[];
  licenses: string[];
  /** Another library that claims the file has stricter license terms. */
  weaker: boolean;
  /** Its license terms could not be compared. */
  unranked: boolean;
}

export interface BundleLibrary {
  purl: string;
  name: string;
  version: string | null;
  licenses: string[];
}

export interface ReviewItem {
  id: string;
  item_number: string;
  kind: "group" | "contest";
  name: string;
  tier: "decide" | "auto" | "reference";
  state: ItemState;
  reasons: string[];
  licenses: string[];
  versions: Record<string, number>;
  candidates: Candidate[];
  file_count: number;
  /** Why nobody can decide about it. */
  blocked: string | null;
  /** Why the decision of an earlier scan is not used on this one. */
  recheck_reason: string | null;
  proposed: boolean;
  proposal: Decided | null;
  decision: (Decided & { sequence: number; decided_at: string; on_this_scan: boolean }) | null;
  /** The confirmed decision, which the next scan takes. */
  confirmed:
    | (Decided & {
        sequence: number;
        branch: string | null;
        from_default_branch: boolean;
        used: boolean;
        /** Why not, where that is known. */
        unused_because: "held" | "failed" | "confirmed_after" | "recheck" | null;
        confirmed_at: string | null;
      })
    | null;
}

export interface ReviewPage {
  review_id: string;
  scan_id: string | null;
  ref: string | null;
  origin: "branch" | "other_ref" | "upload" | "fallback" | "unreadable";
  is_latest: boolean;
  problem: "too_large" | "unreadable" | "ambiguous" | null;
  /** To send with the next change. */
  etag: string;
  outcome: "none" | "applied" | "held" | "failed" | null;
  outcome_reason: string | null;
  bundles: { id: string; state: BundleState; requested_at: string }[];
  counts: Partial<Record<ItemState, number>>;
  items: ReviewItem[];
  next_cursor: string | null;
}

export interface ReviewFiles {
  total: number;
  files: { path: string; lines: string; url: string | null; library: string }[];
}

/** What is, or is no longer, held against the project. */
export interface EffectEntry {
  rule: string;
  purl: string | null;
  value: string | string[] | null;
  decided?: boolean | null;
}

export interface Bundle {
  id: string;
  ref: string | null;
  origin: ReviewPage["origin"];
  state: BundleState;
  failure_reason: string | null;
  scan_id: string | null;
  newer_scan: boolean;
  newer_decisions: boolean;
  same_commit_refs: string[];
  needs_approval: boolean | null;
  change_request_id: string | null;
  approved: boolean;
  requested_at: string;
  confirmed_at: string | null;
  expires_at: string | null;
  details_deleted: boolean;
  decisions_count: number;
  decisions: (Decided & {
    sequence: number;
    item_number: string;
    kind: string;
    name: string;
    /** The match found no file in the version that was entered. */
    unlisted_version: boolean;
    weaker_choice: boolean;
    unranked_choice: boolean;
    /** The project declares the library, which stays as it is. */
    already_declared: boolean;
    recheck_reason: string | null;
  })[];
  removed_count: number;
  removed: BundleLibrary[];
  added_count: number;
  added: BundleLibrary[];
  changed_count: number;
  changed: (BundleLibrary & { previous_version: string | null })[];
  allowed_count: number;
  allowed: EffectEntry[];
  /** Libraries whose vulnerabilities cannot be looked up. */
  unchecked_count: number;
  unchecked: EffectEntry[];
  newly_blocking_count: number;
  newly_blocking: EffectEntry[];
}

export const PAGE_SIZE = 50;
export const FILES_PAGE_SIZE = 100;
const POLL_MS = 3_000;

const reviewKey = (projectId: string) =>
  ["projects", projectId, "source-match-review"] as const;
const bundleKey = (projectId: string, bundleId: string) =>
  ["projects", projectId, "source-match-bundle", bundleId] as const;

const base = (projectId: string) => `/v1/projects/${projectId}/source-match`;

/** No review of the scan, or not for this reader: an answer, not a failure. */
export function isRefusal(error: unknown, ...statuses: number[]): boolean {
  return error instanceof ProblemError && statuses.includes(error.status);
}

const retry = (count: number, error: unknown) =>
  !(error instanceof ProblemError && error.status < 500) && count < 2;

async function readPage(
  projectId: string,
  scanId: string | null,
  state: ItemState | null,
  cursor: string | null,
): Promise<ReviewPage> {
  const { data } = await api.get<ReviewPage>(`${base(projectId)}/items`, {
    params: {
      limit: PAGE_SIZE,
      ...(scanId ? { scan: scanId } : {}),
      ...(state ? { state } : {}),
      ...(cursor ? { cursor } : {}),
    },
  });
  return data;
}

/**
 * The matches of a scan. `orDefault`: a scan without a review (its match did
 * not finish) shows the latest one of the default branch instead.
 */
export function useReview(
  projectId: string,
  scanId: string | null,
  state: ItemState | null,
  orDefault: boolean,
) {
  return useInfiniteQuery({
    queryKey: [...reviewKey(projectId), scanId, state, orDefault],
    initialPageParam: null as { scan: string | null; cursor: string } | null,
    retry,
    // The chips stay while another filter is read.
    placeholderData: keepPreviousData,
    queryFn: async ({ pageParam }) => {
      // The pages after the first are of the review that one was of.
      if (pageParam) return readPage(projectId, pageParam.scan, state, pageParam.cursor);
      try {
        return await readPage(projectId, scanId, state, null);
      } catch (error) {
        if (scanId === null || !orDefault || !isRefusal(error, 404)) throw error;
        return readPage(projectId, null, state, null);
      }
    },
    getNextPageParam: (last) =>
      last.next_cursor === null ? null : { scan: last.scan_id, cursor: last.next_cursor },
  });
}

/** One match as it is now, wherever in the list, and the version that is of. */
export async function readItem(
  projectId: string,
  itemId: string,
): Promise<{ item: ReviewItem; etag: string } | null> {
  const { data } = await api.get<ReviewPage>(`${base(projectId)}/items`, {
    params: { item: itemId },
  });
  return data.items[0] ? { item: data.items[0], etag: data.etag } : null;
}

/** The version the reader has seen: that of the page read first. */
export function seenEtag(pages: readonly ReviewPage[]): string {
  return pages[0].etag;
}

export function useReviewFiles(projectId: string, itemId: string) {
  return useInfiniteQuery({
    queryKey: [...reviewKey(projectId), "files", itemId],
    initialPageParam: 0,
    retry,
    queryFn: async ({ pageParam }) =>
      (
        await api.get<ReviewFiles>(`${base(projectId)}/items/${itemId}/files`, {
          params: { offset: pageParam, limit: FILES_PAGE_SIZE },
        })
      ).data,
    getNextPageParam: (last, _all, offset) =>
      offset + last.files.length < last.total && last.files.length > 0
        ? offset + last.files.length
        : null,
  });
}

export function useBundle(projectId: string, bundleId: string | null) {
  return useQuery({
    queryKey: bundleKey(projectId, bundleId ?? ""),
    enabled: bundleId !== null,
    retry,
    queryFn: async () =>
      (await api.get<Bundle>(`${base(projectId)}/bundles/${bundleId}`)).data,
    refetchInterval: (query) =>
      isRunning(query.state.data?.state) ? POLL_MS : false,
  });
}

export function isRunning(state: BundleState | undefined): boolean {
  return state === "queued" || state === "computing";
}

/** Reads what a change, or a refused one, may have moved. */
export function useRefreshReview(projectId: string) {
  const client = useQueryClient();
  return () => {
    void client.invalidateQueries({ queryKey: reviewKey(projectId) });
    void client.invalidateQueries({ queryKey: ["projects", projectId, "source-match-bundle"] });
  };
}

/**
 * The version of our own change, so that the next one need not wait for the list.
 * Only for the lists it was made on: one of another review, or read before
 * somebody else's change, has to be read again first.
 */
export function useKeepEtag(projectId: string) {
  const client = useQueryClient();
  return (reviewId: string, sent: string, etag: string) =>
    client.setQueriesData<InfiniteData<ReviewPage | ReviewFiles>>(
      { queryKey: reviewKey(projectId) },
      (found) =>
        found && {
          ...found,
          pages: found.pages.map((page) =>
            "etag" in page && page.review_id === reviewId && page.etag === sent
              ? { ...page, etag }
              : page,
          ),
        },
    );
}

const ifMatch = (etag: string) => ({ headers: { "If-Match": `"${etag}"` } });

export async function saveDecision(
  projectId: string,
  reviewId: string,
  etag: string,
  decision: {
    item_number: string;
    decision: Decision;
    reason?: string;
    declared_as?: string;
  },
): Promise<{ saved: number; etag: string }> {
  const { data } = await api.post<{ saved: number; etag: string }>(
    `${base(projectId)}/decisions`,
    { review_id: reviewId, decisions: [decision] },
    ifMatch(etag),
  );
  return data;
}

export async function askForPreview(
  projectId: string,
  reviewId: string,
  etag: string,
): Promise<{ id: string; state: BundleState }> {
  const { data } = await api.post<{ id: string; state: BundleState }>(
    `${base(projectId)}/preview`,
    { review_id: reviewId },
    ifMatch(etag),
  );
  return data;
}

/** `change_request_id` is set when a second person has to agree first. */
export async function confirmBundle(
  projectId: string,
  bundleId: string,
  input: { replace: boolean; justification?: string },
): Promise<{ state: BundleState; change_request_id: string | null }> {
  const { data } = await api.post<{ state: BundleState; change_request_id: string | null }>(
    `${base(projectId)}/bundles/${bundleId}/confirm`,
    input,
  );
  return data;
}
