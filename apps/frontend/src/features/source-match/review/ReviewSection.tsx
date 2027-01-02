// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The matches of a scan to decide about, in the Identification tab: a list with
 * a filter by state, the decision in a drawer, and the preview that says what
 * all decisions of the branch change together. Nothing is drawn for a scan
 * without a review, nor for a role that may not decide.
 */
import type { TFunction } from "i18next";
import { useState } from "react";
import { useTranslation } from "react-i18next";

import RelativeTime from "@/components/RelativeTime";
import { Button } from "@/components/primer/Button";
import { FilterChips } from "@/components/primer/FilterChips";
import { Notice } from "@/components/primer/Notice";
import { Skeleton } from "@/components/primer/Skeleton";
import { StatusPill } from "@/components/primer/status-pill";
import { TableFrame } from "@/components/primer/TableFrame";
import "@/features/source-match/sourceMatchLocale";
import { problemMessage } from "@/lib/problemMessage";

import {
  askForPreview,
  isRefusal,
  ITEM_STATES,
  seenEtag,
  useRefreshReview,
  useReview,
  type ItemState,
  type ReviewItem,
  type ReviewPage,
} from "./api";
import { BundleDrawer } from "./BundleDrawer";
import { DecisionInForce } from "./DecisionInForce";
import { ItemDrawer } from "./ItemDrawer";
import {
  BUNDLE_TONE,
  isOff,
  ITEM_TONE,
  outcomeText,
  reviewErrorMessage,
} from "./reviewText";

export interface ReviewSectionProps {
  projectId: string;
  /** The scan on screen. */
  scanId: string | null;
  /** The reader chose that scan, so another one does not stand in for it. */
  pinned: boolean;
}

export function ReviewSection({ projectId, scanId, pinned }: ReviewSectionProps) {
  const { t } = useTranslation("source_match");
  const refresh = useRefreshReview(projectId);
  const [state, setState] = useState<ItemState | "all">("all");
  // The match as the reader saw it, with the version that is of.
  const [openItem, setOpenItem] = useState<{ item: ReviewItem; etag: string } | null>(null);
  const [openBundle, setOpenBundle] = useState<string | null>(null);
  const [asking, setAsking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const query = useReview(projectId, scanId, state === "all" ? null : state, !pinned);

  if (query.isError && !query.data) {
    if (isRefusal(query.error, 403, 404)) return null;
    if (isOff(query.error)) {
      return (
        <p className="text-sm text-muted-foreground" data-testid="source-match-review-off">
          {t("review.off")}
        </p>
      );
    }
    if (isRefusal(query.error, 409)) {
      return (
        <p className="text-sm text-muted-foreground" data-testid="source-match-review-gone">
          {t("review.files_gone")}
        </p>
      );
    }
    return (
      <Notice tone="error" data-testid="source-match-review-error">
        {problemMessage(query.error, t, { action: "review.load_failed" })}
      </Notice>
    );
  }

  const pages = query.data?.pages ?? [];
  const review = pages[0];
  if (!review) {
    // The first list; a change of the filter keeps the chips below.
    return (
      <div aria-busy="true" data-testid="source-match-review-loading">
        <Skeleton className="h-24 w-full" />
      </div>
    );
  }
  const items = pages.flatMap((page) => page.items);
  const etag = seenEtag(pages);
  const decided = review.counts.decided ?? 0;
  // All of them taken back is a change too, once some were confirmed.
  const nothing = decided === 0 && review.bundles.length === 0;
  const total = Object.values(review.counts).reduce((sum, count) => sum + count, 0);

  async function preview() {
    setAsking(true);
    setError(null);
    try {
      setOpenBundle((await askForPreview(projectId, review.review_id, etag)).id);
    } catch (err) {
      setError(reviewErrorMessage(err, t));
    } finally {
      setAsking(false);
      refresh();
    }
  }

  return (
    <section
      className="space-y-3"
      data-testid="source-match-review"
      data-scan={review.scan_id}
      aria-labelledby="source-match-review-title"
    >
      <div>
        <h3 id="source-match-review-title" className="text-sm font-semibold">
          {t("review.title")}
        </h3>
        <p className="text-xs text-muted-foreground">{t("review.description")}</p>
        <p className="break-words text-xs text-muted-foreground" data-testid="source-match-review-of">
          {ofScan(review, t)}
        </p>
      </div>
      {review.outcome && review.outcome !== "none" ? (
        <Notice
          tone={review.outcome === "applied" ? "info" : "warning"}
          data-testid="source-match-outcome"
          data-outcome={review.outcome}
        >
          {t(`review.outcome.${review.outcome}`)}
          {review.outcome_reason
            ? ` ${outcomeText(review.outcome_reason, t)}`
            : null}
        </Notice>
      ) : null}
      {review.problem ? (
        <Notice tone="warning" data-testid="source-match-problem">
          {t(`review.problem.${review.problem}`)}
        </Notice>
      ) : (
        <>
          {!review.is_latest ? (
            <Notice data-testid="source-match-not-latest">{t("review.not_latest")}</Notice>
          ) : review.origin === "upload" ? (
            <Notice data-testid="source-match-upload">{t("review.upload")}</Notice>
          ) : null}
          <FilterChips
            label={t("review.filter")}
            value={state}
            onChange={setState}
            options={[
              { value: "all" as const, label: t("review.all"), count: total },
              ...ITEM_STATES.map((value) => ({
                value,
                label: t(`review.state.${value}`),
                count: review.counts[value] ?? 0,
              })),
            ]}
            data-testid="source-match-filter"
          />
          {items.length === 0 ? (
            <p className="text-sm text-muted-foreground" data-testid="source-match-review-empty">
              {t(state === "all" ? "review.empty_all" : "review.empty")}
            </p>
          ) : (
            <TableFrame scrollLabel={t("review.title")} maxHeight="60vh">
              <table className="w-full text-sm">
                <thead className="border-b text-left text-xs text-muted-foreground">
                  <tr>
                    {(["match", "state", "files", "licenses", "decision"] as const).map(
                      (column) => (
                        <th key={column} scope="col" className="px-3 py-2 font-semibold">
                          {t(`review.column.${column}`)}
                        </th>
                      ),
                    )}
                  </tr>
                </thead>
                <tbody>
                  {items.map((row) => (
                    <tr
                      key={row.id}
                      className="border-b last:border-b-0"
                      style={{ height: "var(--table-row)" }}
                      data-testid="source-match-row"
                      data-state={row.state}
                      data-proposed={row.proposed}
                    >
                      <td className="px-3 py-2">
                        <button
                          type="button"
                          className="break-all text-left font-mono text-xs text-brand hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                          onClick={() => setOpenItem({ item: row, etag })}
                          data-testid="source-match-open-item"
                        >
                          {row.name}
                        </button>
                      </td>
                      <td className="px-3 py-2">
                        <span className="inline-flex flex-wrap items-center gap-1">
                          <StatusPill tone={ITEM_TONE[row.state]}>
                            {t(`review.state.${row.state}`)}
                          </StatusPill>
                          {row.proposed && row.state !== "decided" ? (
                            <StatusPill tone="progress" data-testid="source-match-row-proposed">
                              {t("review.proposed")}
                            </StatusPill>
                          ) : null}
                        </span>
                      </td>
                      <td className="px-3 py-2 tabular-nums">{row.file_count}</td>
                      <td className="px-3 py-2">{row.licenses.join(", ")}</td>
                      <td className="px-3 py-2" data-testid="source-match-row-decision">
                        <DecisionInForce item={row} origin={review.origin} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableFrame>
          )}
          {query.hasNextPage ? (
            <Button
              size="sm"
              variant="outline"
              disabled={query.isFetchingNextPage}
              onClick={() => void query.fetchNextPage()}
              data-testid="source-match-more"
            >
              {t("review.more")}
            </Button>
          ) : null}
          {error ? (
            <Notice tone="error" data-testid="source-match-preview-error">
              {error}
            </Notice>
          ) : null}
          {review.is_latest ? (
            <div
              className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-sm"
              data-testid="source-match-bar"
              data-decided={decided}
            >
              <span>
                {t("review.bar.decided", { count: decided })}
                <span id="source-match-bar-help" className="block text-xs text-muted-foreground">
                  {t(nothing ? "review.bar.nothing" : "review.bar.help")}
                </span>
              </span>
              <Button
                size="sm"
                disabled={asking || nothing}
                aria-describedby="source-match-bar-help"
                onClick={() => void preview()}
                data-testid="source-match-preview"
              >
                {t("review.bar.preview")}
              </Button>
            </div>
          ) : null}
        </>
      )}
      {review.bundles.length > 0 ? (
        <div className="space-y-1" data-testid="source-match-bundles">
          <h4 className="text-xs font-semibold">{t("review.bundles.title")}</h4>
          <ul className="space-y-1 text-sm">
            {review.bundles.map((bundle) => (
              <li
                key={bundle.id}
                className="flex items-center gap-2"
                data-testid="source-match-bundle-row"
                data-state={bundle.state}
              >
                <StatusPill tone={BUNDLE_TONE[bundle.state]}>
                  {t(`review.bundles.state.${bundle.state}`)}
                </StatusPill>
                <span className="text-xs text-muted-foreground">
                  <RelativeTime value={bundle.requested_at} />
                </span>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => setOpenBundle(bundle.id)}
                  aria-label={`${t("review.bundles.open")}: ${t(`review.bundles.state.${bundle.state}`)}`}
                  data-testid="source-match-open-bundle"
                >
                  {t("review.bundles.open")}
                </Button>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      {openItem ? (
        <ItemDrawer
          key={openItem.item.id}
          projectId={projectId}
          review={review}
          opened={openItem}
          onClose={() => setOpenItem(null)}
        />
      ) : null}
      {openBundle ? (
        <BundleDrawer
          projectId={projectId}
          bundleId={openBundle}
          onClose={() => {
            setOpenBundle(null);
            refresh();
          }}
        />
      ) : null}
    </section>
  );
}

function ofScan(review: ReviewPage, t: TFunction): string {
  const scan = review.scan_id?.slice(0, 8) ?? "-";
  if (review.origin === "upload") return t("review.of_upload", { scan });
  const branch = review.ref ?? t("identification.default_branch");
  return t(review.origin === "other_ref" ? "review.of_ref" : "review.of_scan", { branch, scan });
}
