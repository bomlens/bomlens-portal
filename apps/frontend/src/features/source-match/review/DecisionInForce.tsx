// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The decision that holds for a match: one saved on this scan, else the
 * confirmed one the next scan takes, with where that is from and whether this
 * scan has it. One saved on an earlier scan and not confirmed holds nowhere.
 */
import type { TFunction } from "i18next";
import { useTranslation } from "react-i18next";

import RelativeTime from "@/components/RelativeTime";
import "@/features/source-match/sourceMatchLocale";

import type { ReviewItem, ReviewPage } from "./api";
import { decisionText } from "./reviewText";

type Origin = ReviewPage["origin"];

function inForceOf(item: ReviewItem, origin: Origin, t: TFunction) {
  const saved = item.decision?.on_this_scan ? item.decision : null;
  const confirmed = saved ? null : item.confirmed;
  const decided = saved ?? confirmed;
  if (!decided) return null;
  let where: string | null = null;
  let unused: string | null = null;
  if (confirmed) {
    if (confirmed.from_default_branch) {
      where = t("review.in_force.default", { branch: confirmed.branch });
    } else if (origin === "branch" || origin === "upload") {
      where = t(`review.in_force.${origin}`);
    } else {
      where = t("review.in_force.ref");
    }
    if (!confirmed.used) {
      unused = confirmed.unused_because
        ? t(`review.in_force.unused_because.${confirmed.unused_because}`)
        : t("review.in_force.unused");
    }
  }
  return {
    text: decisionText(decided, t, item.candidates),
    reason: decided.reason,
    where,
    unused,
    savedAt: saved?.decided_at ?? null,
    confirmedAt: confirmed?.confirmed_at ?? null,
  };
}

const FROM = "block text-xs text-muted-foreground";

/** In the row of the list. */
export function DecisionInForce({ item, origin }: { item: ReviewItem; origin: Origin }) {
  const { t } = useTranslation("source_match");
  const shown = inForceOf(item, origin, t);
  if (!shown) {
    return (
      <>
        <span aria-hidden="true" className="text-muted-foreground">
          -
        </span>
        <span className="sr-only">{t("review.in_force.none")}</span>
      </>
    );
  }
  return (
    <>
      {shown.text}
      {[shown.where, shown.unused].map((line) =>
        line ? (
          <span key={line} className={FROM} data-testid="source-match-decision-from">
            {line}
          </span>
        ) : null,
      )}
    </>
  );
}

/** In the opened match, as pairs of its list of facts. */
export function DecisionFacts({
  item,
  origin,
  term,
}: {
  item: ReviewItem;
  origin: Origin;
  /** The class of a name in that list. */
  term: string;
}) {
  const { t } = useTranslation("source_match");
  const shown = inForceOf(item, origin, t);
  if (!shown) return null;
  return (
    <>
      <dt className={term}>{t("review.column.decision")}</dt>
      <dd className="break-words" data-testid="source-match-item-decision">
        {shown.text}
      </dd>
      {shown.reason ? (
        <>
          <dt className={term}>{t("review.drawer.reason")}</dt>
          <dd className="whitespace-pre-line break-words" data-testid="source-match-item-reason">
            {shown.reason}
          </dd>
        </>
      ) : null}
      {shown.where ? (
        <>
          <dt className={term}>{t("review.drawer.from")}</dt>
          <dd data-testid="source-match-item-from">
            <span className="block">{shown.where}</span>
            {shown.unused ? <span className={FROM}>{shown.unused}</span> : null}
          </dd>
        </>
      ) : null}
      {shown.savedAt ? (
        <>
          <dt className={term}>{t("review.drawer.saved_at")}</dt>
          <dd>
            <RelativeTime value={shown.savedAt} />
          </dd>
        </>
      ) : null}
      {shown.confirmedAt ? (
        <>
          <dt className={term}>{t("review.drawer.confirmed_at")}</dt>
          <dd>
            <RelativeTime value={shown.confirmedAt} />
          </dd>
        </>
      ) : null}
    </>
  );
}
