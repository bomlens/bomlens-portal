// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The decision that holds for a match: one saved on this scan, else the
 * confirmed one the next scan takes, with where that is from and whether this
 * scan has it. One saved on an earlier scan and not confirmed holds nowhere.
 */
import { useTranslation } from "react-i18next";

import "@/features/source-match/sourceMatchLocale";

import type { Decided, ReviewItem, ReviewPage } from "./api";
import { decisionText } from "./reviewText";

export function DecisionInForce({
  item,
  origin,
  reasons = false,
}: {
  item: ReviewItem;
  origin: ReviewPage["origin"];
  /** The drawer shows why, too. */
  reasons?: boolean;
}) {
  const { t } = useTranslation("source_match");
  const saved = item.decision?.on_this_scan ? item.decision : null;
  const shown: Decided | null = saved ?? item.confirmed;
  if (!shown) return null;
  const confirmed = saved ? null : item.confirmed;
  const where = confirmed
    ? [
        confirmed.from_default_branch
          ? t("review.in_force.default", { branch: confirmed.branch })
          : t(origin === "upload" ? "review.in_force.upload" : "review.in_force.branch"),
        ...(confirmed.used ? [] : [t("review.in_force.unused")]),
      ]
    : [];
  return (
    <>
      {decisionText(shown, t)}
      {reasons && shown.reason ? (
        <span className="block whitespace-pre-line text-xs text-muted-foreground">
          {shown.reason}
        </span>
      ) : null}
      {where.map((line) => (
        <span
          key={line}
          className="block text-xs text-muted-foreground"
          data-testid="source-match-decision-from"
        >
          {line}
        </span>
      ))}
    </>
  );
}
