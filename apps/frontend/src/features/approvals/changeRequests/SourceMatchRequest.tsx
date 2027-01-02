// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * What a request to use decisions about a source match lets go of and newly
 * holds against the project. The request names that itself; what has happened
 * since, the libraries and the decisions are read from the preview, which only a
 * developer of the group and above may read.
 */
import { useTranslation } from "react-i18next";

import { Notice } from "@/components/primer/Notice";
import { Skeleton } from "@/components/primer/Skeleton";
import { useBundle, type EffectEntry } from "@/features/source-match/review/api";
import {
  BundleFindings,
  BundleNotes,
  EffectLists,
} from "@/features/source-match/review/BundleFindings";
import { isOff } from "@/features/source-match/review/reviewText";
import "@/features/source-match/sourceMatchLocale";
import type { ChangeRequest } from "@/lib/changeRequestsApi";

const entries = (value: unknown) => (Array.isArray(value) ? (value as EffectEntry[]) : []);

export function SourceMatchRequest({ request }: { request: ChangeRequest }) {
  const { t } = useTranslation("source_match");
  const { payload } = request;
  const bundle = useBundle(request.target_id, String(payload.bundle_id));
  const read = bundle.data && !bundle.data.details_deleted ? bundle.data : null;
  const rechecks = Number(payload.recheck_count ?? 0);
  return (
    <div className="space-y-4" data-testid="change-request-source-match">
      <p className="break-words text-sm" data-testid="change-request-source-match-branch">
        {t("review.request.about", {
          branch: payload.ref ?? t("identification.default_branch"),
          count: Number(payload.decision_count ?? 0),
        })}
        {rechecks > 0 ? ` ${t("review.request.unused", { count: rechecks })}` : null}
      </p>
      {request.state === "pending" ? (
        <p className="text-xs text-muted-foreground" data-testid="change-request-source-match-after">
          {t("review.request.after")}
        </p>
      ) : null}
      {read ? (
        <>
          {request.state === "pending" ? <BundleNotes bundle={read} /> : null}
          <BundleFindings bundle={read} />
        </>
      ) : (
        <>
          <EffectLists
            allowed={entries(payload.allowed)}
            allowedCount={Number(payload.allowed_count ?? 0)}
            unchecked={entries(payload.unchecked)}
            uncheckedCount={Number(payload.unchecked_count ?? 0)}
            blocking={entries(payload.newly_blocking)}
            blockingCount={Number(payload.newly_blocking_count ?? 0)}
          />
          {bundle.isPending ? (
            <Skeleton className="h-16 w-full" />
          ) : bundle.isError ? (
            <Notice tone="warning" data-testid="change-request-source-match-unread">
              {t(isOff(bundle.error) ? "review.request.off" : "review.request.unread")}
            </Notice>
          ) : null}
        </>
      )}
    </div>
  );
}
