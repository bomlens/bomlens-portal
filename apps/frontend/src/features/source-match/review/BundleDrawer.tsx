// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/** One preview: what the decisions change, and the confirmation. */
import { useId, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { Button } from "@/components/primer/Button";
import { Checkbox } from "@/components/primer/Checkbox";
import { Label } from "@/components/primer/Label";
import { Notice } from "@/components/primer/Notice";
import { PrimerDialog } from "@/components/primer/PrimerDialog";
import { Skeleton } from "@/components/primer/Skeleton";
import { StatusPill } from "@/components/primer/status-pill";
import { Textarea } from "@/components/primer/Textarea";
import { useToast } from "@/components/primer/toast";
import "@/features/source-match/sourceMatchLocale";
import { formatAbsoluteTime } from "@/lib/absoluteTime";
import { problemMessage } from "@/lib/problemMessage";

import {
  confirmBundle,
  isRunning,
  useBundle,
  useRefreshReview,
  type Bundle,
  type BundleState,
} from "./api";
import { BundleFindings, BundleNotes } from "./BundleFindings";
import { BUNDLE_TONE, refusalOf, reviewErrorMessage } from "./reviewText";

/** Over without having been used, or used no more. */
const ENDED: readonly BundleState[] = ["superseded", "rejected", "cancelled", "expired"];

export function BundleDrawer({
  projectId,
  bundleId,
  onClose,
}: {
  projectId: string;
  bundleId: string;
  onClose: () => void;
}) {
  const { t } = useTranslation("source_match");
  const query = useBundle(projectId, bundleId);
  const bundle = query.data;
  const refresh = useRefreshReview(projectId);
  // This one last: a read under way is dropped for it, and its answer is waited for.
  async function readAgain() {
    refresh();
    return (await query.refetch()).isSuccess;
  }
  return (
    <PrimerDialog
      open
      onOpenChange={(open) => !open && onClose()}
      title={t("review.bundle.title")}
      position="right"
      width="large"
      testId="source-match-bundle"
      headerExtra={
        bundle ? (
          <StatusPill
            tone={BUNDLE_TONE[bundle.state]}
            data-testid="source-match-bundle-state"
            data-state={bundle.state}
          >
            {t(`review.bundles.state.${bundle.state}`)}
          </StatusPill>
        ) : null
      }
    >
      {bundle ? (
        <Detail projectId={projectId} bundle={bundle} readAgain={readAgain} />
      ) : query.isError ? (
        <Notice tone="error" data-testid="source-match-bundle-error">
          {problemMessage(query.error, t, { action: "review.bundle.load_failed" })}
        </Notice>
      ) : (
        <div className="space-y-3" aria-busy="true">
          <Skeleton className="h-5 w-1/2" />
          <Skeleton className="h-24 w-full" />
        </div>
      )}
    </PrimerDialog>
  );
}

function Detail({
  projectId,
  bundle,
  readAgain,
}: {
  projectId: string;
  bundle: Bundle;
  /** False when what is shown is still what was read before. */
  readAgain: () => Promise<boolean>;
}) {
  const { t } = useTranslation("source_match");
  // Kept here and not in the form, which goes when the preview turns out closed.
  const [error, setError] = useState<string | null>(null);
  return (
    <div className="space-y-4">
      {ENDED.includes(bundle.state) ? (
        <Notice data-testid="source-match-bundle-ended">
          {t(`review.bundle.${bundle.state}`)}
        </Notice>
      ) : null}
      {error ? (
        <Notice tone="error" data-testid="source-match-confirm-error">
          {error}
        </Notice>
      ) : null}
      {isRunning(bundle.state) ? (
        <Notice data-testid="source-match-bundle-running">{t("review.bundle.running")}</Notice>
      ) : bundle.state === "failed" ? (
        <Notice
          tone="error"
          data-testid="source-match-bundle-failed"
          data-reason={bundle.failure_reason}
        >
          {t(`review.failure.${bundle.failure_reason ?? "internal_error"}`, {
            defaultValue: t("review.failure.internal_error"),
          })}
        </Notice>
      ) : bundle.details_deleted ? (
        <p className="text-sm" data-testid="source-match-bundle-deleted">
          {t("review.bundle.deleted")}
        </p>
      ) : (
        <>
          {bundle.state === "effective" ? (
            <Notice tone="success">{t("review.bundle.effective")}</Notice>
          ) : bundle.state === "pending_approval" ? (
            <Notice tone="warning" data-testid="source-match-bundle-pending">
              {t("review.bundle.pending")}{" "}
              <Link
                to={`/approvals?tab=changes&change=${bundle.change_request_id ?? ""}`}
                className="text-brand hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                {t("review.bundle.pending_link")}
              </Link>
            </Notice>
          ) : null}
          <BundleNotes bundle={bundle} />
          <BundleFindings bundle={bundle} />
          {bundle.state === "ready" ? (
            <ConfirmForm
              projectId={projectId}
              bundle={bundle}
              readAgain={readAgain}
              onError={setError}
            />
          ) : null}
        </>
      )}
    </div>
  );
}

function ConfirmForm({
  projectId,
  bundle,
  readAgain,
  onError,
}: {
  projectId: string;
  bundle: Bundle;
  readAgain: () => Promise<boolean>;
  onError: (message: string | null) => void;
}) {
  const { t, i18n } = useTranslation("source_match");
  const { toast } = useToast();
  const reasonId = useId();
  const replaceId = useId();
  const [reason, setReason] = useState("");
  const [open, setOpen] = useState(false);
  const [replace, setReplace] = useState(false);
  const [pending, setPending] = useState(false);
  // What an answer did to the preview is not known until it was read again.
  const [unread, setUnread] = useState(false);
  const asks = bundle.needs_approval === true;

  async function read() {
    setPending(true);
    setUnread(!(await readAgain()));
    setPending(false);
  }

  async function confirm() {
    setPending(true);
    onError(null);
    try {
      const done = await confirmBundle(projectId, bundle.id, {
        replace,
        ...(reason.trim() ? { justification: reason.trim() } : {}),
      });
      toast(t(done.change_request_id ? "review.confirm.asked" : "review.confirm.confirmed"), {
        tone: "success",
        key: "source-match-confirm",
      });
    } catch (err) {
      onError(reviewErrorMessage(err, t));
      if (refusalOf(err) === "request_open") setOpen(true);
    }
    await read();
  }

  return (
    <form
      className="space-y-3 border-t pt-4"
      data-testid="source-match-confirm-form"
      data-needs-approval={asks}
      onSubmit={(event) => {
        event.preventDefault();
        if (!pending && !unread) void confirm();
      }}
    >
      <p className="text-sm" data-testid="source-match-needs-approval">
        {t(asks ? "review.confirm.needs_approval" : "review.confirm.alone")}
      </p>
      {bundle.expires_at ? (
        <p className="text-xs text-muted-foreground" data-testid="source-match-confirm-deadline">
          {t("review.confirm.deadline", {
            date: formatAbsoluteTime(bundle.expires_at, i18n.resolvedLanguage),
          })}
        </p>
      ) : null}
      <div className="space-y-1">
        <Label htmlFor={reasonId}>
          {t(asks ? "review.confirm.reason_for_approval" : "review.confirm.reason")}
        </Label>
        <Textarea
          id={reasonId}
          rows={2}
          block
          value={reason}
          maxLength={2000}
          onChange={(event) => setReason(event.target.value)}
          data-testid="source-match-confirm-reason"
        />
      </div>
      {open ? (
        <div className="flex items-start gap-2 text-sm">
          <Checkbox
            id={replaceId}
            checked={replace}
            onChange={(event) => setReplace(event.target.checked)}
            data-testid="source-match-replace"
          />
          <div>
            <Label htmlFor={replaceId} className="font-normal">
              {t("review.confirm.replace")}
            </Label>
            <p className="text-xs text-muted-foreground">{t("review.confirm.replace_who")}</p>
          </div>
        </div>
      ) : null}
      {unread ? (
        <Notice tone="error" data-testid="source-match-confirm-unread">
          {t("review.confirm.unread")}
          <span className="mt-2 block">
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={pending}
              onClick={() => void read()}
              data-testid="source-match-confirm-read-again"
            >
              {t("review.read_again")}
            </Button>
          </span>
        </Notice>
      ) : null}
      <Button type="submit" disabled={pending || unread} data-testid="source-match-confirm">
        {t(asks ? "review.confirm.ask" : "review.confirm.submit")}
      </Button>
    </form>
  );
}
