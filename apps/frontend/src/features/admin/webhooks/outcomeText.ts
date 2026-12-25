// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/** Which strings and which badge tone describe one delivery. */
import {
  WEBHOOK_OUTCOMES,
  type WebhookDeliveryItem,
} from "@/features/admin/webhooks/api/adminWebhooksApi";

export type OutcomeTone = "success" | "warning" | "danger" | "neutral";

export const OUTCOME_TONE: Record<
  (typeof WEBHOOK_OUTCOMES)[number],
  OutcomeTone
> = {
  enqueued: "success",
  ignored: "neutral",
  skipped_active_scan: "neutral",
  skipped_team_at_capacity: "warning",
  skipped_disk_full: "warning",
  capacity_retry_exhausted: "danger",
  skipped_project_archived: "neutral",
};

export function isKnownOutcome(
  value: string,
): value is (typeof WEBHOOK_OUTCOMES)[number] {
  return (WEBHOOK_OUTCOMES as readonly string[]).includes(value);
}

/**
 * The suffix under `admin.webhooks.{label,meaning,action}.` for a row, or
 * `null` for an outcome this build does not know (shown as sent).
 *
 * `enqueued` means different things: a scan (which may have been deleted since)
 * or a commit status to post.
 */
export function outcomeKey(
  item: Pick<WebhookDeliveryItem, "outcome" | "kind" | "enqueued_scan_id">,
): string | null {
  const { outcome, kind } = item;
  if (outcome === null) return "none";
  if (!isKnownOutcome(outcome)) return null;
  if (kind === "commit_status") {
    if (outcome === "enqueued") return "status_enqueued";
    if (outcome === "ignored") return "status_ignored";
  }
  if (outcome === "enqueued" && item.enqueued_scan_id === null)
    return "enqueued_scan_deleted";
  return outcome;
}
