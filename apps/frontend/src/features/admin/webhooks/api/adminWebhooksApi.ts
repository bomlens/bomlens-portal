// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * `GET /v1/admin/webhook-deliveries`: what GitHub and GitLab sent and how each
 * delivery ended. Mirrors `apps/backend/schemas/webhook_delivery_admin.py`.
 */
import { api } from "@/lib/api";

export const WEBHOOK_PROVIDERS = ["github", "gitlab"] as const;

/**
 * The outcomes the backend writes. `tests/unit/features/admin/webhooks` holds
 * this equal to `tests/contracts/webhook-outcomes.json`, which the backend
 * tests read too, and checks that each has its sentences in both languages.
 */
export const WEBHOOK_OUTCOMES = [
  "enqueued",
  "ignored",
  "skipped_active_scan",
  "skipped_team_at_capacity",
  "skipped_disk_full",
  "capacity_retry_exhausted",
  "skipped_project_archived",
] as const;

/** Filter value for a delivery with no recorded outcome. */
export const NO_OUTCOME = "none";

export type WebhookDeliveryKind = "scan" | "commit_status";

export interface WebhookDeliveryItem {
  id: string;
  provider: (typeof WEBHOOK_PROVIDERS)[number];
  delivery_id: string;
  event_type: string;
  received_at: string;
  outcome: string | null;
  kind: WebhookDeliveryKind;
  project_id: string | null;
  project_name: string | null;
  enqueued_scan_id: string | null;
  redelivery_reprocesses: boolean;
  /** The project no longer accepts it, so a redelivery is answered 401. */
  redelivery_refused: boolean;
}

export interface WebhookDeliveryPage {
  items: WebhookDeliveryItem[];
  total: number;
  page: number;
  page_size: number;
  has_more: boolean;
}

/** Filter values as the URL holds them; the server refuses unknown ones. */
export interface WebhookDeliveryParams {
  provider?: string | null;
  outcome?: string | null;
  project_id?: string | null;
  event_type?: string | null;
  delivery_id?: string | null;
  from?: string | null;
  to?: string | null;
  page?: number;
  page_size?: number;
}

/**
 * A `datetime-local` value with the browser's offset for that instant, so the
 * server's range is the local time the screen shows. Anything else is sent as
 * written for the server to judge.
 */
export function withLocalOffset(value: string): string {
  const match = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2})?$/.exec(value);
  const date = new Date(value);
  if (!match || Number.isNaN(date.getTime())) return value;
  const minutes = -date.getTimezoneOffset();
  const two = (n: number) => String(n).padStart(2, "0");
  const size = Math.abs(minutes);
  const offset = `${minutes < 0 ? "-" : "+"}${two(Math.floor(size / 60))}:${two(size % 60)}`;
  return `${value}${match[1] ? "" : ":00"}${offset}`;
}

export async function listWebhookDeliveries(
  params: WebhookDeliveryParams = {},
): Promise<WebhookDeliveryPage> {
  const set = Object.fromEntries(
    Object.entries(params)
      .filter(([, v]) => v !== null && v !== "")
      .map(([k, v]) => [
        k,
        (k === "from" || k === "to") && typeof v === "string"
          ? withLocalOffset(v)
          : v,
      ]),
  );
  const { data } = await api.get<WebhookDeliveryPage>(
    "/v1/admin/webhook-deliveries",
    { params: set },
  );
  return data;
}
