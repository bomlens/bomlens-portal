// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The notification delivery history. Mirrors `schemas/admin_notifications.py`;
 * the vocabularies are pinned by `tests/contracts/notification-delivery.json`.
 */
import { useInfiniteQuery } from "@tanstack/react-query";

import { api } from "@/lib/api";

export const CHANNELS = ["email", "slack", "teams", "ticket"] as const;
export type Channel = (typeof CHANNELS)[number];

export const DELIVERY_STATUSES = [
  "permanent",
  "temporary",
  "sent",
  "not_configured",
  "no_record",
] as const;
export type DeliveryStatus = (typeof DELIVERY_STATUSES)[number];

export const DELIVERY_CODES = [
  "connect_failed",
  "connection_lost",
  "timeout",
  "tls_failed",
  "auth_rejected",
  "sender_rejected",
  "recipient_rejected",
  "recipient_deferred",
  "smtp_4xx",
  "smtp_5xx",
  "http_4xx",
  "http_5xx",
  "rate_limited",
  "invalid_response",
  "invalid_config",
  "invalid_message",
  "not_configured",
  "no_recipients",
  "no_builder",
  "not_tried",
  "unexpected",
] as const;

export const DELIVERY_KINDS = [
  "account_security",
  "approval_pending",
  "approval_state_changed",
  "change_request_decided",
  "commit_status_forged",
  "cve_detected",
  "exception_decided",
  "exception_requested",
  "license_violation",
  "malicious_detected",
  "new_critical_cve",
  "operator_alert",
  "password_reset",
  "policy_gate_failed",
  "queue_backlog_alert",
  "scan_completed",
  "scan_failed",
  "security_check",
  "user_deactivated",
  "vuln_sla_breach",
  "webhook_capacity_retry_exhausted",
] as const;

export interface ChannelDelivery {
  channel: Channel;
  state: DeliveryStatus;
  sent: number;
  already_sent: number;
  not_configured: number;
  temporary: number;
  permanent: number;
  codes: string[];
  /** Reply numbers, by the failure code they came with. */
  statuses: Record<string, number[]>;
}

export interface Delivery {
  id: string;
  source: "notification" | "ticket";
  kind: string | null;
  status: DeliveryStatus;
  run_outcome:
    | "running"
    | "succeeded"
    | "failed"
    | "skipped"
    | "retrying"
    | "interrupted";
  attempt: number;
  started_at: string;
  channels: ChannelDelivery[];
}

export interface DeliveryPage {
  items: Delivery[];
  has_more: boolean;
  next_cursor: string | null;
}

export interface DeliveryFilters {
  status: "failed" | DeliveryStatus | null;
  channel: Channel | null;
  kind: string | null;
  /** `YYYY-MM-DD` in UTC, or "" for open. */
  from: string;
  to: string;
}

export const DELIVERIES_PAGE_SIZE = 50;

export function useDeliveries(filters: DeliveryFilters, enabled = true) {
  return useInfiniteQuery({
    queryKey: ["admin", "notifications", "deliveries", filters],
    enabled,
    initialPageParam: null as string | null,
    queryFn: async ({ pageParam }) =>
      (
        await api.get<DeliveryPage>("/v1/admin/notifications/deliveries", {
          params: {
            ...(filters.status ? { status: filters.status } : {}),
            limit: DELIVERIES_PAGE_SIZE,
            ...(filters.channel ? { channel: filters.channel } : {}),
            ...(filters.kind ? { kind: filters.kind } : {}),
            ...(filters.from ? { from: `${filters.from}T00:00:00Z` } : {}),
            ...(filters.to ? { to: `${filters.to}T23:59:59.999999Z` } : {}),
            ...(pageParam ? { cursor: pageParam } : {}),
          },
        })
      ).data,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    // No timer: a rare filter is costly to read. Asked again on return.
    refetchOnMount: "always",
    refetchOnWindowFocus: "always",
  });
}
