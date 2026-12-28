// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import type {
  ChannelDelivery,
  Delivery,
  DeliveryPage,
} from "@/features/admin/notifications/api";

export function channel(over: Partial<ChannelDelivery> = {}): ChannelDelivery {
  return {
    channel: "slack",
    state: "sent",
    sent: 1,
    already_sent: 0,
    not_configured: 0,
    temporary: 0,
    permanent: 0,
    codes: [],
    statuses: {},
    ...over,
  };
}

export function delivery(over: Partial<Delivery> = {}): Delivery {
  return {
    id: "one",
    source: "notification",
    kind: "scan_completed",
    status: "sent",
    run_outcome: "succeeded",
    attempt: 1,
    started_at: "2026-12-26T01:00:00Z",
    channels: [channel()],
    ...over,
  };
}

export function page(items: Delivery[], next: string | null = null): DeliveryPage {
  return { items, has_more: next !== null, next_cursor: next };
}
