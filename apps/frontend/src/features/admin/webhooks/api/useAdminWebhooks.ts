// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useQuery, type UseQueryResult } from "@tanstack/react-query";

import {
  listWebhookDeliveries,
  type WebhookDeliveryPage,
  type WebhookDeliveryParams,
} from "@/features/admin/webhooks/api/adminWebhooksApi";

/** Polls so a delivery that just arrived shows up without a refresh. */
export function useAdminWebhooks(
  params: WebhookDeliveryParams,
): UseQueryResult<WebhookDeliveryPage, Error> {
  return useQuery({
    queryKey: ["admin", "webhook-deliveries", params],
    queryFn: () => listWebhookDeliveries(params),
    refetchInterval: 10_000,
  });
}
