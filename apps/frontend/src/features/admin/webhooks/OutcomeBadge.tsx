// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useTranslation } from "react-i18next";

import { Badge } from "@/components/primer/badge";
import type { WebhookDeliveryItem } from "@/features/admin/webhooks/api/adminWebhooksApi";
import {
  OUTCOME_TONE,
  isKnownOutcome,
  outcomeKey,
} from "@/features/admin/webhooks/outcomeText";

/** The outcome in words; the tone only repeats what the words say. */
export function OutcomeBadge({ item }: { item: WebhookDeliveryItem }) {
  const { t } = useTranslation("admin");
  const key = outcomeKey(item);
  return (
    <Badge
      tone={
        item.outcome !== null && isKnownOutcome(item.outcome)
          ? OUTCOME_TONE[item.outcome]
          : "neutral"
      }
      data-testid="admin-webhooks-outcome-badge"
    >
      {key === null ? item.outcome : t(`admin.webhooks.label.${key}`)}
    </Badge>
  );
}
