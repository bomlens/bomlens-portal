// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import {
  AlertIcon,
  ChevronDownIcon,
  DashIcon,
  FlameIcon,
  type Icon,
} from "@primer/octicons-react";
import { useTranslation } from "react-i18next";

import { StatusPill, type StatusPillTone } from "@/components/primer/status-pill";

import type { PriorityTier } from "./vocabulary";

const TIER_TONE: Record<PriorityTier, StatusPillTone> = {
  urgent: "danger",
  high: "warning",
  medium: "progress",
  low: "neutral",
};

/** Each tier has its own shape, so the four read apart without colour. */
const TIER_ICON: Record<PriorityTier, Icon> = {
  urgent: FlameIcon,
  high: AlertIcon,
  medium: DashIcon,
  low: ChevronDownIcon,
};

export function TierLabel({ tier }: { tier: PriorityTier }) {
  const { t } = useTranslation("services");
  return (
    <StatusPill tone={TIER_TONE[tier]} icon={TIER_ICON[tier]} data-tier={tier}>
      {t(`tier.${tier}`)}
    </StatusPill>
  );
}
