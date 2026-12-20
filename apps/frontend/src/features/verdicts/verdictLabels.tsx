// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import {
  CheckCircleIcon,
  ClockIcon,
  XCircleIcon,
  type Icon,
} from "@primer/octicons-react";
import { useTranslation } from "react-i18next";

import { StatusPill, type StatusPillTone } from "@/components/primer/status-pill";

import type { VerdictOverall } from "./verdictsApi";

const TONE: Record<VerdictOverall, StatusPillTone> = {
  pass: "success",
  fail: "danger",
  pending: "progress",
};
const ICON: Record<VerdictOverall, Icon> = {
  pass: CheckCircleIcon,
  fail: XCircleIcon,
  pending: ClockIcon,
};

export function OverallLabel({ value }: { value: VerdictOverall }) {
  const { t } = useTranslation("devsecops");
  return (
    <StatusPill tone={TONE[value]} icon={ICON[value]} data-overall={value}>
      {t(`verdicts.overall.${value}`)}
    </StatusPill>
  );
}

export function shortSha(sha: string): string {
  return sha.slice(0, 12);
}
