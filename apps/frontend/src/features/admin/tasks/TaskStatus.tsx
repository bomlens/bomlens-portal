// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * State and outcome pills. The word, the icon and the tone all differ, so
 * colour is never the only signal; no risk-severity colour is used.
 */
import {
  AlertIcon,
  CheckCircleIcon,
  ClockIcon,
  DashIcon,
  HourglassIcon,
  QuestionIcon,
  SkipIcon,
  StopIcon,
  SyncIcon,
  XCircleIcon,
  type Icon,
} from "@primer/octicons-react";
import { useTranslation } from "react-i18next";

import { StatusPill, type StatusPillTone } from "@/components/primer/status-pill";
import type { RunOutcome, TaskState } from "@/features/admin/tasks/api";

const STATES: Record<TaskState, [StatusPillTone, Icon]> = {
  late: ["danger", ClockIcon],
  missed: ["warning", SkipIcon],
  stalled: ["danger", HourglassIcon],
  failed: ["danger", XCircleIcon],
  interrupted: ["warning", StopIcon],
  skipped: ["neutral", SkipIcon],
  retrying: ["warning", SyncIcon],
  unknown: ["warning", QuestionIcon],
  never_ran: ["neutral", DashIcon],
  running: ["progress", SyncIcon],
  ok: ["success", CheckCircleIcon],
  off: ["neutral", DashIcon],
  unlisted: ["neutral", QuestionIcon],
};

const OUTCOMES: Record<RunOutcome, [StatusPillTone, Icon]> = {
  running: ["progress", SyncIcon],
  succeeded: ["success", CheckCircleIcon],
  failed: ["danger", XCircleIcon],
  skipped: ["neutral", SkipIcon],
  retrying: ["warning", SyncIcon],
  interrupted: ["warning", StopIcon],
};

export function TaskStatePill({
  state,
  needsAttention,
}: {
  state: TaskState;
  needsAttention: boolean;
}) {
  const { t } = useTranslation("admin");
  // A skip that means work did not happen, or a run behind an interrupted one.
  const [tone, icon] =
    needsAttention && (state === "skipped" || state === "running")
      ? (["warning", AlertIcon] as const)
      : (STATES[state] ?? STATES.unknown);
  return (
    <StatusPill tone={tone} icon={icon} data-testid="admin-task-state" data-state={state}>
      {needsAttention && (state === "skipped" || state === "running")
        ? t(`admin.tasks.state_attention.${state}`)
        : t(`admin.tasks.state.${state}`, { defaultValue: state })}
    </StatusPill>
  );
}

export function RunOutcomePill({
  outcome,
  needsAttention = false,
}: {
  outcome: RunOutcome;
  needsAttention?: boolean;
}) {
  const { t } = useTranslation("admin");
  const [tone, icon] =
    needsAttention && outcome === "skipped"
      ? (["warning", AlertIcon] as const)
      : (OUTCOMES[outcome] ?? OUTCOMES.interrupted);
  return (
    <StatusPill tone={tone} icon={icon} data-testid="admin-task-outcome" data-outcome={outcome}>
      {t(`admin.tasks.outcome.${outcome}`, { defaultValue: outcome })}
    </StatusPill>
  );
}
