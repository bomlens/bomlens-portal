// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import {
  ChecklistIcon,
  ClockIcon,
  ShieldIcon,
  ShieldXIcon,
} from "@primer/octicons-react";
import { useTranslation } from "react-i18next";

import { Skeleton } from "@/components/primer/Skeleton";
import { SummaryBox } from "@/components/primer/SummaryBox";
import { SummaryCountRow } from "@/components/primer/SummaryCountRow";
import { GATE_BLOCKERS, useActionQueue } from "@/features/dashboard/api/actionQueue";
import { formatNumber, resolveLocale } from "@/lib/format";

/**
 * The action queue: what is waiting on a person, above everything else.
 *
 * A scan report tells you what a scan found; this tells you what nobody has
 * dealt with yet: approvals sitting unreviewed, known-exploited
 * vulnerabilities near or past their remediation deadline, builds the gate is
 * blocking, projects that have quietly stopped being scanned.
 *
 * One summary box of count rows (design-system principles 1 and 2). Each
 * count is the server's exact count of the rows its link opens, not the
 * length of the ten-row preview the endpoint also returns, so the number a
 * reader selects is the number of rows they land on. A zero is dimmed and
 * opens nothing.
 */
export function ActionQueuePanel() {
  const { t, i18n } = useTranslation("dashboard");
  const query = useActionQueue();
  const title = t("action_queue.heading");

  if (query.isPending) {
    return (
      <SummaryBox
        title={title}
        source={t("action_queue.box_source")}
        data-testid="action-queue-loading"
      >
        {[0, 1, 2, 3].map((i) => (
          <li key={i} className="px-4 py-2">
            <Skeleton className="h-9" />
          </li>
        ))}
      </SummaryBox>
    );
  }

  // A queue that cannot load is not the same as an empty queue, and saying
  // "nothing to do" when the truth is "we do not know" is the worse of the
  // two mistakes this box can make.
  if (query.isError) {
    return (
      <SummaryBox
        title={title}
        layout="body"
        source={t("action_queue.box_source")}
        data-testid="action-queue-error"
      >
        <p className="text-muted-foreground">{t("action_queue.error")}</p>
      </SummaryBox>
    );
  }

  const queue = query.data;
  const kevTotal = queue.kev_sla.project_count;
  const blockers = GATE_BLOCKERS.flatMap((code) => {
    const projects = queue.gate_blocked_by?.[code] ?? 0;
    return projects > 0
      ? t(`action_queue.blocked_by.${code}`, {
          projects: formatNumber(projects, resolveLocale(i18n)),
        })
      : [];
  });
  const released = queue.gate_released_count ?? 0;
  const gateLine =
    blockers.length > 0
      ? t("action_queue.gate_blocked_split", { blockers: blockers.join(", ") })
      : t("action_queue.gate_blocked_source");
  const nothingWaiting =
    queue.pending_approvals === 0 &&
    kevTotal === 0 &&
    queue.gate_blocked_count === 0 &&
    queue.stale_project_count === 0;

  return (
    <SummaryBox
      title={title}
      subtitle={nothingWaiting ? t("action_queue.all_clear") : undefined}
      source={t("action_queue.box_source")}
      limit={t("common:summary.archived_left_out")}
      data-testid="action-queue"
    >
      <SummaryCountRow
        icon={ChecklistIcon}
        label={t("action_queue.approvals")}
        description={t("action_queue.approvals_source")}
        count={queue.pending_approvals}
        to="/approvals"
        data-testid="action-queue-approvals"
      />
      <SummaryCountRow
        icon={ShieldIcon}
        label={t("action_queue.kev")}
        description={
          kevTotal > 0
            ? t("action_queue.kev_split", {
                overdue: queue.kev_sla.overdue,
                dueSoon: queue.kev_sla.due_soon,
              })
            : t("action_queue.kev_source")
        }
        count={kevTotal}
        to="/projects?kev_due=1"
        data-testid="action-queue-kev"
      />
      <SummaryCountRow
        icon={ShieldXIcon}
        label={t("action_queue.gate_blocked")}
        description={
          released > 0
            ? `${gateLine}. ${t("action_queue.gate_released", {
                projects: formatNumber(released, resolveLocale(i18n)),
              })}`
            : gateLine
        }
        count={queue.gate_blocked_count}
        to="/projects?gate=blocked"
        data-testid="action-queue-gate"
      />
      <SummaryCountRow
        icon={ClockIcon}
        label={t("action_queue.stale")}
        description={t("action_queue.stale_hint")}
        count={queue.stale_project_count}
        to="/projects?stale=1"
        data-testid="action-queue-stale"
      />
    </SummaryBox>
  );
}
