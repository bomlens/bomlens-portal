// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { AlertFillIcon, CheckIcon, ClockIcon, PersonIcon } from "@primer/octicons-react";
import { useTranslation } from "react-i18next";

import type { SlaStatus } from "@/features/projects/api/vulnerabilitiesApi";
import { cn } from "@/lib/utils";

/**
 * SlaBadge — remediation-SLA state of a vulnerability finding (X1 SLA/aging).
 *
 * A small icon and the state word, with no fill and no outline, so a column
 * of SLA states does not paint the table (design-system principle 7). The
 * colour is on the icon only, as SeverityLabel colours only its shape.
 * Rendered ONLY when the finding carries an SLA: `status === null` (info /
 * unknown severity) renders nothing; on the dense 40px list the caller shows
 * its own em-dash placeholder for that case.
 *
 * ⚠️ The state is the SERVER-computed `sla_status` verbatim — this component
 * never recomputes it from `sla_due_date` (unlike KevBadge's client-side
 * {@link dueDateStatus} classification). Recomputing locally could disagree
 * with the backend's `?sla=` filter (clock skew, operator-tuned SLA windows)
 * and show an "ok" badge on a row the "overdue" filter just returned.
 *
 * Treatment per state:
 *
 *   - "overdue"  - the danger alert icon and the word in body text at
 *                  semibold: a breached deadline is a real alarm and stays
 *                  the one state that stands out.
 *   - "imminent" - a clock icon in the warning colour, the word muted.
 *   - "ok"       - a check icon and the word, both muted.
 *
 * `showDueDate` renders the due DATE inline (drawer / detail surfaces);
 * list rows keep the cell narrow and carry the date on the tooltip only.
 * The `data-sla-status` anchor backs unit / e2e assertions.
 */

export interface SlaBadgeProps {
  /**
   * The finding's server-computed `sla_status`. `null` / `undefined`
   * (no SLA for this severity) renders nothing.
   */
  status: SlaStatus | null | undefined;
  /** SLA due instant (ISO-8601 datetime) or `null`. Display-only. */
  dueDate?: string | null;
  /**
   * Render the due date inline next to the state label (drawer / detail
   * surfaces). Default `false`: list rows carry the date via tooltip only.
   */
  showDueDate?: boolean;
  /**
   * With `showDueDate`, drop the "Deadline" prefix and show the bare date.
   * Dense list cells use this so the chip fits the column in English; the
   * "due {{date}}" wording stays on the tooltip.
   */
  bareDueDate?: boolean;
  /**
   * Which deadline governs (the server's `due_source`). `manual` adds the
   * person's deadline label: an icon, and the words on the tooltip and for
   * screen readers, so a reader knows the date is one somebody committed to
   * rather than the policy's.
   */
  dueSource?: "sla" | "manual" | null;
  className?: string;
}

/** Icon, icon colour and word colour per state. */
const SLA_VISUALS: Record<
  SlaStatus,
  { Icon: typeof AlertFillIcon; icon: string; word: string }
> = {
  overdue: {
    Icon: AlertFillIcon,
    icon: "text-status-danger-foreground",
    word: "font-semibold text-foreground",
  },
  imminent: {
    Icon: ClockIcon,
    icon: "text-status-warning-foreground",
    word: "text-muted-foreground",
  },
  ok: { Icon: CheckIcon, icon: "text-muted-foreground", word: "text-muted-foreground" },
};

/**
 * `sla_due_date` arrives as a full ISO-8601 instant; the UI communicates the
 * deadline at DATE granularity (SLA windows are whole days). Defensive slice:
 * anything that doesn't look like an ISO datetime is shown verbatim.
 */
function dateOnly(iso: string): string {
  return /^\d{4}-\d{2}-\d{2}T/.test(iso) ? iso.slice(0, 10) : iso;
}

export function SlaBadge({
  status,
  dueDate,
  showDueDate = false,
  bareDueDate = false,
  dueSource = null,
  className,
}: SlaBadgeProps) {
  const { t } = useTranslation("project_detail");

  if (status == null) return null;

  const visuals = SLA_VISUALS[status];
  const date = dueDate != null ? dateOnly(dueDate) : null;

  const manual = dueSource === "manual";
  const base = date
    ? t("vulnerabilities.sla.tooltip_with_due", { date })
    : t("vulnerabilities.sla.tooltip");
  const tooltip = manual ? `${base} ${t("vulnerabilities.sla.manual_tooltip")}` : base;

  return (
    <span
      data-testid="sla-badge"
      data-sla-status={status}
      data-sla-due-date={date ?? undefined}
      data-due-source={dueSource ?? undefined}
      title={tooltip}
      className={cn("inline-flex items-center gap-1 whitespace-nowrap text-xs", className)}
    >
      <visuals.Icon size={12} aria-hidden className={cn("shrink-0", visuals.icon)} />
      <span className={visuals.word}>{t(`vulnerabilities.sla.state.${status}`)}</span>
      {showDueDate && date != null ? (
        <time
          dateTime={date}
          className="font-mono text-xs tabular-nums text-muted-foreground"
          data-testid="sla-badge-due-date"
        >
          {bareDueDate ? date : t("vulnerabilities.sla.due", { date })}
        </time>
      ) : null}
      {manual ? (
        <span
          className="inline-flex items-center text-muted-foreground"
          data-testid="sla-badge-manual"
        >
          <PersonIcon size={12} aria-hidden />
          <span className="sr-only">{t("vulnerabilities.sla.manual")}</span>
        </span>
      ) : null}
    </span>
  );
}

export interface PersonDueDateProps {
  /** The server's `manual_due_on`: a calendar day (`YYYY-MM-DD`) or `null`. */
  date: string | null | undefined;
  /**
   * List cells: the icon and the bare date, with the words on the tooltip
   * and for screen readers. Default `false`: the label is written out.
   */
  compact?: boolean;
  className?: string;
}

/**
 * PersonDueDate: a date a person set on a finding that has no SLA deadline
 * (stage 3, unit 3-01): outside the workflow, only the secondary source
 * reported it, or an exception paused its SLA. It is not an SLA, so it has
 * no state word, no state colour and no SLA badge: a person icon, the date
 * and the label that says so. The server decides when it applies
 * (`manual_due_on` is `null` whenever an SLA deadline exists); nothing is
 * worked out here. Renders nothing without a date.
 */
export function PersonDueDate({ date, compact = false, className }: PersonDueDateProps) {
  const { t } = useTranslation("project_detail");
  if (date == null) return null;
  const day = dateOnly(date);
  return (
    <span
      data-testid="person-due-date"
      data-person-due-on={day}
      title={t("vulnerabilities.sla.person_date_tooltip")}
      className={cn(
        "inline-flex items-center gap-1 whitespace-nowrap text-xs text-muted-foreground",
        className,
      )}
    >
      <PersonIcon size={12} aria-hidden className="shrink-0" />
      {compact ? (
        <>
          <span className="font-mono tabular-nums">{day}</span>
          <span className="sr-only">{t("vulnerabilities.sla.person_date_label")}</span>
        </>
      ) : (
        <span>
          {t("vulnerabilities.sla.person_date_label")}{" "}
          <span className="font-mono tabular-nums">{day}</span>
        </span>
      )}
    </span>
  );
}
