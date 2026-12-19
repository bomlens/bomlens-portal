// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * How a finding's priority is drawn (unit 3-11): the two line table cell, and
 * the expanded row that explains every reason code.
 */
import { useTranslation } from "react-i18next";

import RelativeTime from "@/components/RelativeTime";
import { Marker, SEVERITY_SHAPE, type SeverityKey } from "@/components/primer/Marker";
import { SEVERITY_MARKER_COLOR } from "@/components/primer/SeverityLabel";
import { cn } from "@/lib/utils";

import {
  isReasonCode,
  type PriorityFields,
  type PriorityTier,
  type ServicePriority,
} from "./priorityVocabulary";

/** The severity grade whose shape and colour a tier is drawn with. */
const TIER_GRADE: Readonly<Record<PriorityTier, SeverityKey>> = {
  urgent: "critical",
  high: "high",
  medium: "medium",
  low: "low",
};

/** Reason codes shown on the cell's second line; the rest are counted. */
const SUMMARY_REASONS = 2;

export function PriorityTierLabel({ tier }: { tier: PriorityTier }) {
  const { t } = useTranslation("priority");
  const grade = TIER_GRADE[tier];
  return (
    <span className="inline-flex items-center gap-1 whitespace-nowrap">
      <Marker shape={SEVERITY_SHAPE[grade]} color={SEVERITY_MARKER_COLOR[grade]} />
      <span
        className={tier === "urgent" ? "text-foreground" : "text-muted-foreground"}
      >
        {t(`tier.${tier}`)}
      </span>
    </span>
  );
}

function useReasonText() {
  const { t } = useTranslation("priority");
  return {
    // A code a newer server sends is shown as it is rather than hidden.
    label: (code: string) =>
      isReasonCode(code) ? t(`reason.${code}.label`) : code,
    text: (code: string) => (isReasonCode(code) ? t(`reason.${code}.text`) : ""),
  };
}

/**
 * The reasons in the order the cell names them: what is known about the
 * finding first, the unknowns after. Without a service every finding carries
 * the same two context unknowns, which would otherwise fill every summary.
 * The expanded row keeps the server's order.
 */
function summaryOrder(reasons: readonly string[]): string[] {
  const unknown = (code: string) => code.endsWith("_unknown");
  return [...reasons.filter((c) => !unknown(c)), ...reasons.filter(unknown)];
}

/**
 * The table cell: the tier on the first line, a short summary of the reasons
 * on the second. The whole cell opens the row's explanation.
 */
export function PriorityCell({
  fields,
  expanded,
  onToggle,
  controls,
  subject,
}: {
  fields: PriorityFields;
  expanded: boolean;
  onToggle: () => void;
  controls: string;
  /** What the row is about, for the button's accessible name. */
  subject: string;
}) {
  const { t } = useTranslation("priority");
  const reason = useReasonText();
  const tier = fields.priority_tier ?? null;
  if (tier === null) {
    return (
      <span
        className="text-xs text-muted-foreground"
        title={t("cell.not_computed_hint")}
        data-testid="priority-cell"
        data-tier="none"
      >
        {t("cell.not_computed")}
      </span>
    );
  }
  const reasons = fields.priority_reasons ?? [];
  const shown = summaryOrder(reasons)
    .slice(0, SUMMARY_REASONS)
    .map(reason.label)
    .join(", ");
  const rest = reasons.length - SUMMARY_REASONS;
  const summary = rest > 0 ? `${shown} +${rest}` : shown;
  return (
    <button
      type="button"
      onClick={(event) => {
        event.stopPropagation();
        onToggle();
      }}
      aria-expanded={expanded}
      aria-controls={expanded ? controls : undefined}
      aria-label={t(expanded ? "cell.collapse" : "cell.expand", {
        subject,
        tier: t(`tier.${tier}`),
      })}
      title={summary}
      className="flex w-full min-w-0 flex-col items-start justify-center rounded-sm text-left text-xs leading-4 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
      data-testid="priority-cell"
      data-tier={tier}
      data-reasons={reasons.join(",")}
    >
      <PriorityTierLabel tier={tier} />
      <span className="w-full truncate text-muted-foreground">{summary}</span>
    </button>
  );
}

function ReasonList({ reasons }: { reasons: readonly string[] }) {
  const reason = useReasonText();
  return (
    <dl className="grid gap-x-4 gap-y-1 sm:grid-cols-[14rem_minmax(0,1fr)]">
      {reasons.map((code) => (
        <div
          key={code}
          className="contents"
          data-testid="priority-reason"
          data-reason={code}
        >
          <dt className="font-semibold">{reason.label(code)}</dt>
          <dd className="text-muted-foreground">{reason.text(code)}</dd>
        </div>
      ))}
    </dl>
  );
}

/** Every reason of one finding, and its tier for each service that names it. */
export function PriorityDetails({
  id,
  fields,
  services = [],
  className,
}: {
  id: string;
  fields: PriorityFields;
  services?: readonly ServicePriority[];
  className?: string;
}) {
  const { t, i18n } = useTranslation("priority");
  const reason = useReasonText();
  const tier = fields.priority_tier ?? null;
  if (tier === null) return null;
  return (
    <div
      id={id}
      className={cn("space-y-2 px-4 py-3 text-xs", className)}
      data-testid="priority-details"
    >
      <p className="flex flex-wrap items-center gap-2">
        <span className="font-semibold">{t("details.title")}</span>
        <PriorityTierLabel tier={tier} />
        {fields.priority_computed_at ? (
          <span className="text-muted-foreground">
            {t("details.computed")}{" "}
            <RelativeTime
              value={fields.priority_computed_at}
              locale={i18n.resolvedLanguage}
            />
          </span>
        ) : null}
      </p>
      <ReasonList reasons={fields.priority_reasons ?? []} />
      {services.length > 0 ? (
        <div className="space-y-1">
          <p className="font-semibold">{t("details.services")}</p>
          <ul className="space-y-1">
            {services.map((service) => (
              <li
                key={service.service_id}
                className="flex flex-wrap items-center gap-2"
                data-testid="priority-service"
                data-service-id={service.service_id}
                data-tier={service.priority_tier}
              >
                <span>{service.service_name}</span>
                <PriorityTierLabel tier={service.priority_tier} />
                <span className="text-muted-foreground">
                  {t("details.service_context", {
                    exposure: t(`exposure.${service.exposure}`),
                    environment: t(`environment.${service.environment}`),
                  })}
                  {": "}
                  {service.priority_reasons.map(reason.label).join(", ")}
                </span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  );
}
