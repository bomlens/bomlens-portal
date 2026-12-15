// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { CalendarIcon } from "@primer/octicons-react";
import { ActionList, ActionMenu } from "@primer/react";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";

import { Input } from "@/components/primer/Input";

/**
 * A date range filter for a filter bar (design alignment DA-3), in place of
 * the browser's own date input. The native control draws its calendar and
 * its field order in the operating system's language, so a Korean macOS
 * showed Korean inside an English screen, and its look matched nothing
 * around it.
 *
 * A dropdown offers the common ranges (any time, the last 7, 30 or 90 days)
 * and a custom range. A custom range is two text fields in ISO form
 * (YYYY-MM-DD), the one date shape that reads the same in every language; a
 * value is applied once it is a real date, and until then the field says it
 * is not one. The range itself stays two ISO dates, so the URL and the API
 * see what they saw before.
 */
export interface DateRangeValue {
  /** Inclusive first day, `YYYY-MM-DD`, or "" for open. */
  from: string;
  /** Inclusive last day, `YYYY-MM-DD`, or "" for open. */
  to: string;
}

export interface DateRangeFilterProps extends DateRangeValue {
  onChange: (next: DateRangeValue) => void;
  /** Translated name of the range ("Requested"). */
  label: string;
  /** Translated names of the two custom fields ("From", "To"). */
  fromLabel: string;
  toLabel: string;
  /** Prefix of the field ids and test ids: `${idPrefix}-from-dt`, `-to-dt`. */
  idPrefix: string;
  /** Today, for the preset ranges; tests pass a fixed date. */
  today?: Date;
}

const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const PRESET_DAYS = [7, 30, 90] as const;

/** A real calendar day in ISO form (rejects 2026-02-30). */
export function isIsoDate(value: string): boolean {
  if (!ISO_DATE_RE.test(value)) return false;
  const [y, m, d] = value.split("-").map(Number);
  const date = new Date(Date.UTC(y, m - 1, d));
  return (
    date.getUTCFullYear() === y &&
    date.getUTCMonth() === m - 1 &&
    date.getUTCDate() === d
  );
}

/** The local calendar day `days` before `today`, in ISO form. */
export function daysBefore(today: Date, days: number): string {
  const d = new Date(today.getFullYear(), today.getMonth(), today.getDate() - days);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

function presetOf(from: string, to: string, today: Date): number | null {
  if (to !== "") return null;
  return PRESET_DAYS.find((days) => daysBefore(today, days) === from) ?? null;
}

export function DateRangeFilter({
  from,
  to,
  onChange,
  label,
  fromLabel,
  toLabel,
  idPrefix,
  today = new Date(),
}: DateRangeFilterProps) {
  const { t } = useTranslation("common");
  const preset = presetOf(from, to, today);
  const isAny = from === "" && to === "";
  const [customOpen, setCustomOpen] = useState(!isAny && preset === null);
  // A range from outside (the URL) that is not a preset shows its fields.
  // Emptying the fields does not hide them: the reader is still typing.
  useEffect(() => {
    if (!isAny && preset === null) setCustomOpen(true);
  }, [isAny, preset]);

  const summary = customOpen
    ? t("date_range.custom")
    : preset !== null
      ? t("date_range.last_days", { count: preset })
      : t("date_range.any");

  return (
    <div className="flex flex-wrap items-center gap-1.5">
      <span id={`${idPrefix}-range-label`} className="text-xs text-muted-foreground">
        {label}
      </span>
      <ActionMenu>
        <ActionMenu.Button
          size="small"
          leadingVisual={CalendarIcon}
          aria-labelledby={`${idPrefix}-range-label ${idPrefix}-range-button`}
          id={`${idPrefix}-range-button`}
          data-testid={`${idPrefix}-range`}
        >
          {summary}
        </ActionMenu.Button>
        <ActionMenu.Overlay width="small">
          <ActionList selectionVariant="single">
            <ActionList.Item
              selected={isAny && !customOpen}
              onSelect={() => {
                setCustomOpen(false);
                onChange({ from: "", to: "" });
              }}
              data-testid={`${idPrefix}-range-any`}
            >
              {t("date_range.any")}
            </ActionList.Item>
            {PRESET_DAYS.map((days) => (
              <ActionList.Item
                key={days}
                selected={!customOpen && preset === days}
                onSelect={() => {
                  setCustomOpen(false);
                  onChange({ from: daysBefore(today, days), to: "" });
                }}
                data-testid={`${idPrefix}-range-${days}`}
              >
                {t("date_range.last_days", { count: days })}
              </ActionList.Item>
            ))}
            <ActionList.Divider />
            <ActionList.Item
              selected={customOpen}
              onSelect={() => setCustomOpen(true)}
              data-testid={`${idPrefix}-range-custom`}
            >
              {t("date_range.custom")}
            </ActionList.Item>
          </ActionList>
        </ActionMenu.Overlay>
      </ActionMenu>
      {customOpen ? (
        <>
          <DateField
            id={`${idPrefix}-from-dt`}
            label={fromLabel}
            value={from}
            onCommit={(next) => onChange({ from: next, to })}
          />
          <DateField
            id={`${idPrefix}-to-dt`}
            label={toLabel}
            value={to}
            onCommit={(next) => onChange({ from, to: next })}
          />
        </>
      ) : null}
    </div>
  );
}

interface DateFieldProps {
  id: string;
  label: string;
  value: string;
  onCommit: (value: string) => void;
}

/** One ISO date field: applied when it holds a real date or nothing. */
function DateField({ id, label, value, onCommit }: DateFieldProps) {
  const { t } = useTranslation("common");
  const [draft, setDraft] = useState(value);
  useEffect(() => setDraft(value), [value]);
  const invalid = draft !== "" && !isIsoDate(draft);
  return (
    <div className="flex items-center gap-1.5">
      <label htmlFor={id} className="text-xs text-muted-foreground">
        {label}
      </label>
      <Input
        id={id}
        size="small"
        inputMode="numeric"
        autoComplete="off"
        placeholder={t("date_range.placeholder")}
        value={draft}
        onChange={(event) => {
          const next = event.target.value.trim();
          setDraft(next);
          if (next === "" || isIsoDate(next)) onCommit(next);
        }}
        aria-invalid={invalid || undefined}
        aria-describedby={invalid ? `${id}-invalid` : undefined}
        className="w-28 font-mono tabular-nums"
        data-testid={id}
      />
      {invalid ? (
        <span id={`${id}-invalid`} className="sr-only" aria-live="polite">
          {t("date_range.invalid")}
        </span>
      ) : null}
    </div>
  );
}
