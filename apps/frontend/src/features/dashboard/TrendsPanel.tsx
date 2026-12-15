// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useState } from "react";
import { useTranslation } from "react-i18next";

import { SegmentedControl } from "@/components/primer/SegmentedControl";
import { Skeleton } from "@/components/primer/Skeleton";
import { SummaryBox } from "@/components/primer/SummaryBox";
import {
  SummaryMetricRow,
  type MetricDelta,
} from "@/components/primer/SummaryMetricRow";
import {
  TREND_WINDOWS,
  useDashboardTrends,
  type DashboardTrends,
  type TrendPoint,
  type TrendWindow,
} from "@/features/dashboard/api/trends";
import {
  formatNumber,
  formatSignedDelta,
  resolveLocale,
} from "@/lib/format";
import { cn } from "@/lib/utils";

/**
 * Risk over time, the second thing a portal can show that a single scan
 * cannot.
 *
 * The action queue says what is waiting; this says which direction the
 * portfolio is moving. It needs history, and history needs a database that
 * outlives the scan.
 *
 * Three metric rows of one summary box (design-system principle 3), not
 * tiles: the open critical and open KEV levels with their change over the
 * window, and new against resolved. Each row carries its own sparkline, so
 * standing exposure and daily movement never share an axis.
 *
 * Levels are carried forward on days nobody scanned, so the line is flat
 * through a quiet week rather than dropping to zero. `scan_count` is what
 * tells the two apart, and the footnote says so in words: a flat line can
 * mean "nothing changed" or "nobody looked".
 */

type LevelKey = "critical_open" | "kev_open";

/** Last value, and its change since the first point of the window. */
function levelSummary(
  points: readonly TrendPoint[],
  key: LevelKey,
): { current: number; delta: number } {
  const current = points.length > 0 ? points[points.length - 1][key] : 0;
  const first = points.length > 0 ? points[0][key] : 0;
  return { current, delta: current - first };
}

/** Running total of new minus resolved, the shape of the flow over the window. */
function netFlowSeries(points: readonly TrendPoint[]): number[] {
  let running = 0;
  return points.map((point) => {
    running += point.new_findings - point.resolved_findings;
    return running;
  });
}

/** A level going up is worse; going down is better. */
function levelDelta(delta: number, locale: string): MetricDelta {
  return {
    text: formatSignedDelta(delta, locale),
    direction: delta > 0 ? "up" : delta < 0 ? "down" : "flat",
    tone: delta > 0 ? "bad" : delta < 0 ? "good" : "neutral",
  };
}

/**
 * The same numbers as a table, for screen readers and for anyone the colour
 * fails. A chart without one is a claim only sighted users can check.
 */
function TrendTable({
  trends,
  caption,
  columns,
}: {
  trends: DashboardTrends;
  caption: string;
  columns: { date: string; newFindings: string; resolved: string; critical: string; kev: string };
}) {
  // The `sr-only` class belongs on a wrapper, not on the table. `sr-only`
  // works by shrinking an element to 1 px and clipping it, and a table
  // refuses to shrink below its min-content width — so the table kept its
  // natural size and the page gained a horizontal scrollbar on a phone for
  // something nobody can see. The narrow-viewport gate caught it; the a11y
  // and visual gates could not, because it is invisible and only affects
  // layout.
  return (
    <div className="sr-only">
      <table data-testid="trend-table">
        <caption>{caption}</caption>
        <thead>
          <tr>
            <th scope="col">{columns.date}</th>
            <th scope="col">{columns.newFindings}</th>
            <th scope="col">{columns.resolved}</th>
            <th scope="col">{columns.critical}</th>
            <th scope="col">{columns.kev}</th>
          </tr>
        </thead>
        <tbody>
          {trends.points.map((point) => (
            <tr key={point.date}>
              <th scope="row">{point.date}</th>
              <td>{point.new_findings}</td>
              <td>{point.resolved_findings}</td>
              <td>{point.critical_open}</td>
              <td>{point.kev_open}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function WindowPicker({
  value,
  onChange,
  label,
  optionLabel,
}: {
  value: TrendWindow;
  onChange: (next: TrendWindow) => void;
  label: string;
  optionLabel: (days: TrendWindow) => string;
}) {
  // Primer marks the selected option with a raised neutral segment, not the
  // brand accent: a segmented control is not on the accent whitelist.
  return (
    <SegmentedControl
      data-testid="trend-window-picker"
      aria-label={label}
      size="small"
      value={value}
      onChange={onChange}
      options={TREND_WINDOWS.map((days) => ({
        value: days,
        label: optionLabel(days),
        testId: `trend-window-${days}`,
      }))}
    />
  );
}

export function TrendsPanel() {
  const { t, i18n } = useTranslation("dashboard");
  const locale = resolveLocale(i18n);
  const [days, setDays] = useState<TrendWindow>(30);
  const query = useDashboardTrends(days);
  const title = t("trends.heading");

  const picker = (
    <WindowPicker
      value={days}
      onChange={setDays}
      label={t("trends.window_label")}
      optionLabel={(value) => t("trends.window_option", { days: value })}
    />
  );

  if (query.isPending) {
    return (
      <SummaryBox
        title={title}
        end={picker}
        source={t("trends.box_source")}
        data-testid="trends-loading"
      >
        {[0, 1, 2].map((index) => (
          <li key={index} className="px-4 py-2">
            <Skeleton className="h-9" />
          </li>
        ))}
      </SummaryBox>
    );
  }

  // A series that failed to load is not a flat series. Drawing zeros would
  // say the portfolio is clean, which is the one wrong answer this box must
  // never give.
  if (query.isError) {
    return (
      <SummaryBox
        title={title}
        end={picker}
        layout="body"
        source={t("trends.box_source")}
        data-testid="trends-error"
      >
        <p className="text-muted-foreground">{t("trends.error")}</p>
      </SummaryBox>
    );
  }

  const trends = query.data;
  const nothingMeasured =
    trends.project_count === 0 ||
    trends.points.every((point) => point.scan_count === 0);
  // While a new window loads, the previous series stays on screen and dims.
  // Dropping back to skeletons would make the page below jump every time
  // someone compared 7 days against 30.
  const settling = query.isPlaceholderData && query.isFetching;
  const critical = levelSummary(trends.points, "critical_open");
  const kev = levelSummary(trends.points, "kev_open");
  const source = t("trends.source");
  const timeWindow = t("trends.window_line", { days: trends.period_days });

  return (
    <SummaryBox
      title={title}
      end={picker}
      className={cn(
        "transition-opacity duration-base ease-out-soft",
        settling && "opacity-60",
      )}
      source={t("trends.box_source")}
      limit={t("common:summary.archived_left_out")}
      data-testid="trends-panel"
    >
      <SummaryMetricRow
        label={t("trends.critical_open")}
        value={formatNumber(critical.current, locale)}
        delta={levelDelta(critical.delta, locale)}
        sparkline={trends.points.map((point) => point.critical_open)}
        source={source}
        timeWindow={timeWindow}
        to="/projects?severity=critical"
        data-testid="trend-critical"
      />
      <SummaryMetricRow
        label={t("trends.kev_open")}
        value={formatNumber(kev.current, locale)}
        delta={levelDelta(kev.delta, locale)}
        sparkline={trends.points.map((point) => point.kev_open)}
        source={source}
        timeWindow={timeWindow}
        // No list holds the portfolio's open KEV findings; the projects with
        // KEV work due are where it is read and acted on.
        to="/projects?kev_due=1"
        data-testid="trend-kev"
      />
      <SummaryMetricRow
        label={t("trends.flow")}
        value={t("trends.flow_value", {
          added: formatNumber(trends.totals.new_findings, locale),
          resolved: formatNumber(trends.totals.resolved_findings, locale),
        })}
        sparkline={netFlowSeries(trends.points)}
        source={t("trends.flow_source")}
        timeWindow={timeWindow}
        to="/scans"
        data-testid="trend-flow"
      />
      {/* The x axis in words. The sparklines share one time span and none of
          them can carry tick labels at this size, so the span is stated once. */}
      <li className="flex flex-wrap justify-between gap-2 px-4 py-2 text-xs text-muted-foreground">
        <span data-testid="trends-footnote">
          {nothingMeasured ? t("trends.no_scans") : t("trends.carry_forward")}
        </span>
        <span className="tabular-nums" data-testid="trends-range">
          {trends.start_date} → {trends.end_date}
        </span>
        <TrendTable
          trends={trends}
          caption={t("trends.table_caption", { days: trends.period_days })}
          columns={{
            date: t("trends.column.date"),
            newFindings: t("trends.column.new"),
            resolved: t("trends.column.resolved"),
            critical: t("trends.column.critical"),
            kev: t("trends.column.kev"),
          }}
        />
      </li>
    </SummaryBox>
  );
}
