// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * AdminUsagePage: scans per month, stage durations and storage by project,
 * for deciding how many workers and how much disk a deployment needs.
 */
import { Select } from "@primer/react";
import { SyncIcon } from "@primer/octicons-react";
import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { PageHeader } from "@/components/PageHeader";
import { Alert, AlertDescription } from "@/components/primer/alert";
import { Badge } from "@/components/primer/badge";
import { Button } from "@/components/primer/Button";
import { Skeleton } from "@/components/primer/Skeleton";
import { TableFrame } from "@/components/primer/TableFrame";
import "@/features/admin/adminLocale";
import { adminErrorMessageKey } from "@/features/admin/lib/adminErrorMessage";
import {
  getAdminUsage,
  type AdminUsageOut,
  type UsageMonth,
  type UsageQuantiles,
} from "@/features/admin/usage/api/adminUsageApi";
import { useUrlEnum } from "@/hooks/useUrlState";
import { formatAbsoluteTime } from "@/lib/absoluteTime";
import { ABSENT, formatNumber, formatPercent, resolveLocale } from "@/lib/format";
import { formatElapsed } from "@/lib/format-duration";
import { ProblemError } from "@/lib/problem";
import { cn } from "@/lib/utils";

const PERIODS = ["3", "6", "12"] as const;
type Period = (typeof PERIODS)[number];

/** Below this many samples a percentile says more about chance than about the queue. */
export const MIN_SAMPLES = 10;

const BYTE_UNITS = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];

function formatBytes(bytes: number, locale: string): string {
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < BYTE_UNITS.length - 1) {
    value /= 1024;
    unit += 1;
  }
  const digits = unit > 0 && value < 10 ? 1 : 0;
  return `${new Intl.NumberFormat(locale, { maximumFractionDigits: digits }).format(value)} ${BYTE_UNITS[unit]}`;
}

/** The API's own time limit. A 503 from a proxy or a restart is not this. */
const USAGE_TIMEOUT_TYPE = "https://docs.trustedoss.io/errors/usage-report-timeout";

function isTooSlow(error: unknown): boolean {
  return error instanceof ProblemError && error.problem?.type === USAGE_TIMEOUT_TYPE;
}

const TH = "px-3 py-2 font-semibold whitespace-nowrap";
const TD = "px-3 py-1 whitespace-nowrap";
const NUM = `${TD} text-right tabular-nums`;
const NUM_TH = `${TH} text-right`;

function Section({
  title,
  note,
  testId,
  children,
}: {
  title: string;
  note: string;
  testId: string;
  children: ReactNode;
}) {
  return (
    <section className="space-y-2" data-testid={testId} aria-label={title}>
      <h2 className="text-sm font-semibold">{title}</h2>
      <p className="text-xs text-muted-foreground" data-testid={`${testId}-note`}>
        {note}
      </p>
      {children}
    </section>
  );
}

/** A percentile, or why there is none worth reading. */
function Percentile({
  value,
  samples,
  locale,
}: {
  value: number | null;
  samples: number;
  locale: string;
}) {
  const { t } = useTranslation("admin");
  if (samples === 0 || value === null) return <>{ABSENT}</>;
  if (samples < MIN_SAMPLES) {
    return (
      <span className="text-xs text-muted-foreground">
        {t("admin.usage.few_samples")}
      </span>
    );
  }
  return <>{formatElapsed(Math.round(value), locale)}</>;
}

function QuantileCells({ q, locale }: { q: UsageQuantiles; locale: string }) {
  return (
    <>
      <td className={NUM}>
        <Percentile value={q.p50_seconds} samples={q.samples} locale={locale} />
      </td>
      <td className={NUM}>
        <Percentile value={q.p95_seconds} samples={q.samples} locale={locale} />
      </td>
      <td className={cn(NUM, "text-muted-foreground")}>
        {formatNumber(q.samples, locale)}
      </td>
    </>
  );
}

/** Newest month first, each row headed by its month. */
function MonthFrame({
  data,
  testId,
  rowTestId,
  label,
  columns,
  cells,
}: {
  data: AdminUsageOut;
  testId: string;
  rowTestId: string;
  label: string;
  columns: string[];
  cells: (month: UsageMonth) => ReactNode;
}) {
  const { t } = useTranslation("admin");
  const column = (key: string) => t(`admin.usage.months.column.${key}`);
  return (
    <TableFrame data-testid={testId} scrollLabel={label} stickyFirstColumn>
      <table className="w-full text-sm">
        <thead>
          <tr className="border-b text-left text-xs text-muted-foreground">
            <th scope="col" className={TH}>{column("month")}</th>
            {columns.map((key) => (
              <th key={key} scope="col" className={NUM_TH}>{column(key)}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {[...data.months].reverse().map((month) => (
            <tr
              key={month.month}
              className="h-10 border-b last:border-b-0"
              data-testid={`${rowTestId}-${month.month}`}
            >
              <th scope="row" className={cn(TD, "text-left font-normal")}>
                <span className="font-mono text-xs">{month.month}</span>
                {month.in_progress ? (
                  <Badge variant="outline" className="ml-2 text-xs">
                    {t("admin.usage.months.in_progress")}
                  </Badge>
                ) : null}
              </th>
              {cells(month)}
            </tr>
          ))}
        </tbody>
      </table>
    </TableFrame>
  );
}

function CountTable({ data, locale }: { data: AdminUsageOut; locale: string }) {
  const { t } = useTranslation("admin");
  return (
    <MonthFrame
      data={data}
      testId="admin-usage-months-table"
      rowTestId="admin-usage-month"
      label={t("admin.usage.months.title")}
      columns={["scans", "source", "container", "sbom", "succeeded", "failed", "cancelled", "unfinished", "unverifiable", "failure_rate"]}
      cells={(month) => (
        <>
          <td className={NUM} data-col="scans">
            {formatNumber(month.scans, locale)}
            {month.by_kind.unknown > 0 ? (
              <div className="text-xs text-muted-foreground">
                {t("admin.usage.months.kind_unknown", {
                  number: formatNumber(month.by_kind.unknown, locale),
                })}
              </div>
            ) : null}
          </td>
          {(["source", "container", "sbom"] as const).map((kind) => (
            <td key={kind} className={NUM} data-col={kind}>
              {formatNumber(month.by_kind[kind], locale)}
            </td>
          ))}
          {(["succeeded", "failed", "cancelled", "unfinished", "unverifiable"] as const).map((key) => (
            <td key={key} className={NUM} data-col={key}>
              {formatNumber(month[key], locale)}
            </td>
          ))}
          <td className={NUM} data-col="failure_rate">
            {month.failure_rate === null
              ? ABSENT
              : formatPercent(month.failure_rate * 100, locale, 1)}
            {month.incomplete ? (
              <div className="text-xs text-muted-foreground">
                {t("admin.usage.months.incomplete")}
              </div>
            ) : null}
          </td>
        </>
      )}
    />
  );
}

function TimingTable({ data, locale }: { data: AdminUsageOut; locale: string }) {
  const { t } = useTranslation("admin");
  return (
    <MonthFrame
      data={data}
      testId="admin-usage-timing-table"
      rowTestId="admin-usage-timing"
      label={t("admin.usage.timing.title")}
      columns={["wait_p50", "wait_p95", "wait_samples", "run_p50", "run_p95", "run_samples"]}
      cells={(month) => (
        <>
          <QuantileCells q={month.wait} locale={locale} />
          <QuantileCells q={month.run} locale={locale} />
        </>
      )}
    />
  );
}

function StageTable({ data, locale }: { data: AdminUsageOut; locale: string }) {
  const { t } = useTranslation("admin");
  if (data.stages.length === 0) {
    return (
      <p className="text-sm text-muted-foreground" data-testid="admin-usage-stages-empty">
        {t("admin.usage.stages.empty")}
      </p>
    );
  }
  return (
    <TableFrame
      data-testid="admin-usage-stages-table"
      scrollLabel={t("admin.usage.stages.title")}
    >
      <table className="w-full text-sm">
        <thead>
          <tr className="border-b text-left text-xs text-muted-foreground">
            <th scope="col" className={TH}>{t("admin.usage.stages.column.stage")}</th>
            <th scope="col" className={NUM_TH}>{t("admin.usage.stages.column.p50")}</th>
            <th scope="col" className={NUM_TH}>{t("admin.usage.stages.column.p95")}</th>
            <th scope="col" className={NUM_TH}>{t("admin.usage.stages.column.samples")}</th>
          </tr>
        </thead>
        <tbody>
          {data.stages.map((stage) => (
            <tr
              key={stage.stage}
              className="h-10 border-b last:border-b-0"
              data-testid={`admin-usage-stage-${stage.stage}`}
            >
              <th scope="row" className={cn(TD, "text-left font-mono text-xs font-normal")}>
                {stage.stage}
              </th>
              <QuantileCells q={stage} locale={locale} />
            </tr>
          ))}
        </tbody>
      </table>
    </TableFrame>
  );
}

function ProjectTable({ data, locale }: { data: AdminUsageOut; locale: string }) {
  const { t } = useTranslation("admin");
  const column = (key: string) => t(`admin.usage.projects.column.${key}`);
  if (data.projects.length === 0) {
    return (
      <p className="text-sm text-muted-foreground" data-testid="admin-usage-projects-empty">
        {t("admin.usage.projects.empty")}
      </p>
    );
  }
  return (
    <TableFrame
      data-testid="admin-usage-projects-table"
      scrollLabel={t("admin.usage.projects.title")}
    >
      <table className="w-full text-sm">
        <thead>
          <tr className="border-b text-left text-xs text-muted-foreground">
            <th scope="col" className={TH}>{column("project")}</th>
            <th scope="col" className={NUM_TH}>{column("size")}</th>
            <th scope="col" className={NUM_TH}>{column("artifacts")}</th>
            <th scope="col" className={NUM_TH}>{column("unsized")}</th>
            <th scope="col" className={NUM_TH}>{column("scans")}</th>
          </tr>
        </thead>
        <tbody>
          {data.projects.map((project) => (
            <tr
              key={project.project_id}
              className="h-10 border-b last:border-b-0"
              data-testid={`admin-usage-project-${project.project_id}`}
            >
              <th scope="row" className={cn(TD, "text-left font-normal")}>
                <Link to={`/projects/${project.project_id}`} className="text-brand hover:underline">
                  {project.name}
                </Link>
                {project.archived ? (
                  <Badge variant="outline" className="ml-2 text-xs">
                    {t("admin.usage.projects.archived")}
                  </Badge>
                ) : null}
              </th>
              <td className={NUM}>{formatBytes(project.artifact_bytes, locale)}</td>
              <td className={NUM}>{formatNumber(project.artifacts, locale)}</td>
              <td className={NUM}>{formatNumber(project.unsized_artifacts, locale)}</td>
              <td className={NUM}>{formatNumber(project.scans, locale)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </TableFrame>
  );
}

export function AdminUsagePage() {
  const { t, i18n } = useTranslation("admin");
  const locale = resolveLocale(i18n);
  const [period, setPeriod] = useUrlEnum<Period>("months", PERIODS, "6");
  const query = useQuery({
    queryKey: ["admin", "usage", period],
    queryFn: () => getAdminUsage(Number(period)),
    staleTime: 60_000,
    // A report that ran past its time limit would only run past it again.
    retry: (failures, error) => !isTooSlow(error) && failures < 1,
  });
  const data = query.data;

  return (
    <div className="flex h-full flex-col" data-testid="admin-usage-page">
      <PageHeader
        title={t("admin.usage.title")}
        description={t("admin.usage.subtitle")}
        meta={
          data ? (
            <span data-testid="admin-usage-generated-at">
              {t("admin.usage.counted_at", {
                when: formatAbsoluteTime(data.generated_at, locale),
              })}
            </span>
          ) : null
        }
        actions={
          <>
            <Select
              aria-label={t("admin.usage.period_label")}
              data-testid="admin-usage-period"
              value={period}
              onChange={(e) => setPeriod(e.target.value as Period)}
            >
              {PERIODS.map((value) => (
                <option key={value} value={value}>
                  {t("admin.usage.period_option", { number: value })}
                </option>
              ))}
            </Select>
            <Button
              size="sm"
              variant="outline"
              onClick={() => query.refetch()}
              disabled={query.isFetching}
              data-testid="admin-usage-refresh"
            >
              <SyncIcon className={cn("h-4 w-4", query.isFetching && "animate-spin")} />
              {t("admin.usage.refresh")}
            </Button>
          </>
        }
      />

      <div className="flex-1 space-y-6 overflow-y-auto px-6 py-4" aria-busy={query.isLoading}>
        {query.isError ? (
          <Alert variant="destructive" data-testid="admin-usage-error">
            <AlertDescription>
              {t(
                isTooSlow(query.error)
                  ? period === PERIODS[0]
                    ? "admin.usage.too_slow_shortest"
                    : "admin.usage.too_slow"
                  : adminErrorMessageKey(query.error),
              )}
            </AlertDescription>
          </Alert>
        ) : null}
        {query.isLoading ? (
          <div data-testid="admin-usage-loading">
            <Skeleton className="h-40 w-full" />
          </div>
        ) : null}
        {data ? (
          <>
            <Section
              testId="admin-usage-months"
              title={t("admin.usage.months.title")}
              note={t("admin.usage.months.note")}
            >
              {data.undated_deleted_scans > 0 ? (
                <p className="text-xs text-muted-foreground" data-testid="admin-usage-undated">
                  {t("admin.usage.months.undated", {
                    number: formatNumber(data.undated_deleted_scans, locale),
                  })}
                </p>
              ) : null}
              <CountTable data={data} locale={locale} />
            </Section>
            <Section
              testId="admin-usage-timing"
              title={t("admin.usage.timing.title")}
              note={t("admin.usage.timing.note")}
            >
              <TimingTable data={data} locale={locale} />
            </Section>
            <Section
              testId="admin-usage-stages"
              title={t("admin.usage.stages.title")}
              note={t("admin.usage.stages.note", { number: data.stage_months })}
            >
              <StageTable data={data} locale={locale} />
            </Section>
            <Section
              testId="admin-usage-projects"
              title={t("admin.usage.projects.title")}
              note={t("admin.usage.projects.note")}
            >
              <ProjectTable data={data} locale={locale} />
            </Section>
          </>
        ) : null}
      </div>
    </div>
  );
}
