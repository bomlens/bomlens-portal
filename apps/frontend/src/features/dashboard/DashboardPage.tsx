// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * DashboardPage, the portfolio overview rendered at "/".
 *
 * Laid out like the BomLens Overview (design-system principles 1 to 5):
 * summary boxes stacked in two columns, the work and its direction on the
 * left, the distributions on the right, and the full-width tables below.
 *
 *   1. Header          "Dashboard" h1; the meta line carries the project
 *                       count (a link to the list it counts) and the
 *                       "last updated" time.
 *   2. Getting started  the onboarding checklist, collapsible, only while a
 *                       new organisation has steps left.
 *   3. Needs attention  count rows that open the exact filtered lists
 *                       (ActionQueuePanel).
 *      Risk over time   metric rows with sparklines (TrendsPanel).
 *      Severity and licence distributions, right column, one 8 px bar each
 *                       with a legend that opens the filtered project list.
 *   4. Portfolio by team, then recent scans as a full-width table.
 *
 * There are no number cards. The four KPI cards this page used to open with
 * repeated the queue (approvals), the distributions (open vulnerabilities),
 * the recent scans table (last scan) and the header (projects).
 *
 * Server state lives in TanStack Query exclusively. Every number on this page
 * comes from `GET /v1/dashboard/summary`, which aggregates the whole portfolio
 * server-side. It used to be counted here in the browser from one page of
 * `GET /v1/projects`, whose `size` caps at 100, which silently under-reported
 * above 100 projects and skewed the charts: that list is ordered
 * `updated_at DESC`, so the projects it dropped were the least recently
 * touched, which is where risk accumulates.
 *
 * Two list reads remain because the summary does not carry what they carry.
 * `/v1/scans` gives the recent-scans table its `started_at`, without which no
 * duration can be shown. `/v1/projects` feeds the onboarding checklist, which
 * needs per-project `release_count`; the checklist only appears on a brand-new
 * portfolio, so one page is all of it.
 */
import { AlertIcon, FileDirectoryIcon, WorkflowIcon } from "@primer/octicons-react";
import { useQuery } from "@tanstack/react-query";
import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import { Button } from "@/components/primer/Button";
import { DistributionBar } from "@/components/primer/DistributionBar";
import {
  licenseClassSegments,
  severitySegments,
} from "@/components/primer/distributionSegments";
import type { SeverityKey } from "@/components/primer/Marker";
import { Skeleton } from "@/components/primer/Skeleton";
import { SummaryBox } from "@/components/primer/SummaryBox";
import { ScanStatusPill } from "@/features/dashboard/ScanStatusPill";
import { useScans } from "@/features/scans/useScans";
import { useDemoMode } from "@/hooks/useDemoMode";
import { listProjects, type ScanPublic } from "@/lib/projectsApi";
import { formatNumber, resolveLocale } from "@/lib/format";
import { formatSeconds } from "@/lib/format-duration";
import { formatRelativeToNow } from "@/lib/relativeTime";
import RelativeTime from "@/components/RelativeTime";
import { SavedSearchesPanel } from "@/features/dashboard/components/SavedSearchesPanel";
import { ActionQueuePanel } from "@/features/dashboard/ActionQueuePanel";
import { PortfolioGrid } from "@/features/dashboard/PortfolioGrid";
import { ServicesRiskPanel } from "@/features/dashboard/ServicesRiskPanel";
import {
  OnboardingChecklist,
  useOnboardingChecklist,
} from "@/features/dashboard/OnboardingChecklist";
import { useDashboardSummary } from "@/features/dashboard/api/summary";
import { TrendsPanel } from "@/features/dashboard/TrendsPanel";

// Project list page-size ceiling matches ProjectListPage (size=100, the
// backend `GET /v1/projects` cap). Nothing counted on this page reads this
// slice any more; it feeds the onboarding checklist, which is only rendered
// while the portfolio is small enough for one page to be all of it.
const PROJECT_PAGE_SIZE = 100;
const RECENT_SCANS_LIMIT = 10;

/** Severity buckets of the project distribution, worst first; `none` is a project with no open finding. */
const PROJECT_SEVERITY_ORDER: readonly SeverityKey[] = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
  "none",
];
/** The buckets the project list can filter by (`?severity=`). */
const FILTERABLE_SEVERITY = new Set<SeverityKey>(["critical", "high", "medium", "low"]);

function durationSeconds(scan: ScanPublic): number | null {
  if (!scan.started_at) return null;
  const start = Date.parse(scan.started_at);
  const end = scan.completed_at ? Date.parse(scan.completed_at) : Date.now();
  if (Number.isNaN(start) || Number.isNaN(end)) return null;
  return Math.max(0, Math.round((end - start) / 1000));
}

// ---------------------------------------------------------------------------
// Component
// ---------------------------------------------------------------------------

export function DashboardPage() {
  const { t, i18n } = useTranslation("dashboard");
  const { t: tCommon } = useTranslation("common");
  const { demoReadOnly } = useDemoMode();
  const locale = resolveLocale(i18n);

  // Portfolio totals, aggregated server-side over every accessible project.
  // This is the source for the project count and both distributions.
  const summaryQuery = useDashboardSummary();

  // Projects slice: the onboarding checklist and the "no projects yet" empty
  // state, nothing counted. Same query shape / size as ProjectListPage so the
  // TanStack cache lights up immediately on navigation between the two.
  const projectsQuery = useQuery({
    queryKey: ["projects", { page: 1, size: PROJECT_PAGE_SIZE }],
    queryFn: () => listProjects({ page: 1, size: PROJECT_PAGE_SIZE }),
  });

  // Recent scans, newest first. The `useScans` hook handles the 30 s
  // refetch so the table stays roughly live.
  const scansQuery = useScans({ page: 1, size: RECENT_SCANS_LIMIT });

  const projects = useMemo(
    () => projectsQuery.data?.items ?? [],
    [projectsQuery.data],
  );
  // `project_count` already excludes archived projects.
  const activeProjectCount = summaryQuery.data?.project_count ?? 0;
  const recentScans = scansQuery.data?.items.slice(0, RECENT_SCANS_LIMIT) ?? [];

  const isAnyLoading =
    summaryQuery.isLoading || projectsQuery.isLoading || scansQuery.isLoading;
  const isAnyError =
    summaryQuery.isError || projectsQuery.isError || scansQuery.isError;

  // M-18: retry only the queries that actually failed; the healthy ones
  // keep their cache and re-render instantly once the failed ones recover.
  function retryFailedQueries() {
    if (summaryQuery.isError) void summaryQuery.refetch();
    if (projectsQuery.isError) void projectsQuery.refetch();
    if (scansQuery.isError) void scansQuery.refetch();
  }
  const projectsLoaded = !projectsQuery.isLoading && !projectsQuery.isError;
  // "No projects" is a fact about the portfolio, so it comes from the count the
  // server computed, not from the first page of a list that may have failed.
  const summaryLoaded = !summaryQuery.isLoading && !summaryQuery.isError;
  const hasNoProjects = summaryLoaded && activeProjectCount === 0;

  // C2: the checklist and the no-projects empty state open with the same
  // sentence, so only one of them appears. This hook is the single source for
  // that decision; the checklist runs it again and reaches the same answer.
  const { visible: showOnboarding } = useOnboardingChecklist({
    projects,
    projectsLoaded,
  });

  // Last-updated stamp anchored to the moment the projects query last
  // resolved. A dash before the first resolution, not a stale clock.
  const lastUpdatedIso =
    projectsQuery.dataUpdatedAt > 0
      ? new Date(projectsQuery.dataUpdatedAt).toISOString()
      : null;
  const lastUpdatedLabel = lastUpdatedIso
    ? formatRelativeToNow(lastUpdatedIso, locale)
    : t("kpi.no_data");

  // The project count belongs on the meta line (principle 1) and opens the
  // list it counts (principle 2). A zero is plain text.
  const projectCountNode = (
    <span className="inline-flex items-center gap-1">
      {t("meta.projects")}
      <span className="tabular-nums" data-testid="dashboard-meta-project-count">
        {formatNumber(activeProjectCount, locale)}
      </span>
    </span>
  );
  const metaItems = [
    summaryLoaded ? (
      activeProjectCount > 0 ? (
        <Link
          key="projects"
          to="/projects"
          className="hover:text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2"
          data-testid="dashboard-meta-projects"
        >
          {projectCountNode}
        </Link>
      ) : (
        <span key="projects" data-testid="dashboard-meta-projects">
          {projectCountNode}
        </span>
      )
    ) : null,
    <span key="updated" data-testid="dashboard-last-updated">
      {t("last_updated", { time: lastUpdatedLabel })}
    </span>,
  ];

  const severityCounts = summaryQuery.data?.project_severity_counts;
  const licenseCounts = summaryQuery.data?.project_license_counts;
  const severityWord = (key: SeverityKey) =>
    key === "none" ? t("chart.no_findings") : tCommon(`risk.${key}`);

  return (
    <div
      className="flex flex-col bg-background text-foreground"
      data-testid="dashboard-page"
    >
      <PageHeader
        title={t("heading")}
        meta={metaItems}
        data-testid="dashboard-header"
      />

      {/* C2: above the branch below, not inside it. The checklist has to
          outlive the first project: steps two through four are the ones a new
          organisation gets stuck on. */}
      {showOnboarding ? (
        <div className="px-6 pt-4">
          <OnboardingChecklist
            projects={projects}
            projectsLoaded={projectsLoaded}
          />
        </div>
      ) : null}

      {/* M-18: a load failure REPLACES the body instead of stacking an alert
          above zero-value rows (zeros read as a healthy portfolio). The Retry
          button only refetches the queries that actually failed. */}
      {isAnyError ? (
        <div className="px-6 py-8" data-testid="dashboard-error-wrapper">
          <EmptyState
            data-testid="dashboard-error"
            icon={<AlertIcon />}
            title={t("error.load_failed")}
            description={t("error.retry_hint")}
            action={
              <Button
                variant="outline"
                onClick={retryFailedQueries}
                data-testid="dashboard-error-retry"
              >
                {t("error.retry")}
              </Button>
            }
          />
        </div>
      ) : hasNoProjects ? (
        // The checklist above already says "register a project", so this
        // branch renders nothing while it is showing. What it must NOT do is
        // fall through to the body below: with no projects every row reads 0,
        // and a wall of zeros looks like a clean portfolio, not an empty one.
        showOnboarding ? null : (
        <div className="px-6 py-8" data-testid="dashboard-empty-wrapper">
          <EmptyState
            data-testid="dashboard-empty"
            icon={<FileDirectoryIcon />}
            title={t("empty.title")}
            description={t("empty.description")}
            action={
              demoReadOnly ? (
                <Button disabled title={t("empty.cta")}>
                  {t("empty.cta")}
                </Button>
              ) : (
                <Button asChild data-testid="dashboard-empty-cta">
                  <Link to="/projects/new">{t("empty.cta")}</Link>
                </Button>
              )
            }
          />
        </div>
        )
      ) : (
        <div className="flex flex-col gap-4 px-6 py-4">
          <SavedSearchesPanel />

          {/* Two columns from `lg`, the BomLens Overview proportions: the
              work and its direction on the left, the distributions in a
              340 px column on the right. `grid-cols-1` below `lg` is
              load-bearing: an implicit template sizes tracks to max-content,
              and a wide row would push the page past a phone's viewport. */}
          <div
            className="grid grid-cols-1 items-start gap-4 lg:grid-cols-[minmax(0,1fr)_340px]"
            data-testid="dashboard-summary-grid"
          >
            {/* The queue leads: a distribution is context, a queue is work. */}
            <div className="flex min-w-0 flex-col gap-4">
              <ActionQueuePanel />
              <TrendsPanel />
            </div>
            <div className="flex min-w-0 flex-col gap-4">
              <SummaryBox
                title={t("chart.severity_heading")}
                end={t("chart.hint_severity")}
                layout="body"
                source={t("chart.box_source")}
                limit={t("common:summary.archived_left_out")}
                data-testid="dashboard-severity"
              >
                {summaryQuery.isLoading || !severityCounts ? (
                  <Skeleton className="h-16 w-full" />
                ) : (
                  <DistributionBar
                    label={t("chart.severity_heading")}
                    segments={severitySegments(
                      severityCounts,
                      severityWord,
                      {},
                      PROJECT_SEVERITY_ORDER,
                    ).map((segment) =>
                      FILTERABLE_SEVERITY.has(segment.key as SeverityKey)
                        ? {
                            ...segment,
                            to: `/projects?severity=${encodeURIComponent(segment.key)}`,
                          }
                        : segment,
                    )}
                    footer={
                      <p className="text-xs text-muted-foreground">
                        {t("chart.subtitle_severity")}
                      </p>
                    }
                    data-testid="dashboard-severity-bar"
                  />
                )}
              </SummaryBox>
              <SummaryBox
                title={t("chart.license_heading")}
                end={t("chart.hint_license")}
                layout="body"
                source={t("chart.box_source")}
                limit={t("common:summary.archived_left_out")}
                data-testid="dashboard-license"
              >
                {summaryQuery.isLoading || !licenseCounts ? (
                  <Skeleton className="h-16 w-full" />
                ) : (
                  <DistributionBar
                    label={t("chart.license_heading")}
                    legend="chips"
                    segments={licenseClassSegments(
                      licenseCounts,
                      (key) => tCommon(`license_class.${key}`),
                      {
                        to: (key) =>
                          `/projects?license_category=${encodeURIComponent(key)}`,
                      },
                    )}
                    footer={
                      <p className="text-xs text-muted-foreground">
                        {t("chart.subtitle_license")}
                      </p>
                    }
                    data-testid="dashboard-license-bar"
                  />
                )}
              </SummaryBox>
            </div>
          </div>

          {/* Who is carrying it: the one view that says which team the totals
              belong to. */}
          <PortfolioGrid />

          {/* The same totals per deployed service, while services and the
              per-check risk model are on. */}
          <ServicesRiskPanel />

          <SummaryBox
            title={t("recent_scans.heading")}
            end={
              <Link
                to="/scans"
                className="text-brand hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2"
                data-testid="dashboard-recent-scans-view-all"
              >
                {t("recent_scans.view_all")}
              </Link>
            }
            layout="flush"
            source={t("recent_scans.box_source")}
            limit={t("recent_scans.box_limit", { count: RECENT_SCANS_LIMIT })}
            data-testid="dashboard-recent-scans"
          >
            {scansQuery.isLoading ? (
              <div className="space-y-2 px-4 py-4">
                {Array.from({ length: 5 }).map((_, i) => (
                  <Skeleton key={i} className="h-8 w-full" />
                ))}
              </div>
            ) : recentScans.length === 0 ? (
              <EmptyState
                data-testid="dashboard-recent-scans-empty"
                icon={<WorkflowIcon />}
                title={t("recent_scans.empty")}
              />
            ) : (
              // G0-5: the five-column table needs 474 px of min-content, more
              // than a 390 px phone has. A scroll container is the honest
              // answer for a data table on a phone (the alternative is
              // truncating status and duration into uselessness), and the
              // narrow-viewport gate treats a declared scroller as a decision
              // rather than a defect.
              <div className="overflow-x-auto">
                <table
                  className="w-full text-sm"
                  data-testid="dashboard-recent-scans-table"
                >
                  <thead>
                    <tr className="border-b text-left text-xs font-semibold text-muted-foreground">
                      <th className="px-4 py-2">
                        {t("recent_scans.column.project")}
                      </th>
                      <th className="px-3 py-2">
                        {t("recent_scans.column.kind")}
                      </th>
                      <th className="px-3 py-2">
                        {t("recent_scans.column.status")}
                      </th>
                      <th className="px-3 py-2">
                        {t("recent_scans.column.started")}
                      </th>
                      <th className="px-3 py-2 text-right">
                        {t("recent_scans.column.duration")}
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {recentScans.map((scan) => {
                      const dur = durationSeconds(scan);
                      return (
                        <tr
                          key={scan.id}
                          data-testid="dashboard-recent-scan-row"
                          data-scan-id={scan.id}
                          className="border-b transition-colors last:border-b-0 duration-fast ease-out-soft hover:bg-accent/40"
                          style={{ height: "var(--table-row)" }}
                        >
                          <td className="px-4 text-xs">
                            {scan.project_name ? (
                              <Link
                                to={`/projects/${scan.project_id}`}
                                className="text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2"
                                data-testid="dashboard-recent-scan-project-link"
                              >
                                {scan.project_name}
                              </Link>
                            ) : (
                              <span className="font-mono">
                                {scan.project_id.slice(0, 8)}
                              </span>
                            )}
                          </td>
                          <td className="px-3 text-xs text-muted-foreground">
                            {scan.kind}
                          </td>
                          <td className="px-3">
                            <ScanStatusPill status={scan.status} />
                          </td>
                          <td className="px-3 text-xs text-muted-foreground">
                            {scan.started_at ? (
                              <RelativeTime
                                value={scan.started_at}
                                locale={locale}
                              />
                            ) : (
                              t("kpi.no_data")
                            )}
                          </td>
                          <td className="px-3 text-right text-xs text-muted-foreground tabular-nums">
                            {dur == null ? t("kpi.no_data") : formatSeconds(dur, i18n.language)}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </SummaryBox>
        </div>
      )}

      {/* While the very first projects fetch is in flight AND we haven't
          decided empty vs filled, hold the space so the page does not jump. */}
      {isAnyLoading && !projectsLoaded && !hasNoProjects ? (
        <div
          className="px-6 pb-6"
          data-testid="dashboard-loading-spacer"
          aria-hidden
        />
      ) : null}
    </div>
  );
}
