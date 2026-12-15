// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { SeverityLabel } from "@/components/primer/SeverityLabel";
import { Skeleton } from "@/components/primer/Skeleton";
import { SummaryBox } from "@/components/primer/SummaryBox";
import {
  useDashboardPortfolio,
  type PortfolioProject,
} from "@/features/dashboard/api/portfolio";
import { formatAbsoluteDate } from "@/lib/absoluteTime";
import { cn } from "@/lib/utils";

/**
 * The portfolio by team — who is carrying the risk.
 *
 * A project list answers "which project is worst". This answers "which team",
 * which is a question that needs an organisation, teams, and projects that
 * outlive a single scan. A tool that runs once against a directory has no
 * teams to group by.
 *
 * Not a colour-scale heatmap. Severity is an ordinal domain scale with fixed
 * meanings, not a continuous magnitude, so a cell names its worst grade with
 * the grade's shape and word and prints that grade's count. No cell is
 * filled with a risk colour (design-system principle 7): the colour sits on
 * the shape and the word only.
 *
 * The one distinction the design has to protect is that zero means two
 * different things. A project nobody has scanned and a project that came back
 * clean have identical numbers; only `scanned` separates them, and painting
 * them alike would tell the reader an unexamined project is fine.
 */

type Bucket = "critical" | "high" | "medium" | "low";

const BUCKETS: Bucket[] = ["critical", "high", "medium", "low"];

function worstBucket(project: PortfolioProject): Bucket | null {
  return BUCKETS.find((bucket) => project[bucket] > 0) ?? null;
}

function ProjectCell({
  project,
  unscannedLabel,
  cleanLabel,
  breakdown,
  unscannedTooltip,
}: {
  project: PortfolioProject;
  unscannedLabel: string;
  cleanLabel: string;
  breakdown: string;
  unscannedTooltip: string;
}) {
  const worst = worstBucket(project);
  const tone = !project.scanned ? "unscanned" : (worst ?? "clean");

  return (
    <Link
      to={`/projects/${project.project_id}`}
      data-testid={`portfolio-cell-${project.project_id}`}
      data-tone={tone}
      // The cell text and the tint both say "never scanned"; the tooltip has
      // to as well. "Critical 0 · High 0 · …" on an unmeasured project is a
      // positive claim that it was looked at and found empty — the exact
      // reading this component exists to prevent, surviving on the one
      // surface nobody thought to check.
      title={project.scanned ? breakdown : unscannedTooltip}
      className={cn(
        "flex min-w-0 items-center justify-between gap-2 rounded-md px-2 py-1.5",
        "text-sm transition-colors duration-fast ease-out-soft hover:bg-muted",
        "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
      )}
    >
      <span className="truncate">{project.project_name}</span>
      {!project.scanned ? (
        <span className="shrink-0 text-xs text-muted-foreground">
          {unscannedLabel}
        </span>
      ) : worst ? (
        <SeverityLabel
          severity={worst}
          count={project[worst]}
          quiet
          className="shrink-0"
        />
      ) : (
        <span className="shrink-0 text-xs text-muted-foreground">
          {cleanLabel}
        </span>
      )}
    </Link>
  );
}

export function PortfolioGrid() {
  const { t, i18n } = useTranslation("dashboard");
  const resolvedLocale = i18n.resolvedLanguage ?? i18n.language;
  const query = useDashboardPortfolio();

  if (query.isPending) {
    return (
      <SummaryBox
        title={t("portfolio.heading")}
        layout="body"
        source={t("portfolio.box_source")}
        data-testid="portfolio-loading"
      >
        <div className="space-y-3">
          {[0, 1].map((index) => (
            <Skeleton key={index} className="h-16" />
          ))}
        </div>
      </SummaryBox>
    );
  }

  // An empty grid and a failed one look identical once rendered, and only one
  // of them means "you have nothing to worry about".
  if (query.isError) {
    return (
      <SummaryBox
        title={t("portfolio.heading")}
        layout="body"
        source={t("portfolio.box_source")}
        data-testid="portfolio-error"
      >
        <p className="text-muted-foreground">{t("portfolio.error")}</p>
      </SummaryBox>
    );
  }

  const portfolio = query.data;

  return (
    <SummaryBox
      title={t("portfolio.heading")}
      layout="body"
      source={t("portfolio.box_source")}
      limit={t("portfolio.box_limit")}
      data-testid="portfolio-grid"
    >
      <div className="space-y-4">
        {portfolio.teams.length === 0 ? (
          <p className="text-sm text-muted-foreground" data-testid="portfolio-empty">
            {t("portfolio.empty")}
          </p>
        ) : null}

        {portfolio.teams.map((team) => (
          <div key={team.team_id} data-testid={`portfolio-team-${team.team_id}`}>
            {/* `truncate` needs `min-w-0` to bite on a flex child, and the
             *  count needs `shrink-0` so a long team name cannot squeeze it
             *  out of the row. Without both, a phone-width viewport gains a
             *  sideways scrollbar. */}
            <h3 className="mb-1 flex items-baseline gap-2 text-xs font-semibold text-muted-foreground">
              <Link
                to={`/groups/${team.team_id}`}
                className="min-w-0 truncate hover:text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2"
                data-testid={`portfolio-team-link-${team.team_id}`}
              >
                {team.team_name}
              </Link>
              <span className="shrink-0 tabular-nums font-normal">
                {t("portfolio.team_projects", { count: team.project_count })}
              </span>
            </h3>
            <div className="grid gap-x-4 gap-y-0.5 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
              {team.projects.map((project) => (
                <ProjectCell
                  key={project.project_id}
                  project={project}
                  unscannedLabel={t("portfolio.never_scanned")}
                  cleanLabel={t("portfolio.clean")}
                  breakdown={t("portfolio.breakdown", {
                    critical: project.critical,
                    high: project.high,
                    medium: project.medium,
                    low: project.low,
                    // B3: was a bare toLocaleDateString, so this date sat
                    // inside a Korean sentence in the browser's locale.
                    scanned: formatAbsoluteDate(
                      project.last_scan_at,
                      resolvedLocale,
                    ),
                  })}
                  unscannedTooltip={t("portfolio.never_scanned_hint")}
                />
              ))}
            </div>
            {team.projects.length < team.project_count ? (
              <p
                className="mt-2 text-xs text-muted-foreground"
                data-testid={`portfolio-team-truncated-${team.team_id}`}
              >
                {t("portfolio.team_truncated", {
                  shown: team.projects.length,
                  total: team.project_count,
                })}
              </p>
            ) : null}
          </div>
        ))}

        {/* Saying what was left out is not a footnote here: a grid showing the
         *  worst twelve reads exactly like a grid showing everything, and the
         *  conclusion the reader draws about the rest is opposite in each case. */}
        {portfolio.truncated ? (
          <p className="text-xs text-muted-foreground" data-testid="portfolio-truncated">
            {t("portfolio.truncated", {
              shown: portfolio.shown_project_count,
              total: portfolio.project_count,
              shownTeams: portfolio.shown_team_count,
              teams: portfolio.team_count,
            })}
          </p>
        ) : null}
      </div>
    </SummaryBox>
  );
}
