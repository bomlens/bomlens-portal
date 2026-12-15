// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Projects by the six checks, grouped by team. Each cell is the check's
 * applicability state with its icon and label, so no state is told by
 * colour alone. Filters narrow what the response already holds; the
 * response is capped server-side and the page says so above the table.
 */
import { Select } from "@primer/react";
import { useMemo, useState } from "react";
import { Trans, useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import RelativeTime from "@/components/RelativeTime";
import { FilterChips } from "@/components/primer/FilterChips";
import { Input } from "@/components/primer/Input";
import { Label } from "@/components/primer/Label";
import { GateStateLabel } from "@/features/projects/devsecops/labels";
import { CHECK_TYPES } from "@/features/projects/devsecops/vocabulary";
import { cn } from "@/lib/utils";

import type { DashboardProject, DashboardTeam, DashboardTotals } from "./api";
import {
  APPLICABILITY_STATES,
  MATURITY_BUCKETS,
  projectBucket,
  type ApplicabilityState,
  type MaturityFilter,
} from "./vocabulary";

const SEGMENTS = [1, 2, 3, 4] as const;
const COLUMN_COUNT = 3 + CHECK_TYPES.length;

/** A four segment meter and the level name; the meter is decoration. */
export function MaturityCell({ maturity }: { maturity: DashboardProject["maturity"] }) {
  const { t } = useTranslation("devsecops");
  const na = maturity.not_applicable_in_level.length;
  return (
    <span className="flex flex-col gap-1">
      <span aria-hidden className="flex gap-0.5">
        {SEGMENTS.map((segment) => (
          <span
            key={segment}
            className={cn(
              "h-1.5 w-4 rounded-sm",
              segment <= maturity.level ? "bg-muted-foreground" : "bg-muted",
            )}
          />
        ))}
      </span>
      <span className="text-xs" data-testid="devsecops-matrix-level">
        {t(`maturity.level_${maturity.level}`)}
        {na > 0 ? (
          <span className="block text-muted-foreground">
            {t("maturity.with_not_applicable", { count: na })}
          </span>
        ) : null}
      </span>
    </span>
  );
}

function newestSuccess(project: DashboardProject): string | null {
  let newest: string | null = null;
  for (const cell of project.cells) {
    if (cell.last_success_at && (!newest || cell.last_success_at > newest)) {
      newest = cell.last_success_at;
    }
  }
  return newest;
}

type StateFilter = "all" | ApplicabilityState;

export interface CheckMatrixProps {
  teams: DashboardTeam[];
  appliedWindowDays: number;
  totals: DashboardTotals;
  /** The maturity filter lives on the page, so the distribution can set it. */
  level: MaturityFilter;
  onLevelChange: (level: MaturityFilter) => void;
}

export function CheckMatrix({
  teams,
  appliedWindowDays,
  totals,
  level,
  onLevelChange,
}: CheckMatrixProps) {
  const { t, i18n } = useTranslation("devsecops");
  const [query, setQuery] = useState("");
  const [teamId, setTeamId] = useState("all");
  const [state, setState] = useState<StateFilter>("all");

  // Rows narrowed by everything except the check state, grouped by team:
  // the state chips count from here, so a chip's count is exactly the rows
  // it leaves on screen.
  const base = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return teams
      .filter((team) => teamId === "all" || team.team_id === teamId)
      .map((team) => ({
        team,
        projects: team.projects.filter(
          (project) =>
            (!needle || project.project_name.toLowerCase().includes(needle)) &&
            (level === "all" || projectBucket(project.maturity) === level),
        ),
      }));
  }, [teams, query, teamId, level]);

  const stateCounts = useMemo(() => {
    const counts = { all: 0 } as Record<StateFilter, number>;
    for (const value of APPLICABILITY_STATES) counts[value] = 0;
    for (const group of base) {
      for (const project of group.projects) {
        counts.all += 1;
        for (const value of APPLICABILITY_STATES) {
          if (project.cells.some((cell) => cell.state === value)) counts[value] += 1;
        }
      }
    }
    return counts;
  }, [base]);

  const filtered = useMemo(
    () =>
      base
        .map((group) => ({
          team: group.team,
          projects:
            state === "all"
              ? group.projects
              : group.projects.filter((project) =>
                  project.cells.some((cell) => cell.state === state),
                ),
        }))
        .filter((group) => group.projects.length > 0),
    [base, state],
  );

  const shown = filtered.reduce((sum, group) => sum + group.projects.length, 0);
  const filtering = query.trim() !== "" || teamId !== "all" || level !== "all" || state !== "all";
  const coverage =
    totals.applicable_cell_count > 0
      ? new Intl.NumberFormat(i18n.resolvedLanguage, { style: "percent" }).format(
          totals.applied_cell_count / totals.applicable_cell_count,
        )
      : null;

  return (
    <section
      aria-labelledby="devsecops-matrix-title"
      className="rounded-md border bg-background"
      data-testid="devsecops-matrix-section"
    >
      <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1 rounded-t-md border-b bg-muted px-4 py-3">
        <h2 id="devsecops-matrix-title" className="text-sm font-semibold">
          {t("portfolio.matrix.title")}
        </h2>
        <p
          className="text-sm text-muted-foreground"
          data-testid="devsecops-matrix-coverage"
          data-applied={totals.applied_cell_count}
          data-applicable={totals.applicable_cell_count}
        >
          {coverage === null ? (
            t("portfolio.matrix.coverage_none")
          ) : (
            <Trans
              t={t}
              i18nKey="portfolio.matrix.coverage"
              values={{
                rate: coverage,
                applied: totals.applied_cell_count,
                applicable: totals.applicable_cell_count,
                excluded: totals.not_applicable_cell_count,
              }}
              components={{ n: <span className="tabular-nums" /> }}
            />
          )}
        </p>
        <p className="w-full text-xs text-muted-foreground">
          {t("portfolio.matrix.basis", { days: appliedWindowDays })}
        </p>
      </div>

      <div className="flex flex-wrap items-end gap-3 px-4 pt-3">
        <div className="flex flex-col gap-1">
          <Label htmlFor="devsecops-filter-query" className="text-xs text-muted-foreground">
            {t("portfolio.filter.query")}
          </Label>
          <Input
            id="devsecops-filter-query"
            type="search"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            className="w-44"
            data-testid="devsecops-filter-query"
          />
        </div>
        <div className="flex flex-col gap-1">
          <Label htmlFor="devsecops-filter-team" className="text-xs text-muted-foreground">
            {t("portfolio.filter.team")}
          </Label>
          <Select
            id="devsecops-filter-team"
            value={teamId}
            onChange={(event) => setTeamId(event.target.value)}
            data-testid="devsecops-filter-team"
          >
            <Select.Option value="all">{t("portfolio.filter.all_teams")}</Select.Option>
            {teams.map((team) => (
              <Select.Option key={team.team_id} value={team.team_id}>
                {team.team_name}
              </Select.Option>
            ))}
          </Select>
        </div>
        <div className="flex flex-col gap-1">
          <Label htmlFor="devsecops-filter-level" className="text-xs text-muted-foreground">
            {t("portfolio.filter.level")}
          </Label>
          <Select
            id="devsecops-filter-level"
            value={level}
            onChange={(event) => onLevelChange(event.target.value as MaturityFilter)}
            data-testid="devsecops-filter-level"
          >
            <Select.Option value="all">{t("portfolio.filter.all_levels")}</Select.Option>
            {MATURITY_BUCKETS.map((value) => (
              <Select.Option key={value} value={value}>
                {t(`portfolio.distribution.${value}`)}
              </Select.Option>
            ))}
          </Select>
        </div>
      </div>

      <div className="px-4 py-3">
        <FilterChips<StateFilter>
          label={t("portfolio.filter.state")}
          value={state}
          onChange={setState}
          options={[
            { value: "all", label: t("portfolio.filter.all_projects"), count: stateCounts.all },
            ...APPLICABILITY_STATES.map((value) => ({
              value,
              label: t(`state.${value}`),
              count: stateCounts[value],
            })),
          ]}
          data-testid="devsecops-state-chip"
        />
        {/* The chips carry the counts on screen; this line only tells a
            screen reader how many rows a filter change left. */}
        <span className="sr-only" data-testid="devsecops-matrix-count" aria-live="polite">
          {t("portfolio.filter.count", { count: shown })}
        </span>
      </div>

      <p className="px-4 pb-2 text-xs text-muted-foreground" data-testid="devsecops-legend">
        {t("portfolio.matrix.legend")}
      </p>

      <div className="overflow-x-auto border-t">
        <table className="w-full min-w-[1040px] text-sm" data-testid="devsecops-matrix">
          <caption className="sr-only">{t("portfolio.matrix.caption")}</caption>
          <thead>
            <tr className="border-b text-left text-xs font-semibold text-muted-foreground">
              <th scope="col" className="sticky left-0 z-10 bg-background px-3 py-2">
                {t("portfolio.matrix.project")}
              </th>
              <th scope="col" className="px-3 py-2">
                {t("portfolio.matrix.maturity")}
              </th>
              {CHECK_TYPES.map((check) => (
                <th key={check} scope="col" className="px-2 py-2">
                  {t(`check.${check}`)}
                </th>
              ))}
              <th scope="col" className="px-3 py-2">
                {t("portfolio.matrix.last_success")}
              </th>
            </tr>
          </thead>
          {filtered.map(({ team, projects }) => (
            <tbody key={team.team_id} data-testid={`devsecops-team-${team.team_id}`}>
              <tr className="border-b bg-muted/40">
                <th
                  scope="rowgroup"
                  colSpan={COLUMN_COUNT}
                  className="px-3 py-2 text-left text-xs font-semibold"
                >
                  {team.team_name}{" "}
                  <span className="font-normal text-muted-foreground">
                    {t("portfolio.matrix.team_projects", { count: team.project_count })}
                  </span>
                  {!filtering && team.projects.length < team.project_count ? (
                    <span
                      className="ml-2 font-normal text-muted-foreground"
                      data-testid={`devsecops-team-truncated-${team.team_id}`}
                    >
                      {t("portfolio.matrix.team_truncated", {
                        shown: team.projects.length,
                        total: team.project_count,
                      })}
                    </span>
                  ) : null}
                </th>
              </tr>
              {projects.map((project) => (
                <MatrixRow key={project.project_id} project={project} />
              ))}
            </tbody>
          ))}
        </table>
        {filtered.length === 0 ? (
          <p className="px-4 py-6 text-center text-sm text-muted-foreground" data-testid="devsecops-matrix-no-match">
            {t("portfolio.filter.no_match")}
          </p>
        ) : null}
      </div>
    </section>
  );
}

function MatrixRow({ project }: { project: DashboardProject }) {
  const { t } = useTranslation("devsecops");
  const newest = newestSuccess(project);
  const byCheck = new Map(project.cells.map((cell) => [cell.check_type, cell]));
  return (
    <tr
      className="h-10 border-b last:border-0"
      data-testid={`devsecops-row-${project.project_id}`}
      data-level={project.maturity.level}
    >
      <th scope="row" className="sticky left-0 z-10 bg-background px-3 py-2 text-left font-normal">
        <Link
          to={`/projects/${project.project_id}?tab=devsecops`}
          className="hover:underline focus-visible:underline"
        >
          {project.project_name}
        </Link>
      </th>
      <td className="px-3 py-2">
        <MaturityCell maturity={project.maturity} />
      </td>
      {CHECK_TYPES.map((check) => {
        const cell = byCheck.get(check);
        return (
          <td
            key={check}
            className="px-2 py-2"
            data-testid={`devsecops-cell-${project.project_id}-${check}`}
            data-state={cell?.state}
          >
            {cell ? <GateStateLabel state={cell.state} /> : null}
          </td>
        );
      })}
      <td className="px-3 py-2 text-xs">
        {newest ? <RelativeTime value={newest} /> : (
          <span className="text-muted-foreground">{t("portfolio.matrix.no_success")}</span>
        )}
      </td>
    </tr>
  );
}
