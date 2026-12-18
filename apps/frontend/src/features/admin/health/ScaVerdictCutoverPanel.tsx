// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * ScaVerdictCutoverPanel: where the vulnerability verdicts live (stage 2b).
 *
 * Every project and package gate (a "pair") moves its SCA or container
 * verdicts from the scan rows to the finding layer once, by the cutover beat
 * or the cutover script. The operator needs four answers from it, one box
 * each, in the order they act on them:
 *
 * 1. How many pairs are moved, and why the rest are not (one count row per
 *    state, the same counts as the `bomlens_portal_sca_verdict_pairs` metric
 *    and `--check`).
 * 2. Which projects wait for a current default branch scan (none, or only
 *    stale ones): the fix is a setting a person changes or a new scan, so
 *    each row opens that project's Settings.
 *
 * Above the boxes after the first: whether the beat is armed (stage 2b-12b;
 * it moves nothing until an operator's full `--dry-run`).
 * 3. Which pairs the beat keeps rolling back for running out of time: at the
 *    streak limit they need the script with `--pair-seconds 0`.
 * 4. The daily consistency check's last result: all zero on a healthy
 *    installation, so a non-zero kind is the signal.
 *
 * Counts sit in count rows, not number cards (design-system decision of
 * 2026-12-14). Rows without a list that holds exactly their items open
 * nothing. Project ids are shown where the API has no name.
 *
 * Under the state rows, one count row for the moved pairs that were
 * finalized (stage 2b-16b), and a warning while any two-person request still
 * names a scan's finding row (the next release drops that column).
 *
 * e2e anchors: root `data-testid="sca-verdict-cutover-panel"` with
 * `data-states-enabled`, a count row per state `sca-verdict-pair-<state>`,
 * `sca-verdict-finalized`, `sca-verdict-old-kind-approvals`,
 * `sca-verdict-armed` or `sca-verdict-not-armed`, a
 * row per kind `sca-verdict-consistency-<kind>` with raw `data-count`.
 */
import {
  AlertIcon,
  ArrowSwitchIcon,
  CheckCircleIcon,
  ChevronRightIcon,
  ClockIcon,
  GitBranchIcon,
  type Icon,
  UploadIcon,
} from "@primer/octicons-react";
import { useTranslation } from "react-i18next";

import { Alert, AlertDescription } from "@/components/primer/alert";
import { Notice } from "@/components/primer/Notice";
import { Skeleton } from "@/components/primer/Skeleton";
import { SummaryBox } from "@/components/primer/SummaryBox";
import { SummaryCountRow } from "@/components/primer/SummaryCountRow";
import { SummaryRowLink } from "@/components/primer/SummaryRowLink";
import {
  SCA_VERDICT_CONSISTENCY_KINDS,
  SCA_VERDICT_PAIR_STATES,
  type ScaVerdictCutoverStatus,
  type ScaVerdictPairState,
} from "@/features/admin/health/api/adminScaVerdictCutoverApi";
import { useScaVerdictCutover } from "@/features/admin/health/api/useScaVerdictCutover";
import { adminErrorMessageKey } from "@/features/admin/lib/adminErrorMessage";
import { formatAbsoluteTime } from "@/lib/absoluteTime";

const STATE_ICON: Record<ScaVerdictPairState, Icon> = {
  cut_over: CheckCircleIcon,
  pending: ClockIcon,
  unlinked_rows: AlertIcon,
  no_baseline_scan: GitBranchIcon,
  stale_baseline_scan: GitBranchIcon,
  upload_only: UploadIcon,
  no_unit_target: AlertIcon,
  units_held: AlertIcon,
  states_disabled: AlertIcon,
  unit_already_judged: ArrowSwitchIcon,
};

function settingsLink(projectId: string): string {
  return `/projects/${encodeURIComponent(projectId)}?tab=settings`;
}

function projectLink(projectId: string): string {
  return `/projects/${encodeURIComponent(projectId)}`;
}

export function ScaVerdictCutoverPanel() {
  const { t } = useTranslation("admin");
  const { data, isLoading, isError, error } = useScaVerdictCutover();

  if (isLoading) {
    return (
      <section
        className="rounded-md border bg-card p-4"
        data-testid="sca-verdict-cutover-panel"
        data-status="loading"
      >
        <Skeleton className="h-5 w-56" />
        <Skeleton className="mt-3 h-24 w-full" />
      </section>
    );
  }
  if (isError || data == null) {
    return (
      <section
        className="rounded-md border bg-card p-4"
        data-testid="sca-verdict-cutover-panel"
        data-status="error"
      >
        <h2 className="text-sm font-semibold">{t("admin.sca_cutover.title")}</h2>
        <Alert variant="destructive" className="mt-3">
          <AlertDescription>{t(adminErrorMessageKey(error))}</AlertDescription>
        </Alert>
      </section>
    );
  }
  return <CutoverBoxes status={data} />;
}

export function CutoverBoxes({ status }: { status: ScaVerdictCutoverStatus }) {
  const { t, i18n } = useTranslation("admin");
  const left = SCA_VERDICT_PAIR_STATES.filter((s) => s !== "cut_over").reduce(
    (sum, s) => sum + (status.pairs[s] ?? 0),
    0,
  );
  // Stage 2b-16b: finalized pairs are among the moved ones; one count row
  // says how many, the reasons are the script's --check.
  const finalized = Object.values(status.finalized ?? {}).reduce((sum, n) => sum + (n ?? 0), 0);
  const budget = status.time_budget_pairs;
  const consistency = status.consistency;

  return (
    <div
      className="flex flex-col gap-4"
      data-testid="sca-verdict-cutover-panel"
      data-status="ready"
      data-states-enabled={status.states_enabled ? "true" : "false"}
    >
      <SummaryBox
        title={t("admin.sca_cutover.title")}
        subtitle={t("admin.sca_cutover.subtitle", { count: left })}
        source={t("admin.sca_cutover.source")}
        data-testid="sca-verdict-pairs"
      >
        {SCA_VERDICT_PAIR_STATES.map((state) => (
          <SummaryCountRow
            key={state}
            icon={STATE_ICON[state]}
            label={t(`admin.sca_cutover.state.${state}.label`)}
            description={t(`admin.sca_cutover.state.${state}.description`)}
            count={status.pairs[state] ?? 0}
            data-testid={`sca-verdict-pair-${state}`}
          />
        ))}
        <SummaryCountRow
          icon={CheckCircleIcon}
          label={t("admin.sca_cutover.finalized.label")}
          description={t("admin.sca_cutover.finalized.description")}
          count={finalized}
          data-testid="sca-verdict-finalized"
        />
      </SummaryBox>

      {status.old_kind_approvals > 0 ? (
        <Notice tone="warning" data-testid="sca-verdict-old-kind-approvals">
          {t("admin.sca_cutover.old_kind_approvals", { total: status.old_kind_approvals })}
        </Notice>
      ) : null}

      {status.arming != null ? (
        <p className="text-xs text-muted-foreground" data-testid="sca-verdict-armed">
          {t("admin.sca_cutover.armed", {
            when: formatAbsoluteTime(status.arming.armed_at, i18n.language),
            operator: status.arming.operator,
          })}
        </p>
      ) : (
        <Notice tone="warning" data-testid="sca-verdict-not-armed">
          {t("admin.sca_cutover.not_armed")}
        </Notice>
      )}

      {!status.states_enabled ? (
        <Notice tone="warning" data-testid="sca-verdict-states-disabled">
          {t("admin.sca_cutover.states_disabled")}
        </Notice>
      ) : null}

      {status.default_branch_needed_total > 0 ? (
        <SummaryBox
          title={t("admin.sca_cutover.default_branch.title")}
          subtitle={t("admin.sca_cutover.default_branch.subtitle", {
            count: status.default_branch_needed_total,
          })}
          limit={
            status.default_branch_needed_total > status.default_branch_needed.length
              ? t("admin.sca_cutover.default_branch.limit", {
                  shown: status.default_branch_needed.length,
                })
              : undefined
          }
          data-testid="sca-verdict-default-branch"
        >
          {status.default_branch_needed.map((item) => (
            <li
              key={`${item.project_id}-${item.check_type}`}
              data-testid="sca-verdict-default-branch-row"
              data-project-id={item.project_id}
              data-gate={item.check_type}
            >
              <SummaryRowLink to={settingsLink(item.project_id)}>
                <span className="inline-flex shrink-0 text-muted-foreground">
                  <GitBranchIcon size={16} aria-hidden />
                </span>
                <span className="min-w-0 flex-1">
                  <span className="block truncate">{item.project_name}</span>
                  <span className="block text-xs text-muted-foreground">
                    {t(
                      item.state === "stale_baseline_scan"
                        ? "admin.sca_cutover.default_branch.row_stale"
                        : "admin.sca_cutover.default_branch.row",
                      {
                      gate: t(`admin.sca_cutover.gate.${item.check_type}`),
                        branch: item.default_branch ?? "main",
                      },
                    )}
                  </span>
                </span>
                <span className="inline-flex shrink-0 text-muted-foreground">
                  <ChevronRightIcon size={16} aria-hidden />
                </span>
              </SummaryRowLink>
            </li>
          ))}
        </SummaryBox>
      ) : null}

      {budget != null && budget.length > 0 ? (
        <SummaryBox
          title={t("admin.sca_cutover.time_budget.title")}
          subtitle={t("admin.sca_cutover.time_budget.subtitle", {
            limit: status.time_budget_streak_limit,
          })}
          data-testid="sca-verdict-time-budget"
        >
          {budget.map((item) => {
            const stuck = item.passes >= status.time_budget_streak_limit;
            return (
              <SummaryCountRow
                key={`${item.project_id}-${item.check_type}`}
                icon={stuck ? AlertIcon : ClockIcon}
                label={<span className="break-all font-mono text-xs">{item.project_id}</span>}
                description={t(
                  stuck
                    ? "admin.sca_cutover.time_budget.row_stuck"
                    : "admin.sca_cutover.time_budget.row",
                  { gate: t(`admin.sca_cutover.gate.${item.check_type}`) },
                )}
                count={item.passes}
                to={projectLink(item.project_id)}
                data-testid="sca-verdict-time-budget-row"
              />
            );
          })}
        </SummaryBox>
      ) : null}

      <SummaryBox
        title={t("admin.sca_cutover.consistency.title")}
        subtitle={
          consistency != null
            ? t("admin.sca_cutover.consistency.checked_at", {
                when: formatAbsoluteTime(consistency.checked_at, i18n.language),
              })
            : undefined
        }
        layout={consistency == null ? "body" : "list"}
        limit={
          consistency != null && consistency.pairs_total > consistency.pairs.length
            ? t("admin.sca_cutover.consistency.limit", { shown: consistency.pairs.length })
            : undefined
        }
        data-testid="sca-verdict-consistency"
      >
        {consistency == null ? (
          <p className="text-sm text-muted-foreground" data-testid="sca-verdict-consistency-none">
            {t("admin.sca_cutover.consistency.none")}
          </p>
        ) : (
          <>
            {SCA_VERDICT_CONSISTENCY_KINDS.map((kind) => (
              <SummaryCountRow
                key={kind}
                icon={(consistency.defects[kind] ?? 0) > 0 ? AlertIcon : CheckCircleIcon}
                label={t(`admin.sca_cutover.consistency.kind.${kind}`)}
                count={consistency.defects[kind] ?? 0}
                data-testid={`sca-verdict-consistency-${kind}`}
              />
            ))}
            {consistency.pairs.map((pair) => {
              const total = Object.values(pair.counts).reduce((a, b) => a + (b ?? 0), 0);
              return (
                <SummaryCountRow
                  key={`${pair.project_id}-${pair.check_type}`}
                  icon={AlertIcon}
                  label={<span className="break-all font-mono text-xs">{pair.project_id}</span>}
                  description={t(`admin.sca_cutover.gate.${pair.check_type}`)}
                  count={total}
                  to={projectLink(pair.project_id)}
                  data-testid="sca-verdict-consistency-pair"
                />
              );
            })}
          </>
        )}
      </SummaryBox>
    </div>
  );
}
