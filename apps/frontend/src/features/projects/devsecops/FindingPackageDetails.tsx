// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { AlertFillIcon, PersonIcon } from "@primer/octicons-react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import RelativeTime from "@/components/RelativeTime";
import { Skeleton } from "@/components/primer/Skeleton";
import { VulnerabilityStatusBadge } from "@/features/projects/components/VulnerabilityStatusBadge";

import { findingErrorMessage } from "./findingErrors";
import { useFindingDetail, type SecurityFindingItem } from "./findingsApi";
import { verdictBesideStatus, vulnerabilityDrawerPath } from "./findingVerdict";

interface Props {
  projectId: string;
  finding: SecurityFindingItem;
  /** The id of the region, named by the row's toggle (`aria-controls`). */
  id: string;
}

/**
 * The expanded part of an SCA or container row in the findings list (unit
 * 2b-16): the package, the version a portal scan found and the fixed one,
 * the status and the person's verdict, the deadline, and a link to the
 * finding's row on the Vulnerabilities tab.
 *
 * The versions and the link come from the finding's detail (`observations`,
 * the portal scans that saw it, newest first), read when the row opens; the
 * drawer reads the same query, so opening it after costs nothing.
 *
 * What the API returns decides what is shown. A finding of the secondary
 * source has no state here, so it shows none rather than a stale one. Before
 * a check's verdicts move to the findings layer there is one status; after,
 * the status is the lifecycle and the person's verdict sits beside it.
 */
export function FindingPackageDetails({ projectId, finding, id }: Props) {
  const { t, i18n } = useTranslation("devsecops");
  const detail = useFindingDetail(projectId, finding.id);
  // The newest observation of a SUCCEEDED scan: a re-run that failed before its
  // vulnerability stage keeps the earlier attempt's rows on the failed scan,
  // and those are not the package's current state.
  const newest =
    detail.data?.observations?.find((o) => o.scan_status === "succeeded") ??
    null;
  const verdict = verdictBesideStatus(finding);
  const versionValue = (value: string | null | undefined, empty: string) =>
    detail.isLoading ? (
      <Skeleton className="h-4 w-24" />
    ) : (
      <span className={value ? "font-mono text-xs" : "text-muted-foreground"}>
        {value ?? empty}
      </span>
    );

  return (
    <div
      id={id}
      className="grid gap-x-8 gap-y-3 px-3 py-3 text-sm md:grid-cols-2"
      data-testid="finding-package-details"
      data-verdict-cut-over={String(finding.verdict_cut_over === true)}
    >
      <dl className="grid grid-cols-[max-content_1fr] content-start gap-x-4 gap-y-1.5">
        <dt className="text-muted-foreground">
          {t("findings.package.package")}
        </dt>
        <dd
          className="break-all font-mono text-xs"
          data-testid="finding-package-purl"
        >
          {finding.package_purl ??
            finding.package_ref ??
            t("findings.drawer.none")}
        </dd>
        {finding.vulnerability_ref ? (
          <>
            <dt className="text-muted-foreground">
              {t("findings.drawer.vulnerability")}
            </dt>
            <dd className="font-mono text-xs">{finding.vulnerability_ref}</dd>
          </>
        ) : null}
        <dt className="text-muted-foreground">
          {t("findings.package.installed")}
        </dt>
        <dd data-testid="finding-package-installed">
          {versionValue(
            newest?.installed_version,
            t("findings.package.not_scanned"),
          )}
        </dd>
        <dt className="text-muted-foreground">{t("findings.package.fixed")}</dt>
        <dd data-testid="finding-package-fixed">
          {versionValue(
            newest?.fixed_version,
            newest
              ? t("findings.package.no_fix")
              : t("findings.package.not_scanned"),
          )}
        </dd>
      </dl>
      <dl className="grid grid-cols-[max-content_1fr] content-start gap-x-4 gap-y-1.5">
        {finding.secondary_source ? (
          <>
            <dt className="text-muted-foreground">
              {t("findings.package.status")}
            </dt>
            <dd
              className="text-xs text-muted-foreground"
              data-testid="finding-package-secondary"
            >
              {t("findings.package.secondary")}
            </dd>
          </>
        ) : (
          <>
            <dt className="text-muted-foreground">
              {finding.verdict_cut_over
                ? t("findings.package.lifecycle")
                : t("findings.package.status")}
            </dt>
            <dd data-testid="finding-package-status">
              {finding.status ? (
                <VulnerabilityStatusBadge status={finding.status} />
              ) : (
                <span className="text-xs text-muted-foreground">
                  {t("findings.status_none")}
                </span>
              )}
            </dd>
            {finding.verdict_cut_over ? (
              <>
                <dt className="inline-flex items-center gap-1 text-muted-foreground">
                  <PersonIcon size={12} aria-hidden />
                  {t("findings.package.verdict")}
                </dt>
                <dd
                  data-testid="finding-package-verdict"
                  data-verdict={finding.verdict_status ?? "new"}
                  data-differs={String(verdict !== null)}
                >
                  <VulnerabilityStatusBadge
                    status={finding.verdict_status ?? "new"}
                  />
                </dd>
              </>
            ) : null}
            {finding.resolved_at ? (
              <>
                <dt className="text-muted-foreground">
                  {t("findings.drawer.resolved")}
                </dt>
                <dd className="text-xs">
                  <RelativeTime
                    value={finding.resolved_at}
                    locale={i18n.resolvedLanguage}
                  />
                </dd>
              </>
            ) : null}
            {finding.reopened_count > 0 ? (
              <>
                <dt className="text-muted-foreground">
                  {t("findings.drawer.reopened")}
                </dt>
                <dd className="text-xs" data-testid="finding-package-reopened">
                  {t("findings.drawer.reopened_count", {
                    count: finding.reopened_count,
                  })}
                </dd>
              </>
            ) : null}
            <dt className="text-muted-foreground">
              {t("findings.package.deadline")}
            </dt>
            <dd className="text-xs" data-testid="finding-package-deadline">
              <Deadline finding={finding} />
            </dd>
          </>
        )}
      </dl>
      <div className="md:col-span-2" data-testid="finding-package-link">
        {detail.isLoading ? (
          <Skeleton className="h-4 w-48" />
        ) : detail.isError ? (
          <span className="text-xs text-muted-foreground">
            {findingErrorMessage(
              detail.error,
              t,
              "findings.package.load_failed",
            )}
          </span>
        ) : newest ? (
          <Link
            to={vulnerabilityDrawerPath(
              projectId,
              newest.vulnerability_finding_id,
            )}
            className="rounded-sm text-sm text-brand underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            data-testid="finding-package-open-vulnerability"
          >
            {t("findings.package.open_vulnerability")}
          </Link>
        ) : (
          <span className="text-xs text-muted-foreground">
            {t("findings.package.no_portal_row")}
          </span>
        )}
      </div>
    </div>
  );
}

/**
 * The deadline: the day, who set it, and whether it passed. The server
 * decided all three (`due_on`, `due_source`, `overdue`); nothing is worked
 * out here, so the label cannot disagree with the list's SLA filter.
 */
function Deadline({ finding }: { finding: SecurityFindingItem }) {
  const { t } = useTranslation("devsecops");
  // Stage 3-01: a date a person set while no SLA deadline applies (no
  // status, the secondary source, or a pause). Not an SLA: no overdue mark.
  const personDay =
    finding.manual_due_on != null ? (
      <span
        className="inline-flex items-center gap-1 text-muted-foreground"
        data-testid="finding-package-person-due"
        data-person-due-on={finding.manual_due_on}
        title={t("findings.package.person_due_tooltip")}
      >
        <PersonIcon size={12} aria-hidden />
        {t("findings.package.person_due")}{" "}
        <span className="font-mono">{finding.manual_due_on}</span>
      </span>
    ) : null;
  if (finding.sla_paused) {
    return (
      <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-1">
        <span className="text-muted-foreground">
          {t("findings.package.paused")}
        </span>
        {personDay}
      </span>
    );
  }
  if (finding.due_on == null) {
    return (
      personDay ?? (
        <span className="text-muted-foreground">{t("findings.drawer.none")}</span>
      )
    );
  }
  return (
    <span
      className="inline-flex flex-wrap items-center gap-x-2 gap-y-1"
      data-due-source={finding.due_source ?? undefined}
      data-overdue={String(finding.overdue === true)}
    >
      <span className="font-mono">{finding.due_on}</span>
      {finding.due_source === "manual" ? (
        <span
          className="inline-flex items-center gap-1 text-muted-foreground"
          data-testid="finding-package-due-manual"
        >
          <PersonIcon size={12} aria-hidden />
          {t("findings.package.due_manual")}
        </span>
      ) : null}
      {finding.overdue ? (
        <span
          className="inline-flex items-center gap-1 font-semibold"
          data-testid="finding-package-overdue"
        >
          <AlertFillIcon
            size={12}
            aria-hidden
            className="text-status-danger-foreground"
          />
          {t("findings.package.overdue")}
        </span>
      ) : null}
    </span>
  );
}
