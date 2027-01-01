// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * One stored gate verdict (`/projects/:id/gate-verdicts/:verdictId`, unit
 * 4-17): the result per gate, the findings an exception released, links to the
 * findings of a failing gate, and the other verdicts of the commit.
 *
 * A verdict that does not exist, is another project's, or is hidden from the
 * reader draws the same not-found page as an unknown address, as does a server
 * without verdicts.
 */
import { ChevronLeftIcon, InfoIcon } from "@primer/octicons-react";
import { useTranslation } from "react-i18next";
import { Link, useParams } from "react-router-dom";

import RelativeTime from "@/components/RelativeTime";
import { SeverityLabel } from "@/components/primer/SeverityLabel";
import { Skeleton } from "@/components/primer/Skeleton";
import { StatusPill } from "@/components/primer/status-pill";
import { TableFrame } from "@/components/primer/TableFrame";
import { useAbout } from "@/features/about/api/useAbout";
import { LoadError } from "@/features/devsecops/LoadError";
import { useDocumentTitle } from "@/hooks/useDocumentTitle";
import { NotFoundPage } from "@/pages/NotFoundPage";

import { ExceptedMark } from "./ExceptedMark";
import { findingLinks } from "./findingLinks";
import { shortSha } from "./shortSha";
import { OverallLabel } from "./verdictLabels";
import { gateStateKey, plainReason } from "./verdictReason";
import {
  useGateVerdict,
  useGateVerdicts,
  isVerdictNotFound,
  type VerdictCheck,
  type VerdictDetail,
} from "./verdictsApi";
import { VerdictTable } from "./VerdictTable";

const COUNT_ORDER = ["critical", "high", "medium", "low", "info", "unknown"] as const;
const HISTORY_SIZE = 50;

function GateRow({
  projectId,
  check,
  findingsOn,
}: {
  projectId: string;
  check: VerdictCheck;
  findingsOn: boolean;
}) {
  const { t } = useTranslation("devsecops");
  const links = findingLinks(projectId, check, findingsOn);
  // The stored `overall` and the commit status follow the commit status mode,
  // which `warn`, `observe` and a capped upload gate do not have as `block`.
  const decides = check.policy.commit_status_enforcement_mode === "block";
  const open = COUNT_ORDER.filter((severity) => check.counts[severity] > 0);
  return (
    <tr
      className="border-b align-top last:border-b-0"
      data-testid="verdict-gate"
      data-check={check.check_type}
      data-state={check.state}
      data-failed={decides && check.verdict === "fail"}
    >
      <th scope="row" className="px-3 py-2 text-left font-semibold">
        {t(`check.${check.check_type}`)}
      </th>
      <td className="px-3 py-2">
        <div className="flex flex-col items-start gap-1">
          {decides || check.verdict === "pass" ? (
            <OverallLabel value={check.verdict} />
          ) : (
            <StatusPill tone="neutral" icon={InfoIcon} data-testid="verdict-not-deciding">
              {t(`verdicts.not_deciding.${check.verdict}`)}
            </StatusPill>
          )}
          <span className="text-xs text-muted-foreground">
            {t(`verdicts.gate_state.${gateStateKey(check)}`)}
          </span>
          {check.reason_codes.map((code) => (
            <span key={code} className="text-xs text-muted-foreground">
              {t(`verdicts.reason.${code}`, {
                defaultValue: code,
                excluded: check.excluded_component_count,
              })}
            </span>
          ))}
        </div>
      </td>
      <td className="px-3 py-2">
        <span>{t(`verdicts.mode.${check.policy.enforcement_mode}`)}</span>
        <span className="block text-xs text-muted-foreground">
          {t("verdicts.blocks_at", {
            severity: t(`common:risk.${check.policy.block_severity}`),
          })}
        </span>
        {check.policy.block_priority ? (
          <span className="block text-xs text-muted-foreground">
            {t("verdicts.blocks_at_priority", {
              priority: t(`priority:tier.${check.policy.block_priority}`),
            })}
          </span>
        ) : null}
        {check.policy.commit_status_enforcement_mode !== check.policy.enforcement_mode ? (
          <span className="block text-xs text-muted-foreground">
            {t("verdicts.status_mode", {
              mode: t(`verdicts.mode.${check.policy.commit_status_enforcement_mode}`),
            })}
          </span>
        ) : null}
      </td>
      <td className="px-3 py-2">
        <div className="flex flex-wrap items-center gap-2">
          {open.length === 0 ? <span>-</span> : null}
          {open.map((severity) => (
            <SeverityLabel
              key={severity}
              severity={severity}
              count={check.counts[severity]}
              plain
            />
          ))}
        </div>
        <ExceptedMark count={check.excepted_count} />
      </td>
      <td className="px-3 py-2">
        <div className="flex flex-col items-start gap-1">
          {links.map((link) => (
            <div key={link.kind}>
              <Link
                to={link.to}
                className="underline underline-offset-2"
                data-testid={`verdict-link-${link.kind}`}
              >
                {t(`verdicts.link.${link.kind}`)}
              </Link>
              <span
                className="block max-w-xs text-xs text-muted-foreground"
                data-testid={`verdict-note-${link.kind}`}
              >
                {t(`verdicts.link_note.${link.kind}`)}
              </span>
            </div>
          ))}
        </div>
      </td>
    </tr>
  );
}

function History({ verdict }: { verdict: VerdictDetail }) {
  const { t } = useTranslation("devsecops");
  const query = useGateVerdicts(verdict.project_id, {
    page: 1,
    page_size: HISTORY_SIZE,
    commit_sha: verdict.commit_sha,
  });
  return (
    <section aria-labelledby="verdict-history-title" className="space-y-2">
      <h2 id="verdict-history-title" className="text-base font-semibold">
        {t("verdicts.history")}
      </h2>
      {query.isError ? (
        <LoadError
          error={query.error}
          action="load_failed"
          onRetry={() => void query.refetch()}
          testId="verdict-history-error"
        />
      ) : !query.data ? (
        <Skeleton className="h-16 w-full" />
      ) : (
        <>
          <VerdictTable
            items={query.data.items}
            currentId={verdict.id}
            testId="verdict-history"
          />
          {query.data.total > query.data.items.length ? (
            <p className="text-xs text-muted-foreground">
              {t("verdicts.history_limited", { count: query.data.items.length })}
            </p>
          ) : null}
        </>
      )}
    </section>
  );
}

export function GateVerdictPage() {
  const { t } = useTranslation("devsecops");
  const { id: projectId = "", verdictId = "" } = useParams<{
    id: string;
    verdictId: string;
  }>();
  const about = useAbout();
  const enabled = about.data?.features?.gate_verdicts === true;
  const findingsOn = about.data?.features?.security_finding_states === true;
  const query = useGateVerdict(projectId, verdictId, enabled);
  const verdict = query.data;
  useDocumentTitle(
    t("verdicts.title"),
    verdict ? shortSha(verdict.commit_sha) : undefined,
  );

  if (about.isSuccess && !enabled) return <NotFoundPage />;
  if (query.isError && isVerdictNotFound(query.error)) return <NotFoundPage />;
  if (query.isError || about.isError) {
    return (
      <div className="p-6">
        <h1 className="sr-only">{t("verdicts.title")}</h1>
        <LoadError
          error={query.error ?? about.error}
          action="load_failed"
          onRetry={() => void (about.isError ? about.refetch() : query.refetch())}
          testId="verdict-error"
        />
      </div>
    );
  }
  if (!verdict) {
    return (
      <div className="space-y-3 p-6" aria-busy="true" data-testid="verdict-loading">
        <h1 className="sr-only">{t("verdicts.title")}</h1>
        <Skeleton className="h-12 w-full" />
        <Skeleton className="h-64 w-full" />
      </div>
    );
  }

  return (
    <div className="space-y-6 p-4 sm:p-6" data-testid="verdict-page" data-overall={verdict.overall}>
      <div className="space-y-2">
        <Link
          to={`/projects/${projectId}?tab=devsecops&view=verdicts`}
          className="inline-flex items-center gap-1 text-sm underline underline-offset-2"
          data-testid="verdict-back"
        >
          <ChevronLeftIcon size={16} aria-hidden />
          {t("verdicts.back")}
        </Link>
        <div className="flex flex-wrap items-center gap-3">
          <h1 className="text-xl font-semibold">
            {t("verdicts.heading", { sha: shortSha(verdict.commit_sha) })}
          </h1>
          <OverallLabel value={verdict.overall} />
          <ExceptedMark count={verdict.excepted_count} />
        </div>
        {!verdict.is_head ? (
          <p className="text-sm text-muted-foreground" data-testid="verdict-superseded">
            {t("verdicts.superseded_note")}
          </p>
        ) : null}
        <p className="text-sm" data-testid="verdict-reason">
          {plainReason(verdict, t)}
        </p>
        {verdict.reevaluation_note ? (
          <p
            className="text-sm text-muted-foreground"
            data-testid="verdict-reevaluation-note"
            data-note={verdict.reevaluation_note}
          >
            {t(`verdicts.reevaluation_note.${verdict.reevaluation_note}`)}
          </p>
        ) : null}
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
          <dt className="text-muted-foreground">{t("verdicts.field.commit")}</dt>
          <dd className="break-all font-mono">{verdict.commit_sha}</dd>
          <dt className="text-muted-foreground">{t("verdicts.field.ref")}</dt>
          <dd className="break-all" data-testid="verdict-ref">
            {verdict.ref ? (
              <span className="font-mono">{verdict.ref}</span>
            ) : (
              t("verdicts.no_ref")
            )}
          </dd>
          {(verdict.asked_refs?.length ?? 0) > 1 ? (
            <>
              <dt className="text-muted-foreground">{t("verdicts.field.asked_refs")}</dt>
              <dd data-testid="verdict-asked-refs">
                <ul>
                  {verdict.asked_refs?.map((ref) => (
                    <li key={ref ?? ""} className="break-all">
                      {ref ? (
                        <span className="font-mono">{ref}</span>
                      ) : (
                        t("verdicts.asked_without_ref")
                      )}
                    </li>
                  ))}
                </ul>
                <p className="text-muted-foreground">{t("verdicts.asked_refs_note")}</p>
              </dd>
            </>
          ) : null}
          <dt className="text-muted-foreground">{t("verdicts.field.status_name")}</dt>
          <dd className="break-all font-mono">{verdict.status_name}</dd>
          <dt className="text-muted-foreground">{t("verdicts.field.posted")}</dt>
          <dd data-testid="verdict-delivery" data-state={verdict.delivery_state}>
            {t(`verdicts.delivery.${verdict.delivery_state}`)}
            {verdict.reason
              ? `: ${t(`verdicts.delivery_reason.${verdict.reason}`, { defaultValue: verdict.reason })}`
              : null}
          </dd>
          {verdict.description ? (
            <>
              <dt className="text-muted-foreground">{t("verdicts.field.description")}</dt>
              <dd>{verdict.description}</dd>
            </>
          ) : null}
          <dt className="text-muted-foreground">{t("verdicts.field.judged")}</dt>
          <dd>
            <RelativeTime value={verdict.created_at} />
          </dd>
          {verdict.evidence_scan_id ? (
            <>
              <dt className="text-muted-foreground">{t("verdicts.field.scan")}</dt>
              <dd>
                <Link
                  to={`/scans/${verdict.evidence_scan_id}`}
                  className="underline underline-offset-2"
                  data-testid="verdict-scan"
                >
                  {t("verdicts.open_scan")}
                </Link>
              </dd>
            </>
          ) : null}
        </dl>
      </div>

      <section aria-labelledby="verdict-gates-title" className="space-y-2">
        <h2 id="verdict-gates-title" className="text-base font-semibold">
          {t("verdicts.gates")}
        </h2>
        {verdict.checks.length === 0 ? (
          <p className="text-sm text-muted-foreground" data-testid="verdict-no-gates">
            {t("verdicts.no_gates")}
          </p>
        ) : (
          <TableFrame data-testid="verdict-gates">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b text-left text-xs text-muted-foreground">
                  <th scope="col" className="px-3 py-2 font-semibold">{t("verdicts.column.gate")}</th>
                  <th scope="col" className="px-3 py-2 font-semibold">{t("verdicts.column.result")}</th>
                  <th scope="col" className="px-3 py-2 font-semibold">{t("verdicts.column.policy")}</th>
                  <th scope="col" className="px-3 py-2 font-semibold">{t("verdicts.column.findings")}</th>
                  <th scope="col" className="px-3 py-2 font-semibold">{t("verdicts.column.links")}</th>
                </tr>
              </thead>
              <tbody>
                {verdict.checks.map((check) => (
                  <GateRow
                    key={check.check_type}
                    projectId={projectId}
                    check={check}
                    findingsOn={findingsOn}
                  />
                ))}
              </tbody>
            </table>
          </TableFrame>
        )}
      </section>

      <History verdict={verdict} />
    </div>
  );
}
