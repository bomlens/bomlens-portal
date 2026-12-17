// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { PersonIcon } from "@primer/octicons-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";

import RelativeTime from "@/components/RelativeTime";
import { Badge } from "@/components/primer/badge";
import { Button } from "@/components/primer/Button";
import { Notice } from "@/components/primer/Notice";
import { PrimerDialog } from "@/components/primer/PrimerDialog";
import { Skeleton } from "@/components/primer/Skeleton";
import { SeverityBadge } from "@/features/projects/components/SeverityBadge";
import { VulnerabilityStatusBadge } from "@/features/projects/components/VulnerabilityStatusBadge";

import { ExceptionRequestForm } from "./ExceptionRequestForm";
import { PROJECT_EXCEPTION_SCOPES } from "./exceptionRules";
import { FindingAssignment } from "./FindingAssignment";
import { findingErrorMessage } from "./findingErrors";
import {
  useFindingDetail,
  type FindingOccurrence,
  type FindingUnitState,
  type SecurityFindingDetail,
} from "./findingsApi";
import { FindingStatusForm } from "./FindingStatusForm";
import { scanTargetLabel } from "./holdsApi";
import { RetireTargetForm } from "./RetireTargetForm";
import type { CheckType } from "./vocabulary";

/** Occurrences shown before the total; the API sends at most 50. */
const OCCURRENCES_SHOWN = 10;

/**
 * One finding, in a drawer from the right. The URL carries `?finding=<id>`,
 * so a reload or a shared link opens the same finding.
 *
 * A scan target that holds the finding's resolution links to the hold panel
 * (2a-14b), and a Group Admin retires a scan target from its row. The
 * exception that covers the finding (`active_exception_id`) opens in its own
 * drawer, and an exception is asked for here (2a-14c): of this finding by a
 * developer, also of its rule or a path pattern by a Group Admin.
 */
export function FindingDrawer({
  projectId,
  findingId,
  canWrite,
  canManage,
  groupId,
  currentUserId,
  onShowHolds,
  onShowException,
  onClose,
}: {
  projectId: string;
  findingId: string | null;
  canWrite: boolean;
  /** Group Admin or super admin: retires scan targets. */
  canManage: boolean;
  /** The project's group: its Group Admins decide exceptions. */
  groupId: string | null;
  currentUserId: string | null;
  /** Open the hold panel on a check (the drawer closes). */
  onShowHolds: (check: CheckType) => void;
  /** Open an exception's drawer (this one closes). */
  onShowException: (exceptionId: string) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("devsecops");
  const detail = useFindingDetail(projectId, findingId);
  const finding = detail.data;

  return (
    <PrimerDialog
      open={findingId != null}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      title={finding?.rule_id ?? t("findings.drawer.loading")}
      titleTestId="finding-drawer-title"
      description={finding ? t(`check.${finding.check_type}`) : undefined}
      position="right"
      width="xlarge"
      testId="finding-drawer"
    >
      <div className="flex flex-col gap-6" data-finding-id={findingId ?? ""}>
        {detail.isLoading ? (
          <div
            className="flex flex-col gap-3"
            data-testid="finding-drawer-loading"
          >
            <Skeleton className="h-6 w-1/3" />
            <Skeleton className="h-6 w-2/3" />
            <Skeleton className="h-32 w-full" />
          </div>
        ) : null}
        {detail.isError ? (
          <Notice tone="error" data-testid="finding-drawer-error">
            {findingErrorMessage(
              detail.error,
              t,
              "findings.drawer.load_failed",
            )}
          </Notice>
        ) : null}
        {finding ? (
          <>
            <Summary finding={finding} />
            <ExceptionSection
              key={finding.id}
              projectId={projectId}
              finding={finding}
              canRequest={canWrite && !finding.secondary_source}
              canManage={canManage}
              groupId={groupId}
              currentUserId={currentUserId}
              onOpen={onShowException}
            />
            <FindingStatusForm
              projectId={projectId}
              finding={finding}
              canWrite={canWrite}
              onReload={() => void detail.refetch()}
            />
            <FindingAssignment
              projectId={projectId}
              finding={finding}
              canWrite={canWrite}
            />
            <Units
              projectId={projectId}
              checkType={finding.check_type}
              units={finding.units}
              canRetire={canManage}
              onShowHolds={() => onShowHolds(finding.check_type)}
            />
            <Occurrences
              occurrences={finding.occurrences}
              total={finding.occurrence_total}
              secret={finding.secret}
            />
          </>
        ) : null}
      </div>
    </PrimerDialog>
  );
}

function Summary({ finding }: { finding: SecurityFindingDetail }) {
  const { t } = useTranslation("devsecops");
  const location = finding.location_uri
    ? `${finding.location_uri}${finding.start_line ? `:${finding.start_line}` : ""}`
    : (finding.package_purl ?? finding.resource_key ?? null);
  return (
    <section className="space-y-3" data-testid="finding-summary">
      <div className="flex flex-wrap items-center gap-2">
        <SeverityBadge severity={finding.severity} />
        {finding.status ? (
          <VulnerabilityStatusBadge status={finding.status} />
        ) : (
          <span className="text-xs text-muted-foreground">
            {t("findings.status_none")}
          </span>
        )}
        {finding.pr_only ? (
          <span className="text-xs text-muted-foreground">
            {t("findings.pr_only_label")}
          </span>
        ) : null}
        {finding.verdict_cut_over &&
        finding.status !== null &&
        !finding.secondary_source ? (
          <span
            className="inline-flex items-center gap-1 text-xs text-muted-foreground"
            data-testid="finding-person-verdict"
            data-verdict={finding.verdict_status ?? "new"}
          >
            <PersonIcon size={12} aria-hidden />
            {t("findings.package.verdict")}
            <VulnerabilityStatusBadge status={finding.verdict_status ?? "new"} />
          </span>
        ) : null}
        {finding.status !== null && finding.active_exception_id !== null ? (
          <Badge variant="outline" data-testid="finding-excepted-badge">
            {t("findings.table.excepted")}
          </Badge>
        ) : null}
      </div>
      {finding.secret ? (
        <Notice tone="warning" data-testid="finding-secret-notice">
          {t("findings.drawer.secret")}{" "}
          {finding.no_longer_detected ? t("findings.drawer.secret_gone") : null}
        </Notice>
      ) : null}
      {finding.secondary_source ? (
        <Notice data-testid="finding-secondary-notice">
          {t("findings.drawer.secondary")}
        </Notice>
      ) : null}
      <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1.5 text-sm">
        <dt className="text-muted-foreground">
          {t("findings.drawer.location")}
        </dt>
        <dd className="break-all font-mono text-xs">
          {location ?? t("findings.drawer.none")}
        </dd>
        {finding.vulnerability_ref ? (
          <>
            <dt className="text-muted-foreground">
              {t("findings.drawer.vulnerability")}
            </dt>
            <dd className="font-mono text-xs">{finding.vulnerability_ref}</dd>
          </>
        ) : null}
        <dt className="text-muted-foreground">{t("findings.drawer.tool")}</dt>
        <dd>{finding.tool_family ?? t("findings.drawer.none")}</dd>
        {finding.gate_baseline_source ? (
          <>
            <dt className="text-muted-foreground">
              {t("findings.drawer.baseline_source")}
            </dt>
            <dd data-testid="finding-gate-baseline-source">
              {t(`findings.baseline_source.${finding.gate_baseline_source}`)}
            </dd>
          </>
        ) : null}
        <dt className="text-muted-foreground">
          {t("findings.drawer.first_seen")}
        </dt>
        <dd>
          <RelativeTime value={finding.first_seen_at} display="absolute" />
        </dd>
        <dt className="text-muted-foreground">
          {t("findings.drawer.last_seen")}
        </dt>
        <dd>
          <RelativeTime value={finding.last_seen_at} display="absolute" />
        </dd>
        {finding.first_detected_at ? (
          <>
            <dt className="text-muted-foreground">
              {t("findings.drawer.first_detected")}
            </dt>
            <dd>
              <RelativeTime
                value={finding.first_detected_at}
                display="absolute"
              />
            </dd>
          </>
        ) : null}
        {finding.resolved_at ? (
          <>
            <dt className="text-muted-foreground">
              {t("findings.drawer.resolved")}
            </dt>
            <dd>
              <RelativeTime value={finding.resolved_at} display="absolute" />
              {finding.resolution_context ? (
                <span className="ml-2 text-xs text-muted-foreground">
                  {t(`findings.resolution.${finding.resolution_context}`)}
                </span>
              ) : null}
            </dd>
          </>
        ) : null}
        {finding.reopened_count > 0 ? (
          <>
            <dt className="text-muted-foreground">
              {t("findings.drawer.reopened")}
            </dt>
            <dd>
              {t("findings.drawer.reopened_count", {
                count: finding.reopened_count,
              })}
            </dd>
          </>
        ) : null}
        {finding.revocation_confirmed_at ? (
          <>
            <dt className="text-muted-foreground">
              {t("findings.drawer.revoked")}
            </dt>
            <dd>
              <RelativeTime
                value={finding.revocation_confirmed_at}
                display="absolute"
              />
              {finding.revocation_note ? (
                <span className="block break-words text-xs">
                  {finding.revocation_note}
                </span>
              ) : null}
            </dd>
          </>
        ) : null}
        {finding.analysis_justification ? (
          <>
            <dt className="text-muted-foreground">
              {t("findings.drawer.justification")}
            </dt>
            <dd className="break-words">{finding.analysis_justification}</dd>
          </>
        ) : null}
      </dl>
    </section>
  );
}

/** The exception that covers the finding, or the way to ask for one. */
function ExceptionSection({
  projectId,
  finding,
  canRequest,
  canManage,
  groupId,
  currentUserId,
  onOpen,
}: {
  projectId: string;
  finding: SecurityFindingDetail;
  canRequest: boolean;
  canManage: boolean;
  groupId: string | null;
  currentUserId: string | null;
  onOpen: (exceptionId: string) => void;
}) {
  const { t } = useTranslation("devsecops");
  const [requesting, setRequesting] = useState(false);
  const active = finding.active_exception_id;
  return (
    <section
      className="space-y-2"
      data-testid="finding-exception"
      data-exception-id={active ?? ""}
    >
      <h3 className="text-sm font-semibold">
        {t("findings.exceptions.finding.title")}
      </h3>
      {active ? (
        <p className="text-sm">
          {t("findings.exceptions.finding.covered", {
            date: finding.exception_expires_on ?? "",
          })}{" "}
          {finding.sla_paused ? t("findings.exceptions.finding.sla_paused") : null}
        </p>
      ) : (
        <p className="text-xs text-muted-foreground">
          {t("findings.exceptions.finding.none")}
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        {active ? (
          <Button
            type="button"
            size="sm"
            variant="link"
            onClick={() => onOpen(active)}
            data-testid="finding-exception-open"
          >
            {t("findings.exceptions.finding.open")}
          </Button>
        ) : null}
        {canRequest && !requesting ? (
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={() => setRequesting(true)}
            data-testid="finding-exception-request"
          >
            {t("findings.exceptions.finding.request")}
          </Button>
        ) : null}
      </div>
      {requesting ? (
        <ExceptionRequestForm
          owner={{ kind: "project", id: projectId }}
          groupId={groupId}
          currentUserId={currentUserId}
          scopes={canManage ? PROJECT_EXCEPTION_SCOPES : ["finding"]}
          finding={finding}
          onClose={() => setRequesting(false)}
        />
      ) : null}
    </section>
  );
}

function Units({
  projectId,
  checkType,
  units,
  canRetire,
  onShowHolds,
}: {
  projectId: string;
  checkType: CheckType;
  units: FindingUnitState[];
  canRetire: boolean;
  onShowHolds: () => void;
}) {
  const { t } = useTranslation("devsecops");
  const [retiring, setRetiring] = useState<string | null>(null);
  if (units.length === 0) return null;
  const root = t("findings.drawer.root_target");
  return (
    <section className="space-y-2" data-testid="finding-units">
      <h3 className="text-sm font-semibold">{t("findings.drawer.units")}</h3>
      <ul className="space-y-2 text-xs">
        {units.map((unit) => {
          const label = scanTargetLabel(unit.tool_family, unit.scan_target, root);
          return (
            <li
              key={unit.unit_id}
              className="space-y-2"
              data-testid="finding-unit"
              data-unit-id={unit.unit_id}
              data-state={unit.state}
            >
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono">{label}</span>
                <span>{t(`findings.unit_state.${unit.state}`)}</span>
                {unit.hold_reason ? (
                  <span className="text-muted-foreground">
                    {t(`findings.hold_reason.${unit.hold_reason}`)}
                  </span>
                ) : null}
                {unit.unit_retired_at ? (
                  <span className="text-muted-foreground">
                    {t("findings.drawer.retired")}
                  </span>
                ) : null}
                {unit.hold_id ? (
                  <Button
                    type="button"
                    size="sm"
                    variant="link"
                    onClick={onShowHolds}
                    data-testid="unit-show-hold"
                  >
                    {t("findings.drawer.show_hold")}
                  </Button>
                ) : null}
                {canRetire &&
                unit.unit_retired_at === null &&
                retiring !== unit.unit_id ? (
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    onClick={() => setRetiring(unit.unit_id)}
                    aria-label={t("findings.retire.open_for", { target: label })}
                    data-testid="unit-retire"
                  >
                    {t("findings.retire.open")}
                  </Button>
                ) : null}
              </div>
              {retiring === unit.unit_id ? (
                <RetireTargetForm
                  projectId={projectId}
                  checkType={checkType}
                  unitId={unit.unit_id}
                  targetLabel={label}
                  onCancel={() => setRetiring(null)}
                />
              ) : null}
            </li>
          );
        })}
      </ul>
    </section>
  );
}

function Occurrences({
  occurrences,
  total,
  secret,
}: {
  occurrences: FindingOccurrence[];
  total: number;
  secret: boolean;
}) {
  const { t } = useTranslation("devsecops");
  const shown = occurrences.slice(0, OCCURRENCES_SHOWN);
  return (
    <section className="space-y-2" data-testid="finding-occurrences">
      <h3 className="text-sm font-semibold">
        {t("findings.drawer.occurrences", { shown: shown.length, total })}
      </h3>
      {shown.length === 0 ? (
        <p className="text-xs text-muted-foreground">
          {t("findings.drawer.no_occurrences")}
        </p>
      ) : (
        <ul className="space-y-2 text-xs">
          {shown.map((occurrence) => (
            <li
              key={occurrence.run_id}
              className="space-y-0.5"
              data-testid="finding-occurrence"
            >
              <span className="flex flex-wrap items-center gap-2">
                <RelativeTime
                  value={occurrence.received_at}
                  display="absolute"
                />
                <span>
                  {t(`trigger.${occurrence.trigger}`, {
                    defaultValue: occurrence.trigger,
                  })}
                </span>
                {occurrence.ref ? (
                  <span className="font-mono">{occurrence.ref}</span>
                ) : null}
                {occurrence.commit_sha ? (
                  <span className="font-mono">
                    {occurrence.commit_sha.slice(0, 12)}
                  </span>
                ) : null}
                {occurrence.tool_name ? (
                  <span className="text-muted-foreground">
                    {occurrence.tool_name} {occurrence.tool_version ?? ""}
                  </span>
                ) : null}
              </span>
              {!secret && occurrence.message ? (
                <span className="block break-words text-muted-foreground">
                  {occurrence.message}
                </span>
              ) : null}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
