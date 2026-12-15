// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * `/devsecops/evidence`: for each ISO/IEC 18974 item, how many of the
 * visible projects have records in the portal. A map of records, not a
 * verdict; the notice above the table says so.
 */
import { useTranslation } from "react-i18next";

import { FilterChips } from "@/components/primer/FilterChips";
import { Skeleton } from "@/components/primer/Skeleton";
import { useDocumentTitle } from "@/hooks/useDocumentTitle";
import { useUrlEnum } from "@/hooks/useUrlState";

import { useOrganizationEvidence } from "./api";
import { DevSecOpsLayout } from "./DevSecOpsLayout";
import { EvidenceItemsTable, EvidenceNoticeBanner, OtherChecks } from "./EvidenceItems";
import { LoadError } from "./LoadError";
import { EVIDENCE_STATES, type EvidenceState } from "./vocabulary";

const STATE_FILTERS = ["all", ...EVIDENCE_STATES] as const;
type StateFilter = "all" | EvidenceState;

export function EvidencePage() {
  const { t } = useTranslation("devsecops");
  useDocumentTitle(t("evidence.title"));
  const query = useOrganizationEvidence();
  // In the URL, so the overview's per-state counts open this view filtered.
  const [state, setState] = useUrlEnum<StateFilter>("state", STATE_FILTERS, "all");
  const evidence = query.data;

  let body;
  if (query.isPending) {
    body = (
      <div className="space-y-4" aria-busy="true" data-testid="evidence-page-loading">
        <Skeleton className="h-12 w-full" />
        <Skeleton className="h-7 w-96" />
        <Skeleton className="h-96 w-full" />
      </div>
    );
  } else if (query.isError || !evidence) {
    // Without the catalog there is nothing honest to draw: no state is
    // guessed for an item the screen could not read.
    body = (
      <LoadError
        error={query.error}
        action="evidence.load_failed"
        onRetry={() => void query.refetch()}
        testId="evidence-page-error"
      />
    );
  } else {
    body = (
      <>
        <EvidenceNoticeBanner notice={evidence.notice} />
        <p className="text-xs text-muted-foreground" data-testid="evidence-page-scope">
          {t("evidence.scope", {
            count: evidence.project_count,
            version: evidence.catalog_version,
          })}
        </p>
        <FilterChips<StateFilter>
          label={t("evidence.filter.state")}
          value={state}
          onChange={setState}
          options={[
            { value: "all", label: t("evidence.filter.all"), count: evidence.items.length },
            ...EVIDENCE_STATES.map((value) => ({
              value,
              label: t(`evidence.state.${value}`),
              count: evidence.state_totals[value],
            })),
          ]}
          data-testid="evidence-state-chip"
        />
        <EvidenceItemsTable mode="organization" items={evidence.items} state={state} />
        <OtherChecks mode="organization" checks={evidence.other_checks} />
      </>
    );
  }

  return (
    <DevSecOpsLayout testId="evidence-page">
      {body}
    </DevSecOpsLayout>
  );
}
