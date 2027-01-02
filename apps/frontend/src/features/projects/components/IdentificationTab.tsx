// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import RelativeTime from "@/components/RelativeTime";
import { Alert, AlertDescription } from "@/components/primer/alert";
import { Badge } from "@/components/primer/badge";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/primer/card";
import { Skeleton } from "@/components/primer/Skeleton";
import { TableFrame } from "@/components/primer/TableFrame";
import {
  useSourceMatch,
  type SourceMatchScanResult,
} from "@/features/projects/api/useSourceMatch";
import { ReviewSection } from "@/features/source-match/review/ReviewSection";
import "@/features/source-match/sourceMatchLocale";
import { problemMessage } from "@/lib/problemMessage";

/**
 * What the source match said about the scan on screen, and the evidence of
 * earlier matches the project is still judged on. Shown only for a project that
 * has either (`ProjectPublic.has_source_match`). The build gate card says what
 * blocks and offers what resolves it; the decisions about the matches are made
 * in `ReviewSection`.
 */
export interface IdentificationTabProps {
  projectId: string;
  scanId?: string;
}

const STATUS_TONE = {
  verified: "success",
  unverified: "warning",
  withdrawn: "warning",
} as const;

export function IdentificationTab({ projectId, scanId }: IdentificationTabProps) {
  const { t, i18n } = useTranslation("source_match");
  const query = useSourceMatch(projectId, scanId);

  if (query.isLoading) {
    return (
      <div className="flex flex-col gap-2 p-6" data-testid="identification-loading">
        {Array.from({ length: 4 }).map((_, i) => (
          <Skeleton key={i} className="h-10 w-full" />
        ))}
      </div>
    );
  }
  if (query.isError || !query.data) {
    return (
      <div className="p-6">
        <Alert variant="destructive" data-testid="identification-error">
          <AlertDescription>
            {problemMessage(query.error, t, {
              action: "identification.load_failed",
            })}
          </AlertDescription>
        </Alert>
      </div>
    );
  }

  const { result, evidence, evidence_count, release_pending } = query.data;
  return (
    <div className="space-y-4 p-6" data-testid="identification-tab">
      {release_pending ? (
        <Alert variant="warning" data-testid="identification-release-pending">
          <AlertDescription>{t("identification.release_pending")}</AlertDescription>
        </Alert>
      ) : null}
      {result ? (
        <ScanResult result={result} locale={i18n.language} />
      ) : (
        <p className="text-sm text-muted-foreground" data-testid="identification-no-result">
          {t("identification.no_result")}
        </p>
      )}
      <ReviewSection
        projectId={projectId}
        scanId={query.data.scan_id}
        pinned={scanId !== undefined}
      />
      {evidence.length > 0 ? (
        <Section
          id="evidence"
          title={t("identification.evidence.title")}
          count={evidence_count}
          shown={evidence.length}
          description={t("identification.evidence.description")}
          columns={["branch", "from", "found", "libraries"]}
        >
          {evidence.map((row) => (
            <Row key={`${row.origin}:${row.ref ?? ""}:${row.scan_id}`}>
              <td className="px-3 py-2 font-mono text-xs">
                {row.ref ?? t("identification.default_branch")}
              </td>
              <td className="px-3 py-2">{t(`identification.origin.${row.origin}`)}</td>
              <td className="px-3 py-2">
                <FoundBy
                  scanId={row.scan_id}
                  at={row.scan_created_at}
                  locale={i18n.language}
                />
              </td>
              <td className="px-3 py-2 tabular-nums">{row.library_count}</td>
            </Row>
          ))}
        </Section>
      ) : null}
    </div>
  );
}

function ScanResult({
  result,
  locale,
}: {
  result: SourceMatchScanResult;
  locale: string;
}) {
  const { t } = useTranslation("source_match");
  const facts = [
    result.included_count !== null
      ? t("identification.included", { count: result.included_count })
      : null,
    result.review_count !== null
      ? t("identification.review", { count: result.review_count })
      : null,
    result.host ? t("identification.host", { host: result.host }) : null,
  ].filter((fact) => fact !== null);
  return (
    <>
      <Card data-testid="identification-result" data-status={result.status}>
        <CardHeader>
          <div className="flex items-center justify-between gap-2">
            <CardTitle className="text-base">{t("identification.title")}</CardTitle>
            <Badge
              tone={STATUS_TONE[result.status]}
              data-testid="identification-status"
            >
              {t(`identification.status.${result.status}`)}
            </Badge>
          </div>
          <CardDescription>
            {t(`identification.status_detail.${result.status}`)}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-1 text-sm">
          {result.reason ? (
            <p data-testid="identification-reason" data-reason={result.reason}>
              {t(`identification.reason.${result.reason}`)}
            </p>
          ) : null}
          {result.status !== "verified" ? (
            <p data-testid="identification-judged-on">
              {result.evidence_state === "released"
                ? t("identification.judged_on.released")
                : result.library_count > 0
                  ? t("identification.judged_on.evidence", {
                      branch:
                        result.evidence_ref ?? t("identification.default_branch"),
                    })
                  : t("identification.judged_on.nothing")}
            </p>
          ) : null}
          {facts.length > 0 ? (
            <p className="text-muted-foreground" data-testid="identification-facts">
              {facts.join(", ")}
            </p>
          ) : null}
        </CardContent>
      </Card>

      {result.libraries.length > 0 ? (
        <Section
          id="libraries"
          title={t("identification.libraries.title")}
          count={result.library_count}
          shown={result.libraries.length}
          description={
            result.evidence_state === "released"
              ? t("identification.libraries.released")
              : [
                  result.status === "verified"
                    ? "identification.libraries.carried"
                    : "identification.libraries.description",
                  "identification.libraries.taken_out",
                ]
                  .map((key) => t(key))
                  .join(" ")
          }
          columns={["library", "licenses", "found", "why"]}
        >
          {result.libraries.map((library) => (
            <Row key={library.purl}>
              <td className="px-3 py-2 font-mono text-xs" title={library.purl}>
                {[library.name, library.version].filter(Boolean).join(" ")}
              </td>
              <td className="px-3 py-2">{library.licenses.join(", ")}</td>
              <td className="px-3 py-2">
                <FoundBy
                  scanId={library.scan_id}
                  at={library.scan_created_at}
                  locale={locale}
                />
              </td>
              <td className="px-3 py-2">
                {t(`identification.why.${library.hidden_by ?? "not_confirmed"}`)}
              </td>
            </Row>
          ))}
        </Section>
      ) : null}

      {result.differs.length > 0 ? (
        <Section
          id="differs"
          title={t("identification.differs.title")}
          count={result.differs_count}
          shown={result.differs.length}
          description={t("identification.differs.description")}
          columns={["declared", "matched", "licenses"]}
        >
          {result.differs.map((item) => (
            <Row key={`${item.declared_purl} ${item.purl}`}>
              <td className="px-3 py-2 font-mono text-xs">{item.declared_purl}</td>
              <td className="px-3 py-2 font-mono text-xs">{item.purl}</td>
              <td className="px-3 py-2">{item.licenses.join(", ")}</td>
            </Row>
          ))}
        </Section>
      ) : null}

      {result.left_out.length > 0 ? (
        <Section
          id="left-out"
          title={t("identification.left_out.title")}
          count={result.left_out_count}
          shown={result.left_out.length}
          description={t("identification.left_out.description")}
          columns={["library", "licenses"]}
        >
          {result.left_out.map((item, index) => (
            <Row key={`${index}:${item.name}`}>
              <td className="px-3 py-2 font-mono text-xs">{item.name}</td>
              <td className="px-3 py-2">{item.licenses.join(", ")}</td>
            </Row>
          ))}
        </Section>
      ) : null}
    </>
  );
}

/** The scan that found a library. A retention cleanup may have deleted it since. */
function FoundBy({
  scanId,
  at,
  locale,
}: {
  scanId: string | null;
  at: string | null;
  locale: string;
}) {
  if (scanId === null) return null;
  return (
    <span className="inline-flex items-center gap-2 text-xs">
      <Link
        to={`/scans/${scanId}`}
        className="font-mono text-brand hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
      >
        {scanId.slice(0, 8)}
      </Link>
      {at ? (
        <span className="text-muted-foreground">
          <RelativeTime value={at} locale={locale} />
        </span>
      ) : null}
    </span>
  );
}

function Row({ children }: { children: ReactNode }) {
  return (
    <tr
      className="border-b last:border-b-0"
      style={{ height: "var(--table-row)" }}
      data-testid="identification-row"
    >
      {children}
    </tr>
  );
}

function Section({
  id,
  title,
  description,
  count,
  shown,
  columns,
  children,
}: {
  id: string;
  title: string;
  description: string;
  count: number;
  shown: number;
  columns: string[];
  children: ReactNode;
}) {
  const { t } = useTranslation("source_match");
  return (
    <section
      className="space-y-2"
      data-testid={`identification-${id}`}
      data-total={count}
    >
      <h3 className="text-sm font-semibold">{title}</h3>
      <p className="text-xs text-muted-foreground">
        {description}
        {shown < count ? (
          <span data-testid={`identification-${id}-cut`}>
            {" "}
            {t("identification.shown", { shown, total: count })}
          </span>
        ) : null}
      </p>
      <TableFrame scrollLabel={title} maxHeight="60vh">
        <table className="w-full text-sm">
          <thead className="border-b text-left text-xs text-muted-foreground">
            <tr>
              {columns.map((column) => (
                <th key={column} scope="col" className="px-3 py-2 font-semibold">
                  {t(`identification.column.${column}`)}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>{children}</tbody>
        </table>
      </TableFrame>
    </section>
  );
}
