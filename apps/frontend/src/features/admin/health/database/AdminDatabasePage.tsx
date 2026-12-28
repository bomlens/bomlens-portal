// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * `/admin/health/database`: what the database is doing right now.
 *
 * Reached from the PostgreSQL card on `/admin/health`. Read-only. Not part of
 * either demo: it describes the running host.
 */
import { SyncIcon } from "@primer/octicons-react";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { PageHeader } from "@/components/PageHeader";
import RelativeTime from "@/components/RelativeTime";
import { Alert, AlertDescription } from "@/components/primer/alert";
import { Button } from "@/components/primer/Button";
import { Skeleton } from "@/components/primer/Skeleton";
import { TableFrame } from "@/components/primer/TableFrame";
import { formatBytes } from "@/features/admin/disk/AdminDiskPage";
import "@/features/admin/adminLocale";
import {
  useDatabaseDiagnostics,
  type DatabaseConnections,
  type DatabaseDiagnostics,
} from "@/features/admin/health/database/api";
import { adminErrorMessageKey } from "@/features/admin/lib/adminErrorMessage";
import { docsPageUrl } from "@/lib/docsUrl";
import { formatNumber, resolveLocale } from "@/lib/format";
import { formatElapsed } from "@/lib/format-duration";
import { isStaticDemo } from "@/lib/staticDemo";
import { cn } from "@/lib/utils";

const K = "admin.database";

function VisibilityLink({ testId }: { testId: string }) {
  const { t, i18n } = useTranslation("admin");
  const prefix = i18n.resolvedLanguage?.startsWith("ko") ? "ko/" : "";
  return (
    <a
      className="underline"
      href={docsPageUrl(`${prefix}docs/admin-guide/disk-and-health#database-visibility`)}
      target="_blank"
      rel="noreferrer"
      data-testid={testId}
    >
      {t(`${K}.visibility_link`)}
    </a>
  );
}

function Section({
  id,
  title,
  hint,
  failed,
  children,
}: {
  id: string;
  title: string;
  hint?: string;
  failed: boolean;
  children: ReactNode;
}) {
  const { t } = useTranslation("admin");
  return (
    <section
      className="space-y-2"
      data-testid={`admin-database-${id}`}
      data-state={failed ? "failed" : "read"}
    >
      <div>
        <h2 className="text-sm font-semibold">{title}</h2>
        {hint ? <p className="text-xs text-muted-foreground">{hint}</p> : null}
      </div>
      {failed ? (
        <Alert variant="destructive" data-testid={`admin-database-${id}-failed`}>
          <AlertDescription>{t(`${K}.section_failed`)}</AlertDescription>
        </Alert>
      ) : (
        children
      )}
    </section>
  );
}

function Note({ testId, children }: { testId: string; children: ReactNode }) {
  return (
    <p className="text-xs text-muted-foreground" data-testid={testId}>
      {children}
    </p>
  );
}

function Table({
  label,
  head,
  children,
}: {
  label: string;
  head: string[];
  children: ReactNode;
}) {
  return (
    <TableFrame scrollLabel={label}>
      <table className="w-full text-sm">
        <thead>
          <tr className="border-b text-left text-xs font-semibold text-muted-foreground">
            {head.map((label) => (
              <th key={label} className="px-3 py-2">
                {label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </TableFrame>
  );
}

const CELL = "border-b px-3 py-2";
const NUM = cn(CELL, "font-mono text-xs tabular-nums");

function ConnectionsTable({ data }: { data: DatabaseConnections }) {
  const { t, i18n } = useTranslation("admin");
  const locale = resolveLocale(i18n);
  const n = (value: number) => formatNumber(value, locale);
  // With hidden sessions a positive count is only a lower bound.
  const state = (value: number | null) => {
    if (value == null) {
      return t(`${K}.${data.activity_tracking ? "cannot_see" : "not_recorded"}`);
    }
    return data.hidden > 0 ? t(`${K}.at_least`, { value: n(value) }) : n(value);
  };
  // With tracking off nothing is hidden by another account: nothing is recorded.
  const hiddenByAccount = data.activity_tracking && data.hidden > 0;
  const rows: Array<[string, string]> = [
    ["running", state(data.running)],
    ["idle", state(data.idle)],
    ["idle_in_transaction", state(data.idle_in_transaction)],
    ...(data.hidden > 0 ? ([["hidden", n(data.hidden)]] as Array<[string, string]>) : []),
    ["this_database", n(data.this_database)],
    ["other_databases", n(data.other_databases)],
    ["max_connections", n(data.max_connections)],
    ["reserved", n(data.reserved)],
  ];
  return (
    <>
      <Table
        label={t(`${K}.connections.title`)}
        head={[t(`${K}.connections.item`), t(`${K}.connections.count`)]}
      >
        {rows.map(([name, value]) => (
          <tr key={name} data-testid={`admin-database-connection-${name}`}>
            <td className={CELL}>{t(`${K}.connections.${name}`)}</td>
            <td className={NUM}>{value}</td>
          </tr>
        ))}
      </Table>
      {hiddenByAccount ? (
        <Note testId="admin-database-connections-hidden">
          {t(`${K}.connections.hidden_note`)}{" "}
          <VisibilityLink testId="admin-database-connections-visibility-link" />
        </Note>
      ) : null}
      {data.activity_tracking ? null : (
        <Note testId="admin-database-tracking-off">
          {t(`${K}.connections.tracking_off`)}
        </Note>
      )}
    </>
  );
}

function Diagnostics({ data }: { data: DatabaseDiagnostics }) {
  const { t, i18n } = useTranslation("admin");
  const locale = resolveLocale(i18n);
  const elapsed = (seconds: number | null) =>
    seconds == null ? "-" : formatElapsed(Math.max(0, seconds), locale);
  const long = data.long_transactions;
  const waits = data.lock_waits;
  const tables = data.tables;
  const when = (value: string | null) =>
    value ? <RelativeTime value={value} /> : t(`${K}.never`);
  const count = (value: number | null) =>
    value == null ? "-" : formatNumber(value, locale);

  return (
    <>
      <Section
        id="connections"
        title={t(`${K}.connections.title`)}
        hint={t(`${K}.connections.hint`)}
        failed={data.connections == null}
      >
        {data.connections ? <ConnectionsTable data={data.connections} /> : null}
      </Section>

      <Section
        id="long"
        title={t(`${K}.long.title`)}
        hint={t(`${K}.long.hint`, { seconds: long?.threshold_seconds ?? 30 })}
        failed={long == null}
      >
        <Note testId="admin-database-long-keep">{t(`${K}.long.keep`)}</Note>
        {long?.items?.length ? (
          <Table
            label={t(`${K}.long.title`)}
            head={["pid", "state", "transaction", "statement", "wait", "account"].map((c) =>
              t(`${K}.long.column.${c}`),
            )}
          >
            {long.items.map((row) => (
              <tr key={row.pid} data-testid="admin-database-long-row">
                <td className={NUM}>{row.pid}</td>
                <td className={CELL}>{row.state}</td>
                <td className={NUM}>{elapsed(row.transaction_seconds)}</td>
                <td className={NUM}>{elapsed(row.statement_seconds)}</td>
                <td className={CELL}>{row.wait_type ?? "-"}</td>
                <td className={CELL}>
                  {t(`${K}.long.${row.portal_account ? "portal" : "other"}`)}
                </td>
              </tr>
            ))}
          </Table>
        ) : null}
        {long && long.items?.length === 0 ? (
          <Note testId="admin-database-long-empty">{t(`${K}.long.empty`)}</Note>
        ) : null}
        {long && !long.activity_tracking ? (
          <Note testId="admin-database-long-tracking-off">
            {t(`${K}.long.tracking_off`, { value: long.hidden_open_transactions })}
          </Note>
        ) : null}
        {long && long.activity_tracking && long.hidden_open_transactions > 0 ? (
          <Note testId="admin-database-long-hidden">
            {long.items == null ? `${t(`${K}.cannot_see`)}. ` : ""}
            {t(`${K}.long.hidden`, { value: long.hidden_open_transactions })}{" "}
            <VisibilityLink testId="admin-database-long-visibility-link" />
          </Note>
        ) : null}
      </Section>

      <Section
        id="waits"
        title={t(`${K}.waits.title`)}
        hint={t(`${K}.waits.hint`)}
        failed={waits == null}
      >
        {waits?.items.length ? (
          <Table
            label={t(`${K}.waits.title`)}
            head={["waiting", "blocking", "table", "lock", "waited"].map((c) =>
              t(`${K}.waits.column.${c}`),
            )}
          >
            {waits.items.map((row) => (
              <tr
                key={`${row.waiting_pid}-${row.blocking_pid}`}
                data-testid="admin-database-wait-row"
              >
                <td className={NUM}>{row.waiting_pid}</td>
                <td className={NUM}>
                  {row.blocking_pid === 0
                    ? t(`${K}.waits.prepared`)
                    : row.blocking_pid}
                </td>
                <td className={CELL}>{row.table ?? "-"}</td>
                <td className={CELL}>{`${row.lock_type} / ${row.lock_mode}`}</td>
                <td className={NUM}>{elapsed(row.waited_seconds)}</td>
              </tr>
            ))}
          </Table>
        ) : (
          <Note testId="admin-database-waits-empty">{t(`${K}.waits.empty`)}</Note>
        )}
        {waits?.items.some((row) => row.blocking_pid === 0) ? (
          <Note testId="admin-database-waits-prepared">
            {t(`${K}.waits.prepared_note`)}
          </Note>
        ) : null}
      </Section>

      <Section
        id="tables"
        title={t(`${K}.tables.title`)}
        hint={t(`${K}.tables.hint`)}
        failed={tables == null}
      >
        {tables?.items.length ? (
          <Table
            label={t(`${K}.tables.title`)}
            head={[
              "name",
              "total",
              "indexes",
              "rows",
              "dead",
              "autovacuum",
              "analyze",
            ].map((c) => t(`${K}.tables.column.${c}`))}
          >
            {tables.items.map((row) => (
              <tr key={row.name} data-testid="admin-database-table-row">
                <td className={cn(CELL, "font-mono text-xs")}>{row.name}</td>
                <td className={NUM}>{formatBytes(row.total_bytes)}</td>
                <td className={NUM}>{formatBytes(row.index_bytes)}</td>
                <td className={NUM}>{count(row.estimated_rows)}</td>
                <td className={NUM}>{count(row.dead_rows)}</td>
                <td className={CELL}>{when(row.last_autovacuum)}</td>
                <td className={CELL}>{when(row.last_analyze)}</td>
              </tr>
            ))}
          </Table>
        ) : (
          <Note testId="admin-database-tables-empty">{t(`${K}.tables.empty`)}</Note>
        )}
      </Section>
    </>
  );
}

export function AdminDatabasePage() {
  const { t } = useTranslation("admin");
  const demo = isStaticDemo();
  const query = useDatabaseDiagnostics({ enabled: !demo });

  return (
    <div className="flex h-full flex-col" data-testid="admin-database-page">
      <PageHeader
        title={t(`${K}.title`)}
        description={t(`${K}.subtitle`)}
        meta={
          query.data ? (
            <p
              className="text-xs text-muted-foreground"
              data-testid="admin-database-read-at"
            >
              {t(`${K}.read_at`)} <RelativeTime value={query.data.read_at} />
            </p>
          ) : null
        }
        actions={
          demo ? null : (
            <Button
              size="sm"
              variant="outline"
              onClick={() => query.refetch()}
              disabled={query.isFetching}
              data-testid="admin-database-refresh"
            >
              <SyncIcon className={cn("h-4 w-4", query.isFetching && "animate-spin")} />
              {t(`${K}.refresh`)}
            </Button>
          )
        }
      />
      <div className="flex-1 space-y-6 overflow-y-auto px-6 py-4">
        <p className="text-sm">
          <Link className="underline" to="/admin/health">
            {t(`${K}.back`)}
          </Link>
        </p>
        {demo ? (
          <Note testId="admin-database-demo">{t(`${K}.demo`)}</Note>
        ) : null}
        {query.isError ? (
          <Alert variant="destructive" data-testid="admin-database-error">
            <AlertDescription>{t(adminErrorMessageKey(query.error))}</AlertDescription>
          </Alert>
        ) : null}
        {query.isLoading ? (
          <div data-testid="admin-database-loading">
            <Skeleton className="mb-2 h-5 w-1/4" />
            <Skeleton className="h-24 w-full" />
          </div>
        ) : null}
        {query.data ? <Diagnostics data={query.data} /> : null}
      </div>
    </div>
  );
}
