// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * `/admin/downloads`: who downloaded which SBOM or report, across every
 * project. Read only; the filters live in the URL. A value the URL holds that
 * cannot be read is reported, never widened to "all".
 */
import { DownloadIcon, SyncIcon } from "@primer/octicons-react";
import { Select } from "@primer/react";
import { useTranslation } from "react-i18next";
import { Link, useSearchParams } from "react-router-dom";

import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import RelativeTime from "@/components/RelativeTime";
import { Alert, AlertDescription } from "@/components/primer/alert";
import { Button } from "@/components/primer/Button";
import { DateRangeFilter } from "@/components/primer/DateRangeFilter";
import { isIsoDate } from "@/components/primer/dateRange";
import { FilterField } from "@/components/primer/FilterField";
import { Skeleton } from "@/components/primer/Skeleton";
import { TableFrame } from "@/components/primer/TableFrame";
import "@/features/admin/adminLocale";
import { listAdminTeams, getAdminTeam } from "@/features/admin/api/adminTeamsApi";
import { getAdminUser, listAdminUsers } from "@/features/admin/api/adminUsersApi";
import {
  DOWNLOAD_TYPES,
  TYPE_PERIOD_DAYS,
  useDownloads,
  type Download,
  type DownloadType,
} from "@/features/admin/downloads/api";
import { NamePicker, PICKER_PAGE_SIZE } from "@/features/admin/downloads/NamePicker";
import { adminErrorMessageKey } from "@/features/admin/lib/adminErrorMessage";
import { ABSENT } from "@/lib/absoluteTime";
import { getProject, listProjects } from "@/lib/projectsApi";
import { ProblemError } from "@/lib/problem";
import { cn } from "@/lib/utils";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The URL parameters this screen reads, and what each may hold. */
const READABLE: Record<string, (value: string) => boolean> = {
  user: (value) => UUID_RE.test(value),
  project: (value) => UUID_RE.test(value),
  team: (value) => UUID_RE.test(value),
  type: (value) => (DOWNLOAD_TYPES as readonly string[]).includes(value),
  from: isIsoDate,
  to: isIsoDate,
};

const PROBLEM_KEYS: Record<string, string> = {
  "urn:trustedoss:problem:download_period_required": "admin.downloads.error.period_required",
  "urn:trustedoss:problem:download_filter_unknown": "admin.downloads.error.filter_unknown",
  "urn:trustedoss:problem:download_filter_invalid": "admin.downloads.error.filter_invalid",
};

function errorKey(error: unknown): string {
  const type = error instanceof ProblemError ? error.problem?.type : undefined;
  return (type ? PROBLEM_KEYS[type] : undefined) ?? adminErrorMessageKey(error);
}

/** The UTC day, as a local date, so the preset ranges count the days the server does. */
function utcToday(): Date {
  const now = new Date();
  return new Date(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
}

function sizeText(bytes: number | null): string {
  if (bytes == null) return ABSENT;
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

export function AdminDownloadsPage() {
  const { t } = useTranslation("admin");
  const [params, setParams] = useSearchParams();
  const raw = (key: string) => params.get(key) ?? "";
  const unreadable = Object.entries(READABLE).some(
    ([key, readable]) => raw(key) !== "" && !readable(raw(key)),
  );
  const valid = (key: string) => (READABLE[key](raw(key)) ? raw(key) : "");

  // One write for any number of keys: two writes in one go keep only the second.
  const set = (next: Record<string, string>) =>
    setParams((prev) => {
      const out = new URLSearchParams(prev);
      for (const [key, value] of Object.entries(next)) {
        if (value) out.set(key, value);
        else out.delete(key);
      }
      return out;
    });
  const clearAll = () => set(Object.fromEntries(Object.keys(READABLE).map((key) => [key, ""])));

  const filters = {
    userId: valid("user"),
    projectId: valid("project"),
    teamId: valid("team"),
    type: valid("type") as DownloadType | "",
    from: valid("from"),
    to: valid("to"),
  };
  const query = useDownloads(filters, !unreadable);
  const items = unreadable ? [] : (query.data?.pages.flatMap((page) => page.items) ?? []);
  const narrowed = Object.values(filters).some((value) => value !== "");
  // A failed refresh keeps the old answer, which the error makes unconfirmed.
  const empty = !unreadable && !query.error && query.data !== undefined && items.length === 0;

  const pickerWords = (kind: "user" | "project" | "team") => ({
    all: t(`admin.downloads.filter.${kind}_all`),
    search: t(`admin.downloads.filter.${kind}_search`),
    loading: t("admin.downloads.picker.loading"),
    empty: t("admin.downloads.picker.empty"),
    failed: t("admin.downloads.picker.failed"),
    truncated: t("admin.downloads.picker.truncated", { count: PICKER_PAGE_SIZE }),
  });

  return (
    <div className="flex h-full flex-col" data-testid="admin-downloads-page">
      <PageHeader
        title={t("admin.downloads.title")}
        description={t("admin.downloads.subtitle")}
        actions={
          <Button
            size="sm"
            variant="outline"
            onClick={() => void query.refetch()}
            disabled={unreadable || query.isFetching}
            data-testid="admin-downloads-refresh"
          >
            <SyncIcon className={cn("h-4 w-4", query.isFetching && "animate-spin")} />
            {t("admin.downloads.refresh")}
          </Button>
        }
      />

      <div
        className="space-y-3 px-6 py-4"
        aria-busy={!unreadable && query.isLoading}
        data-testid="admin-downloads-table"
      >
        <div className="flex flex-wrap items-center gap-3">
          <FilterField label={t("admin.downloads.filter.user")} htmlFor="admin-downloads-user">
            <NamePicker
              kind="user"
              triggerId="admin-downloads-user"
              selectedId={filters.userId}
              onSelect={(id) => set({ user: id })}
              search={async (term) => {
                const page = await listAdminUsers({
                  page: 1,
                  page_size: PICKER_PAGE_SIZE,
                  search: term || null,
                });
                return {
                  total: page.total,
                  items: page.items.map((user) => ({
                    id: user.id,
                    label: user.full_name ?? user.email,
                    detail: user.email,
                  })),
                };
              }}
              lookup={async (id) => (await getAdminUser(id)).email}
              words={pickerWords("user")}
            />
          </FilterField>
          <FilterField
            label={t("admin.downloads.filter.project")}
            htmlFor="admin-downloads-project"
          >
            <NamePicker
              kind="project"
              triggerId="admin-downloads-project"
              selectedId={filters.projectId}
              onSelect={(id) => set({ project: id })}
              search={async (term) => {
                const page = await listProjects({
                  page: 1,
                  size: PICKER_PAGE_SIZE,
                  q: term || undefined,
                  include_archived: true,
                });
                return {
                  total: page.total,
                  items: page.items.map((project) => ({
                    id: project.id,
                    label: project.name,
                    detail: project.slug,
                  })),
                };
              }}
              lookup={async (id) => (await getProject(id)).name}
              words={pickerWords("project")}
            />
          </FilterField>
          <FilterField label={t("admin.downloads.filter.team")} htmlFor="admin-downloads-team">
            <NamePicker
              kind="team"
              triggerId="admin-downloads-team"
              selectedId={filters.teamId}
              onSelect={(id) => set({ team: id })}
              search={async (term) => {
                const page = await listAdminTeams({
                  page: 1,
                  page_size: PICKER_PAGE_SIZE,
                  search: term || null,
                });
                return {
                  total: page.total,
                  items: page.items.map((team) => ({
                    id: team.id,
                    label: team.name,
                    detail: team.slug,
                  })),
                };
              }}
              lookup={async (id) => (await getAdminTeam(id)).name}
              words={pickerWords("team")}
            />
          </FilterField>
          <FilterField label={t("admin.downloads.filter.type")} htmlFor="admin-downloads-type">
            <Select
              id="admin-downloads-type"
              size="small"
              value={filters.type}
              onChange={(event) => set({ type: event.target.value })}
              data-testid="admin-downloads-type"
            >
              <option value="">{t("admin.downloads.filter.type_all")}</option>
              {DOWNLOAD_TYPES.map((value) => (
                <option key={value} value={value}>
                  {t(`admin.downloads.type.${value}`)}
                </option>
              ))}
            </Select>
          </FilterField>
          <DateRangeFilter
            from={filters.from}
            to={filters.to}
            onChange={(next) => set({ from: next.from, to: next.to })}
            today={utcToday()}
            label={t("admin.downloads.filter.period")}
            fromLabel={t("admin.downloads.filter.from")}
            toLabel={t("admin.downloads.filter.to")}
            idPrefix="admin-downloads"
          />
        </div>

        {unreadable ? (
          <Alert variant="destructive" data-testid="admin-downloads-unreadable">
            <AlertDescription>
              {t("admin.downloads.error.filter_invalid")}{" "}
              <Button size="sm" variant="outline" onClick={clearAll} data-testid="admin-downloads-clear">
                {t("admin.downloads.clear")}
              </Button>
            </AlertDescription>
          </Alert>
        ) : null}
        {!unreadable && query.error ? (
          <Alert variant="destructive" data-testid="admin-downloads-error">
            <AlertDescription>
              {t(errorKey(query.error), { days: TYPE_PERIOD_DAYS })}
            </AlertDescription>
          </Alert>
        ) : null}
        {!unreadable && query.isLoading ? <Skeleton className="h-40 w-full" /> : null}

        {empty ? (
          <EmptyState
            icon={<DownloadIcon size={24} />}
            title={t(`admin.downloads.empty.${narrowed ? "filtered" : "nothing"}_title`)}
            description={t(`admin.downloads.empty.${narrowed ? "filtered" : "nothing"}`)}
            data-testid="admin-downloads-empty"
            action={
              narrowed ? (
                <Button size="sm" variant="outline" onClick={clearAll}>
                  {t("admin.downloads.clear")}
                </Button>
              ) : undefined
            }
          />
        ) : null}

        {items.length > 0 ? (
          <TableFrame>
            <table className="w-full text-sm">
              <thead className="bg-card">
                <tr className="border-b text-left text-xs font-semibold text-muted-foreground">
                  {(["when", "user", "type", "project", "team", "size", "scan"] as const).map(
                    (column) => (
                      <th key={column} className="px-3 py-2">
                        {t(`admin.downloads.column.${column}`)}
                      </th>
                    ),
                  )}
                </tr>
              </thead>
              <tbody data-testid="admin-downloads-tbody">
                {items.map((item) => (
                  <DownloadRow key={item.id} item={item} />
                ))}
              </tbody>
            </table>
          </TableFrame>
        ) : null}
        {!unreadable && query.hasNextPage ? (
          <Button
            size="sm"
            variant="outline"
            onClick={() => void query.fetchNextPage()}
            disabled={query.isFetchingNextPage}
            data-testid="admin-downloads-more"
          >
            {t("admin.downloads.load_more")}
          </Button>
        ) : null}
        <div className="space-y-1 text-xs text-muted-foreground" data-testid="admin-downloads-notes">
          <p>{t("admin.downloads.note.recorded")}</p>
          <p>{t("admin.downloads.note.not_recorded")}</p>
          <p>{t("admin.downloads.note.kept")}</p>
        </div>
      </div>
    </div>
  );
}

function DownloadRow({ item }: { item: Download }) {
  const { t } = useTranslation("admin");
  return (
    <tr className="border-b last:border-b-0" data-testid="admin-downloads-row">
      <td className="whitespace-nowrap px-3 py-2 text-xs text-muted-foreground">
        <RelativeTime value={item.created_at} display="absolute" />
      </td>
      <td className="max-w-56 truncate px-3 py-2 text-xs" title={item.user?.email}>
        {item.user ? (
          item.user.email
        ) : (
          <span className="text-muted-foreground">{t("admin.downloads.deleted_user")}</span>
        )}
      </td>
      <td className="whitespace-nowrap px-3 py-2 text-xs">
        {t(`admin.downloads.type.${item.report_type}`)}{" "}
        <span className="font-mono text-muted-foreground">{item.format}</span>
      </td>
      <td className="max-w-56 truncate px-3 py-2 text-xs" title={item.project.name}>
        <Link className="text-brand hover:underline" to={`/projects/${item.project.id}`}>
          {item.project.name}
        </Link>
      </td>
      <td className="max-w-40 truncate px-3 py-2 text-xs" title={item.team.name}>
        {item.team.name}
      </td>
      <td className="whitespace-nowrap px-3 py-2 text-xs tabular-nums">
        {sizeText(item.size_bytes)}
      </td>
      <td className="whitespace-nowrap px-3 py-2 font-mono text-xs text-muted-foreground">
        {item.scan_id ? <span title={item.scan_id}>{item.scan_id.slice(0, 8)}</span> : ABSENT}
      </td>
    </tr>
  );
}
