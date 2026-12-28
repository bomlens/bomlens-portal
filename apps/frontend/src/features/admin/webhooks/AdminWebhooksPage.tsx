// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * AdminWebhooksPage (`/admin/webhooks`): inbound GitHub / GitLab webhook
 * deliveries, newest first, to answer "I pushed, why is there no scan?".
 *
 * Filters live in the URL. An unknown provider or outcome in a hand-edited
 * link is sent as written and the server refuses it, so the table never shows
 * an unfiltered list under a filtered URL. A delivery refused before it was
 * recorded has no row; the note above the table says so even when empty.
 */
import { HistoryIcon, SyncIcon, XIcon } from "@primer/octicons-react";
import { Select } from "@primer/react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link, useSearchParams } from "react-router-dom";

import { EmptyState } from "@/components/EmptyState";
import { MoreFiltersMenu } from "@/components/filters/MoreFiltersMenu";
import { PageHeader } from "@/components/PageHeader";
import { Alert, AlertDescription } from "@/components/primer/alert";
import { Button } from "@/components/primer/Button";
import { Input } from "@/components/primer/Input";
import { Label } from "@/components/primer/Label";
import { Skeleton } from "@/components/primer/Skeleton";
import RelativeTime from "@/components/RelativeTime";
import { adminErrorMessageKey } from "@/features/admin/lib/adminErrorMessage";
import "@/features/admin/adminLocale";
import { AdminWebhookDrawer } from "@/features/admin/webhooks/AdminWebhookDrawer";
import {
  NO_OUTCOME,
  WEBHOOK_OUTCOMES,
  WEBHOOK_PROVIDERS,
  type WebhookDeliveryItem,
} from "@/features/admin/webhooks/api/adminWebhooksApi";
import { useAdminWebhooks } from "@/features/admin/webhooks/api/useAdminWebhooks";
import { OutcomeBadge } from "@/features/admin/webhooks/OutcomeBadge";
import { ProblemError } from "@/lib/problem";
import { cn } from "@/lib/utils";

const EXTRA_FILTER_IDS = ["event_type", "delivery_id", "from", "to"] as const;
type ExtraFilterId = (typeof EXTRA_FILTER_IDS)[number];

const PAGE_SIZE_OPTIONS = [25, 50, 100] as const;
const DEFAULT_PAGE_SIZE = 50;

// datetime-local values: YYYY-MM-DDTHH:mm with optional :ss.
const DATETIME_LOCAL_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2})?$/;
function parseDateTimeParam(v: string | null): string {
  return v && DATETIME_LOCAL_RE.test(v) ? v : "";
}
function parseTextParam(v: string | null, maxLength: number): string {
  return v ? v.slice(0, maxLength) : "";
}
function parsePageParam(v: string | null): number {
  if (!v) return 1;
  const n = Number.parseInt(v, 10);
  return Number.isFinite(n) && n >= 1 ? n : 1;
}
function parsePageSizeParam(
  v: string | null,
): (typeof PAGE_SIZE_OPTIONS)[number] {
  const n = v ? Number.parseInt(v, 10) : Number.NaN;
  return (PAGE_SIZE_OPTIONS as readonly number[]).includes(n)
    ? (n as (typeof PAGE_SIZE_OPTIONS)[number])
    : DEFAULT_PAGE_SIZE;
}

/**
 * Local mirror for a URL-backed text filter. The input updates on every
 * keystroke; the URL param updates after 300ms of quiet so typing doesn't
 * create a history entry (and a server query) per character. A param
 * change from outside (back/forward, hand-edited URL) flows back into the
 * input. Committing the raw value keeps `paramValue === input` after the
 * round-trip so the debounce effect settles.
 */
function useDebouncedFilterInput(
  paramValue: string,
  commit: (next: string | null) => void,
): [string, (next: string) => void] {
  const [input, setInput] = useState(paramValue);
  useEffect(() => {
    setInput(paramValue);
  }, [paramValue]);
  useEffect(() => {
    if (input === paramValue) return undefined;
    const id = setTimeout(() => commit(input === "" ? null : input), 300);
    return () => clearTimeout(id);
  }, [input, paramValue, commit]);
  return [input, setInput];
}

/** The select's "no filter" value; a URL may spell it out. */
function parseChoiceParam(v: string | null, maxLength: number): string {
  return v === "all" ? "" : parseTextParam(v, maxLength);
}

/** `known`, plus the URL's value when it is not one of them. */
function withCurrent(known: readonly string[], current: string): string[] {
  return current && !known.includes(current) ? [...known, current] : [...known];
}

export function AdminWebhooksPage() {
  const { t } = useTranslation("admin");

  const [searchParams, setSearchParams] = useSearchParams();
  const provider = parseChoiceParam(searchParams.get("provider"), 16);
  const outcome = parseChoiceParam(searchParams.get("outcome"), 32);
  const projectId = parseTextParam(searchParams.get("project_id"), 64);
  const eventType = parseTextParam(searchParams.get("event_type"), 64);
  const deliveryId = parseTextParam(searchParams.get("delivery_id"), 128);
  const fromParam = parseDateTimeParam(searchParams.get("from"));
  const toParam = parseDateTimeParam(searchParams.get("to"));
  const page = parsePageParam(searchParams.get("page"));
  const pageSize = parsePageSizeParam(searchParams.get("page_size"));

  const updateParam = useCallback(
    (key: string, next: string | null) => {
      setSearchParams((prev) => {
        const out = new URLSearchParams(prev);
        if (next == null || next === "") out.delete(key);
        else out.set(key, next);
        if (key !== "page") out.delete("page");
        return out;
      });
    },
    [setSearchParams],
  );
  const commitEventType = useCallback(
    (next: string | null) => updateParam("event_type", next),
    [updateParam],
  );
  const commitDeliveryId = useCallback(
    (next: string | null) => updateParam("delivery_id", next),
    [updateParam],
  );
  const [eventInput, setEventInput] = useDebouncedFilterInput(
    eventType,
    commitEventType,
  );
  const [deliveryInput, setDeliveryInput] = useDebouncedFilterInput(
    deliveryId,
    commitDeliveryId,
  );

  const [shownExtras, setShownExtras] = useState<ReadonlySet<ExtraFilterId>>(
    () => new Set(),
  );
  const activeExtras = useMemo(() => {
    const out = new Set<ExtraFilterId>(shownExtras);
    if (eventType) out.add("event_type");
    if (deliveryId) out.add("delivery_id");
    if (fromParam) out.add("from");
    if (toParam) out.add("to");
    return out;
  }, [shownExtras, eventType, deliveryId, fromParam, toParam]);
  const toggleExtra = useCallback(
    (id: string) => {
      const key = id as ExtraFilterId;
      if (activeExtras.has(key)) {
        updateParam(key, null);
        setShownExtras((prev) => {
          const next = new Set(prev);
          next.delete(key);
          return next;
        });
      } else {
        setShownExtras((prev) => new Set(prev).add(key));
      }
    },
    [activeExtras, updateParam],
  );

  const query = useAdminWebhooks({
    provider,
    outcome,
    project_id: projectId,
    event_type: eventType,
    delivery_id: deliveryId,
    from: fromParam,
    to: toParam,
    page,
    page_size: pageSize,
  });
  const items = query.data?.items ?? [];
  const total = query.data?.total ?? 0;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  // A 422 is the URL's fault: asking again would give the same answer.
  const invalidFilter =
    query.error instanceof ProblemError && query.error.status === 422;
  const isEmpty = !query.isLoading && !query.isError && items.length === 0;

  const [openEntry, setOpenEntry] = useState<WebhookDeliveryItem | null>(null);

  const selectFilter = (
    name: "provider" | "outcome",
    value: string,
    options: string[],
    label: (option: string) => string,
  ) => (
    <div className="w-48">
      <Label
        htmlFor={`admin-webhooks-${name}`}
        className="text-xs text-muted-foreground"
      >
        {t(`admin.webhooks.filter.${name}_label`)}
      </Label>
      <Select
        block
        id={`admin-webhooks-${name}`}
        data-testid={`admin-webhooks-${name}`}
        value={value || "all"}
        onChange={(e) =>
          updateParam(name, e.target.value === "all" ? null : e.target.value)
        }
      >
        <option value="all">{t(`admin.webhooks.filter.${name}_all`)}</option>
        {options.map((option) => (
          <option key={option} value={option}>
            {label(option)}
          </option>
        ))}
      </Select>
    </div>
  );

  const textFilter = (
    id: "event_type" | "delivery_id",
    value: string,
    onChange: (next: string) => void,
    maxLength: number,
  ) =>
    activeExtras.has(id) ? (
      <div className="w-56">
        <Label
          htmlFor={`admin-webhooks-${id}`}
          className="text-xs text-muted-foreground"
        >
          {t(`admin.webhooks.filter.${id}_label`)}
        </Label>
        <Input
          id={`admin-webhooks-${id}`}
          data-testid={`admin-webhooks-${id}`}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          className="h-8 font-mono text-xs"
          maxLength={maxLength}
        />
      </div>
    ) : null;

  const dateFilter = (id: "from" | "to", value: string) =>
    activeExtras.has(id) ? (
      <div className="w-48 shrink-0">
        <Label
          htmlFor={`admin-webhooks-${id}`}
          className="text-xs text-muted-foreground"
        >
          {t(`admin.webhooks.filter.${id}_label`)}
        </Label>
        <Input
          id={`admin-webhooks-${id}`}
          data-testid={`admin-webhooks-${id}`}
          type="datetime-local"
          value={value}
          onChange={(e) => updateParam(id, e.target.value || null)}
          className="h-8 font-mono text-xs"
        />
      </div>
    ) : null;

  return (
    <div className="flex h-full flex-col" data-testid="admin-webhooks-page">
      <PageHeader
        title={t("admin.webhooks.title")}
        description={t("admin.webhooks.subtitle")}
        actions={
          <Button
            size="sm"
            variant="outline"
            onClick={() => query.refetch()}
            disabled={query.isFetching}
            data-testid="admin-webhooks-refresh"
          >
            <SyncIcon
              size={16}
              className={cn(query.isFetching && "animate-spin")}
            />
            {t("admin.webhooks.actions.refresh")}
          </Button>
        }
      />

      <div
        className="flex flex-wrap items-end gap-3 border-b bg-card px-6 py-3"
        data-testid="admin-webhooks-toolbar"
      >
        {selectFilter(
          "provider",
          provider,
          withCurrent(WEBHOOK_PROVIDERS, provider),
          (option) => option,
        )}
        {selectFilter(
          "outcome",
          outcome,
          withCurrent([...WEBHOOK_OUTCOMES, NO_OUTCOME], outcome),
          (option) =>
            option === NO_OUTCOME ||
            (WEBHOOK_OUTCOMES as readonly string[]).includes(option)
              ? t(`admin.webhooks.label.${option}`)
              : option,
        )}
        {textFilter("event_type", eventInput, setEventInput, 64)}
        {textFilter("delivery_id", deliveryInput, setDeliveryInput, 128)}
        {dateFilter("from", fromParam)}
        {dateFilter("to", toParam)}
        {projectId ? (
          <Button
            size="sm"
            variant="outline"
            onClick={() => updateParam("project_id", null)}
            data-testid="admin-webhooks-project-chip"
          >
            {t("admin.webhooks.filter.project_chip", {
              name:
                items.find((i) => i.project_id === projectId)?.project_name ??
                projectId,
            })}
            <XIcon size={16} />
          </Button>
        ) : null}
        <MoreFiltersMenu
          availableFilters={EXTRA_FILTER_IDS.map((id) => ({
            id,
            label: t(`admin.webhooks.filter.${id}_label`),
          }))}
          activeFilterIds={activeExtras}
          onSelect={toggleExtra}
          testId="admin-webhooks-more-filters"
        />
      </div>

      <div
        className="border-b bg-card px-6 py-2 text-xs text-muted-foreground"
        data-testid="admin-webhooks-refused-note"
      >
        {t("admin.webhooks.refused_note")}
      </div>

      <div
        className="min-h-0 flex-1 overflow-auto"
        data-testid="admin-webhooks-table"
        aria-busy={query.isLoading}
      >
        {query.isError ? (
          <div className="px-6 py-4">
            <Alert variant="destructive" data-testid="admin-webhooks-error">
              <AlertDescription>
                {invalidFilter
                  ? t("admin.webhooks.filter_invalid")
                  : t(adminErrorMessageKey(query.error))}
              </AlertDescription>
            </Alert>
            {invalidFilter ? (
              <Button
                size="sm"
                variant="outline"
                className="mt-3"
                onClick={() => setSearchParams({})}
                data-testid="admin-webhooks-clear-filters"
              >
                {t("admin.webhooks.filter_clear")}
              </Button>
            ) : null}
          </div>
        ) : null}

        {isEmpty ? (
          <EmptyState
            icon={<HistoryIcon size={24} />}
            title={t("admin.webhooks.empty_title")}
            description={t("admin.webhooks.empty")}
            data-testid="admin-webhooks-empty"
          />
        ) : query.isError ? null : (
          <table className="w-full min-w-[52rem] text-sm">
            <thead className="sticky top-0 bg-card">
              <tr className="border-b text-left text-xs font-semibold text-muted-foreground">
                <th className="px-6 py-2">
                  {t("admin.webhooks.column.received_at")}
                </th>
                <th className="px-3 py-2">
                  {t("admin.webhooks.column.provider")}
                </th>
                <th className="px-3 py-2">
                  {t("admin.webhooks.column.event")}
                </th>
                <th className="px-3 py-2">
                  {t("admin.webhooks.column.project")}
                </th>
                <th className="px-3 py-2">
                  {t("admin.webhooks.column.outcome")}
                </th>
                <th className="py-2 pl-3 pr-6">
                  {t("admin.webhooks.column.scan")}
                </th>
              </tr>
            </thead>
            <tbody>
              {query.isLoading
                ? Array.from({ length: 6 }).map((_, i) => (
                    <tr key={`skeleton-${i}`} className="border-b">
                      <td className="px-6 py-2" colSpan={6}>
                        <Skeleton className="h-5 w-full" />
                      </td>
                    </tr>
                  ))
                : items.map((entry) => (
                    <tr
                      key={entry.id}
                      data-testid="admin-webhooks-row"
                      data-outcome={entry.outcome ?? NO_OUTCOME}
                      data-delivery-id={entry.delivery_id}
                      className="cursor-pointer border-b transition-colors duration-fast ease-out-soft hover:bg-accent/40 focus-within:bg-accent/40"
                      style={{ height: "var(--table-row)" }}
                      tabIndex={0}
                      onClick={() => setOpenEntry(entry)}
                      onKeyDown={(e) => {
                        if (e.target !== e.currentTarget) return;
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          setOpenEntry(entry);
                        }
                      }}
                    >
                      <td className="whitespace-nowrap px-6 font-mono text-xs text-muted-foreground">
                        <RelativeTime
                          value={entry.received_at}
                          display="absolute"
                        />
                      </td>
                      <td className="px-3 font-mono text-xs">
                        {entry.provider}
                      </td>
                      <td className="px-3 font-mono text-xs">
                        {entry.event_type}
                      </td>
                      <td className="max-w-[16rem] truncate px-3">
                        {entry.project_id ? (
                          <Link
                            className="text-brand hover:underline"
                            to={`/projects/${entry.project_id}`}
                            onClick={(e) => e.stopPropagation()}
                          >
                            {entry.project_name ?? entry.project_id}
                          </Link>
                        ) : (
                          "—"
                        )}
                      </td>
                      <td className="whitespace-nowrap px-3">
                        <OutcomeBadge item={entry} />
                      </td>
                      <td className="pl-3 pr-6 font-mono text-xs">
                        {entry.enqueued_scan_id ? (
                          <Link
                            className="text-brand hover:underline"
                            to={`/scans/${entry.enqueued_scan_id}`}
                            onClick={(e) => e.stopPropagation()}
                            data-testid="admin-webhooks-scan-link"
                          >
                            {entry.enqueued_scan_id.slice(0, 8)}
                          </Link>
                        ) : (
                          "—"
                        )}
                      </td>
                    </tr>
                  ))}
            </tbody>
          </table>
        )}
      </div>

      <footer
        className="flex shrink-0 items-center justify-between border-t bg-card px-6 py-2 text-xs"
        data-testid="admin-webhooks-pagination"
      >
        <div className="flex items-center gap-2">
          <label
            htmlFor="admin-webhooks-page-size"
            className="text-muted-foreground"
          >
            {t("admin.users.pagination.page_size_label")}
          </label>
          <Select
            id="admin-webhooks-page-size"
            data-testid="admin-webhooks-page-size"
            value={pageSize}
            onChange={(e) => {
              const next = Number(e.target.value);
              updateParam(
                "page_size",
                next === DEFAULT_PAGE_SIZE ? null : String(next),
              );
            }}
          >
            {PAGE_SIZE_OPTIONS.map((opt) => (
              <option key={opt} value={opt}>
                {opt}
              </option>
            ))}
          </Select>
        </div>
        <div className="flex items-center gap-2">
          <span className="text-muted-foreground">
            {t("admin.users.pagination.page_label", {
              page,
              total: totalPages,
            })}
          </span>
          <Button
            size="sm"
            variant="outline"
            disabled={page <= 1}
            onClick={() =>
              updateParam("page", page <= 2 ? null : String(page - 1))
            }
            data-testid="admin-webhooks-page-prev"
          >
            {t("admin.users.pagination.previous")}
          </Button>
          <Button
            size="sm"
            variant="outline"
            disabled={page >= totalPages}
            onClick={() => updateParam("page", String(page + 1))}
            data-testid="admin-webhooks-page-next"
          >
            {t("admin.users.pagination.next")}
          </Button>
        </div>
      </footer>

      <AdminWebhookDrawer
        entry={openEntry}
        onClose={() => setOpenEntry(null)}
        onFilterProject={(id) => {
          setOpenEntry(null);
          updateParam("project_id", id);
        }}
      />
    </div>
  );
}
