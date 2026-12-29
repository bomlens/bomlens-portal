// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * `/admin/sign-in-failures`: how many sign-ins failed, when, from which client
 * addresses and against which accounts. Read only; the period is in the URL.
 */
import { ShieldCheckIcon, SyncIcon } from "@primer/octicons-react";
import { useId, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import { Alert, AlertDescription } from "@/components/primer/alert";
import { Button } from "@/components/primer/Button";
import { FilterChips } from "@/components/primer/FilterChips";
import { Skeleton } from "@/components/primer/Skeleton";
import { TableFrame } from "@/components/primer/TableFrame";
import "@/features/admin/adminLocale";
import { adminErrorMessageKey } from "@/features/admin/lib/adminErrorMessage";
import {
  OUTCOMES,
  isTooSlow,
  useSignInFailures,
  type FailureCounts,
  type Outcome,
  type SignInFailures,
} from "@/features/admin/sign-in-failures/api";
import { useUrlEnum } from "@/hooks/useUrlState";
import { formatAbsoluteDate, formatAbsoluteTime } from "@/lib/absoluteTime";
import { formatNumber, resolveLocale } from "@/lib/format";
import { cn } from "@/lib/utils";

const DAYS = ["1", "2", "7", "30", "90"] as const;
type Days = (typeof DAYS)[number];

/** An account is not known when the address limit refuses an attempt. */
const ACCOUNT_OUTCOMES = OUTCOMES.filter((outcome) => outcome !== "rate_limited");

export function AdminSignInFailuresPage() {
  const { t } = useTranslation("admin");
  const [days, setDays] = useUrlEnum<Days>("days", DAYS, "7");
  const query = useSignInFailures(Number(days));
  const data = query.isError ? undefined : query.data;

  return (
    <div className="flex h-full flex-col" data-testid="admin-sign-in-failures-page">
      <PageHeader
        title={t("admin.sign_in_failures.title")}
        description={t("admin.sign_in_failures.subtitle")}
        actions={
          <Button
            size="sm"
            variant="outline"
            onClick={() => void query.refetch()}
            disabled={query.isFetching}
            data-testid="admin-sign-in-failures-refresh"
          >
            <SyncIcon className={cn("h-4 w-4", query.isFetching && "animate-spin")} />
            {t("admin.sign_in_failures.refresh")}
          </Button>
        }
      />

      <div
        className="space-y-6 px-6 py-4"
        aria-busy={query.isLoading || query.isPlaceholderData}
        data-testid="admin-sign-in-failures-body"
      >
        <FilterChips
          label={t("admin.sign_in_failures.period.label")}
          value={days}
          onChange={setDays}
          options={DAYS.map((value) => ({
            value,
            label: t(`admin.sign_in_failures.period.${value}`),
          }))}
          data-testid="admin-sign-in-failures-days"
        />
        {query.isError ? (
          <Alert variant="destructive" data-testid="admin-sign-in-failures-error">
            <AlertDescription>
              {isTooSlow(query.error)
                ? t("admin.sign_in_failures.too_slow")
                : t(adminErrorMessageKey(query.error))}
            </AlertDescription>
          </Alert>
        ) : null}
        {query.isLoading ? <Skeleton className="h-40 w-full" /> : null}
        {data && data.totals.total === 0 ? (
          <EmptyState
            icon={<ShieldCheckIcon size={24} />}
            title={t("admin.sign_in_failures.empty_title")}
            description={t("admin.sign_in_failures.empty")}
            data-testid="admin-sign-in-failures-empty"
          />
        ) : null}
        {data && data.totals.total > 0 ? (
          <>
            <Periods data={data} />
            <Addresses data={data} />
            <Accounts data={data} />
          </>
        ) : null}
        {data ? (
          <p className="text-xs text-muted-foreground">
            {t("admin.sign_in_failures.kept", { days: data.retention_days })}
          </p>
        ) : null}
      </div>
    </div>
  );
}

function useCount(): (value: number) => string {
  const { i18n } = useTranslation("admin");
  const locale = resolveLocale(i18n);
  return (value) => formatNumber(value, locale);
}

function Section({ title, note, children }: { title: string; note: string; children: ReactNode }) {
  const id = useId();
  return (
    <section aria-labelledby={id} className="space-y-2">
      <div>
        <h2 id={id} className="text-sm font-semibold">
          {title}
        </h2>
        <p className="text-xs text-muted-foreground">{note}</p>
      </div>
      {children}
    </section>
  );
}

function Head({ first, outcomes }: { first: string; outcomes: readonly Outcome[] }) {
  const { t } = useTranslation("admin");
  return (
    <thead className="bg-card">
      <tr className="border-b text-left text-xs font-semibold text-muted-foreground">
        <th scope="col" className="px-3 py-2">
          {first}
        </th>
        {outcomes.map((outcome) => (
          <th key={outcome} scope="col" className="px-3 py-2 text-right">
            {t(`admin.sign_in_failures.outcome.${outcome}`)}
          </th>
        ))}
        <th scope="col" className="px-3 py-2 text-right">
          {t("admin.sign_in_failures.column.total")}
        </th>
      </tr>
    </thead>
  );
}

function Counts({ counts, outcomes }: { counts: FailureCounts; outcomes: readonly Outcome[] }) {
  const count = useCount();
  return (
    <>
      {[...outcomes, "total" as const].map((name) => (
        <td
          key={name}
          className={cn(
            "px-3 py-2 text-right tabular-nums",
            counts[name] === 0 && "text-muted-foreground",
            name === "total" && counts[name] > 0 && "font-semibold",
          )}
          data-count={name}
        >
          {count(counts[name])}
        </td>
      ))}
    </>
  );
}

/** A line under the listed ones whose attempts are known only as a sum. */
function RestRow({ label, value, span, name }: {
  label: string;
  value: number;
  span: number;
  name: string;
}) {
  const count = useCount();
  return (
    <tr className="border-b text-muted-foreground last:border-b-0" data-testid={`rest-${name}`}>
      <td className="px-3 py-2" colSpan={span}>
        {label}
      </td>
      <td className="px-3 py-2 text-right tabular-nums">{count(value)}</td>
    </tr>
  );
}

const ROW = "border-b last:border-b-0";

function Periods({ data }: { data: SignInFailures }) {
  const { t, i18n } = useTranslation("admin");
  const count = useCount();
  const locale = resolveLocale(i18n);
  return (
    <Section
      title={t("admin.sign_in_failures.periods.title")}
      note={t(`admin.sign_in_failures.periods.note_${data.period}`, {
        total: count(data.totals.total),
      })}
    >
      <TableFrame maxHeight="24rem">
        <table className="w-full text-sm">
          <Head first={t(`admin.sign_in_failures.column.${data.period}`)} outcomes={OUTCOMES} />
          <tbody data-testid="sign-in-failure-periods">
            {[...data.periods].reverse().map((entry) => (
              <tr key={entry.start} className={ROW}>
                <td className="whitespace-nowrap px-3 py-2">
                  <time dateTime={entry.start}>
                    {data.period === "day"
                      ? formatAbsoluteDate(entry.start.slice(0, 10), locale)
                      : formatAbsoluteTime(entry.start, locale)}
                  </time>
                </td>
                <Counts counts={entry} outcomes={OUTCOMES} />
              </tr>
            ))}
          </tbody>
        </table>
      </TableFrame>
    </Section>
  );
}

function Addresses({ data }: { data: SignInFailures }) {
  const { t } = useTranslation("admin");
  const count = useCount();
  return (
    <Section
      title={t("admin.sign_in_failures.addresses.title")}
      note={t("admin.sign_in_failures.addresses.note", {
        shown: count(data.addresses.length),
        all: count(data.address_count),
      })}
    >
      <TableFrame>
        <table className="w-full text-sm">
          <Head first={t("admin.sign_in_failures.column.address")} outcomes={OUTCOMES} />
          <tbody data-testid="sign-in-failure-addresses">
            {data.addresses.map((entry) => (
              <tr key={entry.address} className={ROW} data-testid="sign-in-failure-address">
                <td className="px-3 py-2 font-mono text-xs">{entry.address}</td>
                <Counts counts={entry} outcomes={OUTCOMES} />
              </tr>
            ))}
            <RestRow
              name="other-addresses"
              label={t("admin.sign_in_failures.rest.other_addresses")}
              value={data.other_addresses}
              span={OUTCOMES.length + 1}
            />
          </tbody>
        </table>
      </TableFrame>
      <p className="text-xs text-muted-foreground" data-testid="sign-in-failure-address-note">
        {t("admin.sign_in_failures.addresses.hint")}
      </p>
    </Section>
  );
}

function Accounts({ data }: { data: SignInFailures }) {
  const { t } = useTranslation("admin");
  const count = useCount();
  const rest = [
    ["unknown", data.unknown_account],
    ["unresolved", data.unresolved_account],
    ["other_accounts", data.other_accounts],
  ] as const;
  return (
    <Section
      title={t("admin.sign_in_failures.accounts.title")}
      note={t("admin.sign_in_failures.accounts.note", {
        shown: count(data.accounts.length),
        all: count(data.account_count),
      })}
    >
      <TableFrame>
        <table className="w-full text-sm">
          <Head first={t("admin.sign_in_failures.column.account")} outcomes={ACCOUNT_OUTCOMES} />
          <tbody data-testid="sign-in-failure-accounts">
            {data.accounts.map((entry) => (
              <tr key={entry.user_id} className={ROW} data-testid="sign-in-failure-account">
                <td className="px-3 py-2">
                  <Link
                    to={`/admin/users?user=${entry.user_id}`}
                    className="text-brand hover:underline"
                  >
                    {entry.email}
                  </Link>
                  <div className="text-xs text-muted-foreground">
                    {[
                      entry.full_name,
                      entry.is_active ? null : t("admin.sign_in_failures.accounts.inactive"),
                    ]
                      .filter(Boolean)
                      .join(" · ")}
                  </div>
                </td>
                <Counts counts={entry} outcomes={ACCOUNT_OUTCOMES} />
              </tr>
            ))}
            {rest.map(([name, value]) => (
              <RestRow
                key={name}
                name={name}
                label={t(`admin.sign_in_failures.rest.${name}`)}
                value={value}
                span={ACCOUNT_OUTCOMES.length + 1}
              />
            ))}
          </tbody>
        </table>
      </TableFrame>
      <p className="text-xs text-muted-foreground">
        {t("admin.sign_in_failures.accounts.hint")}
      </p>
    </Section>
  );
}
