// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { Select } from "@primer/react";
import { ChevronDownIcon, ChevronRightIcon } from "@primer/octicons-react";
import { useId, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link, useSearchParams } from "react-router-dom";

import RelativeTime from "@/components/RelativeTime";
import { Badge } from "@/components/primer/badge";
import { Button } from "@/components/primer/Button";
import { Checkbox } from "@/components/primer/Checkbox";
import { MultiSelect } from "@/components/primer/multi-select";
import { Notice } from "@/components/primer/Notice";
import { PrimerDialog } from "@/components/primer/PrimerDialog";
import { Skeleton } from "@/components/primer/Skeleton";
import { Textarea } from "@/components/primer/Textarea";

import { findingErrorMessage } from "./findingErrors";
import { holdErrorKind, holdErrorMessage } from "./holdErrors";
import {
  HOLD_BATCH_MAX,
  HOLD_REASON_MAX,
  HOLD_REASON_MIN,
  HOLD_STATUSES,
  HOLDS_PARAM,
  holdOutcomeError,
  scanTargetLabel,
  useDecideHolds,
  useHolds,
  useRequestHoldRelease,
  type HoldAction,
  type HoldDecisionResponse,
  type HoldStatus,
  type SecurityFindingHold,
} from "./holdsApi";
import { RetireTargetForm } from "./RetireTargetForm";
import { CHECK_TYPES, type CheckType } from "./vocabulary";

const STATUS_TONE: Record<HoldStatus, "warning" | "success" | "neutral"> = {
  open: "warning",
  released: "success",
  dismissed: "neutral",
};

function readCheck(value: string | null): CheckType | null {
  return (CHECK_TYPES as readonly string[]).includes(value ?? "")
    ? (value as CheckType)
    : null;
}

/**
 * Held resolutions of one check (unit 2a-14b). A hold is the batch of
 * resolutions one baseline run would have made in one scan target, kept for a
 * person: when many findings disappeared at once, the tool version changed,
 * the rule list was unclear, or the target was retired.
 *
 * `?holds=<check>` keeps the panel open on a check, so a reload or a link
 * from the finding drawer lands on it. Group Admins release (the resolutions
 * are recorded) or dismiss (the findings stay open) up to 50 holds at once;
 * each hold is answered on its own. Everyone else reads.
 */
export function HoldsPanel({
  projectId,
  canDecide,
  isSuperAdmin,
  defaultCheck,
}: {
  projectId: string;
  /** Group Admin or super admin, outside the read-only demo. */
  canDecide: boolean;
  isSuperAdmin: boolean;
  /** The check the panel opens on when the URL names none. */
  defaultCheck: CheckType;
}) {
  const { t } = useTranslation("devsecops");
  const [params, setParams] = useSearchParams();
  const check = readCheck(params.get(HOLDS_PARAM));
  const open = check !== null;
  const checkId = useId();

  function setCheck(next: CheckType | null) {
    setParams(
      (prev) => {
        const merged = new URLSearchParams(prev);
        if (next) merged.set(HOLDS_PARAM, next);
        else merged.delete(HOLDS_PARAM);
        return merged;
      },
      { replace: false },
    );
  }

  return (
    <section className="rounded-md border bg-card" data-testid="findings-holds">
      <button
        type="button"
        className="flex w-full items-center gap-2 px-4 py-2 text-left text-sm font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        aria-expanded={open}
        onClick={() => setCheck(open ? null : defaultCheck)}
        data-testid="findings-holds-toggle"
      >
        {open ? <ChevronDownIcon size={16} /> : <ChevronRightIcon size={16} />}
        {t("findings.holds.title")}
      </button>
      {check ? (
        <div className="space-y-3 px-4 pb-4">
          <p className="text-xs text-muted-foreground">
            {t("findings.holds.intro")}
          </p>
          {!canDecide ? (
            <p
              className="text-xs text-muted-foreground"
              data-testid="holds-read-only"
            >
              {t("findings.holds.read_only")}
            </p>
          ) : null}
          <div className="flex flex-wrap items-end gap-3">
            <div className="space-y-1">
              <label
                htmlFor={checkId}
                className="block text-xs font-medium text-muted-foreground"
              >
                {t("findings.holds.check")}
              </label>
              <Select
                id={checkId}
                size="small"
                value={check}
                onChange={(event) =>
                  setCheck(readCheck(event.target.value) ?? defaultCheck)
                }
                data-testid="holds-check"
              >
                {CHECK_TYPES.map((value) => (
                  <Select.Option key={value} value={value}>
                    {t(`check.${value}`)}
                  </Select.Option>
                ))}
              </Select>
            </div>
          </div>
          {/* A new check starts with a new selection and filter. */}
          <HoldsOfCheck
            key={check}
            projectId={projectId}
            check={check}
            canDecide={canDecide}
            isSuperAdmin={isSuperAdmin}
          />
        </div>
      ) : null}
    </section>
  );
}

function HoldsOfCheck({
  projectId,
  check,
  canDecide,
  isSuperAdmin,
}: {
  projectId: string;
  check: CheckType;
  canDecide: boolean;
  isSuperAdmin: boolean;
}) {
  const { t } = useTranslation("devsecops");
  const [statuses, setStatuses] = useState<HoldStatus[]>(["open"]);
  const [selected, setSelected] = useState<Map<string, SecurityFindingHold>>(
    () => new Map(),
  );
  const [retiring, setRetiring] = useState<SecurityFindingHold | null>(null);
  const holds = useHolds(projectId, check, statuses);
  const items = useMemo(
    () => holds.data?.pages.flatMap((page) => page.items) ?? [],
    [holds.data],
  );
  const root = t("findings.drawer.root_target");
  const choosable = items.filter((hold) => hold.status === "open");
  const allChosen =
    choosable.length > 0 && choosable.every((hold) => selected.has(hold.id));

  function toggle(hold: SecurityFindingHold) {
    setSelected((prev) => {
      const next = new Map(prev);
      if (next.has(hold.id)) next.delete(hold.id);
      else next.set(hold.id, hold);
      return next;
    });
  }

  return (
    <div className="space-y-3">
      <div
        className="flex flex-wrap items-end gap-3"
        role="group"
        aria-label={t("findings.holds.filters")}
      >
        <div className="space-y-1">
          <span
            className="block text-xs font-medium text-muted-foreground"
            aria-hidden
          >
            {t("findings.holds.status_filter")}
          </span>
          <MultiSelect
            label={t("findings.holds.status_filter")}
            testId="holds-filter-status"
            options={HOLD_STATUSES.map((value) => ({
              value,
              label: t(`findings.holds.status.${value}`),
            }))}
            selected={statuses}
            onChange={(next) => {
              setStatuses(next as HoldStatus[]);
              setSelected(new Map());
            }}
          />
        </div>
      </div>
      {canDecide ? (
        <HoldsDecisionBar
          projectId={projectId}
          check={check}
          selected={[...selected.values()]}
          isSuperAdmin={isSuperAdmin}
          onClear={() => setSelected(new Map())}
        />
      ) : null}
      {holds.isLoading ? (
        <div className="space-y-2" aria-busy="true" data-testid="holds-loading">
          <Skeleton className="h-10 w-full" />
          <Skeleton className="h-10 w-full" />
        </div>
      ) : holds.isError ? (
        <Notice tone="error" data-testid="holds-load-error">
          {findingErrorMessage(holds.error, t, "findings.holds.load_failed")}
        </Notice>
      ) : items.length === 0 ? (
        <p
          className="rounded-md border p-4 text-sm text-muted-foreground"
          data-testid="holds-empty"
        >
          {t("findings.holds.empty")}
        </p>
      ) : (
        <div className="overflow-x-auto rounded-md border">
          <table
            className="w-full min-w-[880px] text-sm"
            data-testid="holds-list"
            data-loaded={items.length}
          >
            <caption className="sr-only">
              {t("findings.holds.caption", { check: t(`check.${check}`) })}
            </caption>
            <thead className="bg-muted/30 text-left text-xs font-semibold text-muted-foreground">
              <tr className="h-8 border-b">
                <th scope="col" className="w-8 px-3">
                  {canDecide ? (
                    <Checkbox
                      checked={allChosen}
                      disabled={choosable.length === 0}
                      onChange={() =>
                        setSelected(
                          allChosen
                            ? new Map()
                            : new Map(choosable.map((hold) => [hold.id, hold])),
                        )
                      }
                      aria-label={t("findings.holds.select_all")}
                      data-testid="holds-select-all"
                    />
                  ) : (
                    <span className="sr-only">
                      {t("findings.holds.select")}
                    </span>
                  )}
                </th>
                <th scope="col" className="px-2">
                  {t("findings.holds.col.target")}
                </th>
                <th scope="col" className="px-2">
                  {t("findings.holds.col.reason")}
                </th>
                <th scope="col" className="px-2">
                  {t("findings.holds.col.status")}
                </th>
                <th scope="col" className="px-2">
                  {t("findings.holds.col.held")}
                </th>
                <th scope="col" className="px-2">
                  {t("findings.holds.col.run")}
                </th>
                <th scope="col" className="px-2">
                  {t("findings.holds.col.notes")}
                </th>
                <th scope="col" className="px-2">
                  <span className="sr-only">
                    {t("findings.holds.col.actions")}
                  </span>
                </th>
              </tr>
            </thead>
            <tbody>
              {items.map((hold) => {
                const label = scanTargetLabel(
                  hold.unit.tool_family,
                  hold.unit.scan_target,
                  root,
                );
                return (
                  <tr
                    key={hold.id}
                    className="border-b last:border-b-0 hover:bg-muted/50"
                    style={{ height: "var(--table-row)" }}
                    data-testid="hold-row"
                    data-hold-id={hold.id}
                    data-status={hold.status}
                    data-reason={hold.reason}
                  >
                    <td className="px-3">
                      {canDecide && hold.status === "open" ? (
                        <Checkbox
                          checked={selected.has(hold.id)}
                          onChange={() => toggle(hold)}
                          aria-label={t("findings.holds.select_row", {
                            target: label,
                          })}
                          data-testid="hold-row-select"
                        />
                      ) : null}
                    </td>
                    <td className="max-w-[14rem] truncate px-2 font-mono text-xs" title={label}>
                      {label}
                    </td>
                    <td className="px-2 text-xs">
                      {t(`findings.hold_reason.${hold.reason}`)}
                    </td>
                    <td className="px-2">
                      <Badge tone={STATUS_TONE[hold.status]}>
                        {t(`findings.holds.status.${hold.status}`)}
                      </Badge>
                    </td>
                    <td className="px-2 text-xs">
                      {t("findings.holds.held_of", {
                        held: hold.held_count,
                        count: hold.finding_count,
                      })}
                    </td>
                    <td className="px-2 text-xs">
                      <RelativeTime value={hold.run_received_at} />
                    </td>
                    <td className="px-2 text-xs text-muted-foreground">
                      <HoldNotes hold={hold} isSuperAdmin={isSuperAdmin} />
                    </td>
                    <td className="px-2 text-right">
                      {canDecide && hold.unit.retired_at === null ? (
                        <Button
                          type="button"
                          size="sm"
                          variant="ghost"
                          onClick={() => setRetiring(hold)}
                          aria-label={t("findings.retire.open_for", {
                            target: label,
                          })}
                          data-testid="hold-row-retire"
                        >
                          {t("findings.retire.open")}
                        </Button>
                      ) : null}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {holds.hasNextPage ? (
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={holds.isFetchingNextPage}
          onClick={() => void holds.fetchNextPage()}
          data-testid="holds-load-more"
        >
          {t("findings.holds.load_more")}
        </Button>
      ) : null}
      {retiring ? (
        <PrimerDialog
          open
          onOpenChange={(next) => {
            if (!next) setRetiring(null);
          }}
          title={t("findings.retire.dialog_title")}
          testId="holds-retire-dialog"
        >
          <RetireTargetForm
            projectId={projectId}
            checkType={check}
            unitId={retiring.unit.unit_id}
            targetLabel={scanTargetLabel(
              retiring.unit.tool_family,
              retiring.unit.scan_target,
              root,
            )}
            onCancel={() => setRetiring(null)}
          />
        </PrimerDialog>
      ) : null}
    </div>
  );
}

function HoldNotes({
  hold,
  isSuperAdmin,
}: {
  hold: SecurityFindingHold;
  isSuperAdmin: boolean;
}) {
  const { t } = useTranslation("devsecops");
  const notes: { key: string; text: string }[] = [];
  if (hold.unit.retired_at !== null) {
    notes.push({ key: "retired", text: t("findings.holds.note.retired") });
  }
  if (hold.pending_approval_id !== null) {
    notes.push({ key: "pending", text: t("findings.holds.note.pending") });
  }
  if (hold.status === "open" && !hold.designator_known) {
    notes.push({
      key: "designator",
      text: isSuperAdmin
        ? t("findings.holds.note.designator_unknown_super")
        : t("findings.holds.note.designator_unknown"),
    });
  }
  if (hold.decided_at !== null) {
    notes.push({ key: "decided", text: t("findings.holds.note.decided") });
  }
  if (notes.length === 0) return null;
  return (
    <ul className="space-y-0.5">
      {notes.map((note) => (
        <li key={note.key} data-testid={`hold-note-${note.key}`}>
          {note.text}
          {note.key === "decided" && hold.decided_at ? (
            <>
              {" "}
              <RelativeTime value={hold.decided_at} />
            </>
          ) : null}
        </li>
      ))}
    </ul>
  );
}

interface DecisionOutcome {
  response: HoldDecisionResponse;
  labels: Map<string, string>;
  justification: string;
}

function HoldsDecisionBar({
  projectId,
  check,
  selected,
  isSuperAdmin,
  onClear,
}: {
  projectId: string;
  check: CheckType;
  selected: SecurityFindingHold[];
  isSuperAdmin: boolean;
  onClear: () => void;
}) {
  const { t } = useTranslation("devsecops");
  const decide = useDecideHolds(projectId, check);
  const [justification, setJustification] = useState("");
  const [outcome, setOutcome] = useState<DecisionOutcome | null>(null);
  const reasonId = useId();
  const hintId = useId();
  const root = t("findings.drawer.root_target");

  const tooMany = selected.length > HOLD_BATCH_MAX;
  const short = justification.trim().length < HOLD_REASON_MIN;
  const blocked =
    selected.length === 0 || tooMany || short || decide.isPending;
  const superOnly = isSuperAdmin
    ? 0
    : selected.filter((hold) => !hold.designator_known).length;
  const pending = selected.filter(
    (hold) => hold.pending_approval_id !== null,
  ).length;

  function submit(action: HoldAction) {
    if (blocked) return;
    const labels = new Map(
      selected.map((hold) => [
        hold.id,
        `${scanTargetLabel(hold.unit.tool_family, hold.unit.scan_target, root)} (${t(`findings.hold_reason.${hold.reason}`)})`,
      ]),
    );
    const reason = justification.trim();
    decide.mutate(
      { action, hold_ids: selected.map((hold) => hold.id), justification: reason },
      {
        onSuccess: (response) => {
          setOutcome({ response, labels, justification: reason });
          setJustification("");
          onClear();
        },
      },
    );
  }

  return (
    <div className="space-y-2" data-testid="holds-decide">
      {selected.length > 0 ? (
        <div
          className="space-y-2 rounded-md border p-3"
          data-testid="holds-bar"
          data-selected={selected.length}
        >
          <div className="flex flex-wrap items-end gap-3">
            <span className="text-sm font-medium" aria-live="polite">
              {t("findings.holds.selected", { count: selected.length })}
            </span>
            <div className="min-w-[16rem] flex-1 space-y-1">
              <label htmlFor={reasonId} className="block text-xs font-medium">
                {t("findings.holds.justification")}
              </label>
              <Textarea
                id={reasonId}
                rows={1}
                block
                value={justification}
                maxLength={HOLD_REASON_MAX}
                aria-describedby={hintId}
                onChange={(event) => setJustification(event.target.value)}
                data-testid="holds-justification"
              />
            </div>
            <Button
              type="button"
              size="sm"
              disabled={blocked}
              onClick={() => submit("release")}
              data-testid="holds-release"
            >
              {t("findings.holds.release")}
            </Button>
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={blocked}
              onClick={() => submit("dismiss")}
              data-testid="holds-dismiss"
            >
              {t("findings.holds.dismiss")}
            </Button>
            <Button type="button" size="sm" variant="ghost" onClick={onClear}>
              {t("findings.holds.clear")}
            </Button>
          </div>
          <ul id={hintId} className="space-y-0.5 text-xs text-muted-foreground">
            {tooMany ? (
              <li className="text-status-danger-foreground">
                {t("findings.holds.over_limit", { count: HOLD_BATCH_MAX })}
              </li>
            ) : null}
            <li>
              {t("findings.holds.justification_hint", {
                count: HOLD_REASON_MIN,
              })}
            </li>
            <li>{t("findings.holds.release_explain")}</li>
            {superOnly > 0 ? (
              <li data-testid="holds-bar-super-only">
                {t("findings.holds.super_only", { count: superOnly })}
              </li>
            ) : null}
            {pending > 0 ? (
              <li data-testid="holds-bar-pending">
                {t("findings.holds.pending_close", { count: pending })}
              </li>
            ) : null}
          </ul>
        </div>
      ) : null}
      {decide.isError ? (
        <Notice
          tone="error"
          data-testid="holds-error"
          data-error={holdErrorKind(decide.error, "decide")}
        >
          {holdErrorMessage(decide.error, t, "decide")}
        </Notice>
      ) : null}
      {outcome ? (
        <DecisionResult
          projectId={projectId}
          outcome={outcome}
          onDismiss={() => setOutcome(null)}
        />
      ) : null}
    </div>
  );
}

function DecisionResult({
  projectId,
  outcome,
  onDismiss,
}: {
  projectId: string;
  outcome: DecisionOutcome;
  onDismiss: () => void;
}) {
  const { t } = useTranslation("devsecops");
  const { response, labels } = outcome;
  const needsTwo = response.results.filter(
    (row) => row.error === "approval_required",
  );
  return (
    <Notice
      tone={response.failed > 0 ? "warning" : "success"}
      data-testid="holds-result"
      data-action={response.action}
      data-succeeded={response.succeeded}
      data-failed={response.failed}
    >
      <span className="block">
        {t(`findings.holds.result.${response.action}`, {
          succeeded: response.succeeded,
          total: response.total,
        })}
      </span>
      <ul className="mt-1 space-y-0.5 text-xs">
        {response.results.map((row) => (
          <li
            key={row.hold_id}
            data-testid="hold-outcome"
            data-hold-id={row.hold_id}
            data-error={row.success ? "" : (row.error ?? "other")}
          >
            <span className="font-mono">
              {labels.get(row.hold_id) ?? row.hold_id}
            </span>
            {": "}
            {row.success
              ? outcomeText(row, response.action, t)
              : t(`findings.holds.outcome.${holdOutcomeError(row)}`)}
          </li>
        ))}
      </ul>
      {needsTwo.length > 0 ? (
        <ReleaseRequests
          projectId={projectId}
          holdIds={needsTwo.map((row) => row.hold_id)}
          justification={outcome.justification}
        />
      ) : null}
      <Button type="button" size="sm" variant="link" onClick={onDismiss}>
        {t("findings.holds.result.hide")}
      </Button>
    </Notice>
  );
}

function outcomeText(
  row: HoldDecisionResponse["results"][number],
  action: HoldAction,
  t: ReturnType<typeof useTranslation>["t"],
): string {
  if (action === "dismiss") {
    return t("findings.holds.outcome.dismissed", { count: row.returned_count });
  }
  const parts = [
    t("findings.holds.outcome.released", { count: row.resolved_count }),
  ];
  const left = row.released_count - row.resolved_count;
  if (left > 0) {
    parts.push(t("findings.holds.outcome.still_reported", { count: left }));
  }
  if (row.skipped_finding_ids.length > 0) {
    parts.push(
      t("findings.holds.outcome.skipped", {
        count: row.skipped_finding_ids.length,
      }),
    );
  }
  return parts.join(" ");
}

/**
 * The policy gives `fixed` to two people: ask for each refused release on
 * `/v1/transition-approvals`, with the justification of the decision. One
 * request at a time, each answered on its own.
 */
function ReleaseRequests({
  projectId,
  holdIds,
  justification,
}: {
  projectId: string;
  holdIds: string[];
  justification: string;
}) {
  const { t } = useTranslation("devsecops");
  const request = useRequestHoldRelease(projectId);
  const [running, setRunning] = useState(false);
  const [answers, setAnswers] = useState<
    { holdId: string; error: unknown | null }[] | null
  >(null);

  async function send() {
    setRunning(true);
    const collected: { holdId: string; error: unknown | null }[] = [];
    for (const holdId of holdIds) {
      try {
        await request.mutateAsync({ hold_id: holdId, justification });
        collected.push({ holdId, error: null });
      } catch (error) {
        collected.push({ holdId, error });
      }
    }
    setAnswers(collected);
    setRunning(false);
  }

  if (answers) {
    const sent = answers.filter((answer) => answer.error === null).length;
    return (
      <div
        className="mt-2 space-y-1 text-xs"
        data-testid="holds-requests-result"
        data-sent={sent}
        data-failed={answers.length - sent}
      >
        <p>
          {t("findings.holds.requests.sent", { count: sent })}{" "}
          <Link to="/approvals" className="underline">
            {t("findings.status_form.approval_link")}
          </Link>
        </p>
        <ul className="space-y-0.5">
          {answers
            .filter((answer) => answer.error !== null)
            .map((answer) => (
              <li
                key={answer.holdId}
                data-testid="holds-request-refused"
                data-hold-id={answer.holdId}
                data-error={holdErrorKind(answer.error, "request")}
              >
                {holdErrorMessage(answer.error, t, "request")}
              </li>
            ))}
        </ul>
      </div>
    );
  }
  return (
    <div className="mt-2 space-y-1 text-xs">
      <p>{t("findings.holds.requests.explain", { count: holdIds.length })}</p>
      <Button
        type="button"
        size="sm"
        variant="outline"
        disabled={running}
        onClick={() => void send()}
        data-testid="holds-request-releases"
      >
        {t("findings.holds.requests.send", { count: holdIds.length })}
      </Button>
    </div>
  );
}
