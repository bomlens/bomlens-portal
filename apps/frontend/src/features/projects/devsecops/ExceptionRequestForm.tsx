// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { Select } from "@primer/react";
import { useId, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { Button } from "@/components/primer/Button";
import { Checkbox } from "@/components/primer/Checkbox";
import { Input } from "@/components/primer/Input";
import { Notice } from "@/components/primer/Notice";
import { Textarea } from "@/components/primer/Textarea";

import { exceptionErrorKind, exceptionErrorMessage } from "./exceptionErrors";
import {
  addDays,
  isCalendarDay,
  DEFAULT_EXPIRY_DAYS,
  EXCEPTION_DECISION_KINDS,
  JUSTIFICATION_MAX,
  JUSTIFICATION_MIN,
  PATH_PATTERN_MAX,
  pathMatches,
  pathPatternProblem,
  RULE_ID_MAX,
  suggestedPattern,
  utcToday,
  type ExceptionDecisionKind,
  type ExceptionScope,
} from "./exceptionRules";
import {
  useApprovers,
  useRequestException,
  type ExceptionOwner,
  type GroupExceptionRequest,
  type ProjectExceptionRequest,
} from "./exceptionsApi";
import type { SecurityFindingItem } from "./findingsApi";
import { CHECK_TYPES, type CheckType } from "./vocabulary";

/** What the form starts from when it is opened on a finding. */
type Prefill = Pick<
  SecurityFindingItem,
  "id" | "check_type" | "rule_id" | "location_uri"
>;

/**
 * Ask for a finding exception (unit 2a-14c). From a finding's drawer a
 * developer asks for that finding; a Group Admin may also ask for the
 * finding's rule in the project or a path pattern. From the panel a Group
 * Admin asks for a rule or a path pattern without a finding, and on the
 * group page for a rule of the group.
 *
 * The path pattern is checked as it is typed, by the backend's rules; the
 * server checks everything again and its refusals are named per token.
 */
export function ExceptionRequestForm({
  owner,
  groupId,
  currentUserId,
  scopes,
  finding,
  onClose,
}: {
  owner: ExceptionOwner;
  /** The group whose Group Admins decide: offered as named approvers. */
  groupId: string | null;
  currentUserId: string | null;
  /** The scopes offered, the first preselected. */
  scopes: readonly ExceptionScope[];
  finding?: Prefill;
  onClose: () => void;
}) {
  const { t } = useTranslation("devsecops");
  const request = useRequestException(owner);
  const approvers = useApprovers(groupId, currentUserId, true);
  const today = utcToday();
  const [scope, setScope] = useState<ExceptionScope>(scopes[0]);
  const [check, setCheck] = useState<CheckType | "">(
    finding?.check_type ?? CHECK_TYPES[0],
  );
  const [rule, setRule] = useState(
    scopes[0] === "project_rule" ? (finding?.rule_id ?? "") : "",
  );
  const [path, setPath] = useState(suggestedPattern(finding?.location_uri ?? null));
  const [decision, setDecision] = useState<ExceptionDecisionKind>("accept");
  const [justification, setJustification] = useState("");
  const [expiresOn, setExpiresOn] = useState(addDays(today, DEFAULT_EXPIRY_DAYS));
  // Pausing the SLA is an explicit choice, and it is always sent, so the
  // form reads the same whatever the server's default is.
  const [pausesSla, setPausesSla] = useState(false);
  const [approver, setApprover] = useState("");
  const [done, setDone] = useState(false);
  const ids = {
    scope: useId(),
    check: useId(),
    rule: useId(),
    path: useId(),
    pathHint: useId(),
    decision: useId(),
    justification: useId(),
    justificationHint: useId(),
    expires: useId(),
    expiresHint: useId(),
    expiresError: useId(),
    approver: useId(),
    approverHint: useId(),
  };

  function chooseScope(next: ExceptionScope) {
    setScope(next);
    // A project rule names the finding's rule; a path pattern names none
    // unless asked to, so it covers the whole place.
    setRule(next === "project_rule" ? (finding?.rule_id ?? "") : "");
    if (next !== "path_pattern" && check === "") {
      setCheck(finding?.check_type ?? CHECK_TYPES[0]);
    }
  }

  const pathProblem = scope === "path_pattern" ? pathPatternProblem(path) : null;
  const needsRule = scope === "project_rule" || scope === "group_rule";
  const ruleMissing = needsRule && rule.trim().length === 0;
  const ruleWithoutCheck =
    scope === "path_pattern" && rule.trim().length > 0 && check === "";
  const shortJustification = justification.trim().length < JUSTIFICATION_MIN;
  const expiryProblem: "invalid" | "past" | null = !isCalendarDay(expiresOn)
    ? "invalid"
    : expiresOn <= today
      ? "past"
      : null;
  const badExpiry = expiryProblem !== null;
  const invalid =
    pathProblem !== null ||
    ruleMissing ||
    ruleWithoutCheck ||
    shortJustification ||
    badExpiry;

  function body(): ProjectExceptionRequest | GroupExceptionRequest {
    const base = {
      justification: justification.trim(),
      decision_kind: decision,
      expires_on: expiresOn,
      pauses_sla: pausesSla,
      ...(approver ? { approval_target_user_id: approver } : {}),
    };
    if (scope === "group_rule") {
      return { ...base, check_type: check as CheckType, rule_id: rule.trim() };
    }
    if (scope === "finding") {
      return {
        ...base,
        scope_kind: "finding",
        security_finding_id: finding?.id ?? "",
      };
    }
    if (scope === "project_rule") {
      return {
        ...base,
        scope_kind: "project_rule",
        check_type: check as CheckType,
        rule_id: rule.trim(),
      };
    }
    return {
      ...base,
      scope_kind: "path_pattern",
      path_pattern: path.trim(),
      ...(check ? { check_type: check } : {}),
      ...(rule.trim() ? { rule_id: rule.trim() } : {}),
    };
  }

  if (done) {
    return (
      <Notice tone="success" data-testid="exception-requested">
        <span className="block">{t("findings.exceptions.form.requested")}</span>
        <span className="mt-1 flex flex-wrap gap-3">
          <Link to="/approvals" className="text-sm text-brand underline">
            {t("findings.exceptions.form.open_approvals")}
          </Link>
          <Button type="button" size="sm" variant="link" onClick={onClose}>
            {t("findings.exceptions.form.close")}
          </Button>
        </span>
      </Notice>
    );
  }

  const labelClass = "block text-xs font-semibold";
  const hintClass = "text-xs text-muted-foreground";
  return (
    <form
      className="space-y-3 rounded-md border bg-card p-3"
      data-testid="exception-form"
      data-scope={scope}
      onSubmit={(event) => {
        event.preventDefault();
        if (invalid || request.isPending) return;
        request.mutate(body(), { onSuccess: () => setDone(true) });
      }}
    >
      <p className="text-sm font-semibold">{t("findings.exceptions.form.title")}</p>
      <p className={hintClass}>{t("findings.exceptions.form.explain")}</p>

      <div className="space-y-1">
        <label htmlFor={ids.scope} className={labelClass}>
          {t("findings.exceptions.form.scope")}
        </label>
        <Select
          id={ids.scope}
          size="small"
          value={scope}
          disabled={scopes.length === 1}
          onChange={(event) => chooseScope(event.target.value as ExceptionScope)}
          data-testid="exception-scope"
        >
          {scopes.map((value) => (
            <Select.Option key={value} value={value}>
              {t(`findings.exceptions.scope.${value}`)}
            </Select.Option>
          ))}
        </Select>
      </div>

      {scope === "path_pattern" ? (
        <div className="space-y-1">
          <label htmlFor={ids.path} className={labelClass}>
            {t("findings.exceptions.form.path")}
          </label>
          <Input
            id={ids.path}
            size="small"
            className="font-mono"
            value={path}
            maxLength={PATH_PATTERN_MAX}
            aria-invalid={pathProblem !== null}
            aria-describedby={ids.pathHint}
            onChange={(event) => setPath(event.target.value)}
            data-testid="exception-path"
          />
          <p id={ids.pathHint} className={hintClass}>
            {t("findings.exceptions.form.path_hint")}
          </p>
          <div aria-live="polite">
            {pathProblem ? (
              <p
                className="text-xs text-status-danger-foreground"
                data-testid="exception-path-error"
                data-error={pathProblem}
              >
                {t(`findings.exceptions.path_errors.${pathProblem}`)}
              </p>
            ) : finding?.location_uri ? (
              <p
                className={hintClass}
                data-testid="exception-path-match"
                data-matches={String(pathMatches(path, finding.location_uri))}
              >
                {pathMatches(path, finding.location_uri)
                  ? t("findings.exceptions.form.path_matches")
                  : t("findings.exceptions.form.path_misses")}
              </p>
            ) : null}
          </div>
        </div>
      ) : null}

      {scope !== "finding" ? (
        <div className="flex flex-wrap items-start gap-3">
          <div className="space-y-1">
            <label htmlFor={ids.check} className={labelClass}>
              {t("findings.exceptions.form.check")}
            </label>
            <Select
              id={ids.check}
              size="small"
              value={check}
              onChange={(event) =>
                setCheck(event.target.value as CheckType | "")
              }
              data-testid="exception-check"
            >
              {scope === "path_pattern" ? (
                <Select.Option value="">
                  {t("findings.exceptions.form.any_check")}
                </Select.Option>
              ) : null}
              {CHECK_TYPES.map((value) => (
                <Select.Option key={value} value={value}>
                  {t(`check.${value}`)}
                </Select.Option>
              ))}
            </Select>
          </div>
          <div className="min-w-[16rem] flex-1 space-y-1">
            <label htmlFor={ids.rule} className={labelClass}>
              {needsRule
                ? t("findings.exceptions.form.rule")
                : t("findings.exceptions.form.rule_optional")}
            </label>
            <Input
              id={ids.rule}
              size="small"
              className="font-mono"
              value={rule}
              maxLength={RULE_ID_MAX}
              required={needsRule}
              onChange={(event) => setRule(event.target.value)}
              data-testid="exception-rule"
            />
            {ruleWithoutCheck ? (
              <p className="text-xs text-status-danger-foreground" aria-live="polite">
                {t("findings.exceptions.form.rule_needs_check")}
              </p>
            ) : null}
          </div>
        </div>
      ) : null}

      <div className="space-y-1">
        <label htmlFor={ids.decision} className={labelClass}>
          {t("findings.exceptions.form.decision")}
        </label>
        <Select
          id={ids.decision}
          size="small"
          value={decision}
          onChange={(event) =>
            setDecision(event.target.value as ExceptionDecisionKind)
          }
          data-testid="exception-decision"
        >
          {EXCEPTION_DECISION_KINDS.map((value) => (
            <Select.Option key={value} value={value}>
              {t(`findings.exceptions.decision.${value}`)}
            </Select.Option>
          ))}
        </Select>
      </div>

      <div className="space-y-1">
        <label htmlFor={ids.justification} className={labelClass}>
          {t("findings.exceptions.form.justification")}
        </label>
        <Textarea
          id={ids.justification}
          rows={3}
          block
          value={justification}
          maxLength={JUSTIFICATION_MAX}
          aria-describedby={ids.justificationHint}
          onChange={(event) => setJustification(event.target.value)}
          data-testid="exception-justification"
        />
        <p id={ids.justificationHint} className={hintClass}>
          {t("findings.exceptions.form.justification_hint", {
            count: JUSTIFICATION_MIN,
          })}
        </p>
      </div>

      <div className="flex flex-wrap items-start gap-3">
        <div className="space-y-1">
          <label htmlFor={ids.expires} className={labelClass}>
            {t("findings.exceptions.form.expires")}
          </label>
          <Input
            id={ids.expires}
            // A text field in ISO form, not the browser's date control: that
            // control names its parts (year, month, day, open the calendar) in
            // the browser's language, so an English page read in a Korean
            // browser announced Korean. The label and hint follow the page.
            type="text"
            inputMode="numeric"
            autoComplete="off"
            placeholder="YYYY-MM-DD"
            maxLength={10}
            size="small"
            value={expiresOn}
            aria-invalid={badExpiry}
            aria-describedby={
              expiryProblem ? `${ids.expiresHint} ${ids.expiresError}` : ids.expiresHint
            }
            onChange={(event) => setExpiresOn(event.target.value)}
            data-testid="exception-expires"
          />
          <p id={ids.expiresHint} className={hintClass}>
            {t("findings.exceptions.form.expires_hint")}
          </p>
          <div aria-live="polite">
            {expiryProblem ? (
              <p
                id={ids.expiresError}
                className="text-xs text-status-danger-foreground"
                data-testid="exception-expires-error"
                data-error={expiryProblem}
              >
                {t(`findings.exceptions.form.expires_${expiryProblem}`)}
              </p>
            ) : null}
          </div>
        </div>
        <div className="min-w-[16rem] flex-1 space-y-1">
          <label htmlFor={ids.approver} className={labelClass}>
            {t("findings.exceptions.form.approver")}
          </label>
          <Select
            id={ids.approver}
            size="small"
            value={approver}
            aria-describedby={ids.approverHint}
            onChange={(event) => setApprover(event.target.value)}
            data-testid="exception-approver"
          >
            <Select.Option value="">
              {t("findings.exceptions.form.approver_any")}
            </Select.Option>
            {(approvers.data ?? []).map((option) => (
              <Select.Option key={option.user_id} value={option.user_id}>
                {option.label}
              </Select.Option>
            ))}
          </Select>
          <p id={ids.approverHint} className={hintClass}>
            {t("findings.exceptions.form.approver_hint")}
          </p>
        </div>
      </div>

      <label className="flex items-center gap-2 text-sm">
        <Checkbox
          checked={pausesSla}
          onChange={(event) => setPausesSla(event.target.checked)}
          data-testid="exception-pauses-sla"
        />
        {t("findings.exceptions.form.pauses_sla")}
      </label>

      <div aria-live="polite">
        {request.isError ? (
          <Notice
            tone="error"
            data-testid="exception-error"
            data-error={exceptionErrorKind(request.error, "request")}
          >
            {exceptionErrorMessage(request.error, t, "request")}
          </Notice>
        ) : null}
      </div>

      <div className="flex flex-wrap gap-2">
        <Button
          type="submit"
          size="sm"
          disabled={invalid || request.isPending}
          data-testid="exception-submit"
        >
          {t("findings.exceptions.form.submit")}
        </Button>
        <Button type="button" size="sm" variant="ghost" onClick={onClose}>
          {t("findings.exceptions.form.cancel")}
        </Button>
      </div>
    </form>
  );
}
